/*
MIT License

Copyright (c) 2026 Alexandre GARCIN

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

#pragma once

#if defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL

#   include <jspronet/core/Config.h>
#   include <jspronet/core/SocketReadiness.h>
#   include <jspronet/core/Transport.h>

#   include <winsock2.h>
#   include <windows.h>
#   ifndef SECURITY_WIN32
#      define SECURITY_WIN32
#   endif
#   include <schannel.h>
#   include <sspi.h>

#   include <atomic>
#   include <memory>
#   include <mutex>
#   include <string>
#   include <string_view>
#   include <vector>

namespace transport::detail {

/** @brief Owned Schannel credential handle and optional certificate/store kept alive with it. */
struct SchannelCredentials {
   CredHandle     handle_{};
   bool           valid_{false};
   PCCERT_CONTEXT certificate_{nullptr};
   HCERTSTORE     store_{nullptr};
   std::wstring   key_container_{};
   std::wstring   key_provider_{};
   DWORD          key_provider_type_{0};
   DWORD          key_provider_flags_{0};
   bool           delete_key_container_{false};

   SchannelCredentials()                                      = default;
   SchannelCredentials(SchannelCredentials const&)            = delete;
   SchannelCredentials& operator=(SchannelCredentials const&) = delete;
   SchannelCredentials(SchannelCredentials&&)                 = delete;
   SchannelCredentials& operator=(SchannelCredentials&&)      = delete;
   ~SchannelCredentials();

   /*
    * Acquire a Schannel credential handle. Ownership of @p certificate and @p store transfers to
    * the returned object even when acquisition fails.
    */
   [[nodiscard]] static std::shared_ptr<SchannelCredentials> Acquire(
     bool           server,
     PCCERT_CONTEXT certificate,
     HCERTSTORE     store,
     bool           manual_validation,
     DWORD          protocol_flags = 0
   );
};

/** @brief Certificate and store imported from a PKCS#12 file. */
struct PfxCertificate {
   PCCERT_CONTEXT certificate_{nullptr};
   HCERTSTORE     store_{nullptr};

   PfxCertificate()                                 = default;
   PfxCertificate(PfxCertificate const&)            = delete;
   PfxCertificate& operator=(PfxCertificate const&) = delete;
   PfxCertificate(PfxCertificate&& other) noexcept
      : certificate_{other.certificate_}
      , store_{other.store_} {
      other.certificate_ = nullptr;
      other.store_       = nullptr;
   }
   PfxCertificate& operator=(PfxCertificate&& other) noexcept {
      if (this != &other) {
         if (certificate_ != nullptr) {
            CertFreeCertificateContext(certificate_);
         }

         if (store_ != nullptr) {
            CertCloseStore(store_, 0);
         }

         certificate_       = other.certificate_;
         store_             = other.store_;
         other.certificate_ = nullptr;
         other.store_       = nullptr;
      }

      return *this;
   }
   ~PfxCertificate();

   PCCERT_CONTEXT ReleaseCertificate() noexcept;
   HCERTSTORE     ReleaseStore() noexcept;
};

/**
 * @brief Encode ALPN protocol names into a `SEC_APPLICATION_PROTOCOLS` buffer for Schannel.
 *
 * @param protocols Protocol names in preference order; empty returns an empty buffer.
 *
 * @throws TransportError with `ErrorCode::TLS` when a name is empty or longer than 255 bytes.
 */
[[nodiscard]] std::vector<BYTE> BuildAlpnProtocols(std::vector<std::string> const& protocols);

/** @brief Decode a diagnostic string for a SECURITY_STATUS value. */
[[nodiscard]] std::string SchannelError(SECURITY_STATUS status);

/** @brief Load a PKCS#12 file and return its first certificate that has an accessible private key.
 */
[[nodiscard]] PfxCertificate
LoadPfxCertificate(std::string const& path, std::string const& password) noexcept(false);

/** @brief Load a PEM (or DER) CA bundle into a memory certificate store. */
[[nodiscard]] HCERTSTORE LoadPemTrustStore(std::string const& path) noexcept(false);

/** @brief Negotiated Schannel context, stream sizes and any bytes left after the handshake. */
struct SchannelHandshakeResult {
   std::shared_ptr<class SchannelContext> context_{};
   std::vector<BYTE>                      leftover_{};
   std::string                            negotiated_alpn_{};
};

/** @brief Schannel security context and stream sizes of one connection. */
class SchannelContext {
public:
   SchannelContext()                                  = default;
   SchannelContext(SchannelContext const&)            = delete;
   SchannelContext& operator=(SchannelContext const&) = delete;
   SchannelContext(SchannelContext&&)                 = delete;
   SchannelContext& operator=(SchannelContext&&)      = delete;
   ~SchannelContext();

   CtxtHandle                handle_{};
   bool                      valid_{false};
   SecPkgContext_StreamSizes sizes_{};
};

/**
 * @brief ITransport encrypting and decrypting through a Schannel stream context over an inner
 * plain transport.
 */
class SchannelTransport final
   : public ITransport
   , public std::enable_shared_from_this<SchannelTransport> {
public:
   SchannelTransport(
     std::shared_ptr<SchannelCredentials> credentials,
     SchannelHandshakeResult              handshake,
     std::shared_ptr<ITransport>          inner,
     Limits                               limits,
     Timeouts                             timeouts
   );
   ~SchannelTransport() override;

   SchannelTransport(SchannelTransport const&)            = delete;
   SchannelTransport& operator=(SchannelTransport const&) = delete;
   SchannelTransport(SchannelTransport&&)                 = delete;
   SchannelTransport& operator=(SchannelTransport&&)      = delete;

   Promise<std::size_t>           Read(std::span<char> buffer) noexcept(false) override;
   Promise<std::string>           ReadString() noexcept(false) override;
   Promise<void>                  Write(std::span<char const> data) noexcept(false) override;
   void                           SetReadDeadline(Duration budget) noexcept override;
   void                           Stop() noexcept override;
   [[nodiscard]] bool             Stopped() const noexcept override { return stopped_.load(); }
   [[nodiscard]] std::string_view NegotiatedProtocol() const noexcept override {
      return negotiated_alpn_;
   }

private:
   static Promise<std::size_t>
   ReadImpl(std::shared_ptr<SchannelTransport> self, std::span<char> buffer);
   static Promise<std::string> ReadStringImpl(std::shared_ptr<SchannelTransport> self);
   static Promise<void>        WriteImpl(std::shared_ptr<SchannelTransport> self, std::string data);

   std::string                          negotiated_alpn_{};
   std::shared_ptr<SchannelCredentials> credentials_{};
   std::shared_ptr<SchannelContext>     context_{};
   std::shared_ptr<ITransport>          inner_{};
   Limits                               limits_{};
   Timeouts                             timeouts_{};
   std::mutex                           mutex_{};
   std::atomic<bool>                    stopped_{false};
   std::vector<char>                    read_buffer_{};
   std::vector<BYTE>                    raw_{};
   std::size_t                          raw_len_{0};
   std::vector<char>                    plain_{};
   std::size_t                          plain_offset_{0};
};

/** @brief Accept a TLS connection on an established plain transport (server side). */
[[nodiscard]] Promise<SchannelHandshakeResult> AcceptSchannel(
  std::shared_ptr<SchannelCredentials> credentials,
  std::shared_ptr<ITransport>          inner,
  Timeouts                             timeouts,
  std::vector<std::string>             alpn_protocols = {}
);

/** @brief Establish a TLS connection over an established plain transport (client side). */
[[nodiscard]] Promise<SchannelHandshakeResult> ConnectSchannel(
  std::shared_ptr<SchannelCredentials> credentials,
  std::shared_ptr<ITransport>          inner,
  Timeouts                             timeouts,
  std::string                          server_name,
  std::vector<std::string>             alpn_protocols,
  bool                                 verify_peer,
  HCERTSTORE                           trusted_roots
);

}  // namespace transport::detail

#endif
