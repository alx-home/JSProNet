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

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS

#   include <jspronet/core/Config.h>
#   include <jspronet/core/SocketReadiness.h>
#   include <jspronet/core/Transport.h>

#   include <openssl/ssl.h>

#   include <atomic>
#   include <memory>
#   include <mutex>
#   include <optional>
#   include <string>
#   include <string_view>
#   include <vector>

/**
 * @brief Create an OpenSSL BIO bound to an existing non-blocking socket.
 *
 * Unlike `BIO_new_socket`, every write goes through `SocketPlatform::Send`, which passes
 * `MSG_NOSIGNAL` on POSIX. A peer that resets the connection therefore surfaces as a write
 * error (and an OpenSSL `WANT_READ`/`WANT_WRITE` retry) instead of killing the process with
 * `SIGPIPE`. The BIO never closes the descriptor; its owner does.
 */
extern "C" BIO* jspronet_openssl_socket_bio(transport::NativeSocket socket);

namespace transport::detail {

/** @brief Describe the last OpenSSL error on this thread. */
[[nodiscard]] std::string OpenSslError();

/** @brief Drive an OpenSSL handshake through SocketReadiness waits. */
[[nodiscard]] Promise<void>
Handshake(SSL* ssl, SocketReadiness::Retained readiness, NativeSocket socket, Timeouts timeouts);

/**
 * @brief ITransport that encrypts and decrypts through an OpenSSL SSL object over a non-blocking
 * descriptor driven by SocketReadiness.
 */
class OpenSslTransport final
   : public ITransport
   , public std::enable_shared_from_this<OpenSslTransport> {
public:
   OpenSslTransport(
     SSL*                        ssl,
     SocketReadiness::Retained   readiness,
     NativeSocket                socket,
     std::shared_ptr<ITransport> inner,
     Limits                      limits,
     Timeouts                    timeouts
   );
   ~OpenSslTransport() override;

   OpenSslTransport(OpenSslTransport const&)            = delete;
   OpenSslTransport& operator=(OpenSslTransport const&) = delete;
   OpenSslTransport(OpenSslTransport&&)                 = delete;
   OpenSslTransport& operator=(OpenSslTransport&&)      = delete;

   Promise<std::size_t>           Read(std::span<char> buffer) noexcept(false) override;
   Promise<std::string>           ReadString() noexcept(false) override;
   Promise<void>                  Write(std::span<char const> data) noexcept(false) override;
   void                           SetReadDeadline(Duration budget) noexcept override;
   void                           Stop() noexcept override;
   [[nodiscard]] bool             Stopped() const noexcept override { return stopped_.load(); }
   [[nodiscard]] std::string_view NegotiatedProtocol() const noexcept override;

private:
   static Promise<std::size_t>
   ReadImpl(std::shared_ptr<OpenSslTransport> self, std::span<char> buffer);
   static Promise<std::string> ReadStringImpl(std::shared_ptr<OpenSslTransport> self);
   static Promise<void>        WriteImpl(std::shared_ptr<OpenSslTransport> self, std::string data);

   SSL*                                                 ssl_{};
   SocketReadiness::Retained                            readiness_;
   NativeSocket                                         socket_{};
   std::shared_ptr<ITransport>                          inner_{};
   Limits                                               limits_{};
   Timeouts                                             timeouts_{};
   std::mutex                                           mutex_{};
   std::atomic<bool>                                    stopped_{false};
   std::optional<std::chrono::steady_clock::time_point> read_deadline_{};
   std::vector<char>                                    read_buffer_{};
};

}  // namespace transport::detail

#endif
