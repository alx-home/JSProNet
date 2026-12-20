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

#if defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL

#   include "SchannelTransport.h"

#   include <jspronet/core/Error.h>

#   include <algorithm>
#   include <array>
#   include <cctype>
#   include <cstddef>
#   include <cstdio>
#   include <cstring>
#   include <fstream>
#   include <string_view>
#   include <utility>

namespace transport::detail {
namespace {

constexpr unsigned long SERVER_CONTEXT_FLAGS = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT
                                               | ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR
                                               | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;

constexpr unsigned long CLIENT_CONTEXT_FLAGS =
  ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR
  | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION;

constexpr std::size_t HANDSHAKE_READ_CHUNK = 16 * 1024;

std::wstring
Utf8ToWide(std::string_view text) {
   if (text.empty()) {
      return {};
   }

   auto const size =
     MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);

   if (size <= 0) {
      throw TransportError{ErrorCode::TLS, "Unable to convert a TLS string to UTF-16"};
   }

   std::wstring result(static_cast<std::size_t>(size), L'\0');
   static_cast<void>(MultiByteToWideChar(
     CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), size
   ));
   return result;
}

std::string
Win32Error(DWORD code) {
   std::array<char, 256> buffer{};
   auto const            length = FormatMessageA(
     FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
     nullptr,
     code,
     0,
     buffer.data(),
     static_cast<DWORD>(buffer.size()),
     nullptr
   );

   auto message = std::string{length > 0 ? buffer.data() : ""};
   while (!message.empty() && std::isspace(static_cast<unsigned char>(message.back())) != 0) {
      message.pop_back();
   }

   std::array<char, 32> prefix{};
   std::snprintf(prefix.data(), prefix.size(), " (0x%08lX)", static_cast<unsigned long>(code));
   return message.empty() ? std::string{prefix.data()} : message + prefix.data();
}

std::vector<BYTE>
ReadBinaryFile(std::string const& path) {
   std::ifstream file{path, std::ios::binary | std::ios::ate};
   if (!file) {
      throw TransportError{ErrorCode::TLS, "Unable to open certificate file '" + path + "'"};
   }

   auto const size = file.tellg();
   if (size < 0) {
      throw TransportError{ErrorCode::TLS, "Unable to determine the size of '" + path + "'"};
   }

   std::vector<BYTE> data(static_cast<std::size_t>(size));
   file.seekg(0);
   if (!data.empty()) {
      if (!file.read(
            reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size())
          )) {
         throw TransportError{ErrorCode::TLS, "Unable to read certificate file '" + path + "'"};
      }
   }

   return data;
}

bool
HasPrivateKey(PCCERT_CONTEXT certificate) {
   DWORD size = 0;
   if (
     CertGetCertificateContextProperty(certificate, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &size)
     != FALSE
   ) {
      return true;
   }

   size = 0;
   return CertGetCertificateContextProperty(certificate, CERT_KEY_CONTEXT_PROP_ID, nullptr, &size)
          != FALSE;
}

struct OutputBuffers {
   std::array<SecBuffer, 2> buffers_{};
   SecBufferDesc            desc_{};

   OutputBuffers() {
      buffers_[0].BufferType = SECBUFFER_TOKEN;
      buffers_[1].BufferType = SECBUFFER_ALERT;
      desc_.ulVersion        = SECBUFFER_VERSION;
      desc_.cBuffers         = static_cast<ULONG>(buffers_.size());
      desc_.pBuffers         = buffers_.data();
   }

   OutputBuffers(OutputBuffers const&)            = delete;
   OutputBuffers& operator=(OutputBuffers const&) = delete;

   ~OutputBuffers() {
      for (auto& buffer : buffers_) {
         if (buffer.pvBuffer != nullptr) {
            static_cast<void>(FreeContextBuffer(buffer.pvBuffer));
            buffer.pvBuffer = nullptr;
         }
      }
   }
};

Promise<void>
ReadInto(std::shared_ptr<ITransport> const& inner, std::vector<BYTE>& input) {
   return Promise<void>{[inner, &input]() -> Promise<void> {
      auto const old_size = input.size();
      input.resize(old_size + HANDSHAKE_READ_CHUNK);
      auto const count = co_await inner->Read(
        std::span<char>{reinterpret_cast<char*>(input.data() + old_size), HANDSHAKE_READ_CHUNK}
      );

      input.resize(old_size + count);
      if (count == 0) {
         throw TransportError{
           ErrorCode::TLS, "TLS handshake failed: the peer closed the connection"
         };
      }
   }};
}

void
KeepOnlyExtra(std::vector<BYTE>& input, SecBuffer const& input_buffer) {
   if (input_buffer.BufferType == SECBUFFER_EXTRA && input_buffer.cbBuffer <= input.size()) {
      auto const count = static_cast<std::size_t>(input_buffer.cbBuffer);
      std::memmove(input.data(), input.data() + (input.size() - count), count);
      input.resize(count);
      return;
   }

   input.clear();
}

void
UpdateInput(
  std::vector<BYTE>&              input,
  SecBuffer const&                input_buffer,
  std::array<SecBuffer, 2> const& outputs
) {
   KeepOnlyExtra(input, input_buffer);
   for (auto const& buffer : outputs) {
      if (
        buffer.BufferType == SECBUFFER_EXTRA && buffer.cbBuffer > 0 && buffer.pvBuffer != nullptr
      ) {
         auto const* begin = static_cast<BYTE const*>(buffer.pvBuffer);
         input.insert(input.end(), begin, begin + buffer.cbBuffer);
      }
   }
}

std::vector<BYTE>
BuildAlpnProtocols(std::vector<std::string> const& protocols) {
   if (protocols.empty()) {
      return {};
   }

   std::vector<BYTE> wire{};
   for (auto const& protocol : protocols) {
      if (protocol.empty() || protocol.size() > 255) {
         throw TransportError{ErrorCode::TLS, "Invalid ALPN protocol name"};
      }

      wire.push_back(static_cast<BYTE>(protocol.size()));
      wire.insert(wire.end(), protocol.begin(), protocol.end());
   }

   auto const        lists_offset    = offsetof(SEC_APPLICATION_PROTOCOLS, ProtocolLists);
   auto const        protocol_offset = offsetof(SEC_APPLICATION_PROTOCOL_LIST, ProtocolList);
   std::vector<BYTE> storage(lists_offset + protocol_offset + wire.size(), 0);

   auto* protocols_header = reinterpret_cast<SEC_APPLICATION_PROTOCOLS*>(storage.data());
   auto* list = reinterpret_cast<SEC_APPLICATION_PROTOCOL_LIST*>(storage.data() + lists_offset);

   protocols_header->ProtocolListsSize = static_cast<unsigned long>(protocol_offset + wire.size());
   list->ProtoNegoExt                  = SecApplicationProtocolNegotiationExt_ALPN;
   list->ProtocolListSize              = static_cast<unsigned short>(wire.size());

   std::memcpy(storage.data() + lists_offset + protocol_offset, wire.data(), wire.size());
   return storage;
}

Promise<void>
WriteOutputToken(OutputBuffers const& output, std::shared_ptr<ITransport> const& inner) {
   return Promise<void>{[&output, inner]() -> Promise<void> {
      auto const& token = output.buffers_[0];
      if (token.cbBuffer > 0 && token.pvBuffer != nullptr) {
         co_await inner->Write(
           std::span<char const>{
             static_cast<char const*>(token.pvBuffer), static_cast<std::size_t>(token.cbBuffer)
           }
         );
      }
   }};
}

void
CheckHandshakeStatus(SECURITY_STATUS status, char const* side) {
   if (
     status == SEC_E_INCOMPLETE_MESSAGE || status == SEC_I_CONTINUE_NEEDED || status == SEC_E_OK
   ) {
      return;
   }

   if (status == SEC_I_INCOMPLETE_CREDENTIALS) {
      throw TransportError{
        ErrorCode::TLS, std::string{side} + " TLS handshake failed: client certificate required"
      };
   }

   throw TransportError{
     ErrorCode::TLS, std::string{side} + " TLS handshake failed: " + SchannelError(status)
   };
}

void
QueryStreamSizes(SchannelContext& context, char const* side) {
   SecPkgContext_StreamSizes sizes{};
   auto const status = QueryContextAttributesW(&context.handle_, SECPKG_ATTR_STREAM_SIZES, &sizes);
   if (status != SEC_E_OK) {
      throw TransportError{
        ErrorCode::TLS,
        std::string{side}
          + " TLS handshake failed: unable to query stream sizes: " + SchannelError(status)
      };
   }

   context.sizes_ = sizes;
}

void
ValidateServerCertificate(
  CtxtHandle const&  context,
  std::string const& server_name,
  HCERTSTORE         trusted_roots
) {
   PCCERT_CONTEXT remote{};
   auto const     query = QueryContextAttributesW(
     const_cast<PCtxtHandle>(&context), SECPKG_ATTR_REMOTE_CERT_CONTEXT, static_cast<PVOID>(&remote)
   );

   if (query != SEC_E_OK || remote == nullptr) {
      throw TransportError{
        ErrorCode::TLS, "Unable to retrieve the server certificate: " + SchannelError(query)
      };
   }

   struct CertGuard {
      PCCERT_CONTEXT certificate;
      ~CertGuard() {
         if (certificate != nullptr) {
            CertFreeCertificateContext(certificate);
         }
      }
   } cert_guard{remote};

   HCERTCHAINENGINE engine     = nullptr;
   bool             own_engine = false;
   if (trusted_roots != nullptr) {
      CERT_CHAIN_ENGINE_CONFIG config{};
      config.cbSize           = sizeof(config);
      config.hExclusiveRoot   = trusted_roots;
      config.dwExclusiveFlags = CERT_CHAIN_EXCLUSIVE_ENABLE_CA_FLAG;

      if (CertCreateCertificateChainEngine(&config, &engine) == FALSE) {
         throw TransportError{
           ErrorCode::TLS,
           "Unable to create the certificate chain engine: " + Win32Error(GetLastError())
         };
      }

      own_engine = true;
   }

   struct EngineGuard {
      HCERTCHAINENGINE engine;
      bool             own;

      ~EngineGuard() {
         if (own && engine != nullptr) {
            CertFreeCertificateChainEngine(engine);
         }
      }
   } engine_guard{engine, own_engine};

   CERT_CHAIN_PARA chain_para{};
   chain_para.cbSize          = sizeof(chain_para);
   PCCERT_CHAIN_CONTEXT chain = nullptr;
   auto const           got   = CertGetCertificateChain(
     engine, remote, nullptr, trusted_roots, &chain_para, 0, nullptr, &chain
   );

   if (got == FALSE || chain == nullptr) {
      throw TransportError{
        ErrorCode::TLS,
        "Unable to build the server certificate chain: " + Win32Error(GetLastError())
      };
   }

   struct ChainGuard {
      PCCERT_CHAIN_CONTEXT chain;
      ~ChainGuard() {
         if (chain != nullptr) {
            CertFreeCertificateChain(chain);
         }
      }
   } chain_guard{chain};

   auto const              wide_name = Utf8ToWide(server_name);
   HTTPSPolicyCallbackData policy{};
   policy.cbSize         = sizeof(policy);
   policy.dwAuthType     = AUTHTYPE_SERVER;
   policy.fdwChecks      = 0;
   policy.pwszServerName = const_cast<WCHAR*>(wide_name.c_str());

   CERT_CHAIN_POLICY_PARA policy_para{};
   policy_para.cbSize            = sizeof(policy_para);
   policy_para.dwFlags           = 0;
   policy_para.pvExtraPolicyPara = &policy;

   CERT_CHAIN_POLICY_STATUS policy_status{};
   policy_status.cbSize = sizeof(policy_status);

   auto const verified =
     CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy_para, &policy_status);
   if (verified == FALSE) {
      throw TransportError{
        ErrorCode::TLS, "Unable to verify the server certificate: " + Win32Error(GetLastError())
      };
   }

   if (policy_status.dwError != 0) {
      throw TransportError{
        ErrorCode::TLS,
        "Server certificate validation failed: " + Win32Error(policy_status.dwError) + " for '"
          + server_name + "'"
      };
   }
}

}  // namespace

std::string
SchannelError(SECURITY_STATUS status) {
   std::array<char, 32> buffer{};
   std::snprintf(
     buffer.data(), buffer.size(), "Schannel error 0x%08lX", static_cast<unsigned long>(status)
   );
   return buffer.data();
}

SchannelCredentials::~SchannelCredentials() {
   if (valid_) {
      FreeCredentialsHandle(&handle_);
      valid_ = false;
   }

   if (delete_key_container_ && !key_container_.empty() && !key_provider_.empty()) {
      HCRYPTPROV provider{};
      static_cast<void>(CryptAcquireContextW(
        &provider,
        key_container_.c_str(),
        key_provider_.c_str(),
        key_provider_type_,
        (key_provider_flags_ & CRYPT_MACHINE_KEYSET) | CRYPT_DELETEKEYSET | CRYPT_SILENT
      ));
   }

   if (certificate_ != nullptr) {
      CertFreeCertificateContext(certificate_);
      certificate_ = nullptr;
   }

   if (store_ != nullptr) {
      CertCloseStore(store_, 0);
      store_ = nullptr;
   }
}

std::shared_ptr<SchannelCredentials>
SchannelCredentials::Acquire(
  bool           server,
  PCCERT_CONTEXT certificate,
  HCERTSTORE     store,
  bool           manual_validation,
  DWORD          protocol_flags
) {
   auto credentials          = std::make_shared<SchannelCredentials>();
   credentials->certificate_ = certificate;
   credentials->store_       = store;

   if (server && certificate == nullptr) {
      throw TransportError{
        ErrorCode::TLS, "Schannel server requires a certificate with a private key"
      };
   }

   if (certificate != nullptr) {
      DWORD property_size = 0;
      if (
        CertGetCertificateContextProperty(
          certificate, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &property_size
        ) != FALSE
        && property_size >= sizeof(CRYPT_KEY_PROV_INFO)
      ) {
         std::vector<BYTE> property(property_size);
         if (
           CertGetCertificateContextProperty(
             certificate, CERT_KEY_PROV_INFO_PROP_ID, property.data(), &property_size
           )
           != FALSE
         ) {
            auto const* info = reinterpret_cast<CRYPT_KEY_PROV_INFO const*>(property.data());
            if (info->pwszContainerName != nullptr && info->pwszProvName != nullptr) {
               credentials->key_container_        = info->pwszContainerName;
               credentials->key_provider_         = info->pwszProvName;
               credentials->key_provider_type_    = info->dwProvType;
               credentials->key_provider_flags_   = info->dwFlags;
               credentials->delete_key_container_ = true;
            }
         }
      }
   }

   auto flags = static_cast<DWORD>(SCH_USE_STRONG_CRYPTO | SCH_CRED_NO_SYSTEM_MAPPER);
   if (!server) {
      flags |= SCH_CRED_NO_DEFAULT_CREDS;
      if (manual_validation) {
         flags |= SCH_CRED_MANUAL_CRED_VALIDATION;
      }
   }

   std::array<PCCERT_CONTEXT, 1> certificates{certificate};
   auto const                    try_acquire = [&](DWORD protocols) -> SECURITY_STATUS {
      SCHANNEL_CRED cred{};
      cred.dwVersion             = SCHANNEL_CRED_VERSION;
      cred.cCreds                = certificate != nullptr ? 1u : 0u;
      cred.paCred                = certificate != nullptr ? certificates.data() : nullptr;
      cred.grbitEnabledProtocols = protocols;
      cred.dwFlags               = flags;
      TimeStamp expiry{};
      return AcquireCredentialsHandleW(
        nullptr,
        const_cast<LPWSTR>(UNISP_NAME_W),
        server ? SECPKG_CRED_INBOUND : SECPKG_CRED_OUTBOUND,
        nullptr,
        &cred,
        nullptr,
        nullptr,
        &credentials->handle_,
        &expiry
      );
   };

   auto const default_protocols =
     server ? static_cast<DWORD>(SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER)
            : static_cast<DWORD>(SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT);
   auto status = try_acquire(protocol_flags != 0 ? protocol_flags : default_protocols);
   if (status != SEC_E_OK) {
      if (protocol_flags != 0) {
         throw TransportError{
           ErrorCode::TLS,
           "Unable to acquire Schannel credentials for the configured TLS versions: "
             + SchannelError(status)
         };
      }

      auto const fallback        = server ? static_cast<DWORD>(SP_PROT_TLS1_2_SERVER)
                                          : static_cast<DWORD>(SP_PROT_TLS1_2_CLIENT);
      auto const fallback_status = try_acquire(fallback);
      if (fallback_status == SEC_E_OK) {
         status = SEC_E_OK;
      } else {
         throw TransportError{
           ErrorCode::TLS,
           "Unable to acquire Schannel credentials: " + SchannelError(status)
             + " (TLS 1.2 fallback: " + SchannelError(fallback_status) + ")"
         };
      }
   }
   credentials->valid_ = true;
   return credentials;
}

PfxCertificate::~PfxCertificate() {
   if (certificate_ != nullptr) {
      CertFreeCertificateContext(certificate_);
      certificate_ = nullptr;
   }

   if (store_ != nullptr) {
      CertCloseStore(store_, 0);
      store_ = nullptr;
   }
}

PCCERT_CONTEXT
PfxCertificate::ReleaseCertificate() noexcept {
   auto* certificate = certificate_;
   certificate_      = nullptr;
   return certificate;
}

HCERTSTORE
PfxCertificate::ReleaseStore() noexcept {
   auto* store = store_;
   store_      = nullptr;
   return store;
}

PfxCertificate
LoadPfxCertificate(std::string const& path, std::string const& password) noexcept(false) {
   auto const bytes = ReadBinaryFile(path);

   CRYPT_DATA_BLOB blob{};
   blob.cbData = static_cast<DWORD>(bytes.size());
   blob.pbData = const_cast<BYTE*>(bytes.data());

   auto const password_wide = Utf8ToWide(password);
   SetLastError(0);
   HCERTSTORE store =
     PFXImportCertStore(&blob, password_wide.c_str(), CRYPT_USER_KEYSET | PKCS12_IMPORT_SILENT);
   if (store == nullptr) {
      throw TransportError{
        ErrorCode::TLS, "Unable to import PFX file '" + path + "': " + Win32Error(GetLastError())
      };
   }

   PfxCertificate result{};
   result.store_ = store;

   PCCERT_CONTEXT current = nullptr;
   for (;;) {
      current = CertEnumCertificatesInStore(store, current);
      if (current == nullptr) {
         break;
      }

      if (HasPrivateKey(current)) {
         result.certificate_ = CertDuplicateCertificateContext(current);
         break;
      }
   }

   if (current != nullptr) {
      CertFreeCertificateContext(current);
   }

   if (result.certificate_ == nullptr) {
      throw TransportError{
        ErrorCode::TLS, "PFX file '" + path + "' contains no certificate with a private key"
      };
   }
   return result;
}

HCERTSTORE
LoadPemTrustStore(std::string const& path) noexcept(false) {
   auto const bytes = ReadBinaryFile(path);
   HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
   if (store == nullptr) {
      throw TransportError{
        ErrorCode::TLS,
        "Unable to create the certificate trust store: " + Win32Error(GetLastError())
      };
   }

   try {
      std::string const          text{bytes.begin(), bytes.end()};
      constexpr std::string_view BEGIN{"-----BEGIN CERTIFICATE-----"};
      constexpr std::string_view END{"-----END CERTIFICATE-----"};
      std::size_t                added    = 0;
      std::size_t                position = 0;
      while ((position = text.find(BEGIN, position)) != std::string::npos) {
         auto const body_begin = position + BEGIN.size();
         auto const body_end   = text.find(END, body_begin);
         if (body_end == std::string::npos) {
            throw TransportError{ErrorCode::TLS, "Malformed PEM certificate in '" + path + "'"};
         }

         std::string encoded{};
         for (auto const character :
              std::string_view{text}.substr(body_begin, body_end - body_begin)) {
            if (std::isspace(static_cast<unsigned char>(character)) == 0) {
               encoded.push_back(character);
            }
         }

         DWORD der_size = 0;
         if (
           CryptStringToBinaryA(
             encoded.c_str(),
             static_cast<DWORD>(encoded.size()),
             CRYPT_STRING_BASE64,
             nullptr,
             &der_size,
             nullptr,
             nullptr
           )
           == FALSE
         ) {
            throw TransportError{
              ErrorCode::TLS,
              "Invalid base64 certificate in '" + path + "': " + Win32Error(GetLastError())
            };
         }

         std::vector<BYTE> der(der_size);
         if (
           CryptStringToBinaryA(
             encoded.c_str(),
             static_cast<DWORD>(encoded.size()),
             CRYPT_STRING_BASE64,
             der.data(),
             &der_size,
             nullptr,
             nullptr
           )
           == FALSE
         ) {
            throw TransportError{
              ErrorCode::TLS,
              "Invalid base64 certificate in '" + path + "': " + Win32Error(GetLastError())
            };
         }

         if (
           CertAddEncodedCertificateToStore(
             store,
             X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
             der.data(),
             der_size,
             CERT_STORE_ADD_ALWAYS,
             nullptr
           )
           == FALSE
         ) {
            throw TransportError{
              ErrorCode::TLS,
              "Unable to add a certificate from '" + path + "': " + Win32Error(GetLastError())
            };
         }

         ++added;
         position = body_end + END.size();
      }

      if (added == 0) {
         if (
           CertAddEncodedCertificateToStore(
             store,
             X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
             bytes.data(),
             static_cast<DWORD>(bytes.size()),
             CERT_STORE_ADD_ALWAYS,
             nullptr
           )
           == FALSE
         ) {
            throw TransportError{
              ErrorCode::TLS,
              "No certificate found in '" + path + "': " + Win32Error(GetLastError())
            };
         }
      }
   } catch (...) {
      CertCloseStore(store, 0);
      throw;
   }
   return store;
}

SchannelContext::~SchannelContext() {
   if (valid_) {
      DeleteSecurityContext(&handle_);
      valid_ = false;
   }
}

SchannelTransport::SchannelTransport(
  std::shared_ptr<SchannelCredentials> credentials,
  SchannelHandshakeResult              handshake,
  std::shared_ptr<ITransport>          inner,
  Limits                               limits,
  Timeouts                             timeouts
)
   : negotiated_alpn_{std::move(handshake.negotiated_alpn_)}
   , credentials_{std::move(credentials)}
   , context_{std::move(handshake.context_)}
   , inner_{std::move(inner)}
   , limits_{std::move(limits)}
   , timeouts_{timeouts} {
   read_buffer_.resize(limits_.read_buffer_bytes_);
   raw_     = std::move(handshake.leftover_);
   raw_len_ = raw_.size();
}

SchannelTransport::~SchannelTransport() {
   if (inner_) {
      inner_->Stop();
   }
}

void
SchannelTransport::Stop() noexcept {
   if (stopped_.exchange(true)) {
      return;
   }
   if (inner_) {
      inner_->Stop();
   }
}

void
SchannelTransport::SetReadDeadline(Duration budget) noexcept {
   if (inner_) {
      inner_->SetReadDeadline(budget);
   }
}

Promise<std::size_t>
SchannelTransport::Read(std::span<char> buffer) noexcept(false) {
   return Promise<std::size_t>{[self = shared_from_this(), buffer]() {
      return ReadImpl(std::move(self), buffer);
   }};
}

Promise<std::string>
SchannelTransport::ReadString() noexcept(false) {
   return Promise<std::string>{[self = shared_from_this()]() {
      return ReadStringImpl(std::move(self));
   }};
}

Promise<void>
SchannelTransport::Write(std::span<char const> data) noexcept(false) {
   std::string copy{data.begin(), data.end()};
   return Promise<void>{[self = shared_from_this(), copy = std::move(copy)]() mutable {
      return WriteImpl(std::move(self), std::move(copy));
   }};
}

Promise<SchannelHandshakeResult>
AcceptSchannel(
  std::shared_ptr<SchannelCredentials> credentials,
  std::shared_ptr<ITransport>          inner,
  Timeouts                             timeouts,
  std::vector<std::string>             alpn_protocols
) {
   return Promise<SchannelHandshakeResult>{
     [credentials, inner, timeouts, alpn_protocols = std::move(alpn_protocols)]()
       -> Promise<SchannelHandshakeResult> {
        inner->SetReadDeadline(
          timeouts.header_ > Duration::zero() ? timeouts.header_ : Duration{30'000}
        );
        auto              context      = std::make_shared<SchannelContext>();
        auto              alpn_storage = BuildAlpnProtocols(alpn_protocols);
        std::vector<BYTE> input{};
        bool              first = true;

        for (;;) {
           if (input.empty()) {
              co_await ReadInto(inner, input);
           }

           std::array<SecBuffer, 3> input_buffers{};
           input_buffers[0].BufferType = SECBUFFER_TOKEN;
           input_buffers[0].cbBuffer   = static_cast<ULONG>(input.size());
           input_buffers[0].pvBuffer   = input.data();
           input_buffers[1].BufferType = SECBUFFER_EMPTY;
           input_buffers[2].BufferType = SECBUFFER_EMPTY;
           SecBufferDesc input_desc{SECBUFFER_VERSION, 2, input_buffers.data()};

           if (first && !alpn_storage.empty()) {
              input_buffers[1].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
              input_buffers[1].cbBuffer   = static_cast<ULONG>(alpn_storage.size());
              input_buffers[1].pvBuffer   = alpn_storage.data();
              input_desc.cBuffers         = 3;
           }

           first = false;

           OutputBuffers output{};
           unsigned long attributes = 0;
           TimeStamp     expiry{};
           auto const    status = AcceptSecurityContext(
             &credentials->handle_,
             context->valid_ ? &context->handle_ : nullptr,
             &input_desc,
             SERVER_CONTEXT_FLAGS,
             0,
             &context->handle_,
             &output.desc_,
             &attributes,
             &expiry
           );

           if (status == SEC_I_CONTINUE_NEEDED || status == SEC_E_OK) {
              context->valid_ = true;
              co_await WriteOutputToken(output, inner);
           }

           if (status == SEC_E_INCOMPLETE_MESSAGE) {
              KeepOnlyExtra(input, input_buffers[0]);
              co_await ReadInto(inner, input);
              continue;
           }

           if (status == SEC_I_CONTINUE_NEEDED) {
              UpdateInput(input, input_buffers[0], output.buffers_);
              continue;
           }

           if (status == SEC_E_OK) {
              UpdateInput(input, input_buffers[0], output.buffers_);
              QueryStreamSizes(*context, "Schannel server");
              inner->SetReadDeadline(Duration::zero());

              SchannelHandshakeResult           result{};
              SecPkgContext_ApplicationProtocol protocol{};
              if (
                QueryContextAttributesW(
                  &context->handle_, SECPKG_ATTR_APPLICATION_PROTOCOL, &protocol
                ) == SEC_E_OK
                && protocol.ProtoNegoStatus == SecApplicationProtocolNegotiationStatus_Success
                && protocol.ProtocolIdSize > 0
              ) {
                 result.negotiated_alpn_.assign(
                   reinterpret_cast<char const*>(protocol.ProtocolId), protocol.ProtocolIdSize
                 );
              }

              result.context_  = std::move(context);
              result.leftover_ = std::move(input);

              co_return result;
           }

           CheckHandshakeStatus(status, "Schannel server");
           throw TransportError{ErrorCode::TLS, "Schannel server TLS handshake failed"};
        }
     }
   };
}

Promise<SchannelHandshakeResult>
ConnectSchannel(
  std::shared_ptr<SchannelCredentials> credentials,
  std::shared_ptr<ITransport>          inner,
  Timeouts                             timeouts,
  std::string                          server_name,
  std::vector<std::string>             alpn_protocols,
  bool                                 verify_peer,
  HCERTSTORE                           trusted_roots
) {
   return Promise<SchannelHandshakeResult>{
     [credentials,
      inner,
      timeouts,
      server_name    = std::move(server_name),
      alpn_protocols = std::move(alpn_protocols),
      verify_peer,
      trusted_roots]() -> Promise<SchannelHandshakeResult> {
        inner->SetReadDeadline(
          timeouts.header_ > Duration::zero() ? timeouts.header_ : Duration{30'000}
        );

        auto              context      = std::make_shared<SchannelContext>();
        auto              alpn_storage = BuildAlpnProtocols(alpn_protocols);
        auto              target_name  = Utf8ToWide(server_name);
        std::vector<BYTE> input{};
        bool              first = true;

        for (;;) {
           std::array<SecBuffer, 2> input_buffers{};
           SecBufferDesc            input_desc{SECBUFFER_VERSION, 0, input_buffers.data()};
           PSecBufferDesc           input_desc_pointer = nullptr;

           if (first) {
              if (!alpn_storage.empty()) {
                 input_buffers[0].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
                 input_buffers[0].cbBuffer   = static_cast<ULONG>(alpn_storage.size());
                 input_buffers[0].pvBuffer   = alpn_storage.data();
                 input_buffers[1].BufferType = SECBUFFER_EMPTY;
                 input_desc.cBuffers         = 2;
                 input_desc_pointer          = &input_desc;
              }
           } else {
              if (input.empty()) {
                 co_await ReadInto(inner, input);
              }

              input_buffers[0].BufferType = SECBUFFER_TOKEN;
              input_buffers[0].cbBuffer   = static_cast<ULONG>(input.size());
              input_buffers[0].pvBuffer   = input.data();
              input_buffers[1].BufferType = SECBUFFER_EMPTY;
              input_desc.cBuffers         = 2;
              input_desc_pointer          = &input_desc;
           }

           OutputBuffers output{};
           unsigned long attributes = 0;
           TimeStamp     expiry{};
           auto const    status = InitializeSecurityContextW(
             &credentials->handle_,
             context->valid_ ? &context->handle_ : nullptr,
             target_name.data(),
             CLIENT_CONTEXT_FLAGS,
             0,
             0,
             input_desc_pointer,
             0,
             context->valid_ ? nullptr : &context->handle_,
             &output.desc_,
             &attributes,
             &expiry
           );

           if (status == SEC_I_CONTINUE_NEEDED || status == SEC_E_OK) {
              context->valid_ = true;
              co_await WriteOutputToken(output, inner);
           }

           if (status == SEC_E_INCOMPLETE_MESSAGE) {
              if (!first) {
                 KeepOnlyExtra(input, input_buffers[0]);
              }

              co_await ReadInto(inner, input);
              first = false;
              continue;
           }

           if (status == SEC_I_CONTINUE_NEEDED) {
              if (!first) {
                 UpdateInput(input, input_buffers[0], output.buffers_);
              }

              first = false;
              continue;
           }

           if (status == SEC_E_OK) {
              if (!first) {
                 UpdateInput(input, input_buffers[0], output.buffers_);
              }

              QueryStreamSizes(*context, "Schannel client");
              if (verify_peer) {
                 ValidateServerCertificate(context->handle_, server_name, trusted_roots);
              }

              SchannelHandshakeResult           result{};
              SecPkgContext_ApplicationProtocol protocol{};
              if (
                QueryContextAttributesW(
                  &context->handle_, SECPKG_ATTR_APPLICATION_PROTOCOL, &protocol
                ) == SEC_E_OK
                && protocol.ProtoNegoStatus == SecApplicationProtocolNegotiationStatus_Success
                && protocol.ProtocolIdSize > 0
              ) {
                 result.negotiated_alpn_.assign(
                   reinterpret_cast<char const*>(protocol.ProtocolId), protocol.ProtocolIdSize
                 );
              }

              inner->SetReadDeadline(Duration::zero());
              result.context_  = std::move(context);
              result.leftover_ = std::move(input);
              co_return result;
           }

           CheckHandshakeStatus(status, "Schannel client");
           throw TransportError{ErrorCode::TLS, "Schannel client TLS handshake failed"};
        }
     }
   };
}

Promise<std::string>
SchannelTransport::ReadStringImpl(std::shared_ptr<SchannelTransport> self) {
   auto const count =
     co_await self->Read(std::span<char>{self->read_buffer_.data(), self->read_buffer_.size()});
   co_return std::string{self->read_buffer_.data(), count};
}

Promise<std::size_t>
SchannelTransport::ReadImpl(std::shared_ptr<SchannelTransport> self, std::span<char> buffer) {
   if (buffer.empty()) {
      co_return 0;
   }

   for (;;) {
      if (self->plain_offset_ < self->plain_.size()) {
         auto const available = self->plain_.size() - self->plain_offset_;
         auto const count     = std::min(buffer.size(), available);
         std::memcpy(buffer.data(), self->plain_.data() + self->plain_offset_, count);
         self->plain_offset_ += count;

         if (self->plain_offset_ == self->plain_.size()) {
            self->plain_.clear();
            self->plain_offset_ = 0;
         }

         co_return count;
      }

      self->plain_.clear();
      self->plain_offset_ = 0;

      if (self->raw_len_ > 0) {
         SECURITY_STATUS status = SEC_E_OK;
         std::size_t     extra  = 0;
         {
            std::scoped_lock lock{self->mutex_};
            if (self->stopped_.load()) {
               throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
            }

            std::array<SecBuffer, 4> buffers{};
            buffers[0].BufferType = SECBUFFER_DATA;
            buffers[0].cbBuffer   = static_cast<ULONG>(self->raw_len_);
            buffers[0].pvBuffer   = self->raw_.data();
            buffers[1].BufferType = SECBUFFER_EMPTY;
            buffers[2].BufferType = SECBUFFER_EMPTY;
            buffers[3].BufferType = SECBUFFER_EMPTY;

            SecBufferDesc desc{SECBUFFER_VERSION, 4, buffers.data()};
            status = DecryptMessage(&self->context_->handle_, &desc, 0, nullptr);
            if (status == SEC_E_OK) {
               for (auto const& entry : buffers) {
                  if (
                    entry.BufferType == SECBUFFER_DATA && entry.cbBuffer > 0
                    && entry.pvBuffer != nullptr
                  ) {
                     auto const* begin = static_cast<char const*>(entry.pvBuffer);
                     self->plain_.assign(begin, begin + entry.cbBuffer);
                  } else if (entry.BufferType == SECBUFFER_EXTRA && entry.cbBuffer > 0) {
                     extra = static_cast<std::size_t>(entry.cbBuffer);
                  }
               }

               if (extra > 0 && extra <= self->raw_len_) {
                  std::memmove(
                    self->raw_.data(), self->raw_.data() + (self->raw_len_ - extra), extra
                  );
                  self->raw_len_ = extra;
               } else {
                  self->raw_len_ = 0;
               }
            }
         }

         if (status == SEC_E_OK) {
            continue;
         }

         if (status == SEC_I_CONTEXT_EXPIRED || status == SEC_E_CONTEXT_EXPIRED) {
            self->raw_len_ = 0;
            co_return 0;
         }

         if (status == SEC_I_RENEGOTIATE) {
            throw TransportError{ErrorCode::TLS, "Schannel TLS renegotiation is not supported"};
         }

         if (status != SEC_E_INCOMPLETE_MESSAGE) {
            throw TransportError{ErrorCode::TLS, "TLS decryption failed: " + SchannelError(status)};
         }
      }

      auto const chunk    = std::max<std::size_t>(self->limits_.read_buffer_bytes_, 16 * 1024);
      auto const old_size = self->raw_len_;
      self->raw_.resize(old_size + chunk);
      auto const count = co_await self->inner_->Read(
        std::span<char>{reinterpret_cast<char*>(self->raw_.data() + old_size), chunk}
      );

      if (count == 0) {
         self->raw_.resize(old_size);
         if (old_size == 0) {
            co_return 0;
         }

         throw TransportError{
           ErrorCode::TLS, "Peer closed the TLS connection without close_notify"
         };
      }

      self->raw_len_ = old_size + count;
   }
}

Promise<void>
SchannelTransport::WriteImpl(std::shared_ptr<SchannelTransport> self, std::string data) {
   std::size_t offset = 0;
   while (offset < data.size()) {
      auto const max_message = static_cast<std::size_t>(self->context_->sizes_.cbMaximumMessage);
      if (max_message == 0) {
         throw TransportError{ErrorCode::TLS, "Schannel reported a zero maximum message size"};
      }

      auto const        chunk        = std::min(data.size() - offset, max_message);
      auto const        header_size  = static_cast<std::size_t>(self->context_->sizes_.cbHeader);
      auto const        trailer_size = static_cast<std::size_t>(self->context_->sizes_.cbTrailer);
      std::vector<BYTE> buffer(header_size + chunk + trailer_size);

      std::array<SecBuffer, 4> buffers{};
      buffers[0].BufferType = SECBUFFER_STREAM_HEADER;
      buffers[0].cbBuffer   = static_cast<ULONG>(header_size);
      buffers[0].pvBuffer   = buffer.data();
      buffers[1].BufferType = SECBUFFER_DATA;
      buffers[1].cbBuffer   = static_cast<ULONG>(chunk);
      buffers[1].pvBuffer   = buffer.data() + header_size;
      buffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
      buffers[2].cbBuffer   = static_cast<ULONG>(trailer_size);
      buffers[2].pvBuffer   = buffer.data() + header_size + chunk;
      buffers[3].BufferType = SECBUFFER_EMPTY;
      std::memcpy(buffers[1].pvBuffer, data.data() + offset, chunk);

      SecBufferDesc desc{SECBUFFER_VERSION, 4, buffers.data()};
      std::size_t   total = 0;
      {
         std::scoped_lock lock{self->mutex_};
         if (self->stopped_.load()) {
            throw TransportError{ErrorCode::STOPPED, "Socket is stopped"};
         }

         auto const status = EncryptMessage(&self->context_->handle_, 0, &desc, 0);
         if (status != SEC_E_OK) {
            throw TransportError{ErrorCode::TLS, "TLS encryption failed: " + SchannelError(status)};
         }

         total = static_cast<std::size_t>(buffers[0].cbBuffer)
                 + static_cast<std::size_t>(buffers[1].cbBuffer)
                 + static_cast<std::size_t>(buffers[2].cbBuffer);
      }

      if (total > buffer.size()) {
         throw TransportError{ErrorCode::TLS, "Schannel produced an oversized TLS record"};
      }

      co_await self->inner_->Write(
        std::span<char const>{reinterpret_cast<char const*>(buffer.data()), total}
      );

      offset += chunk;
   }
}

}  // namespace transport::detail

#endif
