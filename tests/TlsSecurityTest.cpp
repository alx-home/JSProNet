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

/**
 * @file TlsSecurityTest.cpp
 * @brief End-to-end TLS integration tests for the hardened `DIRECT` profile.
 *
 * Covers, with real self-signed certificates generated at run time:
 *  - HTTPS through `transport::Secure(..., Exposure::DIRECT)` with the OpenSSL engine: secret
 *    admission, security headers, HSTS, Secure session cookie,
 *  - TLS version policy (min/max version options applied by the engine),
 *  - certificate hot reload (`SecurityPolicy::ReloadTls`): new connections see the new
 *    certificate while a failed reload keeps the previous one active,
 *  - mutual TLS (`client_ca_file_` + `require_client_cert_`),
 *  - HTTP/2 over TLS through ALPN when the library is built with nghttp2,
 *  - the Schannel server engine: HTTPS through the hardened profile and certificate reload.
 *
 * The OpenSSL section is compiled only when JSProNet was built with `JSPRONET_TLS=ON` and
 * OpenSSL available; the Schannel section only on Windows with `JSPRONET_SCHANNEL=ON`.
 */

#include <jspronet/client/HttpClient.h>
#include <jspronet/client/OpenSslClientTls.h>
#include <jspronet/client/Url.h>
#include <jspronet/server/OpenSslTls.h>
#include <jspronet/server/SchannelTls.h>
#include <jspronet/server/Security.h>
#include <jspronet/server/Server.h>

#include <promise/Pool.h>

#include <catch2/catch_test_macros.hpp>

#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
#   include <jspronet/core/Error.h>
#   include <jspronet/core/SocketPlatform.h>
#   include <jspronet/core/Transport.h>

#   include <openssl/err.h>
#   include <openssl/pem.h>
#   include <openssl/ssl.h>
#   include <openssl/x509.h>
#   include <openssl/x509v3.h>

#   include <algorithm>
#   include <array>
#   include <bit>
#   include <cstdint>
#   include <cstring>
#   include <stdexcept>
#   include <vector>

#   ifdef _WIN32
#      include <winsock2.h>
#      include <ws2tcpip.h>
#   else
#      include <arpa/inet.h>
#      include <fcntl.h>
#      include <netinet/in.h>
#      include <sys/socket.h>
#      include <unistd.h>
#   endif
extern "C" BIO* jspronet_openssl_socket_bio(transport::NativeSocket socket);
#endif

namespace {

/** @brief Shared secret used by the direct-exposure scenarios. */
std::string const&
DirectSecret() {
   static std::string const SECRET = "0123456789abcdef-direct-secret";
   return SECRET;
}

constexpr std::size_t TOKEN_BYTES = 8;

/** @brief Unique temporary directory removed on destruction. */
struct TempDirectory {
   std::filesystem::path path_{};
   explicit TempDirectory(std::string_view prefix) {
      path_ = std::filesystem::temp_directory_path()
              / (std::string{prefix} + "-" + transport::RandomTokenHex(TOKEN_BYTES));
      std::filesystem::create_directories(path_);
   }
   TempDirectory(TempDirectory const&)            = delete;
   TempDirectory& operator=(TempDirectory const&) = delete;
   TempDirectory(TempDirectory&&)                 = delete;
   TempDirectory& operator=(TempDirectory&&)      = delete;
   ~TempDirectory() noexcept {
      std::error_code error{};
      try {
         std::filesystem::remove_all(path_, error);
      } catch (...) {
         static_cast<void>(0);  // Best effort cleanup: the test result must not depend on it.
      }
   }
};

[[maybe_unused]] int
StatusCodeOf(std::string_view response) {
   auto const space = response.find(' ');
   if (space == std::string_view::npos) {
      return 0;
   }

   constexpr int DECIMAL_BASE = 10;
   int           status       = 0;

   for (char const digit : response.substr(space + 1, 3)) {
      if (digit < '0' || digit > '9') {
         return 0;
      }
      status = status * DECIMAL_BASE + (digit - '0');
   }

   return status;
}

[[maybe_unused]] std::optional<std::string>
HeaderOf(std::string_view response, std::string_view name) {
   auto const  end      = response.find("\r\n\r\n");
   auto const  head     = response.substr(0, end);
   std::size_t position = 0;

   while (position < head.size()) {
      auto const line_end = head.find("\r\n", position);
      auto const line     = head.substr(
        position, line_end == std::string_view::npos ? head.size() - position : line_end - position
      );
      auto const colon = line.find(':');

      if (colon != std::string_view::npos) {
         auto const field = line.substr(0, colon);
         auto       value = line.substr(colon + 1);

         while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
            value.remove_prefix(1);
         }

         if (field.size() == name.size()) {
            bool same = true;

            for (std::size_t i = 0; i < field.size(); ++i) {
               same = same
                      && std::tolower(static_cast<unsigned char>(field.at(i)))
                           == std::tolower(static_cast<unsigned char>(name.at(i)));
            }

            if (same) {
               return std::string{value};
            }
         }
      }

      if (line_end == std::string_view::npos) {
         break;
      }

      position = line_end + 2;
   }

   return std::nullopt;
}

[[maybe_unused]] std::string
BodyOf(std::string_view response) {
   auto const separator = response.find("\r\n\r\n");
   return separator == std::string_view::npos ? std::string{}
                                              : std::string{response.substr(separator + 4)};
}

/** @brief Stops a running test server when the guard goes out of scope. */
struct ServerGuard {
   transport::Server*   server_{};
   Promise<void> const* running_{};

   ServerGuard(transport::Server& server, Promise<void> const& running) noexcept
      : server_{&server}
      , running_{&running} {}

   ServerGuard(ServerGuard const&)            = delete;
   ServerGuard& operator=(ServerGuard const&) = delete;
   ServerGuard(ServerGuard&&)                 = delete;
   ServerGuard& operator=(ServerGuard&&)      = delete;

   ~ServerGuard() noexcept {
      try {
         server_->Stop();
         running_->WaitDone();
      } catch (...) {
         static_cast<void>(0);  // A failing wait must not terminate the test process.
      }
   }
};

using TestClock = std::chrono::steady_clock;

constexpr std::chrono::milliseconds DEFAULT_WAIT_BUDGET{10'000};

template <typename T>
T
ValueOf(Promise<T>& promise, std::chrono::milliseconds budget = DEFAULT_WAIT_BUDGET) {
   auto const deadline = TestClock::now() + budget;
   while (!promise.Done() && TestClock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
   }

   REQUIRE(promise.Done());
   if (promise.Rejected()) {
      std::rethrow_exception(promise.Exception());
   }

   if constexpr (std::is_void_v<T>) {
      return;
   } else {
      return promise.Value();
   }
}

}  // namespace

#if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
namespace {

constexpr std::size_t OPENSSL_ERROR_BUFFER_BYTES = 256;
constexpr std::size_t READ_CHUNK_BYTES           = 4096;
constexpr std::size_t MAX_ALPN_PROTOCOL_BYTES    = 256;
constexpr std::size_t KIB                        = 1024;
constexpr std::size_t BIO_TEST_LIMIT_BYTES       = 64 * KIB * KIB;
constexpr long        NOT_BEFORE_OFFSET_SECONDS  = -3600;
constexpr long        SECONDS_PER_DAY            = 86'400L;
constexpr long        CERTIFICATE_LIFETIME_DAYS  = 365;
constexpr long        SERIAL_FIRST               = 10;
constexpr long        SERIAL_SECOND              = 11;
constexpr long        SERIAL_CLIENT_CA           = 20;
constexpr long        SERIAL_CLIENT              = 21;
constexpr long        SERIAL_POLICY              = 40;
#   if defined(JSPRONET_HAS_HTTP2) && JSPRONET_HAS_HTTP2
constexpr long        SERIAL_ALPN                = 30;
#   endif

/** @brief View a pointer as a pointer to another byte type without `reinterpret_cast`. */
template <typename T, typename U>
[[nodiscard]] T*
BytePtr(U* pointer) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(pointer);
   return std::bit_cast<T*>(raw);
}

/** @brief View an IPv4 socket address as the generic `sockaddr` the socket API takes. */
sockaddr*
SockAddr(sockaddr_in& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

[[noreturn]] void
ThrowOpenSsl(char const* action) {
   std::array<char, OPENSSL_ERROR_BUFFER_BYTES> buffer{};
   unsigned long const                          code = ERR_get_error();
   ERR_error_string_n(code, buffer.data(), buffer.size());
   throw std::runtime_error(std::string{action} + ": " + buffer.data());
}

void
AddExtension(X509* certificate, int nid, char const* value) {
   X509V3_CTX context{};
   X509V3_set_ctx_nodb(&context);
   X509V3_set_ctx(&context, certificate, certificate, nullptr, nullptr, 0);
   X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, &context, nid, value);

   if (extension == nullptr) {
      ThrowOpenSsl("X509V3_EXT_conf_nid");
   }

   if (X509_add_ext(certificate, extension, -1) != 1) {
      X509_EXTENSION_free(extension);
      ThrowOpenSsl("X509_add_ext");
   }

   X509_EXTENSION_free(extension);
}

void
WriteX509(
  X509*                        certificate,
  EVP_PKEY*                    key,
  std::filesystem::path const& cert_path,
  std::filesystem::path const& key_path
) {
   BIO* cert_bio = BIO_new_file(cert_path.string().c_str(), "wb");
   if (cert_bio == nullptr || PEM_write_bio_X509(cert_bio, certificate) != 1) {
      if (cert_bio != nullptr) {
         BIO_free(cert_bio);
      }

      ThrowOpenSsl("PEM_write_bio_X509");
   }

   BIO_free(cert_bio);

   BIO* key_bio = BIO_new_file(key_path.string().c_str(), "wb");
   if (
     key_bio == nullptr
     || PEM_write_bio_PrivateKey(key_bio, key, nullptr, nullptr, 0, nullptr, nullptr) != 1
   ) {
      if (key_bio != nullptr) {
         BIO_free(key_bio);
      }

      ThrowOpenSsl("PEM_write_bio_PrivateKey");
   }

   BIO_free(key_bio);
}

/**
 * @brief Generate a self-signed certificate for 127.0.0.1 / localhost.
 *
 * When `is_ca` is true the certificate also carries CA:TRUE and keyCertSign so it can act as its
 * own trust anchor and sign client certificates for the mTLS test.
 */
void
WriteSelfSigned(
  std::filesystem::path const& cert_path,
  std::filesystem::path const& key_path,
  std::string const&           common_name,
  long                         serial,
  bool                         is_ca
) {
   EVP_PKEY* key = EVP_RSA_gen(2048);
   if (key == nullptr) {
      ThrowOpenSsl("EVP_RSA_gen");
   }

   X509* cert = X509_new();
   if (cert == nullptr) {
      EVP_PKEY_free(key);
      ThrowOpenSsl("X509_new");
   }

   X509_set_version(cert, 2);
   ASN1_INTEGER_set(X509_get_serialNumber(cert), serial);
   X509_gmtime_adj(X509_getm_notBefore(cert), NOT_BEFORE_OFFSET_SECONDS);
   X509_gmtime_adj(X509_getm_notAfter(cert), SECONDS_PER_DAY * CERTIFICATE_LIFETIME_DAYS);
   X509_set_pubkey(cert, key);

   X509_NAME* name = X509_get_subject_name(cert);
   if (
     X509_NAME_add_entry_by_txt(
       name, "CN", MBSTRING_ASC, BytePtr<unsigned char const>(common_name.c_str()), -1, -1, 0
     )
     != 1
   ) {
      X509_free(cert);
      EVP_PKEY_free(key);
      ThrowOpenSsl("X509_NAME_add_entry_by_txt");
   }

   X509_set_issuer_name(cert, name);

   AddExtension(cert, NID_basic_constraints, is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
   AddExtension(
     cert,
     NID_key_usage,
     is_ca ? "critical,digitalSignature,keyEncipherment,keyCertSign"
           : "critical,digitalSignature,keyEncipherment"
   );
   // A CA is used both as the TLS server certificate and as the trust anchor that signs client
   // certificates, so its extended key usage must permit both purposes.
   AddExtension(cert, NID_ext_key_usage, is_ca ? "serverAuth,clientAuth" : "serverAuth");
   AddExtension(cert, NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");

   if (X509_sign(cert, key, EVP_sha256()) <= 0) {
      X509_free(cert);
      EVP_PKEY_free(key);
      ThrowOpenSsl("X509_sign");
   }

   try {
      WriteX509(cert, key, cert_path, key_path);
   } catch (...) {
      X509_free(cert);
      EVP_PKEY_free(key);
      throw;
   }

   X509_free(cert);
   EVP_PKEY_free(key);
}

/** @brief Write a client certificate signed by the CA whose PEM files are given. */
void
WriteClientCertificate(
  std::filesystem::path const& ca_cert_path,
  std::filesystem::path const& ca_key_path,
  std::filesystem::path const& cert_path,
  std::filesystem::path const& key_path,
  std::string const&           common_name,
  long                         serial
) {
   BIO* ca_cert_bio = BIO_new_file(ca_cert_path.string().c_str(), "rb");
   if (ca_cert_bio == nullptr) {
      ThrowOpenSsl("BIO_new_file CA certificate");
   }

   X509* ca_cert = PEM_read_bio_X509(ca_cert_bio, nullptr, nullptr, nullptr);
   BIO_free(ca_cert_bio);
   if (ca_cert == nullptr) {
      ThrowOpenSsl("PEM_read_bio_X509 CA certificate");
   }

   BIO* ca_key_bio = BIO_new_file(ca_key_path.string().c_str(), "rb");
   if (ca_key_bio == nullptr) {
      X509_free(ca_cert);
      ThrowOpenSsl("BIO_new_file CA key");
   }

   EVP_PKEY* ca_key = PEM_read_bio_PrivateKey(ca_key_bio, nullptr, nullptr, nullptr);
   BIO_free(ca_key_bio);
   if (ca_key == nullptr) {
      X509_free(ca_cert);
      ThrowOpenSsl("PEM_read_bio_PrivateKey CA key");
   }

   EVP_PKEY* key  = EVP_RSA_gen(2048);
   X509*     cert = X509_new();
   if (key == nullptr || cert == nullptr) {
      if (key != nullptr) {
         EVP_PKEY_free(key);
      }

      if (cert != nullptr) {
         X509_free(cert);
      }

      X509_free(ca_cert);
      EVP_PKEY_free(ca_key);
      ThrowOpenSsl("client certificate allocation");
   }

   X509_set_version(cert, 2);
   ASN1_INTEGER_set(X509_get_serialNumber(cert), serial);
   X509_gmtime_adj(X509_getm_notBefore(cert), NOT_BEFORE_OFFSET_SECONDS);
   X509_gmtime_adj(X509_getm_notAfter(cert), SECONDS_PER_DAY * CERTIFICATE_LIFETIME_DAYS);
   X509_set_pubkey(cert, key);
   X509_NAME* name = X509_get_subject_name(cert);
   X509_NAME_add_entry_by_txt(
     name, "CN", MBSTRING_ASC, BytePtr<unsigned char const>(common_name.c_str()), -1, -1, 0
   );
   X509_set_issuer_name(cert, X509_get_subject_name(ca_cert));

   AddExtension(cert, NID_basic_constraints, "critical,CA:FALSE");
   AddExtension(cert, NID_key_usage, "critical,digitalSignature");
   AddExtension(cert, NID_ext_key_usage, "clientAuth");

   if (X509_sign(cert, ca_key, EVP_sha256()) <= 0) {
      X509_free(cert);
      EVP_PKEY_free(key);
      X509_free(ca_cert);
      EVP_PKEY_free(ca_key);
      ThrowOpenSsl("X509_sign client certificate");
   }

   try {
      WriteX509(cert, key, cert_path, key_path);
   } catch (...) {
      X509_free(cert);
      EVP_PKEY_free(key);
      X509_free(ca_cert);
      EVP_PKEY_free(ca_key);
      throw;
   }

   X509_free(cert);
   EVP_PKEY_free(key);
   X509_free(ca_cert);
   EVP_PKEY_free(ca_key);
}

/** @brief Blocking raw OpenSSL client for the TLS integration tests. */
class OpenSslClient {
public:
   struct Options {
      int         min_version_{TLS1_2_VERSION};
      int         max_version_{TLS1_3_VERSION};
      std::string ca_file_{};
      std::string alpn_{};
      std::string client_cert_{};
      std::string client_key_{};
      std::string server_name_{"localhost"};
      bool        verify_peer_{true};
   };

   OpenSslClient(std::uint16_t port, Options options)
      : options_{std::move(options)}
      , ctx_{SSL_CTX_new(TLS_client_method())} {
      if (ctx_ == nullptr) {
         ThrowOpenSsl("SSL_CTX_new");
      }

      SSL_CTX_set_min_proto_version(ctx_, options_.min_version_);
      SSL_CTX_set_max_proto_version(ctx_, options_.max_version_);

      if (options_.verify_peer_) {
         if (!options_.ca_file_.empty()) {
            if (SSL_CTX_load_verify_locations(ctx_, options_.ca_file_.c_str(), nullptr) != 1) {
               Cleanup();
               ThrowOpenSsl("SSL_CTX_load_verify_locations");
            }
         }

         SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr);
      } else {
         SSL_CTX_set_verify(ctx_, SSL_VERIFY_NONE, nullptr);
      }

      if (!options_.client_cert_.empty()) {
         if (
           SSL_CTX_use_certificate_chain_file(ctx_, options_.client_cert_.c_str()) != 1
           || SSL_CTX_use_PrivateKey_file(ctx_, options_.client_key_.c_str(), SSL_FILETYPE_PEM) != 1
         ) {
            Cleanup();
            ThrowOpenSsl("client certificate loading");
         }
      }

      if (!options_.alpn_.empty()) {
         std::string      wire{};
         std::string_view remaining{options_.alpn_};
         while (!remaining.empty()) {
            auto const comma = remaining.find(',');
            auto const item  = remaining.substr(0, comma);

            wire.push_back(static_cast<char>(item.size()));
            wire.append(item);

            if (comma == std::string_view::npos) {
               break;
            }

            remaining.remove_prefix(comma + 1);
         }
         if (
           SSL_CTX_set_alpn_protos(
             ctx_, BytePtr<unsigned char const>(wire.data()), static_cast<unsigned int>(wire.size())
           )
           != 0
         ) {
            Cleanup();
            ThrowOpenSsl("SSL_CTX_set_alpn_protos");
         }
      }

      fd_ = static_cast<transport::NativeSocket>(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
      if (fd_ == transport::SocketPlatform::INVALID) {
         Cleanup();
         throw std::runtime_error("socket() failed");
      }

      sockaddr_in address{};
      address.sin_family      = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      address.sin_port        = htons(port);
      if (::connect(fd_, SockAddr(address), sizeof(address)) != 0) {
         Cleanup();
         throw std::runtime_error("connect() failed");
      }

      ssl_ = SSL_new(ctx_);
      if (ssl_ == nullptr) {
         Cleanup();
         ThrowOpenSsl("SSL_new");
      }

      BIO* bio = jspronet_openssl_socket_bio(fd_);
      if (bio == nullptr) {
         Cleanup();
         ThrowOpenSsl("jspronet_openssl_socket_bio");
      }

      SSL_set_bio(ssl_, bio, bio);
      if (!options_.server_name_.empty()) {
         SSL_set_tlsext_host_name(ssl_, options_.server_name_.c_str());

         if (options_.verify_peer_ && SSL_set1_host(ssl_, options_.server_name_.c_str()) != 1) {
            Cleanup();
            ThrowOpenSsl("SSL_set1_host");
         }
      }
   }

   ~OpenSslClient() { Cleanup(); }

   OpenSslClient(OpenSslClient const&)            = delete;
   OpenSslClient& operator=(OpenSslClient const&) = delete;
   OpenSslClient(OpenSslClient&&)                 = delete;
   OpenSslClient& operator=(OpenSslClient&&)      = delete;

   /** @brief Perform the TLS handshake, returning false on failure. */
   bool Handshake() {
      if (SSL_connect(ssl_) != 1) {
         return false;
      }

      handshaken_ = true;
      return true;
   }

   [[nodiscard]] std::string PeerCommonName() const {
      if (ssl_ == nullptr || !handshaken_) {
         return {};
      }
      X509* peer = SSL_get_peer_certificate(ssl_);
      if (peer == nullptr) {
         return {};
      }

      X509_NAME*                                   subject = X509_get_subject_name(peer);
      std::array<char, OPENSSL_ERROR_BUFFER_BYTES> buffer{};
      int const                                    length = X509_NAME_get_text_by_NID(
        subject, NID_commonName, buffer.data(), static_cast<int>(buffer.size())
      );
      X509_free(peer);

      return length > 0 ? std::string{buffer.data(), static_cast<std::size_t>(length)}
                        : std::string{};
   }

   [[nodiscard]] std::string NegotiatedProtocol() const {
      if (ssl_ == nullptr || !handshaken_) {
         return {};
      }

      unsigned char const* data   = nullptr;
      unsigned int         length = 0;
      SSL_get0_alpn_selected(ssl_, &data, &length);

      return data != nullptr && length > 0 ? std::string(BytePtr<char const>(data), length)
                                           : std::string{};
   }

   [[nodiscard]] int ProtocolVersion() const { return ssl_ != nullptr ? SSL_version(ssl_) : 0; }

   bool Write(std::string_view data) {
      while (!data.empty()) {
         int const written = SSL_write(ssl_, data.data(), static_cast<int>(data.size()));
         if (written <= 0) {
            return false;
         }

         data.remove_prefix(static_cast<std::size_t>(written));
      }

      return true;
   }

   std::string ReadAll() {
      std::string                        response{};
      std::array<char, READ_CHUNK_BYTES> chunk{};

      for (;;) {
         int const received = SSL_read(ssl_, chunk.data(), static_cast<int>(chunk.size()));
         if (received <= 0) {
            break;
         }

         response.append(chunk.data(), static_cast<std::size_t>(received));
      }

      return response;
   }

   /** @brief Read exactly `count` bytes, or fewer when the connection fails or closes. */
   std::string ReadBytes(std::size_t count) {
      std::string                        response{};
      std::array<char, READ_CHUNK_BYTES> chunk{};
      while (response.size() < count) {
         auto const wanted   = static_cast<int>(std::min(chunk.size(), count - response.size()));
         int const  received = SSL_read(ssl_, chunk.data(), wanted);
         if (received <= 0) {
            break;
         }

         response.append(chunk.data(), static_cast<std::size_t>(received));
      }

      return response;
   }

   std::string Request(std::string_view request) {
      if (!Write(request)) {
         return {};
      }

      return ReadAll();
   }

private:
   void Cleanup() {
      if (ssl_ != nullptr) {
         SSL_free(ssl_);
         ssl_ = nullptr;
      }

      if (ctx_ != nullptr) {
         SSL_CTX_free(ctx_);
         ctx_ = nullptr;
      }

      if (transport::SocketPlatform::Valid(fd_)) {
         transport::SocketPlatform::Close(fd_);
         fd_ = static_cast<transport::NativeSocket>(-1);
      }
   }

   Options                 options_{};
   SSL_CTX*                ctx_{nullptr};
   SSL*                    ssl_{nullptr};
   transport::NativeSocket fd_{static_cast<transport::NativeSocket>(-1)};
   bool                    handshaken_{false};
};

}  // namespace

TEST_CASE(
  "OpenSSL DIRECT profile serves HTTPS with hardened headers, HSTS and Secure cookies",
  "[security][tls][openssl]"
) {
   TempDirectory const directory{"vfrnav-tls"};
   auto const          cert_path = directory.path_ / "server.crt";
   auto const          key_path  = directory.path_ / "server.key";
   WriteSelfSigned(cert_path, key_path, "localhost", 1, true);

   transport::ServerConfig    config{};
   transport::SecurityOptions probe_options{};
   probe_options.exposure_      = transport::Exposure::DIRECT;
   probe_options.allowed_hosts_ = {"localhost"};
   probe_options.shared_secret_ = DirectSecret();
   probe_options.port_          = 0;
   probe_options.tls_           = transport::MakeOpenSslTlsEngine(
     transport::OpenSslServerConfig{
       .certificate_chain_file_ = cert_path.string(),
       .private_key_file_       = key_path.string(),
       .min_version_            = "1.2",
       .alpn_protocols_         = {"http/1.1"},
     }
   );

   auto policy = transport::Secure(config, probe_options);
   REQUIRE(config.limits_.body_bytes_ == transport::HardenedLimits().body_bytes_);

   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(
        transport::Status::OK, "secure " + std::string{request.Path()}
      );
   });

   auto const        running = server->Run();
   ServerGuard const guard{*server, running};
   auto const        port = server->Port();
   REQUIRE(port != 0);

   OpenSslClient::Options client_options{};
   client_options.ca_file_ = cert_path.string();
   OpenSslClient client{port, client_options};
   REQUIRE(client.Handshake());
   REQUIRE(client.ProtocolVersion() >= TLS1_2_VERSION);

   // Anonymous request: 401 plus HSTS (only over TLS) and security headers.
   auto const anonymous =
     client.Request("GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
   REQUIRE(StatusCodeOf(anonymous) == 401);
   REQUIRE(HeaderOf(anonymous, "WWW-Authenticate") == R"(Bearer realm="jspronet")");
   REQUIRE(
     HeaderOf(anonymous, "Strict-Transport-Security") == "max-age=31536000; includeSubDomains"
   );
   REQUIRE(HeaderOf(anonymous, "X-Content-Type-Options") == "nosniff");

   // Authenticated request: 200 and a Secure session cookie.
   OpenSslClient authenticated_client{port, client_options};
   REQUIRE(authenticated_client.Handshake());
   auto const ok = authenticated_client.Request(
     "GET / HTTP/1.1\r\nHost: localhost\r\nX-JSProNet-Auth: " + DirectSecret()
     + "\r\nConnection: close\r\n\r\n"
   );
   REQUIRE(StatusCodeOf(ok) == 200);
   REQUIRE(BodyOf(ok) == "secure /");
   auto const cookie       = HeaderOf(ok, "Set-Cookie");
   auto const cookie_value = cookie.value_or(std::string{});
   REQUIRE(cookie.has_value());
   REQUIRE(cookie_value.find("; Secure") != std::string::npos);

   // ReloadTls succeeds with the same valid files.
   REQUIRE(policy->ReloadTls());
}

TEST_CASE("OpenSSL TLS version policy is enforced", "[security][tls][openssl]") {
   TempDirectory const directory{"vfrnav-tls-version"};
   auto const          cert_path = directory.path_ / "server.crt";
   auto const          key_path  = directory.path_ / "server.key";
   WriteSelfSigned(cert_path, key_path, "localhost", 2, true);

   transport::SecurityOptions options{};
   options.exposure_      = transport::Exposure::DIRECT;
   options.allowed_hosts_ = {"localhost"};
   options.shared_secret_ = DirectSecret();
   options.port_          = 0;
   options.tls_           = transport::MakeOpenSslTlsEngine(
     transport::OpenSslServerConfig{
       .certificate_chain_file_ = cert_path.string(),
       .private_key_file_       = key_path.string(),
       .min_version_            = "1.2",
     }
   );

   transport::ServerConfig config{};
   static_cast<void>(transport::Secure(config, options));
   auto              server  = transport::Server::Create(config);
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};
   auto const        port = server->Port();

   OpenSslClient::Options client_options{};
   client_options.ca_file_ = cert_path.string();

   // TLS 1.2 and TLS 1.3 are accepted.
   {
      OpenSslClient client{port, client_options};
      REQUIRE(client.Handshake());
      REQUIRE(client.ProtocolVersion() >= TLS1_2_VERSION);
   }

   // TLS 1.1 and below are refused by the server's minimum version.
   OpenSslClient::Options legacy = client_options;
   legacy.min_version_           = TLS1_VERSION;
   legacy.max_version_           = TLS1_1_VERSION;
   OpenSslClient legacy_client{port, legacy};
   REQUIRE_FALSE(legacy_client.Handshake());

   // Raising the server minimum to 1.3 refuses a TLS 1.2-only client.
   options.tls_ = transport::MakeOpenSslTlsEngine(
     transport::OpenSslServerConfig{
       .certificate_chain_file_ = cert_path.string(),
       .private_key_file_       = key_path.string(),
       .min_version_            = "1.3",
     }
   );
   transport::ServerConfig strict_config{};
   static_cast<void>(transport::Secure(strict_config, options));
   auto              strict_server  = transport::Server::Create(strict_config);
   auto const        strict_running = strict_server->Run();
   ServerGuard const strict_guard{*strict_server, strict_running};
   auto const        strict_port = strict_server->Port();

   OpenSslClient::Options tls12_only = client_options;
   tls12_only.min_version_           = TLS1_2_VERSION;
   tls12_only.max_version_           = TLS1_2_VERSION;
   OpenSslClient refused{strict_port, tls12_only};
   REQUIRE_FALSE(refused.Handshake());
}

TEST_CASE("OpenSSL certificate hot reload serves the new certificate", "[security][tls][openssl]") {
   TempDirectory const directory{"vfrnav-tls-reload"};
   auto const          cert_path = directory.path_ / "server.crt";
   auto const          key_path  = directory.path_ / "server.key";
   auto const          trust     = directory.path_ / "trust.pem";
   WriteSelfSigned(cert_path, key_path, "first", SERIAL_FIRST, true);
   std::filesystem::copy_file(cert_path, trust);

   auto tls = transport::MakeOpenSslTlsEngine(
     transport::OpenSslServerConfig{
       .certificate_chain_file_ = cert_path.string(),
       .private_key_file_       = key_path.string(),
       .min_version_            = "1.2",
     }
   );

   transport::SecurityOptions options{};
   options.exposure_      = transport::Exposure::DIRECT;
   options.allowed_hosts_ = {"localhost"};
   options.shared_secret_ = DirectSecret();
   options.port_          = 0;
   options.tls_           = tls;

   transport::ServerConfig config{};
   auto const              policy  = transport::Secure(config, options);
   auto                    server  = transport::Server::Create(config);
   auto const              running = server->Run();
   ServerGuard const       guard{*server, running};
   auto const              port = server->Port();

   OpenSslClient::Options client_options{};
   client_options.ca_file_     = trust.string();
   client_options.verify_peer_ = true;

   {
      OpenSslClient before{port, client_options};
      REQUIRE(before.Handshake());
      REQUIRE(before.PeerCommonName() == "first");
   }

   // Renew the certificate and swap it in without restarting the listener.
   WriteSelfSigned(cert_path, key_path, "second", SERIAL_SECOND, true);
   std::filesystem::copy_file(cert_path, trust, std::filesystem::copy_options::overwrite_existing);
   REQUIRE(policy->ReloadTls());

   {
      OpenSslClient after{port, client_options};
      REQUIRE(after.Handshake());
      REQUIRE(after.PeerCommonName() == "second");
   }

   // A broken certificate file makes ReloadTls throw and leaves the previous one active.
   {
      std::ofstream broken{cert_path, std::ios::trunc};
      broken << "-----BEGIN CERTIFICATE-----\nnot-a-certificate\n-----END CERTIFICATE-----\n";
   }
   REQUIRE_THROWS_AS(policy->ReloadTls(), std::exception);
   {
      OpenSslClient still_second{port, client_options};
      REQUIRE(still_second.Handshake());
      REQUIRE(still_second.PeerCommonName() == "second");
   }
}

TEST_CASE(
  "OpenSSL engine enforces mutual TLS when a client CA is configured",
  "[security][tls][openssl]"
) {
   TempDirectory const directory{"vfrnav-tls-mtls"};
   auto const          ca_cert     = directory.path_ / "ca.crt";
   auto const          ca_key      = directory.path_ / "ca.key";
   auto const          client_cert = directory.path_ / "client.crt";
   auto const          client_key  = directory.path_ / "client.key";
   WriteSelfSigned(ca_cert, ca_key, "localhost", SERIAL_CLIENT_CA, true);
   WriteClientCertificate(ca_cert, ca_key, client_cert, client_key, "efb-client", SERIAL_CLIENT);

   transport::SecurityOptions options{};
   options.exposure_      = transport::Exposure::DIRECT;
   options.allowed_hosts_ = {"localhost"};
   options.shared_secret_ = DirectSecret();
   options.port_          = 0;
   options.tls_           = transport::MakeOpenSslTlsEngine(
     transport::OpenSslServerConfig{
       .certificate_chain_file_ = ca_cert.string(),
       .private_key_file_       = ca_key.string(),
       .min_version_            = "1.2",
       .client_ca_file_         = ca_cert.string(),
       .require_client_cert_    = true,
     }
   );

   transport::ServerConfig config{};
   static_cast<void>(transport::Secure(config, options));
   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "mtls ok");
   });

   auto const        running = server->Run();
   ServerGuard const guard{*server, running};
   auto const        port = server->Port();

   // Without a client certificate the connection is refused (handshake or first request fails).
   {
      OpenSslClient::Options no_cert{};
      no_cert.ca_file_ = ca_cert.string();
      OpenSslClient client{port, no_cert};
      bool const    ok =
        client.Handshake()
        && StatusCodeOf(
             client.Request("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
           ) == 200;
      REQUIRE_FALSE(ok);
   }

   // With a certificate signed by the configured CA the request succeeds.
   {
      OpenSslClient::Options with_cert{};
      with_cert.ca_file_     = ca_cert.string();
      with_cert.client_cert_ = client_cert.string();
      with_cert.client_key_  = client_key.string();
      OpenSslClient client{port, with_cert};
      REQUIRE(client.Handshake());
      auto const response = client.Request(
        "GET / HTTP/1.1\r\nHost: localhost\r\nX-JSProNet-Auth: " + DirectSecret()
        + "\r\nConnection: close\r\n\r\n"
      );
      REQUIRE(StatusCodeOf(response) == 200);
      REQUIRE(BodyOf(response) == "mtls ok");
   }
}

TEST_CASE("OpenSSL engine validates TLS policy settings", "[security][tls][openssl]") {
   TempDirectory const directory{"vfrnav-tls-policy"};
   auto const          cert_path = directory.path_ / "server.crt";
   auto const          key_path  = directory.path_ / "server.key";
   WriteSelfSigned(cert_path, key_path, "localhost", SERIAL_POLICY, true);

   auto config = [&]() {
      return transport::OpenSslServerConfig{
        .certificate_chain_file_ = cert_path.string(),
        .private_key_file_       = key_path.string(),
      };
   };

   // Legacy protocol bounds are accepted as engine policy even if the peer later refuses them.
   for (auto const* version : {"1.0", "1.1", "1.3"}) {
      auto settings         = config();
      settings.min_version_ = version;
      auto engine           = transport::MakeOpenSslTlsEngine(settings);
      REQUIRE(engine != nullptr);
   }

   {
      auto settings         = config();
      settings.min_version_ = "9.9";
      REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(settings), transport::TransportError);
   }
   {
      auto settings         = config();
      settings.max_version_ = "9.9";
      REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(settings), transport::TransportError);
   }
   {
      auto settings            = config();
      settings.alpn_protocols_ = {""};
      REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(settings), transport::TransportError);
   }
   {
      auto settings            = config();
      settings.alpn_protocols_ = {std::string(MAX_ALPN_PROTOCOL_BYTES, 'a')};
      REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(settings), transport::TransportError);
   }
   {
      auto settings         = config();
      settings.cipher_list_ = "NOT-A-CIPHER";
      REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(settings), transport::TransportError);
   }
   {
      auto settings          = config();
      settings.ciphersuites_ = "NOT-A-CIPHER";
      REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(settings), transport::TransportError);
   }
   {
      auto settings            = config();
      settings.client_ca_file_ = (directory.path_ / "missing-ca.pem").string();
      REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(settings), transport::TransportError);
   }

   // Valid explicit policy settings construct, reload and destroy cleanly.
   {
      auto settings                 = config();
      settings.min_version_         = "1.2";
      settings.max_version_         = "1.3";
      settings.cipher_list_         = "ECDHE-RSA-AES128-GCM-SHA256";
      settings.ciphersuites_        = "TLS_AES_128_GCM_SHA256";
      settings.client_ca_file_      = cert_path.string();
      settings.require_client_cert_ = true;
      settings.alpn_protocols_      = {"http/1.1"};
      auto engine                   = transport::MakeOpenSslTlsEngine(settings);
      REQUIRE(engine != nullptr);
      REQUIRE(engine->Reload());
      engine.reset();
   }

   // A client CA may be configured without requiring every client to present a certificate.
   {
      auto settings                 = config();
      settings.client_ca_file_      = cert_path.string();
      settings.require_client_cert_ = false;
      auto engine                   = transport::MakeOpenSslTlsEngine(settings);
      REQUIRE(engine != nullptr);
      engine.reset();
   }

   // An empty ALPN list disables ALPN advertisement without rejecting the engine.
   {
      auto settings            = config();
      settings.alpn_protocols_ = {};
      auto engine              = transport::MakeOpenSslTlsEngine(settings);
      REQUIRE(engine != nullptr);
      REQUIRE(engine->Reload());
      engine.reset();
   }

   // `h2c` is a cleartext-only token (RFC 9113 3.2) and is never advertised through ALPN.
   {
      auto settings            = config();
      settings.alpn_protocols_ = {"h2c"};
      REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(settings), transport::TransportError);
   }

#   if defined(JSPRONET_HAS_HTTP2) && JSPRONET_HAS_HTTP2
   // A client that shares no ALPN protocol with the server still completes the handshake.
   {
      transport::SecurityOptions options{};
      options.exposure_      = transport::Exposure::DIRECT;
      options.allowed_hosts_ = {"localhost"};
      options.shared_secret_ = DirectSecret();
      options.port_          = 0;
      options.tls_           = transport::MakeOpenSslTlsEngine(
        transport::OpenSslServerConfig{
          .certificate_chain_file_ = cert_path.string(),
          .private_key_file_       = key_path.string(),
          .min_version_            = "1.2",
          .alpn_protocols_         = {"h2"},
        }
      );
      transport::ServerConfig server_config{};
      static_cast<void>(transport::Secure(server_config, options));
      auto              server  = transport::Server::Create(server_config);
      auto const        running = server->Run();
      ServerGuard const guard{*server, running};

      OpenSslClient::Options client_options{};
      client_options.ca_file_ = cert_path.string();
      client_options.alpn_    = "http/1.1";
      OpenSslClient client{server->Port(), client_options};
      REQUIRE(client.Handshake());
      REQUIRE(client.NegotiatedProtocol().empty());
   }
#   else
   // Without HTTP/2 support the engine refuses to advertise `h2` instead of negotiating a
   // protocol the server cannot speak.
   {
      auto settings            = config();
      settings.alpn_protocols_ = {"h2"};
      REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(settings), transport::TransportError);
   }
   {
      auto settings            = config();
      settings.alpn_protocols_ = {"h2", "http/1.1"};
      REQUIRE_THROWS_AS(transport::MakeOpenSslTlsEngine(settings), transport::TransportError);
   }
#   endif

   // Client engine lifecycle runs through its configured context.
   {
      auto engine = transport::MakeOpenSslClientTlsEngine(
        transport::OpenSslClientConfig{.verify_peer_ = false}
      );
      REQUIRE(engine != nullptr);
      engine.reset();
   }
}

TEST_CASE("OpenSSL socket BIO handles direct control queries", "[security][tls][openssl]") {
   BIO* bio = jspronet_openssl_socket_bio(static_cast<transport::NativeSocket>(0));
   REQUIRE(bio != nullptr);

   std::array<char, 1> buffer{};
   REQUIRE(BIO_read(bio, nullptr, 1) == 0);
   REQUIRE(BIO_read(bio, buffer.data(), 0) == 0);
   REQUIRE(BIO_write(bio, nullptr, 1) == 0);
   REQUIRE(BIO_write(bio, buffer.data(), 0) == 0);
   REQUIRE(BIO_ctrl(bio, BIO_CTRL_GET_CLOSE, 0, nullptr) == BIO_NOCLOSE);
   REQUIRE(BIO_ctrl(bio, BIO_CTRL_SET_CLOSE, BIO_NOCLOSE, nullptr) == BIO_NOCLOSE);
   REQUIRE(BIO_ctrl(bio, BIO_CTRL_FLUSH, 0, nullptr) == 1);
   REQUIRE(BIO_ctrl(bio, BIO_CTRL_DUP, 0, nullptr) == 1);
   REQUIRE(BIO_ctrl(bio, 12345, 0, nullptr) == 0);
   REQUIRE(BIO_free(bio) == 1);
}

#   if !defined(_WIN32)
TEST_CASE("OpenSSL socket BIO reports would-block reads and writes", "[security][tls][openssl]") {
   std::array<int, 2> fds{};
   REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds.data()) == 0);
   using FcntlFn            = int (*)(int, int, ...);
   FcntlFn const fcntl_call = &::fcntl;
   int const     flags      = fcntl_call(fds.at(0), F_GETFL, 0);
   REQUIRE(flags != -1);
   REQUIRE(fcntl_call(fds.at(0), F_SETFL, flags | O_NONBLOCK) != -1);

   BIO* bio = jspronet_openssl_socket_bio(static_cast<transport::NativeSocket>(fds.at(0)));
   REQUIRE(bio != nullptr);
   std::array<char, READ_CHUNK_BYTES> buffer{};

   REQUIRE(BIO_read(bio, buffer.data(), static_cast<int>(buffer.size())) == -1);
   REQUIRE(BIO_should_retry(bio) != 0);

   std::size_t total = 0;
   for (;;) {
      int const written = BIO_write(bio, buffer.data(), static_cast<int>(buffer.size()));
      if (written <= 0) {
         break;
      }
      total += static_cast<std::size_t>(written);
      if (total > BIO_TEST_LIMIT_BYTES) {
         break;
      }
   }
   REQUIRE(total > 0);
   REQUIRE(BIO_should_retry(bio) != 0);

   REQUIRE(BIO_free(bio) == 1);
   ::close(fds.at(0));
   ::close(fds.at(1));

   std::array<int, 2> closed{};
   REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, closed.data()) == 0);
   BIO* bad_bio = jspronet_openssl_socket_bio(static_cast<transport::NativeSocket>(closed.at(0)));
   REQUIRE(bad_bio != nullptr);
   ::close(closed.at(0));
   ::close(closed.at(1));
   REQUIRE(BIO_read(bad_bio, buffer.data(), static_cast<int>(buffer.size())) == -1);
   REQUIRE(BIO_should_retry(bad_bio) == 0);
   REQUIRE(BIO_write(bad_bio, buffer.data(), static_cast<int>(buffer.size())) == -1);
   REQUIRE(BIO_should_retry(bad_bio) == 0);
   REQUIRE(BIO_free(bad_bio) == 1);
}
#   endif

#   if defined(JSPRONET_HAS_HTTP2) && JSPRONET_HAS_HTTP2
TEST_CASE("OpenSSL ALPN negotiates HTTP/2 over TLS", "[security][tls][openssl][http2]") {
   TempDirectory const directory{"vfrnav-tls-alpn"};
   auto const          cert_path = directory.path_ / "server.crt";
   auto const          key_path  = directory.path_ / "server.key";
   WriteSelfSigned(cert_path, key_path, "localhost", SERIAL_ALPN, true);

   transport::SecurityOptions options{};
   options.exposure_      = transport::Exposure::DIRECT;
   options.allowed_hosts_ = {"localhost"};
   options.shared_secret_ = DirectSecret();
   options.port_          = 0;
   options.tls_           = transport::MakeOpenSslTlsEngine(
     transport::OpenSslServerConfig{
       .certificate_chain_file_ = cert_path.string(),
       .private_key_file_       = key_path.string(),
       .min_version_            = "1.2",
       .alpn_protocols_         = {"h2", "http/1.1"},
     }
   );

   transport::ServerConfig config{};
   static_cast<void>(transport::Secure(config, options));
   // `Secure` never enables cleartext `h2c`; HTTP/2 is served over TLS because ALPN selects `h2`.
   REQUIRE_FALSE(config.http2_);
   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "h2 over tls");
   });

   auto const        running = server->Run();
   ServerGuard const guard{*server, running};
   auto const        port = server->Port();

   OpenSslClient::Options h2_options{};
   h2_options.ca_file_ = cert_path.string();
   h2_options.alpn_    = "h2,http/1.1";
   OpenSslClient h2_client{port, h2_options};
   REQUIRE(h2_client.Handshake());
   REQUIRE(h2_client.NegotiatedProtocol() == "h2");

   // The client preface plus an empty SETTINGS frame makes the server start an HTTP/2 session
   // with its own SETTINGS frame (type 0x04, 9-byte header).
   REQUIRE(h2_client.Write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
   REQUIRE(h2_client.Write(std::string_view{"\x00\x00\x00\x04\x00\x00\x00\x00\x00", 9}));
   std::string const header = h2_client.ReadBytes(9);
   REQUIRE(header.size() == 9);
   auto const frame_type = static_cast<unsigned char>(header.at(3));
   REQUIRE(frame_type == 0x04);  // SETTINGS

   OpenSslClient::Options h1_options{};
   h1_options.ca_file_ = cert_path.string();
   h1_options.alpn_    = "http/1.1";
   OpenSslClient h1_client{port, h1_options};
   REQUIRE(h1_client.Handshake());
   REQUIRE(h1_client.NegotiatedProtocol() == "http/1.1");

   // End to end with HttpClient: the default configuration negotiates h2, and disabling HTTP/2
   // falls back to HTTP/1.1 on the same listener.
   Pool<true, 2>               pool{"tls security openssl client"};
   transport::SocketReadiness  readiness{pool};
   transport::HttpClientConfig client_config{};
   client_config.tls_ = transport::MakeOpenSslClientTlsEngine(
     transport::OpenSslClientConfig{.ca_file_ = cert_path.string()}
   );
   transport::HttpClient client{readiness, client_config};

   transport::HttpClientRequest request{};
   request.method_ = transport::Method::GET;
   request.url_    = transport::Url::Parse("https://localhost:" + std::to_string(port) + "/");
   request.headers_.emplace_back("X-JSProNet-Auth", DirectSecret());
   auto       sent_h2  = client.Send(std::move(request));
   auto const h2_reply = ValueOf(sent_h2);
   REQUIRE(h2_reply.status_code_ == 200);
   REQUIRE(h2_reply.protocol_ == "h2");
   REQUIRE(h2_reply.body_ == "h2 over tls");
   client.Stop();

   client_config.enable_http2_ = false;
   transport::HttpClient        h1_only_client{readiness, client_config};
   transport::HttpClientRequest h1_request{};
   h1_request.method_ = transport::Method::GET;
   h1_request.url_    = transport::Url::Parse("https://localhost:" + std::to_string(port) + "/");
   h1_request.headers_.emplace_back("X-JSProNet-Auth", DirectSecret());
   auto       sent_h1  = h1_only_client.Send(std::move(h1_request));
   auto const h1_reply = ValueOf(sent_h1);
   REQUIRE(h1_reply.status_code_ == 200);
   REQUIRE(h1_reply.protocol_ == "http/1.1");
   REQUIRE(h1_reply.body_ == "h2 over tls");
   h1_only_client.Stop();
}
#   endif
#endif  // JSPRONET_HAS_TLS

#if defined(JSPRONET_HAS_SCHANNEL) && JSPRONET_HAS_SCHANNEL
#   include <jspronet/client/SchannelClientTls.h>

#   include <vector>

#   ifndef NOMINMAX
#      define NOMINMAX
#   endif
#   ifndef WIN32_LEAN_AND_MEAN
#      define WIN32_LEAN_AND_MEAN
#   endif
#   include <windows.h>
#   include <wincrypt.h>

namespace {

constexpr char const* SCHANNEL_TEST_CERTIFICATE = R"TESTCERT(-----BEGIN CERTIFICATE-----
MIIDTjCCAjagAwIBAgIUHGNMgSnu69SBBDblarR2hIroB0kwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIxODIzMDUwNFoYDzIxMjYx
MTI0MjMwNTA0WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQClfJv9d0DHVzysHd1/5FIyO0Cjy9l+Xi1P7cTuAS8C
Q6uC2BANVVQbKKTlXqgCOOXkYn2JBOPOw/Pk/skAKXWQbWaOX2YNr5F4qchLHrKP
LHHPbzj8MoMbHHDMmituHSyqZjDCcCPBxplggpl9LZY3lIgf8/iXoHYYA6qXsowx
dUhxLHFYAI/WwcdsoXdLiJmKadaoKKVWLJvUeaXtqv4cY1LojVlNwlu2POBh51P5
AaEMWkBJE9eSiz0UwdJ1LrMAl5zvpcMonVaDOJgwcviCBNh7K+FdQMis26Lrv6J8
S4CB5FRSZY4r1tuz86AOeUrJiH8gh5AJ7WBgfka1DZDdAgMBAAGjgZUwgZIwHQYD
VR0OBBYEFLqh2017lmzDZTuV72EW5smeCaotMB8GA1UdIwQYMBaAFLqh2017lmzD
ZTuV72EW5smeCaotMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAPBgNVHRMB
Af8EBTADAQH/MA4GA1UdDwEB/wQEAwICpDATBgNVHSUEDDAKBggrBgEFBQcDATAN
BgkqhkiG9w0BAQsFAAOCAQEAeoLeNCxcBWOqzX9m1g+1IA7oZOhgowpGeQy/kUEV
40+yPr+uwUI5HU9Hqy7BwJkKLAvlQNVxQqN1ktNa+hvezugNqZwj3Zrf4Cxyp3hz
XEIkBZrFrqWzgEuVfDfFopIrp7342y1wKzlSRfihM+kZli3yqqYPilhg6aw9O0/h
wK9u3BvPrWfSoWWT/mpxGE1BP38sxK3aGEcu/6+APwPRYtmzL5VW0P1ysIcI0ymN
hFKUkR/zuQxXRtCGlpCEEIx4kQu/8RAkCwMvnl9A/qCeYQxrNdXhkHvzaFt16SC6
WF8Als6sCYVq/7I+wHyBqjjjL1bHJ0AjZ5Ws9XUGbwWE4g==
-----END CERTIFICATE-----
)TESTCERT";

constexpr char const* SCHANNEL_TEST_PFX_BASE64 =
  R"TESTPFX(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)TESTPFX";

/** @brief Materialise the embedded Schannel certificate and PKCS#12 file in a temp directory. */
struct SchannelFiles {
   std::filesystem::path pfx_{};
   std::filesystem::path ca_{};

   SchannelFiles() {
      auto const dir  = std::filesystem::temp_directory_path();
      auto const base = "jspronet-tls-security-schannel-" + transport::RandomTokenHex(TOKEN_BYTES);
      pfx_            = dir / (base + ".pfx");
      ca_             = dir / (base + ".crt");

      {
         std::ofstream ca_file{ca_, std::ios::binary};
         REQUIRE(ca_file.good());
         ca_file << SCHANNEL_TEST_CERTIFICATE;
      }

      std::string base64{SCHANNEL_TEST_PFX_BASE64};
      DWORD       size = 0;
      REQUIRE(
        CryptStringToBinaryA(
          base64.c_str(),
          static_cast<DWORD>(base64.size()),
          CRYPT_STRING_BASE64,
          nullptr,
          &size,
          nullptr,
          nullptr
        )
        != FALSE
      );
      std::vector<BYTE> bytes(size);
      REQUIRE(
        CryptStringToBinaryA(
          base64.c_str(),
          static_cast<DWORD>(base64.size()),
          CRYPT_STRING_BASE64,
          bytes.data(),
          &size,
          nullptr,
          nullptr
        )
        != FALSE
      );
      std::ofstream pfx_file{pfx_, std::ios::binary};
      REQUIRE(pfx_file.good());
      pfx_file.write(
        reinterpret_cast<char const*>(  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
          bytes.data()
        ),
        static_cast<std::streamsize>(size)
      );
   }

   SchannelFiles(SchannelFiles const&)            = delete;
   SchannelFiles& operator=(SchannelFiles const&) = delete;
   SchannelFiles(SchannelFiles&&)                 = delete;
   SchannelFiles& operator=(SchannelFiles&&)      = delete;

   ~SchannelFiles() {
      std::error_code error{};
      std::filesystem::remove(pfx_, error);
      std::filesystem::remove(ca_, error);
   }
};

std::string
ReadBinaryFile(std::filesystem::path const& path) {
   std::ifstream file{path, std::ios::binary};
   return std::string{std::istreambuf_iterator<char>{file}, std::istreambuf_iterator<char>{}};
}

}  // namespace

TEST_CASE(
  "Schannel DIRECT profile serves HTTPS with hardened headers and reloads certificates",
  "[security][tls][schannel]"
) {
   SchannelFiles files{};

   transport::SecurityOptions options{};
   options.exposure_      = transport::Exposure::DIRECT;
   options.allowed_hosts_ = {"localhost"};
   options.shared_secret_ = DirectSecret();
   options.port_          = 0;
   options.tls_           = transport::MakeSchannelTlsEngine(
     transport::SchannelServerConfig{
       .pfx_file_       = files.pfx_.string(),
       .pfx_password_   = "jspronet",
       .min_protocol_   = "1.2",
       .max_protocol_   = "1.3",
       .alpn_protocols_ = {"http/1.1"},
     }
   );

   transport::ServerConfig config{};
   auto const              policy = transport::Secure(config, options);
   auto                    server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const& request) {
      return transport::HttpResponse::Text(
        transport::Status::OK, "secure " + std::string{request.Path()}
      );
   });
   auto const        running = server->Run();
   ServerGuard const guard{*server, running};
   auto const        port = server->Port();

   Pool<true, 2>              pool{"tls security schannel client"};
   transport::SocketReadiness readiness{pool};

   transport::HttpClientConfig client_config{};
   client_config.tls_ = transport::MakeSchannelClientTlsEngine(
     transport::SchannelClientConfig{.ca_file_ = files.ca_.string()}
   );
   client_config.enable_http2_ = false;
   transport::HttpClient client{readiness, client_config};

   auto const url = [port](std::string_view path) {
      return transport::Url::Parse("https://localhost:" + std::to_string(port) + std::string{path});
   };

   // Anonymous request over HTTPS: 401, HSTS and security headers.
   auto       anonymous = client.Get(url("/health"));
   auto const anon      = ValueOf(anonymous);
   REQUIRE(anon.status_code_ == 401);
   REQUIRE(anon.Get("WWW-Authenticate") == R"(Bearer realm="jspronet")");
   REQUIRE(anon.Get("Strict-Transport-Security") == "max-age=31536000; includeSubDomains");
   REQUIRE(anon.Get("X-Content-Type-Options") == "nosniff");

   // Authenticated request: 200 and a Secure session cookie.
   transport::HttpClientRequest request{};
   request.method_ = transport::Method::GET;
   request.url_    = url("/");
   request.headers_.emplace_back("X-JSProNet-Auth", DirectSecret());
   auto       sent = client.Send(std::move(request));
   auto const ok   = ValueOf(sent);
   REQUIRE(ok.status_code_ == 200);
   REQUIRE(ok.body_ == "secure /");
   auto const cookie = ok.Get("Set-Cookie");
   REQUIRE(cookie.has_value());
   REQUIRE(cookie.value_or(std::string_view{}).find("; Secure") != std::string_view::npos);

   // Reloading the same valid PKCS#12 succeeds.
   REQUIRE(policy->ReloadTls());

   // A corrupted PKCS#12 makes ReloadTls throw and leaves the previous credentials active.
   auto const original_pfx = ReadBinaryFile(files.pfx_);
   {
      std::ofstream broken{files.pfx_, std::ios::binary | std::ios::trunc};
      broken << "not-a-pkcs12";
   }
   REQUIRE_THROWS_AS(policy->ReloadTls(), std::exception);

   transport::HttpClientRequest after_corrupt{};
   after_corrupt.method_ = transport::Method::GET;
   after_corrupt.url_    = url("/");
   after_corrupt.headers_.emplace_back("X-JSProNet-Auth", DirectSecret());
   auto       sent_after = client.Send(std::move(after_corrupt));
   auto const still_ok   = ValueOf(sent_after);
   REQUIRE(still_ok.status_code_ == 200);

   // Restoring the file makes the next reload succeed.
   {
      std::ofstream restored{files.pfx_, std::ios::binary | std::ios::trunc};
      restored.write(original_pfx.data(), static_cast<std::streamsize>(original_pfx.size()));
   }
   REQUIRE(policy->ReloadTls());

   client.Stop();
}

TEST_CASE("Schannel engine validates ALPN protocol lists", "[security][tls][schannel]") {
   SchannelFiles files{};

   auto config = [&]() {
      return transport::SchannelServerConfig{
        .pfx_file_     = files.pfx_.string(),
        .pfx_password_ = "jspronet",
      };
   };

   {
      auto settings            = config();
      settings.alpn_protocols_ = {""};
      REQUIRE_THROWS_AS(transport::MakeSchannelTlsEngine(settings), transport::TransportError);
   }
   {
      constexpr std::size_t OVERSIZED_ALPN_NAME_BYTES = 256;
      auto                  settings                  = config();
      settings.alpn_protocols_ = {std::string(OVERSIZED_ALPN_NAME_BYTES, 'a')};
      REQUIRE_THROWS_AS(transport::MakeSchannelTlsEngine(settings), transport::TransportError);
   }
   {
      auto settings            = config();
      settings.alpn_protocols_ = {"h2c"};
      REQUIRE_THROWS_AS(transport::MakeSchannelTlsEngine(settings), transport::TransportError);
   }
   {
      auto settings            = config();
      settings.alpn_protocols_ = {"http/1.1"};
      auto engine              = transport::MakeSchannelTlsEngine(settings);
      REQUIRE(engine != nullptr);
   }
   {
      auto settings            = config();
      settings.alpn_protocols_ = {"h2", "http/1.1"};
#   if defined(JSPRONET_HAS_HTTP2) && JSPRONET_HAS_HTTP2
      auto engine = transport::MakeSchannelTlsEngine(settings);
      REQUIRE(engine != nullptr);
#   else
      REQUIRE_THROWS_AS(transport::MakeSchannelTlsEngine(settings), transport::TransportError);
#   endif
   }
}

#   if defined(JSPRONET_HAS_HTTP2) && JSPRONET_HAS_HTTP2
TEST_CASE("Schannel ALPN negotiates HTTP/2 over TLS", "[security][tls][schannel][http2]") {
   SchannelFiles files{};

   transport::SecurityOptions options{};
   options.exposure_      = transport::Exposure::DIRECT;
   options.allowed_hosts_ = {"localhost"};
   options.shared_secret_ = DirectSecret();
   options.port_          = 0;
   options.tls_           = transport::MakeSchannelTlsEngine(
     transport::SchannelServerConfig{
       .pfx_file_       = files.pfx_.string(),
       .pfx_password_   = "jspronet",
       .min_protocol_   = "1.2",
       .max_protocol_   = "1.3",
       .alpn_protocols_ = {"h2", "http/1.1"},
     }
   );

   transport::ServerConfig config{};
   static_cast<void>(transport::Secure(config, options));
   REQUIRE_FALSE(config.http2_);  // HTTP/2 is served through ALPN, never as cleartext `h2c`.
   auto server = transport::Server::Create(config);
   server->OnRequest([](transport::Server::Request const&) {
      return transport::HttpResponse::Text(transport::Status::OK, "h2 over tls");
   });

   auto const        running = server->Run();
   ServerGuard const guard{*server, running};
   auto const        port = server->Port();

   Pool<true, 2>               pool{"tls security schannel alpn client"};
   transport::SocketReadiness  readiness{pool};
   transport::HttpClientConfig client_config{};
   client_config.tls_ = transport::MakeSchannelClientTlsEngine(
     transport::SchannelClientConfig{.ca_file_ = files.ca_.string()}
   );
   transport::HttpClient client{readiness, client_config};

   transport::HttpClientRequest request{};
   request.method_ = transport::Method::GET;
   request.url_    = transport::Url::Parse("https://localhost:" + std::to_string(port) + "/");
   request.headers_.emplace_back("X-JSProNet-Auth", DirectSecret());
   auto       sent_h2  = client.Send(std::move(request));
   auto const h2_reply = ValueOf(sent_h2);
   REQUIRE(h2_reply.status_code_ == 200);
   REQUIRE(h2_reply.protocol_ == "h2");
   REQUIRE(h2_reply.body_ == "h2 over tls");
   client.Stop();

   client_config.enable_http2_ = false;
   transport::HttpClient        h1_only_client{readiness, client_config};
   transport::HttpClientRequest h1_request{};
   h1_request.method_ = transport::Method::GET;
   h1_request.url_    = transport::Url::Parse("https://localhost:" + std::to_string(port) + "/");
   h1_request.headers_.emplace_back("X-JSProNet-Auth", DirectSecret());
   auto       sent_h1  = h1_only_client.Send(std::move(h1_request));
   auto const h1_reply = ValueOf(sent_h1);
   REQUIRE(h1_reply.status_code_ == 200);
   REQUIRE(h1_reply.protocol_ == "http/1.1");
   REQUIRE(h1_reply.body_ == "h2 over tls");
   h1_only_client.Stop();
}
#   endif
#endif  // JSPRONET_HAS_SCHANNEL
