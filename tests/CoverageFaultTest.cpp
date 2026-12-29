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
 * @file CoverageFaultTest.cpp
 * @brief Fault-injection coverage for allocator, OpenSSL, zlib, Brotli and operating-system
 * failures.
 */

#include <jspronet/core/Error.h>
#include <jspronet/client/TcpConnector.h>
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>
#include <jspronet/http/Compression.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/http/Router.h>
#include <jspronet/server/OpenSslTls.h>
#include <jspronet/server/Security.h>
#include <jspronet/client/OpenSslClientTls.h>
#include <jspronet/server/Session.h>
#include <jspronet/websocket/WebSocketHandshake.h>
#include <jspronet/websocket/WebSocketProtocol.h>

#include "../src/server/SecurityDetail.h"

#include <promise/Pool.h>

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>

#if defined(__linux__)

#   include <array>
#   include <bit>
#   include <cerrno>
#   include <chrono>
#   include <cstddef>
#   include <cstdint>
#   include <filesystem>
#   include <fstream>
#   include <arpa/inet.h>
#   include <ifaddrs.h>
#   include <net/if.h>
#   include <netdb.h>
#   include <pthread.h>
#   include <stdexcept>
#   include <string>
#   include <system_error>
#   include <thread>
#   include <unistd.h>
#   include <utility>
#   include <vector>

namespace {

using namespace std::chrono_literals;

#   if defined(COVERAGE_FAULT_ZLIB) || defined(COVERAGE_FAULT_BROTLI)
constexpr std::size_t COMPRESS_BODY_BYTES = 4096;
#   endif
constexpr std::uint16_t             HTTP_PORT = 80;
constexpr std::chrono::milliseconds CONNECT_TIMEOUT{500};
constexpr std::chrono::milliseconds WAIT_BUDGET{5'000};
constexpr int                       WSL_FAULT_QUEUE_ERROR = -500;
constexpr std::size_t               FAKE_INTERFACE_COUNT  = 7;

/** @brief View a socket address as the generic `sockaddr` the socket API takes. */
template <typename ADDRESS>
[[nodiscard]] sockaddr*
SockAddr(ADDRESS& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

enum class Fault {
   NONE,
   RAND,
   EVP_DIGEST,
   EVP_BAD_LENGTH,
   SSL_CTX_NEW,
   SSL_CTX_CTRL,
   SSL_VERIFY_PATHS,
   SSL_CHECK_KEY,
   SSL_NEW,
   SSL_BIO,
   PTHREAD_NAME,
   GETADDRINFO_ERROR,
   GETADDRINFO_EMPTY,
   GETADDRINFO_UNSUPPORTED,
   SEND,
   SETSOCKOPT,
   SETSOCKOPT_ENOPROTO,
   EPOLL_CREATE,
   EPOLL_CTL,
   EPOLL_WAIT_IO,
   EPOLL_WAIT_INTR,
   WS_QUEUE_EX,
   GETHOSTNAME,
   GETIFADDRS,
   GETIFADDRS_FAKE,
   INET_NTOP_IFADDRS,
   INET_NTOP_V4,
   INET_NTOP_V6,
#   if defined(COVERAGE_FAULT_ZLIB)
   DEFLATE_INIT,
   INFLATE_INIT,
   DEFLATE_CALL,
   INFLATE_NOOP,
#   endif
#   if defined(COVERAGE_FAULT_BROTLI)
   BROTLI_BOUND,
   BROTLI_ENCODE,
   BROTLI_CREATE,
#   endif
};

std::atomic<Fault>&
ActiveFault() noexcept {
   static std::shared_ptr<std::atomic<Fault>> const STATE =
     std::make_shared<std::atomic<Fault>>(Fault::NONE);
   return *STATE;
}

std::atomic<int>&
RemainingFaults() noexcept {
   static std::shared_ptr<std::atomic<int>> const STATE = std::make_shared<std::atomic<int>>(0);
   return *STATE;
}

bool
Consume(Fault fault) {
   if (ActiveFault().load() != fault) {
      return false;
   }
   if (RemainingFaults().fetch_sub(1) != 1) {
      return false;
   }
   ActiveFault() = Fault::NONE;
   return true;
}

class FaultGuard {
public:
   explicit FaultGuard(Fault fault, int occurrence = 1) {
      RemainingFaults() = occurrence;
      ActiveFault()     = fault;
   }

   ~FaultGuard() { ActiveFault() = Fault::NONE; }

   FaultGuard(FaultGuard const&)            = delete;
   FaultGuard& operator=(FaultGuard const&) = delete;
   FaultGuard(FaultGuard&&)                 = delete;
   FaultGuard& operator=(FaultGuard&&)      = delete;
};

/** @brief Synthetic resolver results returned by the wrapped `getaddrinfo`. */
struct FakeResolverResults {
   addrinfo         first_{};
   addrinfo         second_{};
   addrinfo         third_{};
   sockaddr_storage address_{};
};

FakeResolverResults&
Fakes() noexcept {
   static std::shared_ptr<FakeResolverResults> const RESULTS =
     std::make_shared<FakeResolverResults>();
   return *RESULTS;
}

/** @brief Synthetic interface list returned by the wrapped `getifaddrs`. */
struct FakeInterfaces {
   std::array<ifaddrs, FAKE_INTERFACE_COUNT> entries_{};
   sockaddr_storage                          storage_{};
   sockaddr_in                               ipv4_loopback_{};
   sockaddr_in                               ipv4_link_local_{};
   sockaddr_in                               ipv4_lan_{};
   sockaddr_in                               ipv4_second_{};
};

FakeInterfaces&
InterfaceFakes() noexcept {
   static std::shared_ptr<FakeInterfaces> const RESULTS = std::make_shared<FakeInterfaces>();
   return *RESULTS;
}

}  // namespace

#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
namespace {

constexpr char const* FAULT_CERT1 = R"PEM(-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUZhUmtsH2XeOx3Y8NDJP9Mp3iU7QwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxOTAxMDQzMloXDTM2MTIx
NjAxMDQzMlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAqGQoy4CJ8un3ySMZkfHfpEYiLjjx66WsOPR2j/nc4S+6
Wk/viDR16tfB80xun7eMS9DthBC3RRTj8Hnq0MAuBGI1Bgu1HJHyXbhfcSSl4c5F
rqpRQH7SqiY4Lqxgc4/l/hj7RHhyUyLn3KNZiEtsSUcxwIKmjMkeU3Z08BrFwa9b
r8zMTUZvlgE09+ex9KAO+U6gutdTkrw/7+BlwSpzC/I6CmkcNXAwP9uMQwMBm8fN
Y17FTl4B2FaDTyvMCtbci8/olgBnV2ZhIGTFXRAIrg/Q2u/KleG9Kd3ykzXltxCn
eUjKO3sSeO9HW4TmBIEi/bRsxOcth9TcK2ZDbfrbhwIDAQABo28wbTAdBgNVHQ4E
FgQUiyFVqanX9U8HfLV0Mq+qONN/7YYwHwYDVR0jBBgwFoAUiyFVqanX9U8HfLV0
Mq+qONN/7YYwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBADyiiVJMqq5XaBdbseLi4d1z+0CAgOPy
Vhp3O4pFYiTGNv0kI0nrVJR24ampSWTfWDgnbX9ykR8B8XqvtneGmT6voIrZB/3B
89xzeRzufT6QvfJym1iELTGFkCw0DtvXh+BDJQjxDgKZXXNc706r857jrCTa24ew
17/obOVsWf7g0gms6+KWDWxUkMards2zoAHoAuCF81pzoEVkOveUX1BLjQJtZw3G
icAq8sVpe2wgewoFI6h40oGBNWJLl/QGk5P5hPtEfpAg1D0WaBJcVJ6gIKqqRAQw
oEe5KxbM1LmPeKLD7qOFOdQg5lujGwoKH9wYjUhkzr8Ij7Vi+lsaXfk=
-----END CERTIFICATE-----)PEM";
constexpr char const* FAULT_KEY1  = R"PEM(-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCoZCjLgIny6ffJ
IxmR8d+kRiIuOPHrpaw49HaP+dzhL7paT++INHXq18HzTG6ft4xL0O2EELdFFOPw
eerQwC4EYjUGC7UckfJduF9xJKXhzkWuqlFAftKqJjgurGBzj+X+GPtEeHJTIufc
o1mIS2xJRzHAgqaMyR5TdnTwGsXBr1uvzMxNRm+WATT357H0oA75TqC611OSvD/v
4GXBKnML8joKaRw1cDA/24xDAwGbx81jXsVOXgHYVoNPK8wK1tyLz+iWAGdXZmEg
ZMVdEAiuD9Da78qV4b0p3fKTNeW3EKd5SMo7exJ470dbhOYEgSL9tGzE5y2H1Nwr
ZkNt+tuHAgMBAAECggEAG54FtM6ZkV3/Fh1sGawWNk6MV5FeV/wdgV/SvC1KJSKb
SSmYCvozprcJJ7qO4CIN3/ddpQ3KyQkykyOjt+X1BiIHOT0dUJi9K9LL0HYmwKCA
fDORzOaf7WkESN9bmEhu+5wkRagNdAYjCeQ+kGRyV5hWGBE1eJyZnS2t4x049tlj
/l/elBcmGYSJnn71GPVPJdFTCKQs0A18g+/hAIFsHrx161zKhmXVZ4N7rOdOvwPd
U6cHJZHv5nHNdulLkMnnv5i6VcfZ6yX/9MDzspC5K5fGCWyklPJW5lXPzG75ZjRL
Cn+mTac84u0OQSMPOZp5OtXRPrEZqnFZXol2qgOcoQKBgQDgCkKtue+9y9uaYtUP
g3HAAHBBhN3r/mC31zLs8KG4vuplQeBMcCZA/+XndHvFOJ/T7QmDljCBTH7pr9WR
OsSX/j0WVKM88Hw5XT3Ghv9pEW1W8+Zlje19ma+GSfmhQa1U3xr/TtAdV/qV2mX8
q7SB+n207yDNj1KkVxqeg2q4ZwKBgQDAaad8vPQ0nS01z4TAt0P0s57d3zb/Rzrm
fHBVnYsI9zDysK0o0adBYB2UsnK2t5Ln6JN448wN8LozJ8ei4WAT9C3NTRbpbbFQ
Gk1Ld8YzZwX4QqVERK2ZFpPDJ1xacAlSwAgqhRLV7JhNRtUX2KJDEeJR1lyzdg+j
PGqsXyFP4QKBgHZI1IV2Wr4hKFNthMHJC0BsutfMt4JGbngBdVClhyzMF2LYkfyp
ZXkB4jb+R+6Lg87XIiPIItnRMlxcymv/1BXPVB87FmgxK9T5hokPcz/cxJaY9PZ/
JXkfsA09dz+NNl9N36oVyUkEzzdY9GmfmhDZ2I6zheUhm2dK2bIA/lJXAoGBAKlZ
FEmMQN9B6zWuNKgtZIktwkiDGnOp7KRJp9EivOkiLxma+HyxsaSvhLmIKcC5Z3nn
UEyZKdKnKiq1+1ZXSGmngtxr2huPKP1YeOlQPMinBzEO70hbrfLMVTbxIK6UZxBG
5akOwJo6B34UNp8rUvz285uVsLde1LqWBUk63SXhAoGBAI9V/sHuoIF9k6Kx2VfF
4s2KHebOYZggV48tXCfEs87srCwtaU71DMuZSniAYCoWW9ONWRn44IPCqGDCyfbC
jCnNFMlyHIFpWj+wO32GGVvwgVo+dPJnTM/ghD9VhcwTfo14pYcloAnIb7G34Ruw
I7O/1e25vYoNET4T7zMJ1fAs
-----END PRIVATE KEY-----)PEM";

class FaultTempFiles {
public:
   FaultTempFiles() {
      dir_ =
        std::filesystem::temp_directory_path()
        / ("jspronet-fault-" + std::to_string(getpid()) + "-" + std::to_string(FaultFileCounter().fetch_add(1)));
      std::filesystem::create_directories(dir_);
      cert_ = dir_ / "cert.pem";
      key_  = dir_ / "key.pem";
      Write(cert_, FAULT_CERT1);
      Write(key_, FAULT_KEY1);
   }

   ~FaultTempFiles() {
      std::error_code error{};
      std::filesystem::remove_all(dir_, error);
   }

   FaultTempFiles(FaultTempFiles const&)            = delete;
   FaultTempFiles& operator=(FaultTempFiles const&) = delete;
   FaultTempFiles(FaultTempFiles&&)                 = delete;
   FaultTempFiles& operator=(FaultTempFiles&&)      = delete;

   std::filesystem::path dir_{};
   std::filesystem::path cert_{};
   std::filesystem::path key_{};

private:
   static std::atomic<int>& FaultFileCounter() noexcept {
      static std::shared_ptr<std::atomic<int>> const COUNTER =
        std::make_shared<std::atomic<int>>(0);
      return *COUNTER;
   }

   static void Write(std::filesystem::path const& path, char const* text) {
      std::ofstream file{path, std::ios::binary};
      REQUIRE(file.good());
      file << text << '\n';
   }
};

}  // namespace
#   endif
extern "C" {
int  __real_RAND_bytes(unsigned char*, int);
int  __real_EVP_Digest(void const*, size_t, unsigned char*, unsigned int*, void const*, void*);
int  __real_getaddrinfo(char const*, char const*, addrinfo const*, addrinfo**);
void __real_freeaddrinfo(addrinfo*);
int  __real_send(int, void const*, size_t, int);
int  __real_setsockopt(int, int, int, void const*, socklen_t);
int  __real_epoll_create1(int);
int  __real_epoll_ctl(int, int, int, void*);
int  __real_epoll_wait(int, void*, int, int);
int  __real_wslay_event_queue_msg_ex(void*, void const*, unsigned char);
int  __real_pthread_setname_np(pthread_t, char const*);
int         __real_gethostname(char*, size_t);
int         __real_getifaddrs(ifaddrs**);
void        __real_freeifaddrs(ifaddrs*);
char const* __real_inet_ntop(int, void const*, char*, socklen_t);
#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
void* __real_SSL_CTX_new(void const*);
long  __real_SSL_CTX_ctrl(void*, int, long, void*);
int   __real_SSL_CTX_set_default_verify_paths(void*);
int   __real_SSL_CTX_check_private_key(void const*);
void* __real_SSL_new(void*);
void* __real_jspronet_openssl_socket_bio(int);
#   endif
#   if defined(COVERAGE_FAULT_ZLIB)
int __real_deflateInit2_(void*, int, int, int, int, int, char const*, int);
int __real_inflateInit2_(void*, int, char const*, int);
int __real_deflate(void*, int);
int __real_inflate(void*, int);
#   endif
#   if defined(COVERAGE_FAULT_BROTLI)
size_t __real_BrotliEncoderMaxCompressedSize(size_t);
int    __real_BrotliEncoderCompress(int, int, int, size_t, void const*, size_t*, void*);
void*  __real_BrotliDecoderCreateInstance(void*, void*, void*);
#   endif

int
__wrap_RAND_bytes(unsigned char* buffer, int length) {
   return Consume(Fault::RAND) ? 0 : __real_RAND_bytes(buffer, length);
}

int
__wrap_EVP_Digest(
  void const*    data,
  size_t         count,
  unsigned char* md,
  unsigned int*  size,
  void const*    type,
  void*          impl
) {
   if (Consume(Fault::EVP_DIGEST)) {
      return 0;
   }
   int const result = __real_EVP_Digest(data, count, md, size, type, impl);
   if (Consume(Fault::EVP_BAD_LENGTH) && result == 1 && size != nullptr) {
      *size = 0;
   }
   return result;
}

int
__wrap_getaddrinfo(
  char const*     node,
  char const*     service,
  addrinfo const* hints,
  addrinfo**      result
) {
   if (Consume(Fault::GETADDRINFO_ERROR)) {
      if (result != nullptr) {
         *result = nullptr;
      }
      return EAI_FAIL;
   }
   if (Consume(Fault::GETADDRINFO_EMPTY)) {
      auto& fakes             = Fakes();
      fakes.first_            = addrinfo{};
      fakes.second_           = addrinfo{};
      fakes.address_          = sockaddr_storage{};
      auto* address           = SockAddr(fakes.address_);
      address->sa_family      = AF_INET;
      fakes.first_.ai_family  = AF_INET;
      fakes.first_.ai_addr    = address;
      fakes.first_.ai_addrlen = sizeof(sockaddr_storage) + 1;
      fakes.first_.ai_next    = &fakes.second_;
      fakes.second_.ai_family = AF_INET;
      fakes.second_.ai_addr   = nullptr;
      if (result != nullptr) {
         *result = &fakes.first_;
      }
      return 0;
   }
   if (Consume(Fault::GETADDRINFO_UNSUPPORTED)) {
      auto& fakes             = Fakes();
      fakes.third_            = addrinfo{};
      fakes.address_          = sockaddr_storage{};
      auto* address           = SockAddr(fakes.address_);
      address->sa_family      = AF_UNIX;
      fakes.third_.ai_family  = AF_UNIX;
      fakes.third_.ai_addr    = address;
      fakes.third_.ai_addrlen = sizeof(sockaddr);
      if (result != nullptr) {
         *result = &fakes.third_;
      }
      return 0;
   }
   return __real_getaddrinfo(node, service, hints, result);
}

void
__wrap_freeaddrinfo(addrinfo* value) {
   auto& fakes = Fakes();
   if (value == &fakes.first_ || value == &fakes.second_ || value == &fakes.third_) {
      return;
   }
   __real_freeaddrinfo(value);
}
int
__wrap_send(int socket, void const* data, size_t length, int flags) {
   if (Consume(Fault::SEND)) {
      errno = EIO;
      return -1;
   }
   return __real_send(socket, data, length, flags);
}

int
__wrap_setsockopt(int fd, int level, int name, void const* value, socklen_t length) {
   if (Consume(Fault::SETSOCKOPT)) {
      errno = EIO;
      return -1;
   }
   if (Consume(Fault::SETSOCKOPT_ENOPROTO)) {
      errno = ENOPROTOOPT;
      return -1;
   }
   return __real_setsockopt(fd, level, name, value, length);
}

int
__wrap_epoll_create1(int flags) {
   if (Consume(Fault::EPOLL_CREATE)) {
      errno = EIO;
      return -1;
   }
   return __real_epoll_create1(flags);
}

int
__wrap_epoll_ctl(int fd, int operation, int target, void* event) {
   if (Consume(Fault::EPOLL_CTL)) {
      errno = EIO;
      return -1;
   }
   return __real_epoll_ctl(fd, operation, target, event);
}

int
__wrap_epoll_wait(int fd, void* events, int max_events, int timeout) {
   if (Consume(Fault::EPOLL_WAIT_IO)) {
      errno = EIO;
      return -1;
   }
   if (Consume(Fault::EPOLL_WAIT_INTR)) {
      errno = EINTR;
      return -1;
   }
   return __real_epoll_wait(fd, events, max_events, timeout);
}

int
__wrap_wslay_event_queue_msg_ex(void* context, void const* message, unsigned char flags) {
   return Consume(Fault::WS_QUEUE_EX) ? WSL_FAULT_QUEUE_ERROR
                                      : __real_wslay_event_queue_msg_ex(context, message, flags);
}

int
__wrap_pthread_setname_np(pthread_t thread, char const* name) {
   return Consume(Fault::PTHREAD_NAME) ? EIO : __real_pthread_setname_np(thread, name);
}

int
__wrap_gethostname(char* name, size_t length) {
   if (Consume(Fault::GETHOSTNAME)) {
      return -1;
   }
   return __real_gethostname(name, length);
}

int
__wrap_getifaddrs(ifaddrs** interfaces) {
   if (Consume(Fault::GETIFADDRS)) {
      if (interfaces != nullptr) {
         *interfaces = nullptr;
      }
      errno = EIO;
      return -1;
   }
   auto const active = ActiveFault().load();
   if (active == Fault::GETIFADDRS_FAKE || active == Fault::INET_NTOP_IFADDRS) {
      if (interfaces != nullptr) {
         *interfaces = &InterfaceFakes().entries_.front();
      }
      return 0;
   }
   return __real_getifaddrs(interfaces);
}

void
__wrap_freeifaddrs(ifaddrs* interfaces) {
   auto const& fakes = InterfaceFakes();
   if (interfaces == &fakes.entries_.front()) {
      return;
   }
   __real_freeifaddrs(interfaces);
}

char const*
__wrap_inet_ntop(int family, void const* source, char* destination, socklen_t size) {
   if (
     (family == AF_INET) && (source == &InterfaceFakes().ipv4_lan_.sin_addr)
     && Consume(Fault::INET_NTOP_IFADDRS)
   ) {
      return nullptr;
   }
   if (family == AF_INET && Consume(Fault::INET_NTOP_V4)) {
      return nullptr;
   }
   if (family == AF_INET6 && Consume(Fault::INET_NTOP_V6)) {
      return nullptr;
   }
   return __real_inet_ntop(family, source, destination, size);
}

#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
void*
__wrap_SSL_CTX_new(void const* method) {
   return Consume(Fault::SSL_CTX_NEW) ? nullptr : __real_SSL_CTX_new(method);
}

long
__wrap_SSL_CTX_ctrl(void* context, int command, long value, void* argument) {
   return Consume(Fault::SSL_CTX_CTRL) ? 0 : __real_SSL_CTX_ctrl(context, command, value, argument);
}

int
__wrap_SSL_CTX_set_default_verify_paths(void* context) {
   return Consume(Fault::SSL_VERIFY_PATHS) ? 0 : __real_SSL_CTX_set_default_verify_paths(context);
}

int
__wrap_SSL_CTX_check_private_key(void const* context) {
   return Consume(Fault::SSL_CHECK_KEY) ? 0 : __real_SSL_CTX_check_private_key(context);
}

void*
__wrap_SSL_new(void* context) {
   return Consume(Fault::SSL_NEW) ? nullptr : __real_SSL_new(context);
}

void*
__wrap_jspronet_openssl_socket_bio(int socket) {
   return Consume(Fault::SSL_BIO) ? nullptr : __real_jspronet_openssl_socket_bio(socket);
}
#   endif

#   if defined(COVERAGE_FAULT_ZLIB)
int
__wrap_deflateInit2_(
  void*       stream,
  int         level,
  int         method,
  int         window_bits,
  int         mem_level,
  int         strategy,
  char const* version,
  int         stream_size
) {
   return Consume(Fault::DEFLATE_INIT)
            ? -4
            : __real_deflateInit2_(
                stream, level, method, window_bits, mem_level, strategy, version, stream_size
              );
}

int
__wrap_inflateInit2_(void* stream, int window_bits, char const* version, int stream_size) {
   return Consume(Fault::INFLATE_INIT)
            ? -4
            : __real_inflateInit2_(stream, window_bits, version, stream_size);
}

int
__wrap_deflate(void* stream, int flush) {
   return Consume(Fault::DEFLATE_CALL) ? -2 : __real_deflate(stream, flush);
}

int
__wrap_inflate(void* stream, int flush) {
   return Consume(Fault::INFLATE_NOOP) ? 0 : __real_inflate(stream, flush);
}
#   endif

#   if defined(COVERAGE_FAULT_BROTLI)
size_t
__wrap_BrotliEncoderMaxCompressedSize(size_t size) {
   return Consume(Fault::BROTLI_BOUND) ? 0 : __real_BrotliEncoderMaxCompressedSize(size);
}

int
__wrap_BrotliEncoderCompress(
  int         quality,
  int         window,
  int         mode,
  size_t      input_size,
  void const* input,
  size_t*     encoded_size,
  void*       encoded
) {
   return Consume(Fault::BROTLI_ENCODE)
            ? 0
            : __real_BrotliEncoderCompress(
                quality, window, mode, input_size, input, encoded_size, encoded
              );
}

void*
__wrap_BrotliDecoderCreateInstance(void* alloc, void* free, void* opaque) {
   return Consume(Fault::BROTLI_CREATE) ? nullptr
                                        : __real_BrotliDecoderCreateInstance(alloc, free, opaque);
}
#   endif
}

TEST_CASE("Cryptographic and library faults propagate as typed failures", "[coverage][fault]") {
   // RAND_bytes failure while generating a session identifier.
   {
      transport::SessionConfig config{};
      transport::SessionStore  store{config};
      auto                     response = transport::HttpResponse::Text(transport::Status::OK, "");
      FaultGuard               guard{Fault::RAND};
      REQUIRE_THROWS_WITH(store.Open("", response), "Session identifier generation failed");
   }

   // RAND_bytes failure while generating a WebSocket client key.
   {
      FaultGuard guard{Fault::RAND};
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::BuildClientRequest("example.com", "/"),
        "WebSocket key generation failed"
      );
   }

   // EVP_Digest failure while computing SHA-1.
   {
      FaultGuard guard{Fault::EVP_DIGEST};
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::ExpectedAccept("dGhlIHNhbXBsZSBub25jZQ=="), "SHA-1 failed"
      );
   }

   // A SHA-1 digest whose reported length is unexpected is rejected too.
   {
      FaultGuard guard{Fault::EVP_BAD_LENGTH};
      REQUIRE_THROWS_WITH(
        transport::WebSocketHandshake::ExpectedAccept("dGhlIHNhbXBsZSBub25jZQ=="), "SHA-1 failed"
      );
   }

   // RAND_bytes failure while masking a client frame.
   {
      transport::WebSocketProtocol client{transport::WebSocketProtocol::Role::CLIENT};
      FaultGuard                   guard{Fault::RAND};
      client.QueueText("hello");
      REQUIRE_THROWS_AS(client.TakeOutput(), std::runtime_error);
   }
}

#   if defined(JSPRONET_HAS_TLS) && JSPRONET_HAS_TLS
TEST_CASE("OpenSSL context failures are reported by both TLS engines", "[coverage][fault][tls]") {
   // Context creation.
   {
      FaultGuard guard{Fault::SSL_CTX_NEW};
      REQUIRE_THROWS_WITH(
        transport::MakeOpenSslClientTlsEngine({}),
        "Unable to create TLS client context: no OpenSSL error detail"
      );
   }
   {
      FaultGuard guard{Fault::SSL_CTX_NEW};
      REQUIRE_THROWS_WITH(
        transport::MakeOpenSslTlsEngine(
          transport::OpenSslServerConfig{.certificate_chain_file_ = "x", .private_key_file_ = "y"}
        ),
        "Unable to create TLS server context: no OpenSSL error detail"
      );
   }
   // TLS 1.2 minimum version.
   {
      FaultGuard guard{Fault::SSL_CTX_CTRL};
      REQUIRE_THROWS_AS(transport::MakeOpenSslClientTlsEngine({}), transport::TransportError);
   }
   {
      FaultGuard guard{Fault::SSL_CTX_CTRL};
      REQUIRE_THROWS_AS(
        transport::MakeOpenSslTlsEngine(
          transport::OpenSslServerConfig{.certificate_chain_file_ = "x", .private_key_file_ = "y"}
        ),
        transport::TransportError
      );
   }
   // System trust store.
   {
      FaultGuard guard{Fault::SSL_VERIFY_PATHS};
      REQUIRE_THROWS_WITH(
        transport::MakeOpenSslClientTlsEngine({}),
        "Unable to load the system CA trust store: no OpenSSL error detail"
      );
   }
   // Private key match check for client and server.
   {
      FaultTempFiles files;
      FaultGuard     guard{Fault::SSL_CHECK_KEY};
      REQUIRE_THROWS_WITH(
        transport::MakeOpenSslClientTlsEngine(
          transport::OpenSslClientConfig{
            .client_certificate_file_ = files.cert_.string(),
            .client_key_file_         = files.key_.string(),
          }
        ),
        "Client private key does not match the client certificate: no OpenSSL error detail"
      );
   }
   {
      FaultTempFiles files;
      FaultGuard     guard{Fault::SSL_CHECK_KEY};
      REQUIRE_THROWS_WITH(
        transport::MakeOpenSslTlsEngine(
          transport::OpenSslServerConfig{
            .certificate_chain_file_ = files.cert_.string(),
            .private_key_file_       = files.key_.string(),
          }
        ),
        "Private key does not match the certificate: no OpenSSL error detail"
      );
   }
}
#   endif

TEST_CASE(
  "Operating-system failures are reported by platform, poller and backend",
  "[coverage][fault]"
) {
   // pthread_setname_np failure is only logged; the readiness loop still starts and stops.
   {
      Pool<true, 2> pool{"fault setname"};
      {
         FaultGuard                 guard{Fault::PTHREAD_NAME};
         transport::SocketReadiness readiness{pool};
         auto const                 deadline = std::chrono::steady_clock::now() + 2s;
         while (ActiveFault().load() != Fault::NONE
                && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(1ms);
         }
         readiness.Stop();
      }
   }

   // Wake send error that is not a would-block.
   {
      transport::SocketPlatform platform;
      FaultGuard                guard{Fault::SEND};
      platform.Wake();
      REQUIRE(ActiveFault().load() == Fault::NONE);
   }

   // The IPv6-only option is the second setsockopt call of an IPv6 listener.
   {
      transport::SocketPlatform platform;
      FaultGuard                guard{Fault::SETSOCKOPT, 2};
      REQUIRE_THROWS_AS(transport::SocketPlatform::Listen(0, "::1"), std::system_error);
   }
   {
      transport::SocketPlatform platform;
      FaultGuard                guard{Fault::SETSOCKOPT, 2};
      REQUIRE_THROWS_AS(transport::SocketPlatform::Listen(0, "::"), std::system_error);
   }
   {
      FaultGuard guard{Fault::SETSOCKOPT_ENOPROTO, 2};
      auto const listener = transport::SocketPlatform::Listen(0, "::");
      REQUIRE(transport::SocketPlatform::Valid(listener));
      transport::SocketPlatform::Close(listener);
   }
   {
      FaultGuard guard{Fault::SETSOCKOPT_ENOPROTO, 2};
      REQUIRE_THROWS_AS(transport::SocketPlatform::Listen(0, "::1"), std::system_error);
   }

#   if defined(__linux__)
   // epoll_create1 failure.
   {
      FaultGuard guard{Fault::EPOLL_CREATE};
      REQUIRE_THROWS_AS(transport::MakeEpollBackend(), std::system_error);
   }
   // epoll_ctl failure while registering the wake socket is tolerated for this cycle.
   {
      FaultGuard guard{Fault::EPOLL_CTL};
      auto const backend = transport::MakeEpollBackend();
      REQUIRE(backend->Name() == "epoll");
   }
   // epoll_wait error and EINTR return the raw counts.
   {
      auto const backend = transport::MakeEpollBackend();
      std::array<transport::SocketPlatform::PollDescriptor, 1> descriptors{};
      descriptors.at(0).fd      = backend->WakeSocket();
      descriptors.at(0).events  = POLLIN;
      descriptors.at(0).revents = 0;
      {
         FaultGuard guard{Fault::EPOLL_WAIT_IO};
         REQUIRE(backend->Wait(descriptors, 0ms) < 0);
      }
      {
         FaultGuard guard{Fault::EPOLL_WAIT_INTR};
         REQUIRE(backend->Wait(descriptors, 0ms) == 0);
      }
   }
#   endif
}

#   if defined(COVERAGE_FAULT_ZLIB)
TEST_CASE("zlib and WebSocket deflate failures are reported", "[coverage][fault][deflate]") {
   transport::WebSocketDeflate const config{.enabled_ = true};
   {
      transport::WebSocketProtocol protocol{transport::WebSocketProtocol::Role::SERVER};
      FaultGuard                   guard{Fault::DEFLATE_INIT};
      REQUIRE_THROWS_WITH(
        protocol.EnableDeflate(config), "Unable to initialize WebSocket compression"
      );
   }
   {
      transport::WebSocketProtocol protocol{transport::WebSocketProtocol::Role::SERVER};
      FaultGuard                   guard{Fault::INFLATE_INIT};
      REQUIRE_THROWS_WITH(
        protocol.EnableDeflate(config), "Unable to initialize WebSocket decompression"
      );
   }
   {
      FaultGuard                   guard{Fault::WS_QUEUE_EX};
      transport::WebSocketProtocol protocol{transport::WebSocketProtocol::Role::SERVER};
      protocol.EnableDeflate(config);
      REQUIRE_THROWS_WITH(protocol.QueueText("hello"), "WebSocket queue failed: -500");
   }
   {
      FaultGuard                   guard{Fault::DEFLATE_CALL};
      transport::WebSocketProtocol protocol{transport::WebSocketProtocol::Role::SERVER};
      protocol.EnableDeflate(config);
      REQUIRE_THROWS_WITH(protocol.QueueText("hello"), "WebSocket compression failed");
   }
   {
      FaultGuard guard{Fault::DEFLATE_INIT};
      auto const encoded = transport::Compress(
        transport::Encoding::GZIP,
        std::string(COMPRESS_BODY_BYTES, 'a'),
        transport::CompressionPolicy::Default()
      );
      REQUIRE(encoded.empty());
   }
   {
      FaultGuard guard{Fault::DEFLATE_CALL};
      auto const encoded = transport::Compress(
        transport::Encoding::GZIP,
        std::string(COMPRESS_BODY_BYTES, 'a'),
        transport::CompressionPolicy::Default()
      );
      REQUIRE(encoded.empty());
   }
   {
      FaultGuard guard{Fault::INFLATE_INIT};
      REQUIRE_THROWS_WITH(
        transport::DecodeBody(transport::Encoding::GZIP, "x"), "Unable to initialize gzip decoder"
      );
   }
   {
      FaultGuard guard{Fault::DEFLATE_CALL};
      auto       response =
        transport::HttpResponse::Text(transport::Status::OK, std::string(COMPRESS_BODY_BYTES, 'a'));
      REQUIRE(
        transport::ApplyCompression(response, "gzip", transport::CompressionPolicy::Default())
        == transport::Encoding::NONE
      );
   }
   {
      auto const encoded = transport::Compress(
        transport::Encoding::GZIP,
        std::string(COMPRESS_BODY_BYTES, 'a'),
        transport::CompressionPolicy::Default()
      );
      REQUIRE_FALSE(encoded.empty());
      FaultGuard guard{Fault::INFLATE_NOOP};
      REQUIRE_THROWS_WITH(
        transport::DecodeBody(transport::Encoding::GZIP, encoded), "Invalid gzip response body"
      );
   }
}
#   endif

#   if defined(COVERAGE_FAULT_BROTLI)
TEST_CASE("Brotli failures are reported", "[coverage][fault][compression]") {
   auto const policy = transport::CompressionPolicy::Default();
   auto const body   = std::string(COMPRESS_BODY_BYTES, 'a');
   {
      FaultGuard guard{Fault::BROTLI_BOUND};
      REQUIRE(transport::Compress(transport::Encoding::BROTLI, body, policy).empty());
   }
   {
      FaultGuard guard{Fault::BROTLI_ENCODE};
      REQUIRE(transport::Compress(transport::Encoding::BROTLI, body, policy).empty());
   }
   {
      FaultGuard guard{Fault::BROTLI_CREATE};
      REQUIRE_THROWS_WITH(
        transport::DecodeBody(transport::Encoding::BROTLI, "x"),
        "Unable to initialize brotli decoder"
      );
   }
   {
      FaultGuard guard{Fault::BROTLI_ENCODE};
      auto       response = transport::HttpResponse::Text(transport::Status::OK, body);
      REQUIRE(transport::ApplyCompression(response, "br", policy) == transport::Encoding::NONE);
   }
}
#   endif

TEST_CASE("TcpConnector reports resolver failures and unusable addresses", "[coverage][fault]") {
   Pool<true, 2>              pool{"fault connector"};
   transport::SocketReadiness readiness{pool};

   auto expect_dns = [&](Fault fault, std::string_view expected) {
      FaultGuard guard{fault};
      auto       dial =
        transport::TcpConnector::Connect(readiness, "fault.invalid", HTTP_PORT, CONNECT_TIMEOUT);
      auto const deadline = std::chrono::steady_clock::now() + WAIT_BUDGET;
      while (!dial.Done() && std::chrono::steady_clock::now() < deadline) {
         std::this_thread::sleep_for(1ms);
      }
      REQUIRE(dial.Done());
      REQUIRE(dial.Rejected());
      try {
         std::rethrow_exception(dial.Exception());
      } catch (transport::TransportError const& error) {
         REQUIRE(error.Code() == transport::ErrorCode::DNS);
         REQUIRE(std::string{error.what()}.find(expected) != std::string::npos);
      }
   };

   expect_dns(Fault::GETADDRINFO_ERROR, "getaddrinfo failed");
   expect_dns(Fault::GETADDRINFO_EMPTY, "No usable address for host");
   expect_dns(Fault::GETADDRINFO_UNSUPPORTED, "No usable address for host");
}

TEST_CASE("Security token generation reports OS randomness failure", "[coverage][fault]") {
   FaultGuard guard{Fault::RAND};
   REQUIRE_THROWS_WITH(transport::RandomTokenHex(16), "RAND_bytes failed to produce random bytes");
}

TEST_CASE(
  "Local host discovery tolerates OS failures and filters interfaces",
  "[coverage][fault]"
) {
   // gethostname failure leaves the discovered host list empty.
   {
      FaultGuard guard{Fault::GETHOSTNAME};
      REQUIRE(transport::LocalHostNames().empty());
   }

   // getifaddrs failure leaves the discovered address list empty.
   {
      FaultGuard guard{Fault::GETIFADDRS};
      REQUIRE(transport::LocalHostAddresses().empty());
   }

   // Synthetic interface list. Entries with a null address, a non-AF_INET family, loopback flags
   // or no IFF_UP flag are skipped, as are link-local addresses and addresses whose formatting
   // fails. Usable LAN addresses are retained in sorted order.
   {
      auto& fakes = InterfaceFakes();
      fakes       = FakeInterfaces{};

      fakes.storage_.ss_family = AF_UNIX;
      auto set_address         = [](sockaddr_in& address, char const* text) {
         address.sin_family = AF_INET;
         REQUIRE(::inet_pton(AF_INET, text, &address.sin_addr) == 1);
      };
      set_address(fakes.ipv4_loopback_, "127.0.0.1");
      set_address(fakes.ipv4_link_local_, "169.254.10.20");
      set_address(fakes.ipv4_lan_, "192.168.1.42");
      set_address(fakes.ipv4_second_, "10.0.0.5");

      std::size_t next_index = 0;
      ifaddrs*    previous   = nullptr;
      auto        append     = [&](sockaddr* address, unsigned flags) {
         auto& entry = fakes.entries_.at(next_index);
         ++next_index;
         entry.ifa_addr  = address;
         entry.ifa_flags = flags;
         entry.ifa_next  = nullptr;
         if (previous != nullptr) {
            previous->ifa_next = &entry;
         }
         previous = &entry;
      };

      append(nullptr, 0);
      append(SockAddr(fakes.storage_), 0);
      append(SockAddr(fakes.ipv4_loopback_), IFF_UP | IFF_LOOPBACK);
      append(SockAddr(fakes.ipv4_lan_), IFF_LOOPBACK);
      append(SockAddr(fakes.ipv4_link_local_), IFF_UP);
      append(SockAddr(fakes.ipv4_lan_), IFF_UP);
      append(SockAddr(fakes.ipv4_second_), IFF_UP);

      FaultGuard guard{Fault::GETIFADDRS_FAKE};
      REQUIRE(
        transport::LocalHostAddresses() == std::vector<std::string>{"10.0.0.5", "192.168.1.42"}
      );
   }

   // inet_ntop failure while formatting an interface address leaves that address out.
   {
      auto& fakes                   = InterfaceFakes();
      fakes                         = FakeInterfaces{};
      fakes.ipv4_lan_.sin_family    = AF_INET;
      fakes.ipv4_second_.sin_family = AF_INET;
      REQUIRE(::inet_pton(AF_INET, "192.168.1.42", &fakes.ipv4_lan_.sin_addr) == 1);
      REQUIRE(::inet_pton(AF_INET, "10.0.0.5", &fakes.ipv4_second_.sin_addr) == 1);

      auto* first       = &fakes.entries_.front();
      first->ifa_addr   = SockAddr(fakes.ipv4_lan_);
      first->ifa_flags  = IFF_UP;
      auto* second      = &fakes.entries_.at(1);
      second->ifa_addr  = SockAddr(fakes.ipv4_second_);
      second->ifa_flags = IFF_UP;
      first->ifa_next   = second;
      second->ifa_next  = nullptr;

      FaultGuard guard{Fault::INET_NTOP_IFADDRS};
      REQUIRE(transport::LocalHostAddresses() == std::vector<std::string>{"10.0.0.5"});
   }

   // inet_ntop failures in address normalization.
   {
      FaultGuard guard{Fault::INET_NTOP_V4};
      REQUIRE(transport::detail::NormalizeAddress("192.0.2.10").empty());
   }
   {
      FaultGuard guard{Fault::INET_NTOP_V6};
      REQUIRE(transport::detail::NormalizeAddress("2001:db8::1").empty());
   }
   {
      FaultGuard guard{Fault::INET_NTOP_V4};
      REQUIRE(transport::detail::NormalizeClientAddress("::ffff:192.0.2.10") == "::/64");
   }
   {
      FaultGuard guard{Fault::INET_NTOP_V6};
      REQUIRE(transport::detail::NormalizeClientAddress("2001:db8::1") == "2001:db8::1");
   }
}
#else

TEST_CASE("Coverage fault injection needs the GNU linker", "[coverage][fault]") {
   SUCCEED("fault injection only runs on Linux");
}

#endif
