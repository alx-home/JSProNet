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

#include <jspronet/core/Observability.h>
#include <jspronet/core/SocketPlatform.h>
#include <algorithm>
#include <bit>
#include <array>
#include <climits>

#ifdef _WIN32
#   include <ws2tcpip.h>
/** @brief Buffer descriptor for a gathered send and a scatter receive. */
using socket_iovec = WSABUF;
#else
#   include <arpa/inet.h>
#   include <fcntl.h>
#   include <sys/socket.h>
#   include <sys/uio.h>
#   include <unistd.h>
/** @brief Buffer descriptor for a gathered send and a scatter receive. */
using socket_iovec = iovec;
#endif

#include <stdexcept>
#include <system_error>
#include <cstdint>

namespace transport {

constexpr std::size_t WAKE_DRAIN_BYTES        = 256;
constexpr int         WAKE_DRAIN_ATTEMPTS     = 256;
constexpr int         DEFAULT_POLL_TIMEOUT_MS = 1000;

/** @brief View an address storage object as a concrete socket layout without reinterpret_cast. */
template <typename T, typename U>
[[nodiscard]] T*
AddressAs(U* address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(address);
   return std::bit_cast<T*>(raw);
}

#ifndef _WIN32
/** @brief `fcntl` reached through a function pointer so the variadic C API is not called directly.
 */
using FcntlFunction = int (*)(int, int, ...);

/** @brief Function pointer to `fcntl`. */
constexpr FcntlFunction FCNTL = &::fcntl;
#endif

/** @brief View a const socket option value through the `char const*` the C API expects. */
template <typename T>
[[nodiscard]] char const*
OptionBytes(T const* value) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(value);
   return std::bit_cast<char const*>(raw);
}

/** @brief Mutable byte pointer for a buffer the caller owns but `socket_iovec` cannot declare
 * const. */
[[nodiscard]] char*
MutableBytes(std::span<char const> data) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(data.data());
   return std::bit_cast<char*>(raw);
}

SocketPlatform::Runtime::Runtime() {
#ifdef _WIN32
   WSADATA   data{};
   int const error = WSAStartup(MAKEWORD(2, 2), &data);

   if (error != 0) {
      throw std::system_error(error, std::system_category(), "WSAStartup");
   }
#endif
}

SocketPlatform::Runtime::~Runtime() {
#ifdef _WIN32
   WSACleanup();
#endif
}

SocketPlatform::Socket::~Socket() {
   if (Valid(socket_)) {
      Close(socket_);
   }
}

SocketPlatform::Socket&
SocketPlatform::Socket::operator=(Socket&& other) noexcept {
   if (this != &other) {
      if (Valid(socket_)) {
         Close(socket_);
      }

      socket_ = other.Release();
   }

   return *this;
}

void
SocketPlatform::Close(NativeSocket socket) {
#ifdef _WIN32
   closesocket(socket);
#else
   close(socket);
#endif
}

int
SocketPlatform::Receive(NativeSocket socket, std::span<char> data) {
   auto const length = static_cast<int>(std::min(data.size(), std::size_t{INT_MAX}));
   return static_cast<int>(recv(socket, data.data(), length, 0));
}

int
SocketPlatform::Send(NativeSocket socket, std::span<char const> data) {
   auto const length = static_cast<int>(std::min(data.size(), std::size_t{INT_MAX}));
#ifdef _WIN32
   return send(socket, data.data(), length, 0);
#else
   return static_cast<int>(send(socket, data.data(), length, MSG_NOSIGNAL));
#endif
}

int
SocketPlatform::SendVectored(NativeSocket socket, std::span<std::span<char const> const> parts) {
   std::array<socket_iovec, MAX_VECTORED_PARTS> vectors{};
   std::size_t                                  count = 0;
   std::size_t                                  total = 0;
   for (auto const& part : parts) {
      if (part.empty()) {
         continue;
      }

      auto const length = static_cast<int>(std::min(part.size(), std::size_t{INT_MAX}));
#ifdef _WIN32
      // `WSABUF::len` is unsigned, and the send below takes an int count of buffers.
      vectors.at(count).buf = MutableBytes(part);
      vectors.at(count).len = static_cast<unsigned long>(length);
#else
      vectors.at(count).iov_base = MutableBytes(part);
      vectors.at(count).iov_len  = static_cast<std::size_t>(length);
#endif

      total += static_cast<std::size_t>(length);
      ++count;
      if (count == MAX_VECTORED_PARTS) {
         break;
      }
   }

   if (count == 0 || total == 0) {
      return 0;
   }

#ifdef _WIN32
   DWORD sent{};
   if (
     WSASend(socket, vectors.data(), static_cast<DWORD>(count), &sent, 0, nullptr, nullptr)
     == SOCKET_ERROR
   ) {
      return -1;
   }
   return static_cast<int>(sent);
#else
   // `sendmsg` with `MSG_NOSIGNAL` matches `send`'s guarantee: a peer that has gone away returns
   // an error instead of raising SIGPIPE, which would terminate a process that did not ignore it.
   msghdr message{};
   message.msg_iov    = vectors.data();
   message.msg_iovlen = static_cast<decltype(message.msg_iovlen)>(count);

#   ifdef MSG_NOSIGNAL
   auto const sent = ::sendmsg(socket, &message, MSG_NOSIGNAL);
#   else
   auto const sent = ::sendmsg(socket, &message, 0);
#   endif
   return static_cast<int>(sent);
#endif
}

int
SocketPlatform::LastError() {
#ifdef _WIN32
   return WSAGetLastError();
#else
   return errno;
#endif
}

bool
SocketPlatform::Interrupted(int error) {
#ifdef _WIN32
   return error == WSAEINTR;
#else
   return error == EINTR;
#endif
}

bool
SocketPlatform::Valid(NativeSocket socket) {
#ifdef _WIN32
   return socket != INVALID;
#else
   return socket >= 0;
#endif
}

bool
SocketPlatform::WouldBlock(int error) {
#ifdef _WIN32
   return error == WSAEWOULDBLOCK;
#else
   return error == EAGAIN || error == EWOULDBLOCK;
#endif
}

void
SocketPlatform::Nonblocking(NativeSocket socket) {
#ifdef _WIN32
   u_long enabled = 1;
   if (ioctlsocket(socket, FIONBIO, &enabled) != 0) {
      throw std::system_error(LastError(), std::system_category(), "ioctlsocket");
   }
#else
   int const flags = FCNTL(socket, F_GETFL);
   if (flags == -1 || FCNTL(socket, F_SETFL, flags | O_NONBLOCK) == -1) {
      throw std::system_error(LastError(), std::system_category(), "fcntl");
   }
#endif
}

NativeSocket
SocketPlatform::Listen(std::uint16_t port) {
   return Listen(port, "0.0.0.0");
}

namespace {

/** @brief Listen address literal resolved to a socket address and its socket parameters. */
struct ListenEndpoint {
   /** @brief Address family to create the listener socket with. */
   int family_{AF_INET};
   /** @brief Length of the resolved address, as `bind` expects it. */
   int length_{0};
   /** @brief Resolved address with the requested port already set. */
   sockaddr_storage address_{};
   /** @brief Whether the address is the IPv6 wildcard, which accepts IPv4-mapped peers too. */
   bool wildcard_v6_{false};
};

/**
 * @brief Resolve an IPv4 or IPv6 literal for a listener.
 *
 * @param port Port to listen on, in host byte order.
 * @param address IPv4 dotted quad or IPv6 literal.
 *
 * @return The resolved endpoint.
 *
 * @throws std::invalid_argument if @p address is not an IP literal.
 */
ListenEndpoint
ResolveListenEndpoint(std::uint16_t port, std::string_view address) {
   auto const     text = std::string{address};
   ListenEndpoint endpoint{};

   in_addr ipv4{};
   if (inet_pton(AF_INET, text.c_str(), &ipv4) == 1) {
      auto* const entry = AddressAs<sockaddr_in>(&endpoint.address_);
      entry->sin_family = AF_INET;
      entry->sin_addr   = ipv4;
      entry->sin_port   = htons(port);

      endpoint.family_ = AF_INET;
      endpoint.length_ = static_cast<int>(sizeof(sockaddr_in));
      return endpoint;
   }

   in6_addr ipv6{};
   if (inet_pton(AF_INET6, text.c_str(), &ipv6) == 1) {
      auto* const entry  = AddressAs<sockaddr_in6>(&endpoint.address_);
      entry->sin6_family = AF_INET6;
      entry->sin6_addr   = ipv6;
      entry->sin6_port   = htons(port);

      endpoint.family_      = AF_INET6;
      endpoint.length_      = static_cast<int>(sizeof(sockaddr_in6));
      endpoint.wildcard_v6_ = IN6_IS_ADDR_UNSPECIFIED(&ipv6) != 0;
      return endpoint;
   }

   throw std::invalid_argument("Invalid listen address '" + text + "'");
}

/**
 * @brief Make an IPv6 listener dual-stack for the wildcard, single-stack for a specific address.
 *
 * @param socket Listener socket.
 * @param wildcard_v6 Whether the listener bound the IPv6 wildcard address.
 *
 * @throws std::system_error if the option fails for a reason other than the wildcard lacking
 *         `IPV6_V6ONLY` support.
 */
void
ConfigureIpv6Only(NativeSocket socket, bool wildcard_v6) {
#ifdef _WIN32
   DWORD const v6_only = wildcard_v6 ? 0u : 1u;
   auto const  result =
     setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, OptionBytes(&v6_only), sizeof(v6_only));
   int const error       = SocketPlatform::LastError();
   int const unsupported = WSAENOPROTOOPT;
#else
   int const  v6_only = wildcard_v6 ? 0 : 1;
   auto const result  = setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, &v6_only, sizeof(v6_only));
   int const  error   = SocketPlatform::LastError();
   int const  unsupported = ENOPROTOOPT;
#endif

   if (result != 0 && (!wildcard_v6 || error != unsupported)) {
      throw std::system_error(error, std::system_category(), "TCP listener IPv6-only option");
   }
}

}  // namespace

NativeSocket
SocketPlatform::Listen(std::uint16_t port, std::string_view address) {
   auto endpoint = ResolveListenEndpoint(port, address);

   Socket listener{static_cast<NativeSocket>(socket(endpoint.family_, SOCK_STREAM, IPPROTO_TCP))};
   if (!Valid(listener.Get())) {
      throw std::system_error(LastError(), std::system_category(), "TCP listener socket");
   }

#ifndef _WIN32
   // POSIX refuses to rebind a port while its previous connections linger in TIME_WAIT.
   // Windows allows it by default, and its SO_REUSEADDR would let other sockets take the port.
   int const reuse = 1;
   if (setsockopt(listener.Get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0) {
      throw std::system_error(LastError(), std::system_category(), "TCP listener reuse address");
   }
#endif

   if (endpoint.family_ == AF_INET6) {
      ConfigureIpv6Only(listener.Get(), endpoint.wildcard_v6_);
   }

   if (bind(listener.Get(), AddressAs<sockaddr>(&endpoint.address_), endpoint.length_) != 0) {
      throw std::system_error(LastError(), std::system_category(), "TCP listener bind");
   }

   if (listen(listener.Get(), SOMAXCONN) != 0) {
      throw std::system_error(LastError(), std::system_category(), "TCP listener listen");
   }

   Nonblocking(listener.Get());
   return listener.Release();
}

NativeSocket
SocketPlatform::Accept(NativeSocket listener) {
   for (;;) {
      auto const client{static_cast<NativeSocket>(accept(listener, nullptr, nullptr))};
      if (Valid(client)) {
         return client;
      }

      int const error = LastError();
      if (Interrupted(error)) {
         continue;
      }

#ifdef _WIN32
      if (error == WSAECONNABORTED || error == WSAECONNRESET) {
         continue;
      }
#else
      if (error == ECONNABORTED || error == ECONNRESET) {
         continue;
      }
#endif

      if (WouldBlock(error)) {
         return INVALID;
      }

      throw std::system_error(error, std::system_category(), "TCP accept");
   }
}

SocketPlatform::SocketPlatform() {
   wake_read_.socket_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

   if (wake_read_.socket_ == INVALID) {
      throw std::system_error(LastError(), std::system_category(), "wake socket");
   }

   sockaddr_in address{};
   address.sin_family      = AF_INET;
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
   if (bind(wake_read_.socket_, AddressAs<sockaddr>(&address), sizeof(address)) != 0) {
      throw std::system_error(LastError(), std::system_category(), "wake bind");
   }

#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif

   if (getsockname(wake_read_.socket_, AddressAs<sockaddr>(&address), &length) != 0) {
      throw std::system_error(LastError(), std::system_category(), "wake address");
   }

   wake_write_.socket_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
   if (wake_write_.socket_ == INVALID) {
      throw std::system_error(LastError(), std::system_category(), "wake socket");
   }

   if (connect(wake_write_.socket_, AddressAs<sockaddr>(&address), sizeof(address)) != 0) {
      throw std::system_error(LastError(), std::system_category(), "wake connect");
   }

   Nonblocking(wake_read_.socket_);
   Nonblocking(wake_write_.socket_);
}

int
SocketPlatform::Poll(std::span<PollDescriptor> descriptors) const {
   return Poll(descriptors, std::chrono::milliseconds{DEFAULT_POLL_TIMEOUT_MS});
}

int
SocketPlatform::Poll(
  std::span<PollDescriptor> descriptors,
  std::chrono::milliseconds timeout
) const {
#ifdef _WIN32
   return WSAPoll(
     descriptors.data(), static_cast<ULONG>(descriptors.size()), static_cast<INT>(timeout.count())
   );
#else
   return poll(descriptors.data(), descriptors.size(), static_cast<int>(timeout.count()));
#endif
}

void
SocketPlatform::Wake() const {
   char byte = 0;

   if (send(wake_write_.socket_, &byte, 1, 0) < 0) {
      auto const error = LastError();
      if (!WouldBlock(error)) {
         ReportDiagnostic(
           LogLevel::WARNING, "Socket readiness wake failed: " + std::to_string(error)
         );
      }
   }
}

void
SocketPlatform::DrainWake() const {
   std::array<char, WAKE_DRAIN_BYTES> buffer{};

   for (int i = 0; i < WAKE_DRAIN_ATTEMPTS; ++i) {
      if (recv(wake_read_.socket_, buffer.data(), static_cast<int>(buffer.size()), 0) >= 0) {
         continue;
      }

      int const error = LastError();
      if (Interrupted(error)) {
         continue;
      }

      if (!WouldBlock(error)) {
         throw std::system_error(error, std::system_category(), "socket readiness wake receive");
      }

      break;
   }
}

}  // namespace transport
