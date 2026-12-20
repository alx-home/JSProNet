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

#include <jspronet/client/TcpConnector.h>

#include <jspronet/core/Error.h>
#include <jspronet/core/SocketPlatform.h>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <netdb.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#   include <sys/types.h>
#endif

#include <cerrno>
#include <bit>
#include <cstdint>
#include <cstring>
#include <exception>
#include <memory>
#include <optional>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace transport {
namespace {

/** @brief View an address storage object as a concrete socket address layout without
 * reinterpret_cast. */
template <typename T, typename U>
[[nodiscard]] T*
AddressAs(U* address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(address);
   return std::bit_cast<T*>(raw);
}

struct Endpoint {
   sockaddr_storage address_{};
   int              length_{};
};

using Endpoints = std::vector<Endpoint>;

Endpoints
ReadEndpoints(addrinfo* result, std::uint16_t port) {
   Endpoints endpoints{};
   for (auto* current = result; current != nullptr; current = current->ai_next) {
      if (current->ai_addr == nullptr || current->ai_addrlen > sizeof(sockaddr_storage)) {
         continue;
      }

      Endpoint endpoint{};
      std::memcpy(&endpoint.address_, current->ai_addr, current->ai_addrlen);
      endpoint.length_ = static_cast<int>(current->ai_addrlen);
      if (current->ai_family == AF_INET) {
         AddressAs<sockaddr_in>(&endpoint.address_)->sin_port = htons(port);
      } else if (current->ai_family == AF_INET6) {
         AddressAs<sockaddr_in6>(&endpoint.address_)->sin6_port = htons(port);
      } else {
         continue;
      }
      endpoints.push_back(endpoint);
   }
   return endpoints;
}

Endpoints
ResolveBlocking(std::string const& host, std::string const& service, std::uint16_t port) {
   addrinfo hints{};
   hints.ai_family   = AF_UNSPEC;
   hints.ai_socktype = SOCK_STREAM;
   hints.ai_protocol = IPPROTO_TCP;

   addrinfo* result = nullptr;
   int const status = getaddrinfo(host.c_str(), service.c_str(), &hints, &result);
   if (status != 0 || result == nullptr) {
#ifdef _WIN32
      auto const message = "getaddrinfo failed: " + std::to_string(status);
#else
      auto const message = std::string{"getaddrinfo failed: "} + gai_strerror(status);
#endif

      throw TransportError{ErrorCode::DNS, message};
   }

   auto endpoints = ReadEndpoints(result, port);
   freeaddrinfo(result);

   if (endpoints.empty()) {
      throw TransportError{ErrorCode::DNS, "No usable address for host"};
   }
   return endpoints;
}

Promise<Endpoints>
ResolveAsync(std::string host, std::uint16_t port) {
   auto [promise, resolve, reject] = Promise<Endpoints>::Create();
   auto host_value                 = std::make_shared<std::string>(std::move(host));
   auto port_value                 = std::make_shared<std::string>(std::to_string(port));

   try {
      std::thread{[host_value, port_value, port, resolve, reject] {
         try {
            (*resolve)(ResolveBlocking(*host_value, *port_value, port));
         } catch (...) {
            (*reject)(std::current_exception());
         }
      }}.detach();
   } catch (...) {
      (*reject)(std::current_exception());
   }

   return std::move(promise);
}

bool
ConnectInProgress(int error) noexcept {
#ifdef _WIN32
   return error == WSAEWOULDBLOCK || error == WSAEINPROGRESS;
#else
   return error == EINPROGRESS;
#endif
}

int
SocketError(NativeSocket socket) noexcept {
   int error = 0;
#ifdef _WIN32
   int length = sizeof(error);
   if (getsockopt(socket, SOL_SOCKET, SO_ERROR, AddressAs<char>(&error), &length) != 0) {
      return SocketPlatform::LastError();
   }
#else
   socklen_t length = sizeof(error);
   if (getsockopt(socket, SOL_SOCKET, SO_ERROR, &error, &length) != 0) {
      return errno;
   }
#endif
   return error;
}

/** @brief Outcome of waiting for one non-blocking connect attempt to finish. */
enum class ConnectWait {
   READY,
   FAILED,
};

Promise<ConnectWait>
WaitForConnectImpl(
  SocketReadiness& readiness,
  NativeSocket     handle,
  Duration         timeout,
  int&             last_error
) {
   try {
      auto const deadline = timeout > Duration::zero()
                              ? readiness.Now() + timeout
                              : std::chrono::steady_clock::time_point::max();
      co_await readiness.Wait(handle, SocketReadiness::Event::WRITE, deadline);
   } catch (TransportError const& failure) {
      last_error = SocketPlatform::LastError();
      // The wait is over, but the poller's current snapshot may still list the descriptor and
      // touch it from its thread. Retire that snapshot before the socket is closed - the same
      // contract `PlainTransport` honours before closing its descriptor.
      readiness.Cancel(handle);

      if (failure.Code() == ErrorCode::TIMEOUT) {
         throw TransportError{ErrorCode::TIMEOUT, "TCP connect exceeded its deadline"};
      }

      co_return ConnectWait::FAILED;
   } catch (...) {
      readiness.Cancel(handle);
      throw;
   }

   // The connect wait is finished: detach the descriptor from the poller so the socket can be
   // closed on a failure path, or handed to its new owner on success, without a concurrent poll
   // touching it.
   readiness.Cancel(handle);
   co_return ConnectWait::READY;
}

Promise<ConnectWait>
WaitForConnect(SocketReadiness& readiness, NativeSocket handle, Duration timeout, int& last_error) {
   return Promise<ConnectWait>{[&readiness, handle, timeout, &last_error]() {
      return WaitForConnectImpl(readiness, handle, timeout, last_error);
   }};
}

Promise<std::optional<NativeSocket>>
ConnectEndpointImpl(
  SocketReadiness& readiness,
  Endpoint const&  endpoint,
  Duration         timeout,
  int&             last_error
) {
   auto const             family = AddressAs<sockaddr const>(&endpoint.address_)->sa_family;
   SocketPlatform::Socket socket{
     static_cast<NativeSocket>(::socket(family, SOCK_STREAM, IPPROTO_TCP))
   };
   if (socket.Get() == SocketPlatform::INVALID) {
      last_error = SocketPlatform::LastError();
      co_return std::nullopt;
   }

   try {
      SocketPlatform::Nonblocking(socket.Get());
   } catch (...) {
      last_error = SocketPlatform::LastError();
      co_return std::nullopt;
   }

   auto const native = socket.Get();
   if (native == SocketPlatform::INVALID) {
      last_error = SocketPlatform::LastError();
      co_return std::nullopt;
   }

   auto const status =
     ::connect(native, AddressAs<sockaddr const>(&endpoint.address_), endpoint.length_);
   if (status == 0) {
      co_return std::optional<NativeSocket>{socket.Release()};
   }

   int const error = SocketPlatform::LastError();
   if (!ConnectInProgress(error)) {
      last_error = error;
      co_return std::nullopt;
   }

   if (
     co_await WaitForConnect(readiness, socket.Get(), timeout, last_error) == ConnectWait::FAILED
   ) {
      co_return std::nullopt;
   }

   last_error = SocketError(socket.Get());
   if (last_error != 0) {
      co_return std::nullopt;
   }

   co_return std::optional<NativeSocket>{socket.Release()};
}

Promise<std::optional<NativeSocket>>
ConnectEndpoint(
  SocketReadiness& readiness,
  Endpoint const&  endpoint,
  Duration         timeout,
  int&             last_error
) {
   return Promise<std::optional<NativeSocket>>{[&readiness, &endpoint, timeout, &last_error]() {
      return ConnectEndpointImpl(readiness, endpoint, timeout, last_error);
   }};
}

}  // namespace

Promise<NativeSocket>
TcpConnector::Connect(
  SocketReadiness& readiness,
  std::string      host,
  std::uint16_t    port,
  Duration         timeout
) {
   return Promise<NativeSocket>{[&readiness, host = std::move(host), port, timeout]() mutable {
      return ConnectImpl(&readiness, std::move(host), port, timeout);
   }};
}

Promise<NativeSocket>
TcpConnector::ConnectImpl(
  SocketReadiness* readiness,
  std::string      host,
  std::uint16_t    port,
  Duration         timeout
) {
   auto endpoints = co_await ResolveAsync(std::move(host), port);

   int last_error = 0;
   for (auto const& endpoint : endpoints) {
      auto connected = co_await ConnectEndpoint(*readiness, endpoint, timeout, last_error);
      if (connected) {
         co_return *connected;
      }
   }

   throw TransportError{
     ErrorCode::CONNECT, "Unable to connect to host (error " + std::to_string(last_error) + ")"
   };
}

}  // namespace transport
