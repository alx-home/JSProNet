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
#include <cstring>
#include <exception>
#include <memory>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace transport {
namespace {

struct Endpoint {
   sockaddr_storage address_{};
   int              length_{};
};

using Endpoints = std::vector<Endpoint>;

WPromise<Endpoints>
ResolveAsync(std::string host, std::uint16_t port) {
   auto [promise, resolve, reject] = Promise<Endpoints>::Create();
   auto host_value                 = std::make_shared<std::string>(std::move(host));
   auto port_value                 = std::make_shared<std::string>(std::to_string(port));

   try {
      std::thread{[host_value, port_value, port, resolve, reject] {
         try {
            addrinfo hints{};
            hints.ai_family   = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_protocol = IPPROTO_TCP;

            addrinfo* result = nullptr;
            int const status =
              getaddrinfo(host_value->c_str(), port_value->c_str(), &hints, &result);
            if (status != 0 || result == nullptr) {
#ifdef _WIN32
               auto const message = "getaddrinfo failed: " + std::to_string(status);
#else
               auto const message = std::string{"getaddrinfo failed: "} + gai_strerror(status);
#endif
               throw TransportError{ErrorCode::DNS, message};
            }

            Endpoints endpoints{};
            for (auto* current = result; current != nullptr; current = current->ai_next) {
               if (current->ai_addr == nullptr || current->ai_addrlen > sizeof(sockaddr_storage)) {
                  continue;
               }

               Endpoint endpoint{};
               std::memcpy(&endpoint.address_, current->ai_addr, current->ai_addrlen);
               endpoint.length_ = static_cast<int>(current->ai_addrlen);
               if (current->ai_family == AF_INET) {
                  reinterpret_cast<sockaddr_in*>(&endpoint.address_)->sin_port = htons(port);
               } else if (current->ai_family == AF_INET6) {
                  reinterpret_cast<sockaddr_in6*>(&endpoint.address_)->sin6_port = htons(port);
               } else {
                  continue;
               }
               endpoints.push_back(endpoint);
            }
            freeaddrinfo(result);

            if (endpoints.empty()) {
               throw TransportError{ErrorCode::DNS, "No usable address for host"};
            }

            (*resolve)(std::move(endpoints));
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
   if (getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) != 0) {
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

}  // namespace

WPromise<NativeSocket>
TcpConnector::Connect(
  SocketReadiness& readiness,
  std::string      host,
  std::uint16_t    port,
  Duration         timeout
) {
   return WPromise<NativeSocket>{[&readiness, host = std::move(host), port, timeout]() mutable {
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
      auto const family = reinterpret_cast<sockaddr const*>(&endpoint.address_)->sa_family;
      SocketPlatform::Socket socket{
        static_cast<NativeSocket>(::socket(family, SOCK_STREAM, IPPROTO_TCP))
      };
      if (!SocketPlatform::Valid(socket.Get())) {
         last_error = SocketPlatform::LastError();
         continue;
      }

      try {
         SocketPlatform::Nonblocking(socket.Get());
      } catch (...) {
         last_error = SocketPlatform::LastError();
         continue;
      }

      auto const status = ::connect(
        socket.Get(), reinterpret_cast<sockaddr const*>(&endpoint.address_), endpoint.length_
      );
      if (status == 0) {
         co_return socket.Release();
      }

      int error = SocketPlatform::LastError();
      if (!ConnectInProgress(error)) {
         last_error = error;
         continue;
      }

      try {
         auto const deadline = timeout > Duration::zero()
                                 ? readiness->Now() + timeout
                                 : std::chrono::steady_clock::time_point::max();
         co_await readiness->Wait(socket.Get(), SocketReadiness::Event::WRITE, deadline);
      } catch (TransportError const& failure) {
         last_error = SocketPlatform::LastError();
         // The wait is over, but the poller's current snapshot may still list the descriptor and
         // touch it from its thread. Retire that snapshot before the socket is closed below - the
         // same contract `PlainTransport` honours before closing its descriptor.
         readiness->Cancel(socket.Get());

         if (failure.Code() == ErrorCode::TIMEOUT) {
            throw TransportError{ErrorCode::TIMEOUT, "TCP connect exceeded its deadline"};
         }

         continue;
      } catch (...) {
         readiness->Cancel(socket.Get());
         throw;
      }

      // Ready or not, the connect wait is finished: detach the descriptor from the poller so the
      // socket can be closed on any failure path, or handed to its new owner on success, without a
      // concurrent poll mutating or closing it.
      readiness->Cancel(socket.Get());

      error = SocketError(socket.Get());
      if (error == 0) {
         co_return socket.Release();
      }

      last_error = error;
   }

   throw TransportError{
     ErrorCode::CONNECT, "Unable to connect to host (error " + std::to_string(last_error) + ")"
   };
}

}  // namespace transport
