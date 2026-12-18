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

#include <jspronet/core/Config.h>
#include <jspronet/core/NativeSocket.h>
#include <jspronet/core/SocketReadiness.h>

#include <promise/promise.h>

#include <cstdint>
#include <string>

namespace transport {

/** @brief Asynchronous outbound TCP dialling: DNS off the completion pool plus non-blocking connect. */
class TcpConnector {
public:
   /**
    * @brief Resolve a host and connect to one of its IPv4/IPv6 addresses.
    *
    * DNS resolution runs on a background thread so it never blocks a pool worker. Each candidate
    * address is connected non-blockingly through `SocketReadiness::Event::WRITE` and `SO_ERROR`.
    *
    * @param readiness Poller used to await writability; must outlive the operation.
    * @param host DNS name or literal IPv4/IPv6 address.
    * @param port TCP port.
    * @param timeout Budget for each connect attempt; zero disables the deadline.
    *
    * @return Promise resolved with a connected non-blocking native socket; ownership transfers to
    *         the caller.
    *
    * @throws TransportError with `ErrorCode::DNS` or `ErrorCode::CONNECT`, or `ErrorCode::TIMEOUT`.
    */
   [[nodiscard]] static WPromise<NativeSocket> Connect(
     SocketReadiness& readiness,
     std::string      host,
     std::uint16_t    port,
     Duration         timeout = Duration{30'000}
   );

private:
   static Promise<NativeSocket> ConnectImpl(
     SocketReadiness* readiness,
     std::string      host,
     std::uint16_t    port,
     Duration         timeout
   );
};

}  // namespace transport
