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

#include <jspronet/server/Tls.h>

#include <jspronet/core/Error.h>

#include <utility>

namespace transport {

Promise<std::shared_ptr<ITransport>>
NullTlsEngine::Wrap(
  SocketReadiness& readiness,
  NativeSocket     socket,
  Limits           limits,
  Timeouts         timeouts
) noexcept(false) {
   // A plain transport is already an `ITransport`, so there is nothing to negotiate and nothing to
   // decrypt: the seam costs one virtual call and no dependency.
   auto task = [readiness = readiness.Retain(),
                socket,
                limits,
                timeouts]() mutable -> Promise<std::shared_ptr<ITransport>> {
      co_return PlainTransport::Adopt(std::move(readiness), socket, limits, timeouts);
   };

   return Promise<std::shared_ptr<ITransport>>{std::move(task)};
}

Promise<std::shared_ptr<ITransport>>
NullTlsEngine::Wrap(std::shared_ptr<ITransport> inner, Limits, Timeouts) noexcept(false) {
   return Promise<std::shared_ptr<ITransport>>::Resolve(std::move(inner));
}

Promise<std::shared_ptr<ITransport>>
ITlsEngine::Wrap(std::shared_ptr<ITransport> inner, Limits limits, Timeouts timeouts) noexcept(
  false
) {
   // Engines written against the readiness overload cannot decorate a transport they did not
   // build. Saying so is better than returning the transport unsecured, which would silently drop
   // TLS for a server that asked for it.
   static_cast<void>(inner);
   static_cast<void>(limits);
   static_cast<void>(timeouts);

   return Promise<std::shared_ptr<ITransport>>::template Reject<TransportError>(
     ErrorCode::TLS,
     "This TLS engine cannot wrap a transport it did not build; override "
     "ITlsEngine::Wrap(std::shared_ptr<ITransport>, Limits, Timeouts) to support it"
   );
}

std::shared_ptr<ITlsEngine>
MakeNullTlsEngine() {
   static std::shared_ptr<ITlsEngine> const ENGINE = std::make_shared<NullTlsEngine>();
   return ENGINE;
}

}  // namespace transport
