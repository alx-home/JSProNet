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

// Fault injection works by wrapping libc symbols with GNU ld's `--wrap`, so the suite only exists
// where that linker feature does. The `#else` branch is not dead weight: it gives an editor a real
// compile command with this library's include paths on the platforms that do not build the tests,
// instead of a guessed one that cannot find `wslay/wslay.h` and greys the whole file out.
#if defined(__linux__)

#   include <jspronet/core/SocketPlatform.h>
#   include <jspronet/core/Acceptor.h>
#   include <jspronet/core/Config.h>
#   include <jspronet/core/IoBackend.h>
#   include <jspronet/core/SocketReadiness.h>
#   include <jspronet/websocket/WebSocketProtocol.h>
#   include <functional>
#   include <utility>
#   include <catch2/catch_test_macros.hpp>
#   include <catch2/matchers/catch_matchers.hpp>
#   include <wslay/wslay.h>
#   include <atomic>
#   include <cerrno>
#   include <chrono>
#   include <system_error>
#   include <sys/socket.h>
#   include <thread>

namespace {

enum class Call {
   NONE,
   SOCKET,
   BIND,
   SETSOCKOPT,
   LISTEN,
   GETSOCKNAME,
   CONNECT,
   ACCEPT,
   SEND,
   RECV,
   POLL,
   WS_INIT,
   WS_RECV,
   WS_SEND,
   WS_QUEUE
};
std::atomic<Call> failing_call{Call::NONE};
std::atomic<int>  remaining_calls{0};
std::atomic<int>  failure_errno{EIO};

bool
Fail(Call call) {
   if (call != failing_call.load() || remaining_calls.fetch_sub(1) != 1) {
      return false;
   }
   failing_call = Call::NONE;
   errno        = failure_errno.load();
   return true;
}

class Failure {
public:
   explicit Failure(Call call, int error = EIO, int occurrence = 1) {
      failure_errno   = error;
      remaining_calls = occurrence;
      failing_call    = call;
   }
   ~Failure() { failing_call = Call::NONE; }
};

template <typename T>
bool
DoneWithin(WPromise<T> const& promise) {
   auto const deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
   while (!promise.Done() && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
   }
   return promise.Done();
}

}  // namespace

extern "C" {
int     __real_socket(int, int, int);
int     __real_bind(int, sockaddr const*, socklen_t);
int     __real_setsockopt(int, int, int, void const*, socklen_t);
int     __real_listen(int, int);
int     __real_getsockname(int, sockaddr*, socklen_t*);
int     __real_connect(int, sockaddr const*, socklen_t);
int     __real_accept(int, sockaddr*, socklen_t*);
ssize_t __real_send(int, void const*, size_t, int);
ssize_t __real_recv(int, void*, size_t, int);
int     __real_poll(pollfd*, nfds_t, int);
int     __real_wslay_event_context_server_init(
  wslay_event_context_ptr*,
  wslay_event_callbacks const*,
  void*
);
int __real_wslay_event_recv(wslay_event_context_ptr);
int __real_wslay_event_send(wslay_event_context_ptr);
int __real_wslay_event_queue_msg(wslay_event_context_ptr, wslay_event_msg const*);

int
__wrap_socket(int domain, int type, int protocol) {
   return Fail(Call::SOCKET) ? -1 : __real_socket(domain, type, protocol);
}
int
__wrap_bind(int fd, sockaddr const* address, socklen_t length) {
   return Fail(Call::BIND) ? -1 : __real_bind(fd, address, length);
}
int
__wrap_setsockopt(int fd, int level, int name, void const* value, socklen_t length) {
   return Fail(Call::SETSOCKOPT) ? -1 : __real_setsockopt(fd, level, name, value, length);
}
int
__wrap_listen(int fd, int backlog) {
   return Fail(Call::LISTEN) ? -1 : __real_listen(fd, backlog);
}
int
__wrap_getsockname(int fd, sockaddr* address, socklen_t* length) {
   return Fail(Call::GETSOCKNAME) ? -1 : __real_getsockname(fd, address, length);
}
int
__wrap_connect(int fd, sockaddr const* address, socklen_t length) {
   return Fail(Call::CONNECT) ? -1 : __real_connect(fd, address, length);
}
int
__wrap_accept(int fd, sockaddr* address, socklen_t* length) {
   return Fail(Call::ACCEPT) ? -1 : __real_accept(fd, address, length);
}
ssize_t
__wrap_send(int fd, void const* data, size_t length, int flags) {
   return Fail(Call::SEND) ? -1 : __real_send(fd, data, length, flags);
}
ssize_t
__wrap_recv(int fd, void* data, size_t length, int flags) {
   return Fail(Call::RECV) ? -1 : __real_recv(fd, data, length, flags);
}
int
__wrap_poll(pollfd* descriptors, nfds_t count, int timeout) {
   return Fail(Call::POLL) ? -1 : __real_poll(descriptors, count, timeout);
}
int
__wrap_wslay_event_context_server_init(
  wslay_event_context_ptr*     context,
  wslay_event_callbacks const* callbacks,
  void*                        data
) {
   return Fail(Call::WS_INIT) ? WSLAY_ERR_NOMEM
                              : __real_wslay_event_context_server_init(context, callbacks, data);
}
int
__wrap_wslay_event_recv(wslay_event_context_ptr context) {
   return Fail(Call::WS_RECV) ? WSLAY_ERR_CALLBACK_FAILURE : __real_wslay_event_recv(context);
}
int
__wrap_wslay_event_send(wslay_event_context_ptr context) {
   return Fail(Call::WS_SEND) ? WSLAY_ERR_CALLBACK_FAILURE : __real_wslay_event_send(context);
}
int
__wrap_wslay_event_queue_msg(wslay_event_context_ptr context, wslay_event_msg const* message) {
   return Fail(Call::WS_QUEUE) ? WSLAY_ERR_NOMEM : __real_wslay_event_queue_msg(context, message);
}
}

TEST_CASE("Listener setup reports native socket failures", "[transport]") {
   transport::SocketPlatform platform;
   SECTION("socket creation") {
      Failure failure{Call::SOCKET};
      REQUIRE_THROWS_AS(transport::SocketPlatform::Listen(0), std::system_error);
   }
   SECTION("reuse address") {
      Failure failure{Call::SETSOCKOPT};
      REQUIRE_THROWS_AS(transport::SocketPlatform::Listen(0), std::system_error);
   }
   SECTION("bind") {
      Failure failure{Call::BIND};
      REQUIRE_THROWS_AS(transport::SocketPlatform::Listen(0), std::system_error);
   }
   SECTION("listen") {
      Failure failure{Call::LISTEN};
      REQUIRE_THROWS_AS(transport::SocketPlatform::Listen(0), std::system_error);
   }
}

TEST_CASE("Wake socket setup reports native failures", "[transport]") {
   SECTION("receive socket") {
      Failure failure{Call::SOCKET};
      REQUIRE_THROWS_AS(transport::SocketPlatform{}, std::system_error);
   }
   SECTION("bind") {
      Failure failure{Call::BIND};
      REQUIRE_THROWS_AS(transport::SocketPlatform{}, std::system_error);
   }
   SECTION("address") {
      Failure failure{Call::GETSOCKNAME};
      REQUIRE_THROWS_AS(transport::SocketPlatform{}, std::system_error);
   }
   SECTION("send socket") {
      Failure failure{Call::SOCKET, EIO, 2};
      REQUIRE_THROWS_AS(transport::SocketPlatform{}, std::system_error);
   }
   SECTION("connect") {
      Failure failure{Call::CONNECT};
      REQUIRE_THROWS_AS(transport::SocketPlatform{}, std::system_error);
   }
}

TEST_CASE("Listener retries transient accept failures", "[transport]") {
   transport::SocketPlatform         platform;
   transport::SocketPlatform::Socket listener{transport::SocketPlatform::Listen(0)};
   for (int error : {EINTR, ECONNABORTED, ECONNRESET}) {
      Failure failure{Call::ACCEPT, error};
      REQUIRE(
        transport::SocketPlatform::Accept(listener.Get()) == transport::SocketPlatform::INVALID
      );
   }
}

TEST_CASE("Wake operations handle socket failures", "[transport]") {
   transport::SocketPlatform platform;
   SECTION("full wake queue") {
      Failure failure{Call::SEND, EAGAIN};
      REQUIRE_NOTHROW(platform.Wake());
   }

   SECTION("wake receive error") {
      Failure failure{Call::RECV};
      REQUIRE_THROWS_AS(platform.DrainWake(), std::system_error);
   }
   SECTION("interrupted wake receive") {
      Failure failure{Call::RECV, EINTR};
      REQUIRE_NOTHROW(platform.DrainWake());
   }
}

TEST_CASE("Readiness reports poller and wake failures", "[transport]") {
   Pool<true, 2>                     pool{"poller fault"};
   transport::SocketPlatform::Socket socket{::socket(AF_INET, SOCK_DGRAM, 0)};
   REQUIRE(transport::SocketPlatform::Valid(socket.Get()));

   // The faults below are injected by linker-wrapping `poll` and `recv`, so the poller must be
   // pinned to the poll backend: since the I/O seam landed the *default* backend on Linux is
   // epoll, which never calls `poll` and would make these injections unreachable.
   auto const poll = transport::MakePollBackend();

   SECTION("poll failure rejects pending or subsequent waits") {
      Failure                    failure{Call::POLL};
      transport::SocketReadiness readiness{
        [&pool](std::function<void()> completion) {
           pool.Dispatch(std::move(completion));
        },
        nullptr,
        poll
      };
      auto wait = readiness.Wait(socket.Get(), transport::SocketReadiness::Event::READ);
      if (!DoneWithin(wait)) {
         readiness.Stop();
         FAIL("Readiness did not report poll failure");
      }

      REQUIRE(wait.Rejected());
   }
   SECTION("wake receive failure rejects pending or subsequent waits") {
      Failure                    failure{Call::RECV};
      transport::SocketReadiness readiness{
        [&pool](std::function<void()> completion) {
           pool.Dispatch(std::move(completion));
        },
        nullptr,
        poll
      };
      auto wait = readiness.Wait(socket.Get(), transport::SocketReadiness::Event::READ);

      // Force a wake so the poller has to drain the wake socket: since the parked-wake optimisation
      // a registration that happens while the poller is running does not wake it, so without this
      // the injected `recv` failure would never be reached.
      readiness.Cancel(socket.Get());

      if (!DoneWithin(wait)) {
         readiness.Stop();
         FAIL("Readiness did not report wake failure");
      }
      REQUIRE(wait.Rejected());
   }
   SECTION("interrupted poll is retried") {
      Failure                    failure{Call::POLL, EINTR};
      transport::SocketReadiness readiness{
        [&pool](std::function<void()> completion) {
           pool.Dispatch(std::move(completion));
        },
        nullptr,
        poll
      };
      auto wait = readiness.Wait(socket.Get(), transport::SocketReadiness::Event::WRITE);
      if (!DoneWithin(wait)) {
         readiness.Stop();
         FAIL("Readiness did not retry interrupted poll");
      }
      REQUIRE(wait.Resolved());
   }
}

TEST_CASE("Acceptor classifies accept failures", "[transport]") {
   // `accept()` fails for three different reasons and each needs a different answer: a transient
   // one is retried, exhaustion means back off, and anything else is a real listener fault that
   // must surface rather than spin.
   Pool<true, 2> pool{"acceptor fault"};
   auto          poll = transport::MakePollBackend();

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   transport::SocketReadiness readiness{
     [&pool](std::function<void()> completion) {
        pool.Dispatch(std::move(completion));
     },
     nullptr,
     poll
   };

   transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
   policy.accept_backoff_ = std::chrono::milliseconds{64};

   transport::Acceptor acceptor{readiness, listener, policy};

   SECTION("exhaustion is reported as a back-off, not a failure") {
      Failure failure{Call::ACCEPT, EMFILE};
      REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EXHAUSTED);

      // The back-off doubles on each exhaustion but never exceeds the configured ceiling.
      Failure second{Call::ACCEPT, ENFILE};
      REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EXHAUSTED);
      REQUIRE(acceptor.Backoff() == policy.accept_backoff_);
   }

   SECTION("an unexpected failure is surfaced") {
      Failure failure{Call::ACCEPT, EIO};
      REQUIRE_THROWS_AS(acceptor.Next(), std::system_error);
   }

   SECTION("other resource exhaustion errors mean the same back-off") {
      for (int error : {ENOBUFS, ENOMEM}) {
         INFO("errno " << error);
         Failure failure{Call::ACCEPT, error};
         REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EXHAUSTED);
      }
   }

   SECTION("transient errors report an empty listener rather than a failure") {
      for (int error : {EAGAIN, ECONNABORTED, ECONNRESET}) {
         INFO("errno " << error);
         Failure failure{Call::ACCEPT, error};
         REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EMPTY);
      }
   }

   acceptor.Stop();
}

TEST_CASE("WebSocket framing reports library failures", "[transport]") {
   SECTION("initialization") {
      Failure failure{Call::WS_INIT};
      REQUIRE_THROWS_WITH(
        transport::WebSocketProtocol{}, "Unable to initialize WebSocket framing: -500"
      );
   }
   SECTION("receive") {
      transport::WebSocketProtocol protocol;
      Failure                      failure{Call::WS_RECV};
      REQUIRE_THROWS_WITH(protocol.Feed({}), "WebSocket receive failed: -400");
   }
   SECTION("send") {
      transport::WebSocketProtocol protocol;
      Failure                      failure{Call::WS_SEND};
      REQUIRE_THROWS_WITH(protocol.TakeOutput(), "WebSocket send failed: -400");
   }
   SECTION("queue") {
      transport::WebSocketProtocol protocol;
      Failure                      failure{Call::WS_QUEUE};
      REQUIRE_THROWS_WITH(protocol.QueueText("hello"), "WebSocket queue failed: -500");
   }
}

#else

#   include <catch2/catch_test_macros.hpp>

TEST_CASE("Socket fault injection needs the GNU linker", "[transport]") {
   // The fault-injection suites wrap libc symbols with `ld --wrap`, which MSVC and Apple's linker
   // do not implement. Recorded as a skipped case rather than an absent file so the gap is visible
   // in a test report instead of looking like coverage.
   SUCCEED("ld --wrap is unavailable on this platform");
}

#endif
