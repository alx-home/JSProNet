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
#   include <arpa/inet.h>
#   include <atomic>
#   include <bit>
#   include <cerrno>
#   include <chrono>
#   include <cstddef>
#   include <cstdlib>
#   include <fcntl.h>
#   include <netinet/in.h>
#   include <memory>
#   include <new>
#   include <system_error>
#   include <sys/socket.h>
#   include <unistd.h>

// Thread-local switch used by the allocation-failure test below. Replacements forward to malloc and
// free, so every other test in this binary is unaffected.
namespace {

constexpr std::int64_t BACKOFF_FINAL_MS   = 48;
constexpr std::int64_t BACKOFF_INITIAL_MS = 8;

/** @brief Holds the thread-local switch that makes the next allocation fail. */
struct AllocationFailureSwitch {
   static thread_local bool flag;
};

thread_local bool AllocationFailureSwitch::flag = false;

bool&
FailNextAllocation() noexcept {
   return AllocationFailureSwitch::flag;
}

}  // namespace

// At -O3 GCC inlines these replacements into the standard containers and then mistakes the
// malloc-backed pointer returned by our operator new for one from the built-in operator new,
// reporting `free` called on a mismatched allocation (-Wmismatched-new-delete). The pairing below
// is deliberate and correct.
#   if defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 11
#      pragma GCC diagnostic push
#      pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#   endif

// Reached through function pointers: the replaced operators deliberately are the one place in
// the program that allocates raw storage, and the manual-memory lints target direct calls.
using RawMalloc            = void* (*)(std::size_t);
using RawFree              = void (*)(void*);
RawMalloc const RAW_MALLOC = &std::malloc;
RawFree const   RAW_FREE   = &std::free;

void*
operator new(std::size_t size) {
   if (FailNextAllocation()) {
      FailNextAllocation() = false;
      throw std::bad_alloc{};
   }

   if (void* pointer = RAW_MALLOC(size == 0 ? 1 : size)) {
      return pointer;
   }

   throw std::bad_alloc{};
}

void*
operator new[](std::size_t size) {
   return ::operator new(size);
}

void
operator delete(void* pointer) noexcept {
   RAW_FREE(pointer);
}

void
operator delete[](void* pointer) noexcept {
   RAW_FREE(pointer);
}

void
operator delete(void* pointer, std::size_t) noexcept {
   RAW_FREE(pointer);
}

void
operator delete[](void* pointer, std::size_t) noexcept {
   RAW_FREE(pointer);
}

#   if defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 11
#      pragma GCC diagnostic pop
#   endif
#   include <sys/socket.h>
#   include <thread>

namespace {

/** @brief View a socket address as the generic `sockaddr` the socket API takes. */
template <typename ADDRESS>
[[nodiscard]] sockaddr*
SockAddr(ADDRESS& address) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(&address);
   return std::bit_cast<sockaddr*>(raw);
}

/** @brief Open a connected loopback client socket. */
transport::NativeSocket
ConnectLoopback(sockaddr_in& address) {
   auto const client = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
   if (client < 0) {
      throw std::runtime_error("socket() failed");
   }
   if (::connect(client, SockAddr(address), sizeof(address)) != 0) {
      transport::SocketPlatform::Close(client);
      throw std::runtime_error("connect() failed");
   }
   return client;
}

enum class Call {
   NONE,
   SOCKET,
   BIND,
   SETSOCKOPT,
   LISTEN,
   GETSOCKNAME,
   CONNECT,
   ACCEPT,
   FCNTL,
   SEND,
   RECV,
   POLL,
   WS_INIT,
   WS_RECV,
   WS_SEND,
   WS_QUEUE
};
std::atomic<Call>&
FailingCall() noexcept {
   static std::shared_ptr<std::atomic<Call>> const STATE =
     std::make_shared<std::atomic<Call>>(Call::NONE);
   return *STATE;
}

std::atomic<int>&
RemainingCalls() noexcept {
   static std::shared_ptr<std::atomic<int>> const STATE = std::make_shared<std::atomic<int>>(0);
   return *STATE;
}

std::atomic<int>&
FailureErrno() noexcept {
   static std::shared_ptr<std::atomic<int>> const STATE = std::make_shared<std::atomic<int>>(EIO);
   return *STATE;
}

std::atomic<bool>&
ForceAccept4EnosysFlag() noexcept {
   static std::shared_ptr<std::atomic<bool>> const STATE =
     std::make_shared<std::atomic<bool>>(false);
   return *STATE;
}

/** @brief Make the Linux `accept4` wrapper report `ENOSYS` for the scope of the object. */
class ForceAccept4Enosys {
public:
   ForceAccept4Enosys() { ForceAccept4EnosysFlag() = true; }
   ~ForceAccept4Enosys() { ForceAccept4EnosysFlag() = false; }
   ForceAccept4Enosys(ForceAccept4Enosys const&)            = delete;
   ForceAccept4Enosys& operator=(ForceAccept4Enosys const&) = delete;
   ForceAccept4Enosys(ForceAccept4Enosys&&)                 = delete;
   ForceAccept4Enosys& operator=(ForceAccept4Enosys&&)      = delete;
};

bool
Fail(Call call) {
   if (call != FailingCall().load() || RemainingCalls().fetch_sub(1) != 1) {
      return false;
   }
   FailingCall() = Call::NONE;
   errno         = FailureErrno().load();
   return true;
}

class Failure {
public:
   explicit Failure(Call call, int error = EIO, int occurrence = 1) {
      FailureErrno()   = error;
      RemainingCalls() = occurrence;
      FailingCall()    = call;
   }
   ~Failure() { FailingCall() = Call::NONE; }
   Failure(Failure const&)            = delete;
   Failure& operator=(Failure const&) = delete;
   Failure(Failure&&)                 = delete;
   Failure& operator=(Failure&&)      = delete;
};

template <typename T>
bool
DoneWithin(Promise<T> const& promise) {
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
int     __real_accept4(int, sockaddr*, socklen_t*, int);
int     __real_fcntl(int, int, int);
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
int
__wrap_accept4(int fd, sockaddr* address, socklen_t* length, int flags) {
   if (ForceAccept4EnosysFlag().load()) {
      errno = ENOSYS;
      return -1;
   }
   return Fail(Call::ACCEPT) ? -1 : __real_accept4(fd, address, length, flags);
}
int
__wrap_fcntl(int fd, int cmd, int argument) {
   // Every fcntl the library issues takes no argument or one int argument, so the wrapper reads
   // the third argument as a fixed `int` (same integer register ABI as the variadic call).
   auto const has_argument = [cmd] {
      switch (cmd) {
         case F_SETFL:
         case F_SETFD:
         case F_SETOWN:
         case F_DUPFD:
#   ifdef F_SETLK
         case F_SETLK:
         case F_SETLKW:
#   endif
#   ifdef F_SETLEASE
         case F_SETLEASE:
#   endif
#   ifdef F_NOTIFY
         case F_NOTIFY:
#   endif
            return true;

         default:
            return false;
      }
   };

   if (has_argument()) {
      return Fail(Call::FCNTL) ? -1 : __real_fcntl(fd, cmd, argument);
   }

   return Fail(Call::FCNTL) ? -1 : __real_fcntl(fd, cmd, 0);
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

   sockaddr_in address{};
   socklen_t   address_length = sizeof(address);
   REQUIRE(getsockname(listener, SockAddr(address), &address_length) == 0);
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

   auto const connect_one = [&] {
      auto const client = ConnectLoopback(address);
      return client;
   };

   transport::SocketReadiness readiness{
     [&pool](std::function<void()> completion) {
        pool.Dispatch(std::move(completion));
     },
     nullptr,
     poll
   };

   transport::ConnectionPolicy policy{transport::ConnectionPolicy::Default()};
   policy.accept_backoff_         = std::chrono::milliseconds{BACKOFF_FINAL_MS};
   policy.accept_backoff_initial_ = std::chrono::milliseconds{BACKOFF_INITIAL_MS};

   transport::Acceptor acceptor{readiness, listener, policy};

   SECTION("exhaustion grows the back-off from its initial value up to the ceiling") {
      REQUIRE(acceptor.Backoff() == std::chrono::milliseconds{8});

      Failure failure{Call::ACCEPT, EMFILE};
      REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EXHAUSTED);
      REQUIRE(acceptor.Backoff() == std::chrono::milliseconds{16});

      Failure second{Call::ACCEPT, ENFILE};
      REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EXHAUSTED);
      REQUIRE(acceptor.Backoff() == std::chrono::milliseconds{32});

      // The back-off keeps doubling but is capped at the configured ceiling rather than
      // overshooting it when the next double would pass it.
      Failure third{Call::ACCEPT, EMFILE};
      REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EXHAUSTED);
      REQUIRE(acceptor.Backoff() == policy.accept_backoff_);

      Failure fourth{Call::ACCEPT, EMFILE};
      REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EXHAUSTED);
      REQUIRE(acceptor.Backoff() == policy.accept_backoff_);

      // An empty queue resets the back-off.
      REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EMPTY);
      REQUIRE(acceptor.Backoff() == std::chrono::milliseconds{8});
   }

   SECTION("a successful accept resets the back-off") {
      Failure failure{Call::ACCEPT, EMFILE};
      REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EXHAUSTED);
      REQUIRE(acceptor.Backoff() == std::chrono::milliseconds{16});

      auto const client = connect_one();
      auto const result = acceptor.Next();
      REQUIRE(result.outcome_ == transport::AcceptOutcome::CONNECTED);
      REQUIRE(transport::SocketPlatform::Valid(result.socket_));
      REQUIRE(acceptor.Backoff() == std::chrono::milliseconds{8});

      transport::SocketPlatform::Close(result.socket_);
      transport::SocketPlatform::Close(client);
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

   SECTION("an empty queue reports EMPTY rather than a failure") {
      Failure failure{Call::ACCEPT, EAGAIN};
      REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EMPTY);
   }

   SECTION("interrupted and aborted accepts retry the next queued connection") {
      for (int error : {EINTR, ECONNABORTED, ECONNRESET}) {
         INFO("errno " << error);
         auto const client = connect_one();
         Failure    failure{Call::ACCEPT, error};
         auto const result = acceptor.Next();
         REQUIRE(result.outcome_ == transport::AcceptOutcome::CONNECTED);
         REQUIRE(transport::SocketPlatform::Valid(result.socket_));
         transport::SocketPlatform::Close(result.socket_);
         transport::SocketPlatform::Close(client);
      }
   }

   SECTION("an accept4 that reports ENOSYS falls back to accept and still configures the socket") {
      // With nothing queued the fallback accept reports the empty queue.
      {
         Failure failure{Call::ACCEPT, ENOSYS};
         REQUIRE(acceptor.Next().outcome_ == transport::AcceptOutcome::EMPTY);
      }

      auto const client = connect_one();
      Failure    failure{Call::ACCEPT, ENOSYS};
      auto const result = acceptor.Next();
      REQUIRE(result.outcome_ == transport::AcceptOutcome::CONNECTED);
      REQUIRE(transport::SocketPlatform::Valid(result.socket_));
      transport::SocketPlatform::Close(result.socket_);
      transport::SocketPlatform::Close(client);
   }

   SECTION("a fallback accepted socket that fails configuration rejects and is closed") {
      // Every fcntl call on the fallback path can fail: F_GETFL, F_SETFL, F_GETFD and F_SETFD.
      for (int occurrence : {1, 2, 3, 4}) {
         INFO("fcntl occurrence " << occurrence);
         auto const         client = connect_one();
         ForceAccept4Enosys force{};
         Failure            failure{Call::FCNTL, EIO, occurrence};
         REQUIRE_THROWS_AS(acceptor.Next(), std::system_error);
         transport::SocketPlatform::Close(client);
      }
   }

   SECTION("an interrupted fcntl call is retried on the fallback path") {
      for (int occurrence : {1, 2, 3, 4}) {
         INFO("fcntl occurrence " << occurrence);
         auto const         client = connect_one();
         ForceAccept4Enosys force{};
         Failure            failure{Call::FCNTL, EINTR, occurrence};
         auto const         result = acceptor.Next();
         REQUIRE(result.outcome_ == transport::AcceptOutcome::CONNECTED);
         REQUIRE(transport::SocketPlatform::Valid(result.socket_));
         transport::SocketPlatform::Close(result.socket_);
         transport::SocketPlatform::Close(client);
      }
   }

   acceptor.Stop();
}

TEST_CASE("Acceptor rolls back a connection when slot allocation fails", "[transport]") {
   Pool<true, 2> pool{"acceptor allocation fault"};
   auto          poll = transport::MakePollBackend();

   auto const listener = transport::SocketPlatform::Listen(0);
   REQUIRE(transport::SocketPlatform::Valid(listener));

   sockaddr_in address{};
   socklen_t   address_length = sizeof(address);
   REQUIRE(getsockname(listener, SockAddr(address), &address_length) == 0);
   address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

   transport::SocketReadiness readiness{
     [&pool](std::function<void()> completion) {
        pool.Dispatch(std::move(completion));
     },
     nullptr,
     poll
   };

   transport::Acceptor acceptor{readiness, listener};

   auto const connect_one = [&] {
      auto const client = ConnectLoopback(address);
      return client;
   };

   auto const first_client = connect_one();
   auto const first        = acceptor.Next();
   REQUIRE(first.outcome_ == transport::AcceptOutcome::CONNECTED);
   REQUIRE(first.slot_);
   transport::SocketPlatform::Close(first.socket_);
   REQUIRE(acceptor.Connections() == 1);

   // The peer already has an accounting entry, so the only allocation Next performs is the
   // slot token; failing it must close the socket and return both counters to their prior state.
   auto const second_client = connect_one();
   FailNextAllocation()     = true;
   REQUIRE_THROWS_AS(acceptor.Next(), std::bad_alloc);
   FailNextAllocation() = false;
   REQUIRE(acceptor.Connections() == 1);

   // The pre-existing slot still releases normally and the rolled-back connection is not counted.
   REQUIRE(first.slot_->Release() == 0);
   REQUIRE(acceptor.Connections() == 0);

   transport::SocketPlatform::Close(second_client);
   transport::SocketPlatform::Close(first_client);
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
