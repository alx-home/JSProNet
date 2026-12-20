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

#include <jspronet/core/NativeSocket.h>
#include <chrono>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

#ifdef _WIN32
#   include <winsock2.h>
#else
#   include <poll.h>
#endif

namespace transport {

/**
 * @brief Platform socket primitives: socket aliases, error handling and the RAII socket owner.
 */
class SocketPlatform {
public:
#ifdef _WIN32
   /** @brief Poll descriptor of this platform (`pollfd` equivalent). */
   using PollDescriptor = WSAPOLLFD;
   /** @brief Value representing an invalid socket handle. */
   static constexpr NativeSocket INVALID = INVALID_SOCKET;
#else
   /** @brief Poll descriptor of this platform (`pollfd` equivalent). */
   using PollDescriptor = pollfd;
   /** @brief Value representing an invalid socket handle. */
   static constexpr NativeSocket INVALID = -1;
#endif

   /** @brief Own a native socket and close it when the owner is destroyed. */
   class Socket {
   public:
      /**
       * @brief Take ownership of a native socket, or construct an empty owner.
       *
       * @param socket Socket to own, or INVALID for an empty owner.
       */
      explicit Socket(NativeSocket socket = INVALID) noexcept
         : socket_(socket) {}
      /** @brief Close the owned socket if valid. */
      ~Socket();
      Socket(Socket const&)            = delete;
      Socket& operator=(Socket const&) = delete;
      /**
       * @brief Transfer ownership from another socket owner.
       *
       * @param other Owner to move from; it becomes empty.
       */
      Socket(Socket&& other) noexcept
         : socket_(other.Release()) {}
      /**
       * @brief Replace the owned socket with one transferred from another owner.
       *
       * @param other Owner to move from; it becomes empty unless assigned to itself.
       *
       * @return This owner.
       */
      Socket& operator=(Socket&& other) noexcept;

      /**
       * @brief Borrow the native socket without transferring ownership.
       *
       * @return The owned socket, or INVALID if empty.
       */
      [[nodiscard]] NativeSocket Get() const noexcept { return socket_; }
      /**
       * @brief Transfer ownership of the socket to the caller, leaving this owner empty.
       *
       * @return The released socket, or INVALID if empty.
       */
      [[nodiscard]] NativeSocket Release() noexcept { return std::exchange(socket_, INVALID); }

   private:
      friend class SocketPlatform;
      NativeSocket socket_{INVALID};
   };

   /** @brief Initialize the socket runtime and the nonblocking poll wakeup sockets. */
   SocketPlatform();
   /** @brief Platform resources cannot be copied. */
   SocketPlatform(SocketPlatform const&) = delete;
   /** @brief Platform resources cannot be copy-assigned. */
   SocketPlatform& operator=(SocketPlatform const&) = delete;
   SocketPlatform(SocketPlatform&&)                 = delete;
   SocketPlatform& operator=(SocketPlatform&&)      = delete;
   ~SocketPlatform()                                = default;

   /** @brief Return the socket monitored for poll wakeups. */
   [[nodiscard]] NativeSocket WakeSocket() const { return wake_read_.socket_; }
   /**
    * @brief Poll the descriptors for readiness with a bounded timeout.
    *
    * @param descriptors Descriptors to poll; their returned event flags are updated in place.
    *
    * @return The native poll result, or a negative value on failure.
    */
   [[nodiscard]] int Poll(std::span<PollDescriptor> descriptors) const;

   /**
    * @brief Poll the descriptors, blocking at most `timeout` milliseconds.
    *
    * @param descriptors Descriptors to poll; their returned event flags are updated in place.
    * @param timeout Blocking budget; `0` returns immediately, which is how a deadline is honoured.
    *
    * @return The native poll result, or a negative value on failure.
    */
   [[nodiscard]] int
   Poll(std::span<PollDescriptor> descriptors, std::chrono::milliseconds timeout) const;

   /** @brief Signal the poller to refresh its snapshot. Wake errors are logged. */
   void Wake() const;
   /** @brief Drain wakeup messages; throws on an unexpected receive error. */
   void DrainWake() const;

   /** @brief Return the current thread's last native socket error. */
   [[nodiscard]] static int LastError();
   /**
    * @brief Check whether an error indicates an interrupted socket operation.
    *
    * @param error Native socket error code.
    *
    * @return True if the operation was interrupted.
    */
   [[nodiscard]] static bool Interrupted(int error);
   /**
    * @brief Check whether a native socket handle is valid.
    *
    * @param socket Native socket handle.
    *
    * @return True if the handle is not an invalid sentinel.
    */
   [[nodiscard]] static bool Valid(NativeSocket socket);
   /**
    * @brief Check whether an error indicates that an operation would block.
    *
    * @param error Native socket error code.
    *
    * @return True if the operation would block.
    */
   [[nodiscard]] static bool WouldBlock(int error);

   /**
    * @brief Set a socket nonblocking.
    *
    * @param socket Native socket to configure.
    *
    * @throws std::system_error if the operation fails.
    */
   static void Nonblocking(NativeSocket socket);
   /**
    * @brief Create and bind a nonblocking IPv4 TCP listener on all interfaces.
    *
    * On POSIX systems the listener sets SO_REUSEADDR, so a restarted server can bind while
    * connections from its previous run linger in TIME_WAIT.
    *
    * @param port Local port to bind, or 0 for an ephemeral port.
    *
    * @return Bound listener socket.
    *
    * @throws std::system_error if creation, binding, or listening fails.
    */
   [[nodiscard]] static NativeSocket Listen(std::uint16_t port);

   /**
    * @brief Create and bind a nonblocking TCP listener on an IPv4 or IPv6 address literal.
    *
    * The family is chosen from @p address: `0.0.0.0` and `::` listen on every interface, and a
    * specific address such as `127.0.0.1` or `::1` binds only that one. Binding the IPv6 wildcard
    * `::` clears `IPV6_V6ONLY`, so the single listener accepts both IPv6 and IPv4-mapped clients
    * (dual-stack) wherever the operating system supports it. Binding a specific IPv6 address sets
    * `IPV6_V6ONLY`, since it cannot receive IPv4 traffic anyway.
    *
    * @param port Local port to bind, or 0 for an ephemeral port.
    * @param address IPv4 dotted-quad or IPv6 colon-separated literal.
    *
    * @return Bound listener socket.
    *
    * @throws std::invalid_argument if @p address is not an IPv4 or IPv6 literal.
    * @throws std::system_error if creation, binding, or listening fails.
    */
   [[nodiscard]] static NativeSocket Listen(std::uint16_t port, std::string_view address);
   /**
    * @brief Accept one nonblocking connection.
    *
    * @param listener Listening socket.
    *
    * @return Accepted socket, or INVALID when no connection is waiting.
    *
    * @throws std::system_error if accept fails for an unexpected reason.
    */
   [[nodiscard]] static NativeSocket Accept(NativeSocket listener);
   /**
    * @brief Close a native socket.
    *
    * @param socket Native socket to close.
    */
   static void Close(NativeSocket socket);

   /**
    * @brief Receive bytes into a caller-owned buffer.
    *
    * @param socket Native socket.
    * @param data Writable buffer.
    *
    * @return Number of bytes received, zero on stream EOF, or a negative value on error.
    */
   [[nodiscard]] static int Receive(NativeSocket socket, std::span<char> data);
   /**
    * @brief Send bytes from a caller-owned buffer without raising SIGPIPE.
    *
    * @param socket Native socket.
    * @param data Bytes to send.
    *
    * @return Number of bytes sent, or a negative value on error.
    */
   [[nodiscard]] static int Send(NativeSocket socket, std::span<char const> data);

   /**
    * @brief Send from several buffers with one syscall, without raising SIGPIPE.
    *
    * This is what makes coalescing a win rather than a copy: the kernel gathers the parts itself,
    * so a log record built from a header and a body costs one send instead of two plus the copy
    * that concatenating them would need.
    *
    * @param socket Native socket.
    * @param parts Buffers to send, in order. Empty parts are skipped.
    *
    * @return Number of bytes sent - possibly fewer than requested - or a negative value on error.
    * @note At most `MAX_VECTORED_PARTS` parts are sent per call; larger spans are truncated by the
    *       caller's own bookkeeping, which tracks how much of each part has already gone out.
    */
   [[nodiscard]] static int
   SendVectored(NativeSocket socket, std::span<std::span<char const> const> parts);

   /** @brief Maximum number of buffers one `SendVectored` call can carry. */
   static constexpr std::size_t MAX_VECTORED_PARTS = 64;

private:
   class Runtime {
   public:
      /** @brief Initialize the native socket runtime. */
      Runtime();
      /** @brief Release the native socket runtime. */
      ~Runtime();
      Runtime(Runtime const&)            = delete;
      Runtime& operator=(Runtime const&) = delete;
      Runtime(Runtime&&)                 = delete;
      Runtime& operator=(Runtime&&)      = delete;
   };

   Runtime runtime_;
   Socket  wake_read_;
   Socket  wake_write_;
};

}  // namespace transport
