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
#include <jspronet/core/SocketReadiness.h>

#include <promise/promise.h>

#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace transport {

/**
 * @brief Byte stream a connection reads from and writes to.
 *
 * Everything above this interface - HTTP reading, WebSocket framing, the server loop - is written
 * against `ITransport`, so a connection can be plain TCP, TLS, an in-memory pipe for tests, or
 * anything a user implements. Owns the underlying socket: destroying the transport closes it.
 *
 * Implementations must be safe to call from any thread, must allow one `Read` and one `Write` in
 * flight, and must reject outstanding operations when `Stop()` is called.
 */
class ITransport {
public:
   /** @brief Close the connection and reject outstanding operations. */
   virtual ~ITransport() = default;

   ITransport(ITransport const&)            = delete;
   ITransport& operator=(ITransport const&) = delete;
   ITransport(ITransport&&)                 = delete;
   ITransport& operator=(ITransport&&)      = delete;

   /**
    * @brief Read available bytes.
    *
    * @param buffer Destination buffer.
    *
    * @return A promise resolved with the number of bytes read, `0` on end of stream, or rejected
    *         with `TransportError`/`std::system_error`.
    */
   virtual Promise<std::size_t> Read(std::span<char> buffer) noexcept(false) = 0;

   /**
    * @brief Read available bytes into a string, sized by the transport's own limits.
    *
    * @return A promise resolved with the bytes read, or an empty string on end of stream.
    *
    * @note A TLS transport returns decrypted plaintext here, which is why the transport - and not
    *       the caller - owns the staging buffer.
    */
   virtual Promise<std::string> ReadString() noexcept(false) = 0;

   /**
    * @brief Write all bytes, waiting for writable readiness as necessary.
    *
    * @param data Bytes to send, retained by the caller until the promise settles.
    *
    * @return A promise resolved once every byte is written, or rejected.
    */
   virtual Promise<void> Write(std::span<char const> data) noexcept(false) = 0;

   /**
    * @brief Write several buffers as one stream, coalescing them into one send where possible.
    *
    * The default implementation writes the parts in order and is always correct; `PlainTransport`
    * overrides it with a gathered send so a header and a body cost one syscall instead of two and
    * no concatenation.
    *
    * @param parts Buffers to send, retained by the caller until the promise settles.
    *
    * @return A promise resolved once every byte of every part is written, or rejected.
    *
    * @note The transport must outlive the write, exactly as for `Write()`: the default fallback
    *       awaits the parts in order from the calling transport, so it holds a reference to it.
    */
   virtual Promise<void> WriteMany(std::span<std::span<char const> const> parts) noexcept(false);

   /**
    * @brief Bound every following read by one overall deadline instead of one per stall.
    *
    * The per-read timeout only closes a peer that goes completely silent; a peer that trickles one
    * header byte per second keeps resetting it and can hold a connection open for ever. A server
    * that wants a request header block to arrive within a fixed time arms this with that time:
    * the transport then refuses every read once the deadline has passed, however much slow traffic
    * arrived in the meantime.
    *
    * @param budget Time from now the upcoming reads must finish within; zero or negative removes
    *               the overall bound and restores the per-stall timeout.
    *
    * @note A transport that does not override this keeps the previous per-call behaviour, so
    *       wrapping transports and test doubles remain source compatible.
    */
   virtual void SetReadDeadline(Duration budget) noexcept { static_cast<void>(budget); }

   /** @brief Reject outstanding and future operations. Safe to call repeatedly. */
   virtual void Stop() noexcept = 0;

   /**
    * @brief Whether `Stop()` has been called.
    *
    * @return True once the transport is shutting down.
    */
   [[nodiscard]] virtual bool Stopped() const noexcept = 0;

   /**
    * @brief Application protocol negotiated by TLS (ALPN), if any.
    *
    * For example `h2` or `http/1.1`. Empty for plain transports and for TLS connections where no
    * protocol was negotiated or the transport does not expose one.
    */
   [[nodiscard]] virtual std::string_view NegotiatedProtocol() const noexcept { return {}; }

protected:
   /** @brief Construct through a derived class only. */
   ITransport() = default;
};

/**
 * @brief Plain TCP transport driven by a `SocketReadiness` poller.
 *
 * This is the default implementation and the one a TLS transport wraps: it turns nonblocking
 * `recv`/`send` plus readiness waits into the `ITransport` promises.
 */
class PlainTransport final
   : public ITransport
   , public std::enable_shared_from_this<PlainTransport> {
public:
   /**
    * @brief Adopt a native socket and make it nonblocking.
    *
    * @param readiness Readiness service whose state is retained by the transport: the facade may be
    * destroyed before it.
    * @param socket Valid native socket; ownership transfers on success.
    *
    * @return Shared transport owning the socket.
    *
    * @throws std::invalid_argument when the handle is invalid.
    * @throws std::system_error when the socket cannot be made nonblocking.
    */
   [[nodiscard]] static std::shared_ptr<PlainTransport>
   Adopt(SocketReadiness& readiness, NativeSocket socket) noexcept(false);

   /**
    * @brief Adopt a native socket with explicit limits and deadlines.
    *
    * @param readiness Readiness service whose state is retained by the transport: the facade may be
    * destroyed before it.
    * @param socket Valid native socket; ownership transfers on success.
    * @param limits Size limits to apply.
    * @param timeouts Deadlines to apply.
    *
    * @return Shared transport owning the socket.
    */
   [[nodiscard]] static std::shared_ptr<PlainTransport> Adopt(
     SocketReadiness& readiness,
     NativeSocket     socket,
     Limits           limits,
     Timeouts         timeouts
   ) noexcept(false);

   /**
    * @brief Adopt a native socket using a retained readiness lease.
    *
    * @param readiness Lease obtained from `SocketReadiness::Retain()`; it keeps the poller state
    *                  alive even if the facade is destroyed while the transport is still finishing.
    * @param socket Valid native socket; ownership transfers on success.
    * @param limits Size limits to apply.
    * @param timeouts Deadlines to apply.
    *
    * @return Shared transport owning the socket.
    */
   [[nodiscard]] static std::shared_ptr<PlainTransport> Adopt(
     SocketReadiness::Retained readiness,
     NativeSocket              socket,
     Limits                    limits,
     Timeouts                  timeouts
   ) noexcept(false);

   /**
    * @brief Adopt a native socket and make it nonblocking.
    *
    * @param readiness Readiness service whose state is retained by the transport: the facade may be
    * destroyed before it.
    * @param socket Valid native socket; ownership transfers on success.
    * @param limits Size limits used for reads and writes.
    *
    * @throws std::invalid_argument when the handle is invalid.
    * @throws std::system_error when the socket cannot be made nonblocking.
    */
   /**
    * @brief Adopt a native socket and make it nonblocking.
    *
    * @param readiness Readiness service whose state is retained by the transport: the facade may be
    * destroyed before it.
    * @param socket Valid native socket; ownership transfers on success.
    * @param limits Size limits used for reads and writes.
    * @param timeouts Deadlines applied to each read and write.
    *
    * @throws std::invalid_argument when the handle is invalid.
    * @throws std::system_error when the socket cannot be made nonblocking.
    */
   PlainTransport(
     SocketReadiness& readiness,
     NativeSocket     socket,
     Limits           limits   = Limits::Default(),
     Timeouts         timeouts = Timeouts::Default()
   ) noexcept(false);

   /**
    * @brief Adopt a native socket and make it nonblocking, retaining the readiness state.
    *
    * @param readiness Lease obtained from `SocketReadiness::Retain()`.
    * @param socket Valid native socket; ownership transfers on success.
    * @param limits Size limits used for reads and writes.
    * @param timeouts Deadlines applied to each read and write.
    *
    * @throws std::invalid_argument when the handle is invalid.
    * @throws std::system_error when the socket cannot be made nonblocking.
    */
   PlainTransport(
     SocketReadiness::Retained readiness,
     NativeSocket              socket,
     Limits                    limits   = Limits::Default(),
     Timeouts                  timeouts = Timeouts::Default()
   ) noexcept(false);

   /** @brief Close the socket. */
   ~PlainTransport() override;
   PlainTransport(PlainTransport const&)            = delete;
   PlainTransport& operator=(PlainTransport const&) = delete;
   PlainTransport(PlainTransport&&)                 = delete;
   PlainTransport& operator=(PlainTransport&&)      = delete;

   /**
    * @brief Read available bytes into a caller buffer.
    *
    * @param buffer Destination buffer.
    *
    * @return Bytes read, `0` on end of stream.
    *
    * @throws TransportError with `ErrorCode::STOPPED` when the transport is stopped.
    * @throws std::system_error when the socket reports an error.
    */
   Promise<std::size_t> Read(std::span<char> buffer) noexcept(false) override;

   /**
    * @brief Write all bytes.
    *
    * @param data Bytes to send, retained until the promise settles.
    *
    * @return A promise resolved when the last byte is written.
    *
    * @throws TransportError with `ErrorCode::STOPPED` when the transport is stopped.
    * @throws std::system_error when the socket reports an error.
    */
   Promise<void> Write(std::span<char const> data) noexcept(false) override;

   /**
    * @brief Write every part with gathered sends.
    *
    * @param parts Bytes to send, retained until the promise settles.
    *
    * @return A promise resolved when the last byte of the last part is written.
    *
    * @throws TransportError with `ErrorCode::STOPPED` when the transport is stopped.
    * @throws std::system_error when the socket reports an error.
    */
   Promise<void> WriteMany(std::span<std::span<char const> const> parts) noexcept(false) override;

   /** @brief Bound following reads by one absolute deadline; zero clears it. */
   void SetReadDeadline(Duration budget) noexcept override;

   /** @brief Cancel pending waits and refuse further I/O. */
   void Stop() noexcept override;

   /**
    * @brief Whether local shutdown started.
    *
    * @return True once `Stop()` ran.
    */
   [[nodiscard]] bool Stopped() const noexcept override { return stopped_.load(); }

   /**
    * @brief Native handle under this transport.
    *
    * @return The socket, which stays valid until destruction.
    */
   [[nodiscard]] NativeSocket Handle() const noexcept { return socket_; }

   /**
    * @brief Give up ownership of the socket without closing it.
    *
    * Used by a TLS engine that adopted an accepted socket, failed its handshake and must hand the
    * handle back to the server so the server can close it. The transport must not be used for I/O
    * afterwards, and its destructor will no longer cancel or close the socket.
    *
    * @return The native socket handle, whose ownership transfers to the caller.
    */
   [[nodiscard]] NativeSocket Release() noexcept;

   /**
    * @brief Readiness poller this transport was constructed with.
    *
    * @return The poller passed at construction; it must be alive for this call. Internal
    *         operations use a retained lease and stay safe even if it was destroyed.
    */
   [[nodiscard]] SocketReadiness& Readiness() noexcept { return *readiness_owner_; }

   /**
    * @brief Keep-alive lease on the readiness poller state.
    *
    * @return A lease that can be handed to another component or coroutine.
    */
   [[nodiscard]] SocketReadiness::Retained RetainReadiness() const noexcept { return readiness_; }

   /**
    * @brief Read available bytes into a string sized by `Limits::read_buffer_bytes_`.
    *
    * @return A promise resolved with the bytes read, or an empty string on end of stream.
    */
   [[nodiscard]] Promise<std::string> ReadString() noexcept(false) override;

private:
   /**
    * @brief Absolute point a wait started now may not pass.
    *
    * @param budget Configured deadline; zero or negative means unbounded.
    *
    * @return The deadline, or an epoch time point meaning "no deadline".
    */
   [[nodiscard]] std::chrono::steady_clock::time_point Deadline(Duration budget) const noexcept {
      if (budget <= Duration::zero()) {
         return {};
      }

      // Read through the poller so the transport and its deadlines share one clock: a test that
      // advances a fake clock moves both, instead of leaving the deadline on the real one.
      return readiness_.Now()
             + std::chrono::duration_cast<std::chrono::steady_clock::duration>(budget);
   }

   /**
    * @brief Read body shared by `Read` and `ReadString`.
    *
    * @param self Owner, kept alive across suspension.
    * @param buffer Destination buffer.
    *
    * @return Bytes read.
    */
   static Promise<std::size_t>
   ReadImpl(std::shared_ptr<PlainTransport> self, std::span<char> buffer);

   /**
    * @brief Write body: sends all bytes, waiting for writable readiness as needed.
    *
    * @param self Owner, kept alive across suspension.
    * @param data Bytes to send.
    *
    * @return Resolved when the last byte is written.
    */
   static Promise<void> WriteImpl(std::shared_ptr<PlainTransport> self, std::span<char const> data);

   /**
    * @brief Write body: sends every part, gathering them into as few syscalls as possible.
    *
    * @param self Owner, kept alive across suspension.
    * @param parts Bytes to send, retained until the promise settles.
    *
    * @return Resolved when the last byte of the last part is written.
    */
   static Promise<void> WriteManyImpl(
     std::shared_ptr<PlainTransport>        self,
     std::span<std::span<char const> const> parts
   );

   /**
    * @brief Read body used by `ReadString`, returning owned text.
    *
    * @param self Owner, kept alive across suspension.
    *
    * @return Bytes read, empty on end of stream.
    */
   static Promise<std::string> ReadStringImpl(std::shared_ptr<PlainTransport> self);

   SocketReadiness::Retained readiness_;
   SocketReadiness*          readiness_owner_{nullptr};
   NativeSocket              socket_;
   bool                      owns_socket_{true};
   Limits                    limits_{};
   Timeouts                  timeouts_{};
   std::mutex                mutex_{};
   std::atomic<bool>         stopped_{false};
   /** @brief Absolute end of the overall read deadline, when one is armed; guarded by `mutex_`. */
   std::optional<std::chrono::steady_clock::time_point> read_deadline_{};

   /**
    * @brief Receive buffer used by `ReadString()`, allocated once per connection.
    *
    * A `std::array` cannot express it because `Limits::read_buffer_bytes_` is runtime
    * configuration, and allocating per read would put a heap call on the hottest path in the
    * library.
    *
    * @note Only one read may be in flight at a time (see the class contract), so one buffer is
    *       enough; a caller issuing two concurrent `ReadString()` calls breaks that contract.
    */
   std::vector<char> read_buffer_{};
};

}  // namespace transport
