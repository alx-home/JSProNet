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

#include <jspronet/core/SocketReadiness.h>
#include <jspronet/core/Transport.h>

#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace transport {

/**
 * @brief Asynchronous, nonblocking TCP socket driven by a `SocketReadiness` poller.
 *
 * Delegates the byte stream to an `ITransport`, so the same socket, HTTP reader and WebSocket
 * stream work over plain TCP, TLS, or a transport the application supplies.
 */
class AsyncSocket : public std::enable_shared_from_this<AsyncSocket> {
public:
   /**
    * @brief Adopt a native socket and set it nonblocking.
    *
    * @param readiness Readiness service, which must outlive the socket and its operations.
    * @param socket Valid native socket; ownership transfers on success.
    *
    * @return Shared socket owner.
    *
    * @throws std::invalid_argument if the socket is invalid.
    * @throws std::system_error if the socket cannot be made nonblocking.
    */
   static std::shared_ptr<AsyncSocket> Adopt(SocketReadiness& readiness, NativeSocket socket);

   /**
    * @brief Wrap an existing transport, so TLS or a test double can drive this socket.
    *
    * @param transport Byte stream to read from and write to; ownership transfers.
    * @param handle Native handle the transport reads and writes, used for cancellation.
    *
    * @return Shared socket owner.
    */
   static std::shared_ptr<AsyncSocket>
   Wrap(std::shared_ptr<ITransport> transport, NativeSocket handle);
   /**
    * @brief Construct a socket owner and set the socket nonblocking.
    *
    * @param readiness Readiness service, which must outlive this object and its operations.
    * @param socket Valid native socket; ownership transfers on successful construction.
    *
    * @note Read and Write require this object to be owned by a shared pointer.
    */
   AsyncSocket(SocketReadiness& readiness, NativeSocket socket);
   /** @brief Close the owned socket after outstanding operations release their ownership. */
   ~AsyncSocket();

   /** @brief Socket ownership cannot be copied. */
   AsyncSocket(AsyncSocket const&) = delete;
   /** @brief Socket ownership cannot be copy-assigned. */
   AsyncSocket& operator=(AsyncSocket const&) = delete;
   AsyncSocket(AsyncSocket&&)                 = delete;
   AsyncSocket& operator=(AsyncSocket&&)      = delete;

   /**
    * @brief Read available bytes asynchronously.
    *
    * @return A promise containing the bytes read, or an empty string on EOF.
    *
    * @note Only one read may be outstanding at a time.
    */
   [[nodiscard]] Promise<std::string> Read();
   /**
    * @brief Write all bytes asynchronously, waiting for writable readiness as necessary.
    *
    * @param data Bytes to send, retained until the operation completes.
    *
    * @return A promise resolved when all bytes are written or rejected on failure.
    *
    * @note Only one write may be outstanding at a time.
    */
   [[nodiscard]] Promise<void> Write(std::string data);
   /**
    * @brief Write several buffers as one stream, coalescing them into one send where possible.
    *
    * This is the write path for a caller that already has its output split into pieces - HTTP
    * headers plus body, or a run of queued WebSocket frames - and would otherwise concatenate them.
    *
    * @param parts Buffers to send, moved in and retained until the operation completes.
    *
    * @return A promise resolved when every byte is written or rejected on failure.
    *
    * @note Only one write may be outstanding at a time, and only one of `Write`/`WriteMany`.
    */
   [[nodiscard]] Promise<void> WriteMany(std::vector<std::string> parts);

   /**
    * @brief Bound every following read by one overall deadline rather than one per stall.
    *
    * @param budget Time from now within which the read(s) must complete; zero clears the bound.
    *
    * @see ITransport::SetReadDeadline
    */
   void SetReadDeadline(Duration budget) noexcept;
   /**
    * @brief Prevent further I/O and cancel pending readiness waits.
    *
    * @note Await outstanding operations before destroying the readiness service.
    */
   void Stop();

   /** @brief Application protocol negotiated by TLS (ALPN), or empty when none/plain. */
   [[nodiscard]] std::string_view NegotiatedProtocol() const noexcept;

private:
   /**
    * @brief Construct from an existing transport, bypassing the plain-socket path.
    *
    * @param handle Native handle the transport reads and writes, used for cancellation.
    * @param transport Byte stream to use; ownership transfers.
    */
   AsyncSocket(NativeSocket handle, std::shared_ptr<ITransport> transport);

   class Operation;
   /**
    * @brief Execute a read while retaining socket ownership across suspension.
    *
    * @param self Socket owner.
    *
    * @return A promise containing received bytes, or an empty string on EOF.
    */
   static Promise<std::string> ReadImpl(std::shared_ptr<AsyncSocket> self);
   /**
    * @brief Execute a complete write while retaining socket ownership across suspension.
    *
    * @param self Socket owner.
    * @param data Bytes to send.
    *
    * @return A promise resolved after the bytes are sent.
    */
   static Promise<void> WriteImpl(std::shared_ptr<AsyncSocket> self, std::string data);

   /**
    * @brief Execute a complete gathered write while retaining socket ownership across suspension.
    *
    * @param self Socket owner.
    * @param parts Buffers to send, moved in and retained until written.
    *
    * @return A promise resolved after every byte is sent.
    */
   static Promise<void>
   WriteManyImpl(std::shared_ptr<AsyncSocket> self, std::vector<std::string> parts);

   std::shared_ptr<ITransport> transport_;
   std::mutex                  mutex_;
   bool                        stopped_{};
   bool                        reading_{};
   bool                        writing_{};
};

}  // namespace transport
