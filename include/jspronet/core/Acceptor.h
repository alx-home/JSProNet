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
#include <jspronet/core/SocketPlatform.h>
#include <jspronet/core/SocketReadiness.h>

#include <promise/promise.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <unordered_map>

namespace transport {

/**
 * @brief Opaque per-peer identity used for `ConnectionPolicy::max_per_peer_` accounting.
 *
 * An IPv4 peer is its 32-bit address in host order, so existing values are unchanged. A native
 * IPv6 peer is a 64-bit hash of its 16-byte address with the top bit set, which keeps it disjoint
 * from every IPv4 key. An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) maps to the IPv4 key, so a
 * dual-stack listener counts both spellings of the same peer together.
 */
using PeerKey = std::uint64_t;

/**
 * @brief Why an accept attempt produced no connection.
 */
enum class AcceptOutcome {
   /** @brief A connection was accepted. */
   CONNECTED,
   /** @brief No connection was waiting; the listener is still healthy. */
   EMPTY,
   /** @brief The process ran out of descriptors; the loop must back off before retrying. */
   EXHAUSTED,
   /** @brief The listener has been stopped. */
   STOPPED,
};

/**
 * @brief Accepted connection, or the reason there is none.
 */
struct AcceptResult {
   /** @brief Outcome of the attempt. */
   AcceptOutcome outcome_{AcceptOutcome::EMPTY};
   /** @brief Accepted handle; valid only when `outcome_ == CONNECTED`. */
   NativeSocket socket_{SocketPlatform::INVALID};
   /** @brief Peer identity, for per-peer accounting; see @ref PeerKey. */
   PeerKey peer_{};
   /**
    * @brief Whether the connection was admitted past the ceiling.
    *
    * The caller should answer `503 Service Unavailable` and close it; it is not counted in
    * `Acceptor::Connections()`.
    */
   bool over_limit_{};
};

/**
 * @brief Accept loop that survives descriptor exhaustion and bounded resources.
 *
 * A bare `Accept`-until-`INVALID` loop is unsafe in production: when the process hits its
 * descriptor limit every `accept` fails, the readiness wait on the listener stays readable, and the
 * loop spins at 100 % CPU. This wrapper turns that into a bounded back-off, keeps a connection
 * count, and refuses work beyond a configured ceiling instead of degrading unpredictably.
 */
class Acceptor {
public:
   /**
    * @brief Start accepting on a listener.
    *
    * @param readiness Readiness service used to wait for incoming connections.
    * @param listener Nonblocking listening socket; this object owns it.
    * @param policy Connection limits and back-off behaviour.
    */
   Acceptor(
     SocketReadiness& readiness,
     NativeSocket     listener,
     ConnectionPolicy policy = ConnectionPolicy::Default()
   ) noexcept(false);

   /** @brief Close the listener and refuse further connections. */
   ~Acceptor();

   Acceptor(Acceptor const&)            = delete;
   Acceptor& operator=(Acceptor const&) = delete;

   /**
    * @brief Accept the next pending connection, draining the backlog first.
    *
    * @return The connection, or the reason there is none. Never blocks.
    *
    * @throws std::system_error for a listener error that is not descriptor exhaustion.
    */
   [[nodiscard]] AcceptResult Next() noexcept(false);

   /**
    * @brief Wait until the listener has something to accept and try once.
    *
    * @return The outcome of that single attempt.
    *
    * @note `EXHAUSTED` still sets the back-off; the caller decides whether to sleep or to stop
    *       accepting until connections close.
    */
   [[nodiscard]] WPromise<AcceptResult> WaitNext() noexcept(false);

   /**
    * @brief Record that a connection closed, freeing a slot.
    *
    * @param peer Peer address the connection came from. Passing it is what keeps
    *        `ConnectionPolicy::max_per_peer_` from locking a peer out forever: the count has to
    * fall with the connection, not only rise.
    *
    * @return The number of live connections after the decrement.
    */
   std::size_t Released(PeerKey peer) noexcept;

   /**
    * @brief How long the loop should wait before retrying after `EXHAUSTED`.
    *
    * Starts at a few milliseconds and doubles up to `ConnectionPolicy::accept_backoff_`, so a
    * transient spike recovers immediately while a persistent exhaustion costs no CPU.
    *
    * @return The current back-off.
    */
   [[nodiscard]] Duration Backoff() const noexcept { return backoff_; }

   /** @brief Stop accepting and close the listener. */
   void Stop() noexcept;

   /**
    * @brief Whether the acceptor is stopping.
    *
    * @return True once `Stop()` ran.
    */
   [[nodiscard]] bool Stopped() const noexcept { return stopped_.load(); }

   /**
    * @brief Number of connections currently admitted.
    *
    * @return The live count.
    */
   [[nodiscard]] std::size_t Connections() const noexcept { return connections_.load(); }

   /**
    * @brief Listener handle, for a caller that wants to poll it directly.
    *
    * @return The listening socket.
    */
   [[nodiscard]] NativeSocket Handle() const noexcept { return listener_; }

private:
   /**
    * @brief Try to accept once and classify the failure.
    *
    * @param peer Receives the peer address when a connection is accepted.
    *
    * @return The outcome and, on success, the accepted handle.
    */
   AcceptOutcome TryAccept(NativeSocket& socket, PeerKey& peer) noexcept(false);

   /**
    * @brief Whether one more connection from `peer` would exceed `policy_.max_per_peer_`.
    *
    * @param peer Peer address, as returned by `TryAccept`.
    *
    * @return True when the peer already holds the maximum.
    */
   [[nodiscard]] bool PerPeerExceeded(PeerKey peer) noexcept;

   SocketReadiness&         readiness_;
   NativeSocket             listener_;
   ConnectionPolicy         policy_{};
   std::atomic<std::size_t> connections_{0};
   std::atomic<bool>        stopped_{false};
   Duration                 backoff_{};

   /**
    * @brief Live connections per peer address.
    *
    * `max_per_peer_` was declared and never read, which is worse than absent: it reads as a limit
    * that is enforced. One peer opening thousands of connections is the cheapest denial of service
    * against a server with a connection ceiling, so the count is kept per address.
    *
    * Not atomic and not lock-free: `TryAccept` and `Released` are called from the accept thread and
    * from whichever thread finishes a connection, so the map is mutex-guarded. Accepting is one
    * syscall per connection; a mutex around a hash lookup does not change its order.
    */
   std::mutex                               peers_mutex_{};
   std::unordered_map<PeerKey, std::size_t> peers_{};
};

}  // namespace transport
