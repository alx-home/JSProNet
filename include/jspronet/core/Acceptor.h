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

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>

namespace transport {

class Acceptor;
class ConnectionSlot;

/** @brief Length in bytes of an IPv6 address. */
constexpr std::size_t IPV6_ADDRESS_BYTES = 16;

/**
 * @brief Opaque per-peer identity used for `ConnectionPolicy::max_per_peer_` accounting.
 *
 * The key carries the full address: the address family, all sixteen address bytes for IPv6 and
 * the scope identifier for scoped addresses such as link-local ones. Nothing is hashed away, so
 * two peers can never collide. An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) maps to the IPv4
 * key, so a dual-stack listener counts both spellings of the same peer together.
 */
struct PeerKey {
   /** @brief Address family: 4 for IPv4, 6 for IPv6, 0 for an unset key. */
   std::uint8_t family_{0};
   /** @brief Network-order address bytes; IPv4 uses the first four, the rest stay zero. */
   std::array<std::uint8_t, IPV6_ADDRESS_BYTES> address_{};
   /** @brief IPv6 scope identifier, zero when not scoped. */
   std::uint32_t scope_id_{0};

   /** @brief Two keys are equal when their family, address and scope are equal. */
   [[nodiscard]] friend constexpr bool operator==(PeerKey const&, PeerKey const&) noexcept =
     default;
};

/** @brief Hash functor for `PeerKey`; mixes every byte of the key. */
struct PeerKeyHash {
   /**
    * @brief Hash a peer key.
    *
    * @param key Key to hash.
    *
    * @return A hash over the family, address bytes and scope identifier.
    */
   [[nodiscard]] std::size_t operator()(PeerKey const& key) const noexcept;
};

/**
 * @brief One-shot ownership token for a connection's accounting slot.
 *
 * An accepted connection holds one slot in both the global and the per-peer counts. The token
 * returns that slot exactly once: releasing it through `Release()` and letting it be destroyed, or
 * calling `Release()` twice, cannot decrement the counters twice. Shed connections come with no
 * token, because their slot was returned before the connection was handed over.
 *
 * @note The token is copyable through `std::shared_ptr` semantics; all copies share the same
 *       one-shot state.
 */
class ConnectionSlot {
public:
   /** @brief Release the slot if it has not been released yet. */
   ~ConnectionSlot();

   ConnectionSlot(ConnectionSlot const&)            = delete;
   ConnectionSlot& operator=(ConnectionSlot const&) = delete;
   ConnectionSlot(ConnectionSlot&&)                 = delete;
   ConnectionSlot& operator=(ConnectionSlot&&)      = delete;

   /**
    * @brief Return the slot, once.
    *
    * @return The number of live connections after the release, or `std::nullopt` when the slot
    *         was already released.
    */
   [[nodiscard]] std::optional<std::size_t> Release() noexcept;

private:
   friend class Acceptor;
   friend class ConnectionSlotEnabler;

   /** @brief Internal accounting state shared with the acceptor; defined in the implementation. */
   struct State;

   /**
    * @brief Create a token for one admitted connection.
    *
    * @param state Shared accounting state; must not be null.
    * @param peer Peer the connection came from.
    */
   ConnectionSlot(std::shared_ptr<State> state, PeerKey peer) noexcept;

   std::shared_ptr<State> state_{};
   PeerKey                peer_{};
   std::atomic<bool>      released_{false};
};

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
   /**
    * @brief One-shot slot token for an admitted connection.
    *
    * Present when `outcome_ == CONNECTED` and `!over_limit_`; null otherwise. Passing the token
    * to the session that owns the connection, or releasing it, returns the slot exactly once: a
    * duplicate release cannot decrement another connection's slot.
    */
   std::shared_ptr<ConnectionSlot> slot_{};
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

   /** @brief Close the listener. */
   ~Acceptor();

   Acceptor(Acceptor const&)            = delete;
   Acceptor& operator=(Acceptor const&) = delete;
   Acceptor(Acceptor&&)                 = delete;
   Acceptor& operator=(Acceptor&&)      = delete;

   /**
    * @brief Accept the next pending connection, draining the backlog first.
    *
    * Discarding over-limit connections when `shed_with_503_` is off stops after a bounded number
    * per call so a sustained flood cannot keep `Stop()` or other work waiting. Interrupted and
    * aborted accepts are retried; descriptor exhaustion is reported as `EXHAUSTED` with a grown
    * back-off; a successful accept resets it.
    *
    * @return The connection, or the reason there is none. Never blocks.
    *
    * @throws std::system_error for a listener error that is not descriptor exhaustion,
    *         interruption or an aborted connection.
    */
   [[nodiscard]] AcceptResult Next() noexcept(false);

   /**
    * @brief Wait until the listener has something to accept and try once.
    *
    * A cancellation caused by `Stop()` while this wait is pending resolves with `STOPPED` rather
    * than rejecting.
    *
    * @return The outcome of that single attempt.
    *
    * @note `EXHAUSTED` still grows the back-off; the caller decides whether to sleep or to stop
    *       accepting until connections close.
    */
   [[nodiscard]] Promise<AcceptResult> WaitNext() noexcept(false);

   /**
    * @brief How long the loop should wait before retrying after `EXHAUSTED`.
    *
    * Starts at `ConnectionPolicy::accept_backoff_initial_` and doubles on every exhaustion up to
    * `ConnectionPolicy::accept_backoff_`. A successful accept or an empty queue resets it, so a
    * transient spike recovers immediately while a persistent exhaustion costs no CPU.
    *
    * @return The current back-off.
    */
   [[nodiscard]] Duration Backoff() const noexcept {
      return backoff_.load(std::memory_order_acquire);
   }

   /**
    * @brief Stop accepting.
    *
    * Cancels a pending `WaitNext()` (which resolves with `STOPPED`) and makes every later `Next()`
    * return `STOPPED`. The listening socket itself stays open until this object is destroyed, so a
    * concurrent accept cannot race a close of its descriptor.
    */
   void Stop() noexcept;

   /**
    * @brief Whether the acceptor is stopping.
    *
    * @return True once `Stop()` ran.
    */
   [[nodiscard]] bool Stopped() const noexcept { return stopped_.load(std::memory_order_acquire); }

   /**
    * @brief Number of connections currently admitted.
    *
    * @return The live count.
    */
   [[nodiscard]] std::size_t Connections() const noexcept;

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
    * @brief Decide what to do with a freshly accepted connection.
    *
    * @param client Accepted handle; closed when the connection is refused.
    * @param peer Peer identity, as returned by `TryAccept`.
    * @param discarded Number of connections discarded by this `Next()` call; incremented when a
    *                  shed connection is closed instead of handed to the caller.
    *
    * @return The result to surface, or `std::nullopt` when the connection was discarded and the
    *         caller should accept the next one.
    */
   [[nodiscard]] std::optional<AcceptResult>
   Admit(NativeSocket client, PeerKey peer, std::size_t& discarded) noexcept(false);

   /**
    * @brief Whether admitting one more connection from `peer` would exceed a ceiling.
    *
    * @param peer Peer address, as returned by `TryAccept`.
    *
    * @return True when the global or the per-peer maximum is exceeded.
    */
   [[nodiscard]] bool OverLimit(PeerKey peer) noexcept;

   /**
    * @brief Record that a counted connection from `peer` closed, releasing its slot.
    *
    * Internal rollback path for an accepted connection that is about to be refused; runtime
    * callers release through the one-shot `ConnectionSlot` token carried by `AcceptResult`.
    */
   std::size_t Released(PeerKey peer) noexcept;

   /** @brief Restore the back-off to its initial value after a successful accept or empty queue. */
   void ResetBackoff() noexcept;

   /** @brief Double the back-off, capped at `policy_.accept_backoff_`. */
   void GrowBackoff() noexcept;

   SocketReadiness&                       readiness_;
   NativeSocket                           listener_;
   ConnectionPolicy                       policy_{};
   std::shared_ptr<ConnectionSlot::State> accounting_{};
   std::atomic<bool>                      stopped_{false};
   Duration                               initial_backoff_{};
   std::atomic<Duration>                  backoff_{};
};

}  // namespace transport
