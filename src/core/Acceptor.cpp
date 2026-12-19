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

#include <jspronet/core/Acceptor.h>

#include <jspronet/core/Observability.h>

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <fcntl.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#   include <unistd.h>
#endif

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace transport {

/** @brief Internal accounting state shared between an acceptor and its connection slots. */
struct ConnectionSlot::State {
   /** @brief Guards both counters so they always change together and stay consistent. */
   std::mutex mutex_{};
   /** @brief Live admitted connections per peer address. */
   std::unordered_map<PeerKey, std::size_t, PeerKeyHash> peers_{};
   /** @brief Live admitted connections across all peers. */
   std::size_t connections_{0};
};

/**
 * @brief Derived helper that exposes the private `ConnectionSlot` constructor to
 * `std::make_shared`.
 *
 * The enabler idiom keeps slot creation inside a smart pointer without exposing a public
 * constructor that could be handed a null state.
 */
class ConnectionSlotEnabler : public ConnectionSlot {
public:
   ConnectionSlotEnabler(std::shared_ptr<State> state, PeerKey peer) noexcept
      : ConnectionSlot(std::move(state), peer) {}
};

namespace {

/** @brief Maximum number of excess connections discarded in a single `Next()` call. */
constexpr std::size_t MAX_DISCARDED_PER_CALL = 64;

#ifdef _WIN32
using AddressLength = int;
#else
using AddressLength = socklen_t;
#endif

/** @brief Whether an accept error means the process is out of descriptors or buffers. */
bool
IsExhaustion(int error) noexcept {
#ifdef _WIN32
   return (error == WSAEMFILE) || (error == WSAENOBUFS);
#else
   return (error == EMFILE) || (error == ENFILE) || (error == ENOBUFS) || (error == ENOMEM);
#endif
}

/** @brief Whether an accepted connection was aborted before it could be returned. */
bool
IsAborted(int error) noexcept {
#ifdef _WIN32
   return (error == WSAECONNABORTED) || (error == WSAECONNRESET);
#else
   return (error == ECONNABORTED) || (error == ECONNRESET);
#endif
}

/** @brief Whether the listener simply has nothing pending right now. */
bool
IsEmpty(int error) noexcept {
#ifdef _WIN32
   return error == WSAEWOULDBLOCK;
#else
   return (error == EAGAIN) || (error == EWOULDBLOCK);
#endif
}

#ifndef _WIN32
/**
 * @brief Apply the POSIX descriptor flags an accepted socket must carry.
 *
 * Nonblocking mode and close-on-exec are set at accept time on Linux (`accept4`). This fallback
 * covers an `accept4` that reports `ENOSYS` and every other POSIX system.
 */
void
ConfigureAccepted(NativeSocket socket) noexcept(false) {
   // Signal-heavy processes can interrupt fcntl; retry those just as accept does, and treat only
   // a persistent or real error as fatal.
   auto const set_flags = [socket](int command) {
      for (;;) {
         auto const result = fcntl(socket, command);
         if (result != -1) {
            return result;
         }

         auto const error = SocketPlatform::LastError();
         if (SocketPlatform::Interrupted(error)) {
            continue;
         }

         throw std::system_error(error, std::system_category(), "fcntl");
      }
   };

   auto const status = set_flags(F_GETFL);
   for (;;) {
      if (fcntl(socket, F_SETFL, status | O_NONBLOCK) != -1) {
         break;
      }

      auto const error = SocketPlatform::LastError();
      if (SocketPlatform::Interrupted(error)) {
         continue;
      }

      throw std::system_error(error, std::system_category(), "fcntl");
   }

   auto const descriptor = set_flags(F_GETFD);
   for (;;) {
      if (fcntl(socket, F_SETFD, descriptor | FD_CLOEXEC) != -1) {
         break;
      }

      auto const error = SocketPlatform::LastError();
      if (SocketPlatform::Interrupted(error)) {
         continue;
      }

      throw std::system_error(error, std::system_category(), "fcntl");
   }
}
#endif

/** @brief Accept one connection with nonblocking and close-on-exec flags applied as early as
 * possible. */
NativeSocket
AcceptOne(NativeSocket listener, sockaddr* address, AddressLength* length) noexcept(false) {
#ifdef _WIN32
   return static_cast<NativeSocket>(::accept(listener, address, length));
#else
#   if defined(__linux__) && defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
   auto const flagged =
     static_cast<NativeSocket>(::accept4(listener, address, length, SOCK_NONBLOCK | SOCK_CLOEXEC));
   if (flagged >= 0 || errno != ENOSYS) {
      return flagged;
   }
#   endif

   auto const client = static_cast<NativeSocket>(::accept(listener, address, length));
   if (client < 0) {
      return client;
   }

   try {
      ConfigureAccepted(client);
   } catch (...) {
      SocketPlatform::Close(client);
      throw;
   }

   return client;
#endif
}

/** @brief Turn an accepted peer endpoint into its per-peer accounting key. */
PeerKey
PeerKeyOf(sockaddr_storage const& endpoint) noexcept {
   PeerKey key{};
   if (endpoint.ss_family == AF_INET6) {
      auto const* const v6    = reinterpret_cast<sockaddr_in6 const*>(&endpoint);
      auto const* const bytes = reinterpret_cast<unsigned char const*>(&v6->sin6_addr);
      if (IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr) != 0) {
         key.family_ = 4;
         std::memcpy(key.address_.data(), bytes + 12, 4);
         return key;
      }

      key.family_ = 6;
      std::memcpy(key.address_.data(), bytes, 16);
      key.scope_id_ = v6->sin6_scope_id;
      return key;
   }

   auto const* const v4 = reinterpret_cast<sockaddr_in const*>(&endpoint);
   key.family_          = 4;
   std::memcpy(key.address_.data(), &v4->sin_addr, 4);
   return key;
}

}  // namespace

std::size_t
PeerKeyHash::operator()(PeerKey const& key) const noexcept {
   std::uint64_t hash = 14695981039346656037ULL;
   auto const    mix  = [&hash](std::uint8_t byte) {
      hash ^= byte;
      hash *= 1099511628211ULL;
   };

   mix(key.family_);
   for (auto const byte : key.address_) {
      mix(byte);
   }
   for (int shift = 0; shift < 32; shift += 8) {
      mix(static_cast<std::uint8_t>((key.scope_id_ >> shift) & 0xFFu));
   }

   return static_cast<std::size_t>(hash);
}

ConnectionSlot::ConnectionSlot(std::shared_ptr<State> state, PeerKey peer) noexcept
   : state_{std::move(state)}
   , peer_{peer} {}

ConnectionSlot::~ConnectionSlot() { static_cast<void>(Release()); }

std::optional<std::size_t>
ConnectionSlot::Release() noexcept {
   if (released_.exchange(true, std::memory_order_acq_rel)) {
      return std::nullopt;
   }

   auto const state = std::move(state_);

   std::scoped_lock lock{state->mutex_};
   auto const       it = state->peers_.find(peer_);
   assert(it != state->peers_.end());

   if (--it->second == 0) {
      state->peers_.erase(it);
   }
   --state->connections_;

   return state->connections_;
}

Acceptor::Acceptor(SocketReadiness& readiness, NativeSocket listener, ConnectionPolicy policy)
   : readiness_{readiness}
   , listener_{listener}
   , policy_{std::move(policy)} {
   if (!SocketPlatform::Valid(listener)) {
      throw std::invalid_argument("Invalid listener");
   }

   if (policy_.accept_backoff_ <= Duration::zero()) {
      throw std::invalid_argument("ConnectionPolicy::accept_backoff_ must be positive");
   }

   initial_backoff_ = policy_.accept_backoff_initial_ > Duration::zero()
                        ? policy_.accept_backoff_initial_
                        : Duration{1};
   initial_backoff_ = std::min(initial_backoff_, policy_.accept_backoff_);
   backoff_.store(initial_backoff_, std::memory_order_relaxed);
   accounting_ = std::make_shared<ConnectionSlot::State>();
}

Acceptor::~Acceptor() {
   // The listener is closed here rather than in Stop(): Stop() may run while a session is still
   // releasing its socket, and closing the listener early would make a concurrent accept fail.
   SocketPlatform::Close(listener_);
}

void
Acceptor::Stop() noexcept {
   if (stopped_.exchange(true, std::memory_order_acq_rel)) {
      return;
   }

   // Cancel is noexcept and contains allocation failures internally; the stopped flag still
   // stops every later accept attempt.
   readiness_.Cancel(listener_);
}

std::size_t
Acceptor::Released(PeerKey peer) noexcept {
   auto const state = accounting_;

   // Both counters change under one lock. The global count is only decremented when the peer has
   // a counted connection to give back, so a release for an unknown peer cannot take another
   // connection's slot.
   std::scoped_lock lock{state->mutex_};
   auto const       it = state->peers_.find(peer);
   assert(it != state->peers_.end());

   // Decremented first: a peer whose last connection closes must be able to connect again, and
   // a map entry that reached zero is erased rather than kept, so a long-running server does not
   // accumulate one entry per address it has ever seen.
   if (--it->second == 0) {
      state->peers_.erase(it);
   }

   --state->connections_;
   return state->connections_;
}

bool
Acceptor::OverLimit(PeerKey peer) noexcept {
   auto const state = accounting_;

   std::scoped_lock lock{state->mutex_};
   if (state->connections_ > policy_.max_connections_) {
      return true;
   }

   if (policy_.max_per_peer_ == 0) {
      return false;  // zero means unlimited, not "refuse everything"
   }

   auto const it = state->peers_.find(peer);
   assert(it != state->peers_.end());
   // `TryAccept` already counted the connection being admitted, so the peer holds its maximum
   // exactly when that count has gone past it: `max_per_peer_` connections are allowed, not one
   // fewer.
   return it->second > policy_.max_per_peer_;
}

void
Acceptor::ResetBackoff() noexcept {
   backoff_.store(initial_backoff_, std::memory_order_release);
}

void
Acceptor::GrowBackoff() noexcept {
   auto const current = backoff_.load(std::memory_order_relaxed);
   auto const cap     = policy_.accept_backoff_;
   if (current >= cap) {
      backoff_.store(cap, std::memory_order_release);
      return;
   }

   // Compare against half the cap before doubling so the multiplication cannot overflow.
   auto const next = current <= cap / 2 ? std::min(current + current, cap) : cap;
   backoff_.store(next, std::memory_order_release);
}

AcceptOutcome
Acceptor::TryAccept(NativeSocket& socket, PeerKey& peer) noexcept(false) {
   for (;;) {
      sockaddr_storage address{};
      AddressLength    length = sizeof(address);

      auto const client = AcceptOne(listener_, reinterpret_cast<sockaddr*>(&address), &length);
      if (SocketPlatform::Valid(client)) {
         // Keep the descriptor in an owner until the bookkeeping has succeeded: if allocating the
         // per-peer entry throws, the handle is closed and neither counter has moved yet.
         SocketPlatform::Socket holder{client};
         auto const             key = PeerKeyOf(address);

         {
            std::scoped_lock lock{accounting_->mutex_};
            ++accounting_->peers_[key];
            ++accounting_->connections_;
         }

         peer   = key;
         socket = holder.Release();
         return AcceptOutcome::CONNECTED;
      }

      int const error = SocketPlatform::LastError();

      // A signal or a connection aborted before it could be returned is transient: try the next
      // queued connection instead of failing the listener or reporting an empty queue.
      if (SocketPlatform::Interrupted(error) || IsAborted(error)) {
         continue;
      }

      if (IsExhaustion(error)) {
         return AcceptOutcome::EXHAUSTED;
      }

      if (IsEmpty(error)) {
         return AcceptOutcome::EMPTY;
      }

      // Anything else is a real listener failure; surfacing it beats spinning on it silently.
      throw std::system_error(error, std::system_category(), "TCP accept");
   }
}

AcceptResult
Acceptor::Next() noexcept(false) {
   // Drain the backlog: with a level-triggered poller a full queue makes every cycle return at
   // once, so take everything pending instead of one connection per wake-up. The loop only
   // repeats for connections discarded outright, and that repetition is bounded so a flood cannot
   // keep Stop() or other work waiting.
   for (std::size_t discarded = 0;;) {
      if (Stopped()) {
         return AcceptResult{.outcome_ = AcceptOutcome::STOPPED};
      }

      NativeSocket client{SocketPlatform::INVALID};
      PeerKey      peer{};
      auto const   outcome = TryAccept(client, peer);

      if (outcome == AcceptOutcome::EXHAUSTED) {
         GrowBackoff();
         return AcceptResult{.outcome_ = outcome};
      }

      if (outcome == AcceptOutcome::EMPTY) {
         ResetBackoff();
         return AcceptResult{.outcome_ = outcome};
      }

      ResetBackoff();

      // Over either ceiling: the global connection count, or this peer's share of it. One address
      // opening thousands of connections is the cheapest denial of service against a server with a
      // total cap, so the per-peer limit is enforced at the same point. The slot was already
      // counted, so give it back, then either hand the connection to the caller to answer 503 or
      // close it outright - never leave it queued, which would silently drop SYNs for every other
      // client.
      if (OverLimit(peer)) {
         static_cast<void>(Released(peer));
         if (!policy_.shed_with_503_) {
            SocketPlatform::Close(client);
            if (++discarded >= MAX_DISCARDED_PER_CALL) {
               return AcceptResult{.outcome_ = AcceptOutcome::EMPTY};
            }
            continue;
         }

         return AcceptResult{
           .outcome_    = AcceptOutcome::CONNECTED,
           .socket_     = client,
           .peer_       = peer,
           .over_limit_ = true,
         };
      }

      std::shared_ptr<ConnectionSlot> slot{};
      try {
         slot = std::make_shared<ConnectionSlotEnabler>(accounting_, peer);
      } catch (...) {
         static_cast<void>(Released(peer));
         SocketPlatform::Close(client);
         throw;
      }

      return AcceptResult{
        .outcome_ = AcceptOutcome::CONNECTED,
        .socket_  = client,
        .peer_    = peer,
        .slot_    = std::move(slot),
      };
   }
}

std::size_t
Acceptor::Connections() const noexcept {
   auto const state = accounting_;

   std::scoped_lock lock{state->mutex_};
   return state->connections_;
}

WPromise<AcceptResult>
Acceptor::WaitNext() noexcept(false) {
   auto impl = [this]() -> Promise<AcceptResult> {
      if (Stopped()) {
         co_return AcceptResult{.outcome_ = AcceptOutcome::STOPPED};
      }

      // `SocketReadiness::Wait` registers its waiter eagerly, which leaves a window: a `Stop()`
      // that lands between the check above and this call delivers its cancellation to an empty
      // registry, and the waiter created here then waits for a connection that is never coming - so
      // `Run()` never returns and shutdown hangs. Re-checking after registration closes it, and
      // cancelling is safe at this point because the waiter exists.
      auto wait = readiness_.Wait(listener_, SocketReadiness::Event::READ);
      if (Stopped()) {
         readiness_.Cancel(listener_);
      }

      try {
         co_await wait;
      } catch (...) {
         // A cancellation caused by Stop() is the documented way for the accept loop to end, so
         // it resolves with STOPPED rather than rejecting the caller's promise.
         if (Stopped()) {
            co_return AcceptResult{.outcome_ = AcceptOutcome::STOPPED};
         }
         throw;
      }

      co_return Next();
   };

   return WPromise<AcceptResult>{std::move(impl)};
}

}  // namespace transport
