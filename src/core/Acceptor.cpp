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

#ifdef _WIN32
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#endif

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <system_error>

namespace transport {
namespace {

/** @brief Whether an accept error means the process is out of descriptors or buffers. */
bool
IsExhaustion(int error) noexcept {
#ifdef _WIN32
   return (error == WSAEMFILE) || (error == WSAENOBUFS);
#else
   return (error == EMFILE) || (error == ENFILE) || (error == ENOBUFS) || (error == ENOMEM);
#endif
}

/** @brief Whether the listener simply has nothing pending right now. */
bool
IsEmpty(int error) noexcept {
#ifdef _WIN32
   return (error == WSAEWOULDBLOCK) || (error == WSAECONNABORTED) || (error == WSAECONNRESET);
#else
   return (error == EAGAIN) || (error == EWOULDBLOCK) || (error == ECONNABORTED)
          || (error == ECONNRESET);
#endif
}

/** @brief FNV-1a hash of an IPv6 address, with the top bit set to stay disjoint from IPv4 keys. */
PeerKey
HashIpv6(unsigned char const* bytes) noexcept {
   std::uint64_t hash = 14695981039346656037ULL;
   for (std::size_t i = 0; i < 16; ++i) {
      hash ^= bytes[i];
      hash *= 1099511628211ULL;
   }

   return hash | 0x8000000000000000ULL;
}

/** @brief Turn an accepted peer endpoint into its per-peer accounting key. */
PeerKey
PeerKeyOf(sockaddr_storage const& endpoint) noexcept {
   if (endpoint.ss_family == AF_INET6) {
      auto const* const v6    = reinterpret_cast<sockaddr_in6 const*>(&endpoint);
      auto const* const bytes = reinterpret_cast<unsigned char const*>(&v6->sin6_addr);
      if (IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr) != 0) {
         std::uint32_t address = 0;
         std::memcpy(&address, bytes + 12, sizeof(address));
         return ntohl(address);
      }

      return HashIpv6(bytes);
   }

   auto const* const v4 = reinterpret_cast<sockaddr_in const*>(&endpoint);
   return ntohl(v4->sin_addr.s_addr);
}

}  // namespace

Acceptor::Acceptor(SocketReadiness& readiness, NativeSocket listener, ConnectionPolicy policy)
   : readiness_{readiness}
   , listener_{listener}
   , policy_{std::move(policy)} {
   if (!SocketPlatform::Valid(listener)) {
      throw std::invalid_argument("Invalid listener");
   }

   backoff_ = policy_.accept_backoff_;
}

Acceptor::~Acceptor() {
   // The listener is closed here rather than in Stop(): Stop() may run while a session is still
   // releasing its socket, and closing the listener early would make a concurrent accept fail.
   SocketPlatform::Close(listener_);
}

void
Acceptor::Stop() noexcept {
   if (stopped_.exchange(true)) {
      return;
   }

   readiness_.Cancel(listener_);
}

std::size_t
Acceptor::Released(PeerKey peer) noexcept {
   {
      // Decremented first: a peer whose last connection closes must be able to connect again, and
      // a map entry that reached zero is erased rather than kept, so a long-running server does not
      // accumulate one entry per address it has ever seen.
      std::scoped_lock lock{peers_mutex_};
      if (auto const it = peers_.find(peer); it != peers_.end()) {
         if (--it->second == 0) {
            peers_.erase(it);
         }
      }
   }

   // Sessions finish concurrently on several threads, so the decrement must be an atomic
   // read-modify-write: a load/store pair lets two closers read the same count and lose one
   // decrement, leaving `Connections()` stuck above zero after every socket is gone.
   auto live = connections_.load(std::memory_order_acquire);
   while (live != 0) {
      if (
        connections_.compare_exchange_weak(
          live, live - 1, std::memory_order_acq_rel, std::memory_order_acquire
        )
      ) {
         return live - 1;
      }
   }

   return 0;
}

bool
Acceptor::PerPeerExceeded(PeerKey peer) noexcept {
   if (policy_.max_per_peer_ == 0) {
      return false;  // zero means unlimited, not "refuse everything"
   }

   std::scoped_lock lock{peers_mutex_};
   auto const       it = peers_.find(peer);
   // `TryAccept` already counted the connection being admitted, so the peer holds its maximum
   // exactly when that count has gone past it: `max_per_peer_` connections are allowed, not one
   // fewer.
   return it != peers_.end() && it->second > policy_.max_per_peer_;
}

AcceptOutcome
Acceptor::TryAccept(NativeSocket& socket, PeerKey& peer) noexcept(false) {
   sockaddr_storage address{};
#ifdef _WIN32
   int length = sizeof(address);
#else
   socklen_t length = sizeof(address);
#endif

   auto const client =
     static_cast<NativeSocket>(accept(listener_, reinterpret_cast<sockaddr*>(&address), &length));

   if (SocketPlatform::Valid(client)) {
      socket = client;
      peer   = PeerKeyOf(address);
      ++connections_;

      {
         std::scoped_lock lock{peers_mutex_};
         ++peers_[peer];
      }

      return AcceptOutcome::CONNECTED;
   }

   int const error = SocketPlatform::LastError();

   if (IsExhaustion(error)) {
      return AcceptOutcome::EXHAUSTED;
   }

   if (IsEmpty(error)) {
      return AcceptOutcome::EMPTY;
   }

   // Anything else is a real listener failure; surfacing it beats spinning on it silently.
   throw std::system_error(error, std::system_category(), "TCP accept");
}

AcceptResult
Acceptor::Next() noexcept(false) {
   if (stopped_.load()) {
      return AcceptResult{.outcome_ = AcceptOutcome::STOPPED};
   }

   // Drain the backlog: with a level-triggered poller a full queue makes every cycle return at
   // once, so take everything pending instead of one connection per wake-up.
   for (;;) {
      NativeSocket client{SocketPlatform::INVALID};
      PeerKey      peer{};
      auto const   outcome = TryAccept(client, peer);

      if (outcome == AcceptOutcome::EXHAUSTED) {
         // Double the back-off up to the ceiling; a successful accept resets it below.
         backoff_ = std::min(backoff_ * 2, policy_.accept_backoff_);
         return AcceptResult{.outcome_ = outcome};
      }

      if (outcome == AcceptOutcome::EMPTY) {
         backoff_ = policy_.accept_backoff_;
         return AcceptResult{.outcome_ = outcome};
      }

      // Over either ceiling: the global connection count, or this peer's share of it. One address
      // opening thousands of connections is the cheapest denial of service against a server with a
      // total cap, so the per-peer limit is enforced at the same point. The slot was already
      // counted, so give it back, then either hand the connection to the caller to answer 503 or
      // close it outright - never leave it queued, which would silently drop SYNs for every other
      // client.
      if (connections_.load() > policy_.max_connections_ || PerPeerExceeded(peer)) {
         Released(peer);
         if (!policy_.shed_with_503_) {
            SocketPlatform::Close(client);
            continue;
         }

         return AcceptResult{
           .outcome_    = AcceptOutcome::CONNECTED,
           .socket_     = client,
           .peer_       = peer,
           .over_limit_ = true,
         };
      }

      return AcceptResult{.outcome_ = AcceptOutcome::CONNECTED, .socket_ = client, .peer_ = peer};
   }
}

WPromise<AcceptResult>
Acceptor::WaitNext() noexcept(false) {
   auto impl = [this]() -> Promise<AcceptResult> {
      if (stopped_.load()) {
         co_return AcceptResult{.outcome_ = AcceptOutcome::STOPPED};
      }

      // `SocketReadiness::Wait` registers its waiter eagerly, which leaves a window: a `Stop()`
      // that lands between the check above and this call delivers its cancellation to an empty
      // registry, and the waiter created here then waits for a connection that is never coming - so
      // `Run()` never returns and shutdown hangs. Re-checking after registration closes it, and
      // cancelling is safe at this point because the waiter exists. The rejection that follows is
      // the same one the already-parked case produces, so both routes end the loop identically.
      auto wait = readiness_.Wait(listener_, SocketReadiness::Event::READ);
      if (stopped_.load()) {
         readiness_.Cancel(listener_);
      }

      co_await wait;
      co_return Next();
   };

   return WPromise<AcceptResult>{std::move(impl)};
}

}  // namespace transport
