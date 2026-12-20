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

#include <jspronet/core/IoBackend.h>

#if defined(__linux__)
#   include <stdexcept>
#   include <sys/epoll.h>
#   include <system_error>
#   include <unistd.h>

#   include <array>
#   include <cstdint>
#   include <cerrno>
#   include <unordered_map>
#   include <unordered_set>
#   include <vector>
#endif

namespace transport {

#if defined(__linux__)
namespace {

/**
 * @brief Convert the `poll`-style requested events into epoll flags.
 *
 * @param events `POLLIN`/`POLLOUT` mask from the descriptor.
 *
 * @return The matching epoll event mask.
 */
std::uint32_t
ToEpoll(short events) noexcept {
   std::uint32_t mask = 0;
   if (events & POLLIN) {
      mask |= EPOLLIN;
   }

   if (events & POLLOUT) {
      mask |= EPOLLOUT;
   }

   // `EPOLLRDHUP` reports a half-closed peer, which the poll backend reports as POLLIN plus a zero
   // length read. Asking for it keeps the two backends observably equivalent.
   return mask | EPOLLRDHUP;
}

/**
 * @brief Translate epoll flags back into the `poll`-style mask the reactor understands.
 *
 * @param events epoll event mask.
 *
 * @return `POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP`/`POLLNVAL` bits.
 */
short
FromEpoll(std::uint32_t events) noexcept {
   short mask = 0;
   if (events & (EPOLLIN | EPOLLRDHUP)) {
      mask |= POLLIN;
   }

   if (events & EPOLLOUT) {
      mask |= POLLOUT;
   }

   if (events & EPOLLERR) {
      mask |= POLLERR;
   }

   if (events & EPOLLHUP) {
      mask |= POLLHUP;
   }

   return mask;
}

}  // namespace

/**
 * @brief `epoll` backend: keeps a registration set and reports only what became ready.
 *
 * The reactor hands it the full descriptor list every cycle, as it does for `poll`. This backend
 * diffs that list against what the kernel already knows, applies only the changes
 * (`EPOLL_CTL_ADD`/`MOD`/`DEL`), and then waits. The userspace diff costs O(n), but the **syscall**
 * costs O(ready): `epoll_wait` does not copy the descriptor array in either direction, which is the
 * part that stops scaling with `poll`.
 */
class EpollBackend final : public IIoBackend {
public:
   EpollBackend() noexcept(false)
      : epoll_fd_(::epoll_create1(EPOLL_CLOEXEC)) {
      if (epoll_fd_ < 0) {
         throw std::system_error(errno, std::system_category(), "epoll_create1");
      }

      platform_ = std::make_shared<SocketPlatform>();
      Register(platform_->WakeSocket(), POLLIN);
   }

   ~EpollBackend() override {
      // The registrations belong to the kernel object, so closing the fd is enough.
      if (epoll_fd_ >= 0) {
         ::close(epoll_fd_);
      }
   }

   EpollBackend(EpollBackend const&)            = delete;
   EpollBackend& operator=(EpollBackend const&) = delete;
   EpollBackend(EpollBackend&&)                 = delete;
   EpollBackend& operator=(EpollBackend&&)      = delete;

   void Prepare(std::span<SocketPlatform::PollDescriptor> descriptors) override {
      SyncRegistrations(descriptors);
      prepared_ = true;
   }

   int Wait(
     std::span<SocketPlatform::PollDescriptor> descriptors,
     std::chrono::milliseconds                 timeout
   ) override {
      // The reactor calls Prepare() before Wait() so the revision it publishes covers the
      // epoll_ctl() calls below. Direct callers of Wait() skip Prepare() and sync here instead.
      if (prepared_) {
         prepared_ = false;
      } else {
         SyncRegistrations(descriptors);
      }

      for (auto& descriptor : descriptors) {
         descriptor.revents = 0;
      }

      constexpr int                           kMaximumEvents = 512;
      std::array<epoll_event, kMaximumEvents> ready{};

      int const count =
        ::epoll_wait(epoll_fd_, ready.data(), kMaximumEvents, static_cast<int>(timeout.count()));
      if (count < 0) {
         return errno == EINTR ? 0 : -1;
      }

      // Map socket -> index so each returned event lands on the caller's descriptor.
      for (int i = 0; i < count; ++i) {
         auto const entry  = ready.at(static_cast<std::size_t>(i));
         auto const socket = static_cast<NativeSocket>(entry.data.fd);
         auto const index  = index_.find(socket);
         if (index == index_.end()) {
            continue;
         }

         auto& descriptor   = descriptors.subspan(index->second).front();
         descriptor.revents = static_cast<short>(descriptor.revents | FromEpoll(entry.events));
      }

      return count;
   }

   void Wake() const override { platform_->Wake(); }
   void Drain() const override { platform_->DrainWake(); }

   [[nodiscard]] NativeSocket WakeSocket() const override { return platform_->WakeSocket(); }

   [[nodiscard]] std::string_view Name() const noexcept override { return "epoll"; }

private:
   /**
    * @brief Bring the kernel set in line with the descriptors for this cycle.
    *
    * @param descriptors Desired set; `descriptors[0]` is the wake socket.
    */
   void SyncRegistrations(std::span<SocketPlatform::PollDescriptor> descriptors) {
      index_.clear();
      for (std::size_t i = 0; i < descriptors.size(); ++i) {
         index_[static_cast<NativeSocket>(descriptors.subspan(i).front().fd)] = i;
      }

      // Remove registrations that disappeared (closed sockets, completed waits).
      for (auto it = registered_.begin(); it != registered_.end();) {
         if (!index_.contains(*it)) {
            ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, *it, nullptr);
            it = registered_.erase(it);
         } else {
            ++it;
         }
      }

      for (auto const& descriptor : descriptors) {
         Register(static_cast<NativeSocket>(descriptor.fd), descriptor.events);
      }
   }

   /**
    * @brief Add or update one registration.
    *
    * @param socket Descriptor to register.
    * @param events Requested `poll` mask.
    */
   void Register(NativeSocket socket, short events) {
      epoll_event wanted{};
      wanted.events  = ToEpoll(events);
      wanted.data.fd = socket;

      auto const [it, inserted] = registered_.insert(socket);
      int const operation       = inserted ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;

      if (::epoll_ctl(epoll_fd_, operation, socket, &wanted) != 0 && inserted) {
         // A descriptor that cannot be registered is not fatal: leave it out of the set and let the
         // reactor report it as invalid for this wait only, instead of aborting the whole poller.
         registered_.erase(it);
      }
   }

   int                                           epoll_fd_{-1};
   std::shared_ptr<SocketPlatform>               platform_{};
   std::unordered_set<NativeSocket>              registered_{};
   std::unordered_map<NativeSocket, std::size_t> index_{};
   bool                                          prepared_{false};
};

std::shared_ptr<IIoBackend>
MakeEpollBackend() noexcept(false) {
   return std::make_shared<EpollBackend>();
}

#endif  // __linux__

}  // namespace transport
