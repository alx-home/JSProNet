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

namespace transport {

std::shared_ptr<IIoBackend>
MakePollBackend() noexcept(false) {
   // `SocketPlatform` already owns the wake pair and implements the portable `poll` call, so this
   // backend is the existing behaviour behind the seam: no new syscalls, no behaviour change.
   class PollBackend final : public IIoBackend {
   public:
      int Wait(
        std::span<SocketPlatform::PollDescriptor> descriptors,
        std::chrono::milliseconds                 timeout
      ) override {
         return platform_.Poll(descriptors, timeout);
      }

      void Wake() const override { platform_.Wake(); }
      void Drain() const override { platform_.DrainWake(); }

      [[nodiscard]] NativeSocket WakeSocket() const override { return platform_.WakeSocket(); }

      [[nodiscard]] std::string_view Name() const noexcept override { return "poll"; }

   private:
      SocketPlatform platform_{};
   };

   return std::make_shared<PollBackend>();
}

std::shared_ptr<IIoBackend>
MakeDefaultIoBackend() noexcept(false) {
#if JSPRONET_HAS_EPOLL
   return MakeEpollBackend();
#else
   return MakePollBackend();
#endif
}

}  // namespace transport
