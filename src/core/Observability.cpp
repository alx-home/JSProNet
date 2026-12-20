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

#include <jspronet/core/Observability.h>

#include <iostream>
#include <memory>
#include <mutex>
#include <utility>

namespace transport {
namespace {

/** @brief Real clock, built once. */
class SystemClock final : public Clock {
public:
   /** @brief Read the monotonic system clock. */
   [[nodiscard]] std::chrono::steady_clock::time_point Now() const noexcept override {
      return std::chrono::steady_clock::now();
   }
};

/**
 * @brief The installed sink, or null for `std::cerr`.
 *
 * Held behind a mutex rather than an atomic `shared_ptr`: a diagnostic is rare enough that the lock
 * costs nothing measurable, and reading the pointer while another thread replaces it needs the
 * stronger guarantee anyway (the sink must stay alive for the duration of `Write`).
 */
struct SinkState {
   std::mutex               mutex_{};
   std::shared_ptr<LogSink> sink_{};
};

SinkState&
GlobalSinkState() noexcept {
   static std::shared_ptr<SinkState> const STATE = std::make_shared<SinkState>();
   return *STATE;
}

std::mutex&
SinkMutex() noexcept {
   return GlobalSinkState().mutex_;
}

std::shared_ptr<LogSink>&
InstalledSink() noexcept {
   return GlobalSinkState().sink_;
}

}  // namespace

std::shared_ptr<Clock>
MakeSystemClock() {
   static std::shared_ptr<Clock> const CLOCK = std::make_shared<SystemClock>();
   return CLOCK;
}

void
SetLogSink(std::shared_ptr<LogSink> sink) {
   std::scoped_lock lock{SinkMutex()};
   InstalledSink() = std::move(sink);
}

void
ReportDiagnostic(LogLevel level, std::string_view message) noexcept {
   try {
      // The sink is copied under the lock and written outside it, so a sink that logs from another
      // thread cannot deadlock against `SetLogSink`.
      std::shared_ptr<LogSink> sink{};
      {
         std::scoped_lock lock{SinkMutex()};
         sink = InstalledSink();
      }

      if (sink) {
         sink->Write(level, message);
         return;
      }

      std::cerr << '[' << LogLevelName(level) << "] " << message << std::endl;
   } catch (...) {
      // A diagnostic is never worth taking the process down for.
      static_cast<void>(0);
   }
}

}  // namespace transport
