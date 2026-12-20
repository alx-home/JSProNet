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

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace transport {

/**
 * @brief What a counter measures.
 *
 * A fixed enum rather than a string key: a sink can switch on it, a typo is a compile error, and
 * the hot path never builds a string.
 */
enum class Metric : std::uint8_t {
   /** @brief Connections currently open. */
   CONNECTIONS_OPEN,
   /** @brief Connections accepted since start. */
   CONNECTIONS_ACCEPTED,
   /** @brief Connections refused because the ceiling was reached. */
   CONNECTIONS_SHED,
   /** @brief Over-limit connections closed without a response (refusal cap reached or TLS). */
   CONNECTIONS_DROPPED,
   /** @brief Connections closed by the peer, an error or a timeout. */
   CONNECTIONS_CLOSED,
   /** @brief Requests that produced a response. */
   REQUESTS_TOTAL,
   /** @brief Requests rejected before or instead of a handler (parse error, 503, 417). */
   REQUESTS_REJECTED,
   /** @brief Bytes received from peers. */
   BYTES_IN,
   /** @brief Bytes sent to peers. */
   BYTES_OUT,
   /** @brief Readiness waits completed. */
   WAITS_COMPLETED,
   /** @brief Readiness waits that hit their deadline. */
   WAITS_EXPIRED,
   /** @brief Accept attempts that ran out of descriptors. */
   ACCEPT_EXHAUSTED,
   /** @brief Count of metrics; not a metric. */
   COUNT,
};

/**
 * @brief Name of a metric, for logs and test assertions.
 *
 * @param metric Metric to name.
 *
 * @return A stable identifier such as `connections_open`.
 */
[[nodiscard]] constexpr std::string_view
MetricName(Metric metric) noexcept {
   switch (metric) {
      case Metric::CONNECTIONS_OPEN:
         return "connections_open";
      case Metric::CONNECTIONS_ACCEPTED:
         return "connections_accepted";
      case Metric::CONNECTIONS_SHED:
         return "connections_shed";
      case Metric::CONNECTIONS_DROPPED:
         return "connections_dropped";
      case Metric::CONNECTIONS_CLOSED:
         return "connections_closed";
      case Metric::REQUESTS_TOTAL:
         return "requests_total";
      case Metric::REQUESTS_REJECTED:
         return "requests_rejected";
      case Metric::BYTES_IN:
         return "bytes_in";
      case Metric::BYTES_OUT:
         return "bytes_out";
      case Metric::WAITS_COMPLETED:
         return "waits_completed";
      case Metric::WAITS_EXPIRED:
         return "waits_expired";
      case Metric::ACCEPT_EXHAUSTED:
         return "accept_exhausted";
      case Metric::COUNT:
         return {};
   }

   return {};
}

/**
 * @brief Counters a server exposes, and a hook that observes every change.
 *
 * The counters are always maintained: they are cheap atomic increments, and a server without them
 * cannot be operated. The sink is optional and only decides where the numbers go.
 *
 * Threading: increments are relaxed atomics, so reading a counter from another thread is
 * eventually consistent, which is what a metrics scrape needs.
 */
class Metrics {
public:
   /** @brief Called after every counter change, on the thread that changed it. */
   class Sink {
   public:
      Sink()                       = default;
      Sink(Sink const&)            = delete;
      Sink& operator=(Sink const&) = delete;
      Sink(Sink&&)                 = delete;
      Sink& operator=(Sink&&)      = delete;
      /** @brief Release the sink. */
      virtual ~Sink() = default;

      /**
       * @brief Observe a counter.
       *
       * @param metric Which counter changed.
       * @param value Its value after the change.
       *
       * @note Runs on the server's hot path: keep it cheap and never block. Publish to a queue or a
       *       lock-free buffer, not to a socket.
       */
      virtual void Observe(Metric metric, std::uint64_t value) noexcept = 0;
   };

   /** @brief A default-constructed `Metrics` counts without publishing. */
   Metrics() = default;

   /**
    * @brief Report every counter change to a sink.
    *
    * @param sink Sink to notify; null disables publishing.
    */
   explicit Metrics(std::shared_ptr<Sink> sink)
      : sink_{std::move(sink)} {}

   Metrics(Metrics const&)            = delete;
   Metrics& operator=(Metrics const&) = delete;
   Metrics(Metrics&&)                 = delete;
   Metrics& operator=(Metrics&&)      = delete;
   ~Metrics()                         = default;

   /**
    * @brief Add to a counter.
    *
    * @param metric Counter to change.
    * @param amount How much to add; `1` for event counters.
    *
    * @return The value after the increment.
    */
   std::uint64_t Add(Metric metric, std::uint64_t amount = 1) noexcept {
      auto&      counter = counters_.at(static_cast<std::size_t>(metric));
      auto const value   = counter.fetch_add(amount, std::memory_order_relaxed) + amount;
      if (sink_) {
         sink_->Observe(metric, value);
      }

      return value;
   }

   /**
    * @brief Set a gauge, such as the number of open connections.
    *
    * @param metric Gauge to set.
    * @param value New value.
    */
   void Set(Metric metric, std::uint64_t value) noexcept {
      counters_.at(static_cast<std::size_t>(metric)).store(value, std::memory_order_relaxed);
      if (sink_) {
         sink_->Observe(metric, value);
      }
   }

   /**
    * @brief Read a counter.
    *
    * @param metric Counter to read.
    *
    * @return Its current value.
    */
   [[nodiscard]] std::uint64_t Get(Metric metric) const noexcept {
      return counters_.at(static_cast<std::size_t>(metric)).load(std::memory_order_relaxed);
   }

private:
   using CounterArray =
     std::array<std::atomic<std::uint64_t>, static_cast<std::size_t>(Metric::COUNT)>;
   CounterArray          counters_{};
   std::shared_ptr<Sink> sink_{};
};

/**
 * @brief Severity of a log record.
 */
enum class LogLevel : std::uint8_t {
   /** @brief Verbose detail, off in production. Spelled `DBG` because `DEBUG` is a Windows macro.
    */
   DBG,
   /** @brief Normal operation: one line per notable event. */
   INFO,
   /** @brief Something recoverable went wrong. */
   WARNING,
   /** @brief A failure worth alerting on. Spelled `ERR` because `ERROR` is a Windows macro. */
   ERR,
};

/**
 * @brief Name of a log level.
 *
 * @param level Level to name.
 *
 * @return `DEBUG`, `INFO`, `WARNING` or `ERROR`.
 */
[[nodiscard]] constexpr std::string_view
LogLevelName(LogLevel level) noexcept {
   switch (level) {
      case LogLevel::DBG:
         return "DEBUG";
      case LogLevel::INFO:
         return "INFO";
      case LogLevel::WARNING:
         return "WARNING";
      case LogLevel::ERR:
         return "ERROR";
   }

   return "INFO";
}

/**
 * @brief Where the library's own diagnostics go.
 *
 * The library never writes to `std::cerr` directly: it reports through this interface, so an
 * application can route it into its logger, silence it, or capture it in a test.
 */
class LogSink {
public:
   LogSink()                          = default;
   LogSink(LogSink const&)            = delete;
   LogSink& operator=(LogSink const&) = delete;
   LogSink(LogSink&&)                 = delete;
   LogSink& operator=(LogSink&&)      = delete;
   /** @brief Release the sink. */
   virtual ~LogSink() = default;

   /**
    * @brief Receive one record.
    *
    * @param level Severity.
    * @param message Diagnostic text, valid only for the duration of the call.
    *
    * @note May run on any thread, including the poller. Must not throw and should not block.
    */
   virtual void Write(LogLevel level, std::string_view message) noexcept = 0;
};

/**
 * @brief The clock the library reads time from.
 *
 * Injected so a timeout can be tested without sleeping: a test advances a fake clock and a deadline
 * expires immediately.
 */
class Clock {
public:
   Clock()                        = default;
   Clock(Clock const&)            = delete;
   Clock& operator=(Clock const&) = delete;
   Clock(Clock&&)                 = delete;
   Clock& operator=(Clock&&)      = delete;
   /** @brief Release the clock. */
   virtual ~Clock() = default;

   /**
    * @brief Current time.
    *
    * @return A monotonic instant, comparable with deadlines derived from this clock.
    */
   [[nodiscard]] virtual std::chrono::steady_clock::time_point Now() const noexcept = 0;
};

/**
 * @brief Clock backed by `std::chrono::steady_clock`: the default.
 *
 * @return A process-wide real clock.
 */
[[nodiscard]] std::shared_ptr<Clock> MakeSystemClock();

/**
 * @brief Route the library's diagnostics into a sink.
 *
 * Until this is called, diagnostics go to `std::cerr` so a program that configures nothing still
 * sees them. `ServerConfig::log_` calls it, and passing null restores the default - which keeps the
 * "silence the library" behaviour that field documents.
 *
 * The setting is process-wide rather than per-server, because the poller, the transports and the
 * proactor have no access to a `ServerConfig` and it would be worse to file every diagnostic under
 * whichever server happened to be created first.
 *
 * @param sink Destination, or null for `std::cerr`.
 *
 * @note Thread-safe; may be called while other threads are logging.
 */
void SetLogSink(std::shared_ptr<LogSink> sink);

/**
 * @brief Report one diagnostic through the configured sink.
 *
 * This is what the library itself calls; applications do not need it, but a test can install a sink
 * and assert on what the library said.
 *
 * @param level Severity.
 * @param message Text, valid only for the duration of the call.
 */
void ReportDiagnostic(LogLevel level, std::string_view message) noexcept;

}  // namespace transport
