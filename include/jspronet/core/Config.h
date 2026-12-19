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

#include <chrono>
#include <cstddef>

namespace transport {

/** @brief Wall-clock duration used by every timeout in the library. */
using Duration = std::chrono::milliseconds;

/**
 * @brief Size limits applied to one connection.
 *
 * These used to be compile-time constants; a server needs to tune them per deployment, so they are
 * runtime configuration with the previous values as defaults.
 */
struct Limits {
   /** @brief Largest request line plus header block, in bytes. */
   std::size_t header_bytes_{8 * 1024};
   /** @brief Largest request body, in bytes. Bodies beyond this are rejected, not truncated. */
   std::size_t body_bytes_{1024 * 1024};
   /** @brief Largest trailer block, in bytes. */
   std::size_t trailer_bytes_{8 * 1024};
   /** @brief Largest incoming WebSocket message, in bytes. */
   std::size_t ws_message_bytes_{16 * 1024 * 1024};
   /** @brief Largest amount of queued plus in-flight WebSocket output, in bytes. */
   std::size_t ws_output_bytes_{2 * 1024 * 1024};
   /** @brief Capacity of the buffer handed to each socket read, in bytes. */
   std::size_t read_buffer_bytes_{16 * 1024};

   /**
    * @brief The limits this library shipped with before they became configurable.
    *
    * @return A `Limits` holding the historical defaults.
    */
   [[nodiscard]] static constexpr Limits Default() noexcept { return Limits{}; }

   /**
    * @brief A profile for a small embedded or loopback service.
    *
    * @return Limits suitable for an add-on talking to a local browser.
    */
   [[nodiscard]] static constexpr Limits Local() noexcept {
      return Limits{
        .header_bytes_      = 8 * 1024,
        .body_bytes_        = 256 * 1024,
        .trailer_bytes_     = 4 * 1024,
        .ws_message_bytes_  = 4 * 1024 * 1024,
        .ws_output_bytes_   = 1024 * 1024,
        .read_buffer_bytes_ = 8 * 1024,
      };
   }
};

/**
 * @brief Deadlines applied to each phase of a connection.
 *
 * A zero duration disables that deadline. The defaults are what keeps a server safe against a peer
 * that sends a request one byte at a time, which is why they are not zero.
 */
struct Timeouts {
   /** @brief Deadline for the request line and header block, per request. */
   Duration header_{10'000};
   /** @brief Deadline for reading a request body once its headers arrived. */
   Duration body_{30'000};
   /** @brief Deadline for a write that makes no progress. */
   Duration write_stall_{30'000};
   /** @brief How long an idle keep-alive connection may stay open between requests. */
   Duration idle_{60'000};
   /** @brief Overall deadline for one request/response exchange. */
   Duration request_{120'000};

   /**
    * @brief The defaults.
    *
    * @return Timeouts suitable for a public-facing HTTP server.
    */
   [[nodiscard]] static constexpr Timeouts Default() noexcept { return Timeouts{}; }

   /**
    * @brief Deadlines relaxed for debugging, where a breakpoint must not close the connection.
    *
    * @return Timeouts with every deadline multiplied by ten.
    */
   [[nodiscard]] static constexpr Timeouts Relaxed() noexcept {
      return Timeouts{
        .header_      = Duration{100'000},
        .body_        = Duration{300'000},
        .write_stall_ = Duration{300'000},
        .idle_        = Duration{600'000},
        .request_     = Duration{1'200'000},
      };
   }
};

/**
 * @brief How many connections a server accepts and how it behaves under pressure.
 */
struct ConnectionPolicy {
   /** @brief Maximum simultaneous connections; further accepts are closed or answered with 503. */
   std::size_t max_connections_{10'000};
   /** @brief Maximum simultaneous connections from one peer address. */
   std::size_t max_per_peer_{100};
   /** @brief Longest back-off after the listener reports `EMFILE`/`ENFILE`; must be positive. */
   Duration accept_backoff_{1'000};
   /** @brief First back-off after the listener reports exhaustion; doubles up to the ceiling. */
   Duration accept_backoff_initial_{5};
   /** @brief Answer an over-limit connection with 503 instead of closing it immediately. */
   bool shed_with_503_{true};
   /**
    * @brief Maximum number of over-limit connections being answered with 503 at once.
    *
    * They hold no admitted slot, so without a separate ceiling a flood could keep unbounded
    * sessions alive outside `max_connections_`. Beyond this many, excess connections are closed
    * without a response. Zero means unlimited.
    */
   std::size_t max_pending_refusals_{256};
   /** @brief Reuse a connection for the next request when the peer allows it. */
   bool keep_alive_{true};

   /**
    * @brief The defaults.
    *
    * @return A policy suitable for a single-node server.
    */
   [[nodiscard]] static constexpr ConnectionPolicy Default() noexcept { return ConnectionPolicy{}; }
};

}  // namespace transport
