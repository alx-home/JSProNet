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

/** @brief Named sizes and deadlines used by the default connection settings. */
namespace config_defaults {

/** @brief Bytes in one kibibyte. */
constexpr std::size_t KIB = 1024;
/** @brief Bytes in one mebibyte. */
constexpr std::size_t MIB = KIB * 1024;

/** @brief Largest request line plus header block, in bytes. */
constexpr std::size_t HEADER_LIMIT_BYTES = 8 * KIB;
/** @brief Largest request body, in bytes. Bodies beyond this are rejected, not truncated. */
constexpr std::size_t BODY_LIMIT_BYTES = MIB;
/** @brief Largest trailer block, in bytes. */
constexpr std::size_t TRAILER_LIMIT_BYTES = 8 * KIB;
/** @brief Largest incoming WebSocket message, in bytes. */
constexpr std::size_t WS_MESSAGE_LIMIT_BYTES = 16 * MIB;
/** @brief Largest amount of queued plus in-flight WebSocket output, in bytes. */
constexpr std::size_t WS_OUTPUT_LIMIT_BYTES = 2 * MIB;
/** @brief Capacity of the buffer handed to each socket read, in bytes. */
constexpr std::size_t READ_BUFFER_BYTES = 16 * KIB;

/** @brief Largest request body of the local profile, in bytes. */
constexpr std::size_t LOCAL_BODY_LIMIT_BYTES = 256 * KIB;
/** @brief Largest trailer block of the local profile, in bytes. */
constexpr std::size_t LOCAL_TRAILER_LIMIT_BYTES = 4 * KIB;
/** @brief Largest incoming WebSocket message of the local profile, in bytes. */
constexpr std::size_t LOCAL_WS_MESSAGE_LIMIT_BYTES = 4 * MIB;
/** @brief Largest queued plus in-flight WebSocket output of the local profile, in bytes. */
constexpr std::size_t LOCAL_WS_OUTPUT_LIMIT_BYTES = MIB;
/** @brief Read buffer capacity of the local profile, in bytes. */
constexpr std::size_t LOCAL_READ_BUFFER_BYTES = 8 * KIB;

/** @brief Deadline for the request line and header block, per request. */
constexpr Duration HEADER_TIMEOUT{10'000};
/** @brief Deadline for reading a request body once its headers arrived. */
constexpr Duration BODY_TIMEOUT{30'000};
/** @brief Deadline for a write that makes no progress. */
constexpr Duration WRITE_STALL_TIMEOUT{30'000};
/** @brief How long an idle keep-alive connection may stay open between requests. */
constexpr Duration IDLE_TIMEOUT{60'000};
/** @brief Overall deadline for one request/response exchange. */
constexpr Duration REQUEST_TIMEOUT{120'000};

/** @brief Header deadline relaxed for debugging; ten times the default. */
constexpr Duration RELAXED_HEADER_TIMEOUT{100'000};
/** @brief Body deadline relaxed for debugging; ten times the default. */
constexpr Duration RELAXED_BODY_TIMEOUT{300'000};
/** @brief Write-stall deadline relaxed for debugging; ten times the default. */
constexpr Duration RELAXED_WRITE_STALL_TIMEOUT{300'000};
/** @brief Idle deadline relaxed for debugging; ten times the default. */
constexpr Duration RELAXED_IDLE_TIMEOUT{600'000};
/** @brief Request deadline relaxed for debugging; ten times the default. */
constexpr Duration RELAXED_REQUEST_TIMEOUT{1'200'000};

/** @brief Maximum simultaneous connections; further accepts are closed or answered with 503. */
constexpr std::size_t MAX_CONNECTIONS = 10'000;
/** @brief Maximum simultaneous connections from one peer address. */
constexpr std::size_t MAX_CONNECTIONS_PER_PEER = 100;
/** @brief Longest back-off after the listener reports `EMFILE`/`ENFILE`; must be positive. */
constexpr Duration ACCEPT_BACKOFF_CEILING{1'000};
/** @brief First back-off after the listener reports exhaustion; doubles up to the ceiling. */
constexpr Duration ACCEPT_BACKOFF_INITIAL{5};
/** @brief Maximum number of over-limit connections being answered with 503 at once. */
constexpr std::size_t MAX_PENDING_REFUSALS = 256;

}  // namespace config_defaults

/** @brief Default budget for one TCP connect attempt. */
inline constexpr Duration DEFAULT_CONNECT_TIMEOUT{30'000};

/**
 * @brief Size limits applied to one connection.
 *
 * These used to be compile-time constants; a server needs to tune them per deployment, so they are
 * runtime configuration with the previous values as defaults.
 */
struct Limits {
   /** @brief Largest request line plus header block, in bytes. */
   std::size_t header_bytes_{config_defaults::HEADER_LIMIT_BYTES};
   /** @brief Largest request body, in bytes. Bodies beyond this are rejected, not truncated. */
   std::size_t body_bytes_{config_defaults::BODY_LIMIT_BYTES};
   /** @brief Largest trailer block, in bytes. */
   std::size_t trailer_bytes_{config_defaults::TRAILER_LIMIT_BYTES};
   /** @brief Largest incoming WebSocket message, in bytes. */
   std::size_t ws_message_bytes_{config_defaults::WS_MESSAGE_LIMIT_BYTES};
   /** @brief Largest amount of queued plus in-flight WebSocket output, in bytes. */
   std::size_t ws_output_bytes_{config_defaults::WS_OUTPUT_LIMIT_BYTES};
   /** @brief Capacity of the buffer handed to each socket read, in bytes. */
   std::size_t read_buffer_bytes_{config_defaults::READ_BUFFER_BYTES};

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
        .header_bytes_      = config_defaults::HEADER_LIMIT_BYTES,
        .body_bytes_        = config_defaults::LOCAL_BODY_LIMIT_BYTES,
        .trailer_bytes_     = config_defaults::LOCAL_TRAILER_LIMIT_BYTES,
        .ws_message_bytes_  = config_defaults::LOCAL_WS_MESSAGE_LIMIT_BYTES,
        .ws_output_bytes_   = config_defaults::LOCAL_WS_OUTPUT_LIMIT_BYTES,
        .read_buffer_bytes_ = config_defaults::LOCAL_READ_BUFFER_BYTES,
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
   Duration header_{config_defaults::HEADER_TIMEOUT};
   /** @brief Deadline for reading a request body once its headers arrived. */
   Duration body_{config_defaults::BODY_TIMEOUT};
   /** @brief Deadline for a write that makes no progress. */
   Duration write_stall_{config_defaults::WRITE_STALL_TIMEOUT};
   /** @brief How long an idle keep-alive connection may stay open between requests. */
   Duration idle_{config_defaults::IDLE_TIMEOUT};
   /** @brief Overall deadline for one request/response exchange. */
   Duration request_{config_defaults::REQUEST_TIMEOUT};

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
        .header_      = config_defaults::RELAXED_HEADER_TIMEOUT,
        .body_        = config_defaults::RELAXED_BODY_TIMEOUT,
        .write_stall_ = config_defaults::RELAXED_WRITE_STALL_TIMEOUT,
        .idle_        = config_defaults::RELAXED_IDLE_TIMEOUT,
        .request_     = config_defaults::RELAXED_REQUEST_TIMEOUT,
      };
   }
};

/**
 * @brief How many connections a server accepts and how it behaves under pressure.
 */
struct ConnectionPolicy {
   /** @brief Maximum simultaneous connections; further accepts are closed or answered with 503. */
   std::size_t max_connections_{config_defaults::MAX_CONNECTIONS};
   /** @brief Maximum simultaneous connections from one peer address. */
   std::size_t max_per_peer_{config_defaults::MAX_CONNECTIONS_PER_PEER};
   /** @brief Longest back-off after the listener reports `EMFILE`/`ENFILE`; must be positive. */
   Duration accept_backoff_{config_defaults::ACCEPT_BACKOFF_CEILING};
   /** @brief First back-off after the listener reports exhaustion; doubles up to the ceiling. */
   Duration accept_backoff_initial_{config_defaults::ACCEPT_BACKOFF_INITIAL};
   /** @brief Answer an over-limit connection with 503 instead of closing it immediately. */
   bool shed_with_503_{true};
   /**
    * @brief Maximum number of over-limit connections being answered with 503 at once.
    *
    * They hold no admitted slot, so without a separate ceiling a flood could keep unbounded
    * sessions alive outside `max_connections_`. Beyond this many, excess connections are closed
    * without a response. Zero means unlimited.
    */
   std::size_t max_pending_refusals_{config_defaults::MAX_PENDING_REFUSALS};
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
