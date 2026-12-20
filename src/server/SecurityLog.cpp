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

#include "SecurityDetail.h"

#include <jspronet/core/SocketPlatform.h>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <string>
#include <utility>

namespace transport {

using detail::CONTENT_SECURITY_POLICY;
using detail::IgnoreException;
using detail::JsonEscape;
using detail::PERMISSIONS_POLICY_VALUE;

namespace {

constexpr std::size_t REQUEST_ID_BYTES = 16;

}  // namespace

RotatingLogSink::RotatingLogSink(std::string path, std::size_t max_bytes, std::size_t max_files)
   : path_{std::move(path)}
   , max_bytes_{max_bytes}
   , max_files_{max_files} {
   if (path_.empty()) {
      throw std::invalid_argument("RotatingLogSink requires a file path");
   }

   std::error_code error{};
   auto const      parent = std::filesystem::path{path_}.parent_path();
   if (!parent.empty()) {
      std::filesystem::create_directories(parent, error);
   }

   file_.open(path_, std::ios::app | std::ios::binary);
   healthy_ = file_.is_open();
   if (healthy_) {
      // The stream is already open in append mode, so seeking to the end reports the existing
      // size without a second file-system query.
      file_.seekp(0, std::ios::end);
      auto const existing = file_.tellp();
      size_               = existing > 0 ? static_cast<std::size_t>(existing) : 0;
   }
}

RotatingLogSink::~RotatingLogSink() {
   try {
      std::scoped_lock lock{mutex_};
      if (file_.is_open()) {
         file_.flush();
         file_.close();
      }
   } catch (...) {
      static_cast<void>(0);
   }
}

bool
RotatingLogSink::RotateLocked() noexcept {
   try {
      file_.flush();
      file_.close();

      std::error_code error{};
      if (max_files_ > 0) {
         auto const oldest = path_ + "." + std::to_string(max_files_);
         std::filesystem::remove(oldest, error);

         for (std::size_t index = max_files_; index > 1; --index) {
            auto const target = path_ + "." + std::to_string(index);
            auto const source = path_ + "." + std::to_string(index - 1);
            error.clear();
            std::filesystem::remove(target, error);
            if (std::filesystem::exists(source, error)) {
               std::filesystem::rename(source, target, error);
            }
         }

         error.clear();
         std::filesystem::remove(path_ + ".1", error);
         std::filesystem::rename(path_, path_ + ".1", error);
      } else {
         std::filesystem::remove(path_, error);
      }

      file_.open(path_, std::ios::app | std::ios::binary);
      size_ = 0;
      if (!file_.is_open()) {
         healthy_ = false;
         return false;
      }

      healthy_ = true;
      ++rotations_;
      return true;
   } catch (...) {
      healthy_ = false;
      return false;
   }
}

void
RotatingLogSink::Write(std::string_view line) noexcept {
   try {
      std::scoped_lock lock{mutex_};
      if (!healthy_) {
         return;
      }

      auto const needed = line.size() + 1;
      if (max_bytes_ > 0 && size_ > 0 && size_ + needed > max_bytes_) {
         if (!RotateLocked()) {
            return;
         }
      }

      file_.write(line.data(), static_cast<std::streamsize>(line.size()));
      file_.put('\n');
      if (!file_.good()) {
         healthy_ = false;
         return;
      }

      size_ += needed;
      file_.flush();
   } catch (...) {
      healthy_ = false;
   }
}

void
RotatingLogSink::Flush() noexcept {
   try {
      std::scoped_lock lock{mutex_};
      if (file_.is_open()) {
         file_.flush();
      }
   } catch (...) {
      static_cast<void>(0);
   }
}

std::size_t
RotatingLogSink::Rotations() const noexcept {
   std::scoped_lock lock{mutex_};
   return rotations_;
}

bool
RotatingLogSink::Healthy() const noexcept {
   std::scoped_lock lock{mutex_};
   return healthy_;
}

std::string
SecurityPolicy::RequestId(HttpRequest const& request) const noexcept(false) {
   if (auto const inbound = request.Get("X-Request-Id")) {
      bool const valid = !inbound->empty() && inbound->size() <= 64
                         && std::ranges::all_of(*inbound, [](char character) {
                               auto const c = static_cast<unsigned char>(character);
                               return std::isalnum(c) != 0 || c == '-' || c == '_' || c == '.';
                            });

      if (valid) {
         return std::string{*inbound};
      }
   }

   return RandomTokenHex(REQUEST_ID_BYTES);
}

void
SecurityPolicy::Harden(HttpResponse& response, std::string_view request_id, bool no_store) const {
   response.SetHeader("X-Content-Type-Options", "nosniff");
   response.SetHeader("X-Frame-Options", "DENY");
   response.SetHeader("Referrer-Policy", "no-referrer");
   response.SetHeader(
     "Content-Security-Policy",
     options_.content_security_policy_.empty() ? std::string{CONTENT_SECURITY_POLICY}
                                               : options_.content_security_policy_
   );
   response.SetHeader("Permissions-Policy", std::string{PERMISSIONS_POLICY_VALUE});
   response.SetHeader("Cross-Origin-Opener-Policy", "same-origin");
   response.SetHeader("Cross-Origin-Resource-Policy", "same-origin");

   if (no_store) {
      response.SetHeader("Cache-Control", "no-store");
   }

   if (!request_id.empty()) {
      response.SetHeader("X-Request-Id", std::string{request_id});
   }

   if (IsTls() && !options_.strict_transport_security_.empty()) {
      response.SetHeader("Strict-Transport-Security", options_.strict_transport_security_);
   }
}

std::string
SecurityPolicy::SessionCookie(std::string_view session_id) const {
   std::string cookie = options_.session_cookie_name_ + "=" + std::string{session_id}
                        + "; Path=/; HttpOnly; SameSite=Strict; Max-Age="
                        + std::to_string(options_.session_ttl_.count());
   if (IsTls()) {
      cookie += "; Secure";
   }

   return cookie;
}

std::string_view
SecurityPolicy::ContentSecurityPolicy() noexcept {
   return CONTENT_SECURITY_POLICY;
}

std::string_view
SecurityPolicy::PermissionsPolicy() noexcept {
   return PERMISSIONS_POLICY_VALUE;
}

void
SecurityPolicy::SetAccessLogSink(std::function<void(std::string_view)> sink) {
   std::scoped_lock lock{log_mutex_};
   log_sink_ = std::move(sink);
}

void
SecurityPolicy::LogAccess(
  ExchangeResult const& result,
  HttpRequest const&    request,
  std::string_view      peer
) noexcept {
   if (!options_.log_access_) {
      return;
   }

   try {
      auto const now = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::system_clock::now().time_since_epoch()
      )
                         .count();

      auto const method = request.method_ != Method::UNKNOWN
                            ? MethodName(request.method_)
                            : std::string_view{request.method_raw_};

      auto const effective_peer = !peer.empty() ? peer : std::string_view{result.peer_};

      std::string line =
        "{\"ts\":" + std::to_string(now) + R"(,"event":"http_access","method":")"
        + JsonEscape(method) + R"(","target":")" + JsonEscape(RedactTarget(request.target_))
        + R"(","status":)" + std::to_string(ToCode(result.status_))
        + ",\"bytes\":" + std::to_string(result.bytes_)
        + ",\"keep_alive\":" + (result.keep_alive_ ? "true" : "false") + R"(,"client":")"
        + JsonEscape(ClientKey(request, effective_peer)) + "\"}";

      std::scoped_lock lock{log_mutex_};
      if (log_sink_) {
         log_sink_(line);
      } else {
         static_cast<void>(std::fwrite(line.data(), 1, line.size(), stderr));
         static_cast<void>(std::fputc('\n', stderr));
      }
   } catch (...) {
      IgnoreException();
   }
}

}  // namespace transport
