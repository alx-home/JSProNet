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

#include <jspronet/WebSocketHandshake.h>

#include <algorithm>
#include <stdexcept>
#include <vector>

#ifdef _WIN32
#   include <windows.h>
#   include <bcrypt.h>
#else
#   include <openssl/evp.h>
#endif

namespace transport {

void
WebSocketHandshake::RequireUpgradeRequest(HttpRequest const& request) {
   if (request.method_ != "GET" || request.major_ != 1 || request.minor_ != 1) {
      throw std::runtime_error("WebSocket upgrade requires HTTP/1.1 GET");
   }
}

void
WebSocketHandshake::RecordUpgradeHeader(
  Upgrade&         upgrade,
  std::string_view name,
  std::string_view rawValue
) {
   auto const value = Trim(rawValue);

   if (EqualAscii(name, "Connection")) {
      upgrade.connection = upgrade.connection || HasToken(value, "upgrade");
   } else if (EqualAscii(name, "Upgrade")) {
      upgrade.upgrade = upgrade.upgrade || HasToken(value, "websocket");
   } else if (EqualAscii(name, "Host")) {
      RecordHost(upgrade, value);
   } else if (EqualAscii(name, "Sec-WebSocket-Version")) {
      RecordVersion(upgrade, value);
   } else if (EqualAscii(name, "Sec-WebSocket-Key")) {
      RecordKey(upgrade, value);
   }
}

void
WebSocketHandshake::RecordHost(Upgrade& upgrade, std::string_view value) {
   if (upgrade.host || value.empty()) {
      throw std::runtime_error("Invalid WebSocket Host header");
   }

   upgrade.host = true;
}

void
WebSocketHandshake::RecordVersion(Upgrade& upgrade, std::string_view value) {
   if (upgrade.version || value != "13") {
      throw std::runtime_error("Invalid WebSocket version");
   }

   upgrade.version = true;
}

void
WebSocketHandshake::RecordKey(Upgrade& upgrade, std::string_view value) {
   if (!upgrade.key.empty() || !ValidKey(value)) {
      throw std::runtime_error("Invalid WebSocket key");
   }

   upgrade.key = value;
}

void
WebSocketHandshake::RequireCompleteUpgrade(Upgrade const& upgrade) {
   if (
     !upgrade.connection || !upgrade.upgrade || !upgrade.host || !upgrade.version
     || upgrade.key.empty()
   ) {
      throw std::runtime_error("Incomplete WebSocket upgrade");
   }
}

std::string
WebSocketHandshake::AcceptResponse(std::string_view key) {
   auto const digest = Digest(std::string{key} + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
   return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Accept: "
          + Base64(digest) + "\r\n\r\n";
}

std::string
WebSocketHandshake::Accept(HttpRequest const& request) {
   RequireUpgradeRequest(request);

   Upgrade upgrade{};

   for (auto const& [name, value] : request.headers_) {
      RecordUpgradeHeader(upgrade, name, value);
   }

   RequireCompleteUpgrade(upgrade);

   return AcceptResponse(upgrade.key);
}

bool
WebSocketHandshake::EqualAscii(std::string_view left, std::string_view right) {
   if (left.size() != right.size()) {
      return false;
   }

   for (std::size_t i = 0; i < left.size(); ++i) {
      auto lower = [](char value) {
         return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
      };

      if (lower(left[i]) != lower(right[i])) {
         return false;
      }
   }

   return true;
}

std::string_view
WebSocketHandshake::Trim(std::string_view value) {
   auto const begin = value.find_first_not_of(" \t");
   if (begin == std::string_view::npos) {
      return {};
   }

   return value.substr(begin, value.find_last_not_of(" \t") - begin + 1);
}

bool
WebSocketHandshake::HasToken(std::string_view value, std::string_view token) {
   while (!value.empty()) {
      auto const separator = value.find(',');

      if (EqualAscii(Trim(value.substr(0, separator)), token)) {
         return true;
      }

      if (separator == std::string_view::npos) {
         break;
      }

      value.remove_prefix(separator + 1);
   }

   return false;
}

bool
WebSocketHandshake::ValidKey(std::string_view key) {
   static constexpr std::string_view alphabet =
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
   if (key.size() != 24 || key.substr(22) != "==") {
      return false;
   }

   for (std::size_t i = 0; i < 22; ++i) {
      auto const index = alphabet.find(key[i]);
      if (index == std::string_view::npos || (i == 21 && index % 16 != 0)) {
         return false;
      }
   }

   return true;
}

std::array<std::uint8_t, 20>
WebSocketHandshake::Digest(std::string_view input) {
   std::array<std::uint8_t, 20> result{};
#ifdef _WIN32
   class Provider {
   public:
      /** @brief Open the Windows SHA-1 provider. */
      Provider() {
         auto const status =
           BCryptOpenAlgorithmProvider(&handle_, BCRYPT_SHA1_ALGORITHM, nullptr, 0);
         if (status < 0) {
            throw std::runtime_error("Unable to open SHA-1 provider: " + std::to_string(status));
         }
      }

      /** @brief Release the provider. */
      ~Provider() { BCryptCloseAlgorithmProvider(handle_, 0); }
      BCRYPT_ALG_HANDLE handle_{};
   };

   Provider                  provider;
   std::vector<std::uint8_t> data(input.begin(), input.end());
   auto const                status = BCryptHash(
     provider.handle_,
     nullptr,
     0,
     data.data(),
     static_cast<ULONG>(data.size()),
     result.data(),
     static_cast<ULONG>(result.size())
   );

   if (status < 0) {
      throw std::runtime_error("SHA-1 failed: " + std::to_string(status));
   }

#else
   unsigned length = 0;
   if (
     EVP_Digest(input.data(), input.size(), result.data(), &length, EVP_sha1(), nullptr) != 1
     || length != result.size()
   ) {
      throw std::runtime_error("SHA-1 failed");
   }
#endif

   return result;
}

std::string
WebSocketHandshake::Base64(std::span<std::uint8_t const> bytes) {
   static constexpr std::string_view alphabet =
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
   std::string result{};
   result.reserve(((bytes.size() + 2) / 3) * 4);

   for (std::size_t i = 0; i < bytes.size(); i += 3) {
      auto const remaining = bytes.size() - i;
      auto const value     = (static_cast<unsigned>(bytes[i]) << 16)
                             | (remaining > 1 ? static_cast<unsigned>(bytes[i + 1]) << 8 : 0)
                             | (remaining > 2 ? static_cast<unsigned>(bytes[i + 2]) : 0);
      result += alphabet[(value >> 18) & 63];
      result += alphabet[(value >> 12) & 63];
      result += remaining > 1 ? alphabet[(value >> 6) & 63] : '=';
      result += remaining > 2 ? alphabet[value & 63] : '=';
   }

   return result;
}

}  // namespace transport
