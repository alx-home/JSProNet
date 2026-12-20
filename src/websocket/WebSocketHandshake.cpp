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

#include <jspronet/websocket/WebSocketHandshake.h>
#include <jspronet/core/Error.h>

#include <stdexcept>

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
#   include <optional>
#endif

#ifdef _WIN32
#   include <windows.h>
#   include <bcrypt.h>
#else
#   include <openssl/evp.h>
#   include <openssl/rand.h>
#endif

namespace transport {
namespace {

/** @brief Length in bytes of the RFC 6455 client key nonce. */
constexpr std::size_t WS_KEY_NONCE_BYTES = 16;
/** @brief Base64 text length of the client key (`Sec-WebSocket-Key`). */
constexpr std::size_t WS_KEY_TEXT_BYTES = 24;
/** @brief Number of Base64 characters before the `==` padding of the client key. */
constexpr std::size_t WS_KEY_BODY_CHARS = 22;
/** @brief Index of the final Base64 character of the client key body. */
constexpr std::size_t WS_KEY_LAST_CHAR = WS_KEY_BODY_CHARS - 1;
/** @brief Bits of the final Base64 character that are padding and must be zero. */
constexpr std::string_view::size_type WS_KEY_PADDING_MASK = 0x0Fu;

/** @brief Bytes that follow the 16-byte nonce in the WebSocket accept GUID digest input. */
constexpr std::string_view WS_ACCEPT_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/** @brief Initial reservation for the serialized client upgrade request. */
constexpr std::size_t WS_REQUEST_RESERVE_BYTES = 256;
/** @brief Status code of a successful protocol switch. */
constexpr std::uint16_t HTTP_SWITCHING_PROTOCOLS = 101;

/** @brief Bits shifted out of the 24-bit group for each Base64 character. */
constexpr unsigned BASE64_SHIFT_FIRST = 18;
/** @brief Bits shifted out for the second Base64 character. */
constexpr unsigned BASE64_SHIFT_SECOND = 12;
/** @brief Bits shifted out for the third Base64 character. */
constexpr unsigned BASE64_SHIFT_THIRD = 6;
/** @brief Bit mask selecting six bits of the group. */
constexpr unsigned BASE64_CHAR_MASK = 63;
/** @brief Input bytes encoded by one Base64 group. */
constexpr std::size_t BASE64_GROUP_BYTES = 3;

/** @brief Lower-case an ASCII letter, leaving every other byte unchanged. */
[[nodiscard]] constexpr char
LowerAscii(char value) noexcept {
   return value >= 'A' && value <= 'Z' ? static_cast<char>(value + ('a' - 'A')) : value;
}

/** @brief Case-insensitive equality of two ASCII strings of equal length. */
[[nodiscard]] bool
EqualIgnoreCase(std::string_view left, std::string_view right) noexcept {
   return std::ranges::equal(left, right, [](char first, char second) {
      return LowerAscii(first) == LowerAscii(second);
   });
}

/** @brief View a pointer as a pointer to another byte type without `reinterpret_cast`. */
template <typename T, typename U>
[[nodiscard]] T*
BytePtr(U* pointer) noexcept {
   auto const raw = std::bit_cast<std::uintptr_t>(pointer);
   return std::bit_cast<T*>(raw);
}

}  // namespace

#if defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE
namespace {

/** @brief Strip optional whitespace from a header token. */
std::string_view
TrimToken(std::string_view value) {
   auto const begin = value.find_first_not_of(" \t");
   if (begin == std::string_view::npos) {
      return {};
   }

   auto const end = value.find_last_not_of(" \t");
   return value.substr(begin, end - begin + 1);
}

/** @brief Case-insensitive equality of two ASCII tokens. */
bool
SameToken(std::string_view left, std::string_view right) {
   return EqualIgnoreCase(left, right);
}

/** @brief Split a comma- or semicolon-separated header into its raw pieces. */
std::vector<std::string_view>
SplitHeader(std::string_view value, char separator) {
   std::vector<std::string_view> parts{};
   for (;;) {
      auto const position = value.find(separator);
      if (position == std::string_view::npos) {
         parts.push_back(value);
         return parts;
      }

      parts.push_back(value.substr(0, position));
      value.remove_prefix(position + 1);
   }
}

/** @brief Lowest `max_window_bits` value RFC 7692 allows. */
constexpr unsigned WINDOW_BITS_MIN = 9;
/** @brief Highest `max_window_bits` value RFC 7692 allows. */
constexpr unsigned WINDOW_BITS_MAX = 15;
/** @brief Decimal radix of a `max_window_bits` value. */
constexpr unsigned WINDOW_BITS_RADIX = 10;
/** @brief Maximum number of decimal digits in a two-digit window size. */
constexpr std::size_t WINDOW_BITS_MAX_DIGITS = 2;

/** @brief Parse a `*_max_window_bits` value: a decimal window size from 9 to 15. */
std::optional<std::uint8_t>
ParseWindowBits(std::string_view value) {
   if (value.empty() || value.size() > WINDOW_BITS_MAX_DIGITS) {
      return std::nullopt;
   }

   unsigned number = 0;
   for (auto const character : value) {
      if (character < '0' || character > '9') {
         return std::nullopt;
      }

      number = number * WINDOW_BITS_RADIX + static_cast<unsigned>(character - '0');
   }

   if (number < WINDOW_BITS_MIN || number > WINDOW_BITS_MAX) {
      return std::nullopt;
   }

   return static_cast<std::uint8_t>(number);
}

struct DeflateOffer {
   bool             valid_{false};
   bool             explicit_server_bits_{false};
   WebSocketDeflate deflate_{};
};

/** @brief Parse one `permessage-deflate` offer from a client's extension header. */
DeflateOffer
ParseDeflateOffer(std::string_view offer) {
   DeflateOffer result{};
   auto const   pieces = SplitHeader(offer, ';');
   if (pieces.empty() || !SameToken(TrimToken(pieces.front()), "permessage-deflate")) {
      return result;
   }

   WebSocketDeflate deflate{};
   deflate.enabled_                    = true;
   deflate.client_no_context_takeover_ = true;
   deflate.server_no_context_takeover_ = true;

   bool seen_server_no_takeover = false;
   bool seen_client_no_takeover = false;
   bool seen_server_bits        = false;
   bool seen_client_bits        = false;

   for (std::size_t i = 1; i < pieces.size(); ++i) {
      auto const parameter = TrimToken(pieces.at(i));
      if (parameter.empty()) {
         return result;
      }

      auto const equals = parameter.find('=');
      auto const name =
        TrimToken(equals == std::string_view::npos ? parameter : parameter.substr(0, equals));
      bool const has_value = equals != std::string_view::npos;
      auto const value = has_value ? TrimToken(parameter.substr(equals + 1)) : std::string_view{};

      if (SameToken(name, "server_no_context_takeover")) {
         if (has_value || seen_server_no_takeover) {
            return result;
         }
         seen_server_no_takeover = true;
      } else if (SameToken(name, "client_no_context_takeover")) {
         if (has_value || seen_client_no_takeover) {
            return result;
         }
         seen_client_no_takeover = true;
      } else if (SameToken(name, "server_max_window_bits")) {
         if (!has_value || seen_server_bits) {
            return result;
         }

         auto const bits = ParseWindowBits(value);
         if (!bits) {
            return result;
         }

         seen_server_bits                = true;
         deflate.server_max_window_bits_ = *bits;
      } else if (SameToken(name, "client_max_window_bits")) {
         if (seen_client_bits) {
            return result;
         }

         seen_client_bits = true;
         if (has_value && !ParseWindowBits(value)) {
            return result;
         }
      } else {
         return result;
      }
   }

   result.valid_                = true;
   result.explicit_server_bits_ = seen_server_bits;
   result.deflate_              = deflate;
   return result;
}

}  // namespace
#endif

void
WebSocketHandshake::RequireUpgradeRequest(HttpRequest const& request) {
   if (request.method_ != Method::GET || request.major_ != 1 || request.minor_ != 1) {
      throw TransportError{ErrorCode::INVALID_UPGRADE, "WebSocket upgrade requires HTTP/1.1 GET"};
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
      upgrade.connection_ = upgrade.connection_ || HasToken(value, "upgrade");
   } else if (EqualAscii(name, "Upgrade")) {
      upgrade.upgrade_ = upgrade.upgrade_ || HasToken(value, "websocket");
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
   if (upgrade.host_ || value.empty()) {
      throw std::runtime_error("Invalid WebSocket Host header");
   }

   upgrade.host_ = true;
}

void
WebSocketHandshake::RecordVersion(Upgrade& upgrade, std::string_view value) {
   if (upgrade.version_ || value != "13") {
      throw std::runtime_error("Invalid WebSocket version");
   }

   upgrade.version_ = true;
}

void
WebSocketHandshake::RecordKey(Upgrade& upgrade, std::string_view value) {
   if (!upgrade.key_.empty() || !ValidKey(value)) {
      throw std::runtime_error("Invalid WebSocket key");
   }

   upgrade.key_ = value;
}

void
WebSocketHandshake::RequireCompleteUpgrade(Upgrade const& upgrade) {
   if (
     !upgrade.connection_ || !upgrade.upgrade_ || !upgrade.host_ || !upgrade.version_
     || upgrade.key_.empty()
   ) {
      throw std::runtime_error("Incomplete WebSocket upgrade");
   }
}

std::string
WebSocketHandshake::AcceptResponse(std::string_view key, std::string_view extensions) {
   auto const  material = std::string{key}.append(WS_ACCEPT_GUID);
   auto const  digest   = Digest(material);
   std::string response =
     "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
     "Sec-WebSocket-Accept: "
     + Base64(digest) + "\r\n";

   if (!extensions.empty()) {
      response.append("Sec-WebSocket-Extensions: ").append(extensions).append("\r\n");
   }

   response.append("\r\n");
   return response;
}

std::string
WebSocketHandshake::Accept(HttpRequest const& request) {
   return AcceptWithExtensions(request).response_;
}

WebSocketHandshake::AcceptResult
WebSocketHandshake::AcceptWithExtensions(HttpRequest const& request) {
   RequireUpgradeRequest(request);

   Upgrade upgrade{};

   for (auto const& [name, value] : request.headers_) {
      RecordUpgradeHeader(upgrade, name, value);
   }

   RequireCompleteUpgrade(upgrade);

   AcceptResult result{};
   std::string  extensions{};
   if (auto const offered = request.Get(Header::SEC_WEB_SOCKET_EXTENSIONS)) {
      extensions = NegotiateServerExtensions(*offered, result.deflate_);
   }

   result.response_ = AcceptResponse(upgrade.key_, extensions);
   return result;
}

std::string
WebSocketHandshake::NegotiateServerExtensions(std::string_view offered, WebSocketDeflate& deflate) {
#if !(defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE)
   static_cast<void>(offered);
   static_cast<void>(deflate);
   return {};
#else
   for (auto const candidate : SplitHeader(offered, ',')) {
      auto const offer = ParseDeflateOffer(TrimToken(candidate));
      if (!offer.valid_) {
         continue;
      }

      // Both sides reset their compressor for every message: self-contained frames are simpler to
      // reason about and cost little for the short messages a control socket carries.
      std::string response{"permessage-deflate"};
      if (offer.explicit_server_bits_) {
         response.append("; server_max_window_bits=")
           .append(std::to_string(offer.deflate_.server_max_window_bits_));
      }

      response.append("; client_no_context_takeover; server_no_context_takeover");
      deflate = offer.deflate_;
      return response;
   }

   return {};
#endif
}

WebSocketDeflate
WebSocketHandshake::NegotiateClientExtensions(HttpResponseMessage const& response) {
   WebSocketDeflate deflate{};
   auto const       header = response.Get(Header::SEC_WEB_SOCKET_EXTENSIONS);
   if (!header) {
      return deflate;
   }

#if !(defined(JSPRONET_HAS_WS_DEFLATE) && JSPRONET_HAS_WS_DEFLATE)
   throw TransportError{
     ErrorCode::INVALID_UPGRADE, "Server selected an unsupported WebSocket extension"
   };
#else
   auto const offers = SplitHeader(*header, ',');
   if (offers.size() != 1) {
      throw TransportError{ErrorCode::INVALID_UPGRADE, "Invalid WebSocket extension response"};
   }

   auto const pieces = SplitHeader(TrimToken(offers.at(0)), ';');
   if (pieces.empty() || !SameToken(TrimToken(pieces.at(0)), "permessage-deflate")) {
      throw TransportError{
        ErrorCode::INVALID_UPGRADE, "Server selected an unsupported WebSocket extension"
      };
   }

   deflate.enabled_             = true;
   bool seen_server_no_takeover = false;
   bool seen_client_no_takeover = false;
   bool seen_server_bits        = false;
   bool seen_client_bits        = false;

   for (std::size_t i = 1; i < pieces.size(); ++i) {
      auto const parameter = TrimToken(pieces.at(i));
      auto const invalid   = [&]() -> WebSocketDeflate {
         throw TransportError{ErrorCode::INVALID_UPGRADE, "Invalid WebSocket extension response"};
      };
      if (parameter.empty()) {
         return invalid();
      }

      auto const equals = parameter.find('=');
      auto const name =
        TrimToken(equals == std::string_view::npos ? parameter : parameter.substr(0, equals));
      bool const has_value = equals != std::string_view::npos;
      auto const value = has_value ? TrimToken(parameter.substr(equals + 1)) : std::string_view{};

      if (SameToken(name, "server_no_context_takeover")) {
         if (has_value || seen_server_no_takeover) {
            return invalid();
         }

         seen_server_no_takeover             = true;
         deflate.server_no_context_takeover_ = true;
      } else if (SameToken(name, "client_no_context_takeover")) {
         if (has_value || seen_client_no_takeover) {
            return invalid();
         }

         seen_client_no_takeover             = true;
         deflate.client_no_context_takeover_ = true;
      } else if (SameToken(name, "server_max_window_bits")) {
         if (!has_value || seen_server_bits) {
            return invalid();
         }

         auto const bits = ParseWindowBits(value);
         if (!bits) {
            return invalid();
         }

         seen_server_bits                = true;
         deflate.server_max_window_bits_ = *bits;
      } else if (SameToken(name, "client_max_window_bits")) {
         if (!has_value || seen_client_bits) {
            return invalid();
         }

         auto const bits = ParseWindowBits(value);
         if (!bits) {
            return invalid();
         }

         seen_client_bits                = true;
         deflate.client_max_window_bits_ = *bits;
      } else {
         return invalid();
      }
   }

   return deflate;
#endif
}

void
WebSocketHandshake::RequireClientTarget(std::string_view host, std::string_view target) {
   if (host.empty() || host.find_first_of("\r\n") != std::string_view::npos) {
      throw TransportError{ErrorCode::INVALID_UPGRADE, "Invalid WebSocket Host"};
   }

   if (
     target.empty() || target.front() != '/'
     || target.find_first_of("\r\n") != std::string_view::npos
   ) {
      throw TransportError{ErrorCode::INVALID_UPGRADE, "Invalid WebSocket target"};
   }
}

bool
WebSocketHandshake::ReservedClientHeader(std::string_view name) {
   return EqualAscii(name, "Host") || EqualAscii(name, "Upgrade") || EqualAscii(name, "Connection")
          || EqualAscii(name, "Sec-WebSocket-Key") || EqualAscii(name, "Sec-WebSocket-Version");
}

void
WebSocketHandshake::AppendClientHeader(
  std::string&     request,
  std::string_view name,
  std::string_view value
) {
   if (
     name.empty() || name.find_first_of(":\r\n") != std::string::npos
     || value.find_first_of("\r\n") != std::string::npos
   ) {
      throw TransportError{ErrorCode::INVALID_UPGRADE, "Invalid WebSocket request header"};
   }

   if (ReservedClientHeader(name)) {
      return;
   }

   request.append(name).append(": ").append(value).append("\r\n");
}

WebSocketHandshake::ClientRequest
WebSocketHandshake::BuildClientRequest(
  std::string_view                                 host,
  std::string_view                                 target,
  std::vector<std::pair<std::string, std::string>> extra_headers
) {
   RequireClientTarget(host, target);

   std::array<std::uint8_t, WS_KEY_NONCE_BYTES> nonce{};
#ifdef _WIN32
   auto const status = BCryptGenRandom(
     nullptr, nonce.data(), static_cast<ULONG>(nonce.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG
   );

   if (status < 0) {
      throw std::runtime_error("WebSocket key generation failed");
   }
#else
   if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
      throw std::runtime_error("WebSocket key generation failed");
   }
#endif

   ClientRequest result{};
   result.key_ = Base64(nonce);

   std::string request{};
   request.reserve(WS_REQUEST_RESERVE_BYTES);
   request.append("GET ")
     .append(target)
     .append(" HTTP/1.1\r\nHost: ")
     .append(host)
     .append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
   request.append(result.key_);
   request.append("\r\nSec-WebSocket-Version: 13\r\n");

   for (auto const& [name, value] : extra_headers) {
      AppendClientHeader(request, name, value);
   }

   request.append("\r\n");
   result.request_ = std::move(request);
   return result;
}

std::string
WebSocketHandshake::ExpectedAccept(std::string_view key) {
   auto const material = std::string{key}.append(WS_ACCEPT_GUID);
   auto const digest   = Digest(material);
   return Base64(digest);
}

void
WebSocketHandshake::ValidateClientResponse(
  HttpResponseMessage const& response,
  std::string_view           key
) {
   if (response.status_code_ != HTTP_SWITCHING_PROTOCOLS) {
      throw TransportError{ErrorCode::INVALID_UPGRADE, "WebSocket upgrade was rejected"};
   }

   auto const upgrade    = response.Get(Header::UPGRADE);
   auto const connection = response.Get(Header::CONNECTION);
   auto const accept     = response.Get(Header::SEC_WEB_SOCKET_ACCEPT);

   if (
     !upgrade || !HasToken(Trim(*upgrade), "websocket") || !connection
     || !HasToken(Trim(*connection), "upgrade") || !accept || Trim(*accept) != ExpectedAccept(key)
   ) {
      throw TransportError{ErrorCode::INVALID_UPGRADE, "Invalid WebSocket handshake response"};
   }
}

bool
WebSocketHandshake::EqualAscii(std::string_view left, std::string_view right) {
   return EqualIgnoreCase(left, right);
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
   static constexpr std::string_view ALPHABET =
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
   if (key.size() != WS_KEY_TEXT_BYTES || key.substr(WS_KEY_BODY_CHARS) != "==") {
      return false;
   }

   std::size_t position = 0;
   for (auto const character : key.substr(0, WS_KEY_BODY_CHARS)) {
      auto const index = ALPHABET.find(character);
      if (
        index == std::string_view::npos
        || (position == WS_KEY_LAST_CHAR && (index & WS_KEY_PADDING_MASK) != 0)
      ) {
         return false;
      }
      ++position;
   }

   return true;
}

std::array<std::uint8_t, SHA1_DIGEST_BYTES>
WebSocketHandshake::Digest(std::string_view input) {
   std::array<std::uint8_t, SHA1_DIGEST_BYTES> result{};
#ifdef _WIN32
   // `BCryptHash` is stateless and accepts the predefined SHA-1 pseudohandle, so opening and
   // closing a provider per handshake - which costs several times the digest itself - is
   // unnecessary. `BCryptHash` takes a mutable input pointer although it only reads it, so the
   // input is copied into a local buffer instead of casting away constness.
   std::string const owned{input};
   auto const        status = BCryptHash(
     BCRYPT_SHA1_ALG_HANDLE,
     nullptr,
     0,
     BytePtr<UCHAR>(owned.data()),
     static_cast<ULONG>(owned.size()),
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
   static constexpr std::string_view ALPHABET =
     "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
   std::string result{};
   result.reserve(((bytes.size() + 2) / 3) * 4);

   auto remaining = bytes;
   while (!remaining.empty()) {
      auto const count  = remaining.size();
      auto const first  = static_cast<unsigned>(remaining.front());
      auto const second = count > 1 ? static_cast<unsigned>(remaining.subspan(1).front()) << 8 : 0U;
      auto const third  = count > 2 ? static_cast<unsigned>(remaining.subspan(2).front()) : 0U;
      auto const value  = (first << 16) | second | third;

      result.append(ALPHABET.substr((value >> BASE64_SHIFT_FIRST) & BASE64_CHAR_MASK, 1));
      result.append(ALPHABET.substr((value >> BASE64_SHIFT_SECOND) & BASE64_CHAR_MASK, 1));
      result +=
        count > 1 ? ALPHABET.substr((value >> BASE64_SHIFT_THIRD) & BASE64_CHAR_MASK, 1) : "=";
      result += count > 2 ? ALPHABET.substr(value & BASE64_CHAR_MASK, 1) : "=";

      remaining = remaining.subspan(std::min(count, BASE64_GROUP_BYTES));
   }

   return result;
}

}  // namespace transport
