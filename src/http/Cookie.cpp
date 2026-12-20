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

#include <jspronet/http/Cookie.h>

#include <optional>
#include <stdexcept>
#include <utility>

namespace transport {
namespace {

/** @brief Extra capacity reserved for the cookie attributes appended by `Serialize`. */
constexpr std::size_t ATTRIBUTE_RESERVE_BYTES = 64;

constexpr std::string_view TOKEN_CHARS =
  "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~";

/** @brief Whether a character is an RFC 6265 token character. */
bool
IsTokenChar(char value) noexcept {
   return TOKEN_CHARS.find(value) != std::string_view::npos;
}

/** @brief Whether a character is an RFC 6265 cookie-octet. */
bool
IsValueChar(unsigned char value) noexcept {
   // RFC 6265 cookie-octet: printable ASCII except whitespace, DQUOTE, comma, semicolon and
   // backslash. Keeping the check strict is what makes header injection impossible.
   constexpr unsigned char PRINTABLE_FIRST = 0x21;
   constexpr unsigned char PRINTABLE_LAST  = 0x7E;
   return value >= PRINTABLE_FIRST && value <= PRINTABLE_LAST && value != '"' && value != ','
          && value != ';' && value != '\\';
}

std::string_view
Trim(std::string_view value) noexcept {
   while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
      value.remove_prefix(1);
   }

   while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) {
      value.remove_suffix(1);
   }

   return value;
}

/** @brief Reject a cookie name that is empty or contains a non-token character. */
void
ValidateName(std::string const& name) {
   if (name.empty()) {
      throw std::invalid_argument("Cookie name is empty");
   }

   for (char const value : name) {
      if (!IsTokenChar(value)) {
         throw std::invalid_argument("Cookie name contains an invalid character");
      }
   }
}

/** @brief Reject a cookie value that contains a character outside the cookie-octet set. */
void
ValidateValue(std::string const& value) {
   for (char const character : value) {
      if (!IsValueChar(static_cast<unsigned char>(character))) {
         throw std::invalid_argument("Cookie value contains an invalid character");
      }
   }
}

/** @brief Append `; Attribute=value` after checking the value for forbidden characters. */
void
AppendAttribute(
  std::string&       output,
  std::string_view   attribute,
  std::string const& value,
  std::string_view   forbidden,
  char const*        error_message
) {
   if (value.empty()) {
      return;
   }

   if (value.find_first_of(forbidden) != std::string::npos) {
      throw std::invalid_argument(error_message);
   }

   output.append("; ").append(attribute).append("=").append(value);
}

/** @brief Parse one semicolon-delimited `name=value` cookie pair, if it is valid. */
std::optional<CookiePair>
ParseCookieSegment(std::string_view segment) {
   auto const trimmed = Trim(segment);
   if (trimmed.empty()) {
      return std::nullopt;
   }

   auto const equals = trimmed.find('=');
   auto const name   = Trim(equals == std::string_view::npos ? trimmed : trimmed.substr(0, equals));
   if (name.empty()) {
      return std::nullopt;
   }

   auto value =
     equals == std::string_view::npos ? std::string_view{} : Trim(trimmed.substr(equals + 1));
   if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
      value = value.substr(1, value.size() - 2);
   }

   return CookiePair{.name_ = std::string{name}, .value_ = std::string{value}};
}

}  // namespace

std::string
Cookie::Serialize() const noexcept(false) {
   ValidateName(name_);
   ValidateValue(value_);

   std::string result{};
   result.reserve(name_.size() + value_.size() + ATTRIBUTE_RESERVE_BYTES);
   result.append(name_).append("=").append(value_);

   AppendAttribute(result, "Path", path_, ";\r\n", "Cookie Path contains an invalid character");
   AppendAttribute(
     result, "Domain", domain_, ";\r\n ", "Cookie Domain contains an invalid character"
   );

   if (max_age_) {
      result.append("; Max-Age=").append(std::to_string(*max_age_));
   }

   if (secure_) {
      result.append("; Secure");
   }

   if (http_only_) {
      result.append("; HttpOnly");
   }

   if (same_site_) {
      result.append("; SameSite=").append(SameSiteName(*same_site_));
   }

   return result;
}

std::vector<CookiePair>
ParseCookies(std::string_view header) {
   std::vector<CookiePair> cookies{};
   std::size_t             offset = 0;

   while (offset <= header.size()) {
      auto const semicolon = header.find(';', offset);
      auto const end       = semicolon == std::string_view::npos ? header.size() : semicolon;
      if (auto pair = ParseCookieSegment(header.substr(offset, end - offset))) {
         cookies.push_back(std::move(*pair));
      }

      if (semicolon == std::string_view::npos) {
         break;
      }
      offset = semicolon + 1;
   }

   return cookies;
}

std::optional<std::string>
FindCookie(std::string_view header, std::string_view name) {
   for (auto const& cookie : ParseCookies(header)) {
      if (cookie.name_ == name) {
         return cookie.value_;
      }
   }

   return std::nullopt;
}

}  // namespace transport
