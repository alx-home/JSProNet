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

#include <stdexcept>

namespace transport {
namespace {

bool
IsTokenChar(char value) noexcept {
   if (
     (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z')
     || (value >= '0' && value <= '9')
   ) {
      return true;
   }

   switch (value) {
      case '!':
      case '#':
      case '$':
      case '%':
      case '&':
      case '\'':
      case '*':
      case '+':
      case '-':
      case '.':
      case '^':
      case '_':
      case '`':
      case '|':
      case '~':
         return true;
      default:
         return false;
   }
}

bool
IsValueChar(unsigned char value) noexcept {
   // RFC 6265 cookie-octet: printable ASCII except whitespace, DQUOTE, comma, semicolon and
   // backslash. Keeping the check strict is what makes header injection impossible.
   return value >= 0x21 && value <= 0x7E && value != '"' && value != ',' && value != ';'
          && value != '\\';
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

}  // namespace

std::string
Cookie::Serialize() const noexcept(false) {
   if (name_.empty()) {
      throw std::invalid_argument("Cookie name is empty");
   }

   for (char const value : name_) {
      if (!IsTokenChar(value)) {
         throw std::invalid_argument("Cookie name contains an invalid character");
      }
   }

   for (char const value : value_) {
      if (!IsValueChar(static_cast<unsigned char>(value))) {
         throw std::invalid_argument("Cookie value contains an invalid character");
      }
   }

   std::string result{};
   result.reserve(name_.size() + value_.size() + 64);
   result.append(name_).append("=").append(value_);

   if (!path_.empty()) {
      if (path_.find_first_of(";\r\n") != std::string::npos) {
         throw std::invalid_argument("Cookie Path contains an invalid character");
      }

      result.append("; Path=").append(path_);
   }

   if (!domain_.empty()) {
      if (domain_.find_first_of(";\r\n ") != std::string::npos) {
         throw std::invalid_argument("Cookie Domain contains an invalid character");
      }

      result.append("; Domain=").append(domain_);
   }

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
      auto const segment   = Trim(header.substr(offset, end - offset));

      if (!segment.empty()) {
         auto const equals = segment.find('=');
         auto const name =
           Trim(equals == std::string_view::npos ? segment : segment.substr(0, equals));
         auto value =
           equals == std::string_view::npos ? std::string_view{} : Trim(segment.substr(equals + 1));

         if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
            value = value.substr(1, value.size() - 2);
         }

         if (!name.empty()) {
            cookies.push_back(CookiePair{std::string{name}, std::string{value}});
         }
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
