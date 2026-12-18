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

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Windows SDK headers define STRICT and NONE as object-like macros, which would rewrite the
// enumerators below into numeric constants. They have no meaning for this header, so drop them.
#ifdef STRICT
#   undef STRICT
#endif
#ifdef NONE
#   undef NONE
#endif
#ifdef LAX
#   undef LAX
#endif

namespace transport {

/** @brief `SameSite` attribute of a `Set-Cookie` header (RFC 6265bis). */
enum class SameSite : std::uint8_t {
   /** @brief Sent only to the same site. */
   STRICT,
   /** @brief Sent to the same site and top-level cross-site navigations; the modern default. */
   LAX,
   /** @brief `SameSite=None`: sent with every request; requires `Secure` in modern browsers. */
   NONE,
};

/** @brief Lowercase attribute name of a `SameSite` value. */
[[nodiscard]] constexpr std::string_view
SameSiteName(SameSite same_site) noexcept {
   switch (same_site) {
      case SameSite::STRICT:
         return "Strict";
      case SameSite::LAX:
         return "Lax";
      case SameSite::NONE:
         return "None";
   }

   return "Lax";
}

/**
 * @brief One cookie to send in a `Set-Cookie` response header.
 *
 * Serialization validates the name and value so a header cannot be split or injected through a
 * CR/LF or a stray `;`. `Max-Age` takes precedence over any expiry in every current browser, so
 * that is the only expiry attribute emitted; `Max-Age=0` deletes the cookie.
 */
struct Cookie {
   /** @brief Cookie name; must be a non-empty RFC 6265 token. */
   std::string name_{};
   /** @brief Cookie value; must not contain control characters, `;`, `,` or whitespace. */
   std::string value_{};
   /** @brief `Path` attribute; empty omits it. */
   std::string path_{};
   /** @brief `Domain` attribute; empty omits it. */
   std::string domain_{};
   /** @brief Lifetime in seconds; negative deletes the cookie, empty omits `Max-Age`. */
   std::optional<std::int64_t> max_age_{};
   /** @brief `Secure` attribute: send only over HTTPS. */
   bool secure_{false};
   /** @brief `HttpOnly` attribute: hide from `document.cookie`. */
   bool http_only_{false};
   /** @brief `SameSite` attribute; empty omits it. */
   std::optional<SameSite> same_site_{};

   /**
    * @brief Render the cookie as a `Set-Cookie` header value.
    *
    * @return `name=value` followed by the configured attributes.
    *
    * @throws std::invalid_argument when the name is not a token or the value contains a character
    *         that would change the header's meaning.
    */
   [[nodiscard]] std::string Serialize() const noexcept(false);
};

/** @brief One cookie parsed from a `Cookie` request header. */
struct CookiePair {
   /** @brief Cookie name. */
   std::string name_{};
   /** @brief Cookie value, unquoted when the sender quoted it. */
   std::string value_{};
};

/**
 * @brief Parse a `Cookie` request header into its pairs.
 *
 * Malformed pairs are skipped rather than rejected: clients send arbitrary text here. Values are
 * taken verbatim between the first `=` and the next `;` (or the end), with one layer of double
 * quotes removed and surrounding optional whitespace trimmed.
 *
 * @param header Value of the `Cookie` header.
 *
 * @return Cookie pairs in the order received.
 */
[[nodiscard]] std::vector<CookiePair> ParseCookies(std::string_view header);

/**
 * @brief Look up the first cookie with the given name.
 *
 * @param header Value of the `Cookie` header.
 * @param name Cookie name.
 *
 * @return The cookie value, or `std::nullopt` when absent.
 */
[[nodiscard]] std::optional<std::string> FindCookie(std::string_view header, std::string_view name);

}  // namespace transport
