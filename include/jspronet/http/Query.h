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

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace transport {

/**
 * @brief Decode a percent-encoded string, as found in a URI path or query.
 *
 * `%XX` sequences are decoded to their byte value. A malformed escape is left in place rather than
 * rejected: query strings come from untrusted peers and the safe default is to keep the bytes.
 *
 * @param input Encoded text.
 * @param plus_as_space Whether `+` decodes to a space, as in `application/x-www-form-urlencoded`.
 *
 * @return Decoded text.
 */
[[nodiscard]] std::string PercentDecode(std::string_view input, bool plus_as_space = false);

/** @brief One decoded query parameter, in original order. */
using QueryParam = std::pair<std::string, std::string>;

/** @brief Decoded query parameters of one request target. */
using QueryParams = std::vector<QueryParam>;

/**
 * @brief Parse a query string into decoded name/value pairs.
 *
 * Accepts a full target (`/path?a=1&b=2`), a query with a leading `?` (`?a=1`), or a bare query
 * (`a=1&b=2`). Empty segments and parameters without a value are kept with an empty value. `+`
 * decodes to a space and `%XX` escapes are decoded in both names and values.
 *
 * @param query Query text or request target.
 *
 * @return Parameters in the order they appear in the input.
 */
[[nodiscard]] QueryParams ParseQuery(std::string_view query);

/**
 * @brief Look up the first value of a named query parameter.
 *
 * @param query Query text or request target.
 * @param name Decoded parameter name.
 *
 * @return The decoded value, or `std::nullopt` when the parameter is absent.
 */
[[nodiscard]] std::optional<std::string> QueryValue(std::string_view query, std::string_view name);

}  // namespace transport
