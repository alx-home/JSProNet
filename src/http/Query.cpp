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

#include <jspronet/http/Query.h>

namespace transport {
namespace {

constexpr unsigned HEX_LETTER_OFFSET = 10;
constexpr unsigned HEX_NIBBLE_SHIFT  = 4;

bool
IsHex(char value) noexcept {
   return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f')
          || (value >= 'A' && value <= 'F');
}

unsigned
HexValue(char value) noexcept {
   if (value >= '0' && value <= '9') {
      return static_cast<unsigned>(value - '0');
   }

   if (value >= 'a' && value <= 'f') {
      return static_cast<unsigned>(value - 'a' + HEX_LETTER_OFFSET);
   }

   return static_cast<unsigned>(value - 'A' + HEX_LETTER_OFFSET);
}

void
AppendDecoded(std::string& output, std::string_view input, bool plus_as_space) {
   for (std::size_t i = 0; i < input.size(); ++i) {
      char const value = input.at(i);
      if (
        value == '%' && i + 2 < input.size() && IsHex(input.at(i + 1)) && IsHex(input.at(i + 2))
      ) {
         auto const byte = static_cast<char>(
           (HexValue(input.at(i + 1)) << HEX_NIBBLE_SHIFT) | HexValue(input.at(i + 2))
         );
         output.push_back(byte);
         i += 2;
      } else if (value == '+' && plus_as_space) {
         output.push_back(' ');
      } else {
         output.push_back(value);
      }
   }
}

std::string_view
QueryPartOf(std::string_view query) noexcept {
   auto const start = query.find_first_of('?');
   if (start == std::string_view::npos) {
      return query;
   }

   return query.substr(start + 1);
}

void
AppendParam(QueryParams& params, std::string_view segment) {
   auto const equals = segment.find('=');
   auto const name = segment.substr(0, equals == std::string_view::npos ? segment.size() : equals);
   auto const value =
     equals == std::string_view::npos ? std::string_view{} : segment.substr(equals + 1);

   params.emplace_back(PercentDecode(name, true), PercentDecode(value, true));
}

}  // namespace

std::string
PercentDecode(std::string_view input, bool plus_as_space) {
   std::string output{};
   output.reserve(input.size());
   AppendDecoded(output, input, plus_as_space);

   return output;
}

QueryParams
ParseQuery(std::string_view query) {
   QueryParams params{};
   auto const  text = QueryPartOf(query);

   std::size_t offset = 0;
   while (offset <= text.size()) {
      auto const ampersand = text.find('&', offset);
      auto const end       = ampersand == std::string_view::npos ? text.size() : ampersand;
      auto const segment   = text.substr(offset, end - offset);
      if (!segment.empty()) {
         AppendParam(params, segment);
      }

      if (ampersand == std::string_view::npos) {
         break;
      }

      offset = ampersand + 1;
   }

   return params;
}

std::optional<std::string>
QueryValue(std::string_view query, std::string_view name) {
   for (auto const& [key, value] : ParseQuery(query)) {
      if (key == name) {
         return value;
      }
   }
   return std::nullopt;
}

}  // namespace transport
