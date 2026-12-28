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

#ifdef _WIN32
#   include <winsock2.h>
#   include <ws2tcpip.h>
#   include <iphlpapi.h>
#   include <netioapi.h>
#   include <windows.h>
#else
#   include <arpa/inet.h>
#   include <ifaddrs.h>
#   include <net/if.h>
#   include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace transport::detail {
namespace {

constexpr unsigned         OCTET_DECIMAL_BASE   = 10;
constexpr unsigned         IPV4_LOOPBACK_FIRST  = 127;
constexpr unsigned         IPV4_MULTICAST_FIRST = 224;
constexpr std::string_view LINK_LOCAL_PREFIX    = "169.254.";

}  // namespace

void
AppendLanAddress(std::vector<std::string>& addresses, std::string_view text) {
   auto const normalized = NormalizeAddress(text);
   if (normalized.empty()) {
      return;
   }

   // LAN addresses are reported as IPv4 literals because IPv6 link-local addresses require a scope
   // identifier to be usable in a URL. The IPv6 loopback authority is always included separately.
   if (normalized.find(':') != std::string_view::npos) {
      return;
   }

   if (normalized.starts_with(LINK_LOCAL_PREFIX)) {
      return;
   }

   // NormalizeAddress returned a canonical dotted IPv4 literal: it has a dot and only digits in
   // its first octet.
   unsigned   first_octet = 0;
   auto const dot         = normalized.find('.');
   for (std::size_t index = 0; index < dot; ++index) {
      first_octet =
        first_octet * OCTET_DECIMAL_BASE + static_cast<unsigned>(normalized.at(index) - '0');
   }

   if (
     (first_octet == 0) || (first_octet == IPV4_LOOPBACK_FIRST)
     || (first_octet >= IPV4_MULTICAST_FIRST)
   ) {
      return;
   }

   addresses.emplace_back(normalized);
}

void
AppendLanHostName(std::vector<std::string>& names, std::string_view raw) {
   auto normalized = NormalizeHostName(raw);
   if (normalized.empty()) {
      return;
   }

   names.emplace_back(std::move(normalized));
}

}  // namespace transport::detail

namespace transport {
namespace {

#ifdef _WIN32
std::string
WideToUtf8(std::wstring const& text) {
   if (text.empty()) {
      return {};
   }

   int const bytes = WideCharToMultiByte(
     CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr
   );
   if (bytes <= 0) {
      return {};
   }

   std::string utf8(static_cast<std::size_t>(bytes), '\0');
   if (
     WideCharToMultiByte(
       CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8.data(), bytes, nullptr, nullptr
     )
     <= 0
   ) {
      return {};
   }
   return utf8;
}

std::string
ComputerName(COMPUTER_NAME_FORMAT format) {
   DWORD size = 0;
   (void)GetComputerNameExW(format, nullptr, &size);
   if (size == 0) {
      return {};
   }

   std::wstring buffer(size, L'\0');
   if (!GetComputerNameExW(format, buffer.data(), &size) || size == 0) {
      return {};
   }

   buffer.resize(size);
   return WideToUtf8(buffer);
}

std::vector<std::string>
WindowsAdapterAddresses() {
   constexpr ULONG FLAGS =
     GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;

   ULONG             size   = 0;
   ULONG             result = ERROR_BUFFER_OVERFLOW;
   std::vector<BYTE> buffer{};

   for (int attempt = 0; attempt < 4 && result == ERROR_BUFFER_OVERFLOW; ++attempt) {
      if (size == 0 || buffer.empty()) {
         (void)GetAdaptersAddresses(AF_INET, FLAGS, nullptr, nullptr, &size);
      }

      if (size == 0) {
         return {};
      }

      buffer.resize(size);
      auto* adapters =
        reinterpret_cast<IP_ADAPTER_ADDRESSES*>(  // NOLINT(*-pro-type-reinterpret-cast)
          buffer.data()
        );
      result = GetAdaptersAddresses(AF_INET, FLAGS, nullptr, adapters, &size);
      if (result != ERROR_SUCCESS) {
         continue;
      }

      std::vector<std::string> addresses{};
      for (auto* adapter = adapters; adapter != nullptr; adapter = adapter->Next) {
         if (
           adapter->OperStatus != IfOperStatusUp || adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK
         ) {
            continue;
         }

         for (auto* unicast = adapter->FirstUnicastAddress; unicast != nullptr;
              unicast       = unicast->Next) {
            auto const* socket_address = unicast->Address.lpSockaddr;
            if (!socket_address || socket_address->sa_family != AF_INET) {
               continue;
            }

            auto const* ipv4 =
              reinterpret_cast<sockaddr_in const*>(  // NOLINT(*-pro-type-reinterpret-cast)
                socket_address
              );
            std::array<char, INET_ADDRSTRLEN> text{};
            if (inet_ntop(AF_INET, &ipv4->sin_addr, text.data(), text.size()) != nullptr) {
               detail::AppendLanAddress(addresses, text.data());
            }
         }
      }

      return addresses;
   }

   return {};
}

std::vector<std::string>
PlatformHostNames() {
   std::vector<std::string> names{};
   detail::AppendLanHostName(names, ComputerName(ComputerNameNetBIOS));
   detail::AppendLanHostName(names, ComputerName(ComputerNameDnsHostname));
   detail::AppendLanHostName(names, ComputerName(ComputerNameDnsFullyQualified));

   return names;
}

}  // namespace

std::vector<std::string>
LocalHostAddresses() {
   auto addresses = WindowsAdapterAddresses();
   detail::SortUnique(addresses);

   return addresses;
}

std::vector<std::string>
LocalHostNames() {
   auto names = PlatformHostNames();
   detail::SortUnique(names);

   return names;
}

std::vector<std::string>
LocalAllowedHosts() {
   std::vector<std::string> allowed{};
   allowed.emplace_back("localhost");
   allowed.emplace_back("127.0.0.1");
   allowed.emplace_back("[::1]");

   for (auto const& address : LocalHostAddresses()) {
      if (address.find(':') == std::string::npos) {
         allowed.emplace_back(address);
      } else {
         allowed.emplace_back("[" + address + "]");
      }
   }

   for (auto const& name : LocalHostNames()) {
      allowed.emplace_back(name);
   }

   detail::SortUnique(allowed);
   return allowed;
}

#else

constexpr std::size_t HOSTNAME_BUFFER_SIZE = 256;

std::vector<std::string>
ReadableHostNames() {
   std::vector<std::string>               names{};
   std::array<char, HOSTNAME_BUFFER_SIZE> hostname{};
   if (::gethostname(hostname.data(), hostname.size()) == 0) {
      hostname.back() = '\0';
      detail::AppendLanHostName(names, hostname.data());
   }

   return names;
}

}  // namespace

std::vector<std::string>
LocalHostAddresses() {
   std::vector<std::string> addresses{};
   ifaddrs*                 interfaces = nullptr;
   if (::getifaddrs(&interfaces) != 0) {
      return addresses;
   }

   for (auto* entry = interfaces; entry != nullptr; entry = entry->ifa_next) {
      if (!entry->ifa_addr || entry->ifa_addr->sa_family != AF_INET) {
         continue;
      }

      if ((entry->ifa_flags & IFF_UP) == 0 || (entry->ifa_flags & IFF_LOOPBACK) != 0) {
         continue;
      }

      auto const* ipv4 =
        reinterpret_cast<sockaddr_in const*>(  // NOLINT(*-pro-type-reinterpret-cast)
          entry->ifa_addr
        );
      std::array<char, INET_ADDRSTRLEN> text{};
      if (inet_ntop(AF_INET, &ipv4->sin_addr, text.data(), text.size()) != nullptr) {
         detail::AppendLanAddress(addresses, text.data());
      }
   }

   ::freeifaddrs(interfaces);
   detail::SortUnique(addresses);
   return addresses;
}

std::vector<std::string>
LocalHostNames() {
   auto names = ReadableHostNames();
   detail::SortUnique(names);

   return names;
}

std::vector<std::string>
LocalAllowedHosts() {
   std::vector<std::string> allowed{};
   allowed.emplace_back("localhost");
   allowed.emplace_back("127.0.0.1");
   allowed.emplace_back("[::1]");

   for (auto const& address : LocalHostAddresses()) {
      allowed.emplace_back(address);
   }

   for (auto const& name : LocalHostNames()) {
      allowed.emplace_back(name);
   }

   detail::SortUnique(allowed);
   return allowed;
}

#endif

}  // namespace transport
