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

/**
 * @file rest_api.cpp
 * @brief Small REST + WebSocket server built on `transport::Secure`, the Router and alx-home/json.
 *
 * Routes (every handler answers `application/json`, the `/ws` route upgrades to WebSocket):
 *   GET    /health          -> 200 {"status":"ok"}
 *   GET    /api/items       -> 200 {"items":[...]}
 *   POST   /api/items       -> 201 item + `Location` (400 malformed JSON, 422 invalid values)
 *   GET    /api/items/:id   -> 200 item (404 {"error":"item not found"})
 *   PUT    /api/items/:id   -> 200 item (400/422/404)
 *   DELETE /api/items/:id   -> 204 (404 {"error":"item not found"})
 *   GET    /ws              -> WebSocket echo (text stays text, binary stays binary)
 *
 * Requests go through `transport::Secure`, so the listener is bounded to loopback, requests are
 * rate limited per client, Host/Origin are checked and security headers are added by the policy
 * layer. Policy refusals themselves (401, 403, 429, invalid Host) are plain text produced before
 * any handler runs.
 *
 * Usage: rest_api [--port N] [--exposure local|lan|reverse-proxy] [--allowed-host HOST]...
 *                 [--secret S] [--rps N] [--burst N] [--log-file FILE]
 *   --port N             port (default 8080, 0 picks a free port)
 *   --exposure E         `local` (default), `lan` or `reverse-proxy`; `direct` needs a TLS engine
 *                        that this example does not configure
 *   --allowed-host HOST  public authority served behind the proxy, repeatable (required for
 *                        `reverse-proxy`, e.g. `--allowed-host api.example.com`)
 *   --secret S           shared secret the proxy injects (16 characters or more, required for
 *                        `reverse-proxy`); never printed or logged
 *   --rps N              sustained requests per second per client (default 20)
 *   --burst N            token bucket size per client (default 40)
 *   --log-file FILE      rotating JSON-lines access log (default: stderr alongside diagnostics)
 *
 * Prints `listening <port>` on stdout once bound, diagnostics and access log on stderr.
 * Exit codes: 0 clean shutdown, 1 startup/runtime error, 2 bad command line.
 */

#include <jspronet/core/AsyncSocket.h>
#include <jspronet/core/Types.h>
#include <jspronet/http/HttpResponse.h>
#include <jspronet/http/Router.h>
#include <jspronet/server/Security.h>
#include <jspronet/server/Server.h>
#include <jspronet/websocket/WebSocketStream.h>

#include <json/exceptions.h>
#include <json/json.h>
#include <json/json.inl>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr std::uint16_t    DEFAULT_PORT         = 8080;
constexpr int              DECIMAL_BASE         = 10;
constexpr std::size_t      MAX_NAME_LENGTH      = 128;
constexpr std::int64_t     MIN_QUANTITY         = 1;
constexpr std::int64_t     MAX_QUANTITY         = 1'000'000;
constexpr unsigned char    FIRST_PRINTABLE_BYTE = 0x20;
constexpr unsigned char    DELETE_BYTE          = 0x7F;
constexpr std::uint64_t    INITIAL_ITEM_ID      = 1;
constexpr std::string_view WEBSOCKET_PATH       = "/ws";
constexpr std::uint16_t    UNUSED_PORT          = 0;

/** @brief JSON body accepted by `POST /api/items` and `PUT /api/items/:id`. */
struct ItemInput {
   std::string  name_{};
   std::int64_t quantity_{0};

   [[maybe_unused]] static constexpr js::Proto PROTOTYPE{
     js::_{"name", &ItemInput::name_},
     js::_{"quantity", &ItemInput::quantity_},
   };
};

/** @brief Stored item as returned by every `/api/items` route. */
struct Item {
   std::string  id_{};
   std::string  name_{};
   std::int64_t quantity_{0};

   [[maybe_unused]] static constexpr js::Proto PROTOTYPE{
     js::_{"id", &Item::id_},
     js::_{"name", &Item::name_},
     js::_{"quantity", &Item::quantity_},
   };
};

/** @brief `GET /api/items` response. */
struct ItemList {
   std::vector<Item> items_{};

   [[maybe_unused]] static constexpr js::Proto PROTOTYPE{
     js::_{"items", &ItemList::items_},
   };
};

/** @brief `GET /health` response. */
struct Health {
   std::string status_{};

   [[maybe_unused]] static constexpr js::Proto PROTOTYPE{
     js::_{"status", &Health::status_},
   };
};

/** @brief Error body used by every JSON error response of the handlers. */
struct ErrorBody {
   std::string error_{};

   [[maybe_unused]] static constexpr js::Proto PROTOTYPE{
     js::_{"error", &ErrorBody::error_},
   };
};

/**
 * @brief In-memory item storage shared by every handler thread.
 *
 * The server runs handlers on several threads, so each operation takes the mutex and returns
 * copies; no reference into the map escapes the lock.
 */
class ItemStore {
public:
   /** @brief Items ordered by id. */
   [[nodiscard]] std::vector<Item> List() const {
      std::scoped_lock  lock{mutex_};
      std::vector<Item> items{};
      items.reserve(items_.size());
      for (auto const& entry : items_) {
         items.push_back(entry.second);
      }
      return items;
   }

   /** @brief Item with @p id, or `std::nullopt` when absent. */
   [[nodiscard]] std::optional<Item> Get(std::string_view id) const {
      std::scoped_lock lock{mutex_};
      auto const       it = items_.find(id);
      if (it == items_.end()) {
         return std::nullopt;
      }
      return it->second;
   }

   /** @brief Insert a new item and return the stored copy with its assigned id. */
   [[nodiscard]] Item Create(std::string const& name, std::int64_t quantity) {
      std::scoped_lock lock{mutex_};
      auto const       id = std::to_string(next_id_++);
      Item             item{.id_ = id, .name_ = name, .quantity_ = quantity};
      items_.emplace(id, item);
      return item;
   }

   /** @brief Replace the fields of item @p id, or `std::nullopt` when absent. */
   [[nodiscard]] std::optional<Item>
   Update(std::string_view id, std::string const& name, std::int64_t quantity) {
      std::scoped_lock lock{mutex_};
      auto const       it = items_.find(id);
      if (it == items_.end()) {
         return std::nullopt;
      }

      it->second.name_     = name;
      it->second.quantity_ = quantity;
      return it->second;
   }

   /** @brief Remove item @p id; returns whether it existed. */
   bool Erase(std::string_view id) {
      std::scoped_lock lock{mutex_};
      return items_.erase(std::string{id}) != 0;
   }

private:
   mutable std::mutex                       mutex_{};
   std::map<std::string, Item, std::less<>> items_{};
   std::uint64_t                            next_id_{INITIAL_ITEM_ID};
};

struct Arguments {
   std::uint16_t            port_{DEFAULT_PORT};
   transport::Exposure      exposure_{transport::Exposure::LOCAL};
   std::vector<std::string> allowed_hosts_{};
   std::string              secret_{};
   std::uint32_t            requests_per_second_{transport::security_defaults::REQUESTS_PER_SECOND};
   std::uint32_t            request_burst_{transport::security_defaults::REQUEST_BURST};
   std::string              log_file_{};
};

/** @brief Command-line argument at @p index, which the caller bounds-checks through @p args. */
char*
ArgAt(std::span<char*> args, std::size_t index) {
   return args.subspan(index).front();
}

void
PrintUsage() {
   std::cerr
     << "usage: rest_api [--port N] [--exposure local|lan|reverse-proxy] [--allowed-host HOST]...\n"
        "                [--secret S] [--rps N] [--burst N] [--log-file FILE]\n"
        "  --port N             port (default 8080, 0 picks a free port)\n"
        "  --exposure E         `local` (default), `lan` or `reverse-proxy`\n"
        "  --allowed-host HOST  authority to accept, repeatable (required for `reverse-proxy`;\n"
        "                       optional absolute host/address selection for `lan`)\n"
        "  --secret S           shared secret the proxy injects (16 characters or more, required\n"
        "                       for `reverse-proxy`)\n"
        "  --rps N              sustained requests per second per client (default 20)\n"
        "  --burst N            token bucket size per client (default 40)\n"
        "  --log-file FILE      rotating JSON-lines access log (default: stderr)\n";
}

bool
Parse(std::span<char*> args, Arguments& arguments) {
   for (std::size_t i = 1; i < args.size(); ++i) {
      auto const flag = std::string_view{ArgAt(args, i)};
      if (flag == "--port" && i + 1 < args.size()) {
         arguments.port_ =
           static_cast<std::uint16_t>(std::strtoul(ArgAt(args, ++i), nullptr, DECIMAL_BASE));
      } else if (flag == "--exposure" && i + 1 < args.size()) {
         auto const exposure = transport::ParseExposure(ArgAt(args, ++i));
         if (!exposure || *exposure == transport::Exposure::DIRECT) {
            std::cerr << "rest_api: --exposure must be 'local', 'lan' or 'reverse-proxy'; "
                         "'direct' needs a TLS engine, which this example does not configure\n";
            return false;
         }
         arguments.exposure_ = *exposure;
      } else if (flag == "--allowed-host" && i + 1 < args.size()) {
         arguments.allowed_hosts_.emplace_back(ArgAt(args, ++i));
      } else if (flag == "--secret" && i + 1 < args.size()) {
         arguments.secret_ = ArgAt(args, ++i);
      } else if (flag == "--rps" && i + 1 < args.size()) {
         arguments.requests_per_second_ =
           static_cast<std::uint32_t>(std::strtoul(ArgAt(args, ++i), nullptr, DECIMAL_BASE));
      } else if (flag == "--burst" && i + 1 < args.size()) {
         arguments.request_burst_ =
           static_cast<std::uint32_t>(std::strtoul(ArgAt(args, ++i), nullptr, DECIMAL_BASE));
      } else if (flag == "--log-file" && i + 1 < args.size()) {
         arguments.log_file_ = ArgAt(args, ++i);
      } else {
         PrintUsage();
         return false;
      }
   }

   if (
     arguments.exposure_ == transport::Exposure::REVERSE_PROXY && arguments.allowed_hosts_.empty()
   ) {
      std::cerr << "rest_api: --exposure reverse-proxy requires at least one --allowed-host "
                   "(the public authority the proxy forwards)\n";
      return false;
   }

   return true;
}

/** @brief Whether @p text holds only JSON whitespace. */
[[nodiscard]] bool
IsBlank(std::string_view text) noexcept {
   for (auto const character : text) {
      if (character != ' ' && character != '\t' && character != '\n' && character != '\r') {
         return false;
      }
   }
   return true;
}

/**
 * @brief Parse @p body as a JSON object of type @p T, rejecting trailing data.
 *
 * The parser message is deliberately not forwarded to the client: it quotes the input back and
 * would turn error responses into an echo service.
 */
template <typename T>
[[nodiscard]] std::optional<T>
ParseJsonObject(std::string_view body) {
   if (IsBlank(body)) {
      return std::nullopt;
   }

   try {
      auto [value, remainder] = js::Pparse<T>(body);
      if (!IsBlank(remainder)) {
         return std::nullopt;
      }
      return value;
   } catch (js::ParsingError const&) {
      return std::nullopt;
   }
}

/**
 * @brief Check the domain rules the JSON layer cannot express.
 *
 * alx-home/json validates syntax and types only; for instance an out-of-range integer saturates
 * instead of failing, so range and control-character checks belong to the application.
 */
[[nodiscard]] std::optional<std::string>
ValidateItem(ItemInput const& input) {
   if (input.name_.empty()) {
      return std::string{"name must not be empty"};
   }
   if (input.name_.size() > MAX_NAME_LENGTH) {
      return "name must be at most " + std::to_string(MAX_NAME_LENGTH) + " bytes";
   }
   for (auto const character : input.name_) {
      auto const byte = static_cast<unsigned char>(character);
      if (byte < FIRST_PRINTABLE_BYTE || byte == DELETE_BYTE) {
         return std::string{"name must not contain control characters"};
      }
   }
   if (input.quantity_ < MIN_QUANTITY || input.quantity_ > MAX_QUANTITY) {
      return "quantity must be between " + std::to_string(MIN_QUANTITY) + " and "
             + std::to_string(MAX_QUANTITY);
   }
   return std::nullopt;
}

template <typename T>
[[nodiscard]] transport::HttpResponse
JsonBody(transport::Status status, T const& body) {
   return transport::HttpResponse::Json(status, js::Stringify(body));
}

[[nodiscard]] transport::HttpResponse
JsonError(transport::Status status, std::string_view message) {
   return JsonBody(status, ErrorBody{.error_ = std::string{message}});
}

[[nodiscard]] transport::HttpResponse
CreateItem(ItemStore& store, std::string_view body) {
   auto const input = ParseJsonObject<ItemInput>(body);
   if (!input) {
      return JsonError(
        transport::Status::BAD_REQUEST,
        "invalid JSON body: expected an object with name (string) and quantity (integer)"
      );
   }
   if (auto const problem = ValidateItem(*input)) {
      return JsonError(transport::Status::UNPROCESSABLE_CONTENT, *problem);
   }

   auto const created  = store.Create(input->name_, input->quantity_);
   auto       response = JsonBody(transport::Status::CREATED, created);
   response.SetHeader("Location", "/api/items/" + created.id_);
   return response;
}

[[nodiscard]] transport::HttpResponse
UpdateItem(ItemStore& store, transport::RouteParams const& params, std::string_view body) {
   auto const input = ParseJsonObject<ItemInput>(body);
   if (!input) {
      return JsonError(
        transport::Status::BAD_REQUEST,
        "invalid JSON body: expected an object with name (string) and quantity (integer)"
      );
   }
   if (auto const problem = ValidateItem(*input)) {
      return JsonError(transport::Status::UNPROCESSABLE_CONTENT, *problem);
   }

   auto const id = params.Get("id");
   if (!id) {
      return JsonError(transport::Status::NOT_FOUND, "item not found");
   }
   auto const updated = store.Update(*id, input->name_, input->quantity_);
   if (!updated) {
      return JsonError(transport::Status::NOT_FOUND, "item not found");
   }
   return JsonBody(transport::Status::OK, *updated);
}

[[nodiscard]] transport::HttpResponse
GetItem(ItemStore const& store, transport::RouteParams const& params) {
   auto const id = params.Get("id");
   if (id) {
      if (auto const item = store.Get(*id)) {
         return JsonBody(transport::Status::OK, *item);
      }
   }
   return JsonError(transport::Status::NOT_FOUND, "item not found");
}

[[nodiscard]] transport::HttpResponse
EraseItem(ItemStore& store, transport::RouteParams const& params) {
   auto const id = params.Get("id");
   if (id && store.Erase(*id)) {
      return transport::HttpResponse::Empty(transport::Status::NO_CONTENT);
   }
   return JsonError(transport::Status::NOT_FOUND, "item not found");
}

/** @brief Join method or host names the way the `Allow` header expects them. */
[[nodiscard]] std::string
JoinAllowed(std::vector<std::string> const& values) {
   std::string result{};
   for (auto const& value : values) {
      if (!result.empty()) {
         result += ", ";
      }
      result += value;
   }
   return result;
}

[[nodiscard]] transport::Router
BuildRouter(std::shared_ptr<ItemStore> const& store) {
   transport::Router router{};

   router.Get("/health", [](transport::Server::Request const&, transport::RouteParams const&) {
      return JsonBody(transport::Status::OK, Health{.status_ = "ok"});
   });

   router.Get(
     "/api/items", [store](transport::Server::Request const&, transport::RouteParams const&) {
        return JsonBody(transport::Status::OK, ItemList{.items_ = store->List()});
     }
   );

   router.Post(
     "/api/items",
     [store](transport::Server::Request const& request, transport::RouteParams const&) {
        // Buffered requests hand the body over in `Raw().body_`; `Request::BodySize()` stays zero.
        return CreateItem(*store, request.Raw().body_);
     }
   );

   router.Get(
     "/api/items/:id",
     [store](transport::Server::Request const&, transport::RouteParams const& params) {
        return GetItem(*store, params);
     }
   );

   router.Put(
     "/api/items/:id",
     [store](transport::Server::Request const& request, transport::RouteParams const& params) {
        return UpdateItem(*store, params, request.Raw().body_);
     }
   );

   router.Delete(
     "/api/items/:id",
     [store](transport::Server::Request const&, transport::RouteParams const& params) {
        return EraseItem(*store, params);
     }
   );

   return router;
}

}  // namespace

/** @brief Run the REST + WebSocket server; exceptions are contained by `main`. */
int
Run(std::span<char*> args) {
   Arguments arguments{};
   if (!Parse(args, arguments)) {
      return 2;
   }

   transport::ServerConfig    config{};
   transport::SecurityOptions options{};
   options.exposure_            = arguments.exposure_;
   options.port_                = arguments.port_;
   options.allowed_hosts_       = arguments.allowed_hosts_;
   options.shared_secret_       = arguments.secret_;
   options.requests_per_second_ = arguments.requests_per_second_;
   options.request_burst_       = arguments.request_burst_;
   options.log_file_            = arguments.log_file_;

   std::shared_ptr<transport::SecurityPolicy> policy{};
   std::shared_ptr<transport::Server>         server{};
   try {
      // Secure() settles the profile, hardens the limits/timeouts/policy and wires the guards.
      policy = transport::Secure(config, options);
      server = transport::Server::Create(config);
   } catch (std::exception const& error) {
      std::cerr << "rest_api: " << error.what() << '\n';
      return 1;
   }

   auto const store  = std::make_shared<ItemStore>();
   auto const router = BuildRouter(store);

   server->OnRequest([router](transport::Server::Request const& request) {
      auto result = router.Match(request.Method(), request.Target());
      if (result.handler_) {
         return result.handler_(request, result.params_);
      }

      // Answer routing failures with JSON too instead of the router's default plain-text body.
      if (result.status_ == transport::Status::METHOD_NOT_ALLOWED) {
         auto response = JsonError(transport::Status::METHOD_NOT_ALLOWED, "method not allowed");
         response.SetHeader("Allow", JoinAllowed(result.allowed_methods_));
         return response;
      }
      return JsonError(transport::Status::NOT_FOUND, "route not found");
   });

   server->OnUpgrade(
     [](transport::Server::Request const& request, std::shared_ptr<transport::AsyncSocket> socket) {
        auto session = [raw  = request.Raw(),
                        path = std::string{request.Path()},
                        socket,
                        limits = request.ConfiguredLimits()]() -> Promise<void> {
           if (path != WEBSOCKET_PATH) {
              auto response = JsonError(transport::Status::NOT_FOUND, "route not found");
              response.SetHeader("Connection", "close");
              co_await socket->Write(response.Serialize());
              co_return;
           }

           // Echo loop: text stays text, binary stays binary, both bounded by the listener limits.
           auto stream = co_await transport::WebSocketStream::Accept(socket, raw, limits);
           while (auto const message = co_await stream->Read()) {
              if (stream->LastMessageWasBinary()) {
                 co_await stream->WriteBinary(*message);
              } else {
                 co_await stream->WriteText(*message);
              }
           }
        };

        return Promise<void>{std::move(session)};
     }
   );

   auto const bound = server->Port();
   if (bound == UNUSED_PORT) {
      std::cerr << "rest_api: server did not bind a port\n";
      return 1;
   }

   std::cout << "listening " << bound << std::endl;
   std::cerr << "rest_api: port=" << bound
             << " exposure=" << transport::ExposureName(policy->GetExposure())
             << " rps=" << policy->Options().requests_per_second_
             << " burst=" << policy->Options().request_burst_;
   if (policy->RequiresSecret()) {
      std::cerr << " allowed_hosts=" << JoinAllowed(policy->Options().allowed_hosts_);
   } else if (policy->GetExposure() == transport::Exposure::LAN) {
      auto const addresses = transport::LocalHostAddresses();

      std::cerr << " addresses=";
      for (std::size_t index = 0; index < addresses.size(); ++index) {
         std::cerr << (index == 0 ? "" : ",") << "http://" << addresses.at(index) << ':' << bound;
      }
   }
   std::cerr << '\n';

   auto running = server->Run();
   running.WaitDone();
   return 0;
}

int
main(int argc, char** argv) {
   try {
      return Run(std::span{argv, static_cast<std::size_t>(argc)});
   } catch (std::exception const& error) {
      // `fputs` cannot throw where a stream insertion could allocate, keeping the handler itself
      // exception-free.
      static_cast<void>(std::fputs("rest_api: fatal error: ", stderr));
      static_cast<void>(std::fputs(error.what(), stderr));
      static_cast<void>(std::fputc('\n', stderr));
      return 1;
   } catch (...) {
      static_cast<void>(std::fputs("rest_api: fatal error\n", stderr));
      return 1;
   }
}
