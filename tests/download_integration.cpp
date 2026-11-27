#include <iiNetwork/Download.h>
#include <iiNetwork/Server.h>
#include <openssl/sha.h>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <thread>

using namespace ii::network;
using namespace std::chrono_literals;
namespace
{
void check(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
template<class T> T take(Result<T> value) { if (!value) throw std::runtime_error(value.error().message); return std::move(*value); }
DownloadSha256 sha(std::string_view bytes)
{
    DownloadSha256 value{}; SHA256(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size(), value.data()); return value;
}
DownloadEvent event(DownloadEventKind kind) { DownloadEvent result; result.kind = kind; return result; }
HttpRequest source(unsigned port)
{
    HttpRequest value; value.url = "http://127.0.0.1:" + std::to_string(port) + "/data";
    value.proxy.type = ProxyType::disabled; return value;
}
}
int main()
{
    try
    {
        ii::runtime::EventLoop loop;
        HttpServer primary(loop), mirror(loop);
        unsigned calls = 0;
        check(primary.listen({IpAddress::loopback(AddressFamily::ipv4), 0}, [&](const ServerRequest& request)
        {
            ++calls;
            check(request.headers.contains("range") && request.headers.at("range") == "bytes=3-", "wrong range sent");
            check(request.headers.contains("if-range") && request.headers.at("if-range") == "\"version\"", "wrong validator sent");
            if (calls == 1) return ServerResponse{503, {}, "temporary error body must be ignored"};
            return ServerResponse{206, {{"Content-Range", "bytes 3-5/6"}, {"ETag", "\"version\""}}, "def"};
        }), "primary listen");
        check(mirror.listen({IpAddress::loopback(AddressFamily::ipv4), 0}, [](const ServerRequest&)
        {
            return ServerResponse{200, {}, "abcdef"};
        }), "mirror listen");
        ContentDownloadRequest request;
        request.sources = {source(primary.port()), source(mirror.port())};
        request.existing_bytes = 3; request.resume_etag = "\"version\"";
        request.expected_sha256 = sha("abcdef");
        DownloadTransferPolicy policy; policy.retry_delay = 0ms; policy.maximum_bytes = 128;
        StreamingDownloadSession session(request, policy);
        std::string stored = "abc";
        auto next = take(session.execute(event(DownloadEventKind::start)));
        check(next.action == DownloadAction::read_prefix, "expected prefix request");
        auto prefix = event(DownloadEventKind::prefix); prefix.bytes = stored;
        next = take(session.execute(prefix));
        Http client(loop);
        while (next.action != DownloadAction::complete)
        {
            if (next.action == DownloadAction::retry_later)
            {
                next = take(session.execute(event(DownloadEventKind::retry_ready)));
                continue;
            }
            if (next.action == DownloadAction::verify_storage)
            {
                auto verified = event(DownloadEventKind::storage_verified);
                verified.stored_bytes = stored.size(); verified.storage_sha256 = sha(stored);
                next = take(session.execute(verified)); continue;
            }
            check(next.action == DownloadAction::send_request && next.http_request.has_value(), "unexpected action");
            auto http = std::move(*next.http_request);
            std::string callback_error; bool done = false; HttpResponse response;
            http.received_headers = [&](long status, const HeaderFields& fields)
            {
                auto input = event(DownloadEventKind::headers); input.status = status; input.headers = fields;
                auto output = session.execute(input);
                if (!output) { callback_error = output.error().message; return false; }
                return true;
            };
            http.consume = [&](std::string_view bytes)
            {
                auto input = event(DownloadEventKind::body); input.bytes = bytes;
                auto output = session.execute(input);
                if (!output) { callback_error = output.error().message; return false; }
                if (output->action == DownloadAction::write_chunk)
                {
                    stored.append(output->bytes);
                    auto ack = event(DownloadEventKind::write_completed); ack.accepted = true;
                    auto acknowledged = session.execute(ack);
                    if (!acknowledged) { callback_error = acknowledged.error().message; return false; }
                }
                return true;
            };
            auto started = client.request(std::move(http), [&](HttpResponse value) { response = std::move(value); done = true; });
            if (!started) throw std::runtime_error(started.error().message);
            auto until = ii::runtime::Clock::now() + 5s;
            while (!done && ii::runtime::Clock::now() < until) { loop.poll(); std::this_thread::sleep_for(1ms); }
            check(done, "HTTP callback timed out");
            if (!callback_error.empty()) throw std::runtime_error(callback_error);
            auto finished = event(DownloadEventKind::finished); finished.response = std::move(response);
            next = take(session.execute(finished));
        }
        check(stored == "abcdef" && calls == 2, "stream or retry mismatch");
        check(next.result && next.result->verification == DownloadVerification::verified && next.result->mirrors_matched == 1,
              "cross verification mismatch");
        std::cout << "loopback streaming, retry, range and cross-verification passed\n";
    }
    catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
