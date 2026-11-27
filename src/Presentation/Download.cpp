#include <iiNetwork/Download.h>
#include "HttpInternal.h"
#include <curl/curl.h>
#include <openssl/evp.h>
#include <algorithm>
#include <charconv>
#include <cctype>
#include <limits>
#include <set>
#include <utility>

namespace ii::network
{
namespace
{
// Parsing helpers operate on supplied protocol values only and never access a
// network or storage resource. Strict parsing avoids ambiguous resume offsets.
std::string lower(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}
std::optional<std::uint64_t> number(std::string_view text)
{
    std::uint64_t value{};
    auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (text.empty() || error != std::errc{} || end != text.data() + text.size()) return {};
    return value;
}
bool strong_etag(std::string_view value)
{
    if (value.size() < 2 || value.front() != '"' || value.back() != '"') return false;
    for (auto c : value.substr(1, value.size() - 2))
        if (static_cast<unsigned char>(c) < 0x21 || c == '"' || static_cast<unsigned char>(c) == 0x7f) return false;
    return true;
}
struct Range { std::uint64_t first, last, total; };
std::optional<Range> range(std::string_view value)
{
    if (!value.starts_with("bytes ")) return {};
    value.remove_prefix(6);
    auto dash = value.find('-'), slash = value.find('/');
    if (dash == value.npos || slash == value.npos || dash >= slash) return {};
    auto a = number(value.substr(0, dash)), b = number(value.substr(dash + 1, slash - dash - 1)), c = number(value.substr(slash + 1));
    if (!a || !b || !c || *a > *b || *b >= *c) return {};
    return Range{*a, *b, *c};
}
std::optional<std::string> origin(std::string_view url)
{
    if (!detail::http_url(url)) return {};
    auto parsed = std::unique_ptr<CURLU, decltype(&curl_url_cleanup)>(curl_url(), curl_url_cleanup);
    if (!parsed || curl_url_set(parsed.get(), CURLUPART_URL, std::string(url).c_str(), 0) != CURLUE_OK) return {};
    auto part = [&](CURLUPart key, unsigned flags) -> std::optional<std::string>
    {
        char* raw = nullptr;
        if (curl_url_get(parsed.get(), key, &raw, flags) != CURLUE_OK) return {};
        std::string value(raw); curl_free(raw); return lower(std::move(value));
    };
    auto scheme = part(CURLUPART_SCHEME, 0), host = part(CURLUPART_HOST, 0), port = part(CURLUPART_PORT, CURLU_DEFAULT_PORT);
    if (!scheme || !host || !port) return {};
    return *scheme + "://" + *host + ":" + *port;
}
std::optional<std::string> canonical_url(std::string_view url)
{
    if (!detail::http_url(url)) return {};
    auto parsed = std::unique_ptr<CURLU, decltype(&curl_url_cleanup)>(curl_url(), curl_url_cleanup);
    if (!parsed || curl_url_set(parsed.get(), CURLUPART_URL, std::string(url).c_str(), 0) != CURLUE_OK) return {};
    char* raw = nullptr;
    if (curl_url_get(parsed.get(), CURLUPART_URL, &raw, 0) != CURLUE_OK) return {};
    std::string value(raw); curl_free(raw); return value;
}
bool transient(long code)
{
    return code == CURLE_COULDNT_RESOLVE_HOST || code == CURLE_COULDNT_CONNECT || code == CURLE_OPERATION_TIMEDOUT ||
           code == CURLE_PARTIAL_FILE || code == CURLE_GOT_NOTHING || code == CURLE_SEND_ERROR || code == CURLE_RECV_ERROR;
}
bool transient_status(long status)
{
    return status == 408 || status == 429 || status == 500 || status == 502 || status == 503 || status == 504;
}
bool reserved(std::string_view name)
{
    auto n = lower(std::string(name));
    return n == "range" || n == "if-range" || n == "accept-encoding" || n == "content-length" || n == "transfer-encoding";
}
} // namespace

// All mutable state belongs to the session. EVP is only an incremental digest
// primitive, with no reference to the independently executed HTTP or sink.
struct StreamingDownloadSession::Impl
{
    ContentDownloadRequest request;
    DownloadTransferPolicy policy;
    DownloadProgressEvent progress;
    DownloadResult result;
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> digest{EVP_MD_CTX_new(), EVP_MD_CTX_free};
    std::set<std::string> seen_origins;
    std::string etag, representation_url;
    std::uint64_t offset = 0, attempt_start = 0, pending = 0;
    std::optional<std::uint64_t> expected_total;
    long response_status = 0;
    bool accepted_headers = false, terminal = false, mirror_too_large = false, mirror_rejected = false;

    Impl(ContentDownloadRequest r, DownloadTransferPolicy p) : request(std::move(r)), policy(p) {}
    Result<DownloadTransition> error(ErrorCode code, std::string message, bool fatal = false)
    {
        if (fatal) terminal = true;
        return std::unexpected(Error{code, Layer::presentation, std::move(message)});
    }
    DownloadTransition action(DownloadAction value) const
    {
        DownloadTransition result; result.action = value; result.progress = progress; return result;
    }
    bool hash(std::string_view bytes) { return EVP_DigestUpdate(digest.get(), bytes.data(), bytes.size()) == 1; }
    bool reset_hash() { return digest && EVP_DigestInit_ex(digest.get(), EVP_sha256(), nullptr) == 1; }
    bool finish_hash(DownloadSha256& value)
    {
        unsigned size = 0;
        return EVP_DigestFinal_ex(digest.get(), value.data(), &size) == 1 && size == value.size();
    }
    bool valid() const
    {
        if (!digest || request.sources.empty() || request.sources.size() > 64 || !policy.maximum_bytes ||
            !policy.maximum_attempts || policy.maximum_attempts > 100 || policy.retry_delay.count() < 0 ||
            policy.retry_delay > std::chrono::hours(24) || request.existing_bytes > policy.maximum_bytes ||
            (request.existing_bytes && !strong_etag(request.resume_etag)) ||
            (!request.existing_bytes && (!request.resume_etag.empty() || !request.resume_effective_url.empty())) ||
            (request.existing_bytes && policy.follow_redirects && request.resume_effective_url.empty()) ||
            (!request.resume_effective_url.empty() && !canonical_url(request.resume_effective_url))) return false;
        for (auto source : request.sources)
        {
            if (source.method != "GET" || !source.body.empty() || source.upload || source.upload_size || source.consume ||
                source.progress || source.transfer_progress || source.received_headers) return false;
            for (const auto& [name, value] : source.headers) { (void)value; if (reserved(name)) return false; }
            for (const auto& [name, value] : source.header_fields.entries()) { (void)value; if (reserved(name)) return false; }
            source.timeout = policy.timeout; source.connect_timeout = policy.connect_timeout;
            source.initial_response_timeout = policy.initial_response_timeout; source.inactivity_timeout = policy.inactivity_timeout;
            source.maximum_redirects = policy.maximum_redirects; source.follow_redirects = policy.follow_redirects;
            if (!detail::http_request(source) || !origin(source.url)) return false;
        }
        return true;
    }
    Result<DownloadTransition> send_request()
    {
        auto source = request.sources[progress.source_index];
        source.timeout = policy.timeout; source.connect_timeout = policy.connect_timeout;
        source.initial_response_timeout = policy.initial_response_timeout; source.inactivity_timeout = policy.inactivity_timeout;
        source.maximum_bytes = policy.maximum_bytes; source.maximum_redirects = policy.maximum_redirects;
        source.follow_redirects = policy.follow_redirects; source.accept_compression = false;
        if (!source.header_fields.set("Accept-Encoding", "identity")) return error(ErrorCode::invalid_argument, "invalid encoding header", true);
        if (offset)
        {
            if (!strong_etag(etag)) return error(ErrorCode::remote_error, "partial transfer has no strong ETag for safe resume", true);
            if (!source.header_fields.set("Range", "bytes=" + std::to_string(offset) + "-") ||
                !source.header_fields.set("If-Range", etag)) return error(ErrorCode::invalid_argument, "invalid range header", true);
        }
        if (!detail::http_request(source)) return error(ErrorCode::invalid_argument, "invalid download HTTP request", true);
        attempt_start = offset; accepted_headers = false; response_status = 0;
        progress.phase = DownloadPhase::receiving; progress.source_bytes = offset;
        auto next = action(DownloadAction::send_request); next.http_request = std::move(source); return next;
    }
    Result<DownloadTransition> next_source()
    {
        for (auto next = progress.source_index + 1; next < request.sources.size(); ++next)
        {
            auto candidate = origin(request.sources[next].url);
            if (!candidate || seen_origins.contains(*candidate)) { ++result.mirrors_unavailable; continue; }
            progress.source_index = next;
            if (!reset_hash()) return error(ErrorCode::unavailable, "SHA-256 initialization failed", true);
            offset = 0; etag.clear(); representation_url.clear(); expected_total.reset(); progress.total_bytes.reset();
            mirror_too_large = false; mirror_rejected = false;
            progress.source_bytes = 0; progress.attempt = 1;
            return send_request();
        }
        progress.phase = DownloadPhase::verifying_storage;
        return action(DownloadAction::verify_storage);
    }
    Result<DownloadTransition> retry_or_fail(bool retryable, std::string message)
    {
        if (retryable && progress.attempt < policy.maximum_attempts)
        {
            if (offset && !strong_etag(etag))
            {
                // A comparison source that cannot be resumed is unavailable;
                // its failure must not discard the completed primary result.
                if (progress.source_index) { ++result.mirrors_unavailable; return next_source(); }
                return error(ErrorCode::remote_error, "partial transfer cannot resume without a strong ETag", true);
            }
            progress.phase = DownloadPhase::waiting_to_retry;
            auto next = action(DownloadAction::retry_later); next.retry_delay = policy.retry_delay; return next;
        }
        if (progress.source_index) { ++result.mirrors_unavailable; return next_source(); }
        return error(ErrorCode::remote_error, std::move(message), true);
    }
};

StreamingDownloadSession::StreamingDownloadSession(ContentDownloadRequest request, DownloadTransferPolicy policy)
    : p_(std::make_unique<Impl>(std::move(request), policy)) {}
StreamingDownloadSession::~StreamingDownloadSession() = default;
StreamingDownloadSession::StreamingDownloadSession(StreamingDownloadSession&&) noexcept = default;
StreamingDownloadSession& StreamingDownloadSession::operator=(StreamingDownloadSession&&) noexcept = default;

Result<DownloadTransition> StreamingDownloadSession::execute(const DownloadEvent& event)
{
    if (!p_) return std::unexpected(Error{ErrorCode::invalid_state, Layer::presentation, "moved download session"});
    auto& s = *p_;
    if (s.terminal) return s.error(ErrorCode::invalid_state, "download session already ended");
    if (event.kind == DownloadEventKind::cancel)
    {
        s.terminal = true; s.progress.phase = DownloadPhase::cancelled; return s.action(DownloadAction::cancel_request);
    }
    switch (event.kind)
    {
    case DownloadEventKind::start:
        if (s.progress.phase != DownloadPhase::idle) return s.error(ErrorCode::invalid_state, "download already started");
        if (!s.valid()) return s.error(ErrorCode::invalid_argument, "invalid download request or policy", true);
        if (!s.reset_hash()) return s.error(ErrorCode::unavailable, "SHA-256 initialization failed", true);
        s.progress.attempt = 1;
        if (s.request.existing_bytes)
        {
            s.etag = s.request.resume_etag;
            s.representation_url = *canonical_url(s.request.resume_effective_url.empty() ? s.request.sources[0].url : s.request.resume_effective_url);
            s.progress.phase = DownloadPhase::reading_prefix;
            return s.action(DownloadAction::read_prefix);
        }
        return s.send_request();
    case DownloadEventKind::prefix:
        if (s.progress.phase != DownloadPhase::reading_prefix) return s.error(ErrorCode::invalid_state, "unexpected prefix");
        if (event.bytes.empty() || event.bytes.size() > s.request.existing_bytes - s.offset)
            return s.error(ErrorCode::invalid_argument, "invalid existing prefix length", true);
        if (!s.hash(event.bytes)) return s.error(ErrorCode::unavailable, "SHA-256 update failed", true);
        s.offset += event.bytes.size(); s.progress.committed_bytes = s.offset; s.progress.source_bytes = s.offset;
        if (s.offset == s.request.existing_bytes) return s.send_request();
        return s.action(DownloadAction::read_prefix);
    case DownloadEventKind::headers:
    {
        if (s.progress.phase != DownloadPhase::receiving) return s.error(ErrorCode::invalid_state, "unexpected headers");
        if (event.status < 100 || event.status > 599) return s.error(ErrorCode::malformed, "invalid HTTP status", true);
        s.response_status = event.status; s.accepted_headers = false;
        if (event.status < 200 || event.status >= 300)
        {
            // Redirect and authentication blocks can precede the final response.
            return s.action(DownloadAction::none);
        }
        if ((s.attempt_start && event.status != 206) || (!s.attempt_start && event.status == 206))
        {
            if (s.progress.source_index && !s.attempt_start) { s.mirror_rejected = true; return s.action(DownloadAction::none); }
            return s.error(ErrorCode::remote_error, "server returned an invalid range response", true);
        }
        auto encodings = event.headers.get_all("Content-Encoding");
        for (const auto& e : encodings) if (lower(e) != "identity")
        {
            if (s.progress.source_index && !s.attempt_start) { s.mirror_rejected = true; return s.action(DownloadAction::none); }
            return s.error(ErrorCode::remote_error, "compressed response cannot be safely resumed", true);
        }
        std::optional<std::uint64_t> length;
        for (const auto& item : event.headers.get_all("Content-Length"))
        {
            auto parsed = number(item);
            if (!parsed || (length && *length != *parsed))
            {
                if (s.progress.source_index && !s.attempt_start) { s.mirror_rejected = true; return s.action(DownloadAction::none); }
                return s.error(ErrorCode::malformed, "invalid Content-Length", true);
            }
            length = parsed;
        }
        auto etags = event.headers.get_all("ETag");
        if (etags.size() > 1)
        {
            if (s.progress.source_index && !s.attempt_start) { s.mirror_rejected = true; return s.action(DownloadAction::none); }
            return s.error(ErrorCode::malformed, "ambiguous ETag", true);
        }
        if (s.attempt_start)
        {
            auto values = event.headers.get_all("Content-Range");
            auto parsed = values.size() == 1 ? range(values.front()) : std::nullopt;
            if (!parsed || parsed->first != s.attempt_start || parsed->last != parsed->total - 1 ||
                (s.expected_total && *s.expected_total != parsed->total) ||
                (length && *length != parsed->total - parsed->first) || etags.size() != 1 || etags.front() != s.etag)
                return s.error(ErrorCode::remote_error, "range or content validator changed", true);
            s.expected_total = parsed->total;
        }
        else
        {
            if (length) s.expected_total = *length;
            if (etags.size() == 1 && strong_etag(etags.front())) s.etag = etags.front();
        }
        if (s.expected_total && *s.expected_total > s.policy.maximum_bytes)
        {
            // The primary remains usable when a comparison is provably larger.
            // The host may discard that response; Http enforces its own limit.
            if (s.progress.source_index) { s.mirror_too_large = true; return s.action(DownloadAction::none); }
            return s.error(ErrorCode::too_large, "download exceeds byte limit", true);
        }
        s.progress.total_bytes = s.expected_total;
        s.accepted_headers = true;
        return s.action(DownloadAction::none);
    }
    case DownloadEventKind::body:
    {
        if (s.progress.phase != DownloadPhase::receiving) return s.error(ErrorCode::invalid_state, "unexpected body");
        if (!s.accepted_headers) return s.action(DownloadAction::none);
        if (event.bytes.empty()) return s.action(DownloadAction::none);
        if (event.bytes.size() > s.policy.maximum_bytes - s.offset ||
            (s.expected_total && event.bytes.size() > *s.expected_total - s.offset))
        {
            if (s.progress.source_index) { s.mirror_too_large = true; s.accepted_headers = false; return s.action(DownloadAction::none); }
            return s.error(ErrorCode::too_large, "response exceeds declared length or limit", true);
        }
        if (!s.hash(event.bytes)) return s.error(ErrorCode::unavailable, "SHA-256 update failed", true);
        if (s.progress.source_index)
        {
            s.offset += event.bytes.size(); s.progress.source_bytes = s.offset; return s.action(DownloadAction::none);
        }
        s.pending = event.bytes.size(); s.progress.phase = DownloadPhase::waiting_for_write;
        auto next = s.action(DownloadAction::write_chunk); next.bytes = event.bytes; return next;
    }
    case DownloadEventKind::write_completed:
        if (s.progress.phase != DownloadPhase::waiting_for_write) return s.error(ErrorCode::invalid_state, "unexpected write acknowledgement");
        if (!event.accepted) return s.error(ErrorCode::io_error, "download storage rejected a chunk", true);
        s.offset += s.pending; s.pending = 0; s.progress.committed_bytes = s.offset; s.progress.source_bytes = s.offset;
        s.progress.phase = DownloadPhase::receiving; return s.action(DownloadAction::none);
    case DownloadEventKind::finished:
    {
        if (s.progress.phase != DownloadPhase::receiving) return s.error(ErrorCode::invalid_state, "unexpected transfer completion");
        const auto& response = event.response;
        if (s.progress.source_index && s.mirror_rejected)
        {
            ++s.result.mirrors_unavailable; return s.next_source();
        }
        if (s.offset && s.accepted_headers && response.status >= 200 && response.status < 300)
        {
            auto actual_url = canonical_url(response.effective_url.empty() ? s.request.sources[s.progress.source_index].url : response.effective_url);
            if (!actual_url || (!s.representation_url.empty() && s.representation_url != *actual_url))
                return s.error(ErrorCode::remote_error, "effective URL changed during resume", true);
            s.representation_url = *actual_url;
        }
        if (s.progress.source_index && (s.mirror_too_large ||
            (response.too_large && s.accepted_headers && response.status >= 200 && response.status < 300)))
        {
            ++s.result.mirrors_mismatched; return s.next_source();
        }
        if (response.too_large)
        {
            // A rejected error page says nothing about the representation.
            if (!s.accepted_headers || response.status < 200 || response.status >= 300)
                return s.retry_or_fail(transient_status(response.status), "HTTP error response exceeds limit");
            return s.error(ErrorCode::too_large, "HTTP response exceeds limit", true);
        }
        if (response.cancelled) return s.error(ErrorCode::cancelled, "HTTP transfer cancelled", true);
        // An ignored conditional range or a failed precondition must never be
        // reinterpreted as a fresh download, even when retries remain.
        if (s.attempt_start && response.status >= 200 && response.status != 206 && response.status != 301 &&
            response.status != 302 && response.status != 303 && response.status != 307 && response.status != 308 &&
            !transient_status(response.status)) return s.error(ErrorCode::remote_error, "range ignored or object changed", true);
        if (!response.error.empty() || response.status < 200 || response.status >= 300)
            return s.retry_or_fail(response.timed_out || transient(response.native_error) || transient_status(response.status),
                                   response.error.empty() ? "unsuccessful HTTP response" : response.error);
        if (!s.accepted_headers || response.status != s.response_status) return s.error(ErrorCode::malformed, "missing or inconsistent response headers", true);
        if (s.expected_total && s.offset != *s.expected_total)
            return s.retry_or_fail(true, "response ended before its declared length");
        DownloadSha256 hash{};
        if (!s.finish_hash(hash)) return s.error(ErrorCode::unavailable, "SHA-256 finalization failed", true);
        auto actual = origin(response.effective_url.empty() ? s.request.sources[s.progress.source_index].url : response.effective_url);
        if (!actual) return s.error(ErrorCode::remote_error, "invalid final response origin", true);
        if (!s.progress.source_index)
        {
            s.result.bytes = s.offset; s.result.sha256 = hash; s.seen_origins.insert(*actual);
            s.seen_origins.insert(*origin(s.request.sources[0].url));
        }
        else if (s.seen_origins.contains(*actual)) ++s.result.mirrors_unavailable;
        else
        {
            s.seen_origins.insert(*actual);
            s.seen_origins.insert(*origin(s.request.sources[s.progress.source_index].url));
            if (s.offset == s.result.bytes && hash == s.result.sha256) ++s.result.mirrors_matched;
            else ++s.result.mirrors_mismatched;
        }
        return s.next_source();
    }
    case DownloadEventKind::retry_ready:
        if (s.progress.phase != DownloadPhase::waiting_to_retry) return s.error(ErrorCode::invalid_state, "unexpected retry");
        ++s.progress.attempt; return s.send_request();
    case DownloadEventKind::storage_verified:
        if (s.progress.phase != DownloadPhase::verifying_storage) return s.error(ErrorCode::invalid_state, "unexpected storage verification");
        s.result.stored_matches = event.stored_bytes == s.result.bytes && event.storage_sha256 == s.result.sha256;
        if (s.request.expected_sha256) s.result.expected_matches = *s.request.expected_sha256 == s.result.sha256;
        if (!s.result.stored_matches || s.result.expected_matches == false || s.result.mirrors_mismatched)
            s.result.verification = DownloadVerification::mismatch;
        else if (s.result.mirrors_matched && !s.result.mirrors_unavailable)
            s.result.verification = DownloadVerification::verified;
        else s.result.verification = DownloadVerification::unverified;
        s.terminal = true; s.progress.phase = DownloadPhase::completed;
        { auto next = s.action(DownloadAction::complete); next.result = s.result; return next; }
    case DownloadEventKind::cancel: break;
    }
    return s.error(ErrorCode::invalid_argument, "unknown download event");
}
} // namespace ii::network
