#pragma once

#include <iiNetwork/Http.h>
#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

namespace ii::network
{
using DownloadSha256 = std::array<std::uint8_t, 32>;

// Owned input description. The first source is the download; remaining sources
// are independently configured comparison sources. Existing bytes belong to the
// caller and require the strong ETag with which they were originally obtained.
struct ContentDownloadRequest final
{
    std::vector<HttpRequest> sources;
    std::optional<DownloadSha256> expected_sha256;
    std::uint64_t existing_bytes = 0;
    std::string resume_etag;
    // Required with redirects and an existing prefix: the final URL that
    // supplied that prefix. The caller must persist it together with the ETag.
    std::string resume_effective_url;
};

// Resource and retry limits, applied independently to each HTTP attempt. The
// caller owns timers, storage, and network objects; no implicit access occurs.
struct DownloadTransferPolicy final
{
    std::size_t maximum_bytes = 512 * 1024 * 1024;
    unsigned maximum_attempts = 3;
    std::chrono::milliseconds retry_delay{250};
    std::chrono::milliseconds timeout{30000}, connect_timeout{0};
    std::chrono::milliseconds initial_response_timeout{0}, inactivity_timeout{0};
    bool follow_redirects = false;
    unsigned maximum_redirects = 5;
};

// Phases require ordered events; the caller serializes all transitions.
enum class DownloadPhase { idle, reading_prefix, receiving, waiting_for_write, waiting_to_retry, verifying_storage, completed, cancelled };
// Snapshot returned at each transition. Committed bytes count acknowledged
// primary writes, including the caller-supplied existing prefix. Source bytes,
// optional total and index refer to the current or last attempted source; the
// index remains valid after verification and completion.
struct DownloadProgressEvent final
{
    DownloadPhase phase = DownloadPhase::idle;
    std::uint64_t committed_bytes = 0, source_bytes = 0;
    std::optional<std::uint64_t> total_bytes;
    std::size_t source_index = 0;
    unsigned attempt = 0;
};

// Verified requires both a matching independent origin and a matching storage
// reread, with no failed comparisons. Mismatch and unavailable return data too.
enum class DownloadVerification { verified, unverified, mismatch };
// Final primary digest and independent evidence; no storage handle is retained.
struct DownloadResult final
{
    DownloadVerification verification = DownloadVerification::unverified;
    std::uint64_t bytes = 0;
    DownloadSha256 sha256{};
    bool stored_matches = false;
    std::optional<bool> expected_matches;
    std::size_t mirrors_matched = 0, mirrors_mismatched = 0, mirrors_unavailable = 0;
};
// Inputs describe externally completed work; they do not initiate that work.
enum class DownloadEventKind { start, prefix, headers, body, write_completed, finished, retry_ready, storage_verified, cancel };
// Data-only input. Only fields relevant to kind are read. `bytes` is borrowed
// for the call; an emitted write view remains valid only while that input lives.
struct DownloadEvent final
{
    DownloadEventKind kind = DownloadEventKind::start;
    std::string_view bytes;
    long status = 0;
    HeaderFields headers;
    HttpResponse response;
    bool accepted = false;
    std::uint64_t stored_bytes = 0;
    DownloadSha256 storage_sha256{};
};
// Output directives are executed by the owner, never by this session.
enum class DownloadAction { none, read_prefix, send_request, write_chunk, retry_later, verify_storage, complete, cancel_request };
// A transition contains values only; the caller executes its action and
// serializes callbacks. `http_request` never owns or captures the session.
struct DownloadTransition final
{
    DownloadAction action = DownloadAction::none;
    DownloadProgressEvent progress;
    std::optional<HttpRequest> http_request;
    std::string_view bytes;
    std::chrono::milliseconds retry_delay{0};
    std::optional<DownloadResult> result;
};

// Serial, externally orchestrated streaming state machine. This object neither
// opens network resources nor modifies storage. It is not thread safe; the
// owner must serialize execute calls and keep borrowed buffers alive until their
// corresponding write has completed. Failure is returned explicitly as Result.
class StreamingDownloadSession final
{
  public:
    explicit StreamingDownloadSession(ContentDownloadRequest request, DownloadTransferPolicy policy = {});
    ~StreamingDownloadSession();
    StreamingDownloadSession(StreamingDownloadSession&&) noexcept;
    StreamingDownloadSession& operator=(StreamingDownloadSession&&) noexcept;
    StreamingDownloadSession(const StreamingDownloadSession&) = delete;
    StreamingDownloadSession& operator=(const StreamingDownloadSession&) = delete;

    // Consumes one ordered event and returns the next action and progress.
    // Invalid sequences do not advance the state; protocol and I/O errors end it.
    [[nodiscard]] Result<DownloadTransition> execute(const DownloadEvent& event);
  private:
    struct Impl;
    std::unique_ptr<Impl> p_;
};
} // namespace ii::network
