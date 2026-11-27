#include <iiNetwork/Download.h>
#include <openssl/sha.h>
#include <array>
#include <cstdlib>
#include <iostream>
#include <stdexcept>

using namespace ii::network;
using namespace std::chrono_literals;
namespace {
void check(bool value,const char* message) { if(!value) throw std::runtime_error(message); }
template<class T> T take(Result<T> value) { if(!value) throw std::runtime_error(value.error().message); return std::move(*value); }
std::array<std::uint8_t,32> digest(std::string_view data) {
    std::array<std::uint8_t,32> result{};
    SHA256(reinterpret_cast<const unsigned char*>(data.data()),data.size(),result.data());
    return result;
}
HeaderFields fields(std::initializer_list<std::pair<std::string,std::string>> values) {
    HeaderFields result; for(auto [key,value]:values) check(bool(result.append(std::move(key),std::move(value))),"header"); return result;
}
HttpRequest source(std::string url) { HttpRequest request; request.url=std::move(url); request.proxy.type=ProxyType::disabled; return request; }
DownloadEvent event(DownloadEventKind kind) { DownloadEvent e; e.kind=kind; return e; }
DownloadTransition send(StreamingDownloadSession& s,DownloadEvent e) { return take(s.execute(e)); }
void headers(StreamingDownloadSession& s,long status,HeaderFields values={}) {
    auto e=event(DownloadEventKind::headers); e.status=status; e.headers=std::move(values); (void)send(s,std::move(e));
}
DownloadTransition chunk(StreamingDownloadSession& s,std::string_view data) {
    auto e=event(DownloadEventKind::body); e.bytes=data; return send(s,std::move(e));
}
DownloadTransition finish(StreamingDownloadSession& s,long status,std::string error={},long native_error=0) {
    auto e=event(DownloadEventKind::finished); e.response.status=status; e.response.error=std::move(error); e.response.native_error=native_error; return send(s,std::move(e));
}
DownloadTransition verify(StreamingDownloadSession& s,std::string_view stored) {
    auto e=event(DownloadEventKind::storage_verified); e.stored_bytes=stored.size(); e.storage_sha256=digest(stored); return send(s,std::move(e));
}
void acknowledge(StreamingDownloadSession& s,bool success=true) {
    auto e=event(DownloadEventKind::write_completed); e.accepted=success; (void)send(s,std::move(e));
}
}
int main() {
 try {
    DownloadTransferPolicy policy; policy.maximum_bytes=32; policy.maximum_attempts=3; policy.retry_delay=5ms;
    ContentDownloadRequest request; request.sources={source("http://127.0.0.1:8011/a"),source("http://127.0.0.1:8012/a")};
    request.expected_sha256=digest("abcdef");
    StreamingDownloadSession session(request,policy);
    auto next=send(session,event(DownloadEventKind::start));
    check(next.action==DownloadAction::send_request && next.http_request && next.http_request->method=="GET","initial request");
    headers(session,200,fields({{"Content-Length","6"},{"ETag","\"v1\""}}));
    next=chunk(session,"abc"); check(next.action==DownloadAction::write_chunk && next.bytes=="abc","streamed chunk");
    check(!session.execute(event(DownloadEventKind::finished)),"finish accepted before storage acknowledgement");
    acknowledge(session);
    next=finish(session,200,"temporary receive failure",56);
    check(next.action==DownloadAction::retry_later && next.retry_delay==5ms && next.progress.committed_bytes==3,"retry scheduling");
    next=send(session,event(DownloadEventKind::retry_ready));
    check(next.action==DownloadAction::send_request && next.http_request->header_fields.get("Range")=="bytes=3-" &&
          next.http_request->header_fields.get("If-Range")=="\"v1\"","conditional range");
    headers(session,206,fields({{"Content-Range","bytes 3-5/6"},{"Content-Length","3"},{"ETag","\"v1\""}}));
    next=chunk(session,"def"); check(next.action==DownloadAction::write_chunk,"resumed chunk"); acknowledge(session);
    next=finish(session,206); check(next.action==DownloadAction::send_request && next.progress.source_index==1,"independent mirror");
    headers(session,200,fields({{"Content-Length","6"}}));
    next=chunk(session,"abcdef"); check(next.action==DownloadAction::none,"mirror must not write primary storage");
    next=finish(session,200); check(next.action==DownloadAction::verify_storage && next.progress.source_index==1,"request storage cross-check");
    next=verify(session,"abcdef");
    check(next.action==DownloadAction::complete && next.result && next.result->verification==DownloadVerification::verified &&
          next.result->stored_matches && next.result->expected_matches==true && next.result->mirrors_matched==1,"verified result");

    ContentDownloadRequest single; single.sources={source("https://example.invalid/a")};
    StreamingDownloadSession lone(single,policy); (void)send(lone,event(DownloadEventKind::start));
    headers(lone,200,fields({{"Content-Length","3"}})); (void)chunk(lone,"abc"); acknowledge(lone);
    next=finish(lone,200);
    check(next.action==DownloadAction::verify_storage && next.progress.source_index==0,"single storage verification");
    next=verify(lone,"abc"); check(next.result && next.result->verification==DownloadVerification::unverified,"missing mirror status");

    StreamingDownloadSession mismatch(request,policy); (void)send(mismatch,event(DownloadEventKind::start));
    headers(mismatch,200,fields({{"Content-Length","6"}})); (void)chunk(mismatch,"abcdef"); acknowledge(mismatch);
    (void)finish(mismatch,200); headers(mismatch,200,fields({{"Content-Length","6"}}));
    (void)chunk(mismatch,"abcdeg"); (void)finish(mismatch,200); next=verify(mismatch,"abcdef");
    check(next.result && next.result->verification==DownloadVerification::mismatch && next.result->mirrors_mismatched==1,"mirror disagreement");

    // An oversized comparison cannot erase an otherwise valid download. Its
    // declared size already differs from the bounded primary result.
    StreamingDownloadSession large_mirror(request,policy); (void)send(large_mirror,event(DownloadEventKind::start));
    headers(large_mirror,200,fields({{"Content-Length","6"}})); (void)chunk(large_mirror,"abcdef"); acknowledge(large_mirror);
    (void)finish(large_mirror,200); headers(large_mirror,200,fields({{"Content-Length","100"}}));
    auto oversized=event(DownloadEventKind::finished); oversized.response.status=200; oversized.response.too_large=true;
    check(send(large_mirror,oversized).action==DownloadAction::verify_storage,"oversized mirror lost result");
    next=verify(large_mirror,"abcdef");
    check(next.result && next.result->verification==DownloadVerification::mismatch && next.result->mirrors_mismatched==1,"oversized mirror status");

    StreamingDownloadSession missing_mirror(request,policy); (void)send(missing_mirror,event(DownloadEventKind::start));
    headers(missing_mirror,200,fields({{"Content-Length","6"}})); (void)chunk(missing_mirror,"abcdef"); acknowledge(missing_mirror);
    (void)finish(missing_mirror,200); headers(missing_mirror,404);
    check(chunk(missing_mirror,"error page").action==DownloadAction::none,"error response was delivered");
    check(finish(missing_mirror,404).action==DownloadAction::verify_storage,"unavailable mirror lost result");
    next=verify(missing_mirror,"abcdef");
    check(next.result && next.result->verification==DownloadVerification::unverified && next.result->mirrors_unavailable==1,"unavailable mirror status");

    StreamingDownloadSession interrupted_mirror(request,policy); (void)send(interrupted_mirror,event(DownloadEventKind::start));
    headers(interrupted_mirror,200,fields({{"Content-Length","6"}})); (void)chunk(interrupted_mirror,"abcdef"); acknowledge(interrupted_mirror);
    (void)finish(interrupted_mirror,200); headers(interrupted_mirror,200,fields({{"Content-Length","6"}}));
    (void)chunk(interrupted_mirror,"abc");
    check(finish(interrupted_mirror,200,"mirror connection lost",56).action==DownloadAction::verify_storage,
          "unresumable mirror lost the primary result");
    next=verify(interrupted_mirror,"abcdef");
    check(next.result && next.result->verification==DownloadVerification::unverified && next.result->mirrors_unavailable==1,
          "unresumable mirror status");

    StreamingDownloadSession encoded_mirror(request,policy); (void)send(encoded_mirror,event(DownloadEventKind::start));
    headers(encoded_mirror,200,fields({{"Content-Length","6"}})); (void)chunk(encoded_mirror,"abcdef"); acknowledge(encoded_mirror);
    (void)finish(encoded_mirror,200); headers(encoded_mirror,200,fields({{"Content-Encoding","gzip"}}));
    (void)chunk(encoded_mirror,"encoded bytes");
    check(finish(encoded_mirror,200).action==DownloadAction::verify_storage,"unsupported mirror lost primary result");
    next=verify(encoded_mirror,"abcdef");
    check(next.result && next.result->verification==DownloadVerification::unverified && next.result->mirrors_unavailable==1,
          "unsupported mirror status");

    StreamingDownloadSession large_error(request,policy); (void)send(large_error,event(DownloadEventKind::start));
    headers(large_error,200,fields({{"Content-Length","6"}})); (void)chunk(large_error,"abcdef"); acknowledge(large_error);
    (void)finish(large_error,200); headers(large_error,404);
    oversized.response.status=404;
    check(send(large_error,oversized).action==DownloadAction::verify_storage,"oversized error page lost result");
    next=verify(large_error,"abcdef");
    check(next.result && next.result->verification==DownloadVerification::unverified && next.result->mirrors_unavailable==1,
          "oversized error page was mistaken for content");

    StreamingDownloadSession retry_error(single,policy); (void)send(retry_error,event(DownloadEventKind::start));
    headers(retry_error,503); oversized.response.status=503;
    check(send(retry_error,oversized).action==DownloadAction::retry_later,"oversized transient error should retry");

    StreamingDownloadSession broken_store(single,policy); (void)send(broken_store,event(DownloadEventKind::start));
    headers(broken_store,200,fields({{"Content-Length","3"}})); (void)chunk(broken_store,"abc"); acknowledge(broken_store);
    (void)finish(broken_store,200); next=verify(broken_store,"abd");
    check(next.result && next.result->verification==DownloadVerification::mismatch && !next.result->stored_matches,"storage disagreement");

    StreamingDownloadSession no_etag(single,policy); (void)send(no_etag,event(DownloadEventKind::start));
    headers(no_etag,200,fields({{"Content-Length","6"}})); (void)chunk(no_etag,"abc"); acknowledge(no_etag);
    auto interrupted=event(DownloadEventKind::finished); interrupted.response.status=200;
    interrupted.response.error="partial"; interrupted.response.native_error=56;
    check(!no_etag.execute(interrupted),"unidentified partial content was resumed");

    StreamingDownloadSession changed_url(single,policy); (void)send(changed_url,event(DownloadEventKind::start));
    headers(changed_url,200,fields({{"Content-Length","6"},{"ETag","\"v1\""}}));
    (void)chunk(changed_url,"abc"); acknowledge(changed_url);
    interrupted.response.effective_url="https://example.invalid/first";
    check(send(changed_url,interrupted).action==DownloadAction::retry_later,"URL retry setup");
    (void)send(changed_url,event(DownloadEventKind::retry_ready));
    headers(changed_url,206,fields({{"Content-Range","bytes 3-5/6"},{"Content-Length","3"},{"ETag","\"v1\""}}));
    (void)chunk(changed_url,"def"); acknowledge(changed_url);
    auto moved=event(DownloadEventKind::finished); moved.response.status=206; moved.response.effective_url="https://example.invalid/second";
    check(!changed_url.execute(moved),"changed redirect target accepted during resume");

    ContentDownloadRequest bad=single; bad.sources[0].url="file:///tmp/secret";
    StreamingDownloadSession unsafe_scheme(bad,policy);
    check(!unsafe_scheme.execute(event(DownloadEventKind::start)),"non-HTTP URL accepted");
    bad=single; check(bool(bad.sources[0].header_fields.set("range","bytes=0-")),"range header setup");
    StreamingDownloadSession unsafe_range(bad,policy);
    check(!unsafe_range.execute(event(DownloadEventKind::start)),"caller-controlled range accepted");

    ContentDownloadRequest resume=single; resume.existing_bytes=3; resume.resume_etag="\"v1\"";
    StreamingDownloadSession resumed(resume,policy);
    check(send(resumed,event(DownloadEventKind::start)).action==DownloadAction::read_prefix,"resume reads existing prefix");
    auto prefix=event(DownloadEventKind::prefix); prefix.bytes="abc"; next=send(resumed,prefix);
    check(next.action==DownloadAction::send_request && next.http_request->header_fields.get("Range")=="bytes=3-","resumed offset");
    auto wrong=event(DownloadEventKind::headers); wrong.status=200; wrong.headers=fields({{"ETag","\"v1\""}});
    check(!resumed.execute(wrong),"server ignoring range must fail");
    StreamingDownloadSession invalid(resume,policy); resume.resume_etag.clear();
    StreamingDownloadSession no_validator(resume,policy); check(!no_validator.execute(event(DownloadEventKind::start)),"resume requires strong validator");
    resume.resume_etag="\"v1\"";
    DownloadTransferPolicy redirects=policy; redirects.follow_redirects=true;
    StreamingDownloadSession missing_url(resume,redirects);
    check(!missing_url.execute(event(DownloadEventKind::start)),"redirected resume must identify original final URL");
    resume.resume_effective_url=resume.sources[0].url;
    StreamingDownloadSession known_url(resume,redirects);
    check(send(known_url,event(DownloadEventKind::start)).action==DownloadAction::read_prefix,"known final URL should resume");
    prefix.bytes="abc"; (void)send(known_url,prefix);
    wrong.status=206; wrong.headers=fields({{"Content-Range","bytes 3-5/6"},{"Content-Length","3"},{"ETag","\"v2\""}});
    check(!known_url.execute(wrong),"changed ETag accepted during resume");
    StreamingDownloadSession cancelled(single,policy); (void)send(cancelled,event(DownloadEventKind::start));
    check(send(cancelled,event(DownloadEventKind::cancel)).action==DownloadAction::cancel_request,"cancel action");
    check(!cancelled.execute(event(DownloadEventKind::retry_ready)),"cancelled session accepted event");
    std::cout << "streaming download contracts passed\n";
 } catch(const std::exception& e) { std::cerr<<e.what()<<'\n'; return EXIT_FAILURE; }
}
