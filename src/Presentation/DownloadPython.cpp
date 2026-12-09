#include <iiNetwork/Download.h>
#include <pybind11/chrono.h>
#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <algorithm>
#include <stdexcept>

namespace py = pybind11;
using namespace ii::network;
namespace
{
// Python owns event bytes and the returned bytes independently of callback and
// temporary object lifetimes. The session itself retains neither buffer.
struct PythonEvent { DownloadEvent value; std::string bytes; };
struct PythonTransition
{
    DownloadAction action;
    DownloadProgressEvent progress;
    std::optional<HttpRequest> http_request;
    py::bytes bytes;
    std::chrono::milliseconds retry_delay;
    std::optional<DownloadResult> result;
};
DownloadSha256 digest_from_bytes(const py::bytes& input)
{
    std::string value = input;
    if (value.size() != 32) throw py::value_error("SHA-256 must contain exactly 32 bytes");
    DownloadSha256 result{};
    std::copy(value.begin(), value.end(), result.begin()); return result;
}
py::bytes digest_bytes(const DownloadSha256& value)
{
    return py::bytes(reinterpret_cast<const char*>(value.data()), value.size());
}
void checked(Result<void> result)
{
    if (!result) throw py::value_error(result.error().message);
}
} // namespace

PYBIND11_MODULE(iiNetwork, m)
{
    m.doc() = "iiNetwork externally orchestrated streaming downloads";
    py::enum_<ProxyType>(m, "ProxyType").value("system", ProxyType::system).value("disabled", ProxyType::disabled)
        .value("http", ProxyType::http).value("socks5", ProxyType::socks5).value("socks5_hostname", ProxyType::socks5_hostname);
    py::enum_<HttpAuthScheme>(m, "HttpAuthScheme").value("none", HttpAuthScheme::none).value("basic", HttpAuthScheme::basic)
        .value("digest", HttpAuthScheme::digest).value("bearer", HttpAuthScheme::bearer);
    py::enum_<HttpVersion>(m, "HttpVersion").value("automatic", HttpVersion::automatic).value("http1_0", HttpVersion::http1_0)
        .value("http1_1", HttpVersion::http1_1).value("http2", HttpVersion::http2)
        .value("http2_prior_knowledge", HttpVersion::http2_prior_knowledge).value("http3", HttpVersion::http3);
    py::enum_<TlsVersion>(m, "TlsVersion").value("tls1_2", TlsVersion::tls1_2).value("tls1_3", TlsVersion::tls1_3);
    py::class_<TlsIdentity>(m, "TlsIdentity").def(py::init<>())
        .def_readwrite("certificate_chain_file", &TlsIdentity::certificate_chain_file).def_readwrite("private_key_file", &TlsIdentity::private_key_file)
        .def_readwrite("private_key_password", &TlsIdentity::private_key_password).def_readwrite("certificate_chain_pem", &TlsIdentity::certificate_chain_pem)
        .def_readwrite("private_key_pem", &TlsIdentity::private_key_pem);
    py::class_<TlsPolicy>(m, "TlsPolicy").def(py::init<>()).def_readwrite("minimum", &TlsPolicy::minimum)
        .def_readwrite("maximum", &TlsPolicy::maximum).def_readwrite("ca_file", &TlsPolicy::ca_file)
        .def_readwrite("ca_directory", &TlsPolicy::ca_directory).def_readwrite("identity", &TlsPolicy::identity)
        .def_readwrite("public_key_sha256", &TlsPolicy::public_key_sha256)
        .def_readwrite("trusted_certificate_sha256", &TlsPolicy::trusted_certificate_sha256);
    py::class_<HttpAuthentication>(m, "HttpAuthentication").def(py::init<>()).def_readwrite("scheme", &HttpAuthentication::scheme)
        .def_readwrite("username", &HttpAuthentication::username).def_readwrite("password", &HttpAuthentication::password)
        .def_readwrite("token", &HttpAuthentication::token);
    py::class_<HttpProxy>(m, "HttpProxy").def(py::init<>()).def_readwrite("type", &HttpProxy::type)
        .def_readwrite("address", &HttpProxy::address).def_readwrite("username", &HttpProxy::username).def_readwrite("password", &HttpProxy::password);
    py::class_<HeaderFields>(m, "HeaderFields").def(py::init<>())
        .def("append", [](HeaderFields& h, std::string name, std::string value) { checked(h.append(std::move(name), std::move(value))); })
        .def("set", [](HeaderFields& h, std::string name, std::string value) { checked(h.set(std::move(name), std::move(value))); })
        .def("get", &HeaderFields::get).def("get_all", &HeaderFields::get_all).def("entries", &HeaderFields::entries);
    py::class_<HttpRequest>(m, "HttpRequest").def(py::init<>()).def_readwrite("url", &HttpRequest::url)
        .def_readwrite("method", &HttpRequest::method).def_readwrite("headers", &HttpRequest::headers)
        .def_readwrite("header_fields", &HttpRequest::header_fields).def_readwrite("version", &HttpRequest::version)
        .def_readwrite("tls", &HttpRequest::tls).def_readwrite("authentication", &HttpRequest::authentication)
        .def_readwrite("proxy", &HttpRequest::proxy).def_readwrite("timeout", &HttpRequest::timeout)
        .def_readwrite("connect_timeout", &HttpRequest::connect_timeout).def_readwrite("initial_response_timeout", &HttpRequest::initial_response_timeout)
        .def_readwrite("inactivity_timeout", &HttpRequest::inactivity_timeout).def_readwrite("maximum_bytes", &HttpRequest::maximum_bytes)
        .def_readwrite("follow_redirects", &HttpRequest::follow_redirects).def_readwrite("maximum_redirects", &HttpRequest::maximum_redirects)
        .def_readwrite("enable_cookies", &HttpRequest::enable_cookies).def_readwrite("accept_compression", &HttpRequest::accept_compression)
        .def_readwrite("cookie", &HttpRequest::cookie).def_readwrite("unix_socket_path", &HttpRequest::unix_socket_path)
        .def_readwrite("user_agent", &HttpRequest::user_agent);
    py::class_<HttpResponse>(m, "HttpResponse").def(py::init<>()).def_readwrite("status", &HttpResponse::status)
        .def_readwrite("error", &HttpResponse::error).def_readwrite("native_error", &HttpResponse::native_error)
        .def_readwrite("timed_out", &HttpResponse::timed_out).def_readwrite("too_large", &HttpResponse::too_large)
        .def_readwrite("cancelled", &HttpResponse::cancelled).def_readwrite("effective_url", &HttpResponse::effective_url);
    py::class_<ContentDownloadRequest>(m, "ContentDownloadRequest").def(py::init<>())
        .def_readwrite("sources", &ContentDownloadRequest::sources).def_readwrite("existing_bytes", &ContentDownloadRequest::existing_bytes)
        .def_readwrite("resume_etag", &ContentDownloadRequest::resume_etag)
        .def_readwrite("resume_effective_url", &ContentDownloadRequest::resume_effective_url)
        .def_property("expected_sha256", [](const ContentDownloadRequest& r) -> py::object
            { if (r.expected_sha256) return digest_bytes(*r.expected_sha256); return py::none(); },
            [](ContentDownloadRequest& r, py::object v) { r.expected_sha256 = v.is_none() ? std::nullopt : std::optional(digest_from_bytes(py::cast<py::bytes>(v))); });
    py::class_<DownloadTransferPolicy>(m, "DownloadTransferPolicy").def(py::init<>())
        .def_readwrite("maximum_bytes", &DownloadTransferPolicy::maximum_bytes).def_readwrite("maximum_attempts", &DownloadTransferPolicy::maximum_attempts)
        .def_readwrite("retry_delay", &DownloadTransferPolicy::retry_delay).def_readwrite("timeout", &DownloadTransferPolicy::timeout)
        .def_readwrite("connect_timeout", &DownloadTransferPolicy::connect_timeout).def_readwrite("initial_response_timeout", &DownloadTransferPolicy::initial_response_timeout)
        .def_readwrite("inactivity_timeout", &DownloadTransferPolicy::inactivity_timeout).def_readwrite("follow_redirects", &DownloadTransferPolicy::follow_redirects)
        .def_readwrite("maximum_redirects", &DownloadTransferPolicy::maximum_redirects);
    py::enum_<DownloadPhase>(m, "DownloadPhase").value("idle", DownloadPhase::idle).value("reading_prefix", DownloadPhase::reading_prefix)
        .value("receiving", DownloadPhase::receiving).value("waiting_for_write", DownloadPhase::waiting_for_write)
        .value("waiting_to_retry", DownloadPhase::waiting_to_retry).value("verifying_storage", DownloadPhase::verifying_storage)
        .value("completed", DownloadPhase::completed).value("cancelled", DownloadPhase::cancelled);
    py::enum_<DownloadVerification>(m, "DownloadVerification").value("verified", DownloadVerification::verified)
        .value("unverified", DownloadVerification::unverified).value("mismatch", DownloadVerification::mismatch);
    py::enum_<DownloadEventKind>(m, "DownloadEventKind").value("start", DownloadEventKind::start).value("prefix", DownloadEventKind::prefix)
        .value("headers", DownloadEventKind::headers).value("body", DownloadEventKind::body).value("write_completed", DownloadEventKind::write_completed)
        .value("finished", DownloadEventKind::finished).value("retry_ready", DownloadEventKind::retry_ready)
        .value("storage_verified", DownloadEventKind::storage_verified).value("cancel", DownloadEventKind::cancel);
    py::enum_<DownloadAction>(m, "DownloadAction").value("none", DownloadAction::none).value("read_prefix", DownloadAction::read_prefix)
        .value("send_request", DownloadAction::send_request).value("write_chunk", DownloadAction::write_chunk)
        .value("retry_later", DownloadAction::retry_later).value("verify_storage", DownloadAction::verify_storage)
        .value("complete", DownloadAction::complete).value("cancel_request", DownloadAction::cancel_request);
    py::class_<DownloadProgressEvent>(m, "DownloadProgressEvent").def_readonly("phase", &DownloadProgressEvent::phase)
        .def_readonly("committed_bytes", &DownloadProgressEvent::committed_bytes).def_readonly("source_bytes", &DownloadProgressEvent::source_bytes)
        .def_readonly("total_bytes", &DownloadProgressEvent::total_bytes).def_readonly("source_index", &DownloadProgressEvent::source_index)
        .def_readonly("attempt", &DownloadProgressEvent::attempt);
    py::class_<DownloadResult>(m, "DownloadResult").def_readonly("verification", &DownloadResult::verification)
        .def_readonly("bytes", &DownloadResult::bytes).def_property_readonly("sha256", [](const DownloadResult& r) { return digest_bytes(r.sha256); })
        .def_readonly("stored_matches", &DownloadResult::stored_matches).def_readonly("expected_matches", &DownloadResult::expected_matches)
        .def_readonly("mirrors_matched", &DownloadResult::mirrors_matched).def_readonly("mirrors_mismatched", &DownloadResult::mirrors_mismatched)
        .def_readonly("mirrors_unavailable", &DownloadResult::mirrors_unavailable);
    py::class_<PythonEvent>(m, "DownloadEvent").def(py::init<>())
        .def_property("kind", [](const PythonEvent& e) { return e.value.kind; }, [](PythonEvent& e, DownloadEventKind v) { e.value.kind = v; })
        .def_property("status", [](const PythonEvent& e) { return e.value.status; }, [](PythonEvent& e, long v) { e.value.status = v; })
        .def_property("headers", [](const PythonEvent& e) { return e.value.headers; }, [](PythonEvent& e, HeaderFields v) { e.value.headers = std::move(v); })
        .def_property("response", [](const PythonEvent& e) { return e.value.response; }, [](PythonEvent& e, HttpResponse v) { e.value.response = std::move(v); })
        .def_property("accepted", [](const PythonEvent& e) { return e.value.accepted; }, [](PythonEvent& e, bool v) { e.value.accepted = v; })
        .def_property("stored_bytes", [](const PythonEvent& e) { return e.value.stored_bytes; }, [](PythonEvent& e, std::uint64_t v) { e.value.stored_bytes = v; })
        .def_property("bytes", [](const PythonEvent& e) { return py::bytes(e.bytes); }, [](PythonEvent& e, py::bytes v) { e.bytes = v; })
        .def_property("storage_sha256", [](const PythonEvent& e) { return digest_bytes(e.value.storage_sha256); },
                      [](PythonEvent& e, py::bytes v) { e.value.storage_sha256 = digest_from_bytes(v); });
    py::class_<PythonTransition>(m, "DownloadTransition")
        .def_readonly("action", &PythonTransition::action).def_readonly("progress", &PythonTransition::progress)
        .def_readonly("http_request", &PythonTransition::http_request).def_readonly("bytes", &PythonTransition::bytes)
        .def_readonly("retry_delay", &PythonTransition::retry_delay).def_readonly("result", &PythonTransition::result);
    py::class_<StreamingDownloadSession>(m, "StreamingDownloadSession")
        .def(py::init<ContentDownloadRequest, DownloadTransferPolicy>(), py::arg("request"), py::arg("policy") = DownloadTransferPolicy{})
        .def("execute", [](StreamingDownloadSession& session, PythonEvent& event)
        {
            event.value.bytes = event.bytes;
            auto next = session.execute(event.value);
            if (!next) throw std::runtime_error(next.error().message);
            return PythonTransition{next->action, next->progress, std::move(next->http_request),
                                    py::bytes(next->bytes.data() ? next->bytes.data() : "", next->bytes.size()),
                                    next->retry_delay, std::move(next->result)};
        });
}
