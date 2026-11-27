"""Exercise the Python download contract without external services or files."""
import hashlib
import sys

sys.path.insert(0, sys.argv[1])
import iiNetwork as n


def step(session, kind, **fields):
    event = n.DownloadEvent()
    event.kind = kind
    for name, value in fields.items():
        setattr(event, name, value)
    return session.execute(event)


source = n.HttpRequest()
source.url = "https://primary.example/test"
mirror = n.HttpRequest()
mirror.url = "https://mirror.example/test"
request = n.ContentDownloadRequest()
request.sources = [source, mirror]
request.expected_sha256 = hashlib.sha256(b"hello").digest()
session = n.StreamingDownloadSession(request, n.DownloadTransferPolicy())
assert step(session, n.DownloadEventKind.start).action == n.DownloadAction.send_request
headers = n.HeaderFields()
headers.append("Content-Length", "5")
step(session, n.DownloadEventKind.headers, status=200, headers=headers)
write = step(session, n.DownloadEventKind.body, bytes=b"hello")
assert write.action == n.DownloadAction.write_chunk and write.bytes == b"hello"
step(session, n.DownloadEventKind.write_completed, accepted=True)
response = n.HttpResponse()
response.status = 200
assert step(session, n.DownloadEventKind.finished, response=response).action == n.DownloadAction.send_request
step(session, n.DownloadEventKind.headers, status=200, headers=headers)
assert step(session, n.DownloadEventKind.body, bytes=b"hello").action == n.DownloadAction.none
assert step(session, n.DownloadEventKind.finished, response=response).action == n.DownloadAction.verify_storage
end = step(session, n.DownloadEventKind.storage_verified, stored_bytes=5,
           storage_sha256=hashlib.sha256(b"hello").digest())
assert end.result.verification == n.DownloadVerification.verified
assert end.result.sha256 == hashlib.sha256(b"hello").digest()
assert end.result.stored_matches and end.result.expected_matches
assert write.bytes == b"hello"  # Python owns returned data after the input event dies.
try:
    request.expected_sha256 = b"too short"
    raise AssertionError("short digest accepted")
except ValueError:
    pass
