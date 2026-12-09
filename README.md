# iiNetwork

iiNetwork 0.6 is the C++23 networking module of iiSDK. Its application model is
a relationship between equal peers: either side can initiate operations,
answer calls and publish events over the same connection. Listening and dialing
assign transport setup roles without application rank. A node can do both.

It provides seven OSI
responsibility objects, IPv4/IPv6 TCP/UDP, local sockets, TLS client/server streams,
HTTP/HTTPS clients and servers, REST and GraphQL adapters, session state, packet
routing, bidirectional TCP relay, presentation codecs and authenticated encryption. It imports no Qt
package or Qt public types.

`ii::network::NetworkStack` composes the seven objects, keeping application
policy and replaceable drivers outside lower layers. Existing code that includes
`iiNetwork/Network.h` and uses `Tcp`, `Listener`, `Udp`, `Http` or `Wire.h` remains
source compatible.

- Layer: 1 Physical; Object: `PhysicalLayer`, `PhysicalMedium`; Implemented responsibility: Bounded frame I/O, driver attachment, interface inventory, counters, Manchester line codec
- Layer: 2 Data link; Object: `DataLinkLayer`; Implemented responsibility: Ethernet II addressing, padding, MTU and CRC-32 FCS
- Layer: 3 Network; Object: `NetworkLayer`, `RoutingTable`; Implemented responsibility: IPv4 header/checksum, longest-prefix routes, metrics and TTL-aware forwarding
- Layer: 4 Transport; Object: `TransportLayer`, `ByteStream`, `Tcp`, `Listener`, `Udp`, `LocalSocket`, `LocalServer`; Implemented responsibility: IPv4/IPv6 and local nonblocking sockets, typed endpoints, UDP codecs/checksums, bounded send admission
- Layer: 5 Session; Object: `SessionLayer`; Implemented responsibility: CSPRNG IDs, peer binding, suspend/resume/close/expiry, monotonic sequences
- Layer: 6 Presentation; Object: `PresentationLayer`, `PayloadCipher`, `Aes256Gcm`, `TlsContext`, `TlsStream`; Implemented responsibility: JSON/Base64, AES-256-GCM and verified TLS 1.2/1.3 streams
- Layer: 7 Application; Object: `ApplicationLayer`, `RestClient`, `GraphQLClient`, `HttpRouter`, `HttpServer`, `GraphQLService`, `Peer`, `PeerConnection`, `RealtimeServer`, `RealtimeClient`; Implemented responsibility: Mutual operations/events, HTTP exchange, GraphQL envelopes, native realtime sessions and room-scoped latest-value streaming

`TcpRelay` bridges two connected sockets in both directions, enforces pending
byte limits and reports forwarding counters/errors.

The independently built [load-balancer composition](example/LoadBalancer/) selects real backend endpoints using weighted rendezvous
hashing of canonical IPv4/IPv6 TCP/UDP/TLS flow metadata. A Core `LoadLease` keeps
each established connection pinned and counted through transport cleanup; new
connections observe health, draining and resource limits. Targets added later
only receive flows for which they win the hash. See [L4 load balancing](docs/LoadBalancer.md)
and the [native loopback example](example/LoadBalancer/App/main.cpp). Applications
explicitly compose the network and runtime SDKs; the adapter is not part of the
base iiNetwork package. Existing load-balancer clients must rebuild against
`iiNetwork::LoadBalancer` from `iiNetworkLoadBalancer` and include its header
explicitly.

The [compute migration composition](example/ComputeMigration/) transfers
bounded cooperative checkpoints over explicitly authorized Peer operations.
Applications supply the task implementation, transport trust and any durable
replay fencing. See [the migration contract](docs/ComputeMigration.md).

## Realtime state streaming

`RealtimeServer` and `RealtimeClient` provide native encrypted UDP sessions,
room-scoped relay and server publications for the same application platform:
player input, collaborative cursors, shared state and sensor updates use the
same binary latest-value channels. Per-participant tickets enter through an
authenticated TLS/IPC control plane. The data plane coalesces unsent updates,
rejects stale/replayed packets, paces traffic using RTT/receipt feedback and
enforces queue, payload, participant and lifetime limits without Qt.

Use `#include <iiNetwork/Realtime.h>` and the existing `iiNetwork::iiNetwork`
target. `example/realtime.cpp` is a compiled live-room example. Reliable
commands continue to use `Peer`/TLS alongside this state stream. See
[Realtime API, protocol and deployment](docs/Realtime.md) for admission,
authentication, loss semantics and validation scope.

## Build and consume

Dependencies are iiSDKCore >= 0.19 (Runtime) with the `EventLoop::Sender`
`on_signal`/`signal` API, iiJson >= 0.1.2, libcurl >= 7.62 and
OpenSSL >= 3 (Crypto and SSL). C++23 is required. Use the repository-local `build/`.
An older installation with the same Core version number may lack the signal API;
rebuild and select a Core package containing both the current headers and runtime.
iiNetwork 0.6.1 must be rebuilt with iiJson 0.1.2 or later; older iiNetwork
binaries were built against a different JSON value and error layout.
The following installation is a workspace staging area, preserving installed SDKs.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$HOME/.local/SDK/iiSDKCore;$HOME/.local/SDK/iiJson;/opt/homebrew/opt/openssl@3"
cmake --build build -j 6
ctest --test-dir build --output-on-failure
cmake --install build --prefix "$PWD/build/package"
```

`INSTALL_PREFIX="$PWD/build/package" BUILD_JOBS=3 ./install.sh` runs the same
source checks, installs the package and builds/runs independent installed
consumers. Omitting `INSTALL_PREFIX` selects `~/.local/SDK/iiNetwork`. New
examples live in `example/`; the older `examples/` paths remain available.

The Homebrew prefix is a macOS example; use platform-appropriate dependency
prefixes elsewhere. Consumers use the exported target:

```cmake
find_package(iiNetwork 0.4 CONFIG REQUIRED)
target_link_libraries(my_application PRIVATE iiNetwork::iiNetwork)
```

Static library dependencies are exported. `add_subdirectory()` integration is
also supported. `IINETWORK_BUILD_TESTS` defaults on for a top-level build; `IINETWORK_BUILD_EXAMPLES` defaults off.

`examples/roundtrip.cpp` is a compiled example of an authenticated Value passing
through presentation, session, UDP, IPv4, Ethernet and a paired memory medium.
`NetworkStack::send()` requires a route, established peer session, next-hop MAC
and cipher. `receive()` authenticates/decodes before committing its sequence.

## Equal peers and mutual operations

`Peer` owns exposed operations, authorization, listeners and connections.
`PeerConnection` is identical at both ends. `request()` initiates a remote
operation, `PeerReply` answers now or later, and `notify()` publishes an event.
Both directions support concurrent calls, including calls made back to the
requester while handling its operation. Request IDs are correlated by direction.

A node may listen on TCP, TLS and local sockets while dialing other nodes.
Both endpoints exchange versioned hello/session metadata before application
traffic. Only explicitly exposed operations run, with independent receiving-side
authorization; accepting a connection never grants extra remote-control rights.
Identity claims and real TLS/local credential evidence remain distinct.

See [Equal peers](docs/Peers.md) for framing, identity, deadlines, cancellation,
backpressure and lifecycle contracts. `examples/peers.cpp` is a compiled example
where the dialing and accepting nodes each change the other's counter over
one connection.

## Native communication interfaces

- Area: IP; Public entry points: `IpAddress`, `IpEndpoint`, `IpSubnet`, `interfaces()`; Controls and observations: IPv4/IPv6, scope IDs, CIDR, names/indexes/prefixes, explicit blocking forward/reverse resolution
- Area: TCP; Public entry points: `Tcp`, `Listener`, `TcpOptions`, `ListenerOptions`; Controls and observations: Bind/connect, IPv6-only policy, backlog, no-delay, keepalive, OS buffers, deadlines, half-close and endpoints
- Area: Datagram; Public entry points: `Udp`, `UdpOptions`, `Datagram`; Controls and observations: Connected peer filtering, binary/empty datagrams, multicast membership/interface/hops/loopback, IPv4 broadcast and statistics
- Area: Local IPC; Public entry points: `LocalSocket`, `LocalServer`, `LocalEndpoint`; Controls and observations: AF_UNIX streams, bounded paths, POSIX permissions/peer credentials, owned socket-file cleanup, Linux abstract namespace
- Area: Secure streams; Public entry points: `TlsContext`, `TlsStream`, `TlsListener`; Controls and observations: TLS 1.2/1.3, CA trust, hostname/SNI, ALPN, SPKI pins, certificate/key identity, mutual authentication and negotiated metadata
- Area: HTTP; Public entry points: `Http`, `HttpRequest`, `HttpResponse`, `HeaderFields`; Controls and observations: Methods/versions, Basic/Digest/Bearer auth, cookies, HTTP/SOCKS5 proxies, TLS policy, Unix sockets, compression, streamed transfers, progress, headers/trailers and timings
- Area: Incoming HTTP; Public entry points: `HttpServer::listen`, `listen_tls`, `listen_local`; Controls and observations: Shared HTTP parser/router over TCP, TLS or local streams; endpoint, secure-peer and local-credential metadata

`Tcp`, `LocalSocket` and `TlsStream` implement `ByteStream`: bounded writes,
partial/exact/delimiter reads, peek, queue sizes, callbacks and I/O counters.
See [Communication interfaces](docs/Interfaces.md) for examples, ownership,
event ordering, capability reporting and platform bounds.

## REST, GraphQL and incoming requests

Inject `NativeHttpTransport` (on a Core EventLoop) into `RestClient` or
`GraphQLClient`. A custom `HttpTransport` replaces HTTP independently. Each
transport admits one in-flight request; network APIs have owner-thread affinity.

REST has method, relative path, ordered query pairs, optional JSON/raw body and request
limits. Path/query components are percent encoded; traversal, alternate
authorities and header injection are rejected. Responses retain HTTP status,
headers, raw body and parsed JSON. Empty successful responses, including 204,
are accepted. JSON response parsing is the default; set `parse_json_response`
to false for binary/text media. Raw request media types are explicit headers.

GraphQL keeps query, operation name, variables and extensions distinct. POST
requests advertise `application/graphql-response+json` plus an `application/json`
fallback. Responses preserve partial data, explicit JSON null and structured
execution errors separately from HTTP/envelope failures.

`HttpServer` receives bounded requests over TCP, TLS or local sockets. Its handler can call
`HttpRouter::dispatch()`. `GraphQLService` mounts on that router, validates the
POST JSON envelope and serializes a supplied executor result. The application
owns schema/query validation, authorization, resolvers and complexity policy.
Incoming headers are in `GraphQLRequest::options.headers`.

## Operational boundaries

- Native TCP/UDP delegate NIC/link/IP implementation to the OS. The raw packet
  pipeline is separate. The included physical driver is `MemoryMedium`; real
  NIC/raw drivers implement `PhysicalMedium` and own signal timing. Manchester
  helpers transform in-memory symbols and do not drive hardware.
- The packet path supports Ethernet II, unfragmented IPv4 and UDP. Standard
  Ethernet MTU allows 1413 encoded application bytes with the bundled AEAD
  envelope. Next-hop MAC resolution is explicit. IPv6, ARP, VLAN, fragmentation/
  reassembly and NIC drivers are not supplied. Native TCP/UDP accepts typed
  IPv4/IPv6 endpoints; raw packet IPv6 is a separate, unimplemented capability.
- The HTTP server accepts origin-form HTTP/1.0/1.1 with Content-Length and one
  request per connection. It rejects transfer coding, ambiguous framing,
  pipelining and Expect. Upgrades, HTTP/2/3 serving, keep-alive and streaming
  responses require another adapter. HTTPS serving uses `listen_tls()`.
- HTTP/HTTPS clients retain libcurl certificate/hostname checks. Redirects
  default off; opt-in redirects target HTTPS only, with five hops by default
  and a configurable maximum of 32. HTTP/2/3 and TLS backend features depend
  on linked libcurl and are reported by `Http::capabilities()`.
- Secure stream APIs use OpenSSL TLS 1.2/1.3 and verify trust plus peer names.
  Obsolete SSL and TLS 1.0/1.1 protocols are unavailable. OpenSSL's default trust
  paths are separate from OS trust facilities used by some libcurl backends;
  pass an explicit CA file/directory when required.
- AEAD protects application payloads. Authenticated peer/key establishment is an
  application responsibility; the custom session format is not TLS. GraphQL
  subscriptions, incremental multipart delivery and a schema execution engine
  are outside these protocol adapters.

See [Architecture](docs/Architecture.md), [Communication interfaces](docs/Interfaces.md),
[Equal peers](docs/Peers.md),
[Verification](docs/Verification.md), `tests/contracts.cpp`, `tests/interfaces.cpp`
and the compiled example. Platform source paths are not
proof of execution on another OS.

## WebSocket protocol sessions

`WebSocketSession` adds RFC 6455 HTTP/1.1 upgrade, client/server framing,
fragmented text/binary messages, masking, UTF-8, ping/pong and close handling.
It consumes and produces owned byte strings over a caller-owned TCP/TLS stream.
Servers inspect and authorize `upgrade_request` before explicitly accepting it.
No networking thread, application lifetime or authentication policy is implied.
See [WebSocket contracts](docs/WebSocket.md) and `tests/websocket.cpp` for limits,
backpressure, unsupported extensions and the actual loopback integration test.

## Source header layout

Public headers and implementations live together under `src/`, grouped by responsibility; see [source layout](docs/SourceLayout.md).
There is no separate authored `include/` tree. Existing public `#include` names
and exported CMake targets are unchanged; installation still places only public
headers in the package include directory. Generated export headers belong to
`build/`, not to the authored source tree.

Validate this layout from the SDK workspace with
`python3 -B tests/test_source_header_layout.py`. Reconfigure, build, run CTest,
and verify a staged installed consumer after changing source/header paths.

Temporary TLS test certificates are created under `resources/.state/` and removed by the CTest fixture cleanup. Curl configure probes also remove their temporary build directory. Examples are opt-in.

## License

SPDX-License-Identifier: Apache-2.0

iiNetwork is part of the iiSDK tree and is licensed under the
[Apache License, Version 2.0](LICENSE) (SPDX `Apache-2.0`).
The copyright notice is `Copyright (c) 2026 iisacc`. Attribution for this
distribution is in [NOTICE](NOTICE). The Korean statement of the same policy
is [docs/License.md](docs/License.md).

Third-party libraries linked by this module keep their own licenses.
OpenSSL is Apache-2.0 and libcurl uses the curl license. Neither library
is vendored in this repository.

<!-- workspace-docs:readme:start -->
## Documentation entry points

- Human overview: this English `README.md`.
- Agent instructions: [AGENT.md](AGENT.md).
- Human documentation: [documentation index](docs/README.md).
- Structured agent documentation: [agent index](docs/agent-index.json).
<!-- workspace-docs:readme:end -->

## Streaming downloads

`ContentDownloadRequest`, `DownloadTransferPolicy`, `StreamingDownloadSession`
and `DownloadProgressEvent` provide externally orchestrated, bounded HTTP/HTTPS
downloads. Resumption uses a strong ETag and validates `Content-Range`; storage
and independent-source SHA-256 checks report verified, unverified or mismatched
results. Callers own networking, storage, timing and event ordering. See the
[streaming download contract](docs/StreamingDownload.md) for C++ and optional
Python integration, constraints and error handling.

---
수정: Codex (GPT-6) · 2026-12-10 00:30 KST · 최신 모듈 버전과 라이선스 충돌 동기화

## 작성·변경 기록

- 변경: Codex | 2026-12-10T00:30:20+09:00 | 최신 모듈 버전과 라이선스 충돌 동기화.
