# Distance Relay

This repository contains a single-process Go implementation of the Distance Relay Protocol v1 described in `SPEC.md`, plus the earlier localhost splice spike preserved under `cmd/spikerelay`.

The v1 relay is a signaling and reachability hub. It does not terminate or interpret Distance application encryption. Relayed WT/WSS traffic is forwarded only after candidate-scoped admission and is spliced directly with bounded buffers.

## Repository layout

- `cmd/relay/` — production v1 relay command.
- `internal/relayv1/` — v1 control plane, candidate/token state, WT/WSS data joining and forwarding, TCP-443 TLS demultiplexing, and TURN integration.
- `cmd/spikerelay/` — original local splice experiment; useful reference code, not the v1 architecture.
- `cmd/fakeagent/`, `cmd/loadclient/` — spike test utilities.
- `internal/wterr/` — WebTransport error/reset classification used by both implementations.
- `SPEC.md` — authoritative protocol specification.

## Build and test

Use the Go version declared by `go.mod` (currently Go 1.26):

```bash
go test ./...
go build ./...
```

## Running the v1 relay

Build and run with explicit private-deployment tokens:

```bash
go build -o relay ./cmd/relay

sudo ./relay \
  -public-host relay.example \
  -public-https-url https://relay.example \
  -public-wss-url wss://relay.example \
  -public-wt-url https://relay.example \
  -cert /etc/relay/fullchain.pem \
  -key /etc/relay/privkey.pem \
  -turn-relay-ip 203.0.113.10 \
  -client-token 'replace-with-client-token=user@example.com' \
  -enrollment-token 'replace-with-enrollment-token=host_example'
```

The defaults target the conforming public deployment shape:

- `443/TCP`: shared TLS HTTPS/WSS and TURN-over-TLS demultiplexer;
- `443/UDP`: QUIC/WebTransport;
- `3478/UDP` and `3478/TCP`: STUN/TURN;
- `5349/TCP`: TURN over TLS.

Port 443 normally requires root or `CAP_NET_BIND_SERVICE`. For local development use explicit loopback/ephemeral listeners, for example:

```bash
./relay \
  -tcp-demux-listen 127.0.0.1:8443 \
  -wt-listen 127.0.0.1:8443 \
  -client-token 'dev-client=user@example.com' \
  -enrollment-token 'dev-enroll=host_dev'
```

If `-cert`/`-key` are omitted, the relay generates a self-signed certificate and prints its SHA-256 fingerprint at startup. Public deployments should use a certificate trusted by browsers and should set all public URL/host values correctly.

### Listener flags

- `-https-listen addr`: independent TLS HTTPS/WSS TCP listener. Empty means use the JSON config/default.
- `-wt-listen addr`: UDP QUIC/WebTransport listener. Set the config value `wt_addr` to empty to disable WT entirely.
- `-tcp-demux-listen addr`: shared TLS TCP HTTPS+TURN listener. Use `-tcp-demux-listen off` to disable it.
- `-turn=false`: disable TURN/STUN. Without a TURN service the relay does not offer WebRTC candidates because it cannot provide the required usable ICE configuration.

### JSON configuration

`-config relay.json` loads a JSON object matching `internal/relayv1.Config`; command-line token mappings and explicit listener/public-url flags override or augment it. Duration fields accept either Go duration strings or numeric nanoseconds.

Example:

```json
{
  "tcp_demux_addr": ":443",
  "wt_addr": ":443",
  "turn_udp_addr": ":3478",
  "turn_tcp_addr": ":3478",
  "turn_tls_addr": ":5349",
  "turn_relay_ip": "203.0.113.10",
  "enable_turn": true,
  "cert_file": "/etc/relay/fullchain.pem",
  "key_file": "/etc/relay/privkey.pem",
  "public_host": "relay.example",
  "public_https_url": "https://relay.example",
  "public_wss_url": "wss://relay.example",
  "public_wt_url": "https://relay.example",
  "client_tokens": {
    "replace-with-long-random-client-token": "user@example.com"
  },
  "enrollment_tokens": {
    "replace-with-long-random-enrollment-token": "host_example"
  },
  "max_candidates": 16,
  "max_streams_per_session": 32,
  "max_bytes_per_session": 68719476736,
  "max_session_bytes_per_sec": 25000000,
  "connection_rate_per_sec": 20,
  "connection_rate_burst": 40,
  "internal_cidrs": ["10.20.0.0/16"],
  "turn_allow_cidrs": []
}
```

All file paths containing tokens should have restrictive filesystem permissions. Tokens are compared exactly and are never intentionally logged by the relay.

## Implemented protocol surface

### Agent control tunnel

- WebTransport `/v1/agent-tunnel` preferred and WSS `/v1/agent-tunnel` fallback.
- First message `agent-register` with bearer `enrollment_token` bound to exactly one configured `host_id`.
- WT control stream uses newline-delimited JSON; WSS uses one JSON text message per WebSocket message.
- `register-ack`, application heartbeat/heartbeat-ack, and a relay-side dead timeout of three heartbeat intervals.
- Random generation-safe `tunnel_id`; replacement tunnels take over new signaling while a late close from an old tunnel cannot remove the replacement.
- Direct endpoint metadata validation, including endpoint scheme/scope and lowercase 64-hex certificate hash shape.
- Public endpoint probing is intentionally skipped, which the specification permits.

### Client APIs and signaling

- `GET /v1/hosts` with `Authorization: Bearer <client-token>`.
- `POST /v1/hosts/{host_id}/pair/v1/start` and `/finish` with the same bearer authentication.
- Pairing bodies are opaque, standard padded base64 on the control tunnel, limited to 16 KiB, and time out after at most 10 seconds.
- Authenticated first-message auth on WSS `/v1/signal`, `auth-ok`, stable JSON error objects, and a 64 KiB signaling message cap.
- `connect`, `candidates`, `connect-complete`, `failure-report`, `session-close`, and WebRTC `rtc-offer`/`rtc-answer`/`rtc-ice` forwarding.
- Signaling reconnects can recover bounded pending agent-to-client messages without terminating independent data paths.

### Candidate generation and tokens

- Canonical order: `wt-direct`, `wt-relay`, `wrtc`, `ws-direct`/`wss-direct`, `wss-relay`.
- `race_group` is exactly the first `min(2,n)` candidate IDs in array order; ranks are assigned in final array order.
- Impossible capabilities are filtered, including cleartext direct WS from an HTTPS browser page.
- `wt-relay` is offered only when a QUIC/WebTransport listener is configured; TCP demux alone does not count.
- `wss-relay` is offered only when an HTTPS/WSS TCP path exists.
- Relayed candidates get distinct random single-use client and agent data tokens with expiry no greater than 60 seconds.
- Tokens are bound internally to subject, host, relay session, attempt, tunnel ID, tunnel generation, transport, and expiry; they never appear in URLs.
- `session-start` and one `prepare-attempt` per surviving relayed candidate are sent to the agent. Truncated candidates do not receive prepare entries.
- `connect-complete` releases unused relayed-candidate tokens while retaining the winning attempt. `failure-report` releases that candidate; `forbidden` closes the whole relay session.

### Relayed data forwarding

- Client WT `/v1/client/wt` and WSS `/v1/client/ws` use the plaintext `relay-auth` prelude exactly as specified.
- WSS prelude is the first text message; WT prelude is one `u32be` length-prefixed UTF-8 JSON frame at the start of the first client bidi stream.
- The prelude is stripped before joining and must complete within the configured maximum of 2 seconds.
- Agent dial-back endpoints `/v1/data/wt` and `/v1/data/ws` require `Authorization: Bearer <agent_data_token>`.
- Client/agent legs join atomically only when host, session, attempt, tunnel ID, generation, transport, and expiry all match; either side waits at most 30 seconds.
- WT bidi and uni stream roles are mirrored in both directions, with stream half-close/reset translation and lossy DATAGRAM forwarding.
- WSS preserves text versus binary messages and streams payloads in chunks rather than reassembling application messages.
- Each direction uses at most one configured chunk of at most 32 KiB, applies write deadlines, stops reading while writes block, and tears down the dedicated path on failure.
- Per-session byte totals, per-second byte caps, and active/total stream accounting are enforced. Defaults are 64 GiB total, 25 MiB/s, and 32 streams per session; all are operator-configurable.
- QUIC stream/connection receive windows default to the spike-validated 64 KiB/128 KiB values and are configurable. These small windows preserve latency and backpressure for slow viewers, but they cap high-RTT throughput; increase `quic_stream_window`, `quic_conn_window`, and their maximums when bulk throughput matters more than queuing delay. Linux may also need larger UDP receive buffers (`net.core.rmem_max`) for high-throughput QUIC.

### WebRTC and TURN

- The client is the SDP offerer and the agent is the answerer.
- Before forwarding a client offer, the relay sends `rtc-transports` containing ICE server configuration byte-identical to that attempt's candidate plan.
- STUN/TURN is implemented with Pion TURN. UDP/TCP 3478, dedicated TURN-over-TLS 5349, and shared TCP-443 TURN-over-TLS are supported.
- The shared TCP-443 TLS demultiplexer routes ALPN `h2`/`http/1.1` to HTTPS/WSS and `stun.turn` to TURN; without ALPN it inspects decrypted initial bytes for the STUN/TURN magic cookie.
- Credentials are random per relay session, are minted with a 10-minute issuance lifetime, and are valid only in the configured realm; the precise Allocate-versus-Refresh cutoff limitation is listed below.
- TURN permission checks deny loopback, link-local, multicast, unspecified, private/ULA, CGNAT, cloud metadata, and configured internal ranges unless explicitly allowlisted.
- TURN allocation relay addresses use `turn_relay_ip` when configured; otherwise the first non-loopback interface IPv4 address is chosen. Set this explicitly in production.

## Authentication model for v1

Deployment account issuance is intentionally out of scope in the specification. This implementation uses explicit static bearer mappings suitable for a private deployment:

- `client_tokens`: bearer token → stable client subject;
- `enrollment_tokens`: bearer token → exactly one `host_id`.

Cookies are not required or used. All client tokens currently have visibility of every online host. The host list is a reachability statement, not pairing authorization; application authorization remains end-to-end pairing as specified.

## Remaining gaps and deviations

These are the exact known gaps in this single-process v1 implementation:

1. **Static deployment auth:** enrollment and client token rotation/revocation require editing configuration and restarting the relay. There is no runtime account or enrollment revocation API and no per-host client ACL beyond the end-to-end pairing layer.
2. **Single-process memory only:** registrations, sessions, tokens, pairing requests, and TURN credentials are in memory. Restarting terminates state. Clustering, replication, and multi-relay affinity are out of scope for v1.
3. **TURN credential lifetime:** Pion v5 exposes the TURN method during authentication. New allocations stop exactly at credential issuance expiry; Refresh, CreatePermission, and ChannelBind remain valid for already-existing allocations, with Pion validating the allocation five-tuple and user ID after authentication.
4. **TURN revocation mechanism:** session revocation closes tracked relayed UDP sockets, causing Pion's allocation loops to clean up permissions and channels. Pion still does not expose a direct public allocation deletion hook, so revocation is indirect and asynchronous rather than an immediate allocation-manager delete.
5. **TURN relayed transport:** Pion's static relay-address generator provides normal UDP relay allocations. RFC 6062 TCP peer allocations are not implemented; standard TURN-over-TLS client transport is implemented.
6. **TURN firewall and address operations:** relayed media uses IPv4 UDP sockets allocated by the host OS. Operators must permit the ephemeral UDP relay-address range in addition to the listed listener ports; this implementation does not manage firewall rules, a fixed relay-port pool, or an IPv6 relay-address pool. Omitted REQUESTED-ADDRESS-FAMILY therefore remains IPv4 even for IPv6 TURN clients. Explicit IPv6 allocation requests are rejected as unsupported, but Pion v5 surfaces relay-address-generator rejection with its generic allocation-failure response rather than a distinct RFC 6156 440 status.
7. **No endpoint probing:** public endpoint probing and LAN probing are skipped. This is explicitly permitted, but host reachability is based on the live control tunnel rather than independent direct-endpoint validation.
8. **No client/application implementation:** the end-to-end Distance handshake, pairing PAKE, attempt selection, browser/client logic, and agent logic are endpoint responsibilities and are not implemented in this relay repository.
9. **Relay-hosted client serving:** intentionally absent. Serving a trusted web client from the relay is not a conforming deployment baseline.
10. **Basic rate limiting:** per-source-IP token buckets protect control/data connection admission, but there is no distributed abuse system, account-specific rate policy, or detailed operator observability pipeline.
11. **Close-frame fidelity:** relayed WSS preserves data message type/order/payload exactly, but when either side closes or fails, the dedicated path is torn down as a unit rather than forwarding WebSocket close frames as semantic application messages.

## Original spike

The original spike documentation remains in `SPIKE.md` and `FINDINGS.md`. Its one-port static `-upstream` relay is now `cmd/spikerelay`; it is retained for measurements and regression comparison, not as the v1 service.
