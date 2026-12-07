# Distance Relay Protocol v1

Status: draft implementation specification

This document specifies the relay-centered connection architecture for
Distance. The relay is the signaling and reachability hub: clients authenticate
to it, discover hosts, coordinate connection setup, and use it as a forwarding
path when direct connectivity fails. It is not trusted with the contents of a
remote-desktop session.

## 1. Goals and non-goals

Goals:

- one relay endpoint that almost always works through port 443;
- one host list per authenticated client, containing only hosts the relay can
  reach;
- hosts behind NAT remain reachable because agents dial out to the relay;
- direct connections are preferred when they are faster than relayed ones;
- WebTransport, WebRTC, and WebSocket transports share the same Distance
  application protocol;
- pairing keys remain end-to-end secrets between client and agent, so the
  relay only forwards ciphertext.

Non-goals for v1:

- federation between relays;
- multi-relay host lists or relay failover;
- anonymous clients;
- relay-side inspection, recording, or transcoding of session plaintext;
- seamless transport migration in the middle of a stream. WebRTC may use ICE
  migration internally, but switching a Distance session between WT, WebRTC,
  and WS is a reconnect.

## 2. Roles and trust model

The roles are:

- **client**: the Distance desktop or browser client;
- **agent**: the Distance host agent;
- **relay**: a deployment-controlled service with a stable public name or
  address.

The relay is trusted for availability, host discovery, signaling integrity, and
correct forwarding. It is not trusted for session confidentiality or for final
host-access authorization. Pairing keys, end-to-end session keys, plaintext
control messages, input events, and video plaintext must never be available to
the relay.

The relay can always learn metadata: who connected, to which host, when, which
transport was selected, how many bytes were forwarded, and how long the session
lasted. Clients and agents must not treat that metadata as secret.

The agent is the final authorization authority. Relay account identity,
relay-issued routing tokens, TURN credentials, cookies, and WebTransport
tickets never authorize a Distance application session by themselves.

Relay-to-client and relay-to-agent authentication are deployment-defined except
where this specification mandates token scoping. A relay may use OIDC, bearer
tokens, mTLS, Tailscale identity, or another organizational mechanism. That
authentication grants use of the relay; it does not replace Distance pairing.

### 2.1 Client supply-chain boundary

End-to-end encryption is meaningful only if the client implementation itself
is not controlled by the relay. In a conforming deployment, the browser client
must be served from an origin outside the relay operator's control, or the
desktop client must be distributed and updated independently. A relay-hosted
client is a non-conforming deployment: the relay operator is then also trusted
as the executable-code distributor and the end-to-end relay trust claim does
not hold.

## 3. Identifiers

All random identifiers contain at least 128 bits from a CSPRNG and are encoded
as lowercase hex or base64url without padding.

- `host_id`: stable relay-scoped host identity bound to an agent enrollment
  credential.
- `client_session_id`: client-generated identifier for one logical connect
  operation. It is shared by racing transport attempts.
- `relay_session_id`: relay-generated identifier for the same logical connect
  operation.
- `attempt_id`: client- or relay-generated identifier for one transport
  candidate attempt. Every candidate attempt has a distinct `attempt_id`.
- `tunnel_id`: relay-generated identifier for one agent control-tunnel
  generation.

Identifiers are opaque. Implementations must not parse them or encode
authorization state in them.

## 4. Ports and externally visible services

A conforming public relay exposes these services:

| Port | Transport | Required | Purpose |
|---|---|---:|---|
| 443/TCP | HTTPS + WSS | yes | host list, client signaling, relayed WSS, agent tunnel/data fallback |
| 443/UDP | QUIC/WebTransport | yes | relayed WebTransport and preferred agent tunnel/data connections |
| 443/TCP | TURN over TLS | yes | WebRTC fallback on restrictive networks |
| 3478/UDP | STUN/TURN | recommended | standard WebRTC UDP allocation |
| 3478/TCP | STUN/TURN | optional | standard TCP allocation |
| 5349/TCP | TURN over TLS | optional | standards-facing TURNS port in addition to 443 |

### 4.1 Sharing TCP 443 between HTTPS and TURN over TLS

TURN over TLS is not HTTPS. A relay that shares one public 443/TCP listener
must use a TLS-terminating demultiplexer with this behavior:

1. TLS ALPN `h2` or `http/1.1` routes to the HTTPS/WSS service.
2. TLS ALPN `stun.turn` (RFC 7443) routes to TURN over TLS.
3. If ALPN is absent, the demultiplexer inspects the initial decrypted bytes.
   STUN/TURN messages have their top two bits clear and the magic cookie
   `0x2112A442` at bytes 4–7; otherwise HTTP/1.1-style traffic routes to the
   HTTPS/WSS service.
4. The relay's default certificate must be usable when a TURN client omits SNI.
   Distinct SNI names may be used as an optimization, but absence of SNI must
   not break TURN.

A deployment may instead put HTTPS and TURN over TLS on different public IP
addresses, both on TCP 443. That is operationally simpler and remains
conforming because the externally advertised service requirements are the
same.

TURN credentials are time-limited credentials minted after signaling
authentication. They are not Distance pairing secrets and do not authorize
application traffic. Unlike relay routing tokens, they must remain usable for
the repeated Allocate, CreatePermission, ChannelBind, and Refresh transactions
required by WebRTC. Recommended issuance lifetime is 5–10 minutes, with the
TURN server permitting existing allocations to refresh according to its normal
allocation lifetime policy.

The TURN service is not a general-purpose open relay. It must deny permissions
to loopback, link-local, cloud metadata, multicast, and the relay deployment's
internal address ranges unless an operator explicitly allowlists them. TURN
allocations are also bound to the authenticated relay principal and, where the
TURN implementation supports it, to `relay_session_id` so one client cannot
attach another session's allocation.

TURN over TLS on TCP 443 carries only the endpoint-to-TURN connection. The
relay must also operate a reachable UDP relay-address pool for WebRTC media
allocated by that TURN service and advertise the corresponding relayed
candidates. Short credential expiry is a deadline for creating new
allocations, not a reason to reject authenticated Refresh, CreatePermission,
or ChannelBind operations on an existing authorized allocation. Allocations
are revoked when the underlying relay authorization or session ends.

## 5. Agent enrollment and persistent control tunnel

### 5.1 Enrollment

An agent is enrolled out of band with:

- relay base URL;
- relay enrollment credential;
- the relay-provisioned opaque `host_id` for that credential;
- optional display name and endpoint hints.

The enrollment credential is bound by the relay to exactly one `host_id`. It
must be rotatable and revocable independently of Distance pairing state.

### 5.2 Persistent control tunnel

After enrollment, the agent dials out and keeps one control tunnel open:

- preferred: WebTransport over QUIC to 443/UDP at `/v1/agent-tunnel`;
- fallback: WSS to 443/TCP at `/v1/agent-tunnel`.

The mandatory enrollment-authentication baseline is a bearer
`enrollment_token` field in `agent-register`; the TLS-protected tunnel carries
it, and the relay must not log it. Deployments may additionally use mTLS, but
not instead of the bearer baseline unless every agent and relay in that
deployment is configured for it.

The control tunnel is signaling-only. It is not a media multiplexer. This is a
deliberate design choice: each relayed desktop session gets its own dedicated
outbound data connection, so one slow viewer cannot consume the shared control
tunnel's receive window or head-of-line block every other viewer.

Over WebTransport, the agent opens one bidirectional control stream carrying
newline-delimited JSON. Over WSS, each control message is one UTF-8 JSON text
message. The same message schema is used on both.

The application heartbeat is:

```json
{"type":"heartbeat","tunnel_id":"tun_...","sent_at_ms":1234567890}
```

The relay answers `heartbeat-ack` with the same `sent_at_ms`. The relay's
advertised `heartbeat_interval_ms` must be at most 15000. Agents send a
heartbeat at that interval (or every 15 seconds when none is advertised) and
both sides use a dead timeout of three times the interval. Agents reconnect
when no heartbeat acknowledgement or other tunnel traffic arrives within that
timeout. QUIC transport
keepalives may additionally be used, but do not replace the application
heartbeat. Reconnect uses exponential backoff with jitter. While using the WSS
fallback, agents re-probe the preferred QUIC/WebTransport tunnel at most once
every five minutes and honor `HTTPS_PROXY` for WSS where their runtime
supports it.

### 5.3 Registration

The first control message is:

```json
{
  "type": "agent-register",
  "protocol": "distance-relay-agent-v1",
  "host_id": "host_...",
  "enrollment_token": "ent_...",
  "name": "Asher's workstation",
  "agent_version": "0.1.0",
  "transports": ["wt", "wrtc", "ws", "wss"],
  "direct_endpoints": [
    {
      "transport": "wt",
      "url": "https://host.example:52020/wt",
      "scope": "public",
      "cert_sha256": "..."
    },
    {
      "transport": "ws",
      "url": "ws://192.0.2.10:52021/ws",
      "scope": "lan"
    }
  ]
}
```

The relay rejects and closes the tunnel if `host_id` does not match the
enrollment credential. It answers:

```json
{
  "type": "register-ack",
  "host_id": "host_...",
  "tunnel_id": "tun_...",
  "heartbeat_interval_ms": 15000
}
```

A new authenticated tunnel for the same host replaces older tunnels for new
signaling. The relay must track `tunnel_id` so a late close or timeout from an
old tunnel cannot delete the replacement registration. Existing direct client
sessions and already joined relayed data paths are unaffected by tunnel
replacement; losing or replacing the tunnel stops new signaling only. Joined
relayed paths close only on data-connection failure, `session-close`, or
revocation.

`scope` values are:

- `public`: potentially usable by remote clients;
- `lan`: useful only to clients on the host's local network.

`cert_sha256` is the SHA-256 hash of the endpoint's DER TLS certificate when a
self-signed WebTransport endpoint needs browser `serverCertificateHashes`. It
is an availability hint for transport setup, not an end-to-end trust root.
Agents re-register updated endpoint metadata before certificate rotation. When
a rotation is planned, they advertise both the current and next hash through an
additional optional `next_cert_sha256` field with at least one day of overlap.

The relay must not probe `lan` endpoints. If it probes `public` endpoints, it
must prevent agent-supplied SSRF: allow only `https` and `wss`, resolve DNS at
dial time, pin the resolved address for the probe, and refuse loopback,
private, link-local, CGNAT, multicast, ULA, and cloud metadata addresses unless
the operator explicitly enrolls the relay in that private network. The relay
may skip probing entirely; host reachability in v1 comes from the live tunnel.

## 6. Host list

The mandatory baseline host-list API is:

```text
GET /v1/hosts
```

using the client deployment authentication mechanism. The response is:

```json
{
  "hosts": [
    {
      "host_id": "host_...",
      "name": "Asher's workstation",
      "online": true,
      "transports": ["wt", "wrtc", "ws", "wss"],
      "direct_endpoints": []
    }
  ]
}
```

In v1 a host is `online` only while it has a live registered control tunnel.
That is what makes the host-list contract implementable: every listed host is
reachable by the relay for signaling, relayed pairing, and outbound data
dial-back. Direct endpoints are candidate hints and are not sufficient to mark
a host online without a tunnel.

The host list is a reachability statement, not application authorization. The
client still needs an end-to-end pairing with the agent.

A previously paired client on the same network may still connect directly to
an agent when the relay is unreachable. Agents accept direct end-to-end
sessions without waiting for `session-start`; relay signaling is advisory for
direct paths and is required only for relay-mediated setup and WebRTC
signaling. Such direct LAN operation does not make the host online in the
relay host list.

## 7. Relayed pairing

A client that has not paired with a host can pair through the relay. The relay
exposes:

```text
POST /v1/hosts/{host_id}/pair/v1/start
POST /v1/hosts/{host_id}/pair/v1/finish
```

These endpoints require normal relay client authentication and permission to
see the host. The relay forwards the body over the agent control tunnel using
a request/response control message:

```json
{
  "type": "pairing-request",
  "request_id": "preq_...",
  "method": "POST",
  "path": "/pair/v1/start",
  "body_b64": "..."
}
```

The agent answers with `pairing-response` containing `request_id`, `status`,
and `body_b64`. `body_b64` uses standard padded RFC 4648 section 4 base64.
Bodies are limited to 16 KiB and requests time out after 10 seconds.

The relay does not interpret the pairing body. The pairing PAKE remains
end-to-end between client and agent. The exact PAKE is SPAKE2 over
edwards25519 as specified by Distance pairing protocol v1: a one-time
six-digit code, identities `distance-client` and `distance-agent`, mutual
HMAC confirmation, sealed Ed25519 identity keys, and derivation of the
32-byte pairing session key with HKDF-SHA-256 using salt `distance-pair-v1`
and info `session`. The agent enforces a
single pairing window of at most five minutes and at most five wrong attempts
across all network paths, including relayed attempts. A malicious relay is an
active network attacker and can spend online guesses, but it cannot silently
learn the PAKE output.

Agents continue to expose their pairing endpoints directly because initial
local-network pairing must work without a relay. Operators that do not want
internet-facing pairing must restrict those endpoints at the host or network
firewall; the relay cannot enforce policy on direct traffic it does not carry.

## 8. Client signaling and connection setup

### 8.1 Signaling channel

Client signaling uses authenticated WSS at `/v1/signal`. Each message is one
UTF-8 JSON object of at most 64 KiB. Unknown fields are ignored by receivers
implementing the same protocol version.

Because browser WebSocket constructors cannot set arbitrary headers, the
mandatory non-cookie authentication baseline is a first signaling message:

```json
{"type":"auth","access_token":"..."}
```

The relay answers `auth-ok` before accepting other messages. Deployments may
also use cookies or another ambient browser mechanism, but then they must
enforce the Origin rules in section 15. The token issuance and account login
flow remains deployment-defined.

Every protocol error uses:

```json
{
  "type": "error",
  "in_response_to": "connect",
  "code": "forbidden",
  "message": "host access denied"
}
```

`code` is machine-readable and stable; `message` is diagnostic only. Standard
codes are `bad-request`, `unauthenticated`, `forbidden`, `host-unavailable`,
`rate-limited`, `expired`, and `internal-error`.

A transient signaling disconnect does not terminate an established data
session. Explicit account revocation, host authorization revocation, or a
protocol `session-close` does.

### 8.2 Connect intent

The client sends:

```json
{
  "type": "connect",
  "host_id": "host_...",
  "client_session_id": "cs_...",
  "capabilities": ["wt", "wrtc", "ws", "wss"],
  "browser_https_page": true
}
```

`capabilities` distinguishes `ws` from `wss`. A browser client hosted from an
HTTPS page sets `browser_https_page`; the relay must not expect it to use a
mixed-content `ws://` candidate.

The relay creates `relay_session_id` and sends the agent:

```json
{
  "type": "session-start",
  "host_id": "host_...",
  "tunnel_id": "tun_...",
  "relay_session_id": "rs_...",
  "client_session_id": "cs_...",
  "client_subject": "user@example.com"
}
```

`client_subject` is untrusted relay-asserted metadata. Agents may log or display
it only as metadata, never as proof of the paired device identity.

The relay returns a candidate plan:

```json
{
  "type": "candidates",
  "relay_session_id": "rs_...",
  "client_session_id": "cs_...",
  "race_group": ["attempt_wt_direct", "attempt_wt_relay"],
  "budgets_ms": {"wt": 1500, "wrtc": 4000, "ws": 2000},
  "candidates": [
    {
      "attempt_id": "attempt_wt_direct",
      "path": "wt-direct",
      "transport": "wt",
      "url": "https://host.example:52020/wt",
      "scope": "public",
      "cert_sha256": "...",
      "rank": 1
    },
    {
      "attempt_id": "attempt_wt_relay",
      "path": "wt-relay",
      "transport": "wt",
      "url": "https://relay.example/v1/client/wt",
      "rank": 2,
      "client_relay_token": "crt_..."
    },
    {
      "attempt_id": "attempt_wrtc",
      "path": "wrtc",
      "transport": "wrtc",
      "rank": 3,
      "ice_servers": [
        {"urls": ["stun:relay.example:3478"]},
        {
          "urls": ["turns:relay.example:443?transport=tcp"],
          "username": "...",
          "credential": "..."
        }
      ]
    },
    {
      "attempt_id": "attempt_ws_relay",
      "path": "wss-relay",
      "transport": "wss",
      "url": "wss://relay.example/v1/client/ws",
      "rank": 5,
      "client_relay_token": "crt_..."
    }
  ]
}
```

The relay filters candidates that are impossible for the declared client
capabilities. It may also filter `lan` endpoints using deployment knowledge,
but it cannot know whether a client is on that LAN; therefore presence of a LAN
candidate is a hint, not a reachability guarantee.

Candidate tokens:

- are random, candidate-scoped, and distinct for every relayed candidate;
- expire after at most 60 seconds;
- are single-use;
- are bound to relay account identity, `host_id`, `relay_session_id`,
  `attempt_id`, and the current `tunnel_id`.

### 8.3 Canonical candidate order and racing

The canonical order is:

1. `wt-direct` — WebTransport directly to the agent;
2. `wt-relay` — WebTransport to the relay, forwarded to the agent;
3. `wrtc` — WebRTC, with ICE connectivity checks and TURN fallback;
4. `ws-direct` or `wss-direct` — WebSocket directly to the agent;
5. `wss-relay` — secure WebSocket to the relay, forwarded to the agent.
   Cleartext relayed WebSocket does not exist because it would expose relay
   routing tokens; cleartext `ws://` is only a direct LAN candidate.

The relay probes or validates paths in this order when building the plan, then
returns the ordered remaining candidates. The client performs the final race
because direct reachability depends on the client network.

`candidates` must be sorted in canonical order. `race_group` must contain
exactly the first `min(2, n)` `attempt_id` values in that array; `rank` is
informational only. If `race_group` disagrees with array order, the client
uses array order. The client races those first candidates concurrently, not
always the two WT paths. For example, when a NATed host has no direct WT
candidate, the first two may be `wt-relay` and `wrtc`. If only one candidate
exists, the client tries only that candidate. If the first race batch fails or
all its budgets expire, the client tries unattempted candidates in canonical
array order. The `budgets_ms.ws` key covers both `ws` and `wss` transports.

A candidate succeeds only when all of these have happened:

1. the transport and required channels are ready;
2. the end-to-end handshake in section 11 completes;
3. the agent accepts the client's `select-attempt` control message for that
   `attempt_id`.

Recommended budgets are 1.5 seconds per WT racer, 4 seconds for WebRTC
including ICE and TURN allocation, and 2 seconds per WS/WSS candidate. The
relay may tune them with `budgets_ms` in the candidate plan.

Attempt failure is classified as `transport`, `e2e-auth`, or `forbidden`.
`transport` failures and candidate-local `e2e-auth` failures advance to the
next candidate. A wrong-peer, malformed-handshake, or unauthenticated remote
key-confirmation failure is candidate-local because a stale direct endpoint
may now belong to another device. Only a local failure proving that the
required pairing is absent or revoked is terminal for the connect intent.
Every fallback must still authenticate the same stored pairing. `forbidden`
is terminal.

The relay must include usable `ice_servers` for every offered WebRTC
candidate, whether or not it is in the initial race group. That array must
include a credentialed `turns:<relay-host>:443?transport=tcp` entry whenever
the relay conforms to this specification. The candidate plan is authoritative
for the client, which creates its `RTCPeerConnection` and offer without
waiting for a separate `rtc-transports` message. The relay sends identical
ICE server information to the agent before forwarding an offer or asking it
to answer.

### 8.4 Attempt selection and cancellation

Racing siblings can complete at nearly the same time. To make exactly one
winner:

1. Every end-to-end hello carries `client_session_id` and `attempt_id`.
2. The agent groups attempts by `(paired device identity, client_session_id)`.
3. The client sends `select-attempt` as the first application control message
   only on the winning attempt:

   ```json
   {
     "type": "select-attempt",
     "client_session_id": "cs_...",
     "attempt_id": "attempt_..."
   }
   ```

4. The agent atomically commits the first valid selection for that client
   session, replies `selected` with the same fields, and rejects or discards
   later selections from sibling attempts.
5. The client closes losing attempts immediately after the winner is selected.
6. Before `select-attempt`, an attempt must not start media, accept input, or
   allocate an exclusive desktop streaming slot.
7. Handshaked attempts that never receive `select-attempt` expire after 5
   seconds.

If the `selected` response is lost, the client may retransmit the identical
selection on the same channel. The agent treats it idempotently. If no
selection acknowledgement arrives within the candidate budget, that attempt is
ambiguous: the client closes it and starts a fresh connect intent with a new
`client_session_id` rather than selecting a sibling under the old identifier.
The agent releases committed state when the ambiguously selected path closes.
For WT candidates, readiness means the control bidirectional stream is ready;
a video stream is not required before selection because it may only appear
after `start`.

When any candidate wins, including a direct, relayed, or WebRTC winner, the
client tells the relay:

```json
{
  "type": "connect-complete",
  "relay_session_id": "rs_...",
  "client_session_id": "cs_...",
  "attempt_id": "attempt_..."
}
```

The relay then releases unused relayed-candidate resources without tearing
down the winning session. Candidate failure does not destroy the whole
`relay_session_id`; the client may still use lower-ranked fallback candidates
until it reports completion or the relay session expires. Once
`connect-complete` arrives, the relay marks that attempt active and must not
expire it as unused. Relay sessions with no completed winner expire after 60
seconds.

Failure reporting is client-to-relay and uses:

```json
{
  "type": "failure-report",
  "relay_session_id": "rs_...",
  "client_session_id": "cs_...",
  "attempt_id": "attempt_...",
  "failure_class": "transport",
  "code": "timeout"
}
```

Explicit closure may be sent by the client or relay on the client signaling
channel, and by the relay on the agent control tunnel. It uses:

```json
{
  "type": "session-close",
  "relay_session_id": "rs_...",
  "client_session_id": "cs_...",
  "attempt_id": "attempt_...",
  "reason": "user-disconnect"
}
```

## 9. Relayed data path

### 9.1 Dedicated dial-back data connections

Relayed media does not share the persistent control tunnel. When the relay
prepares a relayed candidate, it sends the agent:

```json
{
  "type": "prepare-attempt",
  "relay_session_id": "rs_...",
  "client_session_id": "cs_...",
  "attempt_id": "attempt_...",
  "data_transport": "wt",
  "agent_data_url": "https://relay.example/v1/data/wt",
  "agent_data_token": "adt_...",
  "expires_at": "2026-12-07T20:00:00Z"
}
```

`data_transport` is exactly `"wt"` for a WebTransport data connection or
`"wss"` for a secure WebSocket data connection. `agent_data_url` must belong
to the enrolled relay origin or an operator-configured relay origin list; the
agent must not dial arbitrary URLs supplied in this message.

The agent dials that URL outbound and authenticates with the candidate-scoped
`agent_data_token` in an `Authorization: Bearer` header on the WebTransport
CONNECT or WebSocket upgrade. For `wt-relay`, the data connection is
WebTransport over QUIC when available. For `wss-relay`, it is WSS over TCP. If
UDP is unavailable, `wt-relay` is not offered unless the relay has another
QUIC-capable path; WT datagrams must not silently become reliable TCP
messages.

The relay atomically redeems one client token and one agent token into a joined
data path only when their stored host, relay session, attempt, and current
agent tunnel generation match. Either leg may arrive first; the relay waits at
most 30 seconds for the other leg and then expires the attempt. Client token
possession is proof only of admission for the signaling principal that received
it, not of Distance pairing authorization.

Because each relayed candidate uses a dedicated connection, the relay can
preserve the flow-control isolation measured in the original relay spike and
can tear down one viewer without touching the host's control tunnel or other
viewers.

If a relay can reach a direct agent endpoint itself, an implementation may use
that direct fast path instead of dial-back as a private optimization. The
external client behavior and end-to-end security requirements are unchanged.
NATed hosts rely on dial-back, which is mandatory.

### 9.2 Browser client admission to relayed WT/WSS

Browser WebTransport and WebSocket constructors cannot set arbitrary HTTP
headers. Therefore browser clients do not present relay tokens in headers or
URL query strings.

The client connects to the generic relay endpoint and sends a first plaintext
routing prelude:

```json
{
  "type": "relay-auth",
  "relay_session_id": "rs_...",
  "attempt_id": "attempt_...",
  "client_relay_token": "crt_..."
}
```

On relayed WSS, this is the first text WebSocket message. On relayed WT, it is
one length-prefixed UTF-8 JSON frame (`u32be length || payload`) at the start
of the first client-initiated bidirectional stream. The relay reads and strips
it before splicing. Unauthenticated relay data connections are rate-limited
and must complete this prelude within 2 seconds or be closed.

After the prelude, all bytes are end-to-end Distance protocol bytes. The relay
does not inspect them as plaintext because they are either the public handshake
transcript or ciphertext.

Relay-front-end logs must not record routing tokens. Since tokens are in-band
rather than URL query parameters, ordinary access logs do not contain them.

## 10. WebRTC signaling

The client is the SDP offerer and the agent is the SDP answerer.

Both client and agent create these negotiated data channels locally with
identical parameters before applying the SDP offer or answer:

- `control`: `negotiated: true`, `id: 0`, `ordered: true`;
- `video`: `negotiated: true`, `id: 1`, `ordered: false`,
  `maxRetransmits: 0`.

Because the channels are negotiated, neither side waits for `ondatachannel`.
End-to-end handshake messages travel on `control`.

The client uses the authoritative `ice_servers` from its candidate plan
without waiting for another message. Before forwarding an offer or asking the
agent to answer, the relay sends the agent the identical ICE server
configuration in:

```json
{
  "type": "rtc-transports",
  "relay_session_id": "rs_...",
  "attempt_id": "attempt_...",
  "ice_servers": [
    {"urls": ["stun:relay.example:3478"]},
    {
      "urls": ["turn:relay.example:3478"],
      "username": "...",
      "credential": "..."
    },
    {
      "urls": ["turns:relay.example:443?transport=tcp"],
      "username": "...",
      "credential": "..."
    }
  ]
}
```

SDP and ICE use the client signaling socket and agent control tunnel:

```json
{"type":"rtc-offer","relay_session_id":"rs_...","attempt_id":"attempt_...","sdp":"..."}
{"type":"rtc-answer","relay_session_id":"rs_...","attempt_id":"attempt_...","sdp":"..."}
{
  "type":"rtc-ice",
  "relay_session_id":"rs_...",
  "attempt_id":"attempt_...",
  "candidate":"...",
  "sdpMid":"0",
  "sdpMLineIndex":0,
  "usernameFragment":"..."
}
```

An empty candidate string means end-of-candidates. ICE gathering and nomination
follow the WebRTC implementation's normal behavior; the specification does not
require artificial serialization of host, server-reflexive, and relayed checks.
ICE restarts inside the same attempt are not used in v1. If connectivity is
lost, the client starts a fresh Distance connect.

Distance uses normal ICE host and server-reflexive candidates because direct
peer connectivity is a product goal. This can expose the client's local or
public IP address to the agent. A client implementation may offer a
relay-only/privacy mode using `iceTransportPolicy: "relay"`, but doing so is a
client-visible policy choice rather than the default protocol behavior.

Data channels run over SCTP/DTLS as part of WebRTC. That outer encryption is in
addition to, not instead of, Distance end-to-end encryption.

## 11. End-to-end encrypted channel

Every Distance application transport uses `distance-e2e-v1` before application
traffic. The handshake provides mutual authentication, forward secrecy, and
transcript binding. It uses the paired Ed25519 identity keys and pairing
session key established by the Distance pairing protocol.

### 11.1 Handshake messages

Handshake messages are UTF-8 JSON objects, at most 4 KiB before framing. On
stream-oriented control channels they are framed as
`u32be length || payload`. On message-oriented control channels each is one
text message.

The client sends:

```json
{
  "type": "client-hello",
  "version": "distance-e2e-v1",
  "device_id": "...",
  "host_id": "host_... or empty string",
  "client_session_id": "cs_...",
  "attempt_id": "attempt_...",
  "client_nonce": "base64url-16-bytes",
  "x25519_client": "base64url-32-bytes"
}
```

The agent sends:

```json
{
  "type": "server-hello",
  "version": "distance-e2e-v1",
  "agent_device_id": "...",
  "host_id": "host_...",
  "client_session_id": "cs_...",
  "attempt_id": "attempt_...",
  "server_nonce": "base64url-16-bytes",
  "x25519_server": "base64url-32-bytes"
}
```

`host_id` is empty for a direct non-relayed connection when no relay identity
is known. For a relay-mediated connect it is the relay host ID. An enrolled
agent verifies a non-empty `host_id` against its own relay registration; an
empty `host_id` is accepted only on direct paths.

`device_id` is the lowercase hex of the first 16 bytes of SHA-256 over the
client's long-term Ed25519 public key, matching the pairing protocol. The
client verifies that `agent_device_id` and the signing key correspond to its
stored pairing. The agent verifies that `device_id` is a paired, unrevoked
device and that `host_id` is itself when one is present.

To avoid making device-ID existence trivially oracle-visible before the key
exchange, the agent sends a well-formed `server-hello` even for an unknown or
revoked `device_id` and fails only at `client-auth` with the same external
error and timing shape as an authentication failure. It must not allocate a
desktop session for that unknown attempt.

Let `client_hello` and `server_hello` be the exact received JSON payload
bytes, without transport framing:

```text
transcript_hash = SHA-256(
  u32be len(client_hello) || client_hello ||
  u32be len(server_hello) || server_hello
)
x25519_shared = X25519(client_private, x25519_server)
              = X25519(server_private, x25519_client)
ikm = x25519_shared || pairing_session_key
prk = HKDF-Extract(salt=transcript_hash, IKM=ikm)
```

Both secrets in `ikm` are fixed-length 32-byte values, so concatenation is
unambiguous. HKDF is HKDF-SHA-256. AES-GCM uses a 16-byte authentication tag.
X25519 keypairs are generated fresh for every attempt, never reused across
attempts, and private keys are erased after the handshake. Implementations
must reject the all-zero X25519 shared secret and other invalid low-order
public-key results rather than deriving traffic keys from them.

Lane keys are 32-byte HKDF-Expand outputs with these info strings:

- `distance-e2e-v1/control/client-to-agent`
- `distance-e2e-v1/control/agent-to-client`
- `distance-e2e-v1/video/agent-to-client`

### 11.2 Encrypted records

Lane identifiers are `0` for control and `1` for video. The 12-byte AES-GCM
nonce is:

```text
u32be lane_id || u64be counter
```

Counters start at zero per lane and direction. The associated data is:

```text
"distance-e2e-record-v1" || u32be lane_id || u64be counter
```

An encrypted envelope is `nonce(12) || ciphertext`, where the ciphertext
includes the AES-GCM tag. On stream-oriented channels the envelope is framed
as `u32be envelope_length || envelope`, where `envelope_length` includes the
12 nonce bytes and the ciphertext. On message-oriented channels one transport
binary message is one envelope. The maximum envelope plaintext is 4 MiB on
reliable stream/message lanes; WebRTC video fragments use the smaller limit in
section 12.2. On WebRTC every outbound message, including nonce and tag
overhead, must fit within the negotiated SCTP maximum message size. If a
mandatory handshake or control message cannot fit within that limit, the WebRTC
attempt fails as a transport failure rather than fragmenting control traffic.

The plaintext of every encrypted record begins with one kind byte:

- `1`: control payload — exactly one complete UTF-8 JSON object;
- `2`: complete video record, for reliable video lanes;
- `3`: video fragment, for unreliable WebRTC video lanes;
- `4`: end-of-lane marker with an empty payload.

A lane and transport pair use only the video kinds they are specified to use.

The control lane is reliable and ordered in every v1 transport. Its receiver
requires exactly the next counter. The video lane is exact-next on reliable
transports. On unreliable WebRTC video, receivers use a sliding replay window
of at least 1024 sequence positions: records behind the window or already seen
are rejected, while gaps caused by loss are accepted. Replay state advances
only after successful tag verification.

A sender transmits kind 4 as the final record before intentionally closing a
lane. A transport FIN or WebSocket/data-channel close without kind 4 is an
abnormal truncation, not a clean application close. Fatal control close reasons
still belong in control JSON before kind 4.

A session must close and reconnect before any lane key reaches either 2^24
encrypted records or 2^34 AES blocks, whichever comes first.

### 11.3 Key confirmation and identity authentication

The first encrypted control record from the client is `client-auth`:

```json
{
  "type": "client-auth",
  "transcript_hash": "lowercase-hex",
  "sig": "base64url-ed25519-signature"
}
```

The signed input uses the 32 raw bytes of `transcript_hash`, not its hex
encoding. The client signs:

```text
ASCII "distance-e2e-client-auth-v1" || transcript_hash_raw_bytes
```

with its long-term paired Ed25519 private key.

The first encrypted control record from the agent is `server-auth`, with the
same schema. The agent sends it only after successfully verifying
`client-auth`; it is not merely a ciphertext echo triggered by receiving the
ciphertext. The agent signs:

```text
"distance-e2e-server-auth-v1" || transcript_hash
```

with its long-term paired Ed25519 private key. The `transcript_hash` JSON
field is lowercase hex of those same 32 bytes, and the receiver must verify
that it equals the locally computed hash. All `base64url` fields in this
section use unpadded RFC 4648 section 5 base64url. `cert_sha256` and
`next_cert_sha256` are 64-character lowercase hex SHA-256 digests.

Each side verifies the transcript hash and signature before accepting or
sending any application message. The agent must send no `displays`,
`fingerprint-refresh`, video, or other application data before verification.
Fallback to a legacy plaintext or ticket-only application protocol on the same
path is forbidden. Migration endpoints may exist separately, but a v1 relayed
path must not downgrade to them.

This handshake binds the endpoint identities, host ID, protocol version,
nonces, logical client session, candidate attempt, and ephemeral keys into the
traffic keys. It does not prove that an outer path was physically direct; the
relay can still suppress or delay candidates. It prevents the relay from
reading or modifying application plaintext without detection.

Implementations must publish handshake and record-layer test vectors covering
at least key derivation, nonce construction, one control record, one video
record, a reordered unreliable video fragment, and a wrong-transcript
authentication failure.

## 12. Application framing over transports

### 12.1 Control and input

After authentication, a kind-1 control record carries exactly one complete
UTF-8 JSON object. There is no embedded newline requirement. Implementations
must not split one JSON object across multiple encrypted control records or
place multiple objects in one record.

The existing Distance control messages (`displays`, `start`, `stop`,
`stream-ended`, input events, and errors) remain JSON objects in these control
records. Transport-selection messages in section 8.4 are part of session setup
and precede ordinary application control.

### 12.2 Video records

A complete video record payload is the existing Distance framed access-unit
record:

| Bytes | Description |
|-------|-------------|
| 1 | flags; bit 0 means the access unit contains an IDR NAL |
| 8 | timestamp in milliseconds since stream start, big-endian uint64 |
| 4 | access-unit payload length, big-endian uint32 |
| N | Annex B access-unit payload, including start codes |

On WT and WS reliable video lanes, kind 2 carries this record directly.

On unreliable WebRTC video lanes, kind 3 carries one fragment:

| Bytes | Description |
|-------|-------------|
| 4 | `frame_id`, big-endian uint32, monotonically increasing |
| 2 | `fragment_index`, big-endian uint16, zero-based |
| 2 | `fragment_count`, big-endian uint16 |
| 1 | flags; bit 0 means IDR/keyframe |
| 8 | timestamp in milliseconds since stream start, big-endian uint64 |
| 4 | total access-unit payload length, big-endian uint32 |
| N | fragment of the Annex B access-unit payload |

Fragment payload size must be at most 1024 bytes. This keeps the encrypted
message comfortably within common WebRTC SCTP/DTLS path limits. Receivers
reject a declared total access-unit length over 4 MiB before allocating
memory. The receiver reassembles fragments by `frame_id`, discards incomplete
frames when their fragments are lost or expire, and reconstructs the complete
video record only after all fragments for that frame arrive. A client whose decoder requires a
keyframe may send control `{"type":"request-keyframe"}`; agents map that to
their encoder keyframe request mechanism.

### 12.3 Transport-specific mapping

- **WT direct**: client connects directly to the agent endpoint. Control is
  one client-initiated bidirectional stream. Video is one agent-initiated
  unidirectional stream per session. Handshake and encrypted records use the
  stream framing in section 11.
- **WT relayed**: same WT stream roles on the client leg. The relay opens the
  corresponding upstream bidirectional stream to the agent and splices; when
  the agent opens a video unidirectional stream upstream, the relay opens the
  corresponding downstream video stream to the client.
- **WebRTC**: control records use the reliable ordered `control` data channel;
  video fragments use the unreliable unordered `video` data channel. Encrypted
  envelopes are binary data-channel messages. Plaintext handshake messages are
  text data-channel messages.
- **WS/WSS direct or relayed**: plaintext handshake messages are text
  WebSocket messages. Encrypted envelopes are binary WebSocket messages.
  Control and video share one WebSocket, distinguished by their lane-specific
  encryption keys and record kind. Because one WebSocket is ordered, agents
  must use drop-on-backpressure for video: when the send buffer or write
  latency exceeds the implementation's low-latency watermark, non-key video
  frames are dropped before a counter is assigned or encryption happens rather
  than allowed to delay control or input. After any drop, the agent drops all
  non-IDR frames until it can send an IDR and immediately requests one from
  its encoder, so the client does not decode corruption invisibly. Control
  writes are never dropped merely because video is behind.

## 13. Relay forwarding requirements

Relay forwarding is a splice, not a store-and-forward proxy.

- Copy at most one 32 KiB chunk per direction at a time.
- Preserve stream half-close semantics in both directions.
- Preserve datagram loss semantics. Do not buffer, reorder, or retransmit
  datagrams to make them appear reliable.
- Translate WebTransport/HTTP3 error codes faithfully where a mapping exists.
  Put application close reasons in application JSON because transport close
  codes can be lost during abortive shutdown.
- Stop reading from the source stream when the destination stream write
  blocks. Never drop a reliable stream merely because a viewer is slow.
- Apply write deadlines so a dead peer cannot pin a goroutine indefinitely.
  Reset a relayed stream when bytes are waiting for the destination and none
  are accepted for 30 seconds. This zero-forward-progress timeout is a
  dead-peer reset; an idle stream with no bytes waiting is never reset, and a
  slow stream that is still progressing is not dropped.
- Bound every queue. When the bound is reached, apply backpressure toward that
  session rather than growing memory.
- Account bytes and active streams per relay session and enforce operator
  limits.

The original spike measured good results with 64 KiB stream windows and
128 KiB connection windows on dedicated localhost sessions. Those values are a
safe latency-oriented baseline for dedicated relayed WT sessions, but they cap
high-RTT throughput. Relay implementations must make QUIC stream and
connection windows operator-configurable and document the latency/throughput
tradeoff. Because v1 uses dedicated data connections, a slow viewer must not
consume flow-control credit needed by the persistent control tunnel or other
sessions.

On a TCP/WSS data path, TCP head-of-line blocking is unavoidable. Relayed WSS
is therefore the lowest-priority relayed transport, not a semantic equivalent
of WT.

The relay closes both legs of a relayed path when either endpoint closes the
application session, when the dedicated data connection fails, or when the
relay session is explicitly closed or revoked. A client disconnect must not
terminate unrelated viewer sessions on the same host.

## 14. Failure, revocation, and reconnection

If a selected transport fails after setup, the client reports the failure
class (`transport`, `e2e-auth`, or `forbidden`) to the relay and starts a
fresh connect intent when appropriate. It may reuse cached
pairing state but must rerun the end-to-end handshake. Clients use backoff and
temporarily suppress a candidate that has just failed repeatedly instead of
tightly retrying it. Input commands with uncertain execution status must not
be replayed automatically.

If the agent control tunnel disconnects, the relay immediately marks the host
offline for new sessions and sends host-status updates to subscribed signaling
clients. Existing direct client sessions continue independently. Established
relayed sessions are closed when their dedicated data path or agent requires
the tunnel; implementations must not keep accepting new signaling for a dead
tunnel generation.

If a device is unpaired or revoked while a session is active, the agent closes
that session. Relay account changes do not retroactively change pairing
authorization, but relay authorization revocation must close relayed data
paths promptly. It cannot force an already established direct end-to-end
session to close because the relay is not a party to that path.

Relay enrollment credential revocation closes the control tunnel and prevents
new host-list visibility. Existing dedicated relayed data connections are
closed as soon as practical.

A relay deployment with multiple processes or replicas must preserve one
logical endpoint: signaling, agent tunnels, dial-back data connections, TURN
allocations, and client data connections for one relay session must be routed
to the process that owns the corresponding state. QUIC connection IDs or
sticky routing may be used. The wire protocol does not otherwise standardize
relay clustering in v1.

## 15. Security requirements

- Pairing keys, identity private keys, ephemeral private keys, and traffic
  keys exist only on the client and agent.
- Relay routing tokens are candidate-scoped, short-lived, single-use, and
  never carried in URLs.
- TURN credentials are time-limited but reusable for the lifetime operations
  required by TURN; they are distinct from routing tokens.
- Browser-facing HTTP, WS, and WT endpoints validate `Origin` whenever they
  use cookie or other ambient browser authority. Header/token-only endpoints
  may omit origin checks only when no ambient authority is accepted.
- Pairing attempts are rate-limited at the agent across direct and relayed
  paths.
- Agents treat relay-asserted user identity as untrusted metadata.
- Relay implementations enforce connection rate limits, signaling size
  limits, candidate count limits, stream count limits, and per-session byte
  rate limits.
- Implementations reject unknown protocol versions rather than silently
  downgrading.
- Direct `ws://` exposes only the public handshake metadata and ciphertext;
  no bearer token or plaintext application data may be sent on it. Browser
  HTTPS pages still cannot use it because of mixed-content rules.
- Relay operators must not enable debug features that strip or disable the
  end-to-end encryption layer.

## 16. Compatibility notes

The direct Distance application protocol remains recognizable after the
transport-independent encryption handshake: JSON control, input events,
`displays`, `start`, `stop`, stream-ended notifications, and framed H.264
video records keep their semantics. New transport-setup messages are limited
to attempt selection and keyframe recovery.

The relay spike's central measurement remains relevant: terminating and
splicing WebTransport can be fast enough when flow control propagates and
queues are bounded. This specification changes the deployment shape from the
spike by adding a persistent signaling tunnel, dedicated outbound data paths,
TURN/WebRTC support, and an end-to-end security layer that survives relay
termination of the outer transport.

## 17. Intentional implementation choices

These choices do not affect wire interoperability and are left to
implementations:

- exact relay account authentication and authorization policy;
- probe budgets, telemetry aggregation, and candidate suppression heuristics;
- whether host-list updates are pushed over `/v1/signal`, polled with
  `GET /v1/hosts`, or both, as long as the mandatory GET baseline exists;
- QUIC window tuning and relay bitrate/queue quotas;
- whether an operator exposes optional TURN on 5349 in addition to the
  required 443 service;
- whether a privately operated relay uses direct upstream fast paths instead
  of agent dial-back when it can reach the agent directly.
