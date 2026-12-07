- **Verdict:** reject

This draft is not ready for implementation. It has broken AEAD nonce/counter semantics across multi-stream transports, unauthenticated handshake transcripts, no wire protocol for the shared outbound agent tunnel (the central architectural change from the spike), multiple browser-implementability dead ends (`relay_token` delivery, `wt-direct` certs, WebRTC `rtc-transports` timing and 1 MiB unreliable frames), and server-side security flaws (SSRF, host spoofing, CSWSH).

---

### Findings

1. **[Critical] AES-256-GCM nonce/counter design either breaks concurrent streams or causes catastrophic nonce reuse (Section 3, lines 72–99; Sections 7.3, 8.1)**
   The spec derives a single key per direction (`distance-e2e-client-v1` / `distance-e2e-server-v1`) and uses a single "per-direction counter" starting at 0, requiring "exact next value" on reliable ordered transports and "skip forward" on unreliable channels. Yet both WebTransport (one bidi `control` stream + concurrent server-initiated uni `video` streams) and WebRTC (reliable `control` channel + unreliable unordered `video` channel) transmit concurrently on multiple independent channels in the agent-to-client direction:
   - If channels share one counter, a video message sent between two control messages causes the reliable `control` channel's exact-next-counter check to reject valid frames, and an early unreliable video frame advances the replay window past an in-flight control message.
   - If an implementer avoids that by starting a counter at 0 per stream/channel under the same directional key, the result is immediate AES-GCM nonce reuse, completely destroying confidentiality and message authenticity (letting the relay forge control/input frames).
   - The first 4 bytes of the 12-byte nonce are completely unspecified, and no AES-GCM AAD is defined to prevent cross-channel/cross-stream splicing.

   **Recommended change:** Derive independent subkeys or enforce strict structured nonces scoped per logical channel/stream. Concretely:
   - Define the 12-byte nonce as `u32be channel_id || u64be counter`, with `channel_id = 0` reserved for the control channel/stream and unique monotonically increasing `channel_id >= 1` assigned by the sender to each video stream/channel (explicitly carried in the stream/channel header or fixed as `1` for WebRTC `video`).
   - Require every AEAD encryption to pass AAD = `version(u8) || direction(u8) || channel_id(u32be) || nonce(12)` (or derive per-channel keys via HKDF with `channel_id` in `info`).
   - Track replay state independently per `channel_id`: exact-next-counter on reliable ordered channels, sliding replay bitmap (e.g., 64- or 128-bit window) on unreliable unordered channels—never a single global high-water mark that drops out-of-order datagrams needlessly or blocks control traffic.
   - Specify a mandatory rekey/session-close limit well before counter wrap or AES-GCM invocation bounds (e.g., close and reconnect at `2^32` messages per key).

2. **[Critical] Unauthenticated E2E handshake transcript, false transport-binding claim, and undefined handshake wire framing (Section 3, lines 65–100; Section 8.1, lines 404–405)**
   - `client-auth` and `server-auth` only echo `client_nonce` and `server_nonce`. None of the plaintext `client-hello` / `server-hello` fields (`device_id`, `client_session_id`, protocol version) nor `host_id` are bound into HKDF or the auth messages. A malicious relay can tamper with `client_session_id` (breaking sibling-race coalescing or causing unrelated sessions to collide and cancel each other), downgrade future protocol versions/extensions, or misroute sessions if keys are ever reused.
   - Line 89–90 falsely claims echoing nonces "bind[s] the channel to the pairing state and the transport session." Echoing nonces only proves liveness and pairing-key possession; it does not bind to the transport layer.
   - The wire framing of plaintext `client-hello`/`server-hello` vs encrypted messages is undefined: on a byte-stream WebTransport channel, there is no length prefix or delimiter defined for `client-hello`/`server-hello` before encrypted `u32be`-prefixed messages begin, and no schema for `client-auth`/`server-auth` (kind byte, field names, nonce encoding).
   - Section 8.1 (lines 404–405) allows retaining legacy tickets "during migration" without prohibiting fallback to legacy non-E2E WebTransport, and Section 3 does not forbid the agent from sending its legacy unsolicited `fingerprint-refresh`/`displays` messages (`SPIKE.md` line 72) before `client-auth` succeeds.

   **Recommended change:**
   - Define exact canonical wire formats for `client-hello` and `server-hello` (e.g., `u32be len || utf8_json` on WT streams; single binary/text frame on WS/WebRTC) and exact schemas for `client-auth`/`server-auth` (or dedicated kind `0` handshake messages).
   - Compute `transcript_hash = SHA-256(client_hello_bytes || server_hello_bytes)` (including `host_id`, `device_id`, `client_session_id`, and `version`), include `transcript_hash` in HKDF `info` (or `salt`), and verify `transcript_hash` inside `client-auth` and `server-auth`.
   - Remove the claim that the handshake binds to the outer transport session (state accurately that it binds to the E2E handshake transcript and pairing state).
   - Normatively require that agents send zero application messages (`displays`, `fingerprint-refresh`, video) prior to verifying `client-auth`, and forbid v1 clients from falling back to unencrypted legacy endpoints on the same route.

3. **[Critical] Shared outbound agent tunnel lacks a session-multiplexing wire protocol, contradicts Section 13 on WSS interop, and breaks datagram semantics (Section 5.2, lines 147–163; Section 8.2; Section 13, line 527)**
   Unlike the spike (which dialed a dedicated upstream WT connection per client), `SPEC.md` multiplexes all control signaling, proxied pairing requests, and multiple concurrent `wt-relay`/`ws-relay` client sessions over a single persistent agent-to-relay tunnel, yet specifies zero wire framing for it:
   - There is no per-stream header mapping a relay-initiated or agent-initiated stream to a `relay_session_id` and stream role (control, WT bidi, WT uni, WS session, pairing HTTP request). When an agent opens a uni video stream on the shared tunnel, the relay cannot tell which viewer session it belongs to.
   - There is no datagram framing header (`relay_session_id` or compact session tag) to demultiplex unreliable QUIC datagrams across concurrent sessions, nor any PMTU/max-datagram-size accounting for that header.
   - There is no session-level close/reset control message to propagate a client's WT session close without tearing down the agent's shared tunnel.
   - Section 13 (line 527) explicitly claims the choice of WSS stream multiplexer "do[es] not change interoperability." That is false: agent and relay cannot interoperate unless they speak the exact same wire-level multiplexer.
   - When the agent tunnel falls back to WSS (TCP), the spec does not define whether `wt-relay` is still advertised or how unreliable WT datagrams behave over a TCP tunnel (forwarding datagrams over TCP violates Section 9 line 454).

   **Recommended change:**
   - Specify a concrete agent-tunnel wire protocol:
     - Define exact endpoint URLs and auth mechanism (e.g., `https://relay/v1/agent/wt` and `wss://relay/v1/agent/ws` with `Authorization: Bearer <enrollment_token>` or mTLS).
     - Mandate one specific WSS multiplexer (e.g., yamux v0 with specified window sizes) and remove it from Section 13.
     - Define a fixed binary stream-opening header for every non-control tunnel stream (e.g., `u8 kind` [WT-bidi, WT-uni, WS, HTTP-pair] `|| u32be session_tag || ...`) where `session_tag` is a compact relay-assigned integer mapped to `relay_session_id` in `session-start`.
     - Prefix tunnel QUIC datagrams with `u32be session_tag` and advertise effective max datagram payload (`min(client_mtu, tunnel_mtu - 4)`). If the agent tunnel is on WSS, either suppress `wt-relay` in `candidates` or explicitly disable datagrams on that leg.
     - Define explicit tunnel control messages for session teardown (`session-close` with `relay_session_id`, `code`, `reason`) and relayed pairing requests/responses.

4. **[High] Single-session QUIC window sizes (64 KiB / 128 KiB) copied onto a shared multi-session tunnel cause cross-session starvation and WAN throughput collapse (Section 9, lines 449–463)**
   The spike measured 64 KiB stream / 128 KiB connection windows on a dedicated per-session QUIC connection over localhost (`FINDINGS.md`). Applying a 128 KiB *connection* window to the shared agent tunnel creates two severe failures:
   - **Cross-session and control-plane starvation:** One stalled viewer fills 64–128 KiB of the agent tunnel's connection receive window, blocking the tunnel's control channel (`session-start`, `rtc-ice`, keepalives) and freezing every other viewer on that host—directly violating Section 9 line 469–470.
   - **WAN throughput ceiling:** A hard 64 KiB max stream window caps single-stream throughput to `64 KiB / RTT`: ~5.2 Mbit/s at 100 ms RTT and ~2.6 Mbit/s at 200 ms RTT, starving high-resolution/high-fps desktop streams.
   - On a WSS fallback tunnel, "Stop reading from the source when the destination write blocks" (line 459) must apply only to the *logical multiplexed stream*, never the underlying WebSocket transport, or one slow viewer deadlocks the entire tunnel.

   **Recommended change:**
   - Distinguish per-client-leg windows from the shared agent-tunnel connection window: cap *per-stream* windows (e.g., BDP-aware or configurable with a floor of `max(64 KiB, target_bitrate * rtt)` and strict upper cap like 256–512 KiB to bound latency without capping WAN throughput), and set the shared agent-tunnel *connection* window strictly larger than `max_concurrent_streams * max_stream_window + control_reserve` (or open a dedicated QUIC connection per relayed WT session on demand via a tunnel `dial-session` directive, preserving the spike's exact isolation properties!).
   - Clarify that backpressure on a multiplexed tunnel MUST stop reading only the affected logical stream while continuing to drain the underlying tunnel connection for control and sibling sessions.

5. **[High] `relay_token` transport is unspecified and incompatible with browser WebTransport/WebSocket APIs without violating the no-URL-logging rule (Section 7.1, lines 286–317; Section 11)**
   `candidates` supplies `relay_token` as a JSON field alongside `https://relay.example/wt/rs_...` and `wss://relay.example/ws/rs_...`, and mandates tokens "must never be logged in plaintext or reused across sessions." However:
   - Browser `new WebTransport(url)` and `new WebSocket(url)` cannot set custom `Authorization` headers.
   - If clients pass `relay_token` in a query string (`?token=...`), reverse proxies, CDNs, and browser history/devtools log it in plaintext.
   - The spec never specifies whether `wt-relay` and `ws-relay` receive distinct tokens (if shared, a failed `wt-relay` attempt consumes the single-use token before `ws-relay` fallback can run).
   - If the relay uses cookie-based deployment auth (e.g., OIDC) for `/v1/signal`, `/wt`, `/ws`, or `/pair`, Section 11 omits mandatory `Origin` validation, leaving the relay vulnerable to Cross-Site WebSocket/WebTransport Hijacking (CSWSH) from arbitrary web pages.

   **Recommended change:**
   - Specify how `relay_token` is delivered for both browser and native clients: e.g., require an in-band first authentication frame (`{"type":"relay-auth","relay_token":"..."}` on a short 2s pre-auth timeout with strict unauthenticated connection rate limits) on `wt-relay` control stream / `ws-relay`, OR explicitly permit URL query/path tokens *only* with mandatory access-log redaction at the TLS front-end and short TTL (e.g., 15–30s). Pick one normative mechanism.
   - Require a distinct, candidate-scoped, single-use `relay_token` (with >=128 bits CSPRNG entropy) for each relayed candidate (`wt-relay` and `ws-relay`).
   - Add mandatory `Origin` allow-list enforcement in Section 11 for all browser-facing HTTP, WS, and WT endpoints.

6. **[High] Port 443/TCP TURN-over-TLS demultiplexing, `rtc-transports` signaling deadlock, and single-use TURN credentials break real WebRTC clients (Section 4, lines 123–131; Section 7.3, lines 357–393; Section 11, line 494)**
   - **ALPN & SNI pitfalls on 443/TCP:** RFC 7443 assigns ALPN `"stun.turn"` for TURN over TLS, while some WebRTC stacks send no ALPN, and many WebRTC stacks omit SNI on `turns:` connections. A TLS front-end that only configures `["h2", "http/1.1"]` may reject `"stun.turn"` with `no_application_protocol`, and SNI-based vhost routing will break SNI-less `turns:` handshakes. Also, routing any non-HTTP-ALPN connection to TURN breaks legacy HTTP/1.1 clients that omit ALPN.
   - **`rtc-transports` deadlock:** Section 7.3 defines `rtc-transports` carrying `ice_servers`, but neither `candidates` nor any client request triggers it. A WebRTC client MUST have `ice_servers` *before* creating `RTCPeerConnection` and calling `createOffer()`. Furthermore, the spec never states that the relay also sends `rtc-transports` to the **agent** (mandatory when the agent is behind symmetric NAT).
   - **Single-use TURN credentials break ICE and long sessions:** Section 11 asks for single-use TURN credentials, but WebRTC reuses the same TURN `username`/`credential` across multiple `Allocate`, `CreatePermission`, `ChannelBind`, and periodic `Refresh` transactions (including parallel `turn:3478` and `turns:443` allocations). Making them single-use breaks WebRTC; short TTLs also break `Refresh` on multi-hour desktop sessions unless credential refresh or allocation-lifetime semantics are defined.
   - **`rtc-ice` schema is unimplementable in browsers:** Line 370 sends only `{"candidate": "..."}` without `sdpMid` and `sdpMLineIndex`, which browsers require in `addIceCandidate()`.

   **Recommended change:**
   - Specify 443/TCP demux precisely: configure TLS to accept `h2`, `http/1.1`, `stun.turn`, and empty ALPN; serve the relay's primary certificate as the default when SNI is absent; route `h2`/`http/1.1` to HTTPS/WSS, `stun.turn` to TURN, and on empty ALPN peek the first 8 decrypted bytes (STUN/TURN has top 2 bits `00` and magic cookie `0x2112A442` at bytes 4–7; otherwise HTTP/1.1).
   - Define `rtc-transports` delivery explicitly: either include `ice_servers` (or an explicit `rtc-prepare` request/response) before `rtc-offer`, and require the relay to push `rtc-transports` to *both* client and agent.
   - Replace "single-use" for TURN credentials with short-lived time-limited RFC 8489/coturn-style ephemeral credentials (e.g., 5–10 min issuance TTL, with TURN server allowing existing allocations to refresh or signaling refreshed credentials before expiry).
   - Define `rtc-ice` with `candidate`, `sdpMid`, `sdpMLineIndex` (and `candidate: ""` for end-of-candidates), explicitly designate client as offerer / agent as answerer, and specify that the agent accepts data channels via `ondatachannel` rather than creating duplicates.
   - Fix Section 13 line 532 typo: standard TURNS port is `5349` (not `5348/5349`; standard STUN/TURN is `3478`).

7. **[High] Unreliable WebRTC data channel (`video`) cannot carry 1 MiB frames or unframed H.264 reliably (Section 3, line 99; Section 7.3, lines 362–363; Section 12, line 513)**
   - Section 3 sets max encrypted message size to 1 MiB, while Section 7.3 mandates an unreliable unordered WebRTC data channel (`maxRetransmits: 0, ordered: false`) for `video`.
   - Browser WebRTC SCTP stacks negotiate `maxMessageSize` typically at 64–256 KiB; attempting to send >`maxMessageSize` throws/aborts the channel.
   - Worse, SCTP fragmentation over UDP means a 100 KiB H.264 IDR keyframe is split into ~85 UDP packets; under just 1% packet loss, >57% of keyframes are completely dropped, leaving the decoder permanently wedged because Section 3/7.3/12 defines neither a "video record" framing/fragmentation format nor keyframe-recovery signaling (PLI/FIR).
   - Meanwhile, `SPIKE.md` shows the existing agent streams raw H.264 Annex B bytes, not discrete "video records"—contradicting Section 12's claim that video records "do not change shape."

   **Recommended change:**
   - Define the exact binary schema of a kind `2` "video record" (e.g., `u32be frame_id || u16be frag_idx || u16be frag_count || u8 flags(keyframe, codec) || u64be pts_us || payload`).
   - Bound unreliable WebRTC `video` message sizes to safe MTU-sized chunks (~1100–1200 bytes) or at most negotiated `maxMessageSize` with application-level fragmentation/reassembly, and add a control-channel `request-keyframe` (PLI) message so clients recover from dropped frames.

8. **[High] Candidate racing contradicts the product decision when `wt-direct` is absent, and `wt-direct` is unimplementable in browsers for self-signed agents (Section 5.3; Section 7.1–7.2; Section 8.1)**
   - **Racing contradiction:** The product requirement is "the client races the top two and keeps the first that connects." Section 7.2 lines 336–337 hardcodes `(`wt-direct` and `wt-relay`)`, then says "If neither racer completes... proceeds to WebRTC." For hosts behind NAT (the primary case, Section 6 line 209 `"direct_endpoints": []`), `wt-direct` is absent, so the top two advertised candidates are `wt-relay` and `wrtc` (or `wrtc` and `ws-relay` on Safari). The spec never defines how `race_group` is populated when `wt-direct` is missing, nor whether `wt-relay` and `wrtc` should actually be raced simultaneously (which triggers SDP/ICE/TURN setup on every connect unless gated).
   - **`wt-direct` self-signed cert pinning missing:** Per `SPIKE.md` (lines 85–87), agents use 13-day self-signed ECDSA P-256 certs requiring browser `serverCertificateHashes`. Neither `agent-register`, host list, nor `candidates` carries a certificate SHA-256 hash—making `wt-direct` fail unconditionally in browsers unless the host has a public CA cert (impossible for RFC 1918 LAN endpoints).
   - **LAN endpoint contradiction:** Section 5.3 says relays must not publish unreachable endpoints and should label LAN endpoints with `"scope": "lan"`, yet Section 7.1 line 300 omits `"scope": "lan"` on `ws-direct`, and Section 7.2 line 332 says the relay probes paths in order (which it cannot do for client-LAN addresses).
   - **`session-start` / `wt-direct` race & `relay_session_id` premature teardown:** On a LAN, `wt-direct` can reach the agent before `session-start` arrives over the tunnel. Conversely, when a losing `wt-relay` racer is closed (or fails), Section 9 line 467 ("close both legs") risks destroying `relay_session_id` while the client still needs it to fall back to `wrtc` or `ws-relay`; and when `wt-direct` wins, there is no signal telling the relay to free `relay_session_id` and its tokens.

   **Recommended change:**
   - Normatively define `race_group`: always the first two candidates in `candidates` (matching the product decision), OR explicitly define when `wrtc` participates in `race_group` (e.g., race top two, and if `wrtc` is #2, supply `rtc-transports` with `candidates` so the client can immediately start `rtc-offer`). Also state that fallback starts as soon as both racers fail *or* the budget expires, whichever comes first.
   - Add optional `cert_sha256` (base64/hex) and `scope` (`"public"` | `"lan"`) fields to `direct_endpoints` and `candidates` (noting that `cert_sha256` only pins outer TLS; E2E security still comes from Section 3), and clarify that relays skip probing `"scope": "lan"` endpoints while passing them through only to authorized clients.
   - Decouple `wt-direct` acceptance from `session-start` arrival; define an explicit sibling idle timeout (e.g., 5s) on the agent for handshaked connections that never send a first application control message; add a `connect-cancel` / `candidate-selected` signaling message so the relay frees unused `relay_session_id` resources without tearing down `relay_session_id` on individual candidate failures.

9. **[High] SSRF via agent-supplied `direct_endpoints` and `host_id` spoofing in `agent-register` (Section 5.3, lines 170–196)**
   - **SSRF:** Section 5.3 lets an enrolled agent supply arbitrary URLs in `direct_endpoints` and states "The relay may probe a direct endpoint before advertising it." A compromised agent can submit cloud metadata endpoints (`169.254.169.254`), `localhost`, or internal relay-network services to probe/scan internal infrastructure or trick clients into connecting to internal addresses.
   - **Host hijacking:** `agent-register` carries `"host_id"`, but the spec never requires the relay to verify that `host_id` matches the `host_id` bound to the agent's enrollment credential. Any compromised enrolled agent can register another host's `host_id` to hijack signaling, DoS the legitimate host, or intercept relayed pairing attempts.

   **Recommended change:**
   - Require the relay to bind each enrollment credential to exactly one `host_id` and reject (closing the tunnel) any `agent-register` whose `host_id` does not match the authenticated credential (or omit `host_id` from `agent-register` and derive it solely from the credential).
   - Require SSRF defenses on direct-endpoint probing: only probe `"scope": "public"` endpoints with allowed schemes (`https`/`wss`), resolve DNS at dial time, and block private/loopback/link-local/CGNAT/multicast/ULA/cloud-metadata IP ranges (with IP pinning to prevent DNS rebinding).

10. **[Medium] Missing NAT keepalives, idle timeouts, and tunnel-replacement semantics break the reachability contract (Sections 5.2, 5.3, 6, 10)**
    - NAT UDP bindings routinely expire in 20–60s and TCP middleboxes drop idle WSS connections in 60–300s. Without mandatory keepalive intervals and dead-peer timeouts on the agent tunnel (and client `/v1/signal`), silent NAT drops leave dead hosts listed as `online: true`.
    - When an agent reconnects after a NAT rebind before the old tunnel times out, the spec does not define tunnel replacement. Combined with line 196 ("Relays expire registrations immediately when the tunnel closes"), a naive relay will process the old tunnel's close after the new tunnel registers and delete the live host.
    - Section 5.2 line 164–166 ("reachable through either a live agent tunnel or a verified direct endpoint") contradicts Section 5.3 line 196 ("expire registrations immediately when the tunnel closes"), and direct-only hosts without a tunnel cannot receive `session-start`, WebRTC signaling, or relayed pairing.

    **Recommended change:**
    - Mandate tunnel keepalives (e.g., QUIC/WS ping every 15s, dead-peer timeout 45s) and monotonic tunnel generation IDs so a new authenticated tunnel cleanly replaces an older one without the old tunnel's teardown deleting the new registration.
    - Resolve the reachability contradiction: either require a live agent tunnel for a host to be `online` in v1 (simplest and matches signaling requirements) or specify how signaling/connect works when only a direct endpoint is reachable.

11. **[Medium] Credential confusion risk with untrusted `client_subject` and underspecified relayed PAKE pairing (Section 7.0, lines 221–236; Section 7.1, lines 256–268)**
    - `session-start` delivers relay-asserted `client_subject` to the agent. Because the relay is untrusted for session security, an agent or host UI that displays `client_subject` as the connecting peer's identity lets a compromised relay spoof who is accessing the desktop.
    - Section 7.0 delegates security of relayed pairing to "the PAKE exchange" without naming the PAKE protocol, requiring binding of `host_id`/`device_id`, specifying exact agent-side pairing window duration and attempt limits (e.g., max 5 failed guesses closes the window and invalidates the pairing secret), or defining how HTTP pairing requests/responses are encoded over the agent tunnel (including size limits and timeouts).

    **Recommended change:**
    - Add a normative rule that agents MUST treat `client_subject` as untrusted metadata (never for authorization, and if shown in UI, clearly subordinate to the E2E-authenticated paired `device_id`/name).
    - Reference or define the exact PAKE protocol, mandatory attempt/window limits (e.g., <=5 attempts, <=5 min window, single-use code), and the tunnel framing + max body size (e.g., 16 KiB) for `/v1/hosts/{host_id}/pair/v1/{start,finish}`.

12. **[Medium] Interoperability-breaking omissions in signaling schemas, host-list API, WebSocket capabilities, and framing (Sections 6, 7, 8.3–8.4, 10, 13)**
    Independent implementations will disagree on multiple wire contracts currently omitted or misclassified as "non-interoperability-affecting":
    - Section 13 (line 528–529) claims host-list delivery (REST vs SSE vs WSS) does not affect interoperability—it directly does unless a mandatory baseline endpoint is specified.
    - `connect.capabilities` only lists `"ws"`, giving HTTPS browser clients no way to signal that they support `wss` (relayed/CA-signed) but cannot use `ws://` due to mixed-content rules (Section 8.4).
    - Missing schemas for: signaling `error` messages, host-offline notifications (Section 10 line 480), post-failure client telemetry reports (Section 10 line 474), and whether a transient `/v1/signal` disconnect kills active relayed data sessions (Section 9 line 468–469 says "revoked", not disconnected).
    - Ambiguity on control JSON framing: Section 8.3 line 428 says "newline-delimited JSON" inside encrypted channels, whereas Section 3 line 78/94 implies one encrypted message = one control JSON object. Also unspecified whether WebSocket uses binary frames for encrypted payloads and how control/input avoids head-of-line blocking behind queued video on single-stream `ws-direct`/`ws-relay`.

    **Recommended change:**
    - Specify one mandatory host-list endpoint (`GET /v1/hosts` and/or `hosts` push messages on `/v1/signal`) and move it out of Section 13.
    - Split capability `"ws"` into `"ws"` and `"wss"` (or add `"allow_insecure_ws": bool`).
    - Define exact JSON schemas for `error`, `host-status`, `session-error`/`failure-report`, and explicitly state that transient `/v1/signal` disconnects do NOT tear down established data sessions (only explicit auth revocation or session close does).
    - Mandate that on all transports, one encrypted kind `1` message carries exactly one complete UTF-8 JSON object (no trailing newline required, no splitting across AEAD messages), WebSocket carries encrypted messages as Binary frames (opcode 0x2), and agents must prioritize/shed video frames when WebSocket send buffers exceed a low watermark so control/input is not HoL-blocked.

---

### Missing decisions

- **Direct WebTransport certificate model:** Whether `wt-direct` requires CA-trusted certificates (effectively ruling out LAN/home hosts without ACME/DNS) or supports self-signed cert hash pinning (`serverCertificateHashes`) relayed in `candidates`.
- **Shared tunnel vs per-session agent QUIC connections:** Whether relayed sessions multiplex onto the single persistent tunnel (requiring a full stream/datagram demux protocol and careful connection-window sizing) or use the persistent tunnel only for signaling/control and have the agent dial a dedicated outbound QUIC/WT connection per relayed session (preserving the spike's isolation and flow-control model).
- **Racing policy when `wt-direct` is absent or multi-homed:** Whether NATted hosts race `wt-relay` against `wrtc`, whether `wt-direct` gets a small Happy-Eyeballs head-start over `wt-relay` so direct paths aren't beaten by warm relay tunnels, and how multiple direct endpoints (IPv4/IPv6, LAN+WAN) are ranked and deduplicated.
- **Video framing, chunking, and loss recovery:** Exact binary format of a "video record", handling of keyframes exceeding WebRTC `maxMessageSize` or the 1 MiB cap, and whether WebRTC `video` uses MTU-sized fragments + PLI/keyframe-request control messages.
- **Session lifecycle coupling to `/v1/signal`:** Whether an active `wt-relay`/`ws-relay`/`wrtc` session survives a transient disconnect/reconnect of the client's `/v1/signal` socket, and how long an unused `relay_session_id` remains valid for candidate fallback.
- **TURN credential refresh on long sessions:** How long-lived WebRTC sessions refresh TURN allocations when short-lived credentials expire.
- **Forward secrecy / key rotation:** Whether pairing keys are rotated or combined with an ephemeral Diffie-Hellman (e.g., X25519) exchange inside `client-hello`/`server-hello` so compromise of a stored pairing key cannot decrypt recorded relayed ciphertext (currently the spec uses pure PSK+nonce HKDF, providing zero forward secrecy against a passive recording relay).
- **Direct endpoint Origin policy:** How agents validate browser `Origin` headers for `wt-direct` and `wss-direct` connections coming from a relay-hosted or web-hosted Distance client.
