- **Verdict: reject.** The architecture is workable, but the spec isn't ready to implement. The crypto channel has a nonce design that either can't be implemented or leads to AES-GCM nonce reuse. It has no forward secrecy against the one party it says it doesn't trust (the relay), and it leaves a downgrade path through legacy tickets. Several wire formats that clients, relays and agents must agree on are also undefined.
  - **Product-decision conformance:**
    - **End-to-end pairing keys:** stated, but weakened by findings 1–4.
    - **Agent dials out and holds a tunnel:** yes (§5.2), but the tunnel protocol isn't specified (finding 7).
    - **TURN over TLS on 443:** required (§4), but the demux rule is fragile (finding 10).
    - **Path order WT → WebRTC → WS/WSS:** matches (§7.2).
    - **Race the top two and keep the first that connects:** partly matches. "Top two" is hard-coded to `wt-direct`/`wt-relay` and overlaps with `race_group`, and "connects" is redefined to mean the transport handshake plus the e2e handshake (finding 11).

## Findings

1. **Critical: the AES-GCM nonce/counter model breaks on multi-channel transports.** §3 step 5 uses one key and one counter per direction, and requires the "exact next value" on reliable channels. But WT carries one control bidi stream plus several agent-initiated uni video streams, and WebRTC carries `control` (ordered) plus `video` (unordered). That leaves two options, and both fail:
   - **Shared counter:** messages interleave across channels, so no single reliable channel ever sees consecutive counters, and the unordered video channel drops anything that arrives out of order.
   - **Per-stream counters:** the natural implementation is to start each stream at 0, which reuses nonces under the same key. That leaks the XOR of plaintexts and lets an attacker forge messages. The relay sees all ciphertext.

   The 4-byte nonce prefix is also unspecified, and no AAD is defined, so the relay can move ciphertext between streams or channels undetected.
   - **Recommend:** "Each logical channel has a 32-bit `channel_id` (control = 0; WebRTC video = 1; WT video uni streams take the id declared in an authenticated stream header). The nonce is `u32be channel_id || u64be counter`. AAD is `version || direction || channel_id`. Reliable channels require counter == last+1. Unordered channels use a 1024-entry sliding replay window. Senders must never reuse a (channel_id, counter) pair under one key."

2. **High: no forward secrecy, and the relay is the designated adversary.** The traffic keys are `HKDF(pairing_key, nonces)`. Anyone who records ciphertext (the relay always can, per §2) and later obtains the pairing key decrypts every past session: input, keystrokes and video. Key exposure is realistic: device theft, agent disk compromise, or a backup.
   - **Recommend:** replace the handshake with a vetted construction, e.g. `Noise_NNpsk0_25519_AESGCM_SHA256`:
     - PSK = pairing key.
     - Prologue = `"distance-e2e-v2" || device_id || host_id || client_session_id`.
     - Ephemeral keys are discarded after the handshake.
     - Add rekeying after N bytes or T minutes.

3. **High: the handshake transcript isn't authenticated, so downgrades and field swaps go undetected.** `client-hello`/`server-hello` are plaintext. `client-auth`/`server-auth` only repeat the nonces, so these fields are never authenticated:
   - `version`, `device_id` and `client_session_id`;
   - any future cipher or kind negotiation.

   The claim that "these messages bind the channel to... the transport session" is false, because nothing transport-specific goes into the key derivation. Combine this with "Implementations may retain existing tickets during migration" (§8.1) and with the spike's design, where the relay holds the agent fingerprint and dials the agent's legacy WT endpoint itself. A relay can then speak the legacy plaintext protocol to an agent that still accepts it, or impersonate a legacy agent to a client. Section 11 only forbids accepting *unknown* versions; a known legacy version is the actual downgrade path.
   - **Recommend:**
     - Salt = SHA-256 of the full hello transcript (or use Noise as in finding 2).
     - `*-auth` = MAC over the transcript hash.
     - Add: "A v1 client must never accept a session that has not completed `server-auth`, regardless of transport. Once a pairing has completed one e2e session, both ends must refuse the legacy protocol for that pairing permanently. Agents must disable the legacy ticket protocol on all endpoints reachable by the relay, and when relay enrollment is on."

4. **High: the agent may send plaintext-derived data before authentication, and the sibling rules allow duplicate sessions.** According to SPIKE.md, today's agent pushes `fingerprint-refresh` and an unsolicited `displays` as soon as the control stream opens. §3 says traffic is "accepted" only after the handshake, but never says the agent must not *send* before verifying `client-auth`. §7.2 also says the agent drops a sibling only "when it closes", so two half-sessions run whenever the client stalls.
   - **Recommend:** "The agent sends nothing except `server-hello` and `server-auth` until it has verified `client-auth`. It sends no application message until it receives the client's first control message (`select`). On `select`, the agent closes all other authenticated attempts with the same (device_id, client_session_id), with reason `superseded`. Unselected attempts are closed after 5 s. Sibling grouping uses only authenticated identity. A new attempt never displaces an already-selected session."

5. **High: `wt-direct` can't work from browsers as specified.**
   - **Certificate:** the agent uses self-signed 13-day certs, so browsers need `serverCertificateHashes`. Neither `agent-register` nor the `wt-direct` candidate carries a hash, so browsers can't connect. Hashes that do arrive come from the relay; that's acceptable only because of the e2e layer, and the spec should say so.
   - **NAT:** WT has no hole punching. A host behind NAT only has `wt-direct` if it is port-forwarded or on the same LAN, which makes the first racer mostly dead weight in the NAT case the product targets.
   - **Recommend:**
     - Add `cert_hashes: [{alg:"sha-256", value}]` to WT direct endpoints and candidates. Require agents to re-register before rotation, with an overlap of at least 1 day.
     - State: "Certificate hashes are relay-supplied and give no authentication beyond the e2e handshake."
     - Have the relay omit `wt-direct` unless the endpoint is public, or `scope:"lan"` and the client's reported network matches.

6. **High: one persistent tunnel plus the spike's window values means cross-session head-of-line blocking.** The spike measured one upstream QUIC connection per session. §9 applies the same 128 KiB *connection* window to a shared agent tunnel. Two stalled viewers, each holding 64 KiB in flight, then exhaust the connection window and freeze every session on that host, including the tunnel control channel (session-start, rtc-*). WSS/TCP tunnels have the same problem through TCP head-of-line blocking. Also, "Copy at most one 32 KiB chunk per direction" serializes all streams in a session, so input and control queue behind blocked video.
   - **Recommend:**
     - "Small windows apply per relayed stream. The tunnel connection window must be at least (max concurrent relayed streams × stream window) + a reserved control budget. The tunnel control channel must not share flow control with data streams."
     - Preferable alternative: the agent opens one data connection per relayed session after `session-start`. That is still outbound, so it works behind NAT.
     - Change "per direction" to "per stream per direction".

7. **High: the tunnel wire protocol is unspecified, so relays and agents built independently won't interoperate.** Undefined items:
   - whether the QUIC tunnel is WebTransport or raw QUIC, and its ALPN and path;
   - the stream-open header (relay_session_id, channel kind, channel_id);
   - who opens streams: the spec defines only "relay-initiated" channels, but video arrives on agent-initiated uni streams;
   - how reset/error codes travel over the WSS muxer: yamux carries no reset codes and smux lacks half-close, so "equivalent semantics" isn't available off the shelf;
   - what happens to datagrams when the tunnel is WSS;
   - what "fast path" means in §8.2 and §8.4.

   §13 calls the multiplexer choice non-interoperable, but the agent and relay must speak the same one.
   - **Recommend:** a normative tunnel section:
     - ALPN `distance-tunnel/1` on raw QUIC.
     - Every tunnel stream begins with `u8 type || 16-byte relay_session_id || u32 channel_id`; both sides may open streams.
     - Over WSS, the multiplexer is a named, versioned framing, specified here or as a pinned library and version, that carries FIN, RESET(code) and per-stream credit.
     - Datagrams over a WSS tunnel are **dropped**, and the relay advertises `datagrams:false` in the candidate.
     - Delete "fast path" or define it.

8. **High: SSRF from relay probing, TURN and direct URLs.**
   - **Relay probing (§5.3):** the agent supplies arbitrary `direct_endpoints` URLs and the relay "may probe" them. A compromised enrolled host can then make the relay hit 169.254.169.254, internal admin ports, and so on.
   - **TURN:** a minted credential gives any authenticated client a relayed socket to arbitrary peers, including relay-internal networks.
   - **Clients:** clients dial whatever URL the relay hands them, including `ws://` to private IPs.
   - **Recommend:**
     - "Relays only probe https/wss/ws URLs on the endpoint's resolved public addresses, never follow redirects, and never probe RFC 1918, loopback, link-local or ULA addresses unless the operator allowlists them."
     - "TURN servers must deny peer permissions to loopback, link-local, metadata and relay-internal ranges, and bind each allocation to one relay_session_id."
     - "Clients accept direct candidates only with schemes wt/https, ws and wss; private-address candidates only when `scope:"lan"`."

9. **Medium-high: host identity and the identity claims sent to the agent can be spoofed.** `agent-register` carries `host_id` and `name`. If the relay doesn't bind `host_id` to the enrollment credential, one enrolled agent can take over another host's listing and pairing flow (a DoS, and a phishing path through `name`). `client_subject` reaches the agent unauthenticated, and agents will be tempted to display or authorize on it. The enrollment credential is a bearer secret, so a theft of the relay database lets an attacker impersonate any agent.
   - **Recommend:**
     - "The relay derives host_id from the enrollment credential and rejects a mismatched `host_id`. `name` is display-only and is shown as relay-asserted."
     - "Agents must not use `client_subject` for authorization and must label it 'relay-asserted' in any UI."
     - Enrollment exchanges a one-time token for an agent-generated keypair. The tunnel authenticates by signature or mTLS.

10. **Medium: the 443/TCP demux rule ("no HTTP ALPN → TURN") misroutes legitimate HTTP clients.** Browsers' TURN/TLS sends no ALPN, but many WebSocket/HTTP libraries and proxies also omit ALPN. Those connections land on TURN, including the agent's WSS tunnel fallback if its library omits ALPN.
    - **Recommend:** "After TLS termination, classify on ALPN `stun.turn` (RFC 7443) → TURN; on `h2`/`http/1.1` → HTTP. With no ALPN, peek at the first decrypted bytes: a STUN header (top two bits 00, magic cookie `0x2112A442` at offset 4) → TURN, otherwise HTTP."
    - Also specify the 443/UDP demux: ALPN `h3` → WT, and the tunnel's ALPN → tunnel.
    - Fix "5348/5349" in §13; the standard ports are 3478 and 5349.

11. **Medium: racing and fallback semantics are ambiguous.**
    - **Selection:** "top two" is hard-coded while `race_group` also exists. Unclear cases:
      - `wt-direct` is missing;
      - the client lacks WT;
      - `race_group` disagrees with priority.
    - **Budgets:** "relays may tune them in the candidate plan", but there's no field for it.
    - **Failure classes:** an e2e auth failure (revoked device, wrong key) currently cascades through WebRTC and both WS paths, burning agent rate-limit slots and hiding the real error.
    - **Recommend:**
      - "`race_group` is authoritative and contains the first two candidates, in priority order, that the client supports."
      - Add a `budgets_ms` field.
      - "Failures are classified as `transport`, `e2e-auth` or `forbidden`. Only `transport` advances to the next candidate. `e2e-auth` is terminal for the intent."
      - "A candidate *connects* when `server-auth` is verified."

12. **Medium: the WebRTC section is under-specified and video won't survive the unreliable channel.**
    - **Message size:** the 1 MiB maximum exceeds common SCTP `max-message-size` (256 KiB in Chromium; 64 KiB is the safe interop size).
    - **Loss:** on a `maxRetransmits:0` channel, one lost fragment of a large keyframe loses the whole frame, and nothing exists to request a keyframe (the agent has no such handler).
    - **Signaling:** `rtc-ice` lacks `sdpMid`/`sdpMLineIndex`/`usernameFragment` and end-of-candidates. The offerer, the timing of `rtc-transports` relative to the offer, and in-band versus negotiated channels (with ids) are all undefined, as is which channel carries the hellos.
    - **Recommend:**
      - Application-level fragmentation into chunks of 16 KiB or less, each encrypted.
      - Frame reassembly with a timeout.
      - A `keyframe-request` control message, mandatory for unreliable video.
      - Fixed rules: client is offerer; `negotiated:true` with ids 0 and 1; hellos on `control`; `rtc-transports` precedes `rtc-offer`.

13. **Medium: the WS fallback has no real backpressure and suffers head-of-line blocking.** Browser `WebSocket` exposes no receive flow control (messages queue in the event loop), and control and video share one ordered stream, so input waits behind video. The frame type is unspecified. Also, §9's "applies backpressure toward the client" is the wrong direction for agent→client video.
    - **Recommend:**
      - Binary frames only.
      - Credit-based video flow control in control JSON: the client grants N frames or bytes, and the agent drops non-key frames when it runs out of credit.
      - Optionally a separate WS connection for control.
      - Change the wording to "toward the sending peer in each direction."

14. **Medium: the crypto wire details are undefined.** Missing pieces:
    - the encoding of the hello and auth messages (JSON or binary), and their framing on WT streams before keys exist;
    - the kind byte for `client-auth`/`server-auth`;
    - how a WT video uni stream identifies itself;
    - the WS/WebRTC layout of nonce and ciphertext;
    - the length of the HKDF output.

    Two further issues:
    - **Device-ID existence leak:** if the agent replies `server-hello` only for known `device_id`s, timing reveals whether an ID exists.
    - **Truncation:** the relay can FIN a stream early and it looks like a clean end of stream.
    - **Recommend:**
      - Byte-exact formats for all messages.
      - "The agent always replies `server-hello` and fails only at `client-auth`, in constant time."
      - An encrypted `end` record before every FIN; a FIN without `end` is an error.

15. **Medium: relay tokens and signaling auth have no browser-compatible carrier.** Browsers can't set headers on `WebSocket` or `WebTransport`. The token therefore ends up in the URL, where access logs capture it (contradicting "never logged"), or in a first-stream preamble the spec doesn't define.
    - **Recommend:** "The relay token is sent as a fixed preamble on the first client stream or message: `u8 len || token`. The relay strips it before splicing. URLs carry only relay_session_id."
    - Define `/v1/signal` auth as either a cookie or a first message `{"type":"auth"}`, with Origin checking.

16. **Medium: the host-list and session-start semantics contradict each other.** §5.2 lists hosts that are reachable only through a "verified direct endpoint" while the tunnel is down. But `session-start` (§7.1) requires the tunnel, WebRTC signaling requires the tunnel, and a probe from the relay says nothing about whether the client can reach the host. It's also unclear whether the agent requires a prior `session-start` before accepting direct connections. If it does, the relay gates LAN access; if it doesn't, `client_session_id` is meaningless on direct paths.
    - **Recommend:** "Hosts without a live tunnel are listed `online:false`. Agents accept direct e2e sessions without `session-start`; `session-start` is advisory and used for sibling grouping only."

17. **Medium: NAT and tunnel liveness behavior is unspecified.** Missing:
    - keepalive interval: UDP NAT bindings commonly expire in about 30 s, and quic-go's default idle timeout is 30 s;
    - how the agent detects that UDP is blackholed after the handshake, and when it re-attempts QUIC after falling back to WSS;
    - HTTPS proxy (CONNECT) support for the WSS tunnel;
    - QUIC connection-ID-aware load balancing if there is more than one relay process.

    Every tunnel flap also kills all relayed sessions, with no resumption.
    - **Recommend:** QUIC keepalive ≤ 15 s; WSS ping ≤ 25 s; dead after 3 missed keepalives; QUIC re-probe every 5 min while on WSS; agents honor `HTTPS_PROXY`. State explicitly whether TURN allocations die with the tunnel.

18. **Low-medium: the stated goal conflicts with the product order.** §1 says "direct preferred when faster". Behind NAT, though, the only direct path is WebRTC P2P, which ranks below `wt-relay`. Hosts behind NAT will therefore almost always use the relay, which costs relay bandwidth. This is faithful to the product decision, but the goal text overstates it.
    - **Recommend:** either drop that goal, or allow an optional background WebRTC P2P upgrade as a reconnect.

19. **Low: the timeout rules are internally inconsistent.** "Never drop a slow viewer" and "write deadlines" have no stated boundary between them.
    - **Recommend:** "Reset a relayed stream after 30 s with zero forward progress." Also state that agents must drop frames when their writes block, since small relay windows move the queue to the agent rather than removing it.

20. **Low: the §12 compatibility claims are false.** Per SPIKE.md:
    - the current agent has no `input` handler;
    - video is raw Annex B on uni streams, not "framed records";
    - `displays` is pushed unsolicited, which v1 must forbid (finding 4).

    The e2e wrapping changes the wire shape on every transport.
    - **Recommend:** rewrite §12 as an explicit list of changes.

21. **Low: identifiers are inconsistent.** `ws-relay` carries `transport:"wss"`. §7.2 mentions `wss-direct`/`wss-relay`, which the example doesn't use. Host-list entries say `wrtc-turn` where candidates say `wrtc`. `capabilities` and `transports` overlap.
    - **Recommend:** one registry table of transport and candidate ids, including scope and datagram support.

## Missing decisions

- Forward secrecy and rekeying policy, and whether v1 adopts Noise or another vetted handshake.
- The pairing protocol: which PAKE, which side displays and which enters the code, how identities are bound, and how the agent rate-limits pairing from relay users who are each authorized individually (a lockout DoS).
- How a deployment offboards a user, given that relay revocation never removes direct or paired access (§10).
- The complete tunnel protocol: QUIC versus WT, ALPN, stream headers, the WSS multiplexer, error-code mapping, and per-session windows.
- Which application messages, if any, use WT datagrams; their maximum size after e2e overhead; and what happens over a WSS tunnel.
- Video loss and recovery semantics per transport: reliable on WT and WS, lossy on WebRTC, with keyframe requests and frame dropping.
- The legacy ticket/plaintext migration path and the rule that disables it permanently.
- Where certificate hashes come from for `wt-direct` and `wss-direct`, and how rotation overlaps.
- Whether direct sessions require relay `session-start`, and agent behavior when the relay is unreachable (LAN-only operation).
- The racing rules: what `race_group` contains when the client lacks WT or there's no `wt-direct`; the budget field; and which failure classes advance to the next candidate.
- Client privacy: whether WebRTC exposes client host candidates to the agent, or uses `iceTransportPolicy:"relay"`.
- How the relay token and signaling credentials are carried from browsers.
- Relay scaling: one process versus several behind a QUIC load balancer, and TURN allocation lifetimes relative to the tunnel.
d) [SPEC.md:467-489](file:///home/ubuntu/repos/relay/SPEC.md)
- **"Expire immediately":** the relay cannot know immediately that a tunnel has died. It needs the liveness timeout from F7.
- **Listing rule:** "absent" vs "marked unavailable" leaves two client behaviours. A host that is reachable directly but has no tunnel is listed with `relay_paths` and WebRTC, which cannot work without the tunnel.
- **Signalling loss:** it is not defined whether losing the signalling WSS (not revocation) tears down relayed data paths.
- **Recommended text:** "A signalling disconnect starts a 30 s grace period and does not tear down data paths. A host without a tunnel is listed with `relay_paths: []` and without `wrtc`. Host-list changes use 10 s hysteresis."

**18. Low: identifiers, version negotiation and key limits are inconsistent or missing.**
- **Identifiers:** `ws`, `wss`, `wrtc`, `wrtc-turn`, `ws-relay` (with `transport: "wss"`) and `wss-direct` (L181-210, L297-308, L329-330) need one registry.
- **Error codes:** there is no `error` code registry and no correlation ID.
- **Signalling version:** the version is only in the `/v1` path.
- **Key limits:** there is no AEAD usage limit or rekey. At TLS 1.3 margins, about 390 GB per key is roughly 65 minutes at 800 Mbit/s. Fix: "force a key update or reconnect before 2^34 AES blocks per directional key."

**19. Low, product-level: networks that block UDP will always end up on WebRTC over TURN-over-TLS.**
- **What happens:** the client waits 1.5 s for WT, then up to 4 s for WebRTC, then carries SCTP inside TLS over TCP. That means two congestion controllers and head-of-line blocking.
- **Effect:** WSS-relay is effectively never reached on networks where TURN-over-TLS works.
- **Recommendation:** "Clients MAY cache a per-network verdict that UDP is blocked. They SHOULD prefetch TURN credentials and start ICE gathering during the WT race." Separately, confirm the ordering is still wanted for UDP-blocked networks.

## Missing decisions

- Which handshake is used and whether forward secrecy is required; a version negotiation list for the E2E channel.
- The agent tunnel wire format over QUIC and over TCP, stream headers and datagram demultiplexing, and keepalive and liveness timers.
- Video loss semantics per transport, record format and fragmentation, and keyframe recovery.
- How window and buffer sizes scale with round-trip time on the agent leg, and the agent's rate-control duty.
- Where certificate hashes for direct WT come from, and which client origins agents allow.
- The selection signal and sibling timeouts; what "top two" means when a candidate is absent; whether slow racers are kept.
- How relay tokens are presented, and token scope per candidate.
- TURN peer restrictions, credential TTL and scope, and how agents get TURN credentials.
- Whether relay account revocation should end direct-path access (today it never does, §10). This is a real gap for enterprise offboarding.
- Whether unpaired but authorized users can see `direct_endpoints` (host IPs and names are exposed now).
- Whether direct agent endpoints accept pairing from the internet without going through the relay.
- A multi-instance relay (one deployment behind a load balancer): routing QUIC by connection ID, and cross-instance routing to the instance holding the agent's tunnel.
- Behaviour when a host has two live tunnels, and who owns a `host_id`.
- IP privacy policy for WebRTC host and reflexive candidates.
- A per-network cached fallback policy on UDP-blocked networks.
