The spec changed while I was reading it: new heartbeat, `session-close`, and HKDF text appeared. I'm re-reading the whole file from scratch.

Note: `SPEC.md` was rewritten while I was reading it. This review covers the version saved at 19:49:37 (46,035 bytes), which I re-read in full after it stopped changing. Several gaps from the earlier text are already fixed in it: the heartbeat, HKDF-SHA-256, the order of the two auth messages, splitting `e2e-auth` into terminal and per-candidate cases, `connect-complete` for every winner, recovery when selection is ambiguous, the bearer header for agent data connections, and the `session-close` and `failure-report` messages.

**Verdict: approve with changes**

All four product requirements are met in the architecture. The findings below are spec defects that would make independent implementations fail to work together or would make a path unusable. Each can be fixed with a small text change.

**Blocking findings**

1. **The signed auth input is ambiguous, so independent handshakes will always fail** (§11.3, [SPEC.md:895-916](file:///home/ubuntu/repos/relay/SPEC.md)). `transcript_hash` appears in the JSON as lowercase hex, and the signature covers `label || transcript_hash`. One implementation may sign the 32 raw bytes and another the 64-character hex string. Each side's own published test vectors would still pass, so the vectors don't catch this.
   *Fix:* "The signed message is the ASCII label followed by the 32 raw SHA-256 bytes. The `transcript_hash` JSON field is the lowercase hex of those same bytes, and the receiver must check that it equals its locally computed value."

2. **The WebRTC data-channel setup only tells the client what to do** (§10, [SPEC.md:690-694](file:///home/ubuntu/repos/relay/SPEC.md)). With `negotiated: true` there is no in-band announcement, so an agent that waits for `ondatachannel` never gets a channel. Also, unordered delivery with no retransmission is enforced by the sender, and the agent is the only video sender. As written, the agent's video channel may end up reliable, or may not exist at all.
   *Fix:* "Both client and agent create both channels with identical parameters before applying SDP. The agent's `video` channel must be `ordered: false, maxRetransmits: 0`."

3. **The WS video drop rule can kill the session or corrupt video in a way the client cannot detect** (§12.3, [SPEC.md:1005-1009](file:///home/ubuntu/repos/relay/SPEC.md)). The reliable video lane requires each record to carry exactly the next counter. If an agent encrypts a frame and then drops it at the socket, the counter gap makes the client's decryption fail fatally. Separately, dropping an individual P-frame corrupts every frame after it until the next IDR. Kind 2 records carry no frame sequence number, so the client cannot notice and request a keyframe. Low-latency desktop encoders often use very long keyframe intervals, so the corruption can persist.
   *Fix:* "Frames are dropped before a counter is assigned or encryption happens. After any drop, the agent drops all non-IDR frames until it sends an IDR, and immediately asks its encoder for one."

4. **Advertising TURN over TLS on TCP 443 is not actually required** (requirement 3; §8.3 [SPEC.md:522-526](file:///home/ubuntu/repos/relay/SPEC.md), §10). The 443 service is mandatory, but only an example mentions the `turns:` URL, and the candidate-plan example sends `"ice_servers": []` ([SPEC.md:449-454](file:///home/ubuntu/repos/relay/SPEC.md)). A relay that follows the example leaves WebRTC with no STUN or TURN at all. The spec also doesn't say whether the plan's `ice_servers` or `rtc-transports` wins if they differ.
   *Fix:* "Every offered `wrtc` candidate's `ice_servers` must include a credentialed `turns:<relay>:443?transport=tcp` entry. The plan's `ice_servers` is authoritative for the client, and `rtc-transports` to the client must be identical or omitted." Correct the example to match.

5. **When the relay may tear down healthy relayed sessions is unclear.**
   - §14 ([SPEC.md:1061-1065](file:///home/ubuntu/repos/relay/SPEC.md)) says relayed sessions close "when their dedicated data path or agent requires the tunnel", which cannot be parsed reliably.
   - §5.3 ([SPEC.md:241-244](file:///home/ubuntu/repos/relay/SPEC.md)) protects only direct sessions when a tunnel is replaced. Some relays will therefore drop every relayed viewer when the agent's five-minute re-probe moves the tunnel from WSS back to WT.
   - "30 seconds with zero forward progress" (§13) can be read as an idle timeout, which would reset a user's idle control stream.
   - `heartbeat_interval_ms` can be set to a value that conflicts with the fixed 45-second timeouts.

   *Fix:*
   - "Losing or replacing the tunnel stops new signaling only. It does not close joined relayed data paths, which close only on data-connection failure, `session-close`, or revocation."
   - "Zero forward progress means bytes are waiting for the destination and none were accepted for 30 seconds. Idle streams are never reset."
   - "`heartbeat_interval_ms` ≤ 15000, and both sides' dead timeouts equal 3× the interval."

6. **The candidate plan has three sources of race order** (requirement 4; [SPEC.md:426-461](file:///home/ubuntu/repos/relay/SPEC.md), [SPEC.md:494-499](file:///home/ubuntu/repos/relay/SPEC.md)). Array order, `rank`, and `race_group` can disagree, and the client is told to use "the first two candidates in the returned plan". Two smaller problems sit in the same area:
   - `budgets_ms` has no `wss` key, so a client looking it up by transport name finds nothing.
   - `ws-relay` (canonical item 5, [SPEC.md:488-488](file:///home/ubuntu/repos/relay/SPEC.md)) would send `client_relay_token` over cleartext `ws://`. That contradicts §15, and §4 offers no such service.

   *Fix:*
   - "`candidates` must be in canonical order. `race_group` must equal the first min(2, n) `attempt_id`s, and the client uses array order if they differ. `rank` is informational."
   - "The `budgets_ms.ws` key covers both `ws` and `wss`."
   - Remove `ws-relay`, so relayed WebSocket is `wss-relay` only.

**Non-blocking risks**

- **No rekeying.** The 2^24-record cap per key forces a reconnect visible to the user. That comes after about 1.9 hours of WebRTC video at 20 Mbit/s (1 KiB fragments), or about 4.6 hours of 1 kHz input events on the client-to-agent control lane.
- **WebRTC video has no retransmission or FEC.** A frame reassembles only if every fragment arrives, with probability (1−loss)^fragments. At 1% loss, a 300 KB IDR frame completes about 5% of the time, so on lossy paths `request-keyframe` can loop without ever recovering. Partial reliability for IDR frames, e.g. `maxPacketLifeTime`, would help.
- **TURN credential expiry.** The spec requires the TURN server to accept Refresh, CreatePermission and ChannelBind after credentials expire, and ICE restarts are forbidden. I believe common TURN servers using REST-style shared-secret credentials re-check the credential timestamp on every authenticated request, but I haven't verified that. If they do, WebRTC sessions would die at roughly credential lifetime plus allocation lifetime. Check this against the chosen TURN server.
- **The TLS-terminating demux on 443 hides client source IPs from the TURN server.** That breaks per-IP quotas, abuse controls and logs unless the real address is passed through (e.g. PROXY protocol) or the separate-IP option is used.
- **Hairpinning when both peers relay through the same TURN server.** The deny list for "internal address ranges" must not block the relay's own relayed addresses, or those connections fail.
- **The agent dials URLs the relay chooses.** `agent_data_url` and `ice_servers` are dialed outbound by the agent. Restrict them to the enrolled relay origin(s), with the same TLS validation as the tunnel, so a compromised relay can't use agents to reach their own LANs.
- **Pairing lockout.** The five-failure limit shared across all paths lets any relay user who can see the host, or the relay itself, burn a pairing window.
- **Unauthenticated host mapping for LAN-paired agents.** For agents paired directly on the LAN, the relay's `host_id`→agent mapping is unauthenticated on first use. A relay could route a client to a different agent the user has also paired. The client should record that binding and show the agent's identity from pairing rather than the relay's `name`.
