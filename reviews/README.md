# Relay spec model validation

Asher asked for validation from Gemini 4 Neon, Claude Opus 5.5, and GPT-6.2
Sol, all on High, using Devin CLI.

## Pass 1

The first pass reviewed the initial draft. All three models rejected it. Their
main overlapping findings were:

- the first AES-GCM counter design was unsafe across concurrent control/video
  channels;
- the handshake did not authenticate its full transcript and had no forward
  secrecy;
- the shared media tunnel lacked an implementable multiplexing protocol and
  risked cross-session head-of-line blocking;
- relay tokens had no browser-compatible carrier;
- TURN-on-443 demultiplexing, WebRTC ICE framing, and candidate racing were
  underspecified;
- direct endpoints created SSRF, certificate-pinning, and host-identity risks.

The raw outputs are in `pass1/`.

## Design decisions made in response

The spec was revised to make the implementation decisions directly instead of
leaving them as open questions:

- the persistent agent tunnel is signaling-only;
- every relayed desktop session uses its own dedicated outbound dial-back data
  connection, preserving NAT traversal without multiplexing all viewers through
  one flow-controlled tunnel;
- the end-to-end channel uses fresh X25519 ephemeral keys, the pairing session
  key, transcript binding, and Ed25519 pairing-identity signatures;
- control and video lanes use separate keys, explicit lane/counter nonces,
  replay rules, and an end-of-lane marker;
- browser relay tokens are first-message routing preludes, never URL bearer
  tokens;
- the top two actually available candidates race, rather than always the two
  WT paths;
- WebRTC uses fixed negotiated data channels, application-level video
  fragmentation, and TURN-over-TLS on 443;
- relayed WebSocket is WSS-only, while plaintext WS remains only a direct LAN
  candidate.

## Pass 2

The second pass reviewed the revised spec. Verdicts:

- Gemini 4 Neon High: approve with changes
- Claude Opus 5.5 High: approve with changes
- GPT-6.2 Sol High: approve with changes

No model rejected the revised architecture. Their blocking findings were
wire-level corrections rather than redesigns: make the WebRTC ICE ownership and
negotiated data-channel setup explicit, sign raw transcript bytes, specify
binary encodings, remove cleartext relayed WS, tighten race/failure semantics,
define heartbeat and session lifecycle behavior, and make WS frame dropping
happen before encryption with recovery at the next IDR. Those corrections were
applied to `SPEC.md` after the reviews in this directory were captured.

The raw outputs are in `pass2/`. Remaining non-blocking risks called out there
include reconnects at the AEAD usage limit, loss sensitivity of unreliable
WebRTC video, TURN hairpinning/source-address deployment details, pairing
lockout denial of service, and metadata visible on plaintext direct LAN WS.
