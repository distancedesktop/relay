# `distance-e2e-v1` conformance test vectors

This directory contains independent, deterministic conformance vectors for the end-to-end handshake and record layer specified in `SPEC.md` sections 11 and 12.

- `vectors.json` is the committed language-neutral vector file.
- `generate.go` regenerates `vectors.json` byte-for-byte.
- `../../internal/e2etestvectors/` contains reusable Go verification code and tests. It is test-vector support code only, not a relay implementation.

**These vectors are not production key material.** Every private key, pairing secret, nonce, identifier, and media byte string is fixed, public, and test-only. Never use any of them in a real deployment.

## Regenerating and checking

From the repository root:

```sh
go run ./testvectors/e2e -out testvectors/e2e/vectors.json
go test ./internal/e2etestvectors
```

The generator validates its output before writing it. The committed test also compares the file byte-for-byte with fresh generator output.

## Encodings

| Field suffix or kind | Encoding |
|---|---|
| `*_hex` | lowercase hexadecimal |
| `*_base64url` | unpadded RFC 4648 section 5 base64url |
| `payload_utf8` | a readability duplicate of the exact UTF-8 payload bytes |
| lengths, lane ids, kinds, counters, timestamps, frame fields | JSON numbers |

Hex is used for digests, keys, seeds, nonces, and associated data. Base64url is used for larger or exact byte strings, including handshake payload bytes, plaintexts, ciphertexts, envelopes, access units, and Ed25519 signatures inside the protocol JSON. The vector file itself carries no padded base64.

`payload_utf8` is informative. The authoritative representation is always the decoded `payload_base64url` byte string. JSON string escaping in the outer vector file is not part of the protocol payload.

## Exact handshake bytes, not canonicalization

`handshake.client_hello.payload_base64url` and `handshake.server_hello.payload_base64url` decode to the exact UTF-8 JSON payload bytes used in the transcript. There is no JSON canonicalization step in `distance-e2e-v1`.

Implementations must hash those exact bytes. Do not parse either object into a map or struct, reserialize it, reorder fields, add or remove whitespace, or otherwise canonicalize it before hashing. Field order in these exact payload bytes is significant only because the bytes as a whole are significant.

The transcript input is:

```text
u32be len(client_hello) || client_hello ||
u32be len(server_hello) || server_hello
```

`handshake.transcript_input_base64url` is that complete byte string, including both big-endian length prefixes. `handshake.transcript_hash_hex` is its SHA-256 digest in lowercase hex.

## Fixed inputs and key schedule

`fixed_inputs` contains:

- client and agent Ed25519 identity seeds and public keys (the seeds are the 32-byte RFC 8032 seed values, not expanded 64-byte private keys);
- client and agent device ids;
- the fixed test-only pairing session key;
- fixed 16-byte client and server nonces;
- fixed test-only X25519 private keys and their public keys;
- `host_id`, `client_session_id`, and `attempt_id` used verbatim in the hello payloads.

`SPEC.md` explicitly defines the client `device_id` as lowercase hex of the first 16 bytes of SHA-256 over the client long-term Ed25519 public key. These vectors use the same derivation for `agent_device_id`; the specification does not explicitly state the agent device-id derivation.

The key schedule is exactly:

```text
x25519_shared = X25519(client_private, x25519_server)
              = X25519(server_private, x25519_client)
ikm = x25519_shared || pairing_session_key
prk = HKDF-Extract(salt=transcript_hash_raw_bytes, IKM=ikm)
lane_key = HKDF-Expand(prk, info, 32)
```

HKDF is HKDF-SHA-256. `ikm` is concatenation of raw binary values, not hex or base64 text. The salt is the raw 32-byte transcript hash, not its hex encoding. The info strings are the exact ASCII strings in `key_schedule`:

- `distance-e2e-v1/control/client-to-agent`
- `distance-e2e-v1/control/agent-to-client`
- `distance-e2e-v1/video/agent-to-client`

The vector includes the X25519 shared secret, concatenated IKM, HKDF pseudorandom key, and all three lane keys so implementers can localize a mismatch.

## Nonces, associated data, and envelopes

For a lane id and counter, the 12-byte AES-GCM nonce is:

```text
u32be lane_id || u64be counter
```

The associated data is raw bytes:

```text
ASCII "distance-e2e-record-v1" || u32be lane_id || u64be counter
```

The lane and counter suffixes are binary big-endian integers. They are not decimal ASCII and not hex text. `nonce_examples` covers lanes 0 and 1 and gives the exact nonce and associated-data bytes.

AES-GCM uses a 16-byte tag. For every encrypted record:

```text
plaintext = kind_byte || payload
envelope = nonce(12) || ciphertext_and_tag
```

In each record object:

- `payload_base64url` is the payload after the kind byte;
- `plaintext_base64url` is `kind_byte || payload`;
- `ciphertext_base64url` is ciphertext plus the 16-byte tag, without the nonce;
- `envelope_base64url` is `nonce || ciphertext_and_tag`;
- `envelope_length_bytes` is the complete envelope length.

For stream-oriented channels, implementations frame this envelope as `u32be envelope_length || envelope`. For message-oriented channels, one binary message is one envelope. The vector records the envelope itself; transport framing is not additionally wrapped in the file.

## Correct authentication records

`records.client_auth` is the first encrypted client-to-agent control record. Its decrypted payload is exactly one UTF-8 JSON object of type `client-auth`.

The client Ed25519 signature input is:

```text
ASCII "distance-e2e-client-auth-v1" || transcript_hash_raw_bytes
```

`records.server_auth` is the first encrypted agent-to-client control record. The agent signature input is:

```text
ASCII "distance-e2e-server-auth-v1" || transcript_hash_raw_bytes
```

The signed transcript hash is the raw 32-byte hash. It is not the lowercase hex text carried in the JSON `transcript_hash` field. Signatures inside the JSON objects use unpadded base64url.

Each record also duplicates `transcript_hash_hex` and `signature_base64url` outside the payload so implementers can inspect them without first decrypting, but the encrypted payload remains the authoritative protocol data.

## Video records

`records.complete_video` is one encrypted kind-2 complete video record for a reliable video lane. The payload layout is:

```text
flags(1) || timestamp_ms(u64be) || access_unit_length(u32be) || access_unit
```

`webrtc_video_fragments` contains one synthetic frame split into three encrypted kind-3 WebRTC fragments. Each fragment payload layout is:

```text
frame_id(u32be) || fragment_index(u16be) || fragment_count(u16be) ||
flags(1) || timestamp_ms(u64be) || total_access_unit_length(u32be) ||
fragment_bytes
```

Every fragment is at most 1024 bytes before encryption. `lane_counters_by_fragment_index` maps vector fragment indexes 0, 1, 2 to lane counters 0, 1, 2. Transmission order is `[0,1,2]`; the test receipt order is `[1,0,2]`, so the receiver observes lane counters `[1,0,2]`. This exercises unordered receipt while remaining inside the required minimum 1024-position replay window. The vector uses conventional sliding-window behavior: after a tag verifies for counter 1, counter 0 is still acceptable because it is inside the window and has not been seen. `SPEC.md` does not spell out replay-window initialization separately from this behavior. Reassembling by fragment index, not arrival order, yields `access_unit_payload_base64url`.

The access-unit bytes are synthetic Annex-B-like test bytes for record-framing conformance. They are not intended to be a decodable H.264 bitstream.

## Wrong-transcript failure vector

`wrong_transcript_failure` is an alternative authentication fork. Its record decrypts correctly with the correct transcript keys, but the enclosed `client-auth` object names `wrong_transcript_hash_hex` rather than the correct transcript hash. The signature is valid for the wrong hash and invalid for the correct hash.

A conforming receiver must reject the record after decryption and transcript verification. It must not accept application traffic. This case isolates the authentication transcript check; it is not a suggestion that a real session should continue after transcript divergence.

## Independence of cases and nonce reuse warning

The correct-auth case, complete-video case, fragment set, and wrong-transcript failure case are independent conformance forks. In particular, the correct and wrong first client-auth alternatives both use lane 0 counter 0 because each represents the first client control record in its own fork. They must never be treated as two records in one session.

In a real implementation, reusing a nonce with the same key is fatal. These fixed test-only keys exist only so independently generated implementations can compare exact bytes. Do not copy the keys, nonces, or counters into production code.

## Suggested verification procedure

An implementation using the vectors should:

1. Decode all hex and unpadded base64url fields exactly; reject padding or non-canonical encodings when strict vector checking is desired.
2. Derive Ed25519 public keys from the fixed seeds and compare device ids.
3. Derive X25519 public keys from the fixed private keys and compare all public key encodings.
4. Decode the exact client and server hello payload bytes; compare lengths and hash the exact transcript input.
5. Compute X25519 both ways, reject an all-zero shared secret, concatenate the raw shared secret and raw pairing session key, and derive the three lane keys with HKDF-SHA-256.
6. Compare every nonce and associated-data example.
7. For each record, construct associated data from lane and counter, open `envelope` with the direction-appropriate lane key, compare the plaintext kind byte and payload, and compare the ciphertext/tag bytes when sealing.
8. Verify the transcript hash and Ed25519 signatures in `client-auth` and `server-auth` using the raw 32-byte transcript hash.
9. Parse the complete video record and all fragment headers, decrypt fragments in `reordered_receipt_order_fragment_indexes`, apply replay protection only after successful tag verification, and reassemble the expected access unit.
10. Confirm that the wrong-transcript record is rejected even though it decrypts.
