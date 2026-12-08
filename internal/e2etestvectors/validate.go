package e2etestvectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

func Validate(vector *Vector) error {
	if vector == nil {
		return fmt.Errorf("nil vector")
	}
	if vector.Schema != "distance-e2e-conformance-vector/v1" {
		return fmt.Errorf("schema %q", vector.Schema)
	}
	if vector.Protocol != "distance-e2e-v1" {
		return fmt.Errorf("protocol %q", vector.Protocol)
	}
	if !strings.Contains(vector.Warning, "TEST VECTORS ONLY") {
		return fmt.Errorf("missing test-only warning")
	}

	fixed := vector.FixedInputs
	pairingSessionKey, err := decodeHexExact("fixed_inputs.pairing_session_key_hex_test_only", fixed.PairingSessionKeyHex, 32)
	if err != nil {
		return err
	}
	clientSeed, err := decodeHexExact("client ed25519 seed", fixed.ClientIdentity.Ed25519SeedHex, ed25519.SeedSize)
	if err != nil {
		return err
	}
	agentSeed, err := decodeHexExact("agent ed25519 seed", fixed.AgentIdentity.Ed25519SeedHex, ed25519.SeedSize)
	if err != nil {
		return err
	}
	_, clientIdentityPublic, err := ed25519Keypair(clientSeed)
	if err != nil {
		return err
	}
	_, agentIdentityPublic, err := ed25519Keypair(agentSeed)
	if err != nil {
		return err
	}
	if hex.EncodeToString(clientIdentityPublic) != fixed.ClientIdentity.Ed25519PublicKeyHex {
		return fmt.Errorf("client ed25519 public key does not match seed")
	}
	if hex.EncodeToString(agentIdentityPublic) != fixed.AgentIdentity.Ed25519PublicKeyHex {
		return fmt.Errorf("agent ed25519 public key does not match seed")
	}
	if deviceID(clientIdentityPublic) != fixed.ClientIdentity.DeviceID {
		return fmt.Errorf("client device_id does not match ed25519 public key")
	}
	if deviceID(agentIdentityPublic) != fixed.AgentIdentity.DeviceID {
		return fmt.Errorf("agent device_id does not match ed25519 public key")
	}

	clientNonce, err := decodeHexExact("client nonce hex", fixed.ClientNonceHex, 16)
	if err != nil {
		return err
	}
	serverNonce, err := decodeHexExact("server nonce hex", fixed.ServerNonceHex, 16)
	if err != nil {
		return err
	}
	if err := checkB64("client nonce", fixed.ClientNonceBase64URL, clientNonce); err != nil {
		return err
	}
	if err := checkB64("server nonce", fixed.ServerNonceBase64URL, serverNonce); err != nil {
		return err
	}

	clientXPrivateBytes, err := decodeHexExact("client x25519 private", fixed.ClientX25519.PrivateKeyHex, 32)
	if err != nil {
		return err
	}
	serverXPrivateBytes, err := decodeHexExact("server x25519 private", fixed.ServerX25519.PrivateKeyHex, 32)
	if err != nil {
		return err
	}
	clientXPrivate, clientXPublic, err := x25519Keypair(clientXPrivateBytes)
	if err != nil {
		return fmt.Errorf("client x25519 private: %w", err)
	}
	serverXPrivate, serverXPublic, err := x25519Keypair(serverXPrivateBytes)
	if err != nil {
		return fmt.Errorf("server x25519 private: %w", err)
	}
	if hex.EncodeToString(clientXPublic.Bytes()) != fixed.ClientX25519.PublicKeyHex {
		return fmt.Errorf("client x25519 public key does not match private key")
	}
	if hex.EncodeToString(serverXPublic.Bytes()) != fixed.ServerX25519.PublicKeyHex {
		return fmt.Errorf("server x25519 public key does not match private key")
	}
	if err := checkB64("client x25519 public", fixed.ClientX25519.PublicKeyBase64URL, clientXPublic.Bytes()); err != nil {
		return err
	}
	if err := checkB64("server x25519 public", fixed.ServerX25519.PublicKeyBase64URL, serverXPublic.Bytes()); err != nil {
		return err
	}

	expectedClientHello := []byte(fmt.Sprintf(
		`{"type":"client-hello","version":"distance-e2e-v1","device_id":"%s","host_id":"%s","client_session_id":"%s","attempt_id":"%s","client_nonce":"%s","x25519_client":"%s"}`,
		fixed.ClientIdentity.DeviceID,
		fixed.HostID,
		fixed.ClientSessionID,
		fixed.AttemptID,
		fixed.ClientNonceBase64URL,
		fixed.ClientX25519.PublicKeyBase64URL,
	))
	expectedServerHello := []byte(fmt.Sprintf(
		`{"type":"server-hello","version":"distance-e2e-v1","agent_device_id":"%s","host_id":"%s","client_session_id":"%s","attempt_id":"%s","server_nonce":"%s","x25519_server":"%s"}`,
		fixed.AgentIdentity.DeviceID,
		fixed.HostID,
		fixed.ClientSessionID,
		fixed.AttemptID,
		fixed.ServerNonceBase64URL,
		fixed.ServerX25519.PublicKeyBase64URL,
	))
	clientHello, err := validateHello("client hello", vector.Handshake.ClientHello, expectedClientHello)
	if err != nil {
		return err
	}
	serverHello, err := validateHello("server hello", vector.Handshake.ServerHello, expectedServerHello)
	if err != nil {
		return err
	}
	transcriptInputBytes := transcriptInput(clientHello, serverHello)
	if err := checkB64("transcript input", vector.Handshake.TranscriptInputBase64URL, transcriptInputBytes); err != nil {
		return err
	}
	transcriptDigest := sha256.Sum256(transcriptInputBytes)
	transcriptHash := transcriptDigest[:]
	if hex.EncodeToString(transcriptHash) != vector.Handshake.TranscriptHashHex {
		return fmt.Errorf("transcript hash mismatch")
	}
	if len(clientHello) > 4096 || len(serverHello) > 4096 {
		return fmt.Errorf("handshake payload exceeds 4 KiB")
	}

	sharedClient, err := clientXPrivate.ECDH(serverXPublic)
	if err != nil {
		return fmt.Errorf("client x25519 shared secret: %w", err)
	}
	sharedServer, err := serverXPrivate.ECDH(clientXPublic)
	if err != nil {
		return fmt.Errorf("server x25519 shared secret: %w", err)
	}
	if !bytes.Equal(sharedClient, sharedServer) {
		return fmt.Errorf("x25519 shared secrets differ")
	}
	if hex.EncodeToString(sharedClient) != vector.KeySchedule.X25519SharedSecretHex {
		return fmt.Errorf("x25519 shared secret mismatch")
	}
	ikm := append(append([]byte{}, sharedClient...), pairingSessionKey...)
	if hex.EncodeToString(ikm) != vector.KeySchedule.IKMHex {
		return fmt.Errorf("ikm mismatch")
	}
	prk, keys, err := deriveLaneKeys(transcriptHash, sharedClient, pairingSessionKey)
	if err != nil {
		return err
	}
	if hex.EncodeToString(prk) != vector.KeySchedule.PRKHex {
		return fmt.Errorf("hkdf prk mismatch")
	}
	if err := validateLaneKey("control client-to-agent", vector.KeySchedule.ControlClientToAgent, LaneControl, "client-to-agent", ControlClientToAgentInfo, keys.ControlClientToAgent); err != nil {
		return err
	}
	if err := validateLaneKey("control agent-to-client", vector.KeySchedule.ControlAgentToClient, LaneControl, "agent-to-client", ControlAgentToClientInfo, keys.ControlAgentToClient); err != nil {
		return err
	}
	if err := validateLaneKey("video agent-to-client", vector.KeySchedule.VideoAgentToClient, LaneVideo, "agent-to-client", VideoAgentToClientInfo, keys.VideoAgentToClient); err != nil {
		return err
	}

	if len(vector.NonceExamples) < 2 {
		return fmt.Errorf("not enough nonce examples")
	}
	seenLanes := map[uint32]bool{}
	for i, example := range vector.NonceExamples {
		if hex.EncodeToString(recordNonce(example.LaneID, example.Counter)) != example.NonceHex {
			return fmt.Errorf("nonce example %d nonce mismatch", i)
		}
		if hex.EncodeToString(recordAssociatedData(example.LaneID, example.Counter)) != example.AssociatedDataHex {
			return fmt.Errorf("nonce example %d associated data mismatch", i)
		}
		seenLanes[example.LaneID] = true
	}
	if !seenLanes[LaneControl] || !seenLanes[LaneVideo] {
		return fmt.Errorf("nonce examples do not cover lanes 0 and 1")
	}

	correctTranscriptHex := hex.EncodeToString(transcriptHash)
	clientAuthPayload, err := validateRecord("client auth", vector.Records.ClientAuth, keys.ControlClientToAgent, LaneControl, "client-to-agent", KindControl)
	if err != nil {
		return err
	}
	if err := validateAuthPayload("client auth", vector.Records.ClientAuth, clientAuthPayload, "client-auth", correctTranscriptHex, clientIdentityPublic, true); err != nil {
		return err
	}
	serverAuthPayload, err := validateRecord("server auth", vector.Records.ServerAuth, keys.ControlAgentToClient, LaneControl, "agent-to-client", KindControl)
	if err != nil {
		return err
	}
	if err := validateAuthPayload("server auth", vector.Records.ServerAuth, serverAuthPayload, "server-auth", correctTranscriptHex, agentIdentityPublic, false); err != nil {
		return err
	}

	if err := validateCompleteVideo(vector.Records.CompleteVideo, keys.VideoAgentToClient); err != nil {
		return err
	}
	if err := validateFragments(vector.WebRTCVideoFragments, keys.VideoAgentToClient); err != nil {
		return err
	}
	if err := validateWrongTranscript(vector.WrongTranscriptFailure, keys.ControlClientToAgent, correctTranscriptHex, clientIdentityPublic); err != nil {
		return err
	}

	return nil
}

func validateHello(name string, hello HelloVector, expected []byte) ([]byte, error) {
	payload, err := decodeB64Exact(name+".payload_base64url", hello.PayloadBase64URL, -1)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(payload, expected) {
		return nil, fmt.Errorf("%s exact payload bytes differ from fixed inputs", name)
	}
	if hello.PayloadUTF8 != string(payload) {
		return nil, fmt.Errorf("%s payload_utf8 is not exact payload bytes", name)
	}
	if hello.LengthBytes != uint32(len(payload)) {
		return nil, fmt.Errorf("%s length mismatch", name)
	}
	return payload, nil
}

func validateLaneKey(name string, actual LaneKeyVector, lane uint32, direction, info string, key []byte) error {
	if actual.LaneID != lane || actual.Direction != direction || actual.Info != info {
		return fmt.Errorf("%s metadata mismatch", name)
	}
	if actual.KeyHex != hex.EncodeToString(key) {
		return fmt.Errorf("%s key mismatch", name)
	}
	return nil
}

func validateRecord(name string, record RecordVector, key []byte, lane uint32, direction string, kind byte) ([]byte, error) {
	if record.LaneID != lane || record.Direction != direction || record.Kind != kind {
		return nil, fmt.Errorf("%s record metadata mismatch", name)
	}
	payload, err := decodeB64Exact(name+".payload_base64url", record.PayloadBase64URL, -1)
	if err != nil {
		return nil, err
	}
	plaintext, err := decodeB64Exact(name+".plaintext_base64url", record.PlaintextBase64URL, -1)
	if err != nil {
		return nil, err
	}
	if len(plaintext) == 0 || plaintext[0] != kind || !bytes.Equal(plaintext[1:], payload) {
		return nil, fmt.Errorf("%s plaintext is not kind byte || payload", name)
	}
	if record.PayloadUTF8 != "" && record.PayloadUTF8 != string(payload) {
		return nil, fmt.Errorf("%s payload_utf8 is not exact payload bytes", name)
	}
	if record.NonceHex != hex.EncodeToString(recordNonce(record.LaneID, record.Counter)) {
		return nil, fmt.Errorf("%s nonce mismatch", name)
	}
	associatedData := recordAssociatedData(record.LaneID, record.Counter)
	if record.AssociatedDataHex != hex.EncodeToString(associatedData) {
		return nil, fmt.Errorf("%s associated data mismatch", name)
	}
	ciphertext, err := decodeB64Exact(name+".ciphertext_base64url", record.CiphertextBase64URL, -1)
	if err != nil {
		return nil, err
	}
	envelope, err := decodeB64Exact(name+".envelope_base64url", record.EnvelopeBase64URL, -1)
	if err != nil {
		return nil, err
	}
	if len(envelope) < 12+16 {
		return nil, fmt.Errorf("%s envelope too short", name)
	}
	if !bytes.Equal(envelope[:12], recordNonce(record.LaneID, record.Counter)) || !bytes.Equal(envelope[12:], ciphertext) {
		return nil, fmt.Errorf("%s envelope is not nonce || ciphertext", name)
	}
	if record.EnvelopeLengthBytes != uint32(len(envelope)) {
		return nil, fmt.Errorf("%s envelope length mismatch", name)
	}
	opened, err := openRecord(key, envelope, associatedData)
	if err != nil {
		return nil, fmt.Errorf("%s aead open: %w", name, err)
	}
	if !bytes.Equal(opened, plaintext) {
		return nil, fmt.Errorf("%s decrypted plaintext mismatch", name)
	}
	return payload, nil
}

func validateAuthPayload(name string, record RecordVector, payload []byte, expectedType, transcriptHex string, publicKey ed25519.PublicKey, client bool) error {
	var decoded struct {
		Type           string `json:"type"`
		TranscriptHash string `json:"transcript_hash"`
		Sig            string `json:"sig"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return fmt.Errorf("%s payload json: %w", name, err)
	}
	if decoded.Type != expectedType {
		return fmt.Errorf("%s type %q", name, decoded.Type)
	}
	if decoded.TranscriptHash != transcriptHex {
		return fmt.Errorf("%s transcript hash mismatch", name)
	}
	if record.TranscriptHashHex != decoded.TranscriptHash || record.SignatureBase64URL != decoded.Sig {
		return fmt.Errorf("%s duplicate authentication metadata does not match encrypted payload", name)
	}
	hashBytes, err := hex.DecodeString(decoded.TranscriptHash)
	if err != nil || len(hashBytes) != 32 {
		return fmt.Errorf("%s transcript hash is not 32-byte lowercase hex", name)
	}
	signature, err := decodeB64Exact(name+".sig", decoded.Sig, ed25519.SignatureSize)
	if err != nil {
		return err
	}
	valid := verifyClientAuth(publicKey, hashBytes, signature)
	if !client {
		valid = verifyServerAuth(publicKey, hashBytes, signature)
	}
	if !valid {
		return fmt.Errorf("%s signature invalid", name)
	}
	return nil
}

func validateCompleteVideo(video CompleteVideoVector, key []byte) error {
	payload, err := validateRecord("complete video", video.Record, key, LaneVideo, "agent-to-client", KindCompleteVideo)
	if err != nil {
		return err
	}
	if err := checkB64("complete video record payload", video.RecordPayloadBase64URL, payload); err != nil {
		return err
	}
	accessUnit, err := decodeB64Exact("complete video access unit", video.AccessUnitPayloadBase64URL, int(video.AccessUnitLengthBytes))
	if err != nil {
		return err
	}
	if len(payload) != 13+len(accessUnit) {
		return fmt.Errorf("complete video record payload length mismatch")
	}
	if payload[0] != video.Flags || binary.BigEndian.Uint64(payload[1:9]) != video.TimestampMS || binary.BigEndian.Uint32(payload[9:13]) != video.AccessUnitLengthBytes {
		return fmt.Errorf("complete video header metadata mismatch")
	}
	if !bytes.Equal(payload[13:], accessUnit) {
		return fmt.Errorf("complete video access-unit payload mismatch")
	}
	return nil
}

func validateFragments(set FragmentSet, key []byte) error {
	if len(set.Fragments) == 0 || int(set.FragmentCount) != len(set.Fragments) {
		return fmt.Errorf("fragment count mismatch")
	}
	if len(set.LaneCountersByFragmentIndex) != len(set.Fragments) {
		return fmt.Errorf("fragment lane-counter metadata length mismatch")
	}
	if len(set.TransmissionOrder) != len(set.Fragments) || len(set.ReorderedReceiptOrder) != len(set.Fragments) {
		return fmt.Errorf("fragment ordering metadata length mismatch")
	}
	for i, fragmentIndex := range set.TransmissionOrder {
		if int(fragmentIndex) != i {
			return fmt.Errorf("transmission order is not fragment index order")
		}
	}
	seenReceipt := make(map[uint16]bool, len(set.Fragments))
	for _, fragmentIndex := range set.ReorderedReceiptOrder {
		if int(fragmentIndex) >= len(set.Fragments) || seenReceipt[fragmentIndex] {
			return fmt.Errorf("reordered receipt order is not a permutation of fragment indexes")
		}
		seenReceipt[fragmentIndex] = true
	}
	expectedAU, err := decodeB64Exact("fragmented frame access unit", set.AccessUnitPayloadBase64URL, int(set.TotalAccessUnitLengthBytes))
	if err != nil {
		return err
	}
	parts := make([][]byte, len(set.Fragments))
	for i, fragment := range set.Fragments {
		name := fmt.Sprintf("video fragment %d", i)
		payload, err := validateRecord(name, fragment.Record, key, LaneVideo, "agent-to-client", KindVideoFragment)
		if err != nil {
			return err
		}
		if err := checkB64(name+" record payload", fragment.RecordPayloadBase64URL, payload); err != nil {
			return err
		}
		if len(payload) < 21 {
			return fmt.Errorf("%s payload too short", name)
		}
		fragmentPayload, err := decodeB64Exact(name+" fragment payload", fragment.FragmentPayloadBase64URL, -1)
		if err != nil {
			return err
		}
		if len(fragmentPayload) > 1024 {
			return fmt.Errorf("%s fragment payload exceeds 1024 bytes", name)
		}
		if len(payload) != 21+len(fragmentPayload) {
			return fmt.Errorf("%s payload length mismatch", name)
		}
		if binary.BigEndian.Uint32(payload[0:4]) != fragment.FrameID ||
			binary.BigEndian.Uint16(payload[4:6]) != fragment.FragmentIndex ||
			binary.BigEndian.Uint16(payload[6:8]) != fragment.FragmentCount ||
			payload[8] != fragment.Flags ||
			binary.BigEndian.Uint64(payload[9:17]) != fragment.TimestampMS ||
			binary.BigEndian.Uint32(payload[17:21]) != fragment.TotalAccessUnitLengthBytes {
			return fmt.Errorf("%s header metadata mismatch", name)
		}
		if fragment.FrameID != set.FrameID || fragment.FragmentCount != set.FragmentCount || fragment.Flags != set.Flags || fragment.TimestampMS != set.TimestampMS || fragment.TotalAccessUnitLengthBytes != set.TotalAccessUnitLengthBytes {
			return fmt.Errorf("%s does not match frame-set metadata", name)
		}
		if int(fragment.FragmentIndex) != i {
			return fmt.Errorf("%s fragments are not indexed in vector order", name)
		}
		if fragment.Record.Counter != set.LaneCountersByFragmentIndex[i] {
			return fmt.Errorf("%s lane counter metadata mismatch", name)
		}
		if !bytes.Equal(payload[21:], fragmentPayload) {
			return fmt.Errorf("%s fragment payload mismatch", name)
		}
		parts[fragment.FragmentIndex] = fragmentPayload
	}

	window := newReplayWindow(1024)
	for _, orderIndex := range set.ReorderedReceiptOrder {
		if int(orderIndex) >= len(set.Fragments) {
			return fmt.Errorf("reordered receipt order references missing fragment %d", orderIndex)
		}
		fragment := set.Fragments[orderIndex]
		envelope, err := decodeB64Exact("reordered fragment envelope", fragment.Record.EnvelopeBase64URL, -1)
		if err != nil {
			return err
		}
		if _, err := openRecord(key, envelope, recordAssociatedData(fragment.Record.LaneID, fragment.Record.Counter)); err != nil {
			return fmt.Errorf("reordered fragment aead open: %w", err)
		}
		if !window.accept(fragment.Record.Counter) {
			return fmt.Errorf("reordered fragment counter %d rejected by 1024-position replay window", fragment.Record.Counter)
		}
	}
	if len(set.ReorderedReceiptOrder) != len(set.Fragments) {
		return fmt.Errorf("reordered receipt order does not cover every fragment")
	}
	var reassembled []byte
	for i, part := range parts {
		if len(part) == 0 {
			return fmt.Errorf("missing fragment part %d", i)
		}
		reassembled = append(reassembled, part...)
	}
	if !bytes.Equal(reassembled, expectedAU) {
		return fmt.Errorf("reassembled access unit mismatch")
	}
	return nil
}

func validateWrongTranscript(failure WrongTranscriptFailure, key []byte, correctTranscriptHex string, publicKey ed25519.PublicKey) error {
	if failure.CorrectTranscriptHashHex != correctTranscriptHex {
		return fmt.Errorf("wrong-transcript vector correct hash mismatch")
	}
	if failure.WrongTranscriptHashHex == correctTranscriptHex || failure.WrongTranscriptHashHex != failure.SignedTranscriptHashHex {
		return fmt.Errorf("wrong-transcript hash metadata inconsistent")
	}
	payload, err := validateRecord("wrong transcript client auth", failure.Record, key, LaneControl, "client-to-agent", KindControl)
	if err != nil {
		return err
	}
	var decoded struct {
		Type           string `json:"type"`
		TranscriptHash string `json:"transcript_hash"`
		Sig            string `json:"sig"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return fmt.Errorf("wrong transcript payload json: %w", err)
	}
	if decoded.Type != "client-auth" || decoded.TranscriptHash != failure.WrongTranscriptHashHex {
		return fmt.Errorf("wrong transcript payload does not carry wrong hash")
	}
	if failure.Record.TranscriptHashHex != decoded.TranscriptHash || failure.Record.SignatureBase64URL != decoded.Sig {
		return fmt.Errorf("wrong transcript duplicate authentication metadata does not match encrypted payload")
	}
	wrongHash, err := decodeHexExact("wrong transcript hash", failure.WrongTranscriptHashHex, 32)
	if err != nil {
		return err
	}
	correctHash, err := decodeHexExact("correct transcript hash", correctTranscriptHex, 32)
	if err != nil {
		return err
	}
	signature, err := decodeB64Exact("wrong transcript signature", decoded.Sig, ed25519.SignatureSize)
	if err != nil {
		return err
	}
	if !verifyClientAuth(publicKey, wrongHash, signature) {
		return fmt.Errorf("wrong transcript signature is not valid for wrong hash")
	}
	if verifyClientAuth(publicKey, correctHash, signature) {
		return fmt.Errorf("wrong transcript signature unexpectedly valid for correct hash")
	}
	if !strings.HasPrefix(failure.ExpectedResult, "reject:") {
		return fmt.Errorf("wrong transcript expected result does not require rejection")
	}
	return nil
}

type replayWindow struct {
	size        uint64
	highest     uint64
	bitmap      []uint64
	initialized bool
}

func newReplayWindow(size uint64) *replayWindow {
	words := (size + 63) / 64
	return &replayWindow{size: size, bitmap: make([]uint64, words)}
}

func (window *replayWindow) accept(counter uint64) bool {
	if !window.initialized {
		window.initialized = true
		window.highest = counter
		window.setBit(0)
		return true
	}
	if counter > window.highest {
		shift := counter - window.highest
		window.shift(shift)
		window.highest = counter
		window.setBit(0)
		return true
	}
	behind := window.highest - counter
	if behind >= window.size || window.bit(behind) {
		return false
	}
	window.setBit(behind)
	return true
}

func (window *replayWindow) bit(offset uint64) bool {
	return window.bitmap[offset/64]&(uint64(1)<<(offset%64)) != 0
}

func (window *replayWindow) setBit(offset uint64) {
	window.bitmap[offset/64] |= uint64(1) << (offset % 64)
}

func (window *replayWindow) shift(shift uint64) {
	old := append([]uint64(nil), window.bitmap...)
	for i := range window.bitmap {
		window.bitmap[i] = 0
	}
	if shift >= window.size {
		return
	}
	for source := uint64(0); source < window.size; source++ {
		if old[source/64]&(uint64(1)<<(source%64)) == 0 {
			continue
		}
		target := source + shift
		if target < window.size {
			window.setBit(target)
		}
	}
}

func decodeHexExact(name, encoded string, expectedLength int) ([]byte, error) {
	decoded, err := hex.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid hex: %w", name, err)
	}
	if hex.EncodeToString(decoded) != encoded {
		return nil, fmt.Errorf("%s: hex is not lowercase canonical encoding", name)
	}
	if expectedLength >= 0 && len(decoded) != expectedLength {
		return nil, fmt.Errorf("%s: decoded length %d, want %d", name, len(decoded), expectedLength)
	}
	return decoded, nil
}

func decodeB64Exact(name, encoded string, expectedLength int) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid unpadded base64url: %w", name, err)
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return nil, fmt.Errorf("%s: base64url is not canonical unpadded encoding", name)
	}
	if expectedLength >= 0 && len(decoded) != expectedLength {
		return nil, fmt.Errorf("%s: decoded length %d, want %d", name, len(decoded), expectedLength)
	}
	return decoded, nil
}

func checkB64(name, encoded string, expected []byte) error {
	decoded, err := decodeB64Exact(name, encoded, len(expected))
	if err != nil {
		return err
	}
	if !bytes.Equal(decoded, expected) {
		return fmt.Errorf("%s: base64url bytes mismatch", name)
	}
	return nil
}
