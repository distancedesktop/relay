package e2etestvectors

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

const vectorWarning = "TEST VECTORS ONLY: all private keys, pairing secrets, nonces, identifiers, and media bytes are fixed public conformance-test values. Never use them in production."

func Build() (*Vector, error) {
	clientSeed := sequence(0x10, 32)
	agentSeed := sequence(0x40, 32)
	pairingSessionKey := sequence(0x70, 32)
	clientX25519Private := sequence(0xa0, 32)
	serverX25519Private := sequence(0xd0, 32)
	clientNonce := sequence(0x30, 16)
	serverNonce := sequence(0xe0, 16)

	clientIdentityPrivate, clientIdentityPublic, err := ed25519Keypair(clientSeed)
	if err != nil {
		return nil, err
	}
	agentIdentityPrivate, agentIdentityPublic, err := ed25519Keypair(agentSeed)
	if err != nil {
		return nil, err
	}
	clientXPrivate, clientXPublic, err := x25519Keypair(clientX25519Private)
	if err != nil {
		return nil, err
	}
	serverXPrivate, serverXPublic, err := x25519Keypair(serverX25519Private)
	if err != nil {
		return nil, err
	}

	hostID := "host_000102030405060708090a0b0c0d0e0f"
	clientSessionID := "cs_101112131415161718191a1b1c1d1e1f"
	attemptID := "attempt_202122232425262728292a2b2c2d2e2f"
	clientDeviceID := deviceID(clientIdentityPublic)
	agentDeviceID := deviceID(agentIdentityPublic)

	clientHelloPayload := fmt.Sprintf(
		`{"type":"client-hello","version":"distance-e2e-v1","device_id":"%s","host_id":"%s","client_session_id":"%s","attempt_id":"%s","client_nonce":"%s","x25519_client":"%s"}`,
		clientDeviceID,
		hostID,
		clientSessionID,
		attemptID,
		b64(clientNonce),
		b64(clientXPublic.Bytes()),
	)
	serverHelloPayload := fmt.Sprintf(
		`{"type":"server-hello","version":"distance-e2e-v1","agent_device_id":"%s","host_id":"%s","client_session_id":"%s","attempt_id":"%s","server_nonce":"%s","x25519_server":"%s"}`,
		agentDeviceID,
		hostID,
		clientSessionID,
		attemptID,
		b64(serverNonce),
		b64(serverXPublic.Bytes()),
	)
	clientHello := []byte(clientHelloPayload)
	serverHello := []byte(serverHelloPayload)
	input := transcriptInput(clientHello, serverHello)
	transcriptHashArray := sha256.Sum256(input)
	transcriptHash := transcriptHashArray[:]

	sharedClient, err := clientXPrivate.ECDH(serverXPublic)
	if err != nil {
		return nil, fmt.Errorf("client x25519: %w", err)
	}
	sharedServer, err := serverXPrivate.ECDH(clientXPublic)
	if err != nil {
		return nil, fmt.Errorf("server x25519: %w", err)
	}
	if string(sharedClient) != string(sharedServer) {
		return nil, fmt.Errorf("x25519 shared secrets differ")
	}
	prk, laneKeys, err := deriveLaneKeys(transcriptHash, sharedClient, pairingSessionKey)
	if err != nil {
		return nil, err
	}
	ikm := append(append([]byte{}, sharedClient...), pairingSessionKey...)

	clientSig := signClientAuth(clientIdentityPrivate, transcriptHash)
	clientAuthPayload := []byte(fmt.Sprintf(
		`{"type":"client-auth","transcript_hash":"%s","sig":"%s"}`,
		hex.EncodeToString(transcriptHash),
		b64(clientSig),
	))
	clientAuth, err := makeRecord(
		"first encrypted client control record in the correct-transcript fork",
		LaneControl,
		"client-to-agent",
		0,
		KindControl,
		laneKeys.ControlClientToAgent,
		clientAuthPayload,
		string(clientAuthPayload),
	)
	if err != nil {
		return nil, err
	}
	clientAuth.TranscriptHashHex = hex.EncodeToString(transcriptHash)
	clientAuth.SignatureBase64URL = b64(clientSig)

	serverSig := signServerAuth(agentIdentityPrivate, transcriptHash)
	serverAuthPayload := []byte(fmt.Sprintf(
		`{"type":"server-auth","transcript_hash":"%s","sig":"%s"}`,
		hex.EncodeToString(transcriptHash),
		b64(serverSig),
	))
	serverAuth, err := makeRecord(
		"first encrypted agent control record in the correct-transcript fork",
		LaneControl,
		"agent-to-client",
		0,
		KindControl,
		laneKeys.ControlAgentToClient,
		serverAuthPayload,
		string(serverAuthPayload),
	)
	if err != nil {
		return nil, err
	}
	serverAuth.TranscriptHashHex = hex.EncodeToString(transcriptHash)
	serverAuth.SignatureBase64URL = b64(serverSig)

	completeAU := syntheticAccessUnit(96, 0x5a)
	completePayload := completeVideoRecordPayload(1, 1234, completeAU)
	completeRecord, err := makeRecord(
		"encrypted complete video record for a reliable video lane",
		LaneVideo,
		"agent-to-client",
		0,
		KindCompleteVideo,
		laneKeys.VideoAgentToClient,
		completePayload,
		"",
	)
	if err != nil {
		return nil, err
	}

	fragmentAU := syntheticAccessUnit(700, 0xa5)
	fragmentSizes := []int{300, 300, 100}
	fragmentCounters := []uint64{0, 1, 2}
	fragments := make([]FragmentVector, 0, len(fragmentSizes))
	offset := 0
	for index, size := range fragmentSizes {
		fragmentPayload := fragmentAU[offset : offset+size]
		offset += size
		recordPayload := videoFragmentRecordPayload(
			42,
			uint16(index),
			uint16(len(fragmentSizes)),
			1,
			1234,
			uint32(len(fragmentAU)),
			fragmentPayload,
		)
		record, err := makeRecord(
			"encrypted unreliable WebRTC video fragment",
			LaneVideo,
			"agent-to-client",
			fragmentCounters[index],
			KindVideoFragment,
			laneKeys.VideoAgentToClient,
			recordPayload,
			"",
		)
		if err != nil {
			return nil, err
		}
		fragments = append(fragments, FragmentVector{
			FrameID:                    42,
			FragmentIndex:              uint16(index),
			FragmentCount:              uint16(len(fragmentSizes)),
			Flags:                      1,
			TimestampMS:                1234,
			TotalAccessUnitLengthBytes: uint32(len(fragmentAU)),
			FragmentPayloadBase64URL:   b64(fragmentPayload),
			RecordPayloadBase64URL:     b64(recordPayload),
			Record:                     record,
		})
	}

	wrongTranscriptHash := mutatedHexDigest(transcriptHash)
	wrongHashBytes, err := hex.DecodeString(wrongTranscriptHash)
	if err != nil {
		return nil, err
	}
	wrongSig := signClientAuth(clientIdentityPrivate, wrongHashBytes)
	wrongPayload := []byte(fmt.Sprintf(
		`{"type":"client-auth","transcript_hash":"%s","sig":"%s"}`,
		wrongTranscriptHash,
		b64(wrongSig),
	))
	wrongRecord, err := makeRecord(
		"alternative first encrypted client control record that must be rejected because its transcript hash is wrong",
		LaneControl,
		"client-to-agent",
		0,
		KindControl,
		laneKeys.ControlClientToAgent,
		wrongPayload,
		string(wrongPayload),
	)
	if err != nil {
		return nil, err
	}
	wrongRecord.TranscriptHashHex = wrongTranscriptHash
	wrongRecord.SignatureBase64URL = b64(wrongSig)

	vector := &Vector{
		Schema:   "distance-e2e-conformance-vector/v1",
		Protocol: "distance-e2e-v1",
		Warning:  vectorWarning,
		Encoding: Encoding{
			Hex:          "lowercase hexadecimal; fields ending in _hex, including digests, keys, nonces, and associated data",
			Base64URL:    "unpadded RFC 4648 section 5 base64url; fields ending in _base64url",
			Payloads:     "payload_base64url is the exact payload byte string after the one-byte record kind, or the exact handshake JSON byte string for hello objects; payload_utf8 is a readability duplicate of exact UTF-8 payload bytes",
			Envelopes:    "envelope_base64url is nonce(12) || AES-GCM ciphertext-and-tag; ciphertext_base64url excludes the nonce",
			Independence: "the correct-auth, complete-video, fragment-set, and wrong-transcript cases are independent forks unless counters are explicitly part of one case; never reuse these fixed keys or nonces in production",
		},
		FixedInputs: FixedInputs{
			PairingSessionKeyHex: hex.EncodeToString(pairingSessionKey),
			HostID:               hostID,
			ClientSessionID:      clientSessionID,
			AttemptID:            attemptID,
			ClientIdentity: Identity{
				DeviceID:            clientDeviceID,
				Ed25519SeedHex:      hex.EncodeToString(clientSeed),
				Ed25519PublicKeyHex: hex.EncodeToString(clientIdentityPublic),
			},
			AgentIdentity: Identity{
				DeviceID:            agentDeviceID,
				Ed25519SeedHex:      hex.EncodeToString(agentSeed),
				Ed25519PublicKeyHex: hex.EncodeToString(agentIdentityPublic),
			},
			ClientNonceHex:       hex.EncodeToString(clientNonce),
			ClientNonceBase64URL: b64(clientNonce),
			ServerNonceHex:       hex.EncodeToString(serverNonce),
			ServerNonceBase64URL: b64(serverNonce),
			ClientX25519: X25519Keypair{
				PrivateKeyHex:      hex.EncodeToString(clientX25519Private),
				PublicKeyHex:       hex.EncodeToString(clientXPublic.Bytes()),
				PublicKeyBase64URL: b64(clientXPublic.Bytes()),
			},
			ServerX25519: X25519Keypair{
				PrivateKeyHex:      hex.EncodeToString(serverX25519Private),
				PublicKeyHex:       hex.EncodeToString(serverXPublic.Bytes()),
				PublicKeyBase64URL: b64(serverXPublic.Bytes()),
			},
		},
		Handshake: Handshake{
			ClientHello:              helloVector(clientHello),
			ServerHello:              helloVector(serverHello),
			TranscriptInputBase64URL: b64(input),
			TranscriptHashHex:        hex.EncodeToString(transcriptHash),
		},
		KeySchedule: KeySchedule{
			X25519SharedSecretHex: hex.EncodeToString(sharedClient),
			IKMHex:                hex.EncodeToString(ikm),
			PRKHex:                hex.EncodeToString(prk),
			ControlClientToAgent: LaneKeyVector{
				LaneID:    LaneControl,
				Direction: "client-to-agent",
				Info:      ControlClientToAgentInfo,
				KeyHex:    hex.EncodeToString(laneKeys.ControlClientToAgent),
			},
			ControlAgentToClient: LaneKeyVector{
				LaneID:    LaneControl,
				Direction: "agent-to-client",
				Info:      ControlAgentToClientInfo,
				KeyHex:    hex.EncodeToString(laneKeys.ControlAgentToClient),
			},
			VideoAgentToClient: LaneKeyVector{
				LaneID:    LaneVideo,
				Direction: "agent-to-client",
				Info:      VideoAgentToClientInfo,
				KeyHex:    hex.EncodeToString(laneKeys.VideoAgentToClient),
			},
		},
		NonceExamples: []NonceExample{
			nonceExample(LaneControl, "client-to-agent", 0),
			nonceExample(LaneControl, "agent-to-client", 0),
			nonceExample(LaneVideo, "agent-to-client", 0),
			nonceExample(LaneVideo, "agent-to-client", 1),
		},
		Records: Records{
			ClientAuth: clientAuth,
			ServerAuth: serverAuth,
			CompleteVideo: CompleteVideoVector{
				Flags:                      1,
				TimestampMS:                1234,
				AccessUnitLengthBytes:      uint32(len(completeAU)),
				AccessUnitPayloadBase64URL: b64(completeAU),
				RecordPayloadBase64URL:     b64(completePayload),
				Record:                     completeRecord,
			},
		},
		WebRTCVideoFragments: FragmentSet{
			Description:                 "one synthetic multi-fragment frame; receipt order [1,0,2] exercises unordered delivery with lane counters [1,0,2]",
			FrameID:                     42,
			FragmentCount:               uint16(len(fragmentSizes)),
			Flags:                       1,
			TimestampMS:                 1234,
			TotalAccessUnitLengthBytes:  uint32(len(fragmentAU)),
			AccessUnitPayloadBase64URL:  b64(fragmentAU),
			LaneCountersByFragmentIndex: fragmentCounters,
			TransmissionOrder:           []uint16{0, 1, 2},
			ReorderedReceiptOrder:       []uint16{1, 0, 2},
			Fragments:                   fragments,
		},
		WrongTranscriptFailure: WrongTranscriptFailure{
			Description:              "the record decrypts with the correct transcript keys, but the enclosed client-auth transcript hash names a different transcript; receivers must reject it before accepting application traffic",
			CorrectTranscriptHashHex: hex.EncodeToString(transcriptHash),
			WrongTranscriptHashHex:   wrongTranscriptHash,
			SignedTranscriptHashHex:  wrongTranscriptHash,
			ExpectedResult:           "reject: transcript hash mismatch; the signature is valid for the wrong hash and invalid for the correct transcript hash",
			Record:                   wrongRecord,
		},
	}
	return vector, nil
}

func Marshal(vector *Vector) ([]byte, error) {
	out, err := json.MarshalIndent(vector, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func makeRecord(description string, lane uint32, direction string, counter uint64, kind byte, key, payload []byte, payloadUTF8 string) (RecordVector, error) {
	plaintext := append([]byte{kind}, payload...)
	nonce := recordNonce(lane, counter)
	associatedData := recordAssociatedData(lane, counter)
	ciphertext, envelope, err := sealRecord(key, nonce, associatedData, plaintext)
	if err != nil {
		return RecordVector{}, err
	}
	return RecordVector{
		Description:         description,
		LaneID:              lane,
		Direction:           direction,
		Counter:             counter,
		Kind:                kind,
		PayloadBase64URL:    b64(payload),
		PayloadUTF8:         payloadUTF8,
		PlaintextBase64URL:  b64(plaintext),
		NonceHex:            hex.EncodeToString(nonce),
		AssociatedDataHex:   hex.EncodeToString(associatedData),
		CiphertextBase64URL: b64(ciphertext),
		EnvelopeBase64URL:   b64(envelope),
		EnvelopeLengthBytes: uint32(len(envelope)),
	}, nil
}

func helloVector(payload []byte) HelloVector {
	return HelloVector{
		PayloadBase64URL: b64(payload),
		PayloadUTF8:      string(payload),
		LengthBytes:      uint32(len(payload)),
	}
}

func nonceExample(lane uint32, direction string, counter uint64) NonceExample {
	return NonceExample{
		LaneID:            lane,
		Direction:         direction,
		Counter:           counter,
		NonceHex:          hex.EncodeToString(recordNonce(lane, counter)),
		AssociatedDataHex: hex.EncodeToString(recordAssociatedData(lane, counter)),
	}
}

func deviceID(publicKey []byte) string {
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:16])
}

func completeVideoRecordPayload(flags byte, timestampMS uint64, accessUnit []byte) []byte {
	payload := make([]byte, 13+len(accessUnit))
	payload[0] = flags
	binary.BigEndian.PutUint64(payload[1:9], timestampMS)
	binary.BigEndian.PutUint32(payload[9:13], uint32(len(accessUnit)))
	copy(payload[13:], accessUnit)
	return payload
}

func videoFragmentRecordPayload(frameID uint32, fragmentIndex, fragmentCount uint16, flags byte, timestampMS uint64, totalAccessUnitLength uint32, fragment []byte) []byte {
	payload := make([]byte, 21+len(fragment))
	binary.BigEndian.PutUint32(payload[0:4], frameID)
	binary.BigEndian.PutUint16(payload[4:6], fragmentIndex)
	binary.BigEndian.PutUint16(payload[6:8], fragmentCount)
	payload[8] = flags
	binary.BigEndian.PutUint64(payload[9:17], timestampMS)
	binary.BigEndian.PutUint32(payload[17:21], totalAccessUnitLength)
	copy(payload[21:], fragment)
	return payload
}

func syntheticAccessUnit(length int, seed byte) []byte {
	if length < 32 {
		panic("synthetic access unit too short")
	}
	out := make([]byte, length)
	for i := range out {
		out[i] = byte((i*31 + int(seed)*17 + i>>3) & 0xff)
	}
	copy(out[0:5], []byte{0x00, 0x00, 0x00, 0x01, 0x65})
	copy(out[length/2:length/2+5], []byte{0x00, 0x00, 0x00, 0x01, 0x41})
	return out
}

func mutatedHexDigest(digest []byte) string {
	encoded := []byte(hex.EncodeToString(digest))
	if encoded[0] == '0' {
		encoded[0] = '1'
	} else {
		encoded[0] = '0'
	}
	return string(encoded)
}

func sequence(start byte, length int) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

func b64(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}
