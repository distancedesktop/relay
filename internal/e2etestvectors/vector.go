package e2etestvectors

// Vector is the language-neutral JSON representation of the distance-e2e-v1
// conformance vectors. The schema intentionally carries exact byte strings;
// implementations must not reconstruct handshake JSON objects and hash the
// reconstruction when checking the vectors.
type Vector struct {
	Schema                 string                 `json:"schema"`
	Protocol               string                 `json:"protocol"`
	Warning                string                 `json:"warning"`
	Encoding               Encoding               `json:"encoding"`
	FixedInputs            FixedInputs            `json:"fixed_inputs"`
	Handshake              Handshake              `json:"handshake"`
	KeySchedule            KeySchedule            `json:"key_schedule"`
	NonceExamples          []NonceExample         `json:"nonce_examples"`
	Records                Records                `json:"records"`
	WebRTCVideoFragments   FragmentSet            `json:"webrtc_video_fragments"`
	WrongTranscriptFailure WrongTranscriptFailure `json:"wrong_transcript_failure"`
}

type Encoding struct {
	Hex          string `json:"hex"`
	Base64URL    string `json:"base64url"`
	Payloads     string `json:"payloads"`
	Envelopes    string `json:"envelopes"`
	Independence string `json:"independence"`
}

type FixedInputs struct {
	PairingSessionKeyHex string        `json:"pairing_session_key_hex_test_only"`
	HostID               string        `json:"host_id"`
	ClientSessionID      string        `json:"client_session_id"`
	AttemptID            string        `json:"attempt_id"`
	ClientIdentity       Identity      `json:"client_identity"`
	AgentIdentity        Identity      `json:"agent_identity"`
	ClientNonceHex       string        `json:"client_nonce_hex"`
	ClientNonceBase64URL string        `json:"client_nonce_base64url"`
	ServerNonceHex       string        `json:"server_nonce_hex"`
	ServerNonceBase64URL string        `json:"server_nonce_base64url"`
	ClientX25519         X25519Keypair `json:"client_x25519"`
	ServerX25519         X25519Keypair `json:"server_x25519"`
}

type Identity struct {
	DeviceID            string `json:"device_id"`
	Ed25519SeedHex      string `json:"ed25519_seed_hex_test_only"`
	Ed25519PublicKeyHex string `json:"ed25519_public_key_hex"`
}

type X25519Keypair struct {
	PrivateKeyHex      string `json:"private_key_hex_test_only"`
	PublicKeyHex       string `json:"public_key_hex"`
	PublicKeyBase64URL string `json:"public_key_base64url"`
}

type Handshake struct {
	ClientHello              HelloVector `json:"client_hello"`
	ServerHello              HelloVector `json:"server_hello"`
	TranscriptInputBase64URL string      `json:"transcript_input_base64url"`
	TranscriptHashHex        string      `json:"transcript_hash_hex"`
}

type HelloVector struct {
	PayloadBase64URL string `json:"payload_base64url"`
	PayloadUTF8      string `json:"payload_utf8"`
	LengthBytes      uint32 `json:"length_bytes"`
}

type KeySchedule struct {
	X25519SharedSecretHex string        `json:"x25519_shared_secret_hex"`
	IKMHex                string        `json:"ikm_hex"`
	PRKHex                string        `json:"hkdf_prk_hex"`
	ControlClientToAgent  LaneKeyVector `json:"control_client_to_agent"`
	ControlAgentToClient  LaneKeyVector `json:"control_agent_to_client"`
	VideoAgentToClient    LaneKeyVector `json:"video_agent_to_client"`
}

type LaneKeyVector struct {
	LaneID    uint32 `json:"lane_id"`
	Direction string `json:"direction"`
	Info      string `json:"info"`
	KeyHex    string `json:"key_hex"`
}

type NonceExample struct {
	LaneID            uint32 `json:"lane_id"`
	Direction         string `json:"direction"`
	Counter           uint64 `json:"counter"`
	NonceHex          string `json:"nonce_hex"`
	AssociatedDataHex string `json:"associated_data_hex"`
}

type Records struct {
	ClientAuth    RecordVector        `json:"client_auth"`
	ServerAuth    RecordVector        `json:"server_auth"`
	CompleteVideo CompleteVideoVector `json:"complete_video"`
}

type RecordVector struct {
	Description         string `json:"description,omitempty"`
	LaneID              uint32 `json:"lane_id"`
	Direction           string `json:"direction"`
	Counter             uint64 `json:"counter"`
	Kind                byte   `json:"kind"`
	PayloadBase64URL    string `json:"payload_base64url"`
	PayloadUTF8         string `json:"payload_utf8,omitempty"`
	PlaintextBase64URL  string `json:"plaintext_base64url"`
	NonceHex            string `json:"nonce_hex"`
	AssociatedDataHex   string `json:"associated_data_hex"`
	CiphertextBase64URL string `json:"ciphertext_base64url"`
	EnvelopeBase64URL   string `json:"envelope_base64url"`
	EnvelopeLengthBytes uint32 `json:"envelope_length_bytes"`
	TranscriptHashHex   string `json:"transcript_hash_hex,omitempty"`
	SignatureBase64URL  string `json:"signature_base64url,omitempty"`
}

type CompleteVideoVector struct {
	Flags                      byte         `json:"flags"`
	TimestampMS                uint64       `json:"timestamp_ms"`
	AccessUnitLengthBytes      uint32       `json:"access_unit_length_bytes"`
	AccessUnitPayloadBase64URL string       `json:"access_unit_payload_base64url"`
	RecordPayloadBase64URL     string       `json:"record_payload_base64url"`
	Record                     RecordVector `json:"record"`
}

type FragmentSet struct {
	Description                 string           `json:"description"`
	FrameID                     uint32           `json:"frame_id"`
	FragmentCount               uint16           `json:"fragment_count"`
	Flags                       byte             `json:"flags"`
	TimestampMS                 uint64           `json:"timestamp_ms"`
	TotalAccessUnitLengthBytes  uint32           `json:"total_access_unit_length_bytes"`
	AccessUnitPayloadBase64URL  string           `json:"access_unit_payload_base64url"`
	LaneCountersByFragmentIndex []uint64         `json:"lane_counters_by_fragment_index"`
	TransmissionOrder           []uint16         `json:"transmission_order_fragment_indexes"`
	ReorderedReceiptOrder       []uint16         `json:"reordered_receipt_order_fragment_indexes"`
	Fragments                   []FragmentVector `json:"fragments"`
}

type FragmentVector struct {
	FrameID                    uint32       `json:"frame_id"`
	FragmentIndex              uint16       `json:"fragment_index"`
	FragmentCount              uint16       `json:"fragment_count"`
	Flags                      byte         `json:"flags"`
	TimestampMS                uint64       `json:"timestamp_ms"`
	TotalAccessUnitLengthBytes uint32       `json:"total_access_unit_length_bytes"`
	FragmentPayloadBase64URL   string       `json:"fragment_payload_base64url"`
	RecordPayloadBase64URL     string       `json:"record_payload_base64url"`
	Record                     RecordVector `json:"record"`
}

type WrongTranscriptFailure struct {
	Description              string       `json:"description"`
	CorrectTranscriptHashHex string       `json:"correct_transcript_hash_hex"`
	WrongTranscriptHashHex   string       `json:"wrong_transcript_hash_hex"`
	SignedTranscriptHashHex  string       `json:"signed_transcript_hash_hex"`
	ExpectedResult           string       `json:"expected_result"`
	Record                   RecordVector `json:"record"`
}
