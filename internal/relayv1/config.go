package relayv1

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Config is the complete single-process v1 relay configuration. The token maps
// are deliberately explicit: v1 deployment authentication is a private bearer
// token baseline rather than cookies or an unspecified OIDC flow.
type Config struct {
	HTTPSAddr string `json:"https_addr"`
	WTAddr    string `json:"wt_addr"`

	// TCPDemuxAddr, when non-empty, is a TLS TCP listener that routes ALPN
	// h2/http/1.1 to HTTPS/WSS and ALPN stun.turn to TURN-over-TLS. It is the
	// section 4.1 shared-443 listener. HTTPSAddr can still be enabled separately
	// for testing or for a non-shared deployment.
	TCPDemuxAddr string `json:"tcp_demux_addr"`

	TURNUDPAddr string `json:"turn_udp_addr"`
	TURNTCPAddr string `json:"turn_tcp_addr"`
	TURNTLSAddr string `json:"turn_tls_addr"`
	TURNRealm   string `json:"turn_realm"`
	TURNRelayIP string `json:"turn_relay_ip"`
	EnableTURN  bool   `json:"enable_turn"`

	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`

	// PublicHTTPSURL and PublicWSSURL are advertised in candidate plans and
	// prepare-attempt messages. PublicWTURL is the https URL used for WT.
	PublicHTTPSURL string `json:"public_https_url"`
	PublicWSSURL   string `json:"public_wss_url"`
	PublicWTURL    string `json:"public_wt_url"`
	PublicHost     string `json:"public_host"`

	// ClientTokens maps a deployment client bearer token to a stable subject.
	ClientTokens map[string]string `json:"client_tokens"`
	// EnrollmentTokens maps an agent enrollment bearer token to exactly one host_id.
	EnrollmentTokens map[string]string `json:"enrollment_tokens"`

	HeartbeatInterval     time.Duration `json:"heartbeat_interval"`
	RelayTokenTTL         time.Duration `json:"relay_token_ttl"`
	DataJoinTimeout       time.Duration `json:"data_join_timeout"`
	PreludeTimeout        time.Duration `json:"prelude_timeout"`
	PairingTimeout        time.Duration `json:"pairing_timeout"`
	SignalingMaxMessage   int           `json:"signaling_max_message"`
	PairingMaxBody        int           `json:"pairing_max_body"`
	MaxCandidates         int           `json:"max_candidates"`
	MaxStreamsPerSession  int           `json:"max_streams_per_session"`
	MaxBytesPerSession    uint64        `json:"max_bytes_per_session"`
	MaxSessionBytesPerSec uint64        `json:"max_session_bytes_per_sec"`
	RelaySessionTTL       time.Duration `json:"relay_session_ttl"`
	ConnectionRatePerSec  float64       `json:"connection_rate_per_sec"`
	ConnectionRateBurst   int           `json:"connection_rate_burst"`

	ChunkSize          int           `json:"chunk_size"`
	WriteStallTimeout  time.Duration `json:"write_stall_timeout"`
	QUICStreamWindow   uint64        `json:"quic_stream_window"`
	QUICConnWindow     uint64        `json:"quic_conn_window"`
	QUICMaxStreamWin   uint64        `json:"quic_max_stream_window"`
	QUICMaxConnWin     uint64        `json:"quic_max_conn_window"`
	QUICMaxIdleTimeout time.Duration `json:"quic_max_idle_timeout"`

	// InternalCIDRs are additional deployment-internal ranges denied to TURN
	// peers. Loopback, link-local, multicast, unspecified, CGNAT, private/ULA,
	// and cloud metadata ranges are always denied unless explicitly allowlisted.
	InternalCIDRs    []string `json:"internal_cidrs"`
	TURNAllowCIDRs   []string `json:"turn_allow_cidrs"`
	turnInternalNets []*net.IPNet
	turnAllowNets    []*net.IPNet
}

func DefaultConfig() Config {
	return Config{
		HTTPSAddr:             "",
		WTAddr:                ":443",
		TCPDemuxAddr:          ":443",
		TURNUDPAddr:           ":3478",
		TURNTCPAddr:           ":3478",
		TURNTLSAddr:           ":5349",
		TURNRealm:             "distance-relay-v1",
		EnableTURN:            true,
		PublicHTTPSURL:        "https://localhost",
		PublicWSSURL:          "wss://localhost",
		PublicWTURL:           "https://localhost",
		PublicHost:            "localhost",
		ClientTokens:          map[string]string{},
		EnrollmentTokens:      map[string]string{},
		HeartbeatInterval:     15 * time.Second,
		RelayTokenTTL:         60 * time.Second,
		DataJoinTimeout:       30 * time.Second,
		PreludeTimeout:        2 * time.Second,
		PairingTimeout:        10 * time.Second,
		SignalingMaxMessage:   MaxSignalingMessageSize,
		PairingMaxBody:        MaxPairingBodySize,
		MaxCandidates:         16,
		MaxStreamsPerSession:  32,
		MaxBytesPerSession:    64 << 30,
		MaxSessionBytesPerSec: 25_000_000,
		RelaySessionTTL:       60 * time.Second,
		ConnectionRatePerSec:  20,
		ConnectionRateBurst:   40,
		ChunkSize:             DefaultChunkSize,
		WriteStallTimeout:     30 * time.Second,
		QUICStreamWindow:      64 << 10,
		QUICConnWindow:        128 << 10,
		QUICMaxStreamWin:      64 << 10,
		QUICMaxConnWin:        128 << 10,
		QUICMaxIdleTimeout:    30 * time.Second,
		InternalCIDRs:         nil,
		TURNAllowCIDRs:        nil,
	}
}

func normalizeConfigDurations(b []byte) ([]byte, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	keys := []string{
		"heartbeat_interval", "relay_token_ttl", "data_join_timeout", "prelude_timeout",
		"pairing_timeout", "relay_session_ttl", "write_stall_timeout", "quic_max_idle_timeout",
	}
	for _, key := range keys {
		v, ok := raw[key]
		if !ok {
			continue
		}
		var text string
		if err := json.Unmarshal(v, &text); err != nil {
			continue // numeric nanoseconds are accepted too
		}
		d, err := time.ParseDuration(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		encoded, _ := json.Marshal(int64(d))
		raw[key] = encoded
	}
	return json.Marshal(raw)
}

func LoadConfigFile(path string) (Config, error) {
	cfg := DefaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if b, err = normalizeConfigDurations(b); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	// JSON null is equivalent to omission for these mergeable maps. Keeping
	// them non-nil lets command-line token flags complete the file safely.
	if cfg.ClientTokens == nil {
		cfg.ClientTokens = map[string]string{}
	}
	if cfg.EnrollmentTokens == nil {
		cfg.EnrollmentTokens = map[string]string{}
	}
	// Validation is deliberately left to the caller. The command line merges
	// token flags after loading JSON, so validating here would reject an
	// otherwise valid split configuration before those flags can complete it.
	return cfg, nil
}

func (c *Config) Validate() error {
	if c.HeartbeatInterval <= 0 || c.HeartbeatInterval > 15*time.Second {
		return errors.New("heartbeat_interval must be positive and at most 15s")
	}
	if c.RelayTokenTTL <= 0 || c.RelayTokenTTL > 60*time.Second {
		return errors.New("relay_token_ttl must be positive and at most 60s")
	}
	if c.DataJoinTimeout <= 0 || c.DataJoinTimeout > 30*time.Second {
		return errors.New("data_join_timeout must be positive and at most 30s")
	}
	if c.PreludeTimeout <= 0 || c.PreludeTimeout > 2*time.Second {
		return errors.New("prelude_timeout must be positive and at most 2s")
	}
	if c.PairingTimeout <= 0 || c.PairingTimeout > 10*time.Second {
		return errors.New("pairing_timeout must be positive and at most 10s")
	}
	if c.SignalingMaxMessage <= 0 || c.SignalingMaxMessage > MaxSignalingMessageSize {
		return errors.New("signaling_max_message must be positive and at most 64KiB")
	}
	if c.PairingMaxBody <= 0 || c.PairingMaxBody > MaxPairingBodySize {
		return errors.New("pairing_max_body must be positive and at most 16KiB")
	}
	if c.ChunkSize <= 0 || c.ChunkSize > DefaultChunkSize {
		return errors.New("chunk_size must be positive and at most 32KiB")
	}
	if c.MaxCandidates <= 0 {
		return errors.New("max_candidates must be positive")
	}
	if c.MaxStreamsPerSession <= 0 {
		return errors.New("max_streams_per_session must be positive")
	}
	if c.WriteStallTimeout <= 0 {
		return errors.New("write_stall_timeout must be positive")
	}
	if c.EnableTURN && c.TURNRelayIP != "" {
		addr, err := netip.ParseAddr(c.TURNRelayIP)
		if err != nil || !addr.Is4() {
			return errors.New("turn_relay_ip must be empty or a valid IPv4 address")
		}
	}
	if len(c.ClientTokens) == 0 {
		return errors.New("at least one client token is required")
	}
	if len(c.EnrollmentTokens) == 0 {
		return errors.New("at least one enrollment token is required")
	}
	for tok, subj := range c.ClientTokens {
		if strings.TrimSpace(tok) == "" || strings.TrimSpace(subj) == "" {
			return errors.New("client_tokens must map non-empty tokens to non-empty subjects")
		}
	}
	for tok, host := range c.EnrollmentTokens {
		if strings.TrimSpace(tok) == "" || strings.TrimSpace(host) == "" {
			return errors.New("enrollment_tokens must map non-empty tokens to non-empty host_ids")
		}
	}
	nets, err := parseCIDRs(c.InternalCIDRs)
	if err != nil {
		return fmt.Errorf("internal_cidrs: %w", err)
	}
	c.turnInternalNets = nets
	allow, err := parseCIDRs(c.TURNAllowCIDRs)
	if err != nil {
		return fmt.Errorf("turn_allow_cidrs: %w", err)
	}
	c.turnAllowNets = allow
	return nil
}

func parseCIDRs(xs []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(xs))
	for _, x := range xs {
		_, n, err := net.ParseCIDR(strings.TrimSpace(x))
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}
