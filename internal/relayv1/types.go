package relayv1

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

const (
	AgentProtocol           = "distance-relay-agent-v1"
	DefaultHeartbeatMillis  = 15000
	MaxSignalingMessageSize = 64 * 1024
	MaxPairingBodySize      = 16 * 1024
	PairingTimeout          = 10 * time.Second
	PreludeTimeout          = 2 * time.Second
	DataJoinTimeout         = 30 * time.Second
	RelayTokenTTL           = 60 * time.Second
	HandshakeMaxSize        = 4 * 1024
	DefaultChunkSize        = 32 * 1024
)

func randomID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return prefix + hex.EncodeToString(b[:])
}

func randomToken(prefix string) string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return prefix + hex.EncodeToString(b[:])
}

func nowUTC() time.Time { return time.Now().UTC() }

type DirectEndpoint struct {
	Transport      string `json:"transport"`
	URL            string `json:"url"`
	Scope          string `json:"scope"`
	CertSHA256     string `json:"cert_sha256,omitempty"`
	NextCertSHA256 string `json:"next_cert_sha256,omitempty"`
}

type AgentRegister struct {
	Type            string           `json:"type"`
	Protocol        string           `json:"protocol"`
	HostID          string           `json:"host_id"`
	EnrollmentToken string           `json:"enrollment_token"`
	Name            string           `json:"name"`
	AgentVersion    string           `json:"agent_version"`
	Transports      []string         `json:"transports"`
	DirectEndpoints []DirectEndpoint `json:"direct_endpoints"`
}

type RegisterAck struct {
	Type                string `json:"type"`
	HostID              string `json:"host_id"`
	TunnelID            string `json:"tunnel_id"`
	HeartbeatIntervalMS int    `json:"heartbeat_interval_ms"`
}

type Heartbeat struct {
	Type     string `json:"type"`
	TunnelID string `json:"tunnel_id"`
	SentAtMS int64  `json:"sent_at_ms"`
}

type HeartbeatAck struct {
	Type     string `json:"type"`
	TunnelID string `json:"tunnel_id"`
	SentAtMS int64  `json:"sent_at_ms"`
}

type Host struct {
	HostID          string           `json:"host_id"`
	Name            string           `json:"name"`
	Online          bool             `json:"online"`
	Transports      []string         `json:"transports"`
	DirectEndpoints []DirectEndpoint `json:"direct_endpoints"`
}

type HostList struct {
	Hosts []Host `json:"hosts"`
}

type ErrorMessage struct {
	Type         string `json:"type"`
	InResponseTo string `json:"in_response_to,omitempty"`
	Code         string `json:"code"`
	Message      string `json:"message"`
}

func protocolError(inResponseTo, code, message string) ErrorMessage {
	return ErrorMessage{Type: "error", InResponseTo: inResponseTo, Code: code, Message: message}
}

type AuthMessage struct {
	Type        string `json:"type"`
	AccessToken string `json:"access_token"`
}

type AuthOK struct {
	Type    string `json:"type"`
	Subject string `json:"subject"`
}

type ConnectMessage struct {
	Type             string   `json:"type"`
	HostID           string   `json:"host_id"`
	ClientSessionID  string   `json:"client_session_id"`
	Capabilities     []string `json:"capabilities"`
	BrowserHTTPSPage bool     `json:"browser_https_page"`
}

type SessionStart struct {
	Type            string `json:"type"`
	HostID          string `json:"host_id"`
	TunnelID        string `json:"tunnel_id"`
	RelaySessionID  string `json:"relay_session_id"`
	ClientSessionID string `json:"client_session_id"`
	ClientSubject   string `json:"client_subject"`
}

type ICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

type Candidate struct {
	AttemptID        string      `json:"attempt_id"`
	Path             string      `json:"path"`
	Transport        string      `json:"transport"`
	URL              string      `json:"url,omitempty"`
	Scope            string      `json:"scope,omitempty"`
	CertSHA256       string      `json:"cert_sha256,omitempty"`
	NextCertSHA256   string      `json:"next_cert_sha256,omitempty"`
	Rank             int         `json:"rank"`
	ClientRelayToken string      `json:"client_relay_token,omitempty"`
	ICEServers       []ICEServer `json:"ice_servers,omitempty"`
}

type CandidatePlan struct {
	Type            string         `json:"type"`
	RelaySessionID  string         `json:"relay_session_id"`
	ClientSessionID string         `json:"client_session_id"`
	RaceGroup       []string       `json:"race_group"`
	BudgetsMS       map[string]int `json:"budgets_ms"`
	Candidates      []Candidate    `json:"candidates"`
}

type PrepareAttempt struct {
	Type            string    `json:"type"`
	RelaySessionID  string    `json:"relay_session_id"`
	ClientSessionID string    `json:"client_session_id"`
	AttemptID       string    `json:"attempt_id"`
	DataTransport   string    `json:"data_transport"`
	AgentDataURL    string    `json:"agent_data_url"`
	AgentDataToken  string    `json:"agent_data_token"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type ConnectComplete struct {
	Type            string `json:"type"`
	RelaySessionID  string `json:"relay_session_id"`
	ClientSessionID string `json:"client_session_id"`
	AttemptID       string `json:"attempt_id"`
}

type FailureReport struct {
	Type            string `json:"type"`
	RelaySessionID  string `json:"relay_session_id"`
	ClientSessionID string `json:"client_session_id"`
	AttemptID       string `json:"attempt_id"`
	FailureClass    string `json:"failure_class"`
	Code            string `json:"code"`
}

type SessionClose struct {
	Type            string `json:"type"`
	RelaySessionID  string `json:"relay_session_id"`
	ClientSessionID string `json:"client_session_id"`
	AttemptID       string `json:"attempt_id,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

type PairingRequest struct {
	Type      string `json:"type"`
	RequestID string `json:"request_id"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	BodyB64   string `json:"body_b64"`
}

type PairingResponse struct {
	Type      string `json:"type"`
	RequestID string `json:"request_id"`
	Status    int    `json:"status"`
	BodyB64   string `json:"body_b64"`
}

type RelayAuth struct {
	Type             string `json:"type"`
	RelaySessionID   string `json:"relay_session_id"`
	AttemptID        string `json:"attempt_id"`
	ClientRelayToken string `json:"client_relay_token"`
}

type RTCTransports struct {
	Type           string      `json:"type"`
	RelaySessionID string      `json:"relay_session_id"`
	AttemptID      string      `json:"attempt_id"`
	ICEServers     []ICEServer `json:"ice_servers"`
}

type RTCOffer struct {
	Type           string `json:"type"`
	RelaySessionID string `json:"relay_session_id"`
	AttemptID      string `json:"attempt_id"`
	SDP            string `json:"sdp"`
}

type RTCAnswer struct {
	Type           string `json:"type"`
	RelaySessionID string `json:"relay_session_id"`
	AttemptID      string `json:"attempt_id"`
	SDP            string `json:"sdp"`
}

type RTICE struct {
	Type             string `json:"type"`
	RelaySessionID   string `json:"relay_session_id"`
	AttemptID        string `json:"attempt_id"`
	Candidate        string `json:"candidate"`
	SDPMid           string `json:"sdpMid,omitempty"`
	SDPMLineIndex    int    `json:"sdpMLineIndex,omitempty"`
	UsernameFragment string `json:"usernameFragment,omitempty"`
}

type HostStatus struct {
	Type   string `json:"type"`
	HostID string `json:"host_id"`
	Online bool   `json:"online"`
}

func typedMessageType(b []byte) string {
	var v struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(b, &v) != nil {
		return ""
	}
	return v.Type
}

func containsString(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
