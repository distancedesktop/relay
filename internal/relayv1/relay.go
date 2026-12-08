package relayv1

import (
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrHostUnavailable = errors.New("host-unavailable")
	ErrExpired         = errors.New("expired")
	ErrBadRequest      = errors.New("bad-request")
)

type controlSink interface {
	Send(v any) error
	Close() error
}

type agentConn struct {
	hostID          string
	name            string
	agentVersion    string
	transports      []string
	directEndpoints []DirectEndpoint
	tunnelID        string
	generation      uint64
	sink            controlSink
	registeredAt    time.Time
	lastSeen        atomic.Int64
}

func (a *agentConn) touch() { a.lastSeen.Store(time.Now().UnixNano()) }

type Relay struct {
	cfg  Config
	logf func(string, ...any)

	mu               sync.Mutex
	agents           map[string]*agentConn
	nextGeneration   uint64
	sessions         map[string]*relaySession
	clientTokens     map[string]*candidateToken
	agentTokens      map[string]*candidateToken
	pairRequests     map[string]*pairRequestState
	signalingClients map[*signalingClient]struct{}
	turnCredentials  map[string]*turnCredential
	turnTracker      *turnAllocationTracker

	closed    chan struct{}
	closeOnce sync.Once
}

func NewRelay(cfg Config) (*Relay, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	r := &Relay{
		cfg:              cfg,
		logf:             func(format string, args ...any) { log.Printf("relayv1: "+format, args...) },
		agents:           make(map[string]*agentConn),
		sessions:         make(map[string]*relaySession),
		clientTokens:     make(map[string]*candidateToken),
		agentTokens:      make(map[string]*candidateToken),
		pairRequests:     make(map[string]*pairRequestState),
		signalingClients: make(map[*signalingClient]struct{}),
		turnCredentials:  make(map[string]*turnCredential),
		turnTracker:      newTurnAllocationTracker(),
		closed:           make(chan struct{}),
	}
	go r.expiryLoop()
	return r, nil
}

func (r *Relay) Config() Config { return r.cfg }

func (r *Relay) Close() {
	r.closeOnce.Do(func() {
		close(r.closed)
		r.mu.Lock()
		agents := make([]*agentConn, 0, len(r.agents))
		for _, a := range r.agents {
			agents = append(agents, a)
		}
		sessions := make([]*relaySession, 0, len(r.sessions))
		for _, s := range r.sessions {
			sessions = append(sessions, s)
		}
		r.mu.Unlock()
		for _, a := range agents {
			a.sink.Close()
		}
		for _, s := range sessions {
			s.closeAllLegs()
		}
	})
}

func (r *Relay) authenticateClient(token string) (string, bool) {
	subject, ok := r.cfg.ClientTokens[token]
	return subject, ok
}

func (r *Relay) authenticateEnrollment(token, hostID string) bool {
	bound, ok := r.cfg.EnrollmentTokens[token]
	return ok && bound == hostID
}

func copyStrings(xs []string) []string {
	out := make([]string, len(xs))
	copy(out, xs)
	return out
}

func copyEndpoints(xs []DirectEndpoint) []DirectEndpoint {
	out := make([]DirectEndpoint, len(xs))
	copy(out, xs)
	return out
}

func validHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validateDirectEndpoint(ep DirectEndpoint) error {
	if ep.Scope != "public" && ep.Scope != "lan" {
		return fmt.Errorf("invalid endpoint scope %q", ep.Scope)
	}
	u, err := url.Parse(ep.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid endpoint URL")
	}
	switch ep.Transport {
	case "wt":
		if u.Scheme != "https" {
			return fmt.Errorf("wt endpoint must use https")
		}
	case "ws":
		if u.Scheme != "ws" {
			return fmt.Errorf("ws endpoint must use ws")
		}
	case "wss":
		if u.Scheme != "wss" {
			return fmt.Errorf("wss endpoint must use wss")
		}
	default:
		return fmt.Errorf("invalid endpoint transport %q", ep.Transport)
	}
	if ep.CertSHA256 != "" && !validHex64(ep.CertSHA256) {
		return fmt.Errorf("cert_sha256 must be lowercase hex SHA-256")
	}
	if ep.NextCertSHA256 != "" && !validHex64(ep.NextCertSHA256) {
		return fmt.Errorf("next_cert_sha256 must be lowercase hex SHA-256")
	}
	return nil
}

func validateAgentRegistration(reg *AgentRegister) error {
	for _, tr := range reg.Transports {
		if tr != "wt" && tr != "wrtc" && tr != "ws" && tr != "wss" {
			return fmt.Errorf("unknown transport %q", tr)
		}
	}
	for _, ep := range reg.DirectEndpoints {
		if err := validateDirectEndpoint(ep); err != nil {
			return err
		}
	}
	if strings.TrimSpace(reg.Name) == "" {
		reg.Name = reg.HostID
	}
	return nil
}

func (r *Relay) registerAgent(reg *AgentRegister, sink controlSink) (*agentConn, error) {
	if reg.Protocol != AgentProtocol {
		return nil, fmt.Errorf("%w: unknown agent protocol", ErrBadRequest)
	}
	if reg.HostID == "" || !r.authenticateEnrollment(reg.EnrollmentToken, reg.HostID) {
		return nil, ErrUnauthenticated
	}
	if err := validateAgentRegistration(reg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	r.mu.Lock()
	r.nextGeneration++
	gen := r.nextGeneration
	a := &agentConn{
		hostID:          reg.HostID,
		name:            reg.Name,
		agentVersion:    reg.AgentVersion,
		transports:      copyStrings(reg.Transports),
		directEndpoints: copyEndpoints(reg.DirectEndpoints),
		tunnelID:        randomID("tun_"),
		generation:      gen,
		sink:            sink,
		registeredAt:    nowUTC(),
	}
	a.touch()
	old := r.agents[reg.HostID]
	r.agents[reg.HostID] = a
	r.mu.Unlock()

	if old != nil {
		// Replacement affects new signaling only. Joined dedicated data paths are
		// independent and are deliberately left running.
		old.sink.Close()
		r.logf("host %s tunnel replaced generation=%d", reg.HostID, gen)
	} else {
		r.logf("host %s online generation=%d", reg.HostID, gen)
	}
	r.broadcastHostStatus(reg.HostID, true)
	return a, nil
}

func (r *Relay) unregisterAgent(a *agentConn) {
	r.mu.Lock()
	current := r.agents[a.hostID]
	same := current == a
	if same {
		delete(r.agents, a.hostID)
	}
	r.mu.Unlock()
	if same {
		r.logf("host %s offline generation=%d", a.hostID, a.generation)
		r.broadcastHostStatus(a.hostID, false)
	}
	a.sink.Close()
}

func (r *Relay) lookupAgent(hostID string) (*agentConn, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.agents[hostID]
	return a, ok
}

func (r *Relay) hostList() HostList {
	r.mu.Lock()
	agents := make([]*agentConn, 0, len(r.agents))
	for _, a := range r.agents {
		agents = append(agents, a)
	}
	r.mu.Unlock()
	out := HostList{Hosts: make([]Host, 0, len(agents))}
	for _, a := range agents {
		out.Hosts = append(out.Hosts, Host{
			HostID:          a.hostID,
			Name:            a.name,
			Online:          true,
			Transports:      copyStrings(a.transports),
			DirectEndpoints: copyEndpoints(a.directEndpoints),
		})
	}
	return out
}

func (r *Relay) broadcastHostStatus(hostID string, online bool) {
	msg := HostStatus{Type: "host-status", HostID: hostID, Online: online}
	r.mu.Lock()
	clients := make([]*signalingClient, 0, len(r.signalingClients))
	for c := range r.signalingClients {
		clients = append(clients, c)
	}
	r.mu.Unlock()
	for _, c := range clients {
		c.sendOrDrop(msg)
	}
}

func (r *Relay) revokeTURNCredentialsLocked(relaySessionID string) {
	for username, cred := range r.turnCredentials {
		if cred.relaySessionID == relaySessionID {
			delete(r.turnCredentials, username)
		}
	}
	// Credentials alone do not stop an already-created allocation. Close the
	// relayed UDP sockets owned by this session as well; their allocation read
	// loops then remove permissions/channels through Pion's normal cleanup.
	r.turnTracker.revokeSession(relaySessionID)
}

func (r *Relay) expiryLoop() {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-r.closed:
			return
		case <-t.C:
			r.expireOnce()
		}
	}
}

func (r *Relay) expireOnce() {
	now := nowUTC()
	var closeLegs []*dataLeg
	r.mu.Lock()
	for tok, ct := range r.clientTokens {
		if now.After(ct.expiresAt) || ct.consumed {
			delete(r.clientTokens, tok)
		}
	}
	for tok, at := range r.agentTokens {
		if now.After(at.expiresAt) || at.consumed {
			delete(r.agentTokens, tok)
		}
	}
	for username, cred := range r.turnCredentials {
		if now.After(cred.expiresAt) && !r.turnTracker.hasAnyActiveAllocation(username) {
			delete(r.turnCredentials, username)
		}
	}
	for id, s := range r.sessions {
		if now.After(s.expiresAt) && s.completedAttempt == "" {
			for _, att := range s.attempts {
				closeLegs = append(closeLegs, att.clientLeg.Load(), att.agentLeg.Load())
			}
			r.revokeTURNCredentialsLocked(id)
			delete(r.sessions, id)
		}
		for _, att := range s.attempts {
			if att.joined.Load() {
				continue
			}
			if now.After(att.expiresAt) || ((!att.clientLegEmpty() || !att.agentLegEmpty()) && now.After(att.joinDeadline)) {
				closeLegs = append(closeLegs, att.clientLeg.Load(), att.agentLeg.Load())
				att.clientLeg.Store(nil)
				att.agentLeg.Store(nil)
			}
		}
	}
	r.mu.Unlock()
	for _, leg := range closeLegs {
		if leg != nil {
			leg.close()
		}
	}
}
