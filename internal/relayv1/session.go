package relayv1

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type candidateToken struct {
	token          string
	subject        string
	hostID         string
	relaySessionID string
	attemptID      string
	tunnelID       string
	generation     uint64
	transport      string
	expiresAt      time.Time
	consumed       bool
}

type dataLeg struct {
	kind    string
	closeFn func() error

	// wt and ws are deliberately opaque here; the data-plane implementations
	// type-assert them to their transport-specific connection types.
	ws      any
	wt      any
	wtFirst any
	remote  string

	closeOnce sync.Once
}

func (l *dataLeg) close() {
	if l == nil {
		return
	}
	l.closeOnce.Do(func() {
		if l.closeFn != nil {
			_ = l.closeFn()
		}
	})
}

type attemptState struct {
	id        string
	path      string
	transport string

	clientToken  string
	agentToken   string
	expiresAt    time.Time
	joinDeadline time.Time

	clientLeg atomic.Pointer[dataLeg]
	agentLeg  atomic.Pointer[dataLeg]
	joined    atomic.Bool
	closed    atomic.Bool
	joinCh    chan struct{}

	iceServers []ICEServer

	accountingMu    sync.Mutex
	bytesForwarded  uint64
	rateWindowStart time.Time
	rateWindowBytes uint64
	activeStreams   atomic.Int64
	totalStreams    atomic.Uint64
}

func (a *attemptState) clientLegEmpty() bool { return a.clientLeg.Load() == nil }
func (a *attemptState) agentLegEmpty() bool  { return a.agentLeg.Load() == nil }

func (a *attemptState) accountBytes(n int, maxTotal, maxRate uint64) bool {
	if n <= 0 {
		return true
	}
	size := uint64(n)
	a.accountingMu.Lock()
	defer a.accountingMu.Unlock()
	if maxTotal != 0 && a.bytesForwarded+size > maxTotal {
		return false
	}
	if maxRate != 0 {
		now := time.Now()
		if a.rateWindowStart.IsZero() || now.Sub(a.rateWindowStart) > time.Second {
			if size > maxRate {
				return false
			}
			a.rateWindowStart = now
			a.rateWindowBytes = size
		} else {
			if a.rateWindowBytes+size > maxRate {
				return false
			}
			a.rateWindowBytes += size
		}
	}
	a.bytesForwarded += size
	return true
}

type relaySession struct {
	id              string
	clientSessionID string
	hostID          string
	subject         string
	tunnelID        string
	generation      uint64
	createdAt       time.Time
	expiresAt       time.Time

	attempts         map[string]*attemptState
	completedAttempt string

	clientMu sync.Mutex
	client   *signalingClient
	pending  []any
}

func (s *relaySession) closeAllLegs() {
	for _, att := range s.attempts {
		att.clientLeg.Load().close()
		att.agentLeg.Load().close()
		att.closed.Store(true)
	}
}

func (s *relaySession) attachClient(c *signalingClient) {
	s.clientMu.Lock()
	s.client = c
	pending := append([]any(nil), s.pending...)
	s.pending = nil
	s.clientMu.Unlock()
	for _, v := range pending {
		c.sendOrDrop(v)
	}
}

func (s *relaySession) attachClientIfNone(c *signalingClient) bool {
	s.clientMu.Lock()
	if s.client != nil {
		s.clientMu.Unlock()
		return false
	}
	s.client = c
	pending := append([]any(nil), s.pending...)
	s.pending = nil
	s.clientMu.Unlock()
	for _, v := range pending {
		c.sendOrDrop(v)
	}
	return true
}

func (s *relaySession) detachClient(c *signalingClient) bool {
	s.clientMu.Lock()
	detached := s.client == c
	if detached {
		s.client = nil
	}
	s.clientMu.Unlock()
	return detached
}

func (s *relaySession) sendClient(v any) {
	s.clientMu.Lock()
	c := s.client
	if c == nil {
		if len(s.pending) < 64 {
			s.pending = append(s.pending, v)
		}
	}
	s.clientMu.Unlock()
	if c != nil {
		c.sendOrDrop(v)
	}
}

func canonicalBaseOrder(path string) int {
	switch path {
	case "wt-direct":
		return 1
	case "wt-relay":
		return 2
	case "wrtc":
		return 3
	case "ws-direct", "wss-direct":
		return 4
	case "wss-relay":
		return 5
	default:
		return 99
	}
}

func joinURL(base, path string) string {
	return strings.TrimRight(base, "/") + path
}

func (r *Relay) createConnectSession(msg *ConnectMessage, subject string) (*CandidatePlan, error) {
	if msg.HostID == "" || msg.ClientSessionID == "" {
		return nil, fmt.Errorf("%w: host_id and client_session_id are required", ErrBadRequest)
	}
	agent, ok := r.lookupAgent(msg.HostID)
	if !ok {
		return nil, ErrHostUnavailable
	}

	now := nowUTC()
	s := &relaySession{
		id:              randomID("rs_"),
		clientSessionID: msg.ClientSessionID,
		hostID:          msg.HostID,
		subject:         subject,
		tunnelID:        agent.tunnelID,
		generation:      agent.generation,
		createdAt:       now,
		expiresAt:       now.Add(r.cfg.RelaySessionTTL),
		attempts:        make(map[string]*attemptState),
	}

	plan, prepares, err := r.buildCandidatePlan(s, agent, msg, now)
	if err != nil {
		return nil, err
	}
	if len(plan.Candidates) == 0 {
		return nil, fmt.Errorf("%w: no compatible transport candidates", ErrBadRequest)
	}

	r.mu.Lock()
	r.sessions[s.id] = s
	for _, att := range s.attempts {
		if att.clientToken != "" {
			r.clientTokens[att.clientToken] = &candidateToken{
				token: att.clientToken, subject: subject, hostID: s.hostID,
				relaySessionID: s.id, attemptID: att.id, tunnelID: s.tunnelID,
				generation: s.generation, transport: att.transport, expiresAt: att.expiresAt,
			}
		}
		if att.agentToken != "" {
			r.agentTokens[att.agentToken] = &candidateToken{
				token: att.agentToken, subject: subject, hostID: s.hostID,
				relaySessionID: s.id, attemptID: att.id, tunnelID: s.tunnelID,
				generation: s.generation, transport: att.transport, expiresAt: att.expiresAt,
			}
		}
	}
	r.mu.Unlock()

	start := SessionStart{
		Type: "session-start", HostID: s.hostID, TunnelID: s.tunnelID,
		RelaySessionID: s.id, ClientSessionID: s.clientSessionID, ClientSubject: subject,
	}
	if err := agent.sink.Send(start); err != nil {
		r.removeSession(s.id)
		return nil, ErrHostUnavailable
	}
	for _, prep := range prepares {
		if err := agent.sink.Send(prep); err != nil {
			r.removeSession(s.id)
			return nil, ErrHostUnavailable
		}
	}
	return plan, nil
}

func (r *Relay) buildCandidatePlan(s *relaySession, agent *agentConn, msg *ConnectMessage, now time.Time) (*CandidatePlan, []PrepareAttempt, error) {
	expires := now.Add(r.cfg.RelayTokenTTL)
	candidates := make([]Candidate, 0, 8)
	prepares := make([]PrepareAttempt, 0, 4)

	addAttempt := func(c Candidate, relayed bool, dataTransport string) {
		if len(candidates) >= r.cfg.MaxCandidates {
			return
		}
		att := &attemptState{
			id: c.AttemptID, path: c.Path, transport: c.Transport,
			expiresAt: expires, joinDeadline: now.Add(r.cfg.DataJoinTimeout),
			iceServers: copyICEServers(c.ICEServers), joinCh: make(chan struct{}),
		}
		if relayed {
			att.clientToken = randomToken("crt_")
			att.agentToken = randomToken("adt_")
			c.ClientRelayToken = att.clientToken
			prepTransport := dataTransport
			dataURL := joinURL(r.cfg.PublicWTURL, "/v1/data/wt")
			if dataTransport == "wss" {
				dataURL = joinURL(r.cfg.PublicWSSURL, "/v1/data/ws")
			}
			prepares = append(prepares, PrepareAttempt{
				Type: "prepare-attempt", RelaySessionID: s.id, ClientSessionID: s.clientSessionID,
				AttemptID: c.AttemptID, DataTransport: prepTransport, AgentDataURL: dataURL,
				AgentDataToken: att.agentToken, ExpiresAt: expires,
			})
		}
		s.attempts[c.AttemptID] = att
		candidates = append(candidates, c)
	}

	if containsString(msg.Capabilities, "wt") && containsString(agent.transports, "wt") {
		for _, ep := range agent.directEndpoints {
			if ep.Transport == "wt" && ep.URL != "" {
				addAttempt(Candidate{
					AttemptID: randomID("attempt_"), Path: "wt-direct", Transport: "wt",
					URL: ep.URL, Scope: ep.Scope, CertSHA256: ep.CertSHA256, NextCertSHA256: ep.NextCertSHA256,
				}, false, "")
			}
		}
		if r.cfg.WTAddr != "" {
			addAttempt(Candidate{
				AttemptID: randomID("attempt_"), Path: "wt-relay", Transport: "wt",
				URL: joinURL(r.cfg.PublicWTURL, "/v1/client/wt"),
			}, true, "wt")
		}
	}

	if containsString(msg.Capabilities, "wrtc") && containsString(agent.transports, "wrtc") && len(candidates) < r.cfg.MaxCandidates {
		ice := r.issueICEServers(s)
		if len(ice) != 0 {
			addAttempt(Candidate{
				AttemptID: randomID("attempt_"), Path: "wrtc", Transport: "wrtc", ICEServers: ice,
			}, false, "")
		}
	}

	clientWantsWS := containsString(msg.Capabilities, "ws")
	clientWantsWSS := containsString(msg.Capabilities, "wss")
	if clientWantsWS || clientWantsWSS {
		for _, ep := range agent.directEndpoints {
			if ep.Transport != "ws" && ep.Transport != "wss" {
				continue
			}
			if ep.Transport == "ws" && (!clientWantsWS || msg.BrowserHTTPSPage) {
				continue
			}
			if ep.Transport == "wss" && !clientWantsWSS {
				continue
			}
			if !containsString(agent.transports, ep.Transport) {
				continue
			}
			path := ep.Transport + "-direct"
			addAttempt(Candidate{
				AttemptID: randomID("attempt_"), Path: path, Transport: ep.Transport,
				URL: ep.URL, Scope: ep.Scope,
			}, false, "")
		}
	}
	if clientWantsWSS && containsString(agent.transports, "wss") && (r.cfg.HTTPSAddr != "" || r.cfg.TCPDemuxAddr != "") {
		addAttempt(Candidate{
			AttemptID: randomID("attempt_"), Path: "wss-relay", Transport: "wss",
			URL: joinURL(r.cfg.PublicWSSURL, "/v1/client/ws"),
		}, true, "wss")
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return canonicalBaseOrder(candidates[i].Path) < canonicalBaseOrder(candidates[j].Path)
	})
	if len(candidates) > r.cfg.MaxCandidates {
		candidates = candidates[:r.cfg.MaxCandidates]
	}
	// Rebuild attempts if max-candidate truncation removed any entry.
	keep := make(map[string]*attemptState, len(candidates))
	for i := range candidates {
		candidates[i].Rank = i + 1
		keep[candidates[i].AttemptID] = s.attempts[candidates[i].AttemptID]
	}
	s.attempts = keep

	raceN := len(candidates)
	if raceN > 2 {
		raceN = 2
	}
	race := make([]string, 0, raceN)
	for i := 0; i < raceN; i++ {
		race = append(race, candidates[i].AttemptID)
	}
	// prepare-attempt is part of the relayed candidate contract: send exactly
	// one for each relayed candidate that survived canonical ordering and the
	// operator candidate cap, and never one for a truncated candidate.
	filteredPrepares := make([]PrepareAttempt, 0, len(prepares))
	for _, prep := range prepares {
		if _, ok := keep[prep.AttemptID]; ok {
			filteredPrepares = append(filteredPrepares, prep)
		}
	}
	return &CandidatePlan{
		Type: "candidates", RelaySessionID: s.id, ClientSessionID: s.clientSessionID,
		RaceGroup:  race,
		BudgetsMS:  map[string]int{"wt": 1500, "wrtc": 4000, "ws": 2000},
		Candidates: candidates,
	}, filteredPrepares, nil
}

func copyICEServers(in []ICEServer) []ICEServer {
	out := make([]ICEServer, len(in))
	for i := range in {
		out[i] = in[i]
		out[i].URLs = copyStrings(in[i].URLs)
	}
	return out
}

func (r *Relay) removeSession(id string) {
	r.mu.Lock()
	s := r.sessions[id]
	delete(r.sessions, id)
	if s != nil {
		r.revokeTURNCredentialsLocked(id)
		for tok := range r.clientTokens {
			if r.clientTokens[tok].relaySessionID == id {
				delete(r.clientTokens, tok)
			}
		}
		for tok := range r.agentTokens {
			if r.agentTokens[tok].relaySessionID == id {
				delete(r.agentTokens, tok)
			}
		}
	}
	r.mu.Unlock()
	if s != nil {
		s.closeAllLegs()
	}
}

func (r *Relay) findSessionForSubject(id, subject string) (*relaySession, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok || s.subject != subject {
		return nil, false
	}
	return s, true
}

func (r *Relay) completeAttempt(msg *ConnectComplete, subject string) error {
	s, ok := r.findSessionForSubject(msg.RelaySessionID, subject)
	if !ok || s.clientSessionID != msg.ClientSessionID {
		return ErrBadRequest
	}
	r.mu.Lock()
	att, ok := s.attempts[msg.AttemptID]
	if !ok {
		r.mu.Unlock()
		return ErrBadRequest
	}
	if s.completedAttempt != "" {
		r.mu.Unlock()
		if s.completedAttempt == att.id {
			return nil
		}
		return ErrBadRequest
	}
	if att.closed.Load() {
		r.mu.Unlock()
		return ErrBadRequest
	}
	s.completedAttempt = att.id
	s.expiresAt = time.Time{}
	closeLegs := make([]*dataLeg, 0, 2*(len(s.attempts)-1))
	// Unused relayed candidates are released. The winner's resources stay alive.
	for id, other := range s.attempts {
		if id == att.id {
			continue
		}
		if other.clientToken != "" {
			delete(r.clientTokens, other.clientToken)
		}
		if other.agentToken != "" {
			delete(r.agentTokens, other.agentToken)
		}
		other.closed.Store(true)
		closeLegs = append(closeLegs, other.clientLeg.Load(), other.agentLeg.Load())
		other.clientLeg.Store(nil)
		other.agentLeg.Store(nil)
	}
	if att.transport != "wrtc" {
		// A non-WebRTC winner makes the minted WebRTC credential set unused.
		r.revokeTURNCredentialsLocked(s.id)
	}
	r.mu.Unlock()
	for _, leg := range closeLegs {
		leg.close()
	}
	return nil
}

func (r *Relay) failAttempt(msg *FailureReport, subject string) error {
	s, ok := r.findSessionForSubject(msg.RelaySessionID, subject)
	if !ok || s.clientSessionID != msg.ClientSessionID {
		return ErrBadRequest
	}
	r.mu.Lock()
	att, ok := s.attempts[msg.AttemptID]
	if !ok {
		r.mu.Unlock()
		return ErrBadRequest
	}
	completedWinner := s.completedAttempt == msg.AttemptID
	if att.clientToken != "" {
		delete(r.clientTokens, att.clientToken)
	}
	if att.agentToken != "" {
		delete(r.agentTokens, att.agentToken)
	}
	att.closed.Store(true)
	clientLeg := att.clientLeg.Load()
	agentLeg := att.agentLeg.Load()
	att.clientLeg.Store(nil)
	att.agentLeg.Store(nil)
	r.mu.Unlock()
	clientLeg.close()
	agentLeg.close()
	if msg.FailureClass == "forbidden" || completedWinner {
		// forbidden is terminal for the whole connect intent. A failure of the
		// completed winner is terminal too because completion already released
		// all fallback candidates; keeping that session would only leak state.
		r.removeSession(s.id)
	}
	return nil
}

func (r *Relay) closeSession(msg *SessionClose, subject string) error {
	s, ok := r.findSessionForSubject(msg.RelaySessionID, subject)
	if !ok || s.clientSessionID != msg.ClientSessionID {
		return ErrBadRequest
	}
	r.mu.Lock()
	attempts := make([]*attemptState, 0, 1)
	if msg.AttemptID != "" {
		att, ok := s.attempts[msg.AttemptID]
		if !ok {
			r.mu.Unlock()
			return ErrBadRequest
		}
		attempts = append(attempts, att)
	} else {
		for _, att := range s.attempts {
			attempts = append(attempts, att)
		}
	}
	closeLegs := make([]*dataLeg, 0, 2*len(attempts))
	for _, att := range attempts {
		if att.clientToken != "" {
			delete(r.clientTokens, att.clientToken)
		}
		if att.agentToken != "" {
			delete(r.agentTokens, att.agentToken)
		}
		att.closed.Store(true)
		closeLegs = append(closeLegs, att.clientLeg.Load(), att.agentLeg.Load())
		att.clientLeg.Store(nil)
		att.agentLeg.Store(nil)
	}
	r.mu.Unlock()
	for _, leg := range closeLegs {
		leg.close()
	}
	if agent, ok := r.lookupAgent(s.hostID); ok && agent.generation == s.generation {
		_ = agent.sink.Send(SessionClose{
			Type: "session-close", RelaySessionID: s.id, ClientSessionID: s.clientSessionID,
			AttemptID: msg.AttemptID, Reason: msg.Reason,
		})
	}
	r.mu.Lock()
	completedAttempt := s.completedAttempt
	r.mu.Unlock()
	if msg.AttemptID == "" || msg.AttemptID == completedAttempt {
		r.removeSession(s.id)
	}
	return nil
}

func (r *Relay) lookupSessionAny(id string) (*relaySession, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	return s, ok
}

func (r *Relay) attemptForRTC(sessionID, attemptID string) (*relaySession, *attemptState, error) {
	s, ok := r.lookupSessionAny(sessionID)
	if !ok {
		return nil, nil, ErrBadRequest
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	att, ok := s.attempts[attemptID]
	if !ok {
		return nil, nil, ErrBadRequest
	}
	return s, att, nil
}
