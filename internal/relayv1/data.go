package relayv1

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/gorilla/websocket"
)

type admitResult struct {
	session   *relaySession
	attempt   *attemptState
	joinedNow bool
	err       error
}

func (r *Relay) currentGenerationMatches(hostID, tunnelID string, generation uint64) bool {
	agent, ok := r.agents[hostID]
	return ok && agent.tunnelID == tunnelID && agent.generation == generation
}

func tokenFailure(tok *candidateToken, now time.Time) error {
	if tok == nil {
		return ErrUnauthenticated
	}
	if now.After(tok.expiresAt) {
		return ErrExpired
	}
	if tok.consumed {
		return ErrUnauthenticated
	}
	return nil
}

// admitClientLeg atomically redeems a client relay token and attaches the leg.
// A token is consumed even when the accompanying session/attempt fields are
// wrong: this preserves single-use semantics and avoids a cheap token oracle.
func (r *Relay) admitClientLeg(auth *RelayAuth, leg *dataLeg) admitResult {
	if auth.Type != "relay-auth" || auth.RelaySessionID == "" || auth.AttemptID == "" || auth.ClientRelayToken == "" {
		return admitResult{err: ErrBadRequest}
	}
	now := nowUTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	tok := r.clientTokens[auth.ClientRelayToken]
	if err := tokenFailure(tok, now); err != nil {
		return admitResult{err: err}
	}
	tok.consumed = true
	delete(r.clientTokens, tok.token)
	if auth.RelaySessionID != tok.relaySessionID || auth.AttemptID != tok.attemptID {
		return admitResult{err: ErrUnauthenticated}
	}
	if leg.kind != tok.transport {
		return admitResult{err: ErrBadRequest}
	}
	if !r.currentGenerationMatches(tok.hostID, tok.tunnelID, tok.generation) {
		return admitResult{err: ErrExpired}
	}
	s := r.sessions[tok.relaySessionID]
	if s == nil || s.hostID != tok.hostID || s.tunnelID != tok.tunnelID || s.generation != tok.generation {
		return admitResult{err: ErrExpired}
	}
	att := s.attempts[tok.attemptID]
	if att == nil || att.closed.Load() || now.After(att.expiresAt) || att.clientLeg.Load() != nil {
		return admitResult{err: ErrExpired}
	}
	att.clientLeg.Store(leg)
	if att.agentLeg.Load() == nil {
		att.joinDeadline = now.Add(r.cfg.DataJoinTimeout)
		return admitResult{session: s, attempt: att}
	}
	att.joined.Store(true)
	close(att.joinCh)
	return admitResult{session: s, attempt: att, joinedNow: true}
}

func (r *Relay) inspectAgentToken(token, transport string) error {
	if token == "" {
		return ErrUnauthenticated
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tok := r.agentTokens[token]
	if err := tokenFailure(tok, nowUTC()); err != nil {
		return err
	}
	if tok.transport != transport {
		return ErrBadRequest
	}
	if !r.currentGenerationMatches(tok.hostID, tok.tunnelID, tok.generation) {
		return ErrExpired
	}
	return nil
}

func (r *Relay) admitAgentLeg(token string, leg *dataLeg) admitResult {
	if token == "" {
		return admitResult{err: ErrUnauthenticated}
	}
	now := nowUTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	tok := r.agentTokens[token]
	if err := tokenFailure(tok, now); err != nil {
		return admitResult{err: err}
	}
	tok.consumed = true
	delete(r.agentTokens, tok.token)
	if leg.kind != tok.transport {
		return admitResult{err: ErrBadRequest}
	}
	if !r.currentGenerationMatches(tok.hostID, tok.tunnelID, tok.generation) {
		return admitResult{err: ErrExpired}
	}
	s := r.sessions[tok.relaySessionID]
	if s == nil || s.hostID != tok.hostID || s.tunnelID != tok.tunnelID || s.generation != tok.generation {
		return admitResult{err: ErrExpired}
	}
	att := s.attempts[tok.attemptID]
	if att == nil || att.closed.Load() || now.After(att.expiresAt) || att.agentLeg.Load() != nil {
		return admitResult{err: ErrExpired}
	}
	att.agentLeg.Store(leg)
	if att.clientLeg.Load() == nil {
		att.joinDeadline = now.Add(r.cfg.DataJoinTimeout)
		return admitResult{session: s, attempt: att}
	}
	att.joined.Store(true)
	close(att.joinCh)
	return admitResult{session: s, attempt: att, joinedNow: true}
}

// abandonLeg removes a still-unjoined waiting leg. It returns true when the
// attempt joined concurrently, in which case ownership has already moved to the
// splice and the caller must not close the leg.
func (r *Relay) abandonLeg(res admitResult, leg *dataLeg) bool {
	if res.attempt == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	att := res.attempt
	if att.joined.Load() {
		return true
	}
	if att.clientLeg.Load() == leg {
		att.clientLeg.Store(nil)
	}
	if att.agentLeg.Load() == leg {
		att.agentLeg.Store(nil)
	}
	return false
}

// finishAdmission either starts the splice on the leg that completed the pair,
// or waits for the other leg for at most the configured 30 seconds. A true
// return means ownership of leg has passed to the splice; false means the
// caller must close it.
func (r *Relay) finishAdmission(res admitResult, leg *dataLeg) bool {
	if res.err != nil || res.attempt == nil {
		return false
	}
	if res.joinedNow {
		go r.spliceAttempt(res.session, res.attempt)
		return true
	}
	wait := time.Until(res.attempt.joinDeadline)
	if wait <= 0 {
		return r.abandonLeg(res, leg)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-res.attempt.joinCh:
		return true
	case <-timer.C:
		return r.abandonLeg(res, leg)
	case <-r.closed:
		return r.abandonLeg(res, leg)
	}
}

func (r *Relay) finishDataAttempt(s *relaySession, att *attemptState) {
	r.mu.Lock()
	att.closed.Store(true)
	att.clientLeg.Store(nil)
	att.agentLeg.Store(nil)
	if s.completedAttempt == att.id {
		r.revokeTURNCredentialsLocked(s.id)
		delete(r.sessions, s.id)
	}
	r.mu.Unlock()
}

func (r *Relay) spliceAttempt(s *relaySession, att *attemptState) {
	if att.clientLeg.Load() == nil || att.agentLeg.Load() == nil {
		return
	}
	defer r.finishDataAttempt(s, att)
	switch att.transport {
	case "wss":
		r.spliceWSS(att)
	case "wt":
		r.spliceWT(att)
	default:
		att.clientLeg.Load().close()
		att.agentLeg.Load().close()
	}
}

func readRelayAuthMessage(b []byte) (*RelayAuth, error) {
	if len(b) == 0 || len(b) > HandshakeMaxSize {
		return nil, ErrBadRequest
	}
	var auth RelayAuth
	if err := json.Unmarshal(b, &auth); err != nil {
		return nil, err
	}
	if auth.Type != "relay-auth" {
		return nil, ErrBadRequest
	}
	return &auth, nil
}

func wsDataLeg(conn *websocket.Conn, remote string) *dataLeg {
	return &dataLeg{
		kind: "wss", ws: conn, remote: remote,
		closeFn: conn.Close,
	}
}

func (r *Relay) handleClientWS(w http.ResponseWriter, req *http.Request, limiter *ipRateLimiter) {
	if limiter != nil && !limiter.allow(req.RemoteAddr) {
		writeHTTPError(w, http.StatusTooManyRequests, "rate-limited", "too many unauthenticated data connections")
		return
	}
	up := r.websocketUpgrader()
	conn, err := up.Upgrade(w, req, nil)
	if err != nil {
		return
	}
	leg := wsDataLeg(conn, req.RemoteAddr)
	_ = conn.SetReadDeadline(time.Now().Add(r.cfg.PreludeTimeout))
	mt, reader, err := conn.NextReader()
	if err != nil || mt != websocket.TextMessage {
		leg.close()
		return
	}
	// Never buffer the unauthenticated first message in full. Read at most one
	// byte past the relay-auth cap so an oversized prelude is rejected with
	// bounded memory even before readRelayAuthMessage can inspect it.
	b, err := io.ReadAll(io.LimitReader(reader, int64(HandshakeMaxSize)+1))
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		leg.close()
		return
	}
	auth, err := readRelayAuthMessage(b)
	if err != nil {
		leg.close()
		return
	}
	res := r.admitClientLeg(auth, leg)
	if !r.finishAdmission(res, leg) {
		leg.close()
	}
}

func (r *Relay) handleAgentDataWS(w http.ResponseWriter, req *http.Request, limiter *ipRateLimiter) {
	if limiter != nil && !limiter.allow(req.RemoteAddr) {
		writeHTTPError(w, http.StatusTooManyRequests, "rate-limited", "too many agent data connections")
		return
	}
	if err := r.inspectAgentToken(bearerToken(req), "wss"); err != nil {
		writeHTTPError(w, http.StatusUnauthorized, "unauthenticated", "invalid or expired agent data token")
		return
	}
	up := r.websocketUpgrader()
	conn, err := up.Upgrade(w, req, nil)
	if err != nil {
		return
	}
	leg := wsDataLeg(conn, req.RemoteAddr)
	res := r.admitAgentLeg(bearerToken(req), leg)
	if !r.finishAdmission(res, leg) {
		leg.close()
	}
}

func isDeadline(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded)
}

// copyWSMessagePath copies one ordered WebSocket message path. Message type is
// preserved exactly; the payload is streamed in at most one 32 KiB chunk at a
// time so a slow destination applies backpressure to the source read loop.
func copyWSMessagePath(dst, src *websocket.Conn, att *attemptState, cfg Config, done chan<- struct{}) {
	defer func() {
		select {
		case done <- struct{}{}:
		default:
		}
	}()
	buf := make([]byte, cfg.ChunkSize)
	for {
		mt, reader, err := src.NextReader()
		if err != nil {
			return
		}
		if mt != websocket.TextMessage && mt != websocket.BinaryMessage {
			continue
		}
		writer, err := dst.NextWriter(mt)
		if err != nil {
			return
		}
		failed := false
		for {
			n, rerr := reader.Read(buf)
			if n > 0 {
				if !att.accountBytes(n, cfg.MaxBytesPerSession, cfg.MaxSessionBytesPerSec) {
					failed = true
					break
				}
				written := 0
				for written < n {
					// Re-arm after every accepted partial write: the deadline is
					// zero-forward-progress, not a maximum lifetime for a slowly
					// progressing chunk.
					_ = dst.SetWriteDeadline(time.Now().Add(cfg.WriteStallTimeout))
					wn, werr := writer.Write(buf[written:n])
					written += wn
					if werr != nil {
						failed = true
						break
					}
					if wn == 0 {
						failed = true
						break
					}
				}
				if failed {
					break
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				failed = true
				break
			}
		}
		// Close flushes any final frame, including an empty message that never
		// entered the write loop. Re-arm the zero-forward-progress deadline here:
		// a quiet source must not leave an expired deadline behind for that flush.
		_ = dst.SetWriteDeadline(time.Now().Add(cfg.WriteStallTimeout))
		if err := writer.Close(); err != nil {
			return
		}
		if failed {
			return
		}
	}
}

func (r *Relay) spliceWSS(att *attemptState) {
	clientLeg, agentLeg := att.clientLeg.Load(), att.agentLeg.Load()
	if clientLeg == nil || agentLeg == nil {
		return
	}
	client, ok1 := clientLeg.ws.(*websocket.Conn)
	agent, ok2 := agentLeg.ws.(*websocket.Conn)
	if !ok1 || !ok2 {
		att.clientLeg.Load().close()
		att.agentLeg.Load().close()
		return
	}
	done := make(chan struct{}, 2)
	go copyWSMessagePath(agent, client, att, r.cfg, done)
	go copyWSMessagePath(client, agent, att, r.cfg, done)
	<-done
	// Relayed WSS is one ordered byte/message path. When either direction fails
	// or closes abnormally the dedicated session is torn down as a unit.
	att.clientLeg.Load().close()
	att.agentLeg.Load().close()
	att.closed.Store(true)
}
