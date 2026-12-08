package relayv1

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type wsControlSink struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (s *wsControlSink) Send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return s.conn.WriteMessage(websocket.TextMessage, b)
}

func (s *wsControlSink) Close() error { return s.conn.Close() }

func writeWSJSON(conn *websocket.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return conn.WriteMessage(websocket.TextMessage, b)
}

func (r *Relay) websocketUpgrader() websocket.Upgrader {
	return websocket.Upgrader{
		ReadBufferSize:  32 * 1024,
		WriteBufferSize: 32 * 1024,
		// These endpoints do not accept cookies or any other ambient browser
		// authority. The required credential is the explicit bearer/auth message,
		// so section 15 permits omitting an Origin allowlist here.
		CheckOrigin: func(*http.Request) bool { return true },
	}
}

func writeHTTPError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(protocolError("", code, msg))
}

func bearerToken(req *http.Request) string {
	h := req.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
}

func (r *Relay) handleHostList(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeHTTPError(w, http.StatusMethodNotAllowed, "bad-request", "method not allowed")
		return
	}
	if _, ok := r.authenticateClient(bearerToken(req)); !ok {
		writeHTTPError(w, http.StatusUnauthorized, "unauthenticated", "invalid client token")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(r.hostList())
}

type pairRequestState struct {
	requestID  string
	hostID     string
	tunnelID   string
	generation uint64
	ch         chan PairingResponse
	expiresAt  time.Time
}

func (r *Relay) dispatchPairingResponse(agent *agentConn, msg *PairingResponse) {
	r.mu.Lock()
	st := r.pairRequests[msg.RequestID]
	if st != nil && (st.hostID != agent.hostID || st.tunnelID != agent.tunnelID || st.generation != agent.generation) {
		st = nil
	}
	if st != nil {
		delete(r.pairRequests, msg.RequestID)
	}
	r.mu.Unlock()
	if st == nil {
		return
	}
	select {
	case st.ch <- *msg:
	default:
	}
}

func (r *Relay) handlePairing(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeHTTPError(w, http.StatusMethodNotAllowed, "bad-request", "method not allowed")
		return
	}
	if _, ok := r.authenticateClient(bearerToken(req)); !ok {
		writeHTTPError(w, http.StatusUnauthorized, "unauthenticated", "invalid client token")
		return
	}
	parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	// /v1/hosts/{host_id}/pair/v1/{start|finish}
	if len(parts) != 6 || parts[0] != "v1" || parts[1] != "hosts" || parts[3] != "pair" || parts[4] != "v1" ||
		(parts[5] != "start" && parts[5] != "finish") {
		writeHTTPError(w, http.StatusNotFound, "bad-request", "unknown pairing endpoint")
		return
	}
	hostID := parts[2]
	agent, ok := r.lookupAgent(hostID)
	if !ok {
		writeHTTPError(w, http.StatusNotFound, "host-unavailable", "host is offline")
		return
	}
	requestDeadline := nowUTC().Add(r.cfg.PairingTimeout)
	controller := http.NewResponseController(w)
	deadlineSet := controller.SetReadDeadline(requestDeadline) == nil
	req.Body = http.MaxBytesReader(w, req.Body, int64(r.cfg.PairingMaxBody)+1)
	body, err := io.ReadAll(req.Body)
	if len(body) > r.cfg.PairingMaxBody || err != nil {
		// net/http drains an unread HTTP/1.1 body before writing the response
		// on a reusable connection. Keep/expiry the read deadline so that drain
		// fails immediately instead of waiting for body bytes the client never
		// sends. Successful complete uploads clear the deadline below.
		if deadlineSet {
			_ = controller.SetReadDeadline(time.Now())
		}
		if len(body) > r.cfg.PairingMaxBody {
			writeHTTPError(w, http.StatusRequestEntityTooLarge, "bad-request", "pairing body exceeds 16 KiB")
		} else if errors.Is(err, os.ErrDeadlineExceeded) {
			writeHTTPError(w, http.StatusRequestTimeout, "expired", "pairing body upload timed out")
		} else {
			writeHTTPError(w, http.StatusBadRequest, "bad-request", "pairing body read failed")
		}
		return
	}
	if deadlineSet {
		_ = controller.SetReadDeadline(time.Time{})
	}

	st := &pairRequestState{
		requestID: randomID("preq_"), hostID: hostID, tunnelID: agent.tunnelID,
		generation: agent.generation, ch: make(chan PairingResponse, 1), expiresAt: requestDeadline,
	}
	r.mu.Lock()
	r.pairRequests[st.requestID] = st
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.pairRequests, st.requestID)
		r.mu.Unlock()
	}()

	err = agent.sink.Send(PairingRequest{
		Type: "pairing-request", RequestID: st.requestID, Method: http.MethodPost,
		Path: "/pair/v1/" + parts[5], BodyB64: base64.StdEncoding.EncodeToString(body),
	})
	if err != nil {
		writeHTTPError(w, http.StatusBadGateway, "host-unavailable", "host control tunnel write failed")
		return
	}
	timer := time.NewTimer(time.Until(requestDeadline))
	defer timer.Stop()
	select {
	case rsp := <-st.ch:
		decoded, err := base64.StdEncoding.DecodeString(rsp.BodyB64)
		if err != nil || base64.StdEncoding.EncodeToString(decoded) != rsp.BodyB64 || len(decoded) > r.cfg.PairingMaxBody {
			writeHTTPError(w, http.StatusBadGateway, "internal-error", "agent returned invalid or oversized pairing body")
			return
		}
		status := rsp.Status
		if status < 100 || status > 999 {
			status = http.StatusBadGateway
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(status)
		_, _ = w.Write(decoded)
	case <-timer.C:
		writeHTTPError(w, http.StatusGatewayTimeout, "expired", "pairing request timed out")
	}
}

func (r *Relay) handleAgentTunnelWS(w http.ResponseWriter, req *http.Request, limiter *ipRateLimiter) {
	if limiter != nil && !limiter.allow(req.RemoteAddr) {
		writeHTTPError(w, http.StatusTooManyRequests, "rate-limited", "too many tunnel connections")
		return
	}
	up := r.websocketUpgrader()
	conn, err := up.Upgrade(w, req, nil)
	if err != nil {
		return
	}
	r.serveAgentControlWS(conn)
}

func (r *Relay) serveAgentControlWS(conn *websocket.Conn) {
	sink := &wsControlSink{conn: conn}
	defer sink.Close()
	conn.SetReadLimit(int64(r.cfg.SignalingMaxMessage))
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	mt, first, err := conn.ReadMessage()
	if err != nil || mt != websocket.TextMessage {
		_ = writeWSJSON(conn, protocolError("agent-register", "bad-request", "first message must be agent-register JSON text"))
		return
	}
	var reg AgentRegister
	if err := json.Unmarshal(first, &reg); err != nil || reg.Type != "agent-register" {
		_ = writeWSJSON(conn, protocolError("agent-register", "bad-request", "first message must be agent-register"))
		return
	}
	agent, err := r.registerAgent(&reg, sink)
	if err != nil {
		code := "unauthenticated"
		status := "invalid enrollment credential or host binding"
		if errors.Is(err, ErrBadRequest) {
			code = "bad-request"
			status = "unknown or missing agent protocol"
		}
		_ = writeWSJSON(conn, protocolError("agent-register", code, status))
		return
	}
	defer r.unregisterAgent(agent)
	if err := sink.Send(RegisterAck{
		Type: "register-ack", HostID: agent.hostID, TunnelID: agent.tunnelID,
		HeartbeatIntervalMS: int(r.cfg.HeartbeatInterval / time.Millisecond),
	}); err != nil {
		return
	}
	deadline := 3 * r.cfg.HeartbeatInterval
	refreshDeadline := func() {
		agent.touch()
		_ = conn.SetReadDeadline(time.Now().Add(deadline))
	}
	refreshDeadline()
	conn.SetPongHandler(func(string) error { refreshDeadline(); return nil })
	for {
		mt, b, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if mt != websocket.TextMessage {
			continue
		}
		refreshDeadline()
		r.handleAgentControlMessage(agent, b)
	}
}

func (r *Relay) handleAgentControlMessage(agent *agentConn, b []byte) {
	switch typedMessageType(b) {
	case "heartbeat":
		var hb Heartbeat
		if json.Unmarshal(b, &hb) != nil || hb.TunnelID != agent.tunnelID {
			return
		}
		_ = agent.sink.Send(HeartbeatAck{Type: "heartbeat-ack", TunnelID: agent.tunnelID, SentAtMS: hb.SentAtMS})
	case "pairing-response":
		var rsp PairingResponse
		if json.Unmarshal(b, &rsp) == nil {
			r.dispatchPairingResponse(agent, &rsp)
		}
	case "rtc-answer", "rtc-ice":
		var meta struct {
			RelaySessionID string `json:"relay_session_id"`
			AttemptID      string `json:"attempt_id"`
		}
		if json.Unmarshal(b, &meta) != nil {
			return
		}
		s, att, err := r.attemptForRTC(meta.RelaySessionID, meta.AttemptID)
		if err != nil || s.hostID != agent.hostID || s.tunnelID != agent.tunnelID || att == nil || att.transport != "wrtc" {
			return
		}
		s.sendClient(json.RawMessage(b))
	}
}

type signalingClient struct {
	relay   *Relay
	conn    *websocket.Conn
	subject string

	sendCh chan any
	done   chan struct{}

	closeOnce sync.Once
}

func (c *signalingClient) sendOrDrop(v any) {
	select {
	case c.sendCh <- v:
	case <-c.done:
	default:
		// Signaling messages are small and latency-sensitive. A full bounded queue
		// applies backpressure by dropping rather than allowing unbounded memory.
	}
}

func (c *signalingClient) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		if c.conn != nil {
			_ = c.conn.Close()
		}
	})
}

func (c *signalingClient) writer() {
	interval := time.Second
	if c.relay != nil && c.relay.cfg.HeartbeatInterval > 0 {
		interval = c.relay.cfg.HeartbeatInterval
	}
	pings := time.NewTicker(interval)
	defer pings.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-pings.C:
			// WebSocket ping/pong is transport-level liveness, not a Distance
			// JSON message. It gives replacement signaling connections a bounded
			// recovery path without letting a simultaneous live viewer steal a
			// session.
			_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := c.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
				c.close()
				return
			}
		case v := <-c.sendCh:
			b, err := json.Marshal(v)
			if err != nil {
				continue
			}
			_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := c.conn.WriteMessage(websocket.TextMessage, b); err != nil {
				c.close()
				return
			}
		}
	}
}

func (r *Relay) registerSignalingClient(c *signalingClient) {
	r.mu.Lock()
	r.signalingClients[c] = struct{}{}
	for _, s := range r.sessions {
		if s.subject == c.subject {
			// Account tokens authenticate a user, not an individual viewer
			// connection. A second simultaneous viewer must not steal an active
			// session from the first; it may adopt it only after the first
			// signaling connection has detached.
			s.attachClientIfNone(c)
		}
	}
	r.mu.Unlock()
}

func (r *Relay) unregisterSignalingClient(c *signalingClient) {
	r.mu.Lock()
	delete(r.signalingClients, c)
	for _, s := range r.sessions {
		if !s.detachClient(c) {
			continue
		}
		// A replacement that was previously prevented from stealing this active
		// session may adopt it once the old signaling connection is actually
		// gone. This also covers reconnects that arrived before TCP/WebSocket
		// liveness detection removed the stale socket.
		for candidate := range r.signalingClients {
			if candidate.subject == s.subject && s.attachClientIfNone(candidate) {
				break
			}
		}
	}
	r.mu.Unlock()
	c.close()
}

func (r *Relay) handleSignal(w http.ResponseWriter, req *http.Request, limiter *ipRateLimiter) {
	if limiter != nil && !limiter.allow(req.RemoteAddr) {
		writeHTTPError(w, http.StatusTooManyRequests, "rate-limited", "too many signaling connections")
		return
	}
	up := r.websocketUpgrader()
	conn, err := up.Upgrade(w, req, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(int64(r.cfg.SignalingMaxMessage))
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	mt, first, err := conn.ReadMessage()
	if err != nil || mt != websocket.TextMessage {
		_ = writeWSJSON(conn, protocolError("auth", "bad-request", "first message must be auth JSON text"))
		_ = conn.Close()
		return
	}
	var auth AuthMessage
	if json.Unmarshal(first, &auth) != nil || auth.Type != "auth" {
		_ = writeWSJSON(conn, protocolError("auth", "bad-request", "first message must be auth"))
		_ = conn.Close()
		return
	}
	subject, ok := r.authenticateClient(auth.AccessToken)
	if !ok {
		_ = writeWSJSON(conn, protocolError("auth", "unauthenticated", "invalid access token"))
		_ = conn.Close()
		return
	}
	client := &signalingClient{
		relay: r, conn: conn, subject: subject,
		sendCh: make(chan any, 64), done: make(chan struct{}),
	}
	readTimeout := 3 * r.cfg.HeartbeatInterval
	extendReadDeadline := func() {
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
	}
	conn.SetPongHandler(func(string) error {
		extendReadDeadline()
		return nil
	})
	extendReadDeadline()
	go client.writer()
	client.sendOrDrop(AuthOK{Type: "auth-ok", Subject: subject})
	r.registerSignalingClient(client)
	defer r.unregisterSignalingClient(client)
	for {
		mt, b, err := conn.ReadMessage()
		if err != nil {
			return
		}
		extendReadDeadline()
		if mt != websocket.TextMessage || len(b) == 0 {
			continue
		}
		r.handleSignalingMessage(client, b)
	}
}

func (r *Relay) signalingError(c *signalingClient, inResponseTo, code, msg string) {
	c.sendOrDrop(protocolError(inResponseTo, code, msg))
}

func (r *Relay) handleSignalingMessage(c *signalingClient, b []byte) {
	typ := typedMessageType(b)
	switch typ {
	case "connect":
		var msg ConnectMessage
		if err := json.Unmarshal(b, &msg); err != nil {
			r.signalingError(c, typ, "bad-request", "malformed connect")
			return
		}
		plan, err := r.createConnectSession(&msg, c.subject)
		if err != nil {
			code := "bad-request"
			if errors.Is(err, ErrHostUnavailable) {
				code = "host-unavailable"
			}
			r.signalingError(c, typ, code, err.Error())
			return
		}
		if s, ok := r.lookupSessionAny(plan.RelaySessionID); ok {
			s.attachClient(c)
		}
		c.sendOrDrop(plan)
	case "connect-complete":
		var msg ConnectComplete
		if json.Unmarshal(b, &msg) != nil {
			r.signalingError(c, typ, "bad-request", "malformed connect-complete")
			return
		}
		if err := r.completeAttempt(&msg, c.subject); err != nil {
			r.signalingError(c, typ, "bad-request", "unknown session or attempt")
		}
	case "failure-report":
		var msg FailureReport
		if json.Unmarshal(b, &msg) != nil || (msg.FailureClass != "transport" && msg.FailureClass != "e2e-auth" && msg.FailureClass != "forbidden") {
			r.signalingError(c, typ, "bad-request", "malformed failure-report")
			return
		}
		if err := r.failAttempt(&msg, c.subject); err != nil {
			r.signalingError(c, typ, "bad-request", "unknown session or attempt")
		}
	case "session-close":
		var msg SessionClose
		if json.Unmarshal(b, &msg) != nil {
			r.signalingError(c, typ, "bad-request", "malformed session-close")
			return
		}
		if err := r.closeSession(&msg, c.subject); err != nil {
			r.signalingError(c, typ, "bad-request", "unknown session")
		}
	case "rtc-offer", "rtc-ice":
		r.forwardClientRTC(c, typ, b)
	case "auth":
		r.signalingError(c, typ, "bad-request", "already authenticated")
	case "":
		r.signalingError(c, "", "bad-request", "message is missing type")
	default:
		// Unknown message types are ignored for forward compatibility.
	}
}

func (r *Relay) forwardClientRTC(c *signalingClient, typ string, raw []byte) {
	var meta struct {
		RelaySessionID string `json:"relay_session_id"`
		AttemptID      string `json:"attempt_id"`
	}
	if json.Unmarshal(raw, &meta) != nil || meta.RelaySessionID == "" || meta.AttemptID == "" {
		r.signalingError(c, typ, "bad-request", fmt.Sprintf("malformed %s", typ))
		return
	}
	s, att, err := r.attemptForRTC(meta.RelaySessionID, meta.AttemptID)
	if err != nil || s.subject != c.subject || att == nil || att.transport != "wrtc" {
		r.signalingError(c, typ, "bad-request", "unknown WebRTC session or attempt")
		return
	}
	agent, ok := r.lookupAgent(s.hostID)
	if !ok || agent.tunnelID != s.tunnelID || agent.generation != s.generation {
		r.signalingError(c, typ, "host-unavailable", "host tunnel generation is no longer current")
		return
	}
	if typ == "rtc-offer" {
		// The candidate plan is authoritative for the client. The agent receives
		// byte-for-byte equivalent ICE server data before it is asked to answer.
		if err := agent.sink.Send(RTCTransports{
			Type: "rtc-transports", RelaySessionID: s.id, AttemptID: att.id, ICEServers: copyICEServers(att.iceServers),
		}); err != nil {
			r.signalingError(c, typ, "host-unavailable", "host control tunnel write failed")
			return
		}
	}
	if err := agent.sink.Send(json.RawMessage(raw)); err != nil {
		r.signalingError(c, typ, "host-unavailable", "host control tunnel write failed")
	}
}
