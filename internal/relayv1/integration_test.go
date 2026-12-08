package relayv1

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/okdaichi/webtransport-go"
	"github.com/quic-go/quic-go"
)

const (
	testClientToken     = "test-client-token"
	testEnrollmentToken = "test-enrollment-token"
	testHostID          = "host_test"
)

func testConfig() Config {
	cfg := DefaultConfig()
	cfg.HTTPSAddr = "127.0.0.1:0"
	cfg.TCPDemuxAddr = ""
	cfg.WTAddr = ""
	cfg.EnableTURN = true
	cfg.TURNUDPAddr = "127.0.0.1:0"
	cfg.TURNTCPAddr = ""
	cfg.TURNTLSAddr = ""
	cfg.PublicHTTPSURL = "https://relay.test"
	cfg.PublicWSSURL = "wss://relay.test"
	cfg.PublicWTURL = "https://relay.test"
	cfg.PublicHost = "relay.test"
	cfg.ClientTokens = map[string]string{testClientToken: "user@example.com"}
	cfg.EnrollmentTokens = map[string]string{testEnrollmentToken: testHostID}
	cfg.HeartbeatInterval = time.Second
	cfg.PairingTimeout = 300 * time.Millisecond
	cfg.DataJoinTimeout = 300 * time.Millisecond
	cfg.PreludeTimeout = 300 * time.Millisecond
	return cfg
}

func startTestService(t *testing.T, mutate func(*Config)) *Service {
	t.Helper()
	cfg := testConfig()
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := svc.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = svc.Shutdown(ctx)
	})
	return svc
}

func testWSDialer() *websocket.Dialer {
	return &websocket.Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: true}, // test uses a generated self-signed cert
		HandshakeTimeout: 2 * time.Second,
	}
}

func dialWS(t *testing.T, url string, hdr http.Header) *websocket.Conn {
	t.Helper()
	c, rsp, err := testWSDialer().Dial(url, hdr)
	if err != nil {
		if rsp != nil {
			t.Fatalf("dial %s: %v (status %d)", url, err, rsp.StatusCode)
		}
		t.Fatalf("dial %s: %v", url, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func wsBaseURL(svc *Service) string {
	return "wss://" + svc.HTTPSAddr()
}

func httpsBaseURL(svc *Service) string {
	return "https://" + svc.HTTPSAddr()
}

type testAgent struct {
	conn *websocket.Conn
	ctrl chan json.RawMessage
}

func (a *testAgent) send(t *testing.T, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.conn.WriteMessage(websocket.TextMessage, b); err != nil {
		t.Fatalf("agent control write: %v", err)
	}
}

func (a *testAgent) next(t *testing.T, typ string) json.RawMessage {
	t.Helper()
	timeout := time.After(2 * time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case b := <-a.ctrl:
			if typedMessageType(b) == typ {
				return b
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %s", typ)
		}
	}
	t.Fatalf("timed out waiting for %s", typ)
	return nil
}

func registerTestAgent(t *testing.T, svc *Service, mutate func(*AgentRegister)) *testAgent {
	t.Helper()
	conn := dialWS(t, wsBaseURL(svc)+"/v1/agent-tunnel", nil)
	reg := AgentRegister{
		Type: "agent-register", Protocol: AgentProtocol, HostID: testHostID,
		EnrollmentToken: testEnrollmentToken, Name: "test workstation", AgentVersion: "test",
		Transports: []string{"wt", "wrtc", "ws", "wss"},
		DirectEndpoints: []DirectEndpoint{
			{Transport: "wt", URL: "https://host.example:52020/wt", Scope: "public", CertSHA256: strings.Repeat("a", 64)},
			{Transport: "ws", URL: "ws://192.0.2.10:52021/ws", Scope: "lan"},
			{Transport: "wss", URL: "wss://host.example:52021/ws", Scope: "public"},
		},
	}
	if mutate != nil {
		mutate(&reg)
	}
	if err := conn.WriteJSON(reg); err != nil {
		t.Fatalf("write register: %v", err)
	}
	var ack RegisterAck
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("read register ack: %v", err)
	}
	if ack.Type != "register-ack" || ack.HostID != testHostID || ack.TunnelID == "" {
		t.Fatalf("bad register ack: %+v", ack)
	}
	if ack.HeartbeatIntervalMS <= 0 || ack.HeartbeatIntervalMS > 15000 {
		t.Fatalf("bad heartbeat interval %d", ack.HeartbeatIntervalMS)
	}
	a := &testAgent{conn: conn, ctrl: make(chan json.RawMessage, 64)}
	go func() {
		for {
			var raw json.RawMessage
			if err := conn.ReadJSON(&raw); err != nil {
				close(a.ctrl)
				return
			}
			a.ctrl <- raw
		}
	}()
	return a
}

func httpClient() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 2 * time.Second}
}

func TestRegistrationAndHostList(t *testing.T) {
	svc := startTestService(t, nil)
	registerTestAgent(t, svc, nil)

	req, err := http.NewRequest(http.MethodGet, httpsBaseURL(svc)+"/v1/hosts", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testClientToken)
	rsp, err := httpClient().Do(req)
	if err != nil {
		t.Fatalf("GET hosts: %v", err)
	}
	defer rsp.Body.Close()
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("GET hosts status %d", rsp.StatusCode)
	}
	var list HostList
	if err := json.NewDecoder(rsp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list.Hosts) != 1 || list.Hosts[0].HostID != testHostID || !list.Hosts[0].Online || list.Hosts[0].Name != "test workstation" {
		t.Fatalf("unexpected host list: %+v", list)
	}

	req, _ = http.NewRequest(http.MethodGet, httpsBaseURL(svc)+"/v1/hosts", nil)
	rsp2, err := httpClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rsp2.Body.Close()
	if rsp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated host list status %d", rsp2.StatusCode)
	}
}

func TestClientHTTPCORS(t *testing.T) {
	svc := startTestService(t, nil)
	for _, path := range []string{"/v1/hosts", "/v1/hosts/host_test/pair/v1/start"} {
		req, err := http.NewRequest(http.MethodOptions, httpsBaseURL(svc)+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", "https://client.example")
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
		rsp, err := httpClient().Do(req)
		if err != nil {
			t.Fatalf("OPTIONS %s: %v", path, err)
		}
		rsp.Body.Close()
		if rsp.StatusCode != http.StatusNoContent {
			t.Fatalf("OPTIONS %s status %d", path, rsp.StatusCode)
		}
		if got := rsp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
			t.Fatalf("OPTIONS %s allow-origin %q", path, got)
		}
		if got := rsp.Header.Get("Access-Control-Allow-Headers"); !strings.Contains(got, "authorization") || !strings.Contains(got, "content-type") {
			t.Fatalf("OPTIONS %s allow-headers %q", path, got)
		}
	}

	req, err := http.NewRequest(http.MethodGet, httpsBaseURL(svc)+"/v1/hosts", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://client.example")
	req.Header.Set("Authorization", "Bearer "+testClientToken)
	rsp, err := httpClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rsp.Body.Close()
	if got := rsp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("GET hosts allow-origin %q", got)
	}
}

type signalingTestClient struct {
	conn *websocket.Conn
}

func connectSignaling(t *testing.T, svc *Service) *signalingTestClient {
	t.Helper()
	conn := dialWS(t, wsBaseURL(svc)+"/v1/signal", nil)
	if err := conn.WriteJSON(AuthMessage{Type: "auth", AccessToken: testClientToken}); err != nil {
		t.Fatalf("auth write: %v", err)
	}
	var ack AuthOK
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatalf("auth-ok read: %v", err)
	}
	if ack.Type != "auth-ok" || ack.Subject != "user@example.com" {
		t.Fatalf("bad auth-ok %+v", ack)
	}
	return &signalingTestClient{conn: conn}
}

func (c *signalingTestClient) readJSON(t *testing.T, v any) {
	t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := c.conn.ReadJSON(v); err != nil {
		t.Fatalf("signaling read: %v", err)
	}
	_ = c.conn.SetReadDeadline(time.Time{})
}

func TestSignalingCandidatePlan(t *testing.T) {
	svc := startTestService(t, func(cfg *Config) { cfg.WTAddr = "127.0.0.1:0" })
	agent := registerTestAgent(t, svc, nil)
	client := connectSignaling(t, svc)

	connect := ConnectMessage{
		Type: "connect", HostID: testHostID, ClientSessionID: "cs_test",
		Capabilities: []string{"wt", "wrtc", "ws", "wss"}, BrowserHTTPSPage: true,
	}
	if err := client.conn.WriteJSON(connect); err != nil {
		t.Fatal(err)
	}
	agent.next(t, "session-start")
	prepWT := agent.next(t, "prepare-attempt")
	prepWSS := agent.next(t, "prepare-attempt")

	var plan CandidatePlan
	client.readJSON(t, &plan)
	if plan.Type != "candidates" || plan.RelaySessionID == "" || plan.ClientSessionID != "cs_test" {
		t.Fatalf("bad candidate plan header %+v", plan)
	}
	if len(plan.Candidates) != 5 {
		t.Fatalf("candidate count got %d want 5: %+v", len(plan.Candidates), plan.Candidates)
	}
	gotPaths := make([]string, len(plan.Candidates))
	relayed := 0
	tokens := map[string]bool{}
	for i, c := range plan.Candidates {
		gotPaths[i] = c.Path
		if c.Rank != i+1 {
			t.Fatalf("rank at %d got %d", i, c.Rank)
		}
		if c.ClientRelayToken != "" {
			relayed++
			if tokens[c.ClientRelayToken] {
				t.Fatalf("duplicate client relay token")
			}
			tokens[c.ClientRelayToken] = true
			if strings.Contains(c.URL, c.ClientRelayToken) {
				t.Fatalf("relay token appeared in URL")
			}
		}
		if c.Transport == "wrtc" {
			if len(c.ICEServers) == 0 {
				t.Fatalf("WebRTC candidate missing ICE servers")
			}
		}
	}
	// The HTTPS-page client must not receive the mixed-content ws:// endpoint;
	// the wss direct endpoint is still in canonical position before wss-relay.
	want := []string{"wt-direct", "wt-relay", "wrtc", "wss-direct", "wss-relay"}
	if strings.Join(gotPaths, ",") != strings.Join(want, ",") {
		t.Fatalf("candidate order got %v want %v", gotPaths, want)
	}
	if len(plan.RaceGroup) != 2 || plan.RaceGroup[0] != plan.Candidates[0].AttemptID || plan.RaceGroup[1] != plan.Candidates[1].AttemptID {
		t.Fatalf("race group %+v does not match first two candidates", plan.RaceGroup)
	}
	if relayed != 2 {
		t.Fatalf("relayed candidate count %d want 2", relayed)
	}
	var p1, p2 PrepareAttempt
	if err := json.Unmarshal(prepWT, &p1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(prepWSS, &p2); err != nil {
		t.Fatal(err)
	}
	if p1.AgentDataToken == p2.AgentDataToken {
		t.Fatalf("agent data tokens are not distinct")
	}
	for _, p := range []PrepareAttempt{p1, p2} {
		scheme := "https://"
		if p.DataTransport == "wss" {
			scheme = "wss://"
		}
		if !strings.HasPrefix(p.AgentDataURL, scheme) {
			t.Fatalf("%s agent data URL %q does not use %s", p.DataTransport, p.AgentDataURL, scheme)
		}
		if time.Until(p.ExpiresAt) > 60*time.Second || time.Until(p.ExpiresAt) <= 0 {
			t.Fatalf("bad prepare expiry %s", p.ExpiresAt)
		}
	}
}

func TestCandidatePlanOmitsWTRelayWithoutQUICListener(t *testing.T) {
	svc := startTestService(t, nil)
	registerTestAgent(t, svc, func(reg *AgentRegister) {
		reg.Transports = []string{"wt", "wss"}
		reg.DirectEndpoints = nil
	})
	client := connectSignaling(t, svc)
	if err := client.conn.WriteJSON(ConnectMessage{
		Type: "connect", HostID: testHostID, ClientSessionID: "cs_no_quic", Capabilities: []string{"wt", "wss"},
	}); err != nil {
		t.Fatal(err)
	}
	var plan CandidatePlan
	client.readJSON(t, &plan)
	for _, c := range plan.Candidates {
		if c.Path == "wt-relay" {
			t.Fatalf("wt-relay offered despite no QUIC/WebTransport listener")
		}
	}
}

func TestMaxCandidatesDoNotPrepareTruncatedAttempts(t *testing.T) {
	svc := startTestService(t, func(cfg *Config) {
		cfg.MaxCandidates = 2
		cfg.WTAddr = "127.0.0.1:0" // configurally present, so wt-relay is eligible
	})
	agent := registerTestAgent(t, svc, nil)
	client := connectSignaling(t, svc)
	if err := client.conn.WriteJSON(ConnectMessage{
		Type: "connect", HostID: testHostID, ClientSessionID: "cs_cap", Capabilities: []string{"wt", "wrtc", "wss"},
	}); err != nil {
		t.Fatal(err)
	}
	agent.next(t, "session-start")
	preps := 0
	for {
		select {
		case b := <-agent.ctrl:
			if typedMessageType(b) == "prepare-attempt" {
				preps++
			}
		case <-time.After(150 * time.Millisecond):
			goto done
		}
	}
done:
	var plan CandidatePlan
	client.readJSON(t, &plan)
	if len(plan.Candidates) != 2 {
		t.Fatalf("candidate len %d want 2", len(plan.Candidates))
	}
	relayed := 0
	for _, c := range plan.Candidates {
		if c.ClientRelayToken != "" {
			relayed++
		}
	}
	if preps != relayed {
		t.Fatalf("prepare count %d, surviving relayed candidates %d", preps, relayed)
	}
	for _, c := range plan.Candidates[:len(plan.RaceGroup)] {
		found := false
		for _, id := range plan.RaceGroup {
			if id == c.AttemptID {
				found = true
			}
		}
		if !found {
			t.Fatalf("race group inconsistent")
		}
	}
}

func TestPairingProxy(t *testing.T) {
	svc := startTestService(t, nil)
	agent := registerTestAgent(t, svc, nil)

	body := []byte{0, 1, 2, 3, 0xff, 0x42}
	req, err := http.NewRequest(http.MethodPost, httpsBaseURL(svc)+"/v1/hosts/"+testHostID+"/pair/v1/start", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testClientToken)
	rspCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		rsp, err := httpClient().Do(req)
		if err != nil {
			errCh <- err
			return
		}
		rspCh <- rsp
	}()

	raw := agent.next(t, "pairing-request")
	var preq PairingRequest
	if err := json.Unmarshal(raw, &preq); err != nil {
		t.Fatal(err)
	}
	if preq.Method != http.MethodPost || preq.Path != "/pair/v1/start" || preq.RequestID == "" {
		t.Fatalf("bad pairing request %+v", preq)
	}
	decoded, err := base64.StdEncoding.DecodeString(preq.BodyB64)
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != string(body) {
		t.Fatalf("pairing body modified: %v != %v", decoded, body)
	}
	agent.send(t, PairingResponse{
		Type: "pairing-response", RequestID: preq.RequestID, Status: 218,
		BodyB64: base64.StdEncoding.EncodeToString([]byte("opaque-response")),
	})

	var rsp *http.Response
	select {
	case rsp = <-rspCh:
	case err := <-errCh:
		t.Fatalf("pairing POST: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("pairing POST timed out")
	}
	defer rsp.Body.Close()
	got, err := io.ReadAll(rsp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if rsp.StatusCode != 218 || string(got) != "opaque-response" {
		t.Fatalf("pairing response status/body %d %q", rsp.StatusCode, got)
	}
}

func TestPairingBodyLimitAndTimeout(t *testing.T) {
	svc := startTestService(t, nil)
	registerTestAgent(t, svc, nil)

	tooLarge := strings.NewReader(strings.Repeat("x", MaxPairingBodySize+1))
	req, _ := http.NewRequest(http.MethodPost, httpsBaseURL(svc)+"/v1/hosts/"+testHostID+"/pair/v1/start", tooLarge)
	req.Header.Set("Authorization", "Bearer "+testClientToken)
	rsp, err := httpClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rsp.Body.Close()
	if rsp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize pairing status %d", rsp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, httpsBaseURL(svc)+"/v1/hosts/"+testHostID+"/pair/v1/finish", strings.NewReader("x"))
	req.Header.Set("Authorization", "Bearer "+testClientToken)
	rsp, err = httpClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rsp.Body.Close()
	if rsp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("pairing timeout status %d", rsp.StatusCode)
	}
}

func TestSignalingRequiresFirstAuth(t *testing.T) {
	svc := startTestService(t, nil)
	conn := dialWS(t, wsBaseURL(svc)+"/v1/signal", nil)
	if err := conn.WriteJSON(ConnectMessage{Type: "connect", HostID: testHostID, ClientSessionID: "cs"}); err != nil {
		t.Fatal(err)
	}
	var msg ErrorMessage
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if err := conn.ReadJSON(&msg); err != nil {
		t.Fatalf("read auth error: %v", err)
	}
	if msg.Type != "error" || msg.Code != "bad-request" {
		t.Fatalf("unexpected %+v", msg)
	}
}

type relayedWSSFixture struct {
	svc    *Service
	agent  *testAgent
	plan   CandidatePlan
	prep   PrepareAttempt
	cand   Candidate
	client *signalingTestClient
}

func setupRelayedWSS(t *testing.T, mutate func(*Config)) *relayedWSSFixture {
	t.Helper()
	svc := startTestService(t, mutate)
	agent := registerTestAgent(t, svc, func(reg *AgentRegister) {
		reg.Transports = []string{"wss"}
		reg.DirectEndpoints = nil
	})
	client := connectSignaling(t, svc)
	if err := client.conn.WriteJSON(ConnectMessage{
		Type: "connect", HostID: testHostID, ClientSessionID: "cs_wss", Capabilities: []string{"wss"},
	}); err != nil {
		t.Fatal(err)
	}
	agent.next(t, "session-start")
	rawPrep := agent.next(t, "prepare-attempt")
	var prep PrepareAttempt
	if err := json.Unmarshal(rawPrep, &prep); err != nil {
		t.Fatal(err)
	}
	var plan CandidatePlan
	client.readJSON(t, &plan)
	if len(plan.Candidates) != 1 || plan.Candidates[0].Path != "wss-relay" {
		t.Fatalf("unexpected candidates %+v", plan.Candidates)
	}
	return &relayedWSSFixture{svc: svc, agent: agent, plan: plan, prep: prep, cand: plan.Candidates[0], client: client}
}

func relayAuthFor(f *relayedWSSFixture) RelayAuth {
	return RelayAuth{Type: "relay-auth", RelaySessionID: f.plan.RelaySessionID, AttemptID: f.cand.AttemptID, ClientRelayToken: f.cand.ClientRelayToken}
}

func dialClientDataWS(t *testing.T, svc *Service, auth RelayAuth) *websocket.Conn {
	t.Helper()
	conn := dialWS(t, wsBaseURL(svc)+"/v1/client/ws", nil)
	if err := conn.WriteJSON(auth); err != nil {
		t.Fatalf("write relay-auth: %v", err)
	}
	return conn
}

func dialAgentDataWS(t *testing.T, svc *Service, token string) *websocket.Conn {
	t.Helper()
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+token)
	return dialWS(t, wsBaseURL(svc)+"/v1/data/ws", hdr)
}

func TestWSSRelayJoinAndMessagePassthrough(t *testing.T) {
	f := setupRelayedWSS(t, nil)
	client := dialClientDataWS(t, f.svc, relayAuthFor(f))
	agent := dialAgentDataWS(t, f.svc, f.prep.AgentDataToken)

	if err := client.WriteMessage(websocket.TextMessage, []byte(`{"type":"client-hello"}`)); err != nil {
		t.Fatal(err)
	}
	_ = agent.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, b, err := agent.ReadMessage()
	if err != nil {
		t.Fatalf("agent read: %v", err)
	}
	if mt != websocket.TextMessage || string(b) != `{"type":"client-hello"}` {
		t.Fatalf("agent got type=%d body %q", mt, b)
	}

	binaryPayload := []byte{0, 1, 2, 3, 0xff}
	if err := agent.WriteMessage(websocket.BinaryMessage, binaryPayload); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, b, err = client.ReadMessage()
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if mt != websocket.BinaryMessage || string(b) != string(binaryPayload) {
		t.Fatalf("client got type=%d body %v", mt, b)
	}

	// A message larger than the 32 KiB relay chunk is streamed without changing
	// its WebSocket message type or payload.
	large := make([]byte, 100*1024+7)
	for i := range large {
		large[i] = byte(i % 251)
	}
	if err := client.WriteMessage(websocket.BinaryMessage, large); err != nil {
		t.Fatal(err)
	}
	_ = agent.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, b, err = agent.ReadMessage()
	if err != nil {
		t.Fatalf("agent large read: %v", err)
	}
	if mt != websocket.BinaryMessage || len(b) != len(large) || string(b) != string(large) {
		t.Fatalf("large message mismatch type=%d len=%d", mt, len(b))
	}
}

func TestWSSRelayAuthNegativeAndSingleUse(t *testing.T) {
	f := setupRelayedWSS(t, nil)
	bad := relayAuthFor(f)
	bad.ClientRelayToken = "crt_wrong"
	conn := dialClientDataWS(t, f.svc, bad)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err := conn.ReadMessage()
	if err == nil {
		t.Fatalf("wrong token connection remained open")
	}

	wrongAttempt := relayAuthFor(f)
	wrongAttempt.AttemptID = "attempt_wrong"
	conn = dialClientDataWS(t, f.svc, wrongAttempt)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err = conn.ReadMessage()
	if err == nil {
		t.Fatalf("wrong attempt connection remained open")
	}

	// The valid token was consumed by the mismatched attempt above: it is
	// single-use even when the accompanying identifiers are wrong.
	conn = dialClientDataWS(t, f.svc, relayAuthFor(f))
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err = conn.ReadMessage()
	if err == nil {
		t.Fatalf("consumed token was accepted")
	}
}

func TestWSSRelayJoinTimeout(t *testing.T) {
	f := setupRelayedWSS(t, nil)
	conn := dialClientDataWS(t, f.svc, relayAuthFor(f))
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, err := conn.ReadMessage()
	if err == nil {
		t.Fatalf("unpaired leg remained open")
	}
	if elapsed := time.Since(start); elapsed < 250*time.Millisecond || elapsed > 1200*time.Millisecond {
		t.Fatalf("join timeout elapsed %s", elapsed)
	}
}

func TestWSSRelayTokenExpiry(t *testing.T) {
	f := setupRelayedWSS(t, func(cfg *Config) { cfg.RelayTokenTTL = 100 * time.Millisecond })
	time.Sleep(150 * time.Millisecond)
	conn := dialClientDataWS(t, f.svc, relayAuthFor(f))
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err := conn.ReadMessage()
	if err == nil {
		t.Fatalf("expired token was accepted")
	}
}

func TestWSSRelayRejectsOldTunnelGeneration(t *testing.T) {
	f := setupRelayedWSS(t, nil)
	// Replace the control tunnel before either data leg arrives. Tokens are
	// bound to the original generation and must no longer join.
	registerTestAgent(t, f.svc, func(reg *AgentRegister) {
		reg.Transports = []string{"wss"}
		reg.DirectEndpoints = nil
	})
	conn := dialClientDataWS(t, f.svc, relayAuthFor(f))
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err := conn.ReadMessage()
	if err == nil {
		t.Fatalf("old tunnel generation token was accepted")
	}
}

func dialWT(t *testing.T, url string, hdr http.Header) *webtransport.Session {
	t.Helper()
	dialer := &webtransport.Dialer{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test uses a generated self-signed cert
		QUICConfig:      &quic.Config{EnableDatagrams: true, EnableStreamResetPartialDelivery: true},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rsp, sess, err := dialer.Dial(ctx, url, hdr)
	if err != nil {
		status := 0
		if rsp != nil {
			status = rsp.StatusCode
		}
		t.Fatalf("WT dial %s: %v (status %d)", url, err, status)
	}
	t.Cleanup(func() { go sess.CloseWithError(0, "test done") })
	return sess
}

func wtBaseURL(svc *Service) string { return "https://" + svc.WTAddr() }

func setupRelayedWT(t *testing.T) (*relayedWSSFixture, *webtransport.Session, *webtransport.Session, *webtransport.Stream) {
	t.Helper()
	svc := startTestService(t, func(cfg *Config) { cfg.WTAddr = "127.0.0.1:0" })
	agentCtl := registerTestAgent(t, svc, func(reg *AgentRegister) {
		reg.Transports = []string{"wt"}
		reg.DirectEndpoints = nil
	})
	sig := connectSignaling(t, svc)
	if err := sig.conn.WriteJSON(ConnectMessage{
		Type: "connect", HostID: testHostID, ClientSessionID: "cs_wt", Capabilities: []string{"wt"},
	}); err != nil {
		t.Fatal(err)
	}
	agentCtl.next(t, "session-start")
	rawPrep := agentCtl.next(t, "prepare-attempt")
	var prep PrepareAttempt
	if err := json.Unmarshal(rawPrep, &prep); err != nil {
		t.Fatal(err)
	}
	if prep.DataTransport != "wt" {
		t.Fatalf("prepare transport %q", prep.DataTransport)
	}
	var plan CandidatePlan
	sig.readJSON(t, &plan)
	if len(plan.Candidates) != 1 || plan.Candidates[0].Path != "wt-relay" {
		t.Fatalf("unexpected WT candidates %+v", plan.Candidates)
	}
	cand := plan.Candidates[0]

	client := dialWT(t, wtBaseURL(svc)+"/v1/client/wt", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	control, err := client.OpenStreamSync(ctx)
	cancel()
	if err != nil {
		t.Fatalf("open client WT control: %v", err)
	}
	prelude, err := json.Marshal(RelayAuth{Type: "relay-auth", RelaySessionID: plan.RelaySessionID, AttemptID: cand.AttemptID, ClientRelayToken: cand.ClientRelayToken})
	if err != nil {
		t.Fatal(err)
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(prelude)))
	if _, err := control.Write(lenBuf[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := control.Write(prelude); err != nil {
		t.Fatal(err)
	}

	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+prep.AgentDataToken)
	agent := dialWT(t, wtBaseURL(svc)+"/v1/data/wt", hdr)
	fixture := &relayedWSSFixture{svc: svc, agent: agentCtl, plan: plan, prep: prep, cand: cand, client: sig}
	return fixture, agent, client, control
}

func TestWTRelayJoinStreamsAndDatagrams(t *testing.T) {
	_, agent, client, clientControl := setupRelayedWT(t)

	// A WT stream does not become visible to the peer until its first write
	// carries the WebTransport stream header, so write before accepting here.
	if _, err := clientControl.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	agentControl, err := agent.AcceptStream(ctx)
	cancel()
	if err != nil {
		t.Fatalf("agent accept control stream: %v", err)
	}
	buf := make([]byte, 4)
	_ = agentControl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(agentControl, buf); err != nil {
		t.Fatalf("agent control read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("agent control got %q", buf)
	}
	if _, err := agentControl.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	_ = clientControl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(clientControl, buf); err != nil {
		t.Fatalf("client control read: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("client control got %q", buf)
	}

	// Agent-initiated upstream uni streams are mirrored as downstream uni streams.
	agentVideo, err := agent.OpenUniStreamSync(context.Background())
	if err != nil {
		t.Fatalf("agent open video uni: %v", err)
	}
	video := []byte("video-access-unit")
	if _, err := agentVideo.Write(video); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	clientVideo, err := client.AcceptUniStream(ctx)
	cancel()
	if err != nil {
		t.Fatalf("client accept video uni: %v", err)
	}
	gotVideo := make([]byte, len(video))
	_ = clientVideo.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(clientVideo, gotVideo); err != nil {
		t.Fatalf("client video read: %v", err)
	}
	if string(gotVideo) != string(video) {
		t.Fatalf("video got %q", gotVideo)
	}
	if err := agentVideo.Close(); err != nil {
		t.Fatalf("agent video close: %v", err)
	}
	if _, err := clientVideo.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("video half-close got %v want EOF", err)
	}

	// Datagrams are forwarded in both directions without reliability conversion.
	dg := []byte("client-datagram")
	if err := client.SendDatagram(dg); err != nil {
		t.Fatalf("client datagram send: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	gotDG, err := agent.ReceiveDatagram(ctx)
	cancel()
	if err != nil || string(gotDG) != string(dg) {
		t.Fatalf("agent datagram %q err %v", gotDG, err)
	}
	dg = []byte("agent-datagram")
	if err := agent.SendDatagram(dg); err != nil {
		t.Fatalf("agent datagram send: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	gotDG, err = client.ReceiveDatagram(ctx)
	cancel()
	if err != nil || string(gotDG) != string(dg) {
		t.Fatalf("client datagram %q err %v", gotDG, err)
	}
}

func TestHeartbeatAck(t *testing.T) {
	svc := startTestService(t, nil)
	agent := registerTestAgent(t, svc, nil)
	// The ack's tunnel ID is not exposed by the test helper's registration
	// response, so inspect it through a heartbeat round-trip with the value the
	// relay echoes rather than relying on a fixed identifier.
	var ack struct {
		Type     string `json:"type"`
		TunnelID string `json:"tunnel_id"`
		SentAtMS int64  `json:"sent_at_ms"`
	}
	// Re-registering would replace the tunnel, so derive the tunnel ID by
	// observing relay state in this same-package integration test.
	r := svc.Relay
	r.mu.Lock()
	tunnelID := r.agents[testHostID].tunnelID
	r.mu.Unlock()
	agent.send(t, Heartbeat{Type: "heartbeat", TunnelID: tunnelID, SentAtMS: 12345})
	raw := agent.next(t, "heartbeat-ack")
	if err := json.Unmarshal(raw, &ack); err != nil {
		t.Fatal(err)
	}
	if ack.TunnelID != tunnelID || ack.SentAtMS != 12345 {
		t.Fatalf("bad heartbeat ack %+v", ack)
	}
}

func TestRejectsMismatchedEnrollment(t *testing.T) {
	svc := startTestService(t, nil)
	conn := dialWS(t, wsBaseURL(svc)+"/v1/agent-tunnel", nil)
	err := conn.WriteJSON(AgentRegister{
		Type: "agent-register", Protocol: AgentProtocol, HostID: "host_other",
		EnrollmentToken: testEnrollmentToken, Transports: []string{"wss"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var msg ErrorMessage
	if err := conn.ReadJSON(&msg); err != nil {
		t.Fatalf("read rejection: %v", err)
	}
	if msg.Type != "error" || msg.Code != "unauthenticated" {
		t.Fatalf("unexpected rejection %+v", msg)
	}
}

func TestRTCSignalingForwardingAndTransportsOrdering(t *testing.T) {
	svc := startTestService(t, nil)
	agent := registerTestAgent(t, svc, func(reg *AgentRegister) {
		reg.Transports = []string{"wrtc"}
		reg.DirectEndpoints = nil
	})
	client := connectSignaling(t, svc)
	if err := client.conn.WriteJSON(ConnectMessage{
		Type: "connect", HostID: testHostID, ClientSessionID: "cs_rtc", Capabilities: []string{"wrtc"},
	}); err != nil {
		t.Fatal(err)
	}
	agent.next(t, "session-start")
	var plan CandidatePlan
	client.readJSON(t, &plan)
	if len(plan.Candidates) != 1 || plan.Candidates[0].Transport != "wrtc" {
		t.Fatalf("bad rtc plan %+v", plan)
	}
	attemptID := plan.Candidates[0].AttemptID

	offer := RTCOffer{Type: "rtc-offer", RelaySessionID: plan.RelaySessionID, AttemptID: attemptID, SDP: "offer-sdp"}
	if err := client.conn.WriteJSON(offer); err != nil {
		t.Fatal(err)
	}
	rawTransports := agent.next(t, "rtc-transports")
	rawOffer := agent.next(t, "rtc-offer")
	var tr RTCTransports
	if err := json.Unmarshal(rawTransports, &tr); err != nil {
		t.Fatal(err)
	}
	if tr.RelaySessionID != plan.RelaySessionID || tr.AttemptID != attemptID || len(tr.ICEServers) == 0 {
		t.Fatalf("bad rtc-transports %+v", tr)
	}
	var gotOffer RTCOffer
	if err := json.Unmarshal(rawOffer, &gotOffer); err != nil {
		t.Fatal(err)
	}
	if gotOffer.SDP != "offer-sdp" {
		t.Fatalf("offer sdp %q", gotOffer.SDP)
	}

	agent.send(t, RTCAnswer{Type: "rtc-answer", RelaySessionID: plan.RelaySessionID, AttemptID: attemptID, SDP: "answer-sdp"})
	var answer RTCAnswer
	client.readJSON(t, &answer)
	if answer.Type != "rtc-answer" || answer.SDP != "answer-sdp" {
		t.Fatalf("bad answer %+v", answer)
	}

	ice := RTICE{Type: "rtc-ice", RelaySessionID: plan.RelaySessionID, AttemptID: attemptID, Candidate: "candidate:1", SDPMid: "0"}
	if err := client.conn.WriteJSON(ice); err != nil {
		t.Fatal(err)
	}
	rawICE := agent.next(t, "rtc-ice")
	var gotICE RTICE
	if err := json.Unmarshal(rawICE, &gotICE); err != nil {
		t.Fatal(err)
	}
	if gotICE.Candidate != "candidate:1" {
		t.Fatalf("bad forwarded ICE %+v", gotICE)
	}

	ice.Candidate = ""
	agent.send(t, ice)
	var clientICE RTICE
	client.readJSON(t, &clientICE)
	if clientICE.Type != "rtc-ice" || clientICE.Candidate != "" {
		t.Fatalf("bad client ICE %+v", clientICE)
	}
}

func writeWTControlLine(t *testing.T, stream *webtransport.Stream, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if err := writeFullWT(stream, b); err != nil {
		t.Fatalf("WT control write: %v", err)
	}
}

func readWTControlLine(t *testing.T, reader *bufio.Reader) json.RawMessage {
	t.Helper()
	line, err := readControlLine(reader, MaxSignalingMessageSize)
	if err != nil {
		t.Fatalf("WT control read: %v", err)
	}
	return json.RawMessage(line)
}

func TestWTAgentTunnelRegistrationAndHeartbeat(t *testing.T) {
	svc := startTestService(t, func(cfg *Config) { cfg.WTAddr = "127.0.0.1:0" })
	sess := dialWT(t, wtBaseURL(svc)+"/v1/agent-tunnel", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	stream, err := sess.OpenStreamSync(ctx)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReaderSize(stream, 4096)
	writeWTControlLine(t, stream, AgentRegister{
		Type: "agent-register", Protocol: AgentProtocol, HostID: testHostID,
		EnrollmentToken: testEnrollmentToken, Name: "wt workstation", AgentVersion: "test",
		Transports: []string{"wss"},
	})
	var ack RegisterAck
	if err := json.Unmarshal(readWTControlLine(t, reader), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Type != "register-ack" || ack.TunnelID == "" {
		t.Fatalf("bad WT ack %+v", ack)
	}
	writeWTControlLine(t, stream, Heartbeat{Type: "heartbeat", TunnelID: ack.TunnelID, SentAtMS: 77})
	var hb HeartbeatAck
	if err := json.Unmarshal(readWTControlLine(t, reader), &hb); err != nil {
		t.Fatal(err)
	}
	if hb.Type != "heartbeat-ack" || hb.SentAtMS != 77 || hb.TunnelID != ack.TunnelID {
		t.Fatalf("bad WT heartbeat ack %+v", hb)
	}
}

func waitForCondition(t *testing.T, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestConnectCompleteReleasesOnlyUnusedRelayedTokens(t *testing.T) {
	svc := startTestService(t, func(cfg *Config) { cfg.WTAddr = "127.0.0.1:0" })
	agent := registerTestAgent(t, svc, nil)
	client := connectSignaling(t, svc)
	if err := client.conn.WriteJSON(ConnectMessage{
		Type: "connect", HostID: testHostID, ClientSessionID: "cs_complete", Capabilities: []string{"wt", "wss"},
	}); err != nil {
		t.Fatal(err)
	}
	agent.next(t, "session-start")
	agent.next(t, "prepare-attempt")
	agent.next(t, "prepare-attempt")
	var plan CandidatePlan
	client.readJSON(t, &plan)
	var winner, loser Candidate
	for _, c := range plan.Candidates {
		if c.Path == "wss-relay" {
			winner = c
		}
		if c.Path == "wt-relay" {
			loser = c
		}
	}
	if winner.AttemptID == "" || loser.AttemptID == "" {
		t.Fatalf("missing relayed candidates %+v", plan.Candidates)
	}

	if err := client.conn.WriteJSON(FailureReport{
		Type: "failure-report", RelaySessionID: plan.RelaySessionID, ClientSessionID: "cs_complete",
		AttemptID: loser.AttemptID, FailureClass: "transport", Code: "timeout",
	}); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, "failure token release", func() bool {
		svc.Relay.mu.Lock()
		defer svc.Relay.mu.Unlock()
		return len(svc.Relay.clientTokens) == 1 && len(svc.Relay.agentTokens) == 1
	})

	if err := client.conn.WriteJSON(ConnectComplete{
		Type: "connect-complete", RelaySessionID: plan.RelaySessionID, ClientSessionID: "cs_complete", AttemptID: winner.AttemptID,
	}); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, "connect-complete", func() bool {
		svc.Relay.mu.Lock()
		defer svc.Relay.mu.Unlock()
		s := svc.Relay.sessions[plan.RelaySessionID]
		return s != nil && s.completedAttempt == winner.AttemptID && len(svc.Relay.clientTokens) == 1 && len(svc.Relay.agentTokens) == 1
	})
}

func TestSessionCloseForwardedToAgent(t *testing.T) {
	f := setupRelayedWSS(t, nil)
	if err := f.client.conn.WriteJSON(SessionClose{
		Type: "session-close", RelaySessionID: f.plan.RelaySessionID, ClientSessionID: "cs_wss",
		AttemptID: f.cand.AttemptID, Reason: "user-disconnect",
	}); err != nil {
		t.Fatal(err)
	}
	raw := f.agent.next(t, "session-close")
	var msg SessionClose
	if err := json.Unmarshal(raw, &msg); err != nil {
		t.Fatal(err)
	}
	if msg.RelaySessionID != f.plan.RelaySessionID || msg.AttemptID != f.cand.AttemptID || msg.Reason != "user-disconnect" {
		t.Fatalf("bad forwarded session-close %+v", msg)
	}
}

func TestDefaultICEServersIncludeTCP443Turns(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PublicHost = "relay.example"
	cfg.PublicWTURL = "https://relay.example"
	cfg.PublicWSSURL = "wss://relay.example"
	cfg.ClientTokens = map[string]string{"client": "subject"}
	cfg.EnrollmentTokens = map[string]string{"enroll": "host_test"}
	r, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	servers := r.issueICEServers(&relaySession{id: "rs_test", subject: "subject"})
	found := false
	for _, srv := range servers {
		for _, u := range srv.URLs {
			if u == "turns:relay.example:443?transport=tcp" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("missing mandatory TCP443 TURNS URL: %+v", servers)
	}
}

func TestWSSRelayAuthOversizedPreludeRejected(t *testing.T) {
	f := setupRelayedWSS(t, nil)
	conn := dialWS(t, wsBaseURL(f.svc)+"/v1/client/ws", nil)
	oversized := make([]byte, HandshakeMaxSize+1)
	copy(oversized, []byte(`{"type":"relay-auth"`))
	// The server may close while the client is still writing; either outcome is
	// fine as long as the connection is not admitted.
	_ = conn.WriteMessage(websocket.TextMessage, oversized)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err := conn.ReadMessage()
	if err == nil {
		t.Fatalf("oversized relay-auth prelude remained open")
	}
}

func TestPairingUploadReadDeadline(t *testing.T) {
	svc := startTestService(t, nil)
	registerTestAgent(t, svc, nil)
	conn, err := tls.Dial("tcp", svc.HTTPSAddr(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	request := "POST /v1/hosts/" + testHostID + "/pair/v1/start HTTP/1.1\r\n" +
		"Host: " + svc.HTTPSAddr() + "\r\n" +
		"Authorization: Bearer " + testClientToken + "\r\n" +
		"Content-Length: 16\r\n\r\n" +
		"x"
	if _, err := conn.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	rsp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read pairing response: %v", err)
	}
	defer rsp.Body.Close()
	if rsp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("pairing slow upload status %d want %d", rsp.StatusCode, http.StatusRequestTimeout)
	}
}

func TestDisabledTURNIssuesNoICEServers(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableTURN = false
	cfg.ClientTokens = map[string]string{"client": "subject"}
	cfg.EnrollmentTokens = map[string]string{"enroll": "host_test"}
	r, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	servers := r.issueICEServers(&relaySession{id: "rs_test", subject: "subject"})
	if len(servers) != 0 {
		t.Fatalf("disabled TURN issued unusable ICE servers: %+v", servers)
	}
}

func TestTCPOnlyTURNICEConfigurationIsUsable(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PublicHost = "relay.example"
	cfg.TURNUDPAddr = ""
	cfg.TURNTLSAddr = ""
	cfg.TCPDemuxAddr = ""
	cfg.ClientTokens = map[string]string{"client": "subject"}
	cfg.EnrollmentTokens = map[string]string{"enroll": "host_test"}
	r, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	servers := r.issueICEServers(&relaySession{id: "rs_test", subject: "subject"})
	if len(servers) != 1 || len(servers[0].URLs) != 1 || servers[0].URLs[0] != "turn:relay.example:3478?transport=tcp" {
		t.Fatalf("TCP-only TURN ICE servers unusable: %+v", servers)
	}
	if servers[0].Username == "" || servers[0].Credential == "" {
		t.Fatalf("TCP-only TURN ICE server missing credentials: %+v", servers[0])
	}
}

func TestFailureReportForCompletedWinnerReleasesSession(t *testing.T) {
	svc := startTestService(t, func(cfg *Config) { cfg.WTAddr = "127.0.0.1:0" })
	agent := registerTestAgent(t, svc, nil)
	client := connectSignaling(t, svc)
	if err := client.conn.WriteJSON(ConnectMessage{
		Type: "connect", HostID: testHostID, ClientSessionID: "cs_winner_failure", Capabilities: []string{"wt", "wss"},
	}); err != nil {
		t.Fatal(err)
	}
	agent.next(t, "session-start")
	var plan CandidatePlan
	client.readJSON(t, &plan)
	if len(plan.Candidates) == 0 {
		t.Fatalf("empty candidate plan")
	}
	winner := plan.Candidates[0]
	if err := client.conn.WriteJSON(ConnectComplete{
		Type: "connect-complete", RelaySessionID: plan.RelaySessionID,
		ClientSessionID: "cs_winner_failure", AttemptID: winner.AttemptID,
	}); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, "winner completion", func() bool {
		svc.Relay.mu.Lock()
		defer svc.Relay.mu.Unlock()
		s := svc.Relay.sessions[plan.RelaySessionID]
		return s != nil && s.completedAttempt == winner.AttemptID
	})
	if err := client.conn.WriteJSON(FailureReport{
		Type: "failure-report", RelaySessionID: plan.RelaySessionID, ClientSessionID: "cs_winner_failure",
		AttemptID: winner.AttemptID, FailureClass: "transport", Code: "timeout",
	}); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, "completed winner failure release", func() bool {
		svc.Relay.mu.Lock()
		defer svc.Relay.mu.Unlock()
		return svc.Relay.sessions[plan.RelaySessionID] == nil
	})
}

func TestSignalingStaleSocketTimesOut(t *testing.T) {
	svc := startTestService(t, func(cfg *Config) { cfg.HeartbeatInterval = 50 * time.Millisecond })
	client := connectSignaling(t, svc)
	defer client.conn.Close()
	// Do not read again. A live WebSocket peer processes ping/pong while reading;
	// a network-loss stale peer cannot. The server must bound that state instead
	// of leaving the dead socket registered forever.
	waitForCondition(t, "stale signaling socket timeout", func() bool {
		svc.Relay.mu.Lock()
		defer svc.Relay.mu.Unlock()
		return len(svc.Relay.signalingClients) == 0
	})
}

func TestWSSEmptyMessageSurvivesSourceIdleGap(t *testing.T) {
	f := setupRelayedWSS(t, func(cfg *Config) { cfg.WriteStallTimeout = 50 * time.Millisecond })
	client := dialClientDataWS(t, f.svc, relayAuthFor(f))
	agent := dialAgentDataWS(t, f.svc, f.prep.AgentDataToken)

	if err := client.WriteMessage(websocket.BinaryMessage, []byte{1}); err != nil {
		t.Fatal(err)
	}
	_ = agent.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, b, err := agent.ReadMessage()
	if err != nil {
		t.Fatalf("agent read first message: %v", err)
	}
	if mt != websocket.BinaryMessage || len(b) != 1 || b[0] != 1 {
		t.Fatalf("bad first message type=%d body=%v", mt, b)
	}

	time.Sleep(100 * time.Millisecond)
	if err := client.WriteMessage(websocket.BinaryMessage, nil); err != nil {
		t.Fatal(err)
	}
	_ = agent.SetReadDeadline(time.Now().Add(2 * time.Second))
	mt, b, err = agent.ReadMessage()
	if err != nil {
		t.Fatalf("agent read empty message after source idle gap: %v", err)
	}
	if mt != websocket.BinaryMessage || len(b) != 0 {
		t.Fatalf("bad empty message type=%d body=%v", mt, b)
	}
}

func TestConnectCompleteRejectsClosedAttempt(t *testing.T) {
	f := setupRelayedWSS(t, nil)
	f.svc.Relay.mu.Lock()
	s := f.svc.Relay.sessions[f.plan.RelaySessionID]
	if s == nil {
		f.svc.Relay.mu.Unlock()
		t.Fatal("relay session missing")
	}
	att := s.attempts[f.cand.AttemptID]
	if att == nil {
		f.svc.Relay.mu.Unlock()
		t.Fatal("relay attempt missing")
	}
	att.closed.Store(true)
	f.svc.Relay.mu.Unlock()

	if err := f.client.conn.WriteJSON(ConnectComplete{
		Type: "connect-complete", RelaySessionID: f.plan.RelaySessionID,
		ClientSessionID: "cs_wss", AttemptID: f.cand.AttemptID,
	}); err != nil {
		t.Fatal(err)
	}
	var errmsg ErrorMessage
	f.client.readJSON(t, &errmsg)
	if errmsg.Type != "error" || errmsg.InResponseTo != "connect-complete" || errmsg.Code != "bad-request" {
		t.Fatalf("closed attempt completion response %+v", errmsg)
	}

	f.svc.Relay.mu.Lock()
	s = f.svc.Relay.sessions[f.plan.RelaySessionID]
	if s == nil || s.completedAttempt != "" {
		f.svc.Relay.mu.Unlock()
		t.Fatalf("closed attempt became completed: %+v", s)
	}
	s.expiresAt = time.Now().Add(-time.Second)
	f.svc.Relay.mu.Unlock()
	f.svc.Relay.expireOnce()
	f.svc.Relay.mu.Lock()
	defer f.svc.Relay.mu.Unlock()
	if f.svc.Relay.sessions[f.plan.RelaySessionID] != nil {
		t.Fatal("uncompleted closed-attempt session did not remain expirable")
	}
}
