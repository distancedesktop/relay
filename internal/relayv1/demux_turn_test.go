package relayv1

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	stunv4 "github.com/pion/stun/v4"
	"github.com/pion/turn/v5"
)

func netParseIPTest(t *testing.T, s string) net.IP {
	t.Helper()
	ip := net.ParseIP(s)
	if ip == nil {
		t.Fatalf("bad test IP %s", s)
	}
	return ip
}

func startDemuxService(t *testing.T) *Service {
	t.Helper()
	return startTestService(t, func(cfg *Config) {
		cfg.HTTPSAddr = ""
		cfg.TCPDemuxAddr = "127.0.0.1:0"
	})
}

func tlsDialTest(t *testing.T, addr string, protos []string) *tls.Conn {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: protos})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestTCPDemuxHTTPALPNAndNoALPN(t *testing.T) {
	svc := startDemuxService(t)
	addr := svc.HTTPSAddr()

	for name, protos := range map[string][]string{
		"http1-alpn": {"http/1.1"},
		"no-alpn":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			conn := tlsDialTest(t, addr, protos)
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, err := fmt.Fprintf(conn, "GET /v1/hosts HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", addr)
			if err != nil {
				t.Fatal(err)
			}
			rsp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("read HTTP response: %v", err)
			}
			rsp.Body.Close()
			if rsp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("HTTP status %d want 401", rsp.StatusCode)
			}
		})
	}
}

func TestTCPDemuxTURNALPNAndNoALPN(t *testing.T) {
	svc := startDemuxService(t)
	addr := svc.HTTPSAddr()

	for name, protos := range map[string][]string{
		"turn-alpn": {"stun.turn"},
		"no-alpn":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			conn := tlsDialTest(t, addr, protos)
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			msg := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
			if _, err := conn.Write(msg.Raw); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 20)
			if _, err := conn.Read(buf); err != nil {
				t.Fatalf("read STUN response: %v", err)
			}
			if !stunMagic(buf) {
				t.Fatalf("response is not STUN: %x", buf)
			}
			if buf[0] != 0x01 || buf[1] != 0x01 {
				t.Fatalf("STUN response type %x %x, want binding success", buf[0], buf[1])
			}
		})
	}
}

func TestTURNPeerDenyRules(t *testing.T) {
	cfg := testConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	denied := []string{"127.0.0.1", "10.1.2.3", "192.168.1.10", "169.254.169.254", "100.64.1.1", "224.0.0.1", "::1", "fe80::1", "fc00::1", "ff02::1"}
	for _, s := range denied {
		ip := netParseIPTest(t, s)
		if r.allowTURNPeer(nil, ip) {
			t.Fatalf("%s was not denied", s)
		}
	}
	if !r.allowTURNPeer(nil, netParseIPTest(t, "8.8.8.8")) {
		t.Fatalf("public peer denied")
	}
}

func freeUDPTestAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func TestTURNAllocationWithIssuedCredential(t *testing.T) {
	turnAddr := freeUDPTestAddr(t)
	svc := startTestService(t, func(cfg *Config) {
		cfg.TURNUDPAddr = turnAddr
		cfg.TURNRelayIP = "127.0.0.1"
	})
	s := &relaySession{id: randomID("rs_"), subject: "user@example.com"}
	servers := svc.Relay.issueICEServers(s)
	var username, credential string
	for _, ice := range servers {
		if ice.Username != "" {
			username, credential = ice.Username, ice.Credential
			break
		}
	}
	if username == "" || credential == "" {
		t.Fatalf("no TURN credential issued: %+v", servers)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: turnAddr, TURNServerAddr: turnAddr,
		Username: username, Password: credential, Realm: svc.Relay.cfg.TURNRealm,
		Conn: pc,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Listen(); err != nil {
		t.Fatalf("TURN client listen: %v", err)
	}
	relayConn, err := client.Allocate()
	if err != nil {
		t.Fatalf("TURN allocate: %v", err)
	}
	defer relayConn.Close()
	if relayConn.LocalAddr() == nil {
		t.Fatalf("allocation missing relayed address")
	}
	waitForCondition(t, "TURN allocation session tracking", func() bool {
		svc.Relay.turnTracker.mu.Lock()
		defer svc.Relay.turnTracker.mu.Unlock()
		for _, alloc := range svc.Relay.turnTracker.allocations {
			if alloc.sessionID == s.id && alloc.username == username {
				return true
			}
		}
		return false
	})
	svc.Relay.mu.Lock()
	svc.Relay.sessions[s.id] = s
	svc.Relay.mu.Unlock()
	svc.Relay.removeSession(s.id)
	waitForCondition(t, "TURN allocation revocation", func() bool {
		return svc.Relay.turnTracker.count() == 0
	})

	badPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	badClient, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: turnAddr, TURNServerAddr: turnAddr,
		Username: username, Password: "wrong", Realm: svc.Relay.cfg.TURNRealm,
		Conn: badPC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer badClient.Close()
	if err := badClient.Listen(); err != nil {
		t.Fatal(err)
	}
	if _, err := badClient.Allocate(); err == nil {
		t.Fatalf("TURN allocate succeeded with wrong credential")
	}
}

func TestTURNAllocationRevocationClosesRelaySocket(t *testing.T) {
	tracker := newTurnAllocationTracker()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracked := tracker.addConn(pc)
	port := pc.LocalAddr().(*net.UDPAddr).Port
	tracker.associate("turnu_test", "rs_test", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3478}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if tracker.count() != 1 {
		t.Fatalf("tracked allocation count %d want 1", tracker.count())
	}
	tracker.revokeSession("rs_test")
	if tracker.count() != 0 {
		t.Fatalf("tracked allocation count after revoke %d want 0", tracker.count())
	}
	_ = tracked.SetDeadline(time.Now().Add(time.Second))
	if _, err := tracked.WriteTo([]byte{1}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); err == nil {
		t.Fatalf("revoked relay socket still writes")
	}
}

func TestTURNAuthExpiryDistinguishesAllocateFromRefresh(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TURNRealm = "test-realm"
	cfg.ClientTokens = map[string]string{"client-token": "sub_test"}
	cfg.EnrollmentTokens = map[string]string{"enroll-token": testHostID}
	r, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	src := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 5000}
	cred := &turnCredential{
		username: "turnu_expiry", password: "secret", relaySessionID: "rs_expiry",
		expiresAt: nowUTC().Add(-time.Second),
	}
	r.mu.Lock()
	r.turnCredentials[cred.username] = cred
	r.mu.Unlock()
	attrs := &turn.RequestAttributes{
		Username: cred.username, Realm: cfg.TURNRealm, SrcAddr: src, Method: stunv4.MethodAllocate,
	}
	if _, _, ok := r.turnAuth(attrs); ok {
		t.Fatalf("new allocation accepted after credential expiry")
	}
	attrs.Method = stunv4.MethodRefresh
	if _, _, ok := r.turnAuth(attrs); !ok {
		t.Fatalf("allocation refresh rejected after credential expiry")
	}
	attrs.Method = stunv4.MethodCreatePermission
	if _, _, ok := r.turnAuth(attrs); !ok {
		t.Fatalf("allocation permission refresh rejected after credential expiry")
	}
	cred.expiresAt = nowUTC().Add(time.Minute)
	attrs.Method = stunv4.MethodAllocate
	if _, _, ok := r.turnAuth(attrs); !ok {
		t.Fatalf("unexpired allocation request rejected")
	}
}

func TestTURNAllocationDeleteDoesNotUntrackOtherTransport(t *testing.T) {
	tracker := newTurnAllocationTracker()
	username := "turnu_shared"
	udpSrc := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 5000}
	tcpSrc := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 5000}
	udpDst := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 3478}
	tcpDst := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 20), Port: 3478}
	tracker.allocations[45001] = &trackedTURNAllocation{
		username: username, sessionID: "rs_udp", key: makeTURNAllocationKey(udpSrc, udpDst),
	}
	tracker.allocations[45002] = &trackedTURNAllocation{
		username: username, sessionID: "rs_tcp", key: makeTURNAllocationKey(tcpSrc, tcpDst),
	}

	tracker.deleteByTuple(username, udpSrc, udpDst)
	tracker.mu.Lock()
	_, udpExists := tracker.allocations[45001]
	_, tcpExists := tracker.allocations[45002]
	tracker.mu.Unlock()
	if udpExists {
		t.Fatalf("UDP allocation remained tracked after delete")
	}
	if !tcpExists {
		t.Fatalf("TCP allocation on same client ip:port was untracked by UDP delete")
	}
	if !tracker.hasAnyActiveAllocation(username) {
		t.Fatalf("surviving TCP allocation no longer retains credential")
	}
}

func allocateTURNForTest(t *testing.T, turnAddr, username, credential, realm string, packetConn net.PacketConn, family turn.RequestedAddressFamily) (net.PacketConn, error) {
	t.Helper()
	client, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: turnAddr, TURNServerAddr: turnAddr,
		Username: username, Password: credential, Realm: realm,
		Conn: packetConn, RequestedAddressFamily: family,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Listen(); err != nil {
		t.Fatalf("TURN client listen: %v", err)
	}
	return client.Allocate()
}

func testTURNCredential(t *testing.T, svc *Service) (string, string) {
	t.Helper()
	servers := svc.Relay.issueICEServers(&relaySession{id: randomID("rs_"), subject: "user@example.com"})
	for _, ice := range servers {
		if ice.Username != "" {
			return ice.Username, ice.Credential
		}
	}
	t.Fatalf("no TURN credential issued: %+v", servers)
	return "", ""
}

func freeUDP6TestAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func TestTURNIPv6ClientDefaultAllocationUsesIPv4(t *testing.T) {
	turnAddr := freeUDP6TestAddr(t)
	svc := startTestService(t, func(cfg *Config) {
		cfg.TURNUDPAddr = turnAddr
		cfg.TURNRelayIP = "127.0.0.1"
	})
	username, credential := testTURNCredential(t, svc)
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer pc.Close()
	// Pion's client only puts REQUESTED-ADDRESS-FAMILY on the wire for IPv6.
	// Requesting IPv4 therefore exercises the server's omitted-attribute default
	// while still using an IPv6 client-to-TURN-server transport.
	relayConn, err := allocateTURNForTest(t, turnAddr, username, credential, svc.Relay.cfg.TURNRealm, pc, turn.RequestedAddressFamilyIPv4)
	if err != nil {
		t.Fatalf("IPv6 TURN client omitted-family allocation failed: %v", err)
	}
	defer relayConn.Close()
	relayAddr, ok := relayConn.LocalAddr().(*net.UDPAddr)
	if !ok || relayAddr.IP.To4() == nil {
		t.Fatalf("omitted-family allocation relay addr %+v is not IPv4 UDP", relayConn.LocalAddr())
	}
}

func TestTURNExplicitIPv6AllocationRejected(t *testing.T) {
	turnAddr := freeUDPTestAddr(t)
	svc := startTestService(t, func(cfg *Config) {
		cfg.TURNUDPAddr = turnAddr
		cfg.TURNRelayIP = "127.0.0.1"
	})
	username, credential := testTURNCredential(t, svc)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if relayConn, err := allocateTURNForTest(t, turnAddr, username, credential, svc.Relay.cfg.TURNRealm, pc, turn.RequestedAddressFamilyIPv6); err == nil {
		_ = relayConn.Close()
		t.Fatalf("explicit IPv6 relay allocation succeeded despite IPv4-only relay pool")
	}
	if got := svc.Relay.turnTracker.count(); got != 0 {
		t.Fatalf("rejected IPv6 allocation retained %d relay sockets", got)
	}
}
