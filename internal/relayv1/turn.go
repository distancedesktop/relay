package relayv1

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/turn/v5"
)

const turnCredentialLifetime = 10 * time.Minute

type turnCredential struct {
	username       string
	password       string
	subject        string
	relaySessionID string
	expiresAt      time.Time
}

func portOrDefault(addr, fallback string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" || port == "0" {
		return fallback
	}
	return port
}

func (r *Relay) issueICEServers(s *relaySession) []ICEServer {
	host := r.cfg.PublicHost
	if host == "" {
		host = "localhost"
	}
	out := []ICEServer{}
	if !r.cfg.EnableTURN {
		return out
	}
	if r.cfg.TURNUDPAddr != "" {
		out = append(out, ICEServer{URLs: []string{"stun:" + net.JoinHostPort(host, portOrDefault(r.cfg.TURNUDPAddr, "3478"))}})
	}
	cred := &turnCredential{
		username:       randomID("turnu_"),
		password:       randomToken("turnp_"),
		subject:        s.subject,
		relaySessionID: s.id,
		expiresAt:      nowUTC().Add(turnCredentialLifetime),
	}
	r.mu.Lock()
	r.turnCredentials[cred.username] = cred
	r.mu.Unlock()
	if r.cfg.TURNUDPAddr != "" {
		turnUDP := "turn:" + net.JoinHostPort(host, portOrDefault(r.cfg.TURNUDPAddr, "3478"))
		out = append(out, ICEServer{URLs: []string{turnUDP}, Username: cred.username, Credential: cred.password})
	}
	if r.cfg.TURNTCPAddr != "" {
		turnTCP := "turn:" + net.JoinHostPort(host, portOrDefault(r.cfg.TURNTCPAddr, "3478")) + "?transport=tcp"
		out = append(out, ICEServer{URLs: []string{turnTCP}, Username: cred.username, Credential: cred.password})
	}
	turnsPort := ""
	if r.cfg.TCPDemuxAddr != "" {
		turnsPort = portOrDefault(r.cfg.TCPDemuxAddr, "443")
	} else if r.cfg.TURNTLSAddr != "" {
		turnsPort = portOrDefault(r.cfg.TURNTLSAddr, "5349")
	}
	if turnsPort != "" {
		turnsTCP := "turns:" + net.JoinHostPort(host, turnsPort) + "?transport=tcp"
		out = append(out, ICEServer{URLs: []string{turnsTCP}, Username: cred.username, Credential: cred.password})
	}
	return out
}

func (r *Relay) turnAuth(ra *turn.RequestAttributes) (string, []byte, bool) {
	if ra == nil || ra.Realm != r.cfg.TURNRealm {
		return "", nil, false
	}
	r.mu.Lock()
	cred := r.turnCredentials[ra.Username]
	r.mu.Unlock()
	if cred == nil {
		return "", nil, false
	}
	// Pion v5 exposes the TURN method before authentication. New allocations
	// stop exactly at credential issuance expiry, while Refresh,
	// CreatePermission, and ChannelBind remain usable for allocations that
	// already exist. Pion validates the allocation five-tuple and user ID for
	// those methods after authentication.
	if nowUTC().After(cred.expiresAt) && ra.Method == stun.MethodAllocate {
		return "", nil, false
	}
	return ra.Username, turn.GenerateAuthKey(ra.Username, ra.Realm, cred.password), true
}

func cidrMust(cidr string) *net.IPNet {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return n
}

var defaultTURNDenyCIDRs = []*net.IPNet{
	cidrMust("0.0.0.0/8"),
	cidrMust("10.0.0.0/8"),
	cidrMust("100.64.0.0/10"),
	cidrMust("127.0.0.0/8"),
	cidrMust("169.254.0.0/16"),
	cidrMust("172.16.0.0/12"),
	cidrMust("192.0.0.0/24"),
	cidrMust("192.168.0.0/16"),
	cidrMust("224.0.0.0/4"),
	cidrMust("240.0.0.0/4"),
	cidrMust("::/128"),
	cidrMust("::1/128"),
	cidrMust("fc00::/7"),
	cidrMust("fe80::/10"),
	cidrMust("ff00::/8"),
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (r *Relay) allowTURNPeer(_ net.Addr, peerIP net.IP) bool {
	if peerIP == nil {
		return false
	}
	if ipInNets(peerIP, r.cfg.turnAllowNets) {
		return true
	}
	if peerIP.IsLoopback() || peerIP.IsLinkLocalUnicast() || peerIP.IsLinkLocalMulticast() ||
		peerIP.IsMulticast() || peerIP.IsUnspecified() || peerIP.IsPrivate() {
		return false
	}
	if ipInNets(peerIP, defaultTURNDenyCIDRs) || ipInNets(peerIP, r.cfg.turnInternalNets) {
		return false
	}
	return true
}

type turnAllocationKey struct {
	sourceNetwork      string
	source             string
	destinationNetwork string
	destination        string
}

func makeTURNAllocationKey(source, destination net.Addr) turnAllocationKey {
	key := turnAllocationKey{}
	if source != nil {
		key.sourceNetwork = source.Network()
		key.source = source.String()
	}
	if destination != nil {
		key.destinationNetwork = destination.Network()
		key.destination = destination.String()
	}
	return key
}

type trackedTURNAllocation struct {
	conn      net.PacketConn
	username  string
	sessionID string
	key       turnAllocationKey
}

// turnAllocationTracker owns the relayed UDP sockets created for TURN
// allocations. Pion intentionally does not expose its allocation manager, so
// the relay tracks sockets at the relay-address-generator boundary and uses
// Pion's allocation events to bind them back to relay sessions.
type turnAllocationTracker struct {
	mu          sync.Mutex
	allocations map[int]*trackedTURNAllocation // keyed by relay UDP port
}

func newTurnAllocationTracker() *turnAllocationTracker {
	return &turnAllocationTracker{allocations: make(map[int]*trackedTURNAllocation)}
}

func turnAddrPort(addr net.Addr) (int, bool) {
	if udp, ok := addr.(*net.UDPAddr); ok {
		return udp.Port, true
	}
	_, text, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0, false
	}
	port, err := strconv.Atoi(text)
	return port, err == nil
}

func (t *turnAllocationTracker) addConn(conn net.PacketConn) net.PacketConn {
	if t == nil {
		return conn
	}
	udp, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return conn
	}
	tracked := &trackedTURNPacketConn{PacketConn: conn, tracker: t, port: udp.Port}
	t.mu.Lock()
	t.allocations[udp.Port] = &trackedTURNAllocation{conn: tracked}
	t.mu.Unlock()
	return tracked
}

func (t *turnAllocationTracker) associate(username, sessionID string, source, destination, relayAddr net.Addr) {
	if t == nil {
		return
	}
	port, ok := turnAddrPort(relayAddr)
	if !ok {
		return
	}
	t.mu.Lock()
	if alloc := t.allocations[port]; alloc != nil {
		alloc.username = username
		alloc.sessionID = sessionID
		alloc.key = makeTURNAllocationKey(source, destination)
	}
	t.mu.Unlock()
}

func (t *turnAllocationTracker) deleteByPort(port int) {
	if t == nil {
		return
	}
	t.mu.Lock()
	delete(t.allocations, port)
	t.mu.Unlock()
}

func (t *turnAllocationTracker) deleteByTuple(username string, source, destination net.Addr) {
	if t == nil {
		return
	}
	key := makeTURNAllocationKey(source, destination)
	t.mu.Lock()
	for port, alloc := range t.allocations {
		if alloc.username == username && alloc.key == key {
			delete(t.allocations, port)
		}
	}
	t.mu.Unlock()
}

func (t *turnAllocationTracker) revokeSession(sessionID string) {
	if t == nil || sessionID == "" {
		return
	}
	t.mu.Lock()
	conns := make([]net.PacketConn, 0)
	for port, alloc := range t.allocations {
		if alloc.sessionID == sessionID {
			conns = append(conns, alloc.conn)
			delete(t.allocations, port)
		}
	}
	t.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func (t *turnAllocationTracker) hasAnyActiveAllocation(username string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, alloc := range t.allocations {
		if alloc.username == username {
			return true
		}
	}
	return false
}

func (t *turnAllocationTracker) count() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.allocations)
}

type trackedTURNPacketConn struct {
	net.PacketConn
	tracker *turnAllocationTracker
	port    int
	once    sync.Once
	err     error
}

func (c *trackedTURNPacketConn) Close() error {
	c.once.Do(func() {
		c.tracker.deleteByPort(c.port)
		c.err = c.PacketConn.Close()
	})
	return c.err
}

// trackingRelayAddressGenerator is RelayAddressGeneratorStatic plus ownership
// tracking. It still allocates one OS UDP socket per TURN allocation, but keeps
// enough metadata for the relay to revoke that socket when its session ends.
type trackingRelayAddressGenerator struct {
	relayIP  net.IP
	listenIP string
	tracker  *turnAllocationTracker
}

func (g *trackingRelayAddressGenerator) Validate() error {
	if g.relayIP == nil || g.listenIP == "" || g.tracker == nil {
		return errors.New("invalid tracking TURN relay address generator")
	}
	return nil
}

func (g *trackingRelayAddressGenerator) AllocatePacketConn(conf turn.AllocateListenerConfig) (net.PacketConn, net.Addr, error) {
	if conf.Network != "udp4" {
		return nil, nil, fmt.Errorf("TURN relay allocation network %s is unsupported; only IPv4 UDP is available", conf.Network)
	}
	conn, err := net.ListenPacket(conf.Network, net.JoinHostPort(g.listenIP, strconv.Itoa(conf.RequestedPort)))
	if err != nil {
		return nil, nil, err
	}
	udp, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = conn.Close()
		return nil, nil, errors.New("TURN relay packet connection is not UDP")
	}
	tracked := g.tracker.addConn(conn)
	relayAddr := *udp
	relayAddr.IP = g.relayIP
	return tracked, &relayAddr, nil
}

func (g *trackingRelayAddressGenerator) AllocateListener(turn.AllocateListenerConfig) (net.Listener, net.Addr, error) {
	return nil, nil, errors.New("TCP TURN relay allocations are not supported")
}

func (g *trackingRelayAddressGenerator) AllocateConn(turn.AllocateConnConfig) (net.Conn, error) {
	return nil, errors.New("TCP TURN relay connections are not supported")
}

type TurnService struct {
	server  *turn.Server
	closers []ioCloser
}

type ioCloser interface{ Close() error }

func (s *TurnService) Close() error {
	var err error
	if s.server != nil {
		err = s.server.Close()
	}
	for _, c := range s.closers {
		if e := c.Close(); err == nil {
			err = e
		}
	}
	return err
}

func firstUsableIPv4() net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return net.IPv4(127, 0, 0, 1)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch a := addr.(type) {
			case *net.IPNet:
				ip = a.IP
			case *net.IPAddr:
				ip = a.IP
			}
			if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() {
				return ip4
			}
		}
	}
	return net.IPv4(127, 0, 0, 1)
}

// StartTURN starts the v1 TURN listeners configured in cfg. extraTLSListener is
// the already TLS-terminated stun.turn side of the shared TCP-443 demultiplexer.
func (r *Relay) StartTURN(tlsConf *tls.Config, extraTLSListener net.Listener) (*TurnService, error) {
	if !r.cfg.EnableTURN {
		return &TurnService{}, nil
	}
	relayIP := net.ParseIP(r.cfg.TURNRelayIP)
	if relayIP == nil {
		relayIP = firstUsableIPv4()
	}
	listenIP := "0.0.0.0"
	gen := &trackingRelayAddressGenerator{relayIP: relayIP, listenIP: listenIP, tracker: r.turnTracker}
	permission := turn.PermissionHandler(r.allowTURNPeer)
	packetConfigs := []turn.PacketConnConfig{}
	listenerConfigs := []turn.ListenerConfig{}
	closers := []ioCloser{}

	if r.cfg.TURNUDPAddr != "" {
		pc, err := net.ListenPacket("udp", r.cfg.TURNUDPAddr)
		if err != nil {
			return nil, fmt.Errorf("TURN UDP listen: %w", err)
		}
		closers = append(closers, pc)
		packetConfigs = append(packetConfigs, turn.PacketConnConfig{
			PacketConn: pc, RelayAddressGenerator: gen, PermissionHandler: permission,
		})
	}
	if r.cfg.TURNTCPAddr != "" {
		ln, err := net.Listen("tcp", r.cfg.TURNTCPAddr)
		if err != nil {
			for _, c := range closers {
				_ = c.Close()
			}
			return nil, fmt.Errorf("TURN TCP listen: %w", err)
		}
		closers = append(closers, ln)
		listenerConfigs = append(listenerConfigs, turn.ListenerConfig{
			Listener: ln, RelayAddressGenerator: gen, PermissionHandler: permission,
		})
	}
	if r.cfg.TURNTLSAddr != "" {
		ln, err := net.Listen("tcp", r.cfg.TURNTLSAddr)
		if err != nil {
			for _, c := range closers {
				_ = c.Close()
			}
			return nil, fmt.Errorf("TURN TLS listen: %w", err)
		}
		tlsLn := newEagerTLSListener(ln, tlsConf)
		closers = append(closers, tlsLn)
		listenerConfigs = append(listenerConfigs, turn.ListenerConfig{
			Listener: tlsLn, RelayAddressGenerator: gen, PermissionHandler: permission,
		})
	}
	if extraTLSListener != nil {
		listenerConfigs = append(listenerConfigs, turn.ListenerConfig{
			Listener: extraTLSListener, RelayAddressGenerator: gen, PermissionHandler: permission,
		})
	}
	if len(packetConfigs) == 0 && len(listenerConfigs) == 0 {
		return nil, errors.New("TURN enabled but no TURN listener configured")
	}
	server, err := turn.NewServer(turn.ServerConfig{
		Realm:               r.cfg.TURNRealm,
		AuthHandler:         r.turnAuth,
		StrictAddressFamily: true,
		PacketConnConfigs:   packetConfigs,
		ListenerConfigs:     listenerConfigs,
		EventHandler: turn.EventHandler{
			OnAllocationCreated: func(srcAddr, dstAddr net.Addr, _, username, _ string, relayAddr net.Addr, _ int) {
				r.mu.Lock()
				cred := r.turnCredentials[username]
				r.mu.Unlock()
				if cred != nil {
					r.turnTracker.associate(username, cred.relaySessionID, srcAddr, dstAddr, relayAddr)
				}
			},
			OnAllocationDeleted: func(srcAddr, dstAddr net.Addr, _, username, _ string) {
				r.turnTracker.deleteByTuple(username, srcAddr, dstAddr)
			},
		},
	})
	if err != nil {
		for _, c := range closers {
			_ = c.Close()
		}
		return nil, err
	}
	return &TurnService{server: server, closers: closers}, nil
}
