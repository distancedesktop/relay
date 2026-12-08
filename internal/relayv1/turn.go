package relayv1

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/pion/turn/v4"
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
	if r.cfg.TURNUDPAddr != "" {
		out = append(out, ICEServer{URLs: []string{"stun:" + net.JoinHostPort(host, portOrDefault(r.cfg.TURNUDPAddr, "3478"))}})
	}
	if !r.cfg.EnableTURN {
		return out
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

func (r *Relay) turnAuth(username, realm string, _ net.Addr) ([]byte, bool) {
	if realm != r.cfg.TURNRealm {
		return nil, false
	}
	r.mu.Lock()
	cred := r.turnCredentials[username]
	r.mu.Unlock()
	if cred == nil {
		return nil, false
	}
	// Pion invokes AuthHandler on the long-term credential path without saying
	// whether this is Allocate or a Refresh/permission/channel operation on an
	// existing allocation. To avoid violating the requirement that existing
	// allocations remain refreshable, the key remains usable for one normal
	// allocation lifetime after issuance expiry. The tradeoff is documented in
	// README: new allocations are not precisely cut off at issuance expiry.
	if nowUTC().After(cred.expiresAt.Add(10 * time.Minute)) {
		return nil, false
	}
	return turn.GenerateAuthKey(username, realm, cred.password), true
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
	gen := &turn.RelayAddressGeneratorStatic{RelayAddress: relayIP, Address: listenIP}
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
		tlsLn := tls.NewListener(ln, tlsConf.Clone())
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
		Realm:             r.cfg.TURNRealm,
		AuthHandler:       r.turnAuth,
		PacketConnConfigs: packetConfigs,
		ListenerConfigs:   listenerConfigs,
	})
	if err != nil {
		for _, c := range closers {
			_ = c.Close()
		}
		return nil, err
	}
	return &TurnService{server: server, closers: closers}, nil
}
