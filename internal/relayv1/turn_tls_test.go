package relayv1

import (
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/distancedesktop/relay/internal/certs"
)

type trackedTLSListener struct {
	net.Listener
	mu    sync.Mutex
	conns map[*trackedTLSConn]struct{}
}

type trackedTLSConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *trackedTLSConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

func (l *trackedTLSListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tracked := &trackedTLSConn{Conn: conn, closed: make(chan struct{})}
	l.mu.Lock()
	l.conns[tracked] = struct{}{}
	l.mu.Unlock()
	return tracked, nil
}

func (l *trackedTLSListener) allClosed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for conn := range l.conns {
		select {
		case <-conn.closed:
		default:
			return false
		}
	}
	return true
}

func TestEagerTLSListenerClosesFailedHandshakes(t *testing.T) {
	generated, err := certs.SelfSigned("turn-test")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracked := &trackedTLSListener{Listener: raw, conns: make(map[*trackedTLSConn]struct{})}
	listener := newEagerTLSListener(tracked, &tls.Config{Certificates: []tls.Certificate{generated.TLS}})
	defer listener.Close()

	good, err := tls.Dial("tcp", raw.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept successful handshake: %v", err)
	}
	if _, ok := accepted.(*tls.Conn); !ok {
		t.Fatalf("successful connection type %T hides TLS state", accepted)
	}
	_ = accepted.Close()
	_ = good.Close()

	for i := 0; i < 25; i++ {
		conn, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write([]byte("this is not a TLS handshake")); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
	waitForCondition(t, "failed TLS handshakes close", tracked.allClosed)
	select {
	case <-time.After(100 * time.Millisecond):
	case <-listener.done:
		t.Fatalf("listener closed unexpectedly")
	}
}
