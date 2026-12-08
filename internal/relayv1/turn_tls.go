package relayv1

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"
)

// eagerTLSListener performs TLS handshakes before exposing accepted connections
// to its consumer. Pion v5 type-asserts accepted connections to *tls.Conn and
// returns without closing them when its own eager handshake fails, so failed
// handshakes must never reach Pion. Successful connections remain *tls.Conn,
// preserving the connection state Pion exposes to TURN authentication.
type eagerTLSListener struct {
	inner  net.Listener
	config *tls.Config

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	acceptCh  chan net.Conn
	closeOnce sync.Once
}

func newEagerTLSListener(inner net.Listener, config *tls.Config) *eagerTLSListener {
	ctx, cancel := context.WithCancel(context.Background())
	l := &eagerTLSListener{
		inner: inner, config: config.Clone(), ctx: ctx, cancel: cancel,
		done: make(chan struct{}), acceptCh: make(chan net.Conn),
	}
	go l.acceptLoop()
	return l
}

func (l *eagerTLSListener) acceptLoop() {
	for {
		raw, err := l.inner.Accept()
		if err != nil {
			return
		}
		go l.handshake(raw)
	}
}

func (l *eagerTLSListener) handshake(raw net.Conn) {
	conn := tls.Server(raw, l.config)
	ctx, cancel := context.WithTimeout(l.ctx, 10*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return
	}
	select {
	case l.acceptCh <- conn:
	case <-l.done:
		_ = conn.Close()
	}
}

func (l *eagerTLSListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.acceptCh:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *eagerTLSListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		l.cancel()
		err = l.inner.Close()
	})
	return err
}

func (l *eagerTLSListener) Addr() net.Addr { return l.inner.Addr() }
