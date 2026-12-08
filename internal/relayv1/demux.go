package relayv1

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"time"
)

// chanListener is the in-process listener handed to either the HTTPS server or
// the TURN server after the shared TLS listener has classified a connection.
type chanListener struct {
	addr     net.Addr
	acceptCh chan net.Conn
	closeCh  chan struct{}
	once     sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, acceptCh: make(chan net.Conn, 64), closeCh: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closeCh) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

func (l *chanListener) enqueue(c net.Conn) bool {
	select {
	case l.acceptCh <- c:
		return true
	case <-l.closeCh:
		return false
	default:
		// Never let classification allocate an unbounded accepted-connection queue.
		return false
	}
}

type prefixTLSConn struct {
	*tls.Conn
	prefix io.Reader
}

func (c *prefixTLSConn) Read(b []byte) (int, error) {
	if c.prefix != nil {
		n, err := c.prefix.Read(b)
		if err == io.EOF {
			c.prefix = nil
			if n > 0 {
				return n, nil
			}
		} else {
			return n, err
		}
	}
	return c.Conn.Read(b)
}

// tlsDemux implements section 4.1: one TLS TCP endpoint routes h2/http/1.1 to
// HTTPS/WSS and stun.turn to TURN, with a decrypted-byte STUN cookie check when
// ALPN is absent.
type tlsDemux struct {
	raw     net.Listener
	tlsConf *tls.Config
	httpLn  *chanListener
	turnLn  *chanListener
	done    chan struct{}
	once    sync.Once
	wg      sync.WaitGroup
}

func newTLSDemux(raw net.Listener, tlsConf *tls.Config) *tlsDemux {
	conf := tlsConf.Clone()
	// stun.turn is RFC 7443. h2 and http/1.1 are the HTTP side. TURN clients that
	// offer no ALPN still work through the initial-byte classifier below.
	conf.NextProtos = []string{"h2", "http/1.1", "stun.turn"}
	d := &tlsDemux{
		raw: raw, tlsConf: conf,
		httpLn: newChanListener(raw.Addr()), turnLn: newChanListener(raw.Addr()),
		done: make(chan struct{}),
	}
	return d
}

func (d *tlsDemux) run() {
	for {
		c, err := d.raw.Accept()
		if err != nil {
			d.close()
			return
		}
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.classify(c)
		}()
	}
}

func stunMagic(b []byte) bool {
	return len(b) >= 8 && b[0]&0xc0 == 0 && b[4] == 0x21 && b[5] == 0x12 && b[6] == 0xa4 && b[7] == 0x42
}

func (d *tlsDemux) classify(raw net.Conn) {
	tlsConn := tls.Server(raw, d.tlsConf)
	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	var target *chanListener
	var classified net.Conn = tlsConn
	switch tlsConn.ConnectionState().NegotiatedProtocol {
	case "h2", "http/1.1":
		target = d.httpLn
	case "stun.turn":
		target = d.turnLn
	default:
		_ = tlsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		peek := make([]byte, 8)
		n, err := io.ReadFull(tlsConn, peek)
		_ = tlsConn.SetReadDeadline(time.Time{})
		if err != nil || n == 0 {
			_ = tlsConn.Close()
			return
		}
		if stunMagic(peek[:n]) {
			target = d.turnLn
		} else {
			target = d.httpLn
		}
		classified = &prefixTLSConn{Conn: tlsConn, prefix: bytes.NewReader(peek[:n])}
	}
	if target == nil {
		_ = tlsConn.Close()
		return
	}
	if !target.enqueue(classified) {
		_ = classified.Close()
	}
}

func (d *tlsDemux) close() {
	d.once.Do(func() {
		close(d.done)
		_ = d.raw.Close()
		_ = d.httpLn.Close()
		_ = d.turnLn.Close()
	})
}

func (d *tlsDemux) Close() error {
	d.close()
	d.wg.Wait()
	return nil
}
