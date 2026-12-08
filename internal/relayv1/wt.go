package relayv1

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/okdaichi/webtransport-go"
	"github.com/quic-go/quic-go"

	"github.com/distancedesktop/relay/internal/wterr"
)

type wtControlSink struct {
	stream *webtransport.Stream
	mu     sync.Mutex
}

func writeFullWT(w interface{ Write([]byte) (int, error) }, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (s *wtControlSink) Send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return writeFullWT(s.stream, b)
}

func (s *wtControlSink) Close() error {
	// Close is the WebTransport send-half close. The session itself is closed by
	// the peer disappearing or by tunnel replacement; a signaling-only stream FIN
	// is enough to make the read loop terminate cleanly.
	return s.stream.Close()
}

func readControlLine(r *bufio.Reader, max int) ([]byte, error) {
	out := make([]byte, 0, 1024)
	for {
		part, err := r.ReadSlice('\n')
		out = append(out, part...)
		if len(out) > max {
			return nil, errors.New("control message exceeds size limit")
		}
		if err == nil {
			if len(out) > 0 && out[len(out)-1] == '\n' {
				out = out[:len(out)-1]
			}
			return out, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return nil, err
	}
}

func (r *Relay) handleAgentTunnelWT(up *webtransport.Upgrader, w http.ResponseWriter, req *http.Request, limiter *ipRateLimiter) {
	if limiter != nil && !limiter.allow(req.RemoteAddr) {
		writeHTTPError(w, http.StatusTooManyRequests, "rate-limited", "too many tunnel connections")
		return
	}
	sess, err := up.Upgrade(w, req)
	if err != nil {
		return
	}
	go r.serveAgentControlWT(sess)
}

func (r *Relay) serveAgentControlWT(sess *webtransport.Session) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	stream, err := sess.AcceptStream(ctx)
	cancel()
	if err != nil {
		go sess.CloseWithError(0, "agent control stream missing")
		return
	}
	sink := &wtControlSink{stream: stream}
	reader := bufio.NewReaderSize(stream, 4096)
	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	first, err := readControlLine(reader, r.cfg.SignalingMaxMessage)
	if err != nil {
		go sess.CloseWithError(0, "invalid agent register")
		return
	}
	var reg AgentRegister
	if json.Unmarshal(first, &reg) != nil || reg.Type != "agent-register" {
		_ = sink.Send(protocolError("agent-register", "bad-request", "first message must be agent-register"))
		go sess.CloseWithError(0, "invalid agent register")
		return
	}
	agent, err := r.registerAgent(&reg, sink)
	if err != nil {
		code := "unauthenticated"
		msg := "invalid enrollment credential or host binding"
		if errors.Is(err, ErrBadRequest) {
			code = "bad-request"
			msg = "unknown or missing agent protocol"
		}
		_ = sink.Send(protocolError("agent-register", code, msg))
		go sess.CloseWithError(0, "agent registration rejected")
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
	for {
		_ = stream.SetReadDeadline(time.Now().Add(deadline))
		line, err := readControlLine(reader, r.cfg.SignalingMaxMessage)
		if err != nil {
			go sess.CloseWithError(0, "agent control tunnel closed")
			return
		}
		agent.touch()
		r.handleAgentControlMessage(agent, line)
	}
}

func wtDataLeg(sess *webtransport.Session, first *webtransport.Stream, remote string) *dataLeg {
	return &dataLeg{
		kind: "wt", wt: sess, wtFirst: first, remote: remote,
		closeFn: func() error {
			done := make(chan error, 1)
			go func() { done <- sess.CloseWithError(0, "relay data path closed") }()
			select {
			case err := <-done:
				return err
			case <-time.After(100 * time.Millisecond):
				return nil
			}
		},
	}
}

func readWTRelayAuth(stream *webtransport.Stream, timeout time.Duration) (*RelayAuth, error) {
	_ = stream.SetReadDeadline(time.Now().Add(timeout))
	var lenBuf [4]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > HandshakeMaxSize {
		return nil, ErrBadRequest
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(stream, payload); err != nil {
		return nil, err
	}
	_ = stream.SetReadDeadline(time.Time{})
	return readRelayAuthMessage(payload)
}

func (r *Relay) handleClientWT(up *webtransport.Upgrader, w http.ResponseWriter, req *http.Request, limiter *ipRateLimiter) {
	if limiter != nil && !limiter.allow(req.RemoteAddr) {
		writeHTTPError(w, http.StatusTooManyRequests, "rate-limited", "too many unauthenticated data connections")
		return
	}
	sess, err := up.Upgrade(w, req)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.cfg.PreludeTimeout)
	first, err := sess.AcceptStream(ctx)
	cancel()
	if err != nil {
		wtDataLeg(sess, nil, req.RemoteAddr).close()
		return
	}
	auth, err := readWTRelayAuth(first, r.cfg.PreludeTimeout)
	if err != nil {
		wtDataLeg(sess, nil, req.RemoteAddr).close()
		return
	}
	leg := wtDataLeg(sess, first, req.RemoteAddr)
	res := r.admitClientLeg(auth, leg)
	if !r.finishAdmission(res, leg) {
		leg.close()
	}
}

func (r *Relay) handleAgentDataWT(up *webtransport.Upgrader, w http.ResponseWriter, req *http.Request, limiter *ipRateLimiter) {
	if limiter != nil && !limiter.allow(req.RemoteAddr) {
		writeHTTPError(w, http.StatusTooManyRequests, "rate-limited", "too many agent data connections")
		return
	}
	if err := r.inspectAgentToken(bearerToken(req), "wt"); err != nil {
		writeHTTPError(w, http.StatusUnauthorized, "unauthenticated", "invalid or expired agent data token")
		return
	}
	sess, err := up.Upgrade(w, req)
	if err != nil {
		return
	}
	leg := wtDataLeg(sess, nil, req.RemoteAddr)
	res := r.admitAgentLeg(bearerToken(req), leg)
	if !r.finishAdmission(res, leg) {
		leg.close()
	}
}

type wtWriteHalf interface {
	Write([]byte) (int, error)
	Close() error
	CancelWrite(webtransport.StreamErrorCode)
	SetWriteDeadline(time.Time) error
}

type wtReadHalf interface {
	Read([]byte) (int, error)
	CancelRead(webtransport.StreamErrorCode)
}

type wtWriteFailure struct{ err error }

func (e *wtWriteFailure) Error() string { return e.err.Error() }
func (e *wtWriteFailure) Unwrap() error { return e.err }

func copyWTDirection(dst wtWriteHalf, src wtReadHalf, att *attemptState, cfg Config) {
	buf := make([]byte, cfg.ChunkSize)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if !att.accountBytes(n, cfg.MaxBytesPerSession, cfg.MaxSessionBytesPerSec) {
				src.CancelRead(wterr.SubstituteResetCode)
				dst.CancelWrite(wterr.SubstituteResetCode)
				return
			}
			written := 0
			var werr error
			for written < n {
				// Re-arm after every accepted partial write: the deadline is
				// zero-forward-progress, not a maximum lifetime for a slowly
				// progressing chunk.
				_ = dst.SetWriteDeadline(time.Now().Add(cfg.WriteStallTimeout))
				wn, err := dst.Write(buf[written:n])
				written += wn
				if err != nil {
					werr = err
					break
				}
				if wn == 0 {
					werr = io.ErrShortWrite
					break
				}
			}
			if werr != nil {
				class := wterr.Classify(werr)
				class.Err = &wtWriteFailure{err: werr}
				mirrorWTEnd(class, dst, src)
				return
			}
		}
		if rerr != nil {
			mirrorWTEnd(wterr.Classify(rerr), dst, src)
			return
		}
	}
}

func mirrorWTEnd(class wterr.Classified, dst wtWriteHalf, src wtReadHalf) {
	writeFailed := false
	var wf *wtWriteFailure
	if errors.As(class.Err, &wf) {
		writeFailed = true
	}
	switch class.Kind {
	case wterr.KindEOF:
		_ = dst.Close()
	case wterr.KindStreamReset, wterr.KindStreamResetUnmappable:
		code, _ := wterr.ResetCodeFor(class)
		if writeFailed {
			src.CancelRead(code)
		} else {
			dst.CancelWrite(code)
		}
	case wterr.KindTimeout:
		// Bytes were waiting and the destination accepted none for the configured
		// zero-forward-progress deadline. Reset the relayed stream; an idle stream
		// never reaches this path because no write deadline is armed on it.
		src.CancelRead(wterr.SubstituteResetCode)
		dst.CancelWrite(wterr.SubstituteResetCode)
	default:
		dst.CancelWrite(wterr.SubstituteResetCode)
	}
}

func (r *Relay) startWTBidi(clientSide, agentSide *webtransport.Stream, att *attemptState) {
	if att.activeStreams.Add(1) > int64(r.cfg.MaxStreamsPerSession) {
		att.activeStreams.Add(-1)
		clientSide.CancelRead(wterr.SubstituteResetCode)
		clientSide.CancelWrite(wterr.SubstituteResetCode)
		agentSide.CancelRead(wterr.SubstituteResetCode)
		agentSide.CancelWrite(wterr.SubstituteResetCode)
		return
	}
	att.totalStreams.Add(1)
	go func() {
		defer att.activeStreams.Add(-1)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); copyWTDirection(agentSide, clientSide, att, r.cfg) }()
		go func() { defer wg.Done(); copyWTDirection(clientSide, agentSide, att, r.cfg) }()
		wg.Wait()
	}()
}

func (r *Relay) startWTUni(dst *webtransport.SendStream, src *webtransport.ReceiveStream, att *attemptState) {
	if att.activeStreams.Add(1) > int64(r.cfg.MaxStreamsPerSession) {
		att.activeStreams.Add(-1)
		src.CancelRead(wterr.SubstituteResetCode)
		dst.CancelWrite(wterr.SubstituteResetCode)
		return
	}
	att.totalStreams.Add(1)
	go func() {
		defer att.activeStreams.Add(-1)
		copyWTDirection(dst, src, att, r.cfg)
	}()
}

func quicDatagramTooLarge(err error) bool {
	var tooLarge *quic.DatagramTooLargeError
	return errors.As(err, &tooLarge)
}

func forwardWTDatagrams(dst, src *webtransport.Session, att *attemptState, cfg Config, closeBoth func()) {
	for {
		b, err := src.ReceiveDatagram(src.Context())
		if err != nil {
			return
		}
		if !att.accountBytes(len(b), cfg.MaxBytesPerSession, cfg.MaxSessionBytesPerSec) {
			closeBoth()
			return
		}
		if err := dst.SendDatagram(b); err != nil {
			// QUIC DATAGRAMs are lossy by design. A packet too large for the
			// destination leg is dropped, exactly as lossy media would be; session
			// death ends the loop through the next receive or the done channel.
			if quicDatagramTooLarge(err) {
				continue
			}
			class := wterr.Classify(err)
			if class.Kind == wterr.KindSessionClosed || class.Kind == wterr.KindIdleTimeout {
				return
			}
		}
	}
}

func (r *Relay) spliceWT(att *attemptState) {
	clientLeg, agentLeg := att.clientLeg.Load(), att.agentLeg.Load()
	if clientLeg == nil || agentLeg == nil {
		return
	}
	client, ok1 := clientLeg.wt.(*webtransport.Session)
	agent, ok2 := agentLeg.wt.(*webtransport.Session)
	if !ok1 || !ok2 {
		att.clientLeg.Load().close()
		att.agentLeg.Load().close()
		return
	}
	done := make(chan struct{})
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			close(done)
			att.clientLeg.Load().close()
			att.agentLeg.Load().close()
		})
	}
	defer closeBoth()

	// The first client bidi stream has already been accepted and its relay-auth
	// frame stripped. It corresponds byte-for-byte to a new upstream bidi stream.
	if firstAny := clientLeg.wtFirst; firstAny != nil {
		if first, ok := firstAny.(*webtransport.Stream); ok {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			up, err := agent.OpenStreamSync(ctx)
			cancel()
			if err != nil {
				return
			}
			r.startWTBidi(first, up, att)
		}
	}

	var acceptWG sync.WaitGroup
	acceptBidi := func(src, dst *webtransport.Session) {
		defer acceptWG.Done()
		for {
			st, err := src.AcceptStream(context.Background())
			if err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			up, err := dst.OpenStreamSync(ctx)
			cancel()
			if err != nil {
				st.CancelRead(wterr.SubstituteResetCode)
				st.CancelWrite(wterr.SubstituteResetCode)
				return
			}
			r.startWTBidi(st, up, att)
		}
	}
	acceptUni := func(src, dst *webtransport.Session) {
		defer acceptWG.Done()
		for {
			st, err := src.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			up, err := dst.OpenUniStreamSync(ctx)
			cancel()
			if err != nil {
				st.CancelRead(wterr.SubstituteResetCode)
				return
			}
			r.startWTUni(up, st, att)
		}
	}
	acceptWG.Add(4)
	go acceptBidi(client, agent)
	go acceptBidi(agent, client)
	go acceptUni(client, agent)
	go acceptUni(agent, client)
	go forwardWTDatagrams(agent, client, att, r.cfg, closeBoth)
	go forwardWTDatagrams(client, agent, att, r.cfg, closeBoth)

	select {
	case <-client.Context().Done():
	case <-agent.Context().Done():
	case <-r.closed:
	}
	att.closed.Store(true)
}
