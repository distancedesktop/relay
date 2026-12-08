package relayv1

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/okdaichi/webtransport-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"

	"github.com/distancedesktop/relay/internal/certs"
)

type Service struct {
	Relay *Relay

	httpServer *http.Server
	wtServer   *webtransport.Server
	turn       *TurnService
	demux      *tlsDemux

	tlsConfig   *tls.Config
	fingerprint string

	httpLn  net.Listener
	wtConn  net.PacketConn
	errCh   chan error
	started bool
}

func loadServiceTLS(cfg Config) (*tls.Config, string, error) {
	if cfg.CertFile != "" || cfg.KeyFile != "" {
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return nil, "", errors.New("cert_file and key_file are required together")
		}
		pair, err := certs.LoadPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, "", err
		}
		return &tls.Config{Certificates: []tls.Certificate{pair.TLS}, MinVersion: tls.VersionTLS12}, pair.Fingerprint, nil
	}
	host := cfg.PublicHost
	if host == "" {
		host = "localhost"
	}
	gen, err := certs.SelfSigned("distance-relay-v1", host)
	if err != nil {
		return nil, "", err
	}
	return &tls.Config{Certificates: []tls.Certificate{gen.TLS}, MinVersion: tls.VersionTLS12}, gen.Fingerprint, nil
}

func clientHTTPCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Browser clients are normally self-hosted on an origin distinct from
		// the relay. These HTTP APIs require an explicit bearer token and accept
		// no cookies or ambient authority, so cross-origin reads do not expand
		// the authority of unrelated websites.
		if req.URL.Path == "/v1/hosts" || strings.HasPrefix(req.URL.Path, "/v1/hosts/") {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "authorization, content-type")
			if req.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, req)
	})
}

func NewService(cfg Config) (*Service, error) {
	relay, err := NewRelay(cfg)
	if err != nil {
		return nil, err
	}
	tlsConf, fp, err := loadServiceTLS(cfg)
	if err != nil {
		return nil, err
	}
	s := &Service{Relay: relay, tlsConfig: tlsConf, fingerprint: fp, errCh: make(chan error, 8)}

	connLimiter := newIPRateLimiter(cfg.ConnectionRatePerSec, cfg.ConnectionRateBurst)
	dataLimiter := newIPRateLimiter(cfg.ConnectionRatePerSec/2+1, cfg.ConnectionRateBurst/2+1)

	httpMux := http.NewServeMux()
	httpMux.HandleFunc("/v1/hosts", relay.handleHostList)
	httpMux.HandleFunc("/v1/hosts/", relay.handlePairing)
	httpMux.HandleFunc("/v1/signal", func(w http.ResponseWriter, req *http.Request) {
		relay.handleSignal(w, req, connLimiter)
	})
	httpMux.HandleFunc("/v1/agent-tunnel", func(w http.ResponseWriter, req *http.Request) {
		relay.handleAgentTunnelWS(w, req, connLimiter)
	})
	httpMux.HandleFunc("/v1/client/ws", func(w http.ResponseWriter, req *http.Request) {
		relay.handleClientWS(w, req, dataLimiter)
	})
	httpMux.HandleFunc("/v1/data/ws", func(w http.ResponseWriter, req *http.Request) {
		relay.handleAgentDataWS(w, req, dataLimiter)
	})
	s.httpServer = &http.Server{
		Handler:           clientHTTPCORS(httpMux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	if err := http2.ConfigureServer(s.httpServer, &http2.Server{}); err != nil {
		return nil, err
	}

	wtMux := http.NewServeMux()
	upgrader := &webtransport.Upgrader{
		CheckOrigin: func(*http.Request) bool { return true },
	}
	wtMux.HandleFunc("/v1/agent-tunnel", func(w http.ResponseWriter, req *http.Request) {
		relay.handleAgentTunnelWT(upgrader, w, req, connLimiter)
	})
	wtMux.HandleFunc("/v1/client/wt", func(w http.ResponseWriter, req *http.Request) {
		relay.handleClientWT(upgrader, w, req, dataLimiter)
	})
	wtMux.HandleFunc("/v1/data/wt", func(w http.ResponseWriter, req *http.Request) {
		relay.handleAgentDataWT(upgrader, w, req, dataLimiter)
	})

	quicConf := &quic.Config{
		EnableDatagrams:                  true,
		EnableStreamResetPartialDelivery: true,
		MaxIdleTimeout:                   cfg.QUICMaxIdleTimeout,
		InitialStreamReceiveWindow:       cfg.QUICStreamWindow,
		MaxStreamReceiveWindow:           cfg.QUICMaxStreamWin,
		InitialConnectionReceiveWindow:   cfg.QUICConnWindow,
		MaxConnectionReceiveWindow:       cfg.QUICMaxConnWin,
	}
	wtTLS := tlsConf.Clone()
	wtTLS.NextProtos = []string{http3.NextProtoH3}
	s.wtServer = &webtransport.Server{H3: &http3.Server{
		Addr: cfg.WTAddr, TLSConfig: wtTLS, Handler: wtMux, QUICConfig: quicConf,
	}}
	return s, nil
}

func (s *Service) Fingerprint() string  { return s.fingerprint }
func (s *Service) Errors() <-chan error { return s.errCh }

func (s *Service) reportErr(err error) {
	if err == nil || errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return
	}
	select {
	case s.errCh <- err:
	default:
	}
}

func (s *Service) Start() error {
	if s.started {
		return errors.New("service already started")
	}
	s.started = true
	cfg := s.Relay.cfg

	var demuxTURN net.Listener
	if cfg.TCPDemuxAddr != "" {
		raw, err := net.Listen("tcp", cfg.TCPDemuxAddr)
		if err != nil {
			return fmt.Errorf("shared TCP TLS listen: %w", err)
		}
		s.demux = newTLSDemux(raw, s.tlsConfig)
		demuxTURN = s.demux.turnLn
		go s.demux.run()
		go func() { s.reportErr(s.httpServer.Serve(s.demux.httpLn)) }()
		s.httpLn = raw
	}
	if cfg.HTTPSAddr != "" {
		raw, err := net.Listen("tcp", cfg.HTTPSAddr)
		if err != nil {
			if s.demux != nil {
				_ = s.demux.Close()
			}
			return fmt.Errorf("HTTPS listen: %w", err)
		}
		tcpTLS := s.tlsConfig.Clone()
		tcpTLS.NextProtos = []string{"h2", "http/1.1"}
		ln := tls.NewListener(raw, tcpTLS)
		s.httpLn = ln
		go func() { s.reportErr(s.httpServer.Serve(ln)) }()
	}

	if cfg.WTAddr != "" {
		udp, err := net.ListenPacket("udp", cfg.WTAddr)
		if err != nil {
			if s.demux != nil {
				_ = s.demux.Close()
			}
			if s.httpLn != nil {
				_ = s.httpLn.Close()
			}
			return fmt.Errorf("WebTransport UDP listen: %w", err)
		}
		s.wtConn = udp
		go func() { s.reportErr(s.wtServer.Serve(udp)) }()
	}

	turn, err := s.Relay.StartTURN(s.tlsConfig, demuxTURN)
	if err != nil {
		if s.demux != nil {
			_ = s.demux.Close()
		}
		if s.httpLn != nil {
			_ = s.httpLn.Close()
		}
		if s.wtConn != nil {
			_ = s.wtConn.Close()
		}
		return err
	}
	s.turn = turn
	return nil
}

func (s *Service) HTTPSAddr() string {
	if s.httpLn == nil {
		return ""
	}
	return s.httpLn.Addr().String()
}

func (s *Service) WTAddr() string {
	if s.wtConn == nil {
		return ""
	}
	return s.wtConn.LocalAddr().String()
}

func (s *Service) Shutdown(ctx context.Context) error {
	var err error
	if s.httpServer != nil {
		err = s.httpServer.Shutdown(ctx)
	}
	if s.wtServer != nil {
		if e := s.wtServer.Close(); err == nil {
			err = e
		}
	}
	if s.turn != nil {
		if e := s.turn.Close(); err == nil {
			err = e
		}
	}
	if s.demux != nil {
		if e := s.demux.Close(); err == nil {
			err = e
		}
	}
	if s.Relay != nil {
		s.Relay.Close()
	}
	return err
}
