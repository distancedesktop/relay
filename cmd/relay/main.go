// Command relay runs the Distance Relay Protocol v1 single-process relay.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/distancedesktop/relay/internal/relayv1"
)

type repeated map[string]string

func (r repeated) String() string { return fmt.Sprintf("%d configured", len(r)) }
func (r repeated) Set(v string) error {
	k, rest, ok := strings.Cut(v, "=")
	if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(rest) == "" {
		return fmt.Errorf("value must be token=subject-or-host")
	}
	r[k] = rest
	return nil
}

func main() {
	var (
		configPath  = flag.String("config", "", "JSON configuration file")
		httpsAddr   = flag.String("https-listen", "", "TCP HTTPS/WSS listen address (empty uses config; :0 for tests)")
		wtAddr      = flag.String("wt-listen", "", "UDP QUIC/WebTransport listen address (empty uses config; :0 for tests)")
		demuxAddr   = flag.String("tcp-demux-listen", "", "shared TLS TCP HTTPS+TURN listen address (empty uses config; 'off' disables)")
		certFile    = flag.String("cert", "", "TLS certificate file")
		keyFile     = flag.String("key", "", "TLS private key file")
		publicHost  = flag.String("public-host", "", "public relay host used in ICE servers")
		publicHTTPS = flag.String("public-https-url", "", "public HTTPS base URL")
		publicWSS   = flag.String("public-wss-url", "", "public secure WebSocket base URL")
		publicWT    = flag.String("public-wt-url", "", "public WebTransport HTTPS base URL")
		turnRelayIP = flag.String("turn-relay-ip", "", "public IP advertised for TURN allocations")
		enableTURN  = flag.Bool("turn", true, "enable TURN/STUN service")
	)
	clientTokens := repeated{}
	enrollmentTokens := repeated{}
	flag.Var(clientTokens, "client-token", "deployment client token mapping token=subject; repeatable")
	flag.Var(enrollmentTokens, "enrollment-token", "agent enrollment token mapping token=host_id; repeatable")
	flag.Parse()
	turnFlagSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "turn" {
			turnFlagSet = true
		}
	})

	var cfg relayv1.Config
	var err error
	if *configPath != "" {
		cfg, err = relayv1.LoadConfigFile(*configPath)
		if err != nil {
			log.Fatalf("relay: %v", err)
		}
	} else {
		cfg = relayv1.DefaultConfig()
	}
	if *httpsAddr != "" {
		cfg.HTTPSAddr = *httpsAddr
	}
	if *wtAddr != "" {
		cfg.WTAddr = *wtAddr
	}
	if *demuxAddr != "" {
		if *demuxAddr == "off" {
			cfg.TCPDemuxAddr = ""
		} else {
			cfg.TCPDemuxAddr = *demuxAddr
		}
	}
	if *certFile != "" {
		cfg.CertFile = *certFile
	}
	if *keyFile != "" {
		cfg.KeyFile = *keyFile
	}
	if *publicHost != "" {
		cfg.PublicHost = *publicHost
	}
	if *publicHTTPS != "" {
		cfg.PublicHTTPSURL = *publicHTTPS
	}
	if *publicWSS != "" {
		cfg.PublicWSSURL = *publicWSS
	}
	if *publicWT != "" {
		cfg.PublicWTURL = *publicWT
	}
	if *turnRelayIP != "" {
		cfg.TURNRelayIP = *turnRelayIP
	}
	if turnFlagSet || *configPath == "" {
		cfg.EnableTURN = *enableTURN
	}
	for tok, subj := range clientTokens {
		cfg.ClientTokens[tok] = subj
	}
	for tok, host := range enrollmentTokens {
		cfg.EnrollmentTokens[tok] = host
	}
	if err := cfg.Validate(); err != nil {
		log.Fatalf("relay: invalid configuration: %v", err)
	}

	service, err := relayv1.NewService(cfg)
	if err != nil {
		log.Fatalf("relay: %v", err)
	}
	if err := service.Start(); err != nil {
		log.Fatalf("relay: %v", err)
	}
	fmt.Printf("relay: v1 listening")
	if cfg.TCPDemuxAddr != "" {
		fmt.Printf(" shared-tcp=%s", service.HTTPSAddr())
	} else if cfg.HTTPSAddr != "" {
		fmt.Printf(" https=%s", service.HTTPSAddr())
	}
	if cfg.WTAddr != "" {
		fmt.Printf(" wt-udp=%s", service.WTAddr())
	}
	fmt.Printf("\n")
	fmt.Printf("relay: certificate SHA-256 %s\n", service.Fingerprint())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		log.Printf("relay: shutting down on %s", sig)
	case err := <-service.Errors():
		log.Printf("relay: listener failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := service.Shutdown(ctx); err != nil {
		log.Printf("relay: shutdown: %v", err)
	}
}
