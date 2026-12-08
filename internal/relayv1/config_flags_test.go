package relayv1

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigFileAllowsFlagSuppliedTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.json")
	if err := os.WriteFile(path, []byte(`{"https_addr":":0","wt_addr":"","client_tokens":null,"enrollment_tokens":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(path)
	if err != nil {
		t.Fatalf("tokenless JSON rejected before flag merge: %v", err)
	}
	cfg.ClientTokens["client-token"] = "sub_test"
	cfg.EnrollmentTokens["enroll-token"] = testHostID
	if err := cfg.Validate(); err != nil {
		t.Fatalf("merged token configuration invalid: %v", err)
	}
}

func TestTURNRelayIPValidationIsIPv4Only(t *testing.T) {
	tests := []struct {
		name    string
		relayIP string
		wantErr bool
	}{
		{name: "empty auto detection", relayIP: ""},
		{name: "valid IPv4", relayIP: "192.0.2.10"},
		{name: "IPv6 loopback", relayIP: "::1", wantErr: true},
		{name: "IPv6 literal", relayIP: "2001:db8::1", wantErr: true},
		{name: "IPv4-mapped IPv6", relayIP: "::ffff:192.0.2.1", wantErr: true},
		{name: "malformed", relayIP: "not-an-ip", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.TURNRelayIP = tt.relayIP
			err := cfg.Validate()
			if tt.wantErr && err == nil {
				t.Fatalf("turn_relay_ip %q accepted", tt.relayIP)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("turn_relay_ip %q rejected: %v", tt.relayIP, err)
			}
		})
	}

	t.Run("non-IPv4 ignored when TURN disabled", func(t *testing.T) {
		cfg := testConfig()
		cfg.EnableTURN = false
		cfg.TURNRelayIP = "2001:db8::1"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unused turn_relay_ip rejected with TURN disabled: %v", err)
		}
	})
	t.Run("non-IPv4 rejected when TURN enabled", func(t *testing.T) {
		cfg := testConfig()
		cfg.EnableTURN = true
		cfg.TURNRelayIP = "2001:db8::1"
		if err := cfg.Validate(); err == nil {
			t.Fatalf("non-IPv4 turn_relay_ip accepted with TURN enabled")
		}
	})
}
