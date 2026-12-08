package relayv1

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigFileAllowsFlagSuppliedTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay.json")
	if err := os.WriteFile(path, []byte(`{"https_addr":":0","wt_addr":""}`), 0o600); err != nil {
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
