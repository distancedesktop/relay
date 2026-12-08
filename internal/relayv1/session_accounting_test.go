package relayv1

import (
	"testing"
	"time"
)

func TestRelayByteRateRejectsOversizedFirstChunk(t *testing.T) {
	a := &attemptState{}
	if a.accountBytes(101, 0, 100) {
		t.Fatalf("oversized first chunk accepted")
	}
	if a.bytesForwarded != 0 {
		t.Fatalf("rejected first chunk counted %d bytes", a.bytesForwarded)
	}
	if !a.accountBytes(100, 0, 100) {
		t.Fatalf("first chunk exactly at cap rejected")
	}
	if a.accountBytes(1, 0, 100) {
		t.Fatalf("chunk over existing window accepted")
	}
}

func TestRelayByteRateRolloverDoesNotOverwriteWindow(t *testing.T) {
	a := &attemptState{}
	a.rateWindowStart = time.Now().Add(-2 * time.Second)
	a.rateWindowBytes = 90
	if !a.accountBytes(80, 0, 100) {
		t.Fatalf("first chunk in rolled window rejected")
	}
	if a.accountBytes(80, 0, 100) {
		t.Fatalf("rolled window overwrite accepted combined over-cap bytes")
	}
	if a.rateWindowBytes != 80 {
		t.Fatalf("rate window bytes %d want 80", a.rateWindowBytes)
	}
}
