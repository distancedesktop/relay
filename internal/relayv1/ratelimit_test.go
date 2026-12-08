package relayv1

import (
	"fmt"
	"testing"
	"time"
)

func TestIPRateLimiterBoundsInactiveSources(t *testing.T) {
	l := newIPRateLimiter(20, 40)
	for i := 0; i < maxIPRateLimiterEntries+10; i++ {
		l.allow(fmt.Sprintf("198.51.%d.%d:10000", i/256, i%256))
	}
	l.mu.Lock()
	got := len(l.states)
	l.mu.Unlock()
	if got > maxIPRateLimiterEntries {
		t.Fatalf("rate limiter stored %d sources, cap %d", got, maxIPRateLimiterEntries)
	}

	// Once inactive buckets have had enough time to refill, their state is
	// equivalent to a fresh bucket and must not occupy memory forever.
	l.mu.Lock()
	for _, st := range l.states {
		st.last = time.Now().Add(-time.Hour)
	}
	l.mu.Unlock()
	if !l.allow("203.0.113.10:10000") {
		t.Fatalf("new source rejected after inactive buckets became prunable")
	}
	l.mu.Lock()
	got = len(l.states)
	l.mu.Unlock()
	if got > maxIPRateLimiterEntries {
		t.Fatalf("rate limiter stored %d sources after prune, cap %d", got, maxIPRateLimiterEntries)
	}
}
