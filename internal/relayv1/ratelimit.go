package relayv1

import (
	"net"
	"sync"
	"time"
)

type ipRateLimiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	states map[string]*rateState
}

type rateState struct {
	tokens float64
	last   time.Time
}

func newIPRateLimiter(rate float64, burst int) *ipRateLimiter {
	if rate <= 0 {
		rate = 20
	}
	if burst <= 0 {
		burst = 1
	}
	return &ipRateLimiter{rate: rate, burst: float64(burst), states: make(map[string]*rateState)}
}

func remoteIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func (l *ipRateLimiter) allow(addr string) bool {
	if l == nil {
		return true
	}
	key := remoteIP(addr)
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.states[key]
	if st == nil {
		st = &rateState{tokens: l.burst, last: now}
		l.states[key] = st
	}
	if elapsed := now.Sub(st.last).Seconds(); elapsed > 0 {
		st.tokens += elapsed * l.rate
		if st.tokens > l.burst {
			st.tokens = l.burst
		}
		st.last = now
	}
	if st.tokens < 1 {
		return false
	}
	st.tokens--
	// The map is tiny in normal deployments; opportunistically prune entries that
	// have fully refilled so a scan of many source addresses cannot grow it forever.
	if len(l.states) > 4096 {
		for k, v := range l.states {
			if v.tokens >= l.burst {
				delete(l.states, k)
			}
		}
	}
	return true
}
