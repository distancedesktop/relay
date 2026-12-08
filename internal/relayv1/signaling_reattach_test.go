package relayv1

import "testing"

func TestSecondViewerDoesNotStealAttachedSession(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ClientTokens = map[string]string{"client-token": "sub_test"}
	cfg.EnrollmentTokens = map[string]string{"enroll-token": testHostID}
	r, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	s := &relaySession{id: "rs_attach", subject: "sub_test", attempts: map[string]*attemptState{}}
	r.mu.Lock()
	r.sessions[s.id] = s
	r.mu.Unlock()
	first := &signalingClient{subject: "sub_test", sendCh: make(chan any, 1), done: make(chan struct{})}
	second := &signalingClient{subject: "sub_test", sendCh: make(chan any, 1), done: make(chan struct{})}

	r.registerSignalingClient(first)
	r.registerSignalingClient(second)
	s.clientMu.Lock()
	got := s.client
	s.clientMu.Unlock()
	if got != first {
		t.Fatalf("second simultaneous viewer stole attached session")
	}

	s.detachClient(first)
	r.registerSignalingClient(second)
	s.clientMu.Lock()
	got = s.client
	s.clientMu.Unlock()
	if got != second {
		t.Fatalf("viewer could not adopt session after first detached")
	}
}
