package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterBurstAndRefill(t *testing.T) {
	l := New(60, 2) // one token per second, burst of two
	if !l.Allow("a") || !l.Allow("a") {
		t.Fatal("burst requests denied")
	}
	if l.Allow("a") {
		t.Fatal("request above the limit allowed")
	}
	if !l.Allow("b") {
		t.Fatal("limits must be per key")
	}

	clock := time.Now()
	l.now = func() time.Time { return clock }
	l.buckets["a"].lastSeen = clock
	clock = clock.Add(2 * time.Second)
	if !l.Allow("a") {
		t.Fatal("tokens did not refill after the window")
	}
}

func TestLimiterDefaults(t *testing.T) {
	l := New(0, 0)
	if !l.Allow("k") {
		t.Fatal("default limiter denied the first request")
	}
	if l.Allow("k") {
		t.Fatal("default limiter allowed more than a burst of one")
	}
}
