package limits

import (
	"fmt"
	"testing"
	"time"
)

func TestKeyedLimiterBoundedMemory(t *testing.T) {
	now := time.Now()
	kl := NewKeyedLimiter(10, 2, 16, func() time.Time { return now })

	for i := 0; i < 1000; i++ {
		kl.Allow(fmt.Sprintf("198.51.100.%d:%d", i%256, i))
	}
	if kl.Len() > 16 {
		t.Fatalf("expected bounded LRU <= 16 entries, got %d", kl.Len())
	}

	// Verify burst enforcement on single key
	if !kl.Allow("fixed") || !kl.Allow("fixed") {
		t.Fatalf("expected initial burst of 2 to pass")
	}
	if kl.Allow("fixed") {
		t.Fatalf("expected 3rd immediate call to be rate limited")
	}
	now = now.Add(200 * time.Millisecond) // +2 tokens at 10/s
	if !kl.Allow("fixed") {
		t.Fatalf("expected refill after 200ms")
	}
}

func TestConnTrackerLimits(t *testing.T) {
	ct := NewConnTracker(3, 2, 2)
	if !ct.Acquire("l1", "t1") || !ct.Acquire("l1", "t1") {
		t.Fatal("first 2 acquires should succeed")
	}
	if ct.Acquire("l1", "t1") {
		t.Fatal("3rd acquire on same listener/tenant should fail")
	}
	if !ct.Acquire("l2", "t2") {
		t.Fatal("acquire on different listener/tenant should succeed up to global max 3")
	}
	if ct.Acquire("l3", "t3") {
		t.Fatal("global max 3 should reject 4th connection")
	}
	ct.Release("l1", "t1")
	if !ct.Acquire("l3", "t3") {
		t.Fatal("acquire after release should succeed")
	}
}
