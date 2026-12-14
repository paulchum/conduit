package protocol

import "sync"

const (
	// DefaultReplayWindowBits is the anti-replay window for unordered/poll transports.
	DefaultReplayWindowBits = 64
	// StreamReplayWindowBits is the anti-replay window for push-capable stream transports.
	// TCP/QUIC sinks use two-tier priority queues, so control frames may legitimately pass
	// bulk stream frames on the wire; the receiver must tolerate that bounded reordering
	// instead of enforcing strict monotonic sequence order.
	StreamReplayWindowBits = 1024
)

// ReplayWindow implements a sliding anti-replay window (RFC 6479 style)
// or strict monotonic check when ordered=true.
// Sequence numbers MUST be >= 1.
type ReplayWindow struct {
	mu      sync.Mutex
	ordered bool
	maxSeq  uint64
	bitmap  []uint64 // bit i tracks whether (maxSeq - i) has been accepted
}

func NewReplayWindow(ordered bool) *ReplayWindow {
	return NewReplayWindowBits(ordered, DefaultReplayWindowBits)
}

// NewReplayWindowBits creates a replay window with at least bits entries.
func NewReplayWindowBits(ordered bool, bits int) *ReplayWindow {
	if bits < 1 {
		bits = 1
	}
	words := (bits + 63) / 64
	return &ReplayWindow{ordered: ordered, bitmap: make([]uint64, words)}
}

// CheckAndMark returns true if seq is fresh and marks it consumed.
// Returns false if seq == 0, replayed, or older than the sliding window.
// IMPORTANT: Callers should only mark AFTER AEAD authentication succeeds, OR
// split Check() + Mark() so unauthenticated spoofed packets cannot shift the window!
func (w *ReplayWindow) Check(seq uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if seq == 0 {
		return false
	}
	if w.ordered {
		return seq > w.maxSeq
	}
	if w.maxSeq == 0 || seq > w.maxSeq {
		return true
	}
	diff := w.maxSeq - seq
	return diff < uint64(len(w.bitmap)*64) && w.bit(diff) == 0
}

// Mark records an already-authenticated sequence number as seen.
// Returns false if it was concurrently marked by another goroutine.
func (w *ReplayWindow) Mark(seq uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if seq == 0 {
		return false
	}
	if w.ordered {
		if seq <= w.maxSeq {
			return false
		}
		w.maxSeq = seq
		return true
	}
	if w.maxSeq == 0 {
		w.maxSeq = seq
		w.setBit(0)
		return true
	}
	if seq > w.maxSeq {
		w.shiftLeft(seq - w.maxSeq)
		w.maxSeq = seq
		w.setBit(0)
		return true
	}
	diff := w.maxSeq - seq
	if diff >= uint64(len(w.bitmap)*64) {
		return false
	}
	if w.bit(diff) != 0 {
		return false
	}
	w.setBit(diff)
	return true
}

func (w *ReplayWindow) MaxSeq() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.maxSeq
}

func (w *ReplayWindow) bit(diff uint64) uint64 {
	return (w.bitmap[diff/64] >> (diff % 64)) & 1
}

func (w *ReplayWindow) setBit(diff uint64) {
	w.bitmap[diff/64] |= uint64(1) << (diff % 64)
}

// shiftLeft moves the bitmap so existing entries age by shift positions.
func (w *ReplayWindow) shiftLeft(shift uint64) {
	totalBits := uint64(len(w.bitmap) * 64)
	if shift >= totalBits {
		for i := range w.bitmap {
			w.bitmap[i] = 0
		}
		return
	}
	wordShift := int(shift / 64)
	bitShift := uint(shift % 64)
	if bitShift == 0 {
		copy(w.bitmap[wordShift:], w.bitmap[:len(w.bitmap)-wordShift])
		for i := 0; i < wordShift; i++ {
			w.bitmap[i] = 0
		}
		return
	}
	for i := len(w.bitmap) - 1; i >= 0; i-- {
		var v uint64
		if i-wordShift >= 0 {
			v = w.bitmap[i-wordShift] << bitShift
		}
		if i-wordShift-1 >= 0 {
			v |= w.bitmap[i-wordShift-1] >> (64 - bitShift)
		}
		w.bitmap[i] = v
	}
}
