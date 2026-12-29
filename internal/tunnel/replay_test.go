package tunnel

import "testing"

func TestReplayWindow(t *testing.T) {
	var w replayWindow
	// Anything is acceptable before the first packet.
	if !w.check(0) || !w.check(123456) {
		t.Fatalf("fresh window rejected counters")
	}
	w.accept(100)
	if w.check(100) {
		t.Fatalf("duplicate counter 100 accepted by check")
	}
	for _, c := range []uint64{101, 105, 99, 50, 0} {
		if !w.check(c) {
			t.Fatalf("counter %d rejected before acceptance", c)
		}
	}
	w.accept(101)
	w.accept(105)
	w.accept(99)
	w.accept(50)
	w.accept(0)
	for _, c := range []uint64{101, 105, 99, 50, 0} {
		if w.check(c) {
			t.Fatalf("replayed counter %d accepted", c)
		}
	}
	// Out-of-order old packets inside the window: 104 was never accepted.
	if !w.check(104) {
		t.Fatalf("unseen in-window counter 104 rejected")
	}
	w.accept(104)
	if w.check(104) {
		t.Fatalf("counter 104 accepted twice")
	}

	// Advancing beyond the window resets it.
	w.accept(300) // shift = 195 >= 128
	if w.check(300) {
		t.Fatalf("duplicate new max accepted")
	}
	if !w.check(299) || !w.check(173) {
		t.Fatalf("fresh in-window counters rejected after jump")
	}
	if w.check(172) {
		t.Fatalf("counter exactly 128 behind accepted")
	}
	if w.check(105) {
		t.Fatalf("counter older than window accepted after jump")
	}

	// Shifts across the 64-bit lane boundary within the window.
	w.accept(429) // shift = 129 >= 128, resets
	w.accept(480) // shift = 51
	if !w.check(479) || !w.check(480-127) {
		t.Fatalf("in-window counters rejected after 51-shift")
	}
	if w.check(480 - 128) {
		t.Fatalf("counter exactly 128 behind accepted")
	}
	w.accept(480 - 127)
	if w.check(480 - 127) {
		t.Fatalf("accepted counter at window edge reported free")
	}

	// A shift of 1 after a shift of 63 must carry the old low lane into the
	// high lane: accepted counters stay rejected, unseen ones stay acceptable.
	w.accept(700) // shift = 220 >= 128, resets (only 700 is set)
	w.accept(763) // shift = 63
	w.accept(764) // shift = 1, carries 700 into the high lane
	if w.check(700) {
		t.Fatalf("accepted counter 700 (64 behind) reported free")
	}
	if !w.check(699) {
		t.Fatalf("unseen counter 699 (65 behind) rejected")
	}
	if w.check(763) || w.check(764) {
		t.Fatalf("accepted recent counters reported free")
	}
	if w.check(764 - 128) {
		t.Fatalf("counter 128 behind accepted")
	}
	if !w.check(764 - 127) {
		t.Fatalf("counter 127 behind rejected")
	}
	w.accept(699)
	if w.check(699) {
		t.Fatalf("counter 699 accepted twice")
	}

	// check must have no side effects.
	var w2 replayWindow
	w2.accept(7)
	if w2.check(7) {
		t.Fatalf("accepted counter reported free")
	}
	if !w2.check(8) {
		t.Fatalf("new counter 8 rejected")
	}
	if !w2.check(8) { // check has no side effects
		t.Fatalf("check mutated window state")
	}
	if !w2.check(6) {
		t.Fatalf("counter 6 should still be free after pure checks")
	}

	// Large counter values near uint64 max.
	var w3 replayWindow
	w3.accept(^uint64(0) - 10)
	if !w3.check(^uint64(0) - 11) {
		t.Fatalf("counter near max rejected")
	}
	if w3.check(^uint64(0) - 200) {
		t.Fatalf("counter older than window near uint64 max accepted")
	}
	if !w3.check(^uint64(0)) {
		t.Fatalf("future counter rejected")
	}
	w3.accept(^uint64(0))
	if w3.check(^uint64(0)) {
		t.Fatalf("max uint64 accepted twice")
	}
	if w3.check(^uint64(0) - 10) {
		t.Fatalf("previously accepted counter accepted again")
	}
	if !w3.check(^uint64(0) - 127) {
		t.Fatalf("in-window counter near max rejected")
	}
	if w3.check(^uint64(0) - 128) {
		t.Fatalf("counter exactly 128 behind max accepted")
	}
}
