package rlios

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMemoryJournal(t *testing.T) {
	var lines []string
	now := time.Unix(1_000_000, 0)
	j := newMemoryJournal(func(_ int32, line string) { lines = append(lines, line) })
	j.now = func() time.Time { return now }
	step := func(mb int, after time.Duration, want string) {
		t.Helper()
		now = now.Add(after)
		lines = nil
		j.observe(uint64(mb) << 20)
		switch {
		case want == "" && len(lines) > 0:
			t.Errorf("%d MB: unexpected %q", mb, lines)
		case want != "" && (len(lines) == 0 || !strings.Contains(lines[0], want)):
			t.Errorf("%d MB: %q in %q", mb, want, lines)
		}
	}
	step(14, 0, "14.0 МБ из 50, на старте")
	step(15, 20*time.Second, "")
	step(19, 20*time.Second, "растёт")
	step(35, 2*time.Second, "много") // a new level does not wait
	step(33, 20*time.Second, "")     // still at its edge
	step(46, 2*time.Second, "много")
	step(20, 20*time.Second, "снизилась (пик 46.0")
	step(20, 20*time.Second, "")
	step(21, 11*time.Minute, "сейчас")
}

var heldForTest [][]byte

func TestMemoryHoldersNamesTheCode(t *testing.T) {
	for range 16 {
		heldForTest = append(heldForTest, make([]byte, 1<<20))
	}
	runtime.GC()
	runtime.GC()
	if got := memoryHolders(3); !strings.Contains(got, "rlios.TestMemoryHoldersNamesTheCode") || !strings.Contains(got, "МБ") {
		t.Errorf("holders: %q", got)
	}
	heldForTest = nil
}
