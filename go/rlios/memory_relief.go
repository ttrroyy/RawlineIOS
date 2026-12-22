//go:build rlios_core && darwin

package rlios

import (
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"github.com/sagernet/sing/common/memory"
)

// The extension's memory against jetsam's 50 MB (phys_footprint). The Go limit (extensionMemoryLimit) keeps the
// heap in check, but memory the GC frees goes back to the system only slowly: a burst — the app's connection
// checks one after another, a network change that drops every connection at once, Xray retiring — leaves the
// footprint high long after the connections are gone. The relief gives it back. It never closes a connection or
// stops a transport: it only collects and returns what nothing uses any more.
const (
	reliefHigh     = 34 << 20 // above it: return freed memory to the system
	reliefCritical = 42 << 20 // above it: also a tighter GC until it falls back
	reliefCalm     = 28 << 20 // below it the GC goes back to its usual pace
	reliefEvery    = 2 * time.Second
	reliefMinGap   = 5 * time.Second // FreeOSMemory is a full collection: not more often than this
	reliefMaxGap   = time.Minute     // nor more often than this while the memory is in real use
	reliefWorth    = 1 << 20         // a pass that returned less was for nothing
)

type memoryRelief struct {
	mu    sync.Mutex
	stop  chan struct{}
	kick  chan struct{}
	last  time.Time
	gap   time.Duration // between two collections: grows while they give nothing back
	tight bool
	log   func(level int32, message string)
	// journal says how the memory went; only run's goroutine and close touch it, under mu.
	journal *memoryJournal
}

func newMemoryRelief(log func(int32, string)) *memoryRelief {
	r := &memoryRelief{stop: make(chan struct{}), kick: make(chan struct{}, 1), gap: reliefMinGap, log: log, journal: newMemoryJournal(log)}
	go r.run()
	return r
}

// soon asks for a check shortly: after something that freed a lot at once (connections dropped, a wake).
func (r *memoryRelief) soon() {
	if r == nil {
		return
	}
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

func (r *memoryRelief) close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	select {
	case <-r.stop:
	default:
		close(r.stop)
		r.journal.closing(memory.Total())
	}
	if r.tight {
		debug.SetGCPercent(50)
		r.tight = false
	}
}

func (r *memoryRelief) run() {
	ticker := time.NewTicker(reliefEvery)
	defer ticker.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-ticker.C:
			r.check(false)
		case <-r.kick:
			// The dropped connections' buffers are garbage a moment later, not at once.
			select {
			case <-r.stop:
				return
			case <-time.After(1500 * time.Millisecond):
			}
			r.check(true)
		}
	}
}

func (r *memoryRelief) check(asked bool) {
	r.mu.Lock()
	select {
	case <-r.stop:
		r.mu.Unlock()
		return
	default:
	}
	footprint := memory.Total()
	r.journal.observe(footprint)
	switch {
	case footprint >= reliefCritical && !r.tight:
		// Collect sooner: more GC work, no feature lost, until the footprint is back down.
		debug.SetGCPercent(20)
		r.tight = true
	case footprint < reliefCalm && r.tight:
		debug.SetGCPercent(50)
		r.tight = false
	}
	gap := r.gap
	if asked || footprint >= reliefCritical {
		gap = min(gap, 2*reliefMinGap)
	}
	due := (footprint >= reliefHigh || asked && footprint >= reliefCalm) && time.Since(r.last) >= gap
	if due {
		r.last = time.Now()
	}
	// The collection itself outside the lock: the tunnel's stop (close) must not wait for it.
	r.mu.Unlock()
	if !due {
		return
	}
	debug.FreeOSMemory()
	after := memory.Total()
	r.mu.Lock()
	if after+reliefWorth > footprint {
		// The memory is in use: collecting every few seconds would only cost battery.
		r.gap = min(2*r.gap, reliefMaxGap)
	} else {
		r.gap = reliefMinGap
	}
	r.mu.Unlock()
	if footprint >= reliefCritical {
		r.log(3, fmt.Sprintf("память: %s → %s МБ после внеочередной сборки мусора", megabytes(footprint), megabytes(after)))
	}
}
