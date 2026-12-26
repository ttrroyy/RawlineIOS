//go:build rlios_core && darwin

package rlios

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"RawlineCore/mobile"
)

// The core has one stop for all its tests and takes a test's context only at the end of its start, so a stop that
// came during a start missed that test. Starts therefore go one at a time through testGate, and a stop that finds the
// gate taken leaves its mark for the one who holds it.
var testGate struct {
	start   sync.Mutex
	state   sync.Mutex
	pending bool
	running atomic.Int32
}

var errTestAborted = errors.New("test aborted")

// takeTestStop does the stop that is waiting, if any, and tells whether generation is still the current one. Under
// testGate.start.
func takeTestStop(generation int64) bool {
	testGate.state.Lock()
	pending := testGate.pending
	testGate.pending = false
	live := urlTestGeneration.Load() == generation
	testGate.state.Unlock()
	if pending {
		mobile.StopTests()
	}
	return live
}

// startTest runs start, one of the core's Start…Test, for a test of the given generation. After nil its OnDone must
// call endTest.
func startTest(generation int64, start func() error) error {
	testGate.start.Lock()
	err := errTestAborted
	if takeTestStop(generation) {
		testGate.running.Add(1)
		if err = start(); err != nil {
			testGate.running.Add(-1)
		}
		takeTestStop(generation)
	}
	testGate.start.Unlock()
	settleTestStop()
	return err
}

func endTest() { testGate.running.Add(-1) }

func settleTestStop() {
	for {
		testGate.state.Lock()
		pending := testGate.pending
		testGate.state.Unlock()
		if !pending || !testGate.start.TryLock() {
			return
		}
		takeTestStop(0)
		testGate.start.Unlock()
	}
}

// StopURLTests cancels running tests (their OnDone still fires).
func StopURLTests() {
	testGate.state.Lock()
	urlTestGeneration.Add(1)
	testGate.pending = true
	testGate.state.Unlock()
	probes.Lock()
	if probes.cancel != nil {
		probes.cancel()
	}
	probes.ctx, probes.cancel = nil, nil
	probes.Unlock()
	settleTestStop()
}

// nativeSlot: the native transports share this process, its working directory and the single-instance cores, so every
// kind of test takes turns with them.
var nativeSlot = make(chan struct{}, 1)

// takeNativeSlot waits for the turn; false once the test was stopped. release gives it back, once.
func takeNativeSlot(ctx context.Context) (release func(), ok bool) {
	select {
	case nativeSlot <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-nativeSlot }) }, true
	case <-ctx.Done():
		return nil, false
	}
}

// startNativeProbes takes the turn and starts the transports of a probe set; the stop closes them and gives it back.
// A set without any needs neither.
func startNativeProbes(generation int64, specs []CarrierSpec) (func(), error) {
	if len(specs) == 0 {
		return func() {}, nil
	}
	ctx, live := probeContextFor(generation)
	if !live {
		return nil, errTestAborted
	}
	release, ok := takeNativeSlot(ctx)
	if !ok {
		return nil, errTestAborted
	}
	stop, err := startProbeCarriers(ctx, specs)
	if err != nil {
		release()
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { stop(); release() }) }, nil
}
