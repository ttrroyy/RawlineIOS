//go:build rlios_core && darwin

package rlios

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"RawlineCore/mobile"
)

// testScope is the tests that are stopped together: those of the screens, a new WARP's check, one address search.
type testScope struct {
	mu      sync.Mutex
	pending bool
	running int32
	ctx     context.Context
	cancel  context.CancelFunc
}

// testRun is one test: it belongs to its scope until that is stopped.
type testRun struct {
	scope *testScope
	ctx   context.Context
}

var screenTests, warpTests testScope

func (s *testScope) begin() testRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		s.ctx, s.cancel = context.WithCancel(context.Background())
	}
	return testRun{s, s.ctx}
}

func (r testRun) live() bool { return r.ctx.Err() == nil }

// The core has one stop for all its tests and takes a test's context only at the end of its start, so a stop that
// came during a start missed that test. Starts therefore go one at a time through testGate, and a stop that finds the
// gate taken leaves its mark for the one who holds it.
var testGate struct {
	start   sync.Mutex
	running atomic.Int32
	// stops counts the core's stops: a test of another scope that one of them took down starts over (runURLGroup).
	stops atomic.Int64
}

var errTestAborted = errors.New("test aborted")

// takeTestStop does the stop that is waiting in the scope, if any. The screens' tests may load data for minutes, so
// they are always stopped for real; the short ones of another scope run out by themselves while anything else is
// tested. Under testGate.start.
func (s *testScope) takeTestStop() {
	s.mu.Lock()
	pending, own := s.pending, s.running
	s.pending = false
	s.mu.Unlock()
	if pending && own > 0 && (s == &screenTests || own == testGate.running.Load()) {
		testGate.stops.Add(1)
		mobile.StopTests()
	}
}

func (s *testScope) count(n int32) {
	s.mu.Lock()
	s.running += n
	s.mu.Unlock()
	testGate.running.Add(n)
}

// startTest runs start, one of the core's Start…Test. After nil its OnDone must call endTest.
func startTest(run testRun, start func() error) error {
	testGate.start.Lock()
	run.scope.takeTestStop()
	err := errTestAborted
	if run.live() {
		run.scope.count(1)
		if err = start(); err != nil {
			run.scope.count(-1)
		}
		run.scope.takeTestStop()
	}
	testGate.start.Unlock()
	// A stop that came meanwhile found the gate taken; one of yet another scope matters less, its tests are short.
	screenTests.settle()
	run.scope.settle()
	return err
}

func endTest(run testRun) { run.scope.count(-1) }

func (s *testScope) settle() {
	for {
		s.mu.Lock()
		pending := s.pending
		s.mu.Unlock()
		if !pending || !testGate.start.TryLock() {
			return
		}
		s.takeTestStop()
		testGate.start.Unlock()
	}
}

func (s *testScope) stop() {
	s.mu.Lock()
	s.pending = true
	if s.cancel != nil {
		s.cancel()
	}
	s.ctx, s.cancel = nil, nil
	s.mu.Unlock()
	s.settle()
}

// StopURLTests cancels the running tests of the screens (their OnDone still fires).
func StopURLTests() { screenTests.stop() }

// StopWarpTest cancels a new WARP's check (WarpTest) and nothing else.
func StopWarpTest() { warpTests.stop() }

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
func startNativeProbes(run testRun, specs []CarrierSpec) (func(), error) {
	if len(specs) == 0 {
		return func() {}, nil
	}
	release, ok := takeNativeSlot(run.ctx)
	if !ok {
		return nil, errTestAborted
	}
	stop, err := startProbeCarriers(run.ctx, specs)
	if err != nil {
		release()
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { stop(); release() }) }, nil
}
