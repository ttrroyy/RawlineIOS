//go:build rlios_core && darwin

package rlios

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"RawlineCore/mobile"
)

// URLTestCallback is implemented in Swift; index is the profile's position in the request.
type URLTestCallback interface {
	OnResult(index int32, latencyMs int32, err string)
	OnDone()
}

// URLTest measures every profile of profilesJSON (a JSON array of Profile) in the app process, as
// RawlineMobile's UrlTestRunner: the plain profiles in one probe box that the core runs testConcurrent
// at a time, and every native transport on its own (one at a time, each with the
// relay timeout), so a slow TURN or VK start never holds the plain servers back. A lone plain profile
// gets one retry after a transient failure. Results land as they come; OnDone is called once.
func URLTest(profilesJSON, settingsJSON, testURL string, timeoutMs int32, callback URLTestCallback) error {
	return urlTest(screenTests.begin(), profilesJSON, settingsJSON, testURL, timeoutMs, callback)
}

// WarpTest is URLTest for a new WARP's check, which only StopWarpTest stops.
func WarpTest(profilesJSON, settingsJSON, testURL string, timeoutMs int32, callback URLTestCallback) error {
	return urlTest(warpTests.begin(), profilesJSON, settingsJSON, testURL, timeoutMs, callback)
}

func urlTest(run testRun, profilesJSON, settingsJSON, testURL string, timeoutMs int32, callback URLTestCallback) error {
	if callback == nil {
		return errors.New("nil callback")
	}
	var profiles []Profile
	if err := json.Unmarshal([]byte(profilesJSON), &profiles); err != nil {
		return errors.New("profiles: " + err.Error())
	}
	settings := DefaultSettings()
	if settingsJSON != "" {
		_ = json.Unmarshal([]byte(settingsJSON), &settings)
	}
	if testURL == "" {
		testURL = "https://www.google.com/generate_204"
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	profiles, owner := spreadGroups(profiles)
	var plain, native []int
	for i, p := range profiles {
		if needsCarrier(p) {
			native = append(native, i)
		} else {
			plain = append(plain, i)
		}
	}
	var mu sync.Mutex
	results := groupResults(owner, func(index int, latency int32, err string) { callback.OnResult(int32(index), latency, err) })
	report := func(index int, latency int32, err string) {
		mu.Lock()
		defer mu.Unlock()
		results(index, latency, err)
	}
	go func() {
		var wg sync.WaitGroup
		if len(plain) > 0 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				runURLGroup(profiles, plain, settings, false, testURL, timeoutMs, testConcurrent, run, report)
			}()
		}
		for _, index := range native {
			wg.Add(1)
			go func(index int) {
				defer wg.Done()
				runURLGroup(profiles, []int{index}, settings, true, testURL, relayTestTimeoutMs, 1, run, report)
			}(index)
		}
		wg.Wait()
		callback.OnDone()
	}()
	return nil
}

const (
	// RawlineMobile's defaults: test_concurrent 32, relay_test_timeout_ms 10000. Its MAX_PARALLEL_PROBES 3
	// runs each transport in a process of its own; here they share one process, its environment
	// (RAWLINE_TURN_ACCOUNT_*), working directory and the single-instance cores (AIVPN, CSQTT, SlipStream),
	// so native transports are tested one at a time (nativeSlot).
	testConcurrent     = 32
	relayTestTimeoutMs = 10000
)

const testTimedOut = "test timed out"

func needsCarrier(p Profile) bool {
	var one proxySet
	if err := one.add(p, ProbeTag(0), ""); err != nil {
		return false
	}
	return len(one.carriers) > 0
}

// runURLGroup measures profiles[indices] in one probe box and blocks until the core is done. A stop of the screens'
// tests takes down whatever the core tests; what belongs to another scope then starts over.
func runURLGroup(profiles []Profile, indices []int, settings Settings, native bool, testURL string, timeoutMs int32,
	concurrency int32, run testRun, report func(int, int32, string)) {
	if run.scope == &screenTests {
		measureURLGroup(profiles, indices, settings, native, testURL, timeoutMs, concurrency, run, report)
		return
	}
	for again := 0; ; again++ {
		stops := testGate.stops.Load()
		var mu sync.Mutex
		failed := map[int]string{}
		measureURLGroup(profiles, indices, settings, native, testURL, timeoutMs, concurrency, run, func(i int, latency int32, reason string) {
			if reason == "" {
				report(i, latency, reason)
				return
			}
			mu.Lock()
			failed[i] = reason
			mu.Unlock()
		})
		over := again >= 3 || !run.live() || testGate.stops.Load() == stops
		for i, reason := range failed {
			// A test out of its own time was stopped by nobody else.
			if over || reason == testTimedOut {
				report(i, -1, reason)
				delete(failed, i)
			}
		}
		if len(failed) == 0 {
			return
		}
		indices = slices.Sorted(maps.Keys(failed))
	}
}

func measureURLGroup(profiles []Profile, indices []int, settings Settings, native bool, testURL string, timeoutMs int32,
	concurrency int32, test testRun, report func(int, int32, string)) {
	group := make([]Profile, len(indices))
	for j, i := range indices {
		group[j] = profiles[i]
	}
	measure := func(emit func(int, int32, string)) {
		// A group that has not started yet when the test is stopped does not start.
		if !test.live() {
			for j := range indices {
				emit(j, -1, "test aborted")
			}
			return
		}
		run, skipped, err := buildProbeConfig(group, settings, native)
		for j, reason := range skipped {
			emit(j, -1, reason)
		}
		if err != nil {
			return
		}
		fail := func(err error) {
			for j := range indices {
				if _, skip := skipped[j]; !skip {
					emit(j, -1, err.Error())
				}
			}
		}
		if err := run.AssignBridgePorts(freeLoopbackPort); err != nil {
			fail(err)
			return
		}
		core, err := json.Marshal(run.Core)
		if err != nil {
			fail(err)
			return
		}
		request := &mobile.TestRequest{CoreConfig: string(core), URL: testURL, TimeoutMs: timeoutMs, MaxConcurrency: concurrency}
		if run.Xray != nil {
			xray, err := json.Marshal(run.Xray)
			if err != nil {
				fail(err)
				return
			}
			request.NeedXray, request.XrayConfig, request.XrayOutboundDNSStrategy = true, string(xray), run.XrayDNSStrategy
		}
		for j := range group {
			if _, skip := skipped[j]; !skip {
				request.AddOutboundTag(ProbeTag(j))
			}
		}
		stop, err := startNativeProbes(test, run.Carriers)
		if err != nil {
			fail(err)
			return
		}
		done := make(chan struct{})
		var once, ended sync.Once
		var seenMu sync.Mutex
		seen := map[int]bool{}
		first := func(j int) bool {
			seenMu.Lock()
			defer seenMu.Unlock()
			was := seen[j]
			seen[j] = true
			return !was
		}
		finish := func() { once.Do(func() { stop(); close(done) }) }
		adapter := &urlTestAdapter{emit: func(j int, latency int32, err string) {
			if first(j) {
				emit(j, latency, err)
			}
		}, done: func() {
			ended.Do(func() { endTest(test) })
			finish()
		}}
		if err := startTest(test, func() error { return mobile.StartURLTest(nil, nil, request, adapter) }); err != nil {
			stop()
			// One server the core refuses must not make all the others unreachable: the halves go on their own.
			var rest []int
			for j, i := range indices {
				if _, skip := skipped[j]; !skip {
					rest = append(rest, i)
				}
			}
			if !native && len(rest) > 1 && err != errTestAborted {
				for _, half := range [][]int{rest[:len(rest)/2], rest[len(rest)/2:]} {
					measureURLGroup(profiles, half, settings, native, testURL, timeoutMs, concurrency, test, report)
				}
				return
			}
			fail(err)
			return
		}
		// Every batch with its timeout (a dial and a request may each take one) and time to start and close: a
		// core that never says it is done must not leave the spinners turning.
		batches := time.Duration(len(indices)/int(max(concurrency, 1)) + 1)
		select {
		case <-done:
		case <-test.ctx.Done():
			// Stopped, though the core may go on where it tests for others too: the servers are let go now.
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				finish()
			}
			for j := range indices {
				if _, skip := skipped[j]; !skip && first(j) {
					emit(j, -1, errTestAborted.Error())
				}
			}
		case <-time.After(batches*3*time.Duration(timeoutMs)*time.Millisecond + 30*time.Second):
			// The core stops all tests or none: another one that is running goes on, and this one is only let go.
			wait := time.Duration(0)
			if testGate.running.Load() == 1 {
				testGate.stops.Add(1)
				mobile.StopTests()
				wait = 5 * time.Second
			}
			select {
			case <-done:
			case <-time.After(wait):
				adapter.done()
			}
			for j := range indices {
				if _, skip := skipped[j]; !skip && first(j) {
					emit(j, -1, testTimedOut)
				}
			}
		}
	}
	emit := func(j int, latency int32, err string) { report(indices[j], latency, err) }
	if native || len(indices) != 1 {
		measure(emit)
		return
	}
	// A single, independent retry after a transient DNS or connection failure (retryUrlFailure).
	var latency int32
	var reason string
	measure(func(_ int, l int32, e string) { latency, reason = l, e })
	if reason != "" && retryURLFailure(reason) && test.live() {
		time.Sleep(250 * time.Millisecond)
		measure(func(_ int, l int32, e string) { latency, reason = l, e })
	}
	emit(0, latency, reason)
}

func retryURLFailure(reason string) bool {
	r := strings.ToLower(strings.TrimSpace(reason))
	return r == "eof" || strings.HasSuffix(r, ": eof") || strings.HasSuffix(r, "context deadline exceeded") ||
		strings.HasSuffix(r, "i/o timeout") || strings.HasSuffix(r, "connection reset by peer")
}

// startProbeCarriers starts the native transports of a probe set in the app process (the app is not
// bound by the extension's memory budget); the returned stop closes them.
func startProbeCarriers(ctx context.Context, specs []CarrierSpec) (func(), error) {
	if len(specs) == 0 {
		return nil, nil
	}
	var started []Carrier
	stop := func() {
		for _, c := range started {
			_ = c.Close()
		}
	}
	for _, spec := range specs {
		c, err := newCarrier(spec.Kind)
		if err != nil {
			stop()
			return nil, err
		}
		if err := c.Start(ctx, spec, func(string) {}); err != nil {
			_ = c.Close()
			stop()
			return nil, err
		}
		started = append(started, c)
	}
	return stop, nil
}

type urlTestAdapter struct {
	emit func(index int, latencyMs int32, err string)
	done func()
}

func (a *urlTestAdapter) OnResult(tag string, latencyMs int32, err string) {
	index, convErr := strconv.Atoi(strings.TrimPrefix(tag, "probe-"))
	if convErr != nil {
		return
	}
	if err != "" {
		latencyMs = -1
	}
	a.emit(index, latencyMs, err)
}

func (a *urlTestAdapter) OnVPNStatus(string, bool, string, string) {}

func (a *urlTestAdapter) OnDone() { a.done() }

// IPTestCallback receives the exit IP and its country for each profile index.
type IPTestCallback interface {
	OnResult(index int32, ip string, countryCode string, err string)
	OnDone()
}

// IPTest looks up the exit IP and country of every profile in profilesJSON, like URLTest.
func IPTest(profilesJSON, settingsJSON string, callback IPTestCallback) error {
	if callback == nil {
		return errors.New("nil callback")
	}
	test := screenTests.begin()
	var profiles []Profile
	if err := json.Unmarshal([]byte(profilesJSON), &profiles); err != nil {
		return errors.New("profiles: " + err.Error())
	}
	settings := DefaultSettings()
	if settingsJSON != "" {
		_ = json.Unmarshal([]byte(settingsJSON), &settings)
	}
	run, skipped, err := buildProbeConfig(profiles, settings, true)
	for i, reason := range skipped {
		callback.OnResult(int32(i), "", "", reason)
	}
	if err != nil {
		callback.OnDone()
		return nil
	}
	if err := run.AssignBridgePorts(freeLoopbackPort); err != nil {
		return err
	}
	core, err := json.Marshal(run.Core)
	if err != nil {
		return err
	}
	request := &mobile.TestRequest{CoreConfig: string(core), TimeoutMs: 10000, MaxConcurrency: 4, IPProvider: "auto"}
	if run.Xray != nil {
		xray, err := json.Marshal(run.Xray)
		if err != nil {
			return err
		}
		request.NeedXray, request.XrayConfig, request.XrayOutboundDNSStrategy = true, string(xray), run.XrayDNSStrategy
	}
	for i := range profiles {
		if _, skip := skipped[i]; !skip {
			request.AddOutboundTag(ProbeTag(i))
		}
	}
	stop, err := startNativeProbes(test, run.Carriers)
	if err == errTestAborted { // stopped while it was being built
		callback.OnDone()
		return nil
	}
	if err != nil {
		return err
	}
	if len(run.Carriers) > 0 {
		request.TimeoutMs = 20000
	}
	err = startTest(test, func() error {
		return mobile.StartIPTest(nil, request, &ipTestAdapter{callback: callback, test: test, stop: stop})
	})
	if err != nil {
		stop()
	}
	if err == errTestAborted {
		callback.OnDone()
		return nil
	}
	return err
}

type ipTestAdapter struct {
	callback IPTestCallback
	test     testRun
	stop     func()
}

func (a *ipTestAdapter) OnResult(tag string, ip string, countryCode string, err string) {
	if index, convErr := strconv.Atoi(strings.TrimPrefix(tag, "probe-")); convErr == nil {
		a.callback.OnResult(int32(index), ip, countryCode, err)
	}
}

func (a *ipTestAdapter) OnDone() {
	endTest(a.test)
	a.stop()
	a.callback.OnDone()
}
