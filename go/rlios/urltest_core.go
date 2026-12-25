//go:build rlios_core && darwin

package rlios

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
// at a time, and every native transport on its own (maxParallelProbes at once, each with the
// relay timeout), so a slow TURN or VK start never holds the plain servers back. A lone plain profile
// gets one retry after a transient failure. Results land as they come; OnDone is called once.
func URLTest(profilesJSON, settingsJSON, testURL string, timeoutMs int32, callback URLTestCallback) error {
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
	generation := urlTestGeneration.Load()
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
				runURLGroup(profiles, plain, settings, false, testURL, timeoutMs, testConcurrent, generation, report)
			}()
		}
		slots := make(chan struct{}, maxParallelProbes)
		for _, index := range native {
			wg.Add(1)
			go func(index int) {
				defer wg.Done()
				slots <- struct{}{}
				defer func() { <-slots }()
				runURLGroup(profiles, []int{index}, settings, true, testURL, relayTestTimeoutMs, 1, generation, report)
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
	// so native transports are tested one at a time.
	testConcurrent     = 32
	relayTestTimeoutMs = 10000
	maxParallelProbes  = 1
)

// urlTestGeneration moves on with every stop: a group that has not started yet when the test is
// stopped reports itself aborted instead of starting.
var urlTestGeneration atomic.Int64

func needsCarrier(p Profile) bool {
	var one proxySet
	if err := one.add(p, ProbeTag(0), ""); err != nil {
		return false
	}
	return len(one.carriers) > 0
}

// runURLGroup measures profiles[indices] in one probe box and blocks until the core is done.
func runURLGroup(profiles []Profile, indices []int, settings Settings, native bool, testURL string, timeoutMs int32,
	concurrency int32, generation int64, report func(int, int32, string)) {
	group := make([]Profile, len(indices))
	for j, i := range indices {
		group[j] = profiles[i]
	}
	measure := func(emit func(int, int32, string)) {
		if urlTestGeneration.Load() != generation {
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
		// A stop that came while the config was built: nothing is started for it (probeContextFor refuses
		// under the same lock StopURLTests takes, so no fresh context outlives the stop).
		ctx, live := probeContextFor(generation)
		if !live {
			fail(errors.New("test aborted"))
			return
		}
		stop, err := startProbeCarriers(ctx, run.Carriers)
		if err != nil {
			fail(err)
			return
		}
		if urlTestGeneration.Load() != generation {
			if stop != nil {
				stop()
			}
			fail(errors.New("test aborted"))
			return
		}
		done := make(chan struct{})
		var once sync.Once
		var seenMu sync.Mutex
		seen := map[int]bool{}
		first := func(j int) bool {
			seenMu.Lock()
			defer seenMu.Unlock()
			was := seen[j]
			seen[j] = true
			return !was
		}
		adapter := &urlTestAdapter{emit: func(j int, latency int32, err string) {
			if first(j) {
				emit(j, latency, err)
			}
		}, done: func() {
			once.Do(func() {
				if stop != nil {
					stop()
				}
				close(done)
			})
		}}
		if err := mobile.StartURLTest(nil, nil, request, adapter); err != nil {
			if stop != nil {
				stop()
			}
			// One server the core refuses must not make all the others unreachable: the halves go on their own.
			var rest []int
			for j, i := range indices {
				if _, skip := skipped[j]; !skip {
					rest = append(rest, i)
				}
			}
			if !native && len(rest) > 1 {
				for _, half := range [][]int{rest[:len(rest)/2], rest[len(rest)/2:]} {
					runURLGroup(profiles, half, settings, native, testURL, timeoutMs, concurrency, generation, report)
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
		case <-time.After(batches*3*time.Duration(timeoutMs)*time.Millisecond + 30*time.Second):
			mobile.StopTests()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				adapter.done()
			}
			for j := range indices {
				if _, skip := skipped[j]; !skip && first(j) {
					emit(j, -1, "test timed out")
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
	if reason != "" && retryURLFailure(reason) && urlTestGeneration.Load() == generation {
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

// StopURLTests cancels running tests (their OnDone still fires).
func StopURLTests() {
	urlTestGeneration.Add(1)
	probes.Lock()
	if probes.cancel != nil {
		probes.cancel()
	}
	probes.ctx, probes.cancel = nil, nil
	probes.Unlock()
	mobile.StopTests()
}

// probes is the context native transports of tests start under; a stop cancels their start.
var probes struct {
	sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
}

func probeContext() context.Context {
	probes.Lock()
	defer probes.Unlock()
	return probeContextLocked()
}

// probeContextFor is probeContext for a test of the given generation; false once that test was stopped.
func probeContextFor(generation int64) (context.Context, bool) {
	probes.Lock()
	defer probes.Unlock()
	if urlTestGeneration.Load() != generation {
		return nil, false
	}
	return probeContextLocked(), true
}

func probeContextLocked() context.Context {
	if probes.ctx == nil {
		probes.ctx, probes.cancel = context.WithCancel(context.Background())
	}
	return probes.ctx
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
	generation := urlTestGeneration.Load()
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
	stop, err := startProbeCarriers(probeContext(), run.Carriers)
	if err != nil {
		return err
	}
	if urlTestGeneration.Load() != generation { // stopped while it was being built
		if stop != nil {
			stop()
		}
		callback.OnDone()
		return nil
	}
	if stop != nil {
		request.TimeoutMs = 20000
	}
	if err := mobile.StartIPTest(nil, request, &ipTestAdapter{callback: callback, stop: stop}); err != nil {
		if stop != nil {
			stop()
		}
		return err
	}
	return nil
}

type ipTestAdapter struct {
	callback IPTestCallback
	stop     func()
}

func (a *ipTestAdapter) OnResult(tag string, ip string, countryCode string, err string) {
	if index, convErr := strconv.Atoi(strings.TrimPrefix(tag, "probe-")); convErr == nil {
		a.callback.OnResult(int32(index), ip, countryCode, err)
	}
}

func (a *ipTestAdapter) OnDone() {
	if a.stop != nil {
		a.stop()
	}
	a.callback.OnDone()
}
