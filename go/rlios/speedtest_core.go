//go:build rlios_core && darwin

package rlios

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"RawlineCore/mobile"
)

// Speed and service tests (RawlineMobile's SpeedTestRunner / ServiceTestRunner) in the app process, on the
// same probe set as URLTest.

// probeRequest builds the probe box of profilesJSON and starts its native transports; skipped indexes get
// their reason through skip.
func probeRequest(test testRun, profilesJSON, settingsJSON string, skip func(int, string)) (*mobile.TestRequest, func(), error) {
	var profiles []Profile
	if err := json.Unmarshal([]byte(profilesJSON), &profiles); err != nil {
		return nil, nil, errors.New("profiles: " + err.Error())
	}
	settings := DefaultSettings()
	if settingsJSON != "" {
		_ = json.Unmarshal([]byte(settingsJSON), &settings)
	}
	run, skipped, err := buildProbeConfig(profiles, settings, true)
	for i, reason := range skipped {
		skip(i, reason)
	}
	if err != nil {
		return nil, nil, nil
	}
	if err := run.AssignBridgePorts(freeLoopbackPort); err != nil {
		return nil, nil, err
	}
	core, err := json.Marshal(run.Core)
	if err != nil {
		return nil, nil, err
	}
	request := &mobile.TestRequest{CoreConfig: string(core)}
	if run.Xray != nil {
		xray, err := json.Marshal(run.Xray)
		if err != nil {
			return nil, nil, err
		}
		request.NeedXray, request.XrayConfig, request.XrayOutboundDNSStrategy = true, string(xray), run.XrayDNSStrategy
	}
	for i := range profiles {
		if _, s := skipped[i]; !s {
			request.AddOutboundTag(ProbeTag(i))
		}
	}
	stop, err := startNativeProbes(test, run.Carriers)
	if err == errTestAborted {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return request, stop, nil
}

func probeIndex(tag string) (int32, bool) {
	i, err := strconv.Atoi(strings.TrimPrefix(tag, "probe-"))
	return int32(i), err == nil
}

// SpeedTestCallback receives each profile's result: speeds as the core formats them ("12.3 Mbps").
type SpeedTestCallback interface {
	OnResult(index int32, download, upload string, latencyMs int32, server, err string)
	OnDone()
}

// SpeedTest measures download (and upload when asked) of each profile, one at a time.
func SpeedTest(profilesJSON, settingsJSON string, upload bool, callback SpeedTestCallback) error {
	if callback == nil {
		return errors.New("nil callback")
	}
	test := screenTests.begin()
	request, stop, err := probeRequest(test, profilesJSON, settingsJSON, func(i int, reason string) {
		callback.OnResult(int32(i), "", "", -1, "", reason)
	})
	if err != nil {
		return err
	}
	if request == nil {
		callback.OnDone()
		return nil
	}
	request.TestDownload, request.TestUpload, request.TimeoutMs, request.MaxConcurrency = true, upload, 30000, 1
	err = startTest(test, func() error { return mobile.StartSpeedTest(nil, nil, request, &speedAdapter{callback, test, stop}) })
	if err != nil {
		stop()
	}
	if err == errTestAborted { // stopped while it was being built
		callback.OnDone()
		return nil
	}
	return err
}

// SpeedTestProgress returns the running test's live state as JSON {tag, download, upload, running}.
func SpeedTestProgress() string {
	r := mobile.QuerySpeedTest()
	b, _ := json.Marshal(map[string]any{"tag": r.Tag, "download": r.DlSpeed, "upload": r.UlSpeed, "running": r.Running})
	return string(b)
}

type speedAdapter struct {
	callback SpeedTestCallback
	test     testRun
	stop     func()
}

func (a *speedAdapter) OnResult(r *mobile.SpeedTestResult) {
	if i, ok := probeIndex(r.Tag); ok {
		server := strings.TrimSpace(r.ServerName + " " + r.ServerCountry)
		a.callback.OnResult(i, r.DlSpeed, r.UlSpeed, r.Latency, server, r.Error)
	}
}

func (a *speedAdapter) OnDone() { endTest(a.test); a.stop(); a.callback.OnDone() }

// ServiceTestCallback receives each profile's checks as the core's JSON {checks:[{id,name,category,status,
// region,note}], ip_info:[…]}.
type ServiceTestCallback interface {
	OnResult(index int32, resultJSON, err string)
	OnDone()
}

// ServiceTest checks which services (YouTube, ChatGPT, …) open through each profile.
func ServiceTest(profilesJSON, settingsJSON string, callback ServiceTestCallback) error {
	return ServiceTestOnly(profilesJSON, settingsJSON, "", callback)
}

// ServiceTestOnly checks just the services named (their ids, comma-separated), without the exit address's details; ""
// is all of them with the details.
func ServiceTestOnly(profilesJSON, settingsJSON, services string, callback ServiceTestCallback) error {
	if callback == nil {
		return errors.New("nil callback")
	}
	test := screenTests.begin()
	request, stop, err := probeRequest(test, profilesJSON, settingsJSON, func(i int, reason string) {
		callback.OnResult(int32(i), "", reason)
	})
	if err != nil {
		return err
	}
	if request == nil {
		callback.OnDone()
		return nil
	}
	request.TimeoutMs, request.MaxConcurrency = 15000, 4
	for _, id := range splitList(services) {
		request.AddServiceCheck(id)
		request.SkipIPInfo = true
	}
	err = startTest(test, func() error { return mobile.StartServiceTest(nil, request, &serviceAdapter{callback, test, stop}) })
	if err != nil {
		stop()
	}
	if err == errTestAborted { // stopped while it was being built
		callback.OnDone()
		return nil
	}
	return err
}

type serviceAdapter struct {
	callback ServiceTestCallback
	test     testRun
	stop     func()
}

func (a *serviceAdapter) OnResult(tag, resultJSON, err string) {
	if i, ok := probeIndex(tag); ok {
		a.callback.OnResult(i, resultJSON, err)
	}
}

func (a *serviceAdapter) OnDone() { endTest(a.test); a.stop(); a.callback.OnDone() }
