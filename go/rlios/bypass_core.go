//go:build rlios_core && darwin

package rlios

import (
	"context"

	"RawlineCore/internal/dpi"
)

// Dpi serves the screens of the DPI bypass: a request and an answer in JSON, described in RawlineCore's
// internal/dpi/api.go. "update" goes to the network: call it off the main thread.
func Dpi(request string) string {
	return dpi.Call(context.Background(), bypassFolder(), request)
}

var bypassTests testScope

// BypassTest is URLTest for the search of a strategy and the check of a site, which only StopBypassTest stops.
func BypassTest(profilesJSON, settingsJSON, testURL string, timeoutMs int32, callback URLTestCallback) error {
	return urlTest(bypassTests.begin(), profilesJSON, settingsJSON, testURL, timeoutMs, callback)
}

// StopBypassTest cancels BypassTest and nothing else.
func StopBypassTest() { bypassTests.stop() }
