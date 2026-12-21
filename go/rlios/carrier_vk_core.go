//go:build rlios_core && darwin

package rlios

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"RawlineCore/carriers/freeturn"
	"RawlineCore/carriers/mrtt"
	"RawlineCore/carriers/qwdtt"
	"RawlineCore/carriers/sstp"
)

// extensionQwdttWorkers caps qWDTT's parallel TURN workers inside the Network Extension: every
// worker holds a DTLS session, a TURN allocation and their buffers, and the Android fan-out (up to
// 162) would not fit the extension's memory budget. Two groups of nine keep a mobile link's speed.
const extensionQwdttWorkers = 18

// extensionCsqttWorkers caps CSQTT's workers (Android default 18, CSQTT's own 10).
const extensionCsqttWorkers = 10

// extensionFreeturnStreams caps FreeTurn's TURN allocations (Android default 12) for the same reason.
const extensionFreeturnStreams = 8

func init() {
	// MRTT's go_client with Rawline's launch file (script/prepare_mrtt.py); its workers share qWDTT's cap.
	registerProgram("mrtt", mrtt.Run, configFlag("-config"), func(cfg map[string]any) { capInt(cfg, "workers", 18) })
	registerProgram("qwdtt", qwdtt.Run, configFlag("-config"), func(cfg map[string]any) {
		capInt(cfg, "workers", extensionQwdttWorkers)
	})
	// CSQTT: qWDTT's bridge with the CSQTT Rust client in process (RlCsqtt*.framework, one per protocol
	// version). Every worker is a TURN allocation with its own buffers: the extension keeps the default ten.
	registerProgram("csqtt", qwdtt.Run, configFlag("-csqtt-config"), func(cfg map[string]any) {
		capInt(cfg, "workers", extensionCsqttWorkers)
	})
	registerProgram("sstp", sstp.Run, configFlag("--rawline-config"), nil)
	// FreeTurn: on VK Teams its client would start the bundled qwdtt as a helper process, which iOS
	// does not allow; the helper's TURN service runs in process instead (as for WDTT Plus) and the
	// client finds it through RAWLINE_TURN_ACCOUNT_URL/KEY.
	RegisterCarrier("freeturn", func() Carrier {
		return &programCarrier{kind: "freeturn", run: freeturn.Run, args: configFlag("--rawline-config"), adjust: freeturnAdjust, prepare: freeturnTeams}
	})
}

func freeturnAdjust(cfg map[string]any) {
	core, _ := cfg["core"].(map[string]any)
	if core == nil {
		return
	}
	if proxy, ok := core["proxy"].(map[string]any); ok {
		proxy["listen"] = cfg["listen"]
	}
	if turn, ok := core["turn"].(map[string]any); ok {
		capInt(turn, "n", extensionFreeturnStreams)
	}
	if vk, ok := core["vk"].(map[string]any); ok {
		capInt(vk, "streamsPerCred", extensionFreeturnStreams)
	}
	if dir, err := os.UserCacheDir(); err == nil {
		cfg["state_dir"] = filepath.Join(dir, "freeturn")
		_ = os.MkdirAll(cfg["state_dir"].(string), 0o700)
	}
}

// freeturnTeams serves VK Teams TURN for a FreeTurn on Teams (bindAccount sets "teams").
func freeturnTeams(ctx context.Context, cfg map[string]any) (func(), error) {
	if teams, _ := cfg["teams"].(bool); !teams {
		return func() {}, nil
	}
	address, key, err := qwdtt.ServeAccountTURN(ctx, []byte(`{"provider":"teams"}`))
	if err != nil {
		return nil, fmt.Errorf("«Первый мессенджер Пашки» Teams не выдал TURN для FreeTurn: %w", err)
	}
	return setTurnAccountEnv(address, key), nil
}

// turnEnv guards RAWLINE_TURN_ACCOUNT_URL/KEY, the process-wide variables through which FreeTurn and WDTT Plus
// (separate processes on Android, packages of one process here) find the TURN helper of their run.
var turnEnv = &qwdtt.TurnEnv

// setTurnAccountEnv names a run's TURN helper; the stop it returns clears the variables only while they are
// still this run's, so a run stopping late does not take them from the run that started after it.
func setTurnAccountEnv(address, key string) func() {
	turnEnv.Lock()
	_ = os.Setenv("RAWLINE_TURN_ACCOUNT_URL", address)
	_ = os.Setenv("RAWLINE_TURN_ACCOUNT_KEY", key)
	turnEnv.Unlock()
	return func() {
		turnEnv.Lock()
		defer turnEnv.Unlock()
		if os.Getenv("RAWLINE_TURN_ACCOUNT_URL") == address && os.Getenv("RAWLINE_TURN_ACCOUNT_KEY") == key {
			_ = os.Unsetenv("RAWLINE_TURN_ACCOUNT_URL")
			_ = os.Unsetenv("RAWLINE_TURN_ACCOUNT_KEY")
		}
	}
}

func clearTurnAccountEnv() {
	turnEnv.Lock()
	_ = os.Unsetenv("RAWLINE_TURN_ACCOUNT_URL")
	_ = os.Unsetenv("RAWLINE_TURN_ACCOUNT_KEY")
	turnEnv.Unlock()
}
