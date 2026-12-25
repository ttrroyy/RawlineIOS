//go:build rlios_core && darwin

package rlios

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"RawlineCore/carriers/freeturn"
	"RawlineCore/carriers/mrtt"
	"RawlineCore/carriers/qwdtt"
	"RawlineCore/carriers/sstp"
)

func init() {
	// MRTT's go_client with Rawline's launch file (script/prepare_mrtt.py).
	registerProgram("mrtt", mrtt.Run, configFlag("-config"), nil)
	registerProgram("qwdtt", qwdtt.Run, configFlag("-config"), nil)
	// CSQTT: qWDTT's bridge with the CSQTT Rust client in process (RlCsqtt*.framework, one per protocol
	// version).
	registerProgram("csqtt", qwdtt.Run, configFlag("-csqtt-config"), nil)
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
	// A WireGuard configuration of a TCP session waits in the profile for the UDP mode.
	if tunnel, ok := core["tunnel"].(map[string]any); ok && str(tunnel["mode"]) == "none" {
		tunnel["config"] = ""
	}
	if dir, err := os.UserCacheDir(); err == nil {
		cfg["state_dir"] = filepath.Join(dir, "freeturn")
		_ = os.MkdirAll(cfg["state_dir"].(string), 0o700)
	}
}

// freeturnTeams serves the TURN of VK Teams or of a bound account to a FreeTurn (helperTURN sets "teams").
func freeturnTeams(ctx context.Context, cfg map[string]any) (func(), error) {
	if teams, _ := cfg["teams"].(bool); !teams {
		return func() {}, nil
	}
	account := []byte(`{"provider":"teams"}`)
	if chosen, ok := cfg["turn_account"].(map[string]any); ok {
		account, _ = json.Marshal(chosen)
	}
	address, key, err := qwdtt.ServeAccountTURN(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("Аккаунт не выдал TURN для FreeTurn: %w", err)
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
