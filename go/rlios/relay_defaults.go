package rlios

// Relay import defaults (RawlineMobile's RelayImportDefaults, «Режимы по умолчанию»): what a qWDTT, WDTT Plus,
// MRTT or CSQTT profile takes when its link names nothing for a setting. The app sets them once
// (SetRelayImportDefaults) and again whenever the user changes them; they apply only while links are
// parsed, so a stored profile is never touched.

import (
	"encoding/json"
	"sync"
)

var relayDefaults struct {
	sync.RWMutex
	values map[string]map[string]any
}

// SetRelayImportDefaults takes {"qwdtt": {"mode": "raw", …}, "csqtt": {…}, …}; "" or "{}" clears them.
func SetRelayImportDefaults(defaultsJSON string) error {
	values := map[string]map[string]any{}
	if defaultsJSON != "" {
		if err := json.Unmarshal([]byte(defaultsJSON), &values); err != nil {
			return err
		}
	}
	relayDefaults.Lock()
	relayDefaults.values = values
	relayDefaults.Unlock()
	return nil
}

func relayDefault(kind, key string) (any, bool) {
	relayDefaults.RLock()
	defer relayDefaults.RUnlock()
	v, ok := relayDefaults.values[kind][key]
	return v, ok
}

// relayString is the chosen default of a string setting, builtin when none is chosen.
func relayString(kind, key, builtin string) string {
	if v, ok := relayDefault(kind, key); ok {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return builtin
}

// relayBool is the chosen default of a flag, builtin when none is chosen.
func relayBool(kind, key string, builtin bool) bool {
	if v, ok := relayDefault(kind, key); ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return builtin
}

// relayInt is the chosen default of a number within [low, high], builtin when none is chosen.
func relayInt(kind, key string, builtin, low, high int) int {
	if v, ok := relayDefault(kind, key); ok {
		if n, ok := v.(float64); ok && int(n) >= low && int(n) <= high {
			return int(n)
		}
	}
	return builtin
}

// relayAccount is the account a relay profile without hashes runs on: VK Teams (no account) when the user
// prefers it, else the bound VK account.
func relayAccount(kind string) string {
	if relayBool(kind, "prefer_teams", false) {
		return "teams"
	}
	return "vk"
}
