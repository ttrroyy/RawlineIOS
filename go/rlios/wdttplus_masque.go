package rlios

import (
	"fmt"
	"os"
	"path/filepath"
)

// wdttPlusMasqueArgs lets WDTT Plus register its WARP device for the MASQUE fallback and keep it, as Rawline does.
// Without a file of its own the client drops the fallback and goes on without it. dir is the app group container.
// Registering through the server (rt_masque_server_bootstrap) needs a saved SSH sign-in, which iOS keeps for no
// WDTT Plus server: the registration goes straight to Cloudflare, as theirs does then.
func wdttPlusMasqueArgs(cfg map[string]any, dir string) ([]string, error) {
	if on, _ := cfg["rt_masque"].(bool); !on {
		return nil, nil
	}
	dir, err := filepath.Abs(filepath.Join(dir, "wdttplus"))
	if err == nil {
		err = os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return nil, fmt.Errorf("wdttplus: MASQUE state: %w", err)
	}
	return []string{"-rt-masque-config", filepath.Join(dir, "rt-masque-v1.json"), "-rt-masque-accept-tos=true"}, nil
}
