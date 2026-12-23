package rlios

import (
	"path/filepath"
	"testing"
)

func TestWDTTPlusMasqueArgs(t *testing.T) {
	dir := t.TempDir()
	for _, cfg := range []map[string]any{{}, {"rt_masque": false, "rt_masque_server_bootstrap": true}} {
		if args, err := wdttPlusMasqueArgs(cfg, dir); err != nil || args != nil {
			t.Error(args, err)
		}
	}
	args, err := wdttPlusMasqueArgs(map[string]any{"rt_masque": true}, dir)
	if err != nil || len(args) != 3 || args[0] != "-rt-masque-config" || args[1] != filepath.Join(dir, "wdttplus", "rt-masque-v1.json") || args[2] != "-rt-masque-accept-tos=true" {
		t.Error(args, err)
	}
}
