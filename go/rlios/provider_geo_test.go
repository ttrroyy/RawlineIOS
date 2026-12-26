package rlios

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuleSetPathsAreAbsolute(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "rule-sets"), 0o755)
	os.WriteFile(filepath.Join(dir, "rule-sets", "geoip-ru.srs"), emptyRuleSet(), 0o644)
	sets := []any{
		map[string]any{"type": "remote", "tag": "geoip-ru", "format": "binary", "initial_path": "rule-sets/geoip-ru.srs"},
		map[string]any{"type": "remote", "tag": "gone", "format": "binary", "initial_path": "rule-sets/gone.srs"},
		map[string]any{"type": "remote", "tag": "json", "format": "source", "initial_path": emptyRuleSetSource},
		map[string]any{"type": "local", "tag": "lost", "format": "binary", "path": "provider-geo/lost.srs"},
	}
	placeRuleSets(map[string]any{"route": map[string]any{"rule_set": sets}}, dir)
	for i, want := range []string{"rule-sets/geoip-ru.srs", emptyRuleSetBinary, emptyRuleSetSource, emptyRuleSetBinary} {
		rs := sets[i].(map[string]any)
		got := firstNonEmpty(str(rs["initial_path"]), str(rs["path"]))
		if got != filepath.Join(dir, filepath.FromSlash(want)) {
			t.Fatalf("%v: %s", rs["tag"], got)
		}
		if _, err := os.Stat(got); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProviderGeoLists(t *testing.T) {
	was := dataDir
	defer SetDataDir(was)
	SetDataDir(t.TempDir())
	route, err := ParseProviderRoute(`{"Name":"p","Geoipurl":"https://geo.example/geoip.dat","DirectIp":["geoip:whitelist"],"DirectSites":["geosite:category-ru"]}`)
	if err != nil || route.GeoIPURL != "https://geo.example/geoip.dat" || route.GeoSiteURL != "" {
		t.Fatal(err, route)
	}
	settings := DefaultSettings()
	settings.ProviderRoute = route
	settings.BundledRuleSets = []string{"geoip-whitelist"}
	server := Profile{Name: "s", Type: "socks", Supported: true, Outbound: map[string]any{"type": "socks", "server": "192.0.2.1", "server_port": 1}}
	kinds := func() string {
		run, err := BuildConfig(server, settings)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, item := range run.Core["route"].(map[string]any)["rule_set"].([]any) {
			rs := item.(map[string]any)
			if rs["type"] == "local" && rs["initial_path"] != nil {
				t.Fatal("a local list has no initial_path", rs)
			}
			out = append(out, str(rs["tag"])+"="+str(rs["type"]))
		}
		return strings.Join(out, " ")
	}
	if got := kinds(); !strings.Contains(got, "geoip-whitelist=remote") {
		t.Fatal(got)
	}
	file := filepath.Join(dataDir, filepath.FromSlash(providerGeoName(route.GeoIPURL, "geoip-whitelist")))
	os.MkdirAll(filepath.Dir(file), 0o755)
	os.WriteFile(file, []byte("SRS a list"), 0o644)
	if got := kinds(); !strings.Contains(got, "geoip-whitelist=local") || !strings.Contains(got, "geosite-category-ru=remote") {
		t.Fatal(got)
	}
}

func TestGroupPing(t *testing.T) {
	a, b, c := Profile{Name: "a"}, Profile{Name: "b"}, Profile{Name: "c"}
	servers, owner := spreadGroups([]Profile{a, {Name: "auto", Type: "urltest", Members: []Profile{a, b, c}}, {Name: "dead", Type: "urltest", Members: []Profile{b, c}}})
	if len(servers) != 6 {
		t.Fatal(servers)
	}
	got := map[int][]int32{}
	report := groupResults(owner, func(i int, ms int32, err string) { got[i] = append(got[i], ms) })
	report(1, -1, "timeout")
	report(4, -1, "timeout")
	report(2, 90, "")
	report(0, 50, "")
	report(3, 40, "")
	report(5, -1, "timeout")
	if len(got[0]) != 1 || len(got[1]) != 2 || got[1][1] != 40 || len(got[2]) != 1 || got[2][0] != -1 {
		t.Fatal(got)
	}
}
