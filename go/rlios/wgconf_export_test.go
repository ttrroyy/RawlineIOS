package rlios

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestExportWGConfRoundTrip(t *testing.T) {
	raw := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 172.16.0.2/32, 2606:4700:110::2/128
DNS = 1.1.1.1, 1.0.0.1
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0x01020304>
RandomTrailers = true
DisableCookies = true

[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 162.159.192.1:2408
PersistentKeepalive = 22-30`

	p, err := parseWGConf(raw, "WARP AWG")
	if err != nil {
		t.Fatalf("parseWGConf failed: %v", err)
	}
	peers := p.Outbound["peers"].([]any)
	peer := peers[0].(map[string]any)
	peer["reserved"] = []any{12, 34, 56}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	conf, err := ExportWGConf(string(data))
	if err != nil {
		t.Fatalf("ExportWGConf failed: %v", err)
	}
	for _, want := range []string{
		"Jc = 4",
		"Jmin = 40",
		"Jmax = 70",
		"I1 = <b 0x01020304>",
		"RandomTrailers = true",
		"DisableCookies = true",
		"PersistentKeepalive = 22-30",
		"# Reserved = 12,34,56",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("exported conf missing %q:\n%s", want, conf)
		}
	}

	reimported, err := parseWGConf(conf, "reimported")
	if err != nil {
		t.Fatalf("reimport parseWGConf failed: %v", err)
	}
	if reimported.Type != "amneziawg" {
		t.Fatalf("expected type amneziawg, got %s", reimported.Type)
	}
	awg := reimported.Outbound["amnezia_wg"].(map[string]any)
	if awg["jc"] != 4 || awg["i1"] != "<b 0x01020304>" || awg["random_trailers"] != true || awg["disable_cookies"] != true {
		t.Fatalf("unexpected awg fields after round-trip: %#v", awg)
	}
	rp := reimported.Outbound["peers"].([]any)[0].(map[string]any)
	if rp["persistent_keepalive_interval"] != "22-30" {
		t.Fatalf("unexpected keepalive: %#v", rp["persistent_keepalive_interval"])
	}
}
