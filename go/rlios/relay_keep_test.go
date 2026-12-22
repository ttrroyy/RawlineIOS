package rlios

import (
	"encoding/json"
	"strings"
	"testing"
)

func kept(t *testing.T, fresh, old Profile) Profile {
	t.Helper()
	a, _ := json.Marshal(fresh)
	b, _ := json.Marshal(old)
	var out Profile
	if err := json.Unmarshal([]byte(KeepRelaySettings(string(a), string(b))), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestKeepRelaySettings(t *testing.T) {
	link := "qwdtt://config?peer=203.0.113.7:56000&pass=p&hashes=aaaaaaaaaaaaaaaaaaaa&raw_port=56003"
	old, err := parseQwdtt(link)
	if err != nil {
		t.Fatal(err)
	}
	fresh, _ := parseQwdtt(link)
	if old.Carrier["device_id"] == fresh.Carrier["device_id"] {
		t.Fatal("the test needs two device ids")
	}
	old.Carrier["mode"], old.Carrier["peer"], old.Carrier["workers"] = "raw", "203.0.113.7:56003", 18
	p := kept(t, fresh, old)
	if p.Carrier["device_id"] != old.Carrier["device_id"] || p.Carrier["mode"] != "raw" || p.Carrier["peer"] != "203.0.113.7:56003" || num(p.Carrier["workers"]) != 18 {
		t.Fatalf("%v", p.Carrier)
	}
	a, _ := json.Marshal(old)
	b, _ := json.Marshal(Profile{Type: "vless", Outbound: map[string]any{"type": "vless"}})
	if KeepRelaySettings(string(b), string(a)) != string(b) || RelayAddress(string(b)) != "" || !strings.HasPrefix(RelayAddress(string(a)), "qwdtt ") {
		t.Fatal("other profiles must stay as they are")
	}
}

func TestCsqtt26(t *testing.T) {
	link := "csqtt://" + encryptCsqtt("connect?v=2&host=203.0.113.9&peer=46000&password=abc&teams=x")
	p, err := parseCsqtt(link)
	if err != nil || p.Account != "teams" || p.Carrier["protocol_variant"] != "csqtt26" {
		t.Fatal(err, p.Account, p.Carrier)
	}
	spec := CarrierSpec{Kind: "csqtt", Account: "teams", Config: p.Carrier}
	if err := bindAccount(&spec, Settings{}); err != nil || spec.Config["turn_account"] == nil || spec.Config["hash_source"] != "manual" {
		t.Fatal(err, spec.Config)
	}
	spec.Config["csqtt_version"] = "2.1.9"
	if spec.PrivateConfig()["protocol_variant"] != "compat" {
		t.Fatal("the version must pick the client")
	}
	old, _ := parseCsqtt("csqtt://" + encryptCsqtt("connect?v=2&host=203.0.113.9&peer=46000&password=abc&mcrf_generation=1"))
	if old.Carrier["csqtt_version"] != "2.1.9" {
		t.Fatal(old.Carrier)
	}
}

func TestOlcRates(t *testing.T) {
	key := strings.Repeat("ab", 32)
	p, err := parseOlcRTC("olcrtc://jitsi?seichannel<fps=45&batch=16>@https://meet.example/room#" + key)
	if err != nil || p.Carrier["options"].(map[string]any)["fps"] != "45" {
		t.Fatal(err, p.Carrier)
	}
	if err := SetRelayImportDefaults(`{"olcrtc":{"vp8-fps":60,"dns":"1.1.1.1:53"}}`); err != nil {
		t.Fatal(err)
	}
	defer SetRelayImportDefaults("")
	p, err = parseOlcRTC("olcrtc://jitsi?vp8channel@https://meet.example/room#" + key)
	if err != nil || p.Carrier["dns"] != "1.1.1.1:53" || p.Carrier["options"].(map[string]any)["vp8-fps"] != "60" {
		t.Fatal(err, p.Carrier)
	}
}

func TestMoreLinkSpellings(t *testing.T) {
	h, err := parseHTTP("http://u:p@203.0.113.1:8080?headers=X-A,one%252Ctwo", "http")
	if err != nil || h.Outbound["headers"].(map[string]any)["X-A"] != "one,two" {
		t.Fatal(err, h.Outbound)
	}
}
