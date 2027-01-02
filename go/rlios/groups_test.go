package rlios

import (
	"encoding/json"
	"testing"
)

func TestChainAndURLTest(t *testing.T) {
	a := mustParse(t, "vless://11111111-2222-3333-4444-555555555555@x.example.com:443?type=xhttp&security=tls&sni=x.example.com&path=%2Fx#xh")
	b := mustParse(t, "trojan://pass@t.example.com:443#t")
	c := mustParse(t, "ss://"+"YWVzLTI1Ni1nY206c2VjcmV0"+"@ss.example.com:8388#ss")

	chain, err := NewGroup("chain", "", []Profile{a, b, c})
	if err != nil || chain.Name != "Цепочка" {
		t.Fatalf("chain %v %+v", err, chain)
	}
	run, err := BuildConfig(chain, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	byTag := map[string]map[string]any{}
	for _, o := range run.Core["outbounds"].([]any) {
		m := o.(map[string]any)
		byTag[m["tag"].(string)] = m
	}
	if byTag["proxy-hop0"]["type"] != "socks" || byTag["proxy-hop1"]["detour"] != "proxy-hop0" || byTag["proxy"]["detour"] != "proxy-hop1" {
		t.Fatalf("chain outbounds %v", byTag)
	}
	if run.Xray == nil || len(run.Xray["inbounds"].([]any)) != 1 {
		t.Fatal("xray bridge missing")
	}
	port := 41000
	if err := run.AssignBridgePorts(func() (int, error) { port++; return port, nil }); err != nil || byTag["proxy-hop0"]["server_port"] != 41001 {
		t.Fatalf("ports %v %v", err, byTag["proxy-hop0"])
	}

	// An Xray server after a sing-box one goes back into the core, past every rule of the user's.
	back, err := NewGroup("chain", "", []Profile{b, a})
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultSettings()
	settings.DirectDomains = []string{"example.com"}
	if run, err = BuildConfig(back, settings); err != nil {
		t.Fatal(err)
	}
	if err := run.AssignBridgePorts(func() (int, error) { port++; return port, nil }); err != nil {
		t.Fatal(err)
	}
	ins := run.Core["inbounds"].([]any)
	in := ins[len(ins)-1].(map[string]any)
	rule := run.Core["route"].(map[string]any)["rules"].([]any)[0].(map[string]any)
	if in["type"] != "socks" || in["listen"] != "127.0.0.1" || in["listen_port"] != port || rule["outbound"] != "proxy-hop0" ||
		rule["inbound"].([]string)[0] != in["tag"] {
		t.Fatalf("the way back: %v %v", in, rule)
	}
	outs := run.Xray["outbounds"].([]any)
	server := outs[0].(map[string]any)["settings"].(map[string]any)
	stream := outs[1].(map[string]any)["streamSettings"].(map[string]any)
	if server["port"] != port || server["servers"] != nil || server["user"] == nil || stream["sockopt"].(map[string]any)["dialerProxy"] != in["tag"] {
		t.Fatalf("Xray's side: %v %v", server, stream)
	}
	probe, skipped, err := BuildProbeConfig([]Profile{back, a}, DefaultSettings())
	if err != nil || len(skipped) != 0 || len(probe.Core["inbounds"].([]any)) != 1 || len(probe.Core["route"].(map[string]any)["rules"].([]any)) != 1 {
		t.Fatalf("a test of it: %v %v %v", err, skipped, probe.Core)
	}

	auto, err := NewGroup("urltest", "Best", []Profile{a, b, c})
	if err != nil {
		t.Fatal(err)
	}
	run, err = BuildConfig(auto, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	outs = run.Core["outbounds"].([]any)
	group := outs[3].(map[string]any)
	if group["type"] != "urltest" || group["tag"] != "proxy" || len(group["outbounds"].([]string)) != 3 {
		t.Fatalf("urltest %v", group)
	}
	// The stall check needs the core's own selector and survives storing.
	auto.StallCheck = true
	stored, _ := json.Marshal(auto)
	auto = Profile{}
	_ = json.Unmarshal(stored, &auto)
	run, err = BuildConfig(auto, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	group = run.Core["outbounds"].([]any)[3].(map[string]any)
	if group["type"] != "auto-selector" || group["stall_check"] != true || group["idle_timeout"] != nil {
		t.Fatalf("stall check %v", group)
	}
	if _, err := NewGroup("urltest", "", []Profile{auto}); err == nil {
		t.Fatal("nested group accepted")
	}
}

// One mieru stream nobody reads stops the others of the TCP connection they share: no sharing over TCP.
func TestMieruDoesNotShareTCP(t *testing.T) {
	for protocol, want := range map[string]any{"TCP": "MULTIPLEXING_OFF", "UDP": "MULTIPLEXING_HIGH"} {
		set := &proxySet{}
		p := mustParse(t, "mierus://user:pw@m.example.com?port=8964&multiplexing=MULTIPLEXING_HIGH&protocol="+protocol)
		if err := set.add(p, "proxy", ""); err != nil {
			t.Fatal(err)
		}
		if got := set.outbounds[0].(map[string]any)["multiplexing"]; got != want {
			t.Errorf("%s: %v", protocol, got)
		}
	}
}
