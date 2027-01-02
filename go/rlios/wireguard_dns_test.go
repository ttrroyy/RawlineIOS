package rlios

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func wireguardDNS(t *testing.T, p Profile, settings Settings) (servers map[string]map[string]any, rules []any, dns map[string]any) {
	t.Helper()
	// As the app stores it.
	data, _ := json.Marshal(p)
	var stored Profile
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	run, err := BuildConfig(stored, settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range run.Core["endpoints"].([]any) {
		if _, left := e.(map[string]any)["dns"]; left {
			t.Fatal("the core refuses an endpoint with dns")
		}
	}
	dns = run.Core["dns"].(map[string]any)
	servers = map[string]map[string]any{}
	for _, s := range dns["servers"].([]any) {
		servers[s.(map[string]any)["tag"].(string)] = s.(map[string]any)
	}
	return servers, dns["rules"].([]any), dns
}

func TestWireGuardResolvers(t *testing.T) {
	const conf = "[Interface]\nPrivateKey = a\nAddress = 10.0.0.2\nDNS = 10.0.0.1, fd00::1, lan.home\nDNS = 1.1.1.1, 10.0.0.1\n[Peer]\nPublicKey = b\nEndpoint = 192.0.2.1:51820\n"
	parsed, err := parseWGConf(conf, "")
	if err != nil {
		t.Fatal(err)
	}
	parsed.Supported = true
	link, err := ParseLink("awg://a@192.0.2.1:51820?publickey=b&address=10.0.0.2&jc=3&dns=10.0.0.1,%201.1.1.1#x")
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultSettings()
	settings.DNS.Optimistic = true
	for name, p := range map[string]Profile{"conf": parsed, "link": link} {
		servers, rules, dns := wireguardDNS(t, p, settings)
		for tag, address := range map[string]string{tagDNSRemote: "10.0.0.1", tagDNSRemote + "-2": "1.1.1.1"} {
			if s := servers[tag]; s["type"] != "udp" || s["server"] != address || s["detour"] != tagProxy {
				t.Fatalf("%s: %s = %v", name, tag, s)
			}
		}
		// Names like nas.lan are the tunnel's own network's here.
		if router, _ := json.Marshal(rules[0]); !strings.Contains(string(router), "my.keenetic.net") || strings.Contains(string(router), `"lan"`) {
			t.Fatalf("%s: router DNS rule %s", name, router)
		}
		var actions []string
		for _, r := range rules[1:] {
			m := r.(map[string]any)
			actions = append(actions, str(m["action"])+" "+str(m["server"])+str(m["match_response"])+" "+str(m["timeout"]))
		}
		if want := []string{"evaluate dns-remote 2s", "evaluate dns-remote-2 ", "respond tunnel-0 ", "respond tunnel-0 ", "respond tunnel-1 ",
			"respond tunnel-1 "}; !reflect.DeepEqual(actions, want) {
			t.Fatalf("%s: %q", name, actions)
		}
		if dns["optimistic"] != nil {
			t.Fatal("a stale answer keeps the question from the router")
		}
	}

	// One server needs no rules but the router's; without any the settings' server stays; text typed in the form counts too.
	one := parsed
	one.Outbound = copyMap(one.Outbound)
	one.Outbound["dns"] = " 10.0.0.1 "
	if servers, rules, _ := wireguardDNS(t, one, DefaultSettings()); servers[tagDNSRemote]["server"] != "10.0.0.1" || len(rules) != 1 {
		t.Fatal(servers, rules)
	}
	delete(one.Outbound, "dns")
	if servers, _, _ := wireguardDNS(t, one, DefaultSettings()); servers[tagDNSRemote]["type"] != "https" {
		t.Fatal(servers)
	}

	// The user chose to resolve past the server: that stays.
	settings.DNS.Final = "direct"
	if _, rules, dns := wireguardDNS(t, parsed, settings); dns["final"] != tagDNSDirect || len(rules) != 1 {
		t.Fatal(dns)
	}

	// A chain uses its last server's; a first hop's is not asked.
	other, _ := ParseLink("trojan://p@192.0.2.2:443?sni=example.com#t")
	last := Profile{Type: "chain", Supported: true, Members: []Profile{other, parsed}}
	if got := tunnelResolvers(last); len(got) != 2 {
		t.Fatal(got)
	}
	if got := tunnelResolvers(Profile{Type: "chain", Members: []Profile{parsed, other}}); got != nil {
		t.Fatal(got)
	}
}
