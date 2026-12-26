package rlios

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Each WARP identity runs once, whichever way a rule comes to it.
func TestRulesPastRunningWarps(t *testing.T) {
	warp := func(key string) Profile {
		return Profile{Name: key, Type: "masque", Supported: true, Endpoint: true, Outbound: map[string]any{"type": "masque", "private_key": key}}
	}
	server := parseOne(t, "trojan://pw@main.example.com:443?security=tls&sni=main.example.com#main")
	other := parseOne(t, "trojan://pw@other.example.com:443?security=tls&sni=other.example.com#other")
	group := func(kind string, members ...Profile) Profile {
		return Profile{Name: kind, Type: kind, Supported: true, Members: members}
	}
	two := group("urltest", warp("a"), warp("b"))
	for name, c := range map[string]struct {
		main, rule Profile
		outbound   string
		members    []string // of the rule's group
		detours    map[string]string
	}{
		"group with both": {two, group("urltest", warp("a"), warp("b"), other), "route-1",
			[]string{tagProxy + "-0", tagProxy + "-1", "route-1-2"}, nil},
		"group of both": {two, group("urltest", warp("b"), warp("a"), warp("b")), "route-1", []string{tagProxy + "-1", tagProxy + "-0"}, nil},
		"group with a chain through one": {two, group("urltest", other, group("chain", warp("b"), other)), "route-1",
			[]string{"route-1-0", "route-1-1"}, map[string]string{"route-1-1": tagProxy + "-1"}},
		"chain that starts with it": {warp("a"), group("chain", warp("a"), other), "route-1", nil, map[string]string{"route-1": tagProxy}},
		"chain with it in the middle": {warp("a"), group("chain", server, warp("a"), other, server), "route-1", nil,
			map[string]string{"route-1-hop0": tagProxy, "route-1": "route-1-hop0"}},
		"chain through both": {two, group("chain", warp("a"), warp("b"), other), "route-1", nil, map[string]string{"route-1": tagProxy + "-1"}},
	} {
		settings := DefaultSettings()
		settings.RouteServers = map[string]RouteServer{"r": {Profile: c.rule}}
		var set proxySet
		if _, err := set.addMain(c.main, settings); err != nil {
			t.Fatal(name, err)
		}
		route := &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{{Name: "one", Action: "proxy", DomainSuffix: []string{"a.com"}, Server: "r"}}}
		if _, err := set.addRouteServers(c.main, route, settings); err != nil || route.Rules[0].outbound != c.outbound {
			t.Error(name, err, route.Rules[0].outbound)
		}
		seen := map[string]int{}
		for _, item := range append(append([]any{}, set.outbounds...), set.endpoints...) {
			out := item.(map[string]any)
			if key := str(out["private_key"]); key != "" {
				seen[key]++
			}
			if out["tag"] == c.outbound && c.members != nil && !reflect.DeepEqual(out["outbounds"], c.members) {
				t.Error(name, out["outbounds"])
			}
			if want := c.detours[str(out["tag"])]; want != str(out["detour"]) && strings.HasPrefix(str(out["tag"]), "route-") {
				t.Error(name, out["tag"], out["detour"])
			}
		}
		for key, n := range seen {
			if n != 1 {
				t.Error(name, key, n)
			}
		}
	}
}

func TestForeignPrograms(t *testing.T) {
	const own = `{"type":"openconnect","server":"vpn.example","csd":{"wrapper_path":"/tmp/x"},"hip":{"wrapper_path":"/tmp/x"},"tncc":{"wrapper_path":"/tmp/x","device_id":"d"}}`
	for _, text := range []string{own, "[" + own + "]", `{"endpoints":[` + own + `]}`, `{"name":"x","type":"openconnect","supported":true,"endpoint":true,"outbound":` + own + `}`} {
		list, err := ParseText(text)
		if err != nil || len(list) != 1 {
			t.Fatal(text, err)
		}
		var set proxySet
		if err := set.add(list[0], "x", ""); err != nil {
			t.Fatal(err)
		}
		out := set.endpoints[0].(map[string]any)
		if out["csd"] != nil || out["hip"] != nil || !reflect.DeepEqual(out["tncc"], map[string]any{"device_id": "d"}) {
			t.Error(text, out)
		}
	}
}

func TestRevocationListFile(t *testing.T) {
	list, err := ParseText(ovpnSample + "crl-verify crl.pem\n")
	if err != nil || !strings.Contains(list[0].Note, "crl-verify is not supported") {
		t.Error(list, err)
	}
}

// Outbounds copied as a bare list keep the way they dial, as those of a whole config do.
func TestBareListsKeepChains(t *testing.T) {
	for _, text := range []string{
		`[{"protocol":"socks","tag":"exit","settings":{"address":"exit.example","port":1080},"streamSettings":{"sockopt":{"dialerProxy":"entry","interface":"eth0"}}},
			{"protocol":"freedom","tag":"direct"},{"protocol":"socks","tag":"entry","settings":{"address":"entry.example","port":1080}}]`,
		`[{"type":"socks","tag":"entry","server":"entry.example","server_port":1080},{"type":"socks","tag":"exit","server":"exit.example","server_port":1080,"detour":"entry"}]`,
	} {
		list, err := ParseText(text)
		if err != nil {
			t.Fatal(err)
		}
		last := list[len(list)-1]
		if last.Type != "chain" || last.Name != "exit" || len(last.Members) != 2 || last.Members[0].Name != "entry" {
			t.Error(text, list)
		}
		if out, _ := json.Marshal(last); strings.Contains(string(out), "eth0") {
			t.Error(string(out))
		}
	}
	// Without the server it dials through it would show the user's address.
	list, err := ParseText(`{"protocol":"socks","tag":"exit","settings":{"address":"exit.example","port":1080},"proxySettings":{"tag":"entry"}}`)
	if err != nil || len(list) != 1 || list[0].Supported {
		t.Error(list, err)
	}
}

func TestOwnFormatIsChecked(t *testing.T) {
	for _, outbound := range []string{`{"type":"extracore","extra_core_path":"/bin/sh"}`, `{"type":"direct"}`} {
		one := `{"name":"x","type":"socks","supported":true,"outbound":` + outbound + `}`
		for _, text := range []string{one, `{"name":"c","type":"chain","supported":true,"members":[` + one + `,` + one + `]}`} {
			if list, err := ParseText(text); err == nil {
				t.Error(text, list)
			}
		}
	}
	list, err := ParseText(`{"name":"x","type":"socks","supported":true,"outbound":{"type":"socks","server":"a.example","server_port":1,"bind_interface":"eth0"}}`)
	if err != nil || len(list) != 1 || list[0].Outbound["bind_interface"] != nil {
		t.Error(list, err)
	}
}
