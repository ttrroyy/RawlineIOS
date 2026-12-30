package rlios

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestRouteProfileRules(t *testing.T) {
	route := &ProviderRoute{GlobalProxy: false, Rules: []RouteRule{
		{Action: "proxy", DomainSuffix: []string{"example.com"}, Port: []string{"443", "1000-2000"}, Network: "tcp"},
		{Action: "block", Protocol: []string{"bittorrent"}, Disabled: true},
		{Action: "direct", IPCIDR: []string{"10.0.0.0/8"}, Invert: true},
	}}
	rules, _, err := providerRouteRules(route, map[string]bool{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("rules %d, want 2 (disabled one left out)", len(rules))
	}
	first := rules[0].(map[string]any)
	if first["port_range"].([]string)[0] != "1000:2000" || first["port"].([]int)[0] != 443 || first["network"] != "tcp" {
		t.Fatalf("first %v", first)
	}
	if rules[1].(map[string]any)["invert"] != true {
		t.Fatal("invert lost")
	}
	if _, _, err := routePorts([]string{"70000"}); err == nil {
		t.Fatal("bad port taken")
	}
}

func TestRouteTester(t *testing.T) {
	config := map[string]any{"route": map[string]any{"final": "direct", "rules": []any{
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
		map[string]any{"ip_is_private": true, "outbound": "direct"},
		map[string]any{"rule_set": []string{"geosite-ru"}, "outbound": "direct"},
		map[string]any{"domain_suffix": []string{"example.com"}, "port": []int{443}, "outbound": "proxy"},
		map[string]any{"protocol": []string{"bittorrent"}, "action": "reject"},
	}}}
	data, _ := json.Marshal(config)
	check := func(host string, port int, proto, want string, rule int) {
		t.Helper()
		out, err := RouteTest(string(data), host, port, "tcp", proto, 0)
		if err != nil {
			t.Fatal(err)
		}
		var v RouteVerdict
		_ = json.Unmarshal([]byte(out), &v)
		if v.Outbound != want || v.Rule != rule {
			t.Fatalf("%s:%d %s → %s #%d, want %s #%d (%s)", host, port, proto, v.Outbound, v.Rule, want, rule, out)
		}
	}
	check("www.example.com", 443, "tls", "proxy", 4)
	check("www.example.com", 80, "", "direct", -1)
	check("192.168.1.5", 80, "", "direct", 2)
	check("1.2.3.4", 6881, "bittorrent", "reject", 5)
	check("1.1.1.1", 53, "dns", "hijack-dns", 1)
	out, _ := RouteTest(string(data), "1.2.3.4", 80, "tcp", "", 0)
	if !strings.Contains(out, "not judged") {
		t.Fatal("rule-set step not reported")
	}
}

func TestLANInbound(t *testing.T) {
	in, err := lanInbound(Settings{LANShare: true, LANUser: "u", LANPass: "p"})
	if err != nil || in["listen_port"] != DefaultLANPort || in["listen"] != "0.0.0.0" || in["users"] == nil {
		t.Fatalf("%v %v", in, err)
	}
	if in, _ := lanInbound(Settings{}); in != nil {
		t.Fatal("off but served")
	}
	if _, err := lanInbound(Settings{LANShare: true, LANPort: 80}); err == nil {
		t.Fatal("privileged port taken")
	}
}

func TestWireGuardSkipsTCPSniffWithoutDomainRules(t *testing.T) {
	wg, err := ParseLink("wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@1.2.3.4:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB%3D&address=10.0.0.2/32#Keenetic")
	if err != nil {
		t.Fatal(err)
	}
	// Default settings (Sniff=true, no domain/rule_set rules): TCP sniff must be scoped to port 53 so
	// sing-box 1.15 uses native L3 PreMatchFlow into endpoint/wireguard.
	s := DefaultSettings()
	s.Sniff = true
	s.DirectRU = false
	s.Adblock = false
	run, err := BuildConfig(wg, s)
	if err != nil {
		t.Fatal(err)
	}
	rules := run.Core["route"].(map[string]any)["rules"].([]any)
	first := rules[0].(map[string]any)
	second := rules[1].(map[string]any)
	if first["action"] != "sniff" || first["network"] != "udp" {
		t.Fatalf("want udp sniff first, got %v", first)
	}
	if second["action"] != "sniff" || second["network"] != "tcp" || second["port"] != 53 {
		t.Fatalf("want tcp:53 sniff second, got %v", second)
	}

	// With DirectRU enabled, domain_suffix rules need full TCP sniffing.
	s.DirectRU = true
	runRU, err := BuildConfig(wg, s)
	if err != nil {
		t.Fatal(err)
	}
	rulesRU := runRU.Core["route"].(map[string]any)["rules"].([]any)
	firstRU := rulesRU[0].(map[string]any)
	if firstRU["action"] != "sniff" || firstRU["network"] != nil {
		t.Fatalf("want unscoped sniff when DirectRU is on, got %v", firstRU)
	}
}

func TestRelayImportDefaults(t *testing.T) {
	t.Cleanup(func() { _ = SetRelayImportDefaults("") })
	if err := SetRelayImportDefaults(`{"qwdtt":{"mode":"raw","turn_tcp":false,"obfs":"video"},"wdttplus":{"prefer_teams":true,"tcp_only":true}}`); err != nil {
		t.Fatal(err)
	}
	p, err := parseQwdtt("qwdtt://config?peer=1.2.3.4:56000&pass=x&hashes=abcdefabcdefabcdef")
	if err != nil {
		t.Fatal(err)
	}
	if p.Carrier["mode"] != "raw" || p.Carrier["turn_tcp"] != false || p.Carrier["obfs"] != "video" {
		t.Fatalf("defaults not applied: %v", p.Carrier)
	}
	p, _ = parseQwdtt("qwdtt://config?peer=1.2.3.4:56000&pass=x&hashes=abcdefabcdefabcdef&mode=wg&obfs=audio")
	if p.Carrier["mode"] != "wg" || p.Carrier["obfs"] != "audio" {
		t.Fatal("the link's own choice lost")
	}
	p, err = parseTarvis("wdtt://connect?v=1&host=1.2.3.4&dtls=56000&wg=51820&local=9000&password=x")
	if err != nil || p.Account != "teams" || p.Carrier["tcp_only"] != true || p.needsAccount {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestBindProbeToInterface(t *testing.T) {
	run := RunConfig{
		Core: map[string]any{"route": map[string]any{}, "dns": map[string]any{"servers": []any{}}},
		Xray: map[string]any{"outbounds": []any{map[string]any{"tag": "probe-0", "streamSettings": map[string]any{"network": "xhttp"}}}},
	}
	bindProbeToInterface(&run, "en0")
	if run.Core["route"].(map[string]any)["default_interface"] != "en0" {
		t.Fatal("route not bound")
	}
	out := run.Xray["outbounds"].([]any)[0].(map[string]any)
	stream := out["streamSettings"].(map[string]any)
	if stream["network"] != "xhttp" || stream["sockopt"].(map[string]any)["interface"] != "en0" {
		t.Fatal(stream)
	}
	empty := RunConfig{Core: map[string]any{"route": map[string]any{}}}
	bindProbeToInterface(&empty, "")
	if _, set := empty.Core["route"].(map[string]any)["default_interface"]; set {
		t.Fatal("bound without an interface")
	}
}

func TestRouteTesterLeavesAppRulesOpen(t *testing.T) {
	for _, rule := range []string{`"package_name":["com.x"]`, `"user_id":[10001],"invert":true`, `"process_name":["x"],"domain":["example.com"]`} {
		out, err := RouteTest(`{"route":{"final":"proxy","rules":[{`+rule+`,"action":"reject"},{"domain":["example.com"],"outbound":"direct"}]}}`,
			"example.com", 443, "tcp", "", 0)
		var v RouteVerdict
		if err != nil || json.Unmarshal([]byte(out), &v) != nil || v.Outbound != "direct" || !strings.Contains(v.Steps[0].Note, "not judged") {
			t.Fatalf("%s: %s %v", rule, out, err)
		}
	}
}

func TestRouteTesterIPVersion(t *testing.T) {
	const config = `{"route":{"final":"proxy","rules":[{"ip_version":6,"action":"reject"},{"domain":["example.com"],"outbound":"direct"}]}}`
	for _, tc := range []struct {
		host    string
		version int
		want    string
	}{
		{"example.com", 6, "reject"}, {"example.com", 4, "direct"},
		{"192.0.2.1", 0, "proxy"}, {"192.0.2.1", 4, "proxy"}, {"2001:db8::1", 0, "reject"}, {"[2001:db8::1]", 6, "reject"},
	} {
		out, err := RouteTest(config, tc.host, 443, "tcp", "", tc.version)
		var v RouteVerdict
		if err != nil || json.Unmarshal([]byte(out), &v) != nil || v.Outbound != tc.want {
			t.Fatalf("%s IPv%d: %s %v, want %s", tc.host, tc.version, out, err, tc.want)
		}
	}
	for _, tc := range []struct {
		host    string
		version int
	}{{"192.0.2.1", 6}, {"2001:db8::1", 4}, {"example.com", 5}} {
		if _, err := RouteTest(config, tc.host, 443, "tcp", "", tc.version); err == nil {
			t.Fatalf("%s passed as IPv%d", tc.host, tc.version)
		}
	}
	// A domain with both families: the rule is left open, an app refused on IPv6 goes on over IPv4.
	both := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
	if ok, note := matchRule(map[string]any{"ip_version": 6.0}, "example.com", &both, func() {}, 443, "tcp", "", 0); ok || !strings.Contains(note, "not judged") {
		t.Fatalf("both families: %v %q", ok, note)
	}
}
