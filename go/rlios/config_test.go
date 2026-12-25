package rlios

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func buildFor(t *testing.T, link string, settings Settings) map[string]any {
	t.Helper()
	p := mustParse(t, link)
	run, err := BuildConfig(p, settings)
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip through JSON, as the app and the extension see it.
	b, _ := json.Marshal(run.Core)
	var config map[string]any
	if err := json.Unmarshal(b, &config); err != nil {
		t.Fatal(err)
	}
	return config
}

func TestBuildConfigOutbound(t *testing.T) {
	c := buildFor(t, "trojan://a@h.example:443#x", DefaultSettings())
	outs := c["outbounds"].([]any)
	if outs[0].(map[string]any)["tag"] != "proxy" || outs[1].(map[string]any)["tag"] != "direct" {
		t.Fatalf("bad outbounds %v", outs)
	}
	route := c["route"].(map[string]any)
	if route["final"] != "proxy" || route["default_domain_resolver"] != "dns-direct" {
		t.Fatalf("bad route %v", route)
	}
	tun := c["inbounds"].([]any)[0].(map[string]any)
	if tun["type"] != "tun" || len(tun["address"].([]any)) != 2 {
		t.Fatalf("bad tun %v", tun)
	}
	if _, ok := tun["mtu"]; ok {
		t.Fatal("default MTU must be left to sing-box (4064 in a Network Extension)")
	}
	if svc := c["services"].([]any)[0].(map[string]any); svc["type"] != "oom-killer" {
		t.Fatalf("oom-killer service missing: %v", c["services"])
	}
	servers := c["dns"].(map[string]any)["servers"].([]any)
	remote := servers[0].(map[string]any)
	if remote["type"] != "https" || remote["server"] != "1.1.1.1" || remote["detour"] != "proxy" {
		t.Fatalf("bad remote dns %v", remote)
	}
	if servers[1].(map[string]any)["type"] != "local" {
		t.Fatalf("bad direct dns %v", servers[1])
	}
}

func TestBuildConfigWireGuardEndpoint(t *testing.T) {
	c := buildFor(t, "wireguard://KEY@1.2.3.4:51820?publickey=PUB&address=10.0.0.2", Settings{IPv6: false})
	eps := c["endpoints"].([]any)
	if eps[0].(map[string]any)["tag"] != "proxy" {
		t.Fatalf("bad endpoints %v", eps)
	}
	if len(c["outbounds"].([]any)) != 1 {
		t.Fatal("only direct must be an outbound")
	}
	if c["dns"].(map[string]any)["strategy"] != "ipv4_only" {
		t.Fatal("ipv6 off must force ipv4_only")
	}
	// IPv6 off still takes IPv6 into the tunnel (no leak past it) and refuses it there.
	inbound := c["inbounds"].([]any)[0].(map[string]any)
	if len(inbound["address"].([]any)) != 2 {
		t.Fatalf("tun must claim IPv6: %v", inbound["address"])
	}
	refused := false
	for _, r := range c["route"].(map[string]any)["rules"].([]any) {
		if m, _ := r.(map[string]any); fmt.Sprint(m["ip_version"]) == "6" && m["action"] == "reject" {
			refused = true
		}
	}
	if !refused {
		t.Fatal("ipv6 off must refuse IPv6")
	}
}

// Names and rules of sing-box 1.15.0-beta.5.
func TestCoreTakesOldEndpointSettings(t *testing.T) {
	for text, want := range map[string]string{
		`{"type":"masque-client","tag":"a","server":"m.example.com","server_port":443,"capsule_include_context_id":false,"tls":{"enabled":true}}`:                   `"disable_capsule_context_id":true`,
		`{"type":"masque-client","tag":"b","server":"m.example.com","server_port":443,"disable_capsule_context_id":true,"tls":{"enabled":true}}`:                    `"disable_capsule_context_id":true`,
		`{"type":"wireguard","tag":"c","address":["10.0.0.2/32"],"private_key":"K","peers":[{"address":"1.2.3.4","port":51820,"public_key":"P","allowed_ips":[]}]}`: `"allowed_ips":["0.0.0.0/0","::/0"]`,
	} {
		list, err := ParseText(text)
		if err != nil || len(list) != 1 {
			t.Fatalf("%v %v", list, err)
		}
		run, err := BuildConfig(list[0], Settings{})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(run.Core["endpoints"])
		if !strings.Contains(string(b), want) || strings.Contains(string(b), "capsule_include_context_id") {
			t.Fatalf("%s", b)
		}
	}
	tagged := routedPeers([]any{map[string]any{"tag": "x"}, map[string]any{"tag": "y", "allowed_ips": []any{}}})
	if b, _ := json.Marshal(tagged); strings.Contains(string(b), "allowed_ips") {
		t.Fatalf("a tagged peer takes no list: %s", b)
	}
}

func TestDNSServerForms(t *testing.T) {
	for addr, typ := range map[string]string{"tls://dns.google": "tls", "8.8.8.8": "udp", "h3://dns.example/q": "h3", "local": "local"} {
		s, err := dnsServer("t", addr, "")
		if err != nil || s["type"] != typ {
			t.Fatalf("%s: %v %v", addr, s, err)
		}
	}
	s, _ := dnsServer("t", "tls://dns.google:853", "")
	if s["server_port"] != 853 || s["domain_resolver"] != tagDNSDirect {
		t.Fatalf("bad %v", s)
	}
}

func TestXHTTPGoesThroughXrayBridge(t *testing.T) {
	link := "vless://uuid@x.example.com:443?type=xhttp&security=reality&sni=www.apple.com&pbk=PK&sid=ab&mode=packet-up&path=%2Fxh&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A%228%22%7D%7D#xh"
	p := mustParse(t, link)
	if p.Xray == nil || p.Outbound != nil || !p.Supported {
		t.Fatalf("xhttp must become an Xray profile: %+v", p)
	}
	stream := p.Xray["streamSettings"].(map[string]any)
	x := stream["xhttpSettings"].(map[string]any)
	if stream["network"] != "xhttp" || x["mode"] != "packet-up" || x["path"] != "/xh" || get(x, "xmux", "maxConcurrency") != "8" {
		t.Fatalf("bad xhttp stream %v", stream)
	}
	if get(stream, "realitySettings", "publicKey") != "PK" || get(stream, "realitySettings", "serverName") != "www.apple.com" {
		t.Fatalf("bad reality %v", stream)
	}

	run, err := BuildConfig(p, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if err := run.AssignBridgePorts(func() (int, error) { return 40123, nil }); err != nil {
		t.Fatal(err)
	}
	proxy := run.Core["outbounds"].([]any)[0].(map[string]any)
	in := run.Xray["inbounds"].([]any)[0].(map[string]any)
	if proxy["type"] != "socks" || proxy["server_port"] != 40123 || in["port"] != 40123 {
		t.Fatalf("bridge ports %v / %v", proxy, in)
	}
	accounts := get(in, "settings", "accounts").([]any)[0].(map[string]any)
	if accounts["user"] != proxy["username"] || accounts["pass"] != proxy["password"] || len(proxy["username"].(string)) != 32 {
		t.Fatal("bridge credentials must match and be random")
	}
	if get(run.Xray, "policy", "levels", "0", "bufferSize") != 4 {
		t.Fatal("Xray must run with small per-connection buffers on iOS")
	}
	if get(run.Xray, "log", "access") != "none" {
		t.Fatal("no access log in the extension")
	}
}

func TestVLESSRealityEngines(t *testing.T) {
	p := mustParse(t, "vless://u@h.example:443?type=tcp&security=reality&pbk=K&sni=a.com")
	if p.Xray == nil || p.Outbound != nil {
		t.Fatal("REALITY goes to Xray, as RawlineMobile's XhttpAndReality")
	}
	p = mustParse(t, "vless://u@h.example:443?type=httpupgrade&security=reality&pbk=K&sni=a.com")
	if p.Xray != nil || p.Outbound == nil {
		t.Fatal("REALITY over httpupgrade stays on sing-box")
	}
	p = mustParse(t, "vless://u@h.example:443?type=tcp&security=reality&pbk=K&sni=a.com&pqv=MLDSA")
	if p.Xray == nil || get(p.Xray, "streamSettings", "realitySettings", "mldsa65Verify") != "MLDSA" {
		t.Fatal("ML-DSA REALITY needs Xray")
	}
	p = mustParse(t, "vless://u@h.example:443?type=tcp&security=tls&encryption=mlkem768x25519plus.native.0rtt.KEY")
	if p.Xray == nil || get(p.Xray, "settings", "encryption") != "mlkem768x25519plus.native.0rtt.KEY" {
		t.Fatal("VLESS Encryption needs Xray")
	}
}

func TestXrayJSONOutbound(t *testing.T) {
	profiles, err := ParseText(`{"protocol":"vless","tag":"x","settings":{"address":"a","port":1,"id":"u"},"streamSettings":{"network":"xhttp"}}`)
	if err != nil || len(profiles) != 1 || profiles[0].Xray == nil || profiles[0].Name != "x" {
		t.Fatalf("%+v %v", profiles, err)
	}
}

func TestEditorRoundTrip(t *testing.T) {
	p := mustParse(t, "trojan://pass@t.example.com:443#t")
	raw, _ := json.Marshal(p)
	text, err := EditableJSON(string(raw))
	if err != nil || !strings.Contains(text, "\"password\": \"pass\"") {
		t.Fatalf("editable %v %s", err, text)
	}
	edited := strings.Replace(text, "t.example.com", "u.example.com", 1)
	out, err := ProfileFromEditor("renamed", edited)
	if err != nil {
		t.Fatal(err)
	}
	var back Profile
	_ = json.Unmarshal([]byte(out), &back)
	if back.Name != "renamed" || back.Outbound["server"] != "u.example.com" || !back.Supported {
		t.Fatalf("back %+v", back)
	}
	if _, err := ProfileFromEditor("", `{"type":`); err == nil {
		t.Fatal("broken JSON accepted")
	}
	out, err = ProfileFromEditor("x", `{"protocol":"vless","settings":{"vnext":[]},"streamSettings":{"network":"xhttp"}}`)
	if err != nil || !strings.Contains(out, `"xray"`) {
		t.Fatalf("xray %v %s", err, out)
	}
}

func TestRoutingRules(t *testing.T) {
	s := DefaultSettings()
	s.DirectRU = true
	s.RuleSets = []RuleSet{{Name: "ads", URL: "https://example.com/ads.srs", Action: "block"}, {Name: "x", URL: "https://example.com/x.json", Action: "proxy"}}
	cfg := buildFor(t, "trojan://pass@t.example.com:443#t", s)
	sets := get(cfg, "route", "rule_set").([]any)
	if len(sets) != 3 || sets[2].(map[string]any)["format"] != "source" || sets[0].(map[string]any)["download_detour"] != "direct" {
		t.Fatalf("rule sets %v", sets)
	}
	rules := get(cfg, "route", "rules").([]any)
	var reject, ru bool
	for _, r := range rules {
		m := r.(map[string]any)
		if m["action"] == "reject" {
			reject = true
		}
		if v, ok := m["domain_suffix"].([]any); ok && v[0] == "ru" {
			ru = true
		}
	}
	if !reject || !ru || get(cfg, "experimental", "cache_file", "enabled") != true {
		t.Fatalf("rules %v", rules)
	}
	s.RuleSets = []RuleSet{{URL: "http://insecure.example/x.srs"}}
	raw, _ := json.Marshal(mustParse(t, "trojan://pass@t.example.com:443#t"))
	settings, _ := json.Marshal(s)
	if _, err := BuildConfigJSON(string(raw), string(settings)); err == nil {
		t.Fatal("http rule-set accepted")
	}
}

func TestStatsAndDashboardAPI(t *testing.T) {
	p := mustParse(t, "trojan://pw@t.example:443#T")
	s := DefaultSettings()
	s.Stats, s.APISecret, s.DashboardPath = true, "sec", "/g/sb-dashboard"
	run, err := BuildConfig(p, s)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(run.Core)
	if !strings.Contains(string(raw), `"external_controller":"127.0.0.1:19190"`) || !strings.Contains(string(raw), `"type":"api"`) ||
		!strings.Contains(string(raw), `"path":"/g/sb-dashboard"`) {
		t.Fatal(string(raw))
	}
	s.APISecret = ""
	run, _ = BuildConfig(p, s)
	if raw, _ := json.Marshal(run.Core); strings.Contains(string(raw), "clash_api") {
		t.Fatal("API without a secret")
	}
}
