package rlios

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDNSOfRulesAndIPv6(t *testing.T) {
	text := buildText(t, func(s *Settings) {
		s.DNS = DNSSettings{RemoteNoIPv6: true, FakeIP: true, Rules: []DNSRule{
			{Sites: []string{"a.com"}, Server: "tls://dns.google"}, {Sites: []string{"b.com"}, Server: "tls://dns.quad9.net", Direct: true}}}
	})
	var core struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
			Rules   []map[string]any `json:"rules"`
		} `json:"dns"`
	}
	if err := json.Unmarshal([]byte(text), &core); err != nil {
		t.Fatal(err)
	}
	found := map[string]any{}
	for _, s := range core.DNS.Servers {
		found[str(s["server"])] = s["domain_resolver"]
	}
	if found["dns.google"] != tagDNSDirect || found["dns.quad9.net"] != tagDNSBootstrap {
		t.Error(found)
	}
	none, fake := -1, -1
	for i, r := range core.DNS.Rules {
		if r["action"] == "predefined" && len(r) == 2 {
			none = i
		}
		if r["server"] == tagDNSFake {
			fake = i
		}
	}
	if none < 0 || fake < none {
		t.Error(none, fake, core.DNS.Rules)
	}
}

func TestGuardsBesideARefusal(t *testing.T) {
	build := func(block bool) string {
		return buildText(t, func(s *Settings) {
			s.RouteProfile = &ProviderRoute{DefaultBlock: block, Rules: []RouteRule{{Action: "proxy", RuleSet: []string{"geosite-ru-blocked"}}}}
		})
	}
	if text := build(true); strings.Contains(text, matchRuleSetBinary) {
		t.Error("everything goes to the server while the rest is refused: ", text)
	}
	if text := build(false); !strings.Contains(text, matchRuleSetBinary) {
		t.Error(text)
	}
}

func TestDirectDNSListsOfTheirOwn(t *testing.T) {
	lists := []any{map[string]any{"tag": "a", "initial_path": matchRuleSetBinary}, map[string]any{"tag": "b", "initial_path": emptyRuleSetBinary}}
	dns := map[string]any{
		"servers": []any{map[string]any{"tag": tagDNSDirect}, map[string]any{"tag": tagDNSRemote, "detour": tagProxy}},
		"rules": []any{
			map[string]any{"rule_set": []string{"a", "b"}, "server": tagDNSDirect},
			map[string]any{"rule_set": []string{"a"}, "server": tagDNSRemote},
			map[string]any{"rule_set": []string{"a"}, "action": "predefined"},
		}}
	got := splitDirectDNSLists(lists, dns)
	if len(got) != 3 || got[2].(map[string]any)["tag"] != "a-dns" || got[2].(map[string]any)["initial_path"] != emptyRuleSetBinary ||
		lists[0].(map[string]any)["initial_path"] != matchRuleSetBinary {
		t.Error(got)
	}
	for i, want := range [][]string{{"a-dns", "b"}, {"a"}, {"a-dns"}} {
		if tags := dns["rules"].([]any)[i].(map[string]any)["rule_set"]; !reflect.DeepEqual(tags, want) {
			t.Error(i, tags)
		}
	}
}

// The provider's file may lack a list the public catalogue has, and a write may have been cut short.
func TestEmptyProviderLists(t *testing.T) {
	was := dataDir
	defer SetDataDir(was)
	SetDataDir(t.TempDir())
	route := &ProviderRoute{GeoSiteURL: "https://geo.example/geosite.dat"}
	for _, tag := range []string{"geosite-youtube", "geosite-only-theirs"} {
		path := filepath.Join(dataDir, filepath.FromSlash(providerGeoName(route.GeoSiteURL, tag)))
		os.MkdirAll(filepath.Dir(path), 0o755)
		public := ruleSetLink(tag) != ""
		for _, body := range [][]byte{emptyRuleSet(), nil} {
			os.WriteFile(path, body, 0o644)
			if providerGeoSet(route, tag) != nil || lostList(route, tag, nil) == public || lostList(route, tag, []string{tag}) {
				t.Error(tag, len(body), public)
			}
		}
		os.WriteFile(path, []byte("SRS a list"), 0o644)
		if providerGeoSet(route, tag) == nil || lostList(route, tag, nil) {
			t.Error(tag)
		}
	}
}

func TestRedactorOfNeighbours(t *testing.T) {
	clean := carrierRedactor(map[string]any{"username": "ab", "password": "cd"})
	if line := clean("x ab ab ab cd cd y"); strings.Contains(line, "ab") || strings.Contains(line, "cd") {
		t.Error(line)
	}
}

func TestOneWarpIdentity(t *testing.T) {
	warp := func(key string) Profile {
		return Profile{Name: key, Type: "masque", Supported: true, Endpoint: true, Outbound: map[string]any{"type": "masque", "private_key": key}}
	}
	server := parseOne(t, "trojan://pw@main.example.com:443?security=tls&sni=main.example.com#main")
	group := func(kind string, members ...Profile) Profile {
		return Profile{Name: kind, Type: kind, Supported: true, Members: members}
	}
	chosen := warp("a")
	for name, c := range map[string]struct {
		main  Profile
		alone string            // the tag of the server alone
		rules map[string]string // the outbound of a rule to each WARP
	}{
		"server":             {server, tagNoWarp, map[string]string{"a": tagProxy}},
		"itself":             {warp("a"), tagProxy, map[string]string{"a": tagProxy}},
		"chain through it":   {group("chain", server, warp("a")), tagProxy, map[string]string{"a": tagProxy}},
		"selector":           {group("urltest", warp("a"), server, warp("b")), tagNoWarp, map[string]string{"a": tagProxy, "b": tagNoWarp + "-2"}},
		"selector of it":     {group("urltest", warp("a"), warp("a")), tagProxy, map[string]string{"a": tagProxy + "-0"}},
		"in the middle":      {group("chain", server, warp("b"), server), tagNoWarp, map[string]string{"b": tagNoWarp + "-hop1"}},
		"selector of chains": {group("urltest", server, group("chain", warp("b"), server)), tagNoWarp, map[string]string{"b": tagNoWarp + "-1-hop0"}},
		"another rule first": {server, tagNoWarp, map[string]string{"c": "route-1"}},
	} {
		settings := DefaultSettings()
		settings.Warp = &chosen
		settings.RouteServers = map[string]RouteServer{}
		var set proxySet
		alone, err := set.addMain(c.main, settings)
		if err != nil || alone != c.alone {
			t.Error(name, err, alone)
			continue
		}
		for key, want := range c.rules {
			settings.RouteServers[key] = RouteServer{Profile: warp(key)}
			route := &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{{Name: "one", Action: "proxy", DomainSuffix: []string{"a.com"}, Server: key}}}
			if _, err := set.addRouteServers(c.main, route, settings); err != nil || route.Rules[0].outbound != want {
				t.Error(name, key, err, route.Rules[0].outbound)
			}
		}
		// Each identity runs once, a selector made of nothing else aside.
		seen := map[string]int{}
		for _, item := range append(append([]any{}, set.outbounds...), set.endpoints...) {
			if key := str(item.(map[string]any)["private_key"]); key != "" {
				seen[key]++
			}
		}
		if name != "selector of it" && seen["a"] != 1 {
			t.Error(name, seen)
		}
	}
}

func TestVMessExtras(t *testing.T) {
	extra := "insecure=0&mux=true&mux_protocol=h2mux&mux_max_connections=4&mux_min_streams=2&mux_padding=true&globalPadding=true&authenticatedLength=true&packetEncoding=xudp" +
		"&tls_certificate=" + url.QueryEscape("-----BEGIN CERTIFICATE-----,MII+/a==,-----END CERTIFICATE-----")
	for _, key := range []string{"rawlineExtra", "throneExtra"} {
		body, _ := json.Marshal(map[string]any{"v": "2", "ps": "x", "add": "h.example", "port": "443", "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
			"net": "ws", "path": "/p", "tls": "tls", "sni": "h.example", key: extra})
		p := mustParse(t, "vmess://"+base64.StdEncoding.EncodeToString(body))
		out, _ := json.Marshal(p.Outbound)
		wantAll(t, string(out), `"protocol":"h2mux"`, `"max_connections":4`, `"min_streams":2`, `"padding":true`, `"global_padding":true`,
			`"authenticated_length":true`, `"packet_encoding":"xudp"`, `"MII+/a=="`, `"path":"/p"`)
	}
	if mux := linkMultiplex(url.Values{"mux": {"true"}, "mux_max_streams": {"8"}, "mux_protocol": {"nope"}}); !reflect.DeepEqual(mux, map[string]any{"enabled": true, "max_streams": 8}) {
		t.Error(mux)
	}
}

func TestClashSSHAndMieru(t *testing.T) {
	list, err := parseClash(`proxies:
- {name: key, type: ssh, server: h.example, port: 22, username: root, private-key: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", private-key-passphrase: pp, host-key: ["ssh-ed25519 AAAA"]}
- {name: mieru, type: mieru, server: m.example, port: 2999, transport: TCP, username: u, password: p, traffic-pattern: CCoQAQ}
`)
	if err != nil || len(list) != 2 {
		t.Fatal(err, list)
	}
	ssh, _ := json.Marshal(list[0].Outbound)
	wantAll(t, string(ssh), "OPENSSH PRIVATE KEY", `"pp"`, "ssh-ed25519 AAAA")
	if list[1].Outbound["traffic_pattern"] != "CCoQAQ==" {
		t.Error(list[1].Outbound)
	}
	if _, err := clashLink(map[string]any{"type": "ssh", "server": "h", "port": 22, "username": "root", "private-key": "/root/.ssh/id"}); err == nil {
		t.Error("a path to a key was taken for the key")
	}
	if mieruPattern("***") != "" {
		t.Error("a broken pattern was kept")
	}
}

func TestNaiveTLSAndSocksGateway(t *testing.T) {
	p := mustParse(t, "naive+https://u:p@h.example?tls_certificate="+url.QueryEscape("-----BEGIN CERTIFICATE-----,MII+,-----END CERTIFICATE-----"))
	if ca, _ := get(p.Outbound, "tls", "certificate").([]string); len(ca) != 3 || ca[1] != "MII+" {
		t.Error(p.Outbound)
	}
	for _, link := range []string{"socks5://:1081?gateway=true", "socks5://10.0.0.1:1081?use_gateway=1"} {
		p := mustParse(t, link)
		if port := p.Outbound["server_port"]; str(p.Outbound["server"]) == "" || port != 1081 {
			t.Error(link, p.Outbound)
		}
	}
	if _, err := ParseLink("socks5://:1081"); err == nil {
		t.Error("no host and no gateway")
	}
}

func TestCottenMaxOptions(t *testing.T) {
	o := cottenOptions(map[string]any{"tunnelMode": "cottenmax", "cottenMaxOptions": map[string]any{
		"standbyDomains": "b.example c.example a.example", "fecDataShards": 6.0, "discoveryEnabled": true, "discoveryCountry": "RU"}}, "a.example")
	if !reflect.DeepEqual(o["STANDBY_DOMAINS"], []string{"b.example", "c.example"}) || o["COTTENMAX_FEC_DATA_SHARDS"] != 6 ||
		o["COTTENMAX_FEC_PARITY_SHARDS"] != 1 || o["RESOLVER_DISCOVERY_COUNTRY"] != "ru" || o["COTTENMAX_MAX_QNAME"] != 253 {
		t.Error(o)
	}
	for key := range cottenOptions(map[string]any{}, "a.example") {
		if strings.HasPrefix(key, "COTTENMAX_FEC") || key == "STANDBY_DOMAINS" {
			t.Error(key, "without CottenMAX")
		}
	}
}

func TestOpenFluxKeyName(t *testing.T) {
	data := base64.RawURLEncoding.EncodeToString([]byte(`{"transport":"yandex","doc_url":"https://docs.example/d","key_token":"k"}`))
	p, err := parseOpenFluxKey("openflux://import?data=" + data + "#My%20key")
	if err != nil || p.Name != "My key" {
		t.Error(err, p.Name)
	}
}

func TestDirectFreeTurnNeedsNoAccount(t *testing.T) {
	spec := CarrierSpec{Kind: "freeturn", Account: "vk", Config: map[string]any{"core": map[string]any{"provider": "direct"}}}
	if err := bindAccount(&spec, Settings{}); err != nil {
		t.Error(err)
	}
}

// With IPv6 off no name gets an IPv6 address, one of the user's own included.
func TestNoIPv6First(t *testing.T) {
	text := buildText(t, func(s *Settings) {
		s.IPv6 = false
		s.DNS = DNSSettings{FakeIP: true, Hosts: []string{"fd00::5 nas.lan"}}
	})
	if !strings.Contains(text, `"rules":[{"action":"predefined","query_type":["AAAA"]},`) {
		t.Error(text)
	}
}

// "Block the rest" stays so when a list of a rule to the server is lost.
func TestLostListKeepsTheBlock(t *testing.T) {
	was := dataDir
	defer SetDataDir(was)
	SetDataDir(t.TempDir())
	text := buildText(t, func(s *Settings) {
		s.RouteProfile = &ProviderRoute{DefaultBlock: true, GeoSiteURL: "https://geo.example/geosite.dat",
			Rules: []RouteRule{{Action: "proxy", RuleSet: []string{"geosite-only-theirs"}}, {Action: "direct", DomainSuffix: []string{"a.com"}}}}
	})
	wantAll(t, text, `{"action":"reject"}]`, `"final":"direct"`)
}

func TestSSHKeysInLinks(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte("\xfb\xef\xbe\xff\xff\xffkey"))
	for _, written := range []string{url.QueryEscape(key), key} {
		p := mustParse(t, "ssh://root@h.example:22?private_key="+written+"&host_key=ssh-ed25519%20AA%2BB%2FC")
		if p.Outbound["private_key"] != "\xfb\xef\xbe\xff\xff\xffkey" || !reflect.DeepEqual(p.Outbound["host_key"], []string{"ssh-ed25519 AA+B/C"}) {
			t.Error(p.Outbound)
		}
	}
}
