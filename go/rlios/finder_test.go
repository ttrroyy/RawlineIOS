package rlios

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func warpPair(t *testing.T) (wg, masque Profile) {
	t.Helper()
	id := WarpIdentity{IPv4: "172.16.0.2", IPv6: "2606:4700:110::2", PrivateKey: "aGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGxvaGU=",
		PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", Endpoint: "engage.cloudflareclient.com:2408"}
	wg, err := WarpProfile("wireguard", id)
	if err != nil {
		t.Fatal(err)
	}
	id.Endpoint = "162.159.198.1:443"
	if masque, err = WarpProfile("masque", id); err != nil {
		t.Fatal(err)
	}
	// As the app keeps them.
	reload := func(p Profile) Profile {
		b, _ := json.Marshal(p)
		var out Profile
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	wg.Supported, masque.Supported = true, true
	return reload(wg), reload(masque)
}

func TestWarpAddresses(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, ranges := range [][]string{warpWireGuardRanges, warpMasqueRanges} {
			list := warpAddresses(ranges, ipv6, 12)
			if len(list) < 4 {
				t.Fatalf("ipv6 %v: only %d addresses", ipv6, len(list))
			}
			for _, a := range list {
				inside := false
				for _, r := range ranges {
					inside = inside || netip.MustParsePrefix(r).Contains(a)
				}
				if !inside || a.Is6() != ipv6 {
					t.Fatalf("%s is outside the ranges", a)
				}
			}
		}
	}
}

func TestWarpWithAddress(t *testing.T) {
	wg, masque := warpPair(t)
	if !isWarp(wg) || !isWarp(masque) {
		t.Fatal("WARP profiles are not recognised")
	}
	moved := func(p Profile, junk bool) Profile {
		b, _ := json.Marshal(p)
		text, err := WarpWithAddress(string(b), "188.114.97.5:1701", junk)
		if err != nil {
			t.Fatal(err)
		}
		var out Profile
		_ = json.Unmarshal([]byte(text), &out)
		return out
	}
	hidden := moved(wg, true)
	peer := hidden.Outbound["peers"].([]any)[0].(map[string]any)
	if peer["address"] != "188.114.97.5" || peer["port"] != 1701.0 || hidden.Type != "amneziawg" || hidden.Link != "" || !isWarp(hidden) {
		t.Fatalf("%+v", hidden)
	}
	if wg.Outbound["peers"].([]any)[0].(map[string]any)["address"] != "engage.cloudflareclient.com" {
		t.Fatal("the original changed")
	}
	if m := moved(masque, false); m.Outbound["server"] != "188.114.97.5" || m.Outbound["server_port"] != 1701.0 {
		t.Fatalf("%+v", m.Outbound)
	}
	if _, err := WarpWithAddress(`{"type":"socks","outbound":{"type":"socks"}}`, "1.1.1.1:1", false); err == nil {
		t.Fatal("a SOCKS server took a WARP address")
	}
}

func TestResolverSearchProfiles(t *testing.T) {
	p := Profile{Type: "dnstt", Supported: true, Outbound: map[string]any{"type": "dnstt", "domain": "t.example.com",
		"public_key": strings.Repeat("ab", 32), "resolvers": []any{map[string]any{"type": "udp", "server": "1.1.1.1", "tcp_fallback": true}}}}
	b, _ := json.Marshal(p)
	if !CanFindResolvers(string(b)) {
		t.Fatal("DNSTT is not searchable")
	}
	if kind, config, err := resolverSearch(p); err != nil || kind != "dnstt" || !strings.Contains(config, "t.example.com") {
		t.Fatal(kind, config, err)
	}
	text, err := ProfileWithResolvers(string(b), "8.8.8.8\n9.9.9.9:5353")
	if err != nil {
		t.Fatal(err)
	}
	var out Profile
	_ = json.Unmarshal([]byte(text), &out)
	list := out.Outbound["resolvers"].([]any)
	if len(list) != 2 || list[1].(map[string]any)["server_port"] != 5353.0 || list[0].(map[string]any)["tcp_fallback"] != true {
		t.Fatalf("%v", list)
	}

	x := Profile{Type: "vless", Supported: true, Xray: map[string]any{"protocol": "vless", "streamSettings": map[string]any{"network": "kcp",
		"finalmask": map[string]any{"udp": []any{map[string]any{"type": "xdns", "settings": map[string]any{
			"domains": []any{"t.example.com:txt"}, "resolvers": []any{"t.example.com+udp://1.1.1.1:53"}}}}}}}}
	kind, config, err := resolverSearch(x)
	if err != nil || kind != "xdns" || !strings.Contains(config, `"names":["t.example.com"]`) || !strings.Contains(config, `"addrs":["udp://1.1.1.1:53"]`) {
		t.Fatal(kind, config, err)
	}
	b, _ = json.Marshal(x)
	if text, err = ProfileWithResolvers(string(b), "8.8.8.8:53"); err != nil || !strings.Contains(text, `"addrs":["udp://8.8.8.8:53"]`) {
		t.Fatal(text, err)
	}
	if n := len(resolverEntries("# list\n1.1.1.1\n8.8.8.0/24, 9.9.9.9:5353\n[2001:4860:4860::8888]:53\nnonsense\n")); n != 4 {
		t.Fatalf("%d entries", n)
	}
}

func TestXDNSLines(t *testing.T) {
	array := XDNSResolversFromLines("1.1.1.1\nhttps://dns.google/dns-query\n[2620:fe::fe]:53", "[]")
	want := `[{"addrs":["udp://1.1.1.1:53","udp://[2620:fe::fe]:53"]},{"addrs":["https://dns.google/dns-query"],"tlsConfig":{"serverName":"dns.google"}}]`
	if array != want {
		t.Fatal(array)
	}
	if lines := XDNSResolverLines(array); lines != "1.1.1.1\n[2620:fe::fe]\nhttps://dns.google/dns-query" {
		t.Fatal(lines)
	}
	if again := XDNSResolversFromLines(XDNSResolverLines(array), array); again != want {
		t.Fatal(again)
	}
}

func TestGlobalWarp(t *testing.T) {
	wg, masque := warpPair(t)
	server, err := ParseLink("trojan://check@192.0.2.1:443?sni=example.com#Server")
	if err != nil {
		t.Fatal(err)
	}
	server.Supported = true
	settings := DefaultSettings()
	settings.RouteProfile = &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{{Name: "bank", Action: "warp_bypass", DomainSuffix: []string{"example.org"}}}}
	outboundOf := func(run RunConfig) string {
		for _, item := range run.Core["route"].(map[string]any)["rules"].([]any) {
			if rule := item.(map[string]any); rule["domain_suffix"] != nil && rule["outbound"] != nil {
				return str(rule["outbound"])
			}
		}
		return ""
	}
	run, err := BuildConfig(server, settings)
	if err != nil || outboundOf(run) != tagProxy {
		t.Fatal(outboundOf(run), err) // without WARP the rule is the server as usual
	}
	settings.Warp = &wg
	if run, err = BuildConfig(server, settings); err != nil || outboundOf(run) != tagNoWarp {
		t.Fatal(outboundOf(run), err)
	}
	endpoint := run.Core["endpoints"].([]any)[0].(map[string]any)
	if endpoint["tag"] != tagProxy || endpoint["detour"] != tagNoWarp {
		t.Fatalf("%v", endpoint)
	}
	// A server that is WARP itself is not put behind another.
	if run, err = BuildConfig(masque, settings); err != nil || outboundOf(run) != tagProxy || len(run.Core["endpoints"].([]any)) != 1 {
		t.Fatal(outboundOf(run), err)
	}
	// SSH carries no UDP: WireGuard cannot, MASQUE goes over HTTP/2.
	ssh := Profile{Name: "ssh", Type: "ssh", Supported: true, Outbound: map[string]any{"type": "ssh", "server": "192.0.2.1", "server_port": 22, "user": "a"}}
	if _, err = BuildConfig(ssh, settings); err == nil || !strings.Contains(err.Error(), "MASQUE") {
		t.Fatal(err)
	}
	settings.Warp = &masque
	if run, err = BuildConfig(ssh, settings); err != nil {
		t.Fatal(err)
	}
	if e := run.Core["endpoints"].([]any)[0].(map[string]any); e["http_version"] != 2 {
		t.Fatalf("%v", e)
	}
	settings.Warp = &server
	if _, err = BuildConfig(server, settings); err == nil {
		t.Fatal("a Trojan server passed for WARP")
	}
	vision, err := ParseLink("vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?security=reality&pbk=" +
		"SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sni=example.com&fp=chrome&flow=xtls-rprx-vision&type=tcp#V")
	if err != nil {
		t.Fatal(err)
	}
	vision.Supported = true
	settings.Warp = &masque
	if run, err = BuildConfig(vision, settings); err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(run); run.Xray != nil && !strings.Contains(string(b), "xtls-rprx-vision-udp443") {
		t.Fatal("Vision still refuses UDP 443, where MASQUE runs")
	}
}

func TestMasqueServerLink(t *testing.T) {
	link := `masque://vpn.example.com:8443?type=masque&security=tls&alpn=h2&sni=front.example.com&fp=chrome&path=%2Fmasque&headers=` +
		`%7B%22Authorization%22%3A%22Basic%20dXNlcjpwYTpzcw%3D%3D%22%2C%22X-Id%22%3A%227%22%7D#My`
	p, err := ParseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	o := p.Outbound
	if p.Type != "masque-client" || !p.Endpoint || o["username"] != "user" || o["password"] != "pa:ss" || o["version"] != 2 || o["path"] != "/masque" ||
		o["headers"].(map[string]any)["X-Id"] != "7" || o["tls"].(map[string]any)["server_name"] != "front.example.com" || isWarp(p) {
		t.Fatalf("%+v", p)
	}
	if p, err = ParseLink(strings.Replace(link, "alpn=h2", "alpn=h3", 1)); err != nil || p.Outbound["version"] != nil || p.Outbound["tls"].(map[string]any)["utls"] != nil {
		t.Fatalf("%+v %v", p.Outbound, err)
	}
	b, _ := json.Marshal(p.Outbound)
	if again, err := parseJSON(string(b)); err != nil || again[0].Type != "masque-client" || !again[0].Endpoint {
		t.Fatalf("%+v %v", again, err)
	}
}

func TestSocksGatewayLink(t *testing.T) {
	p, err := ParseLink("socks5://192.168.1.1:1080?gateway=1#Phone")
	if err != nil || p.Outbound["use_gateway"] != true {
		t.Fatalf("%+v %v", p.Outbound, err)
	}
}

func TestBundledRuleSets(t *testing.T) {
	server, _ := ParseLink("trojan://check@192.0.2.1:443?sni=example.com#Server")
	server.Supported = true
	settings := DefaultSettings()
	settings.DirectRU, settings.BundledRuleSets = true, []string{"geoip-ru"}
	run, err := BuildConfig(server, settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range run.Core["route"].(map[string]any)["rule_set"].([]any) {
		if rs := item.(map[string]any); rs["tag"] == "geoip-ru" {
			if rs["initial_path"] != "rule-sets/geoip-ru.srs" {
				t.Fatalf("%v", rs)
			}
			return
		}
	}
	t.Fatal("no geoip-ru")
}

func TestTCPOnlyServersRefuseWireGuardWarp(t *testing.T) {
	hop := func(out map[string]any) Profile {
		return Profile{Type: str(out["type"]), Supported: true, Outbound: out}
	}
	tls, plain := hop(map[string]any{"type": "shadowtls"}), hop(map[string]any{"type": "shadowsocks"})
	wrapped := hop(map[string]any{"type": "shadowsocks", "udp_over_tcp": map[string]any{"enabled": true}})
	for _, c := range []struct {
		name string
		p    Profile
		want bool
	}{
		{"soar", Profile{Type: "soar", Supported: true, Carrier: map[string]any{}}, true},
		{"cottendns", Profile{Type: "cottendns", Supported: true, Carrier: map[string]any{}}, true},
		{"masterdns", hop(map[string]any{"type": "masterdns"}), true},
		{"shadowtls and shadowsocks", Profile{Type: "chain", Members: []Profile{tls, plain}}, true},
		{"shadowtls and UDP over TCP", Profile{Type: "chain", Members: []Profile{tls, wrapped}}, false},
		{"shadowtls and vless", Profile{Type: "chain", Members: []Profile{tls, hop(map[string]any{"type": "vless"})}}, false},
		{"http", hop(map[string]any{"type": "http"}), true},
		{"ssh and vless", Profile{Type: "chain", Members: []Profile{hop(map[string]any{"type": "ssh"}), hop(map[string]any{"type": "vless"})}}, false},
		{"ssh and Xray's trojan", Profile{Type: "chain", Members: []Profile{hop(map[string]any{"type": "ssh"}),
			{Type: "trojan", Xray: map[string]any{"protocol": "trojan", "streamSettings": map[string]any{"network": "raw"}}}}}, false},
		{"ssh and hysteria2", Profile{Type: "chain", Members: []Profile{hop(map[string]any{"type": "ssh"}), hop(map[string]any{"type": "hysteria2"})}}, true},
		{"ssh and MASQUE with a fallback", Profile{Type: "chain", Members: []Profile{hop(map[string]any{"type": "ssh"}), hop(map[string]any{"type": "masque-client", "version": 3})}}, false},
		{"ssh and MASQUE by HTTP/3 only", Profile{Type: "chain", Members: []Profile{hop(map[string]any{"type": "ssh"}),
			hop(map[string]any{"type": "masque-client", "version": 3.0, "disable_version_fallback": true})}}, true},
		{"ssh and XHTTP that downloads by h3", Profile{Type: "chain", Members: []Profile{hop(map[string]any{"type": "ssh"}),
			{Type: "vless", Xray: map[string]any{"protocol": "vless", "streamSettings": map[string]any{"network": "xhttp", "xhttpSettings": map[string]any{"extra": map[string]any{
				"downloadSettings": map[string]any{"network": "splithttp", "tlsSettings": map[string]any{"alpn": []any{"h3"}}}}}}}}}}, true},
		{"ssh and mieru", Profile{Type: "chain", Members: []Profile{hop(map[string]any{"type": "ssh"}), hop(map[string]any{"type": "mieru", "transport": "TCP"})}}, false},
		{"ssh and mieru over UDP", Profile{Type: "chain", Members: []Profile{hop(map[string]any{"type": "ssh"}), hop(map[string]any{"type": "mieru", "transport": "UDP"})}}, true},
		{"ssh and trusttunnel over QUIC", Profile{Type: "chain", Members: []Profile{hop(map[string]any{"type": "ssh"}), hop(map[string]any{"type": "trusttunnel", "quic": true})}}, true},
		{"vless and ssh", Profile{Type: "chain", Members: []Profile{hop(map[string]any{"type": "vless"}), hop(map[string]any{"type": "ssh"})}}, true},
		{"shadowsocks", plain, false},
		{"aivpn", Profile{Type: "aivpn", TCPOnly: true}, false},
	} {
		if got := carriesTCPOnly(c.p); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestWarpInsideChain(t *testing.T) {
	ssh := Profile{Name: "s", Type: "ssh", Supported: true, Outbound: map[string]any{"type": "ssh"}}
	vision := Profile{Name: "v", Type: "vless", Supported: true, Xray: map[string]any{"protocol": "vless", "settings": map[string]any{"flow": "xtls-rprx-vision"}}}
	wg := Profile{Type: "wireguard", Supported: true, Outbound: map[string]any{"type": "wireguard", "server": "engage.cloudflareclient.com"}}
	masque := Profile{Type: "masque", Supported: true, Outbound: map[string]any{"type": "masque", "http_version": 3}}
	if _, err := chainWithWarp([]Profile{ssh, wg}); err == nil {
		t.Error("WireGuard WARP over SSH was let through")
	}
	if got, err := chainWithWarp([]Profile{ssh, masque}); err != nil || got[1].Outbound["http_version"] != 2 || masque.Outbound["http_version"] != 3 {
		t.Errorf("MASQUE over SSH: %v %v", got, err)
	}
	only := Profile{Type: "masque", Supported: true, Outbound: map[string]any{"type": "masque", "http_version": 3, "detour_handshake_only": true}}
	if got, err := chainWithWarp([]Profile{ssh, only}); err != nil || got[1].Outbound["http_version"] != 3 {
		t.Errorf("a tunnel to move away from SSH: %v", err)
	}
	if _, err := NewGroup("chain", "", []Profile{vision, only}); err != nil {
		t.Errorf("a tunnel to move away from VLESS: %v", err)
	}
	only.Outbound["http_version"] = 2.0
	if _, err := NewGroup("chain", "", []Profile{vision, only}); err == nil || !strings.Contains(err.Error(), "HTTP/3") {
		t.Errorf("HTTP/2 passed for a tunnel that moves: %v", err)
	}
	if _, err := chainWithWarp([]Profile{ssh, vision, wg}); err != nil {
		t.Errorf("WireGuard WARP over VLESS over SSH: %v", err)
	}
	got, err := chainWithWarp([]Profile{vision, masque})
	if err != nil || got[0].Xray["settings"].(map[string]any)["flow"] != "xtls-rprx-vision-udp443" || got[1].Outbound["http_version"] != 3 {
		t.Errorf("MASQUE over Vision: %v %v", got, err)
	}
	for kind, want := range map[string]string{"hysteria2": "xtls-rprx-vision-udp443", "tuic": "xtls-rprx-vision-udp443", "trojan": "xtls-rprx-vision"} {
		top := Profile{Type: kind, Supported: true, Outbound: map[string]any{"type": kind}}
		got, err = chainWithWarp([]Profile{vision, ssh, top})
		if err != nil || got[0].Xray["settings"].(map[string]any)["flow"] != want {
			t.Errorf("%s over Vision: %v %v", kind, got, err)
		}
	}
	if _, err := chainWithWarp([]Profile{wg, ssh}); err != nil {
		t.Errorf("WARP first: %v", err)
	}
}
