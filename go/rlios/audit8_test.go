package rlios

import (
	"encoding/base64"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

const testVLESS = "vless://11111111-2222-3333-4444-555555555555@x.example:443?"

func TestXHTTPLinkOptions(t *testing.T) {
	p := mustParse(t, testVLESS+"type=xhttp&security=tls&path=%2Fown&headers=X-A%7Cb%7CHost%7Ch.example&x_padding_bytes=0&sc_max_each_post_bytes=500000"+
		"&no_grpc_header=1&max_connections=2-3&keep_alive_period=30&extra="+
		url.QueryEscape(`{"path":"/theirs","mode":"packet-up","noSSEHeader":"true","sessionPlacement":"header","xmux":{"cMaxReuseTimes":"5"}}`))
	x := get(flatXray(p.Xray), "streamSettings", "xhttpSettings").(map[string]any)
	want := map[string]any{"path": "/own", "mode": "packet-up", "host": "h.example", "headers": map[string]any{"X-A": "b"}, "noSSEHeader": true,
		"noGRPCHeader": true, "sessionIDPlacement": "header", "scMaxEachPostBytes": "500000",
		"xmux": map[string]any{"cMaxReuseTimes": "5", "maxConnections": "2-3", "hKeepAlivePeriod": int64(30)}}
	if !reflect.DeepEqual(x, want) {
		t.Errorf("%v", x)
	}
	// What is stored stays as the link had it.
	if get(p.Xray, "streamSettings", "xhttpSettings", "headers", "Host") != "h.example" {
		t.Error(p.Xray)
	}
}

func TestStreamLinkHeaders(t *testing.T) {
	ws := flatXray(mustParse(t, testVLESS+"type=ws&security=tls&vcn=b.example&headers=X-A%7Cb&heartbeat_period=15&ed=2048").Xray)
	if s := get(ws, "streamSettings", "wsSettings"); !reflect.DeepEqual(s, map[string]any{"path": "/?ed=2048", "headers": map[string]any{"X-A": "b"}, "heartbeatPeriod": 15}) {
		t.Error(s)
	}
	up := flatXray(mustParse(t, testVLESS+"type=httpupgrade&security=tls&vcn=b.example&headers=odd&ed=2048&path=%2Fu").Xray)
	if s := get(up, "streamSettings", "httpupgradeSettings"); !reflect.DeepEqual(s, map[string]any{"path": "/u?ed=2048"}) {
		t.Error(s)
	}
}

func TestXrayFingerprints(t *testing.T) {
	for raw, want := range map[string]string{"Chrome": "chrome", "chrome_psk": "chrome", "hellonobody": "", "none": "", "hellofirefox_148": "hellofirefox_148"} {
		if got := xrayFingerprint(raw); got != want {
			t.Error(raw, got)
		}
	}
	for raw, want := range map[string]string{"ios": "safari", "Edge": "chrome", "unsafe": "chrome", "firefox": "firefox"} {
		out := flatXray(map[string]any{"protocol": "vless", "settings": map[string]any{},
			"streamSettings": map[string]any{"network": "raw", "realitySettings": map[string]any{"fingerprint": raw}}})
		if got := get(out, "streamSettings", "realitySettings", "fingerprint"); got != want {
			t.Error(raw, got)
		}
	}
}

func TestXrayOutboundAlone(t *testing.T) {
	list, err := ParseText(`{"protocol":"VLESS","tag":"a","settings":{"address":"a.example","port":1,"id":"u"},"streamSettings":{"network":"raw","sockopt":{"dialerProxy":"gone"}}}`)
	if err != nil || len(list) != 1 || list[0].Type != "vless" || list[0].Name != "a" || list[0].Supported || get(list[0].Xray, "streamSettings", "sockopt", "dialerProxy") != nil {
		t.Error(list, err)
	}
}

func TestSSHListsInLinks(t *testing.T) {
	enc := base64.RawStdEncoding.EncodeToString
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA+/w"
	p := mustParse(t, "ssh://root@h.example:22?host_key="+url.QueryEscape(enc([]byte(key))+"-"+enc([]byte("ssh-rsa AAAA")))+"&host_key_algorithms="+enc([]byte("ssh-ed25519")))
	if !reflect.DeepEqual(p.Outbound["host_key"], []string{key, "ssh-rsa AAAA"}) || !reflect.DeepEqual(p.Outbound["host_key_algorithms"], []string{"ssh-ed25519"}) {
		t.Error(p.Outbound)
	}
	p = mustParse(t, "ssh://root@h.example:22?host_key_algorithms=ssh-ed25519,rsa-sha2-256")
	if !reflect.DeepEqual(p.Outbound["host_key_algorithms"], []string{"ssh-ed25519", "rsa-sha2-256"}) {
		t.Error(p.Outbound)
	}
}

func TestSmallLinkFixes(t *testing.T) {
	p := mustParse(t, "naive+https://user:pw@n.example:443?extra-headers=X-Mail%3A%20a@b.example#a@b")
	if p.Outbound["server"] != "n.example" || p.Outbound["password"] != "pw" {
		t.Error(p.Outbound)
	}
	const wg = "://YNXtAzepDqRv9H52osJVDQnznT5AL11eVK3Esi4aaV4=@1.2.3.4:443?publickey=Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=&address=10.8.0.2/32"
	p = mustParse(t, "awg"+wg+"&jc=4&i1=%3Cb+0x0102%3E&keepalive=22-30")
	peer := p.Outbound["peers"].([]any)[0].(map[string]any)
	if get(p.Outbound, "amnezia_wg", "i1") != "<b 0x0102>" || peer["persistent_keepalive_interval"] != "22-30" {
		t.Error(p.Outbound)
	}
	for raw, want := range map[string]any{"25": 25, "0": nil, "30-22": nil, "x": nil, " 5 - 9 ": "5-9"} {
		if got := keepaliveInterval(raw); got != want {
			t.Error(raw, got)
		}
	}
	vmess := `{"add":"v.example","port":"443","id":"u","net":"tcp","tls":"tls","sni":"","fp":"","rawlineExtra":"sni=s.example&allowInsecure=1"}`
	p = mustParse(t, "vmess://"+base64.StdEncoding.EncodeToString([]byte(vmess)))
	if get(p.Outbound, "tls", "server_name") != "s.example" || get(p.Outbound, "tls", "insecure") != true {
		t.Error(p.Outbound)
	}
	conf := "[instance]\nmode = socks5\n; a note = x\ntarget = 1.2.3.4:84\nkey = k\nmedia-pt = 96\nmedia-clock = 90000\n"
	p, err := parsePhobosSocks(conf, "")
	if err != nil || p.Outbound["media_pt"] != 96 || p.Outbound["media_clock"] != 90000 {
		t.Error(p.Outbound, err)
	}
	if jsonNamed("vmess://"+base64.StdEncoding.EncodeToString([]byte("null")), "x") != "" {
		t.Error("null has no name")
	}
}

func TestGeckoSizes(t *testing.T) {
	const link = "hysteria2://pw@h.example:443?obfs=gecko&obfs-password=x&min_packet_size="
	if o := mustParse(t, link+"1300").Outbound["obfs"]; !reflect.DeepEqual(o, map[string]any{"type": "gecko", "password": "x"}) {
		t.Error(o)
	}
	if o := mustParse(t, link+"1300&max_packet_size=1400").Outbound; get(o, "obfs", "min_packet_size") != 1300 {
		t.Error(o)
	}
}

func TestSharedFluxCarrier(t *testing.T) {
	flux := func(transports string) string {
		return `{"type":"openflux","carrier":{"transports":` + transports + `}}`
	}
	a := flux(`[{"type":"yandex","url":"https://a.example/1"},{"type":"direct","dial":"1.2.3.4:5"}]`)
	if !SharesRemoteSession(a, flux(`[{"type":"direct","dial":"1.2.3.4:5"}]`)) || SharesRemoteSession(a, flux(`[{"type":"mailru","url":"https://a.example/1"}]`)) {
		t.Error("openflux")
	}
	one := `{"type":"openfluxkey","carrier":{"doc_url":"https://a.example/1"}}`
	if !SharesRemoteSession(one, `{"type":"openfluxkey","carrier":{"doc_urls":["https://b.example/","https://a.example/1"]}}`) ||
		SharesRemoteSession(one, `{"type":"openfluxkey","carrier":{"doc_urls":["https://b.example/"]}}`) {
		t.Error("openfluxkey")
	}
}

// The AAAA guard of a rule to the remote DNS server goes by the lists of that rule.
func TestGuardKeepsItsRulesLists(t *testing.T) {
	lists := []any{map[string]any{"tag": "a", "initial_path": matchRuleSetBinary}}
	guard := map[string]any{"rule_set": []string{"a"}, "query_type": []string{"AAAA"}, "action": "predefined"}
	dns := map[string]any{"servers": []any{map[string]any{"tag": tagDNSRemote, "detour": tagProxy}},
		"rules": []any{guard, map[string]any{"rule_set": []string{"a"}, "server": tagDNSRemote}}}
	if got := splitDirectDNSLists(lists, dns); len(got) != 1 || !reflect.DeepEqual(guard["rule_set"], []string{"a"}) {
		t.Error(got, guard)
	}
}

func TestOpenVPNMoreDirectives(t *testing.T) {
	read := func(extra string) Profile {
		t.Helper()
		list, err := ParseText(ovpnSample + extra)
		if err != nil {
			t.Fatal(extra, err)
		}
		return list[0]
	}
	p := read("ifconfig 10.8.0.2 255.255.255.0\ntopology subnet\nroute 192.168.1.0 255.255.255.0 10.8.0.1\nroute nas.example\nroute-nopull\n" +
		"pull-filter ignore \"route-ipv6\"\nredirect-gateway def1 bypass-dhcp\nkeepalive 10 60\nreneg-sec 0\nmssfix 1300 mtu\nfragment 20\n" +
		"remote-cert-eku \"TLS Web Server Authentication\"\nremote-cert-ku 0xa0 88\ntls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384\ntls-groups X25519:bad\n" +
		"explicit-exit-notify\nstatic-challenge \"Code\" 1\ntun-mtu 1400\nhttp-proxy 1.2.3.4 80\n<crl-verify>\nx\n</crl-verify>\n")
	for field, want := range map[string]any{"address": []string{"10.8.0.2/24"}, "routes": []string{"192.168.1.0/24"}, "route_gateway": "10.8.0.1",
		"route_no_pull": true, "pull_filters": []any{map[string]any{"action": "ignore", "text": "route-ipv6"}}, "redirect_gateway": true,
		"redirect_gateway_flags": []string{"def1"}, "ping_interval": "10s", "ping_restart": "60s", "renegotiate_disabled": true, "mss_fix": int64(1300),
		"mss_fix_mode": "mtu", "fragment": nil, "explicit_exit_notify": int64(1), "static_challenge": "Code", "static_challenge_echo": true, "mtu": int64(1400)} {
		if got := p.Outbound[field]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", field, got)
		}
	}
	tls := p.Outbound["tls"].(map[string]any)
	if tls["remote_certificate_tls"] != nil || tls["remote_certificate_eku"] != "TLS Web Server Authentication" || tls["groups"] != nil ||
		tls["cipher"] != "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" || !reflect.DeepEqual(tls["remote_certificate_ku"], []string{"a0", "88"}) {
		t.Error(tls)
	}
	if _, err := ParseText(ovpnSample + "pkcs12 client.p12\n"); err == nil {
		t.Error("a PKCS#12 file was passed over")
	}
	// A direction that is neither 0 nor 1 says nothing.
	wrap := strings.ReplaceAll(strings.ReplaceAll(ovpnSample, "tls-crypt>", "tls-auth>"), "key-direction 1\n", "")
	list, err := ParseText(wrap + "tls-auth [inline] x\n")
	if err != nil || get(list[0].Outbound, "tls", "control_wrap", "direction") != nil {
		t.Error(list, err)
	}
}

// A rule to an auto-select group with the WARP that runs already takes that server by the path that is up.
func TestRuleGroupWithWarpInUse(t *testing.T) {
	warp := Profile{Name: "w", Type: "masque", Supported: true, Endpoint: true, Outbound: map[string]any{"type": "masque", "private_key": "a"}}
	server := parseOne(t, "trojan://pw@main.example.com:443?security=tls&sni=main.example.com#main")
	other := parseOne(t, "trojan://pw@other.example.com:443?security=tls&sni=other.example.com#other")
	settings := DefaultSettings()
	settings.Warp = &warp
	settings.RouteServers = map[string]RouteServer{"g": {Profile: Profile{Name: "g", Type: "urltest", Supported: true, Members: []Profile{warp, other}}}}
	var set proxySet
	if _, err := set.addMain(server, settings); err != nil {
		t.Fatal(err)
	}
	route := &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{{Name: "one", Action: "proxy", DomainSuffix: []string{"a.com"}, Server: "g"}}}
	if _, err := set.addRouteServers(server, route, settings); err != nil || route.Rules[0].outbound != "route-1" {
		t.Fatal(err, route.Rules[0].outbound)
	}
	warps := 0
	for _, item := range append(append([]any{}, set.outbounds...), set.endpoints...) {
		if str(item.(map[string]any)["private_key"]) == "a" {
			warps++
		}
	}
	if warps != 1 || set.withoutWarp != "" {
		t.Error(warps, set.withoutWarp)
	}
}

func TestSnellVersions(t *testing.T) {
	for version, ok := range map[string]bool{"3": false, "4": true, "5": false, "6": true} {
		if _, err := ParseLink("snell://psk@s.example:6333?version=" + version); (err == nil) != ok {
			t.Error(version, err)
		}
	}
}

// Questions the other Rawline clients raised in the same round.
func TestSharedFindings(t *testing.T) {
	const reality = `{"type":"vless","server":"h.example","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true,"reality":{"public_key":"k"}}}`
	list, err := ParseText(reality)
	if err != nil || get(list[0].Outbound, "tls", "reality", "enabled") != true || get(list[0].Outbound, "tls", "utls", "enabled") != true {
		t.Error(list, err)
	}
	list, err = ParseText(`{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"k","peers":[{"address":"1.2.3.4","port":1,"public_key":"p"}],` +
		`"amnezia_wg":{"jc":4,"h1":4294967295,"h2":"5-9"}}`)
	if err != nil || get(list[0].Outbound, "amnezia_wg", "h1") != "4294967295" || get(list[0].Outbound, "amnezia_wg", "h2") != "5-9" {
		t.Error(list, err)
	}
	for _, method := range []any{nil, "", " "} {
		out := flatXray(map[string]any{"protocol": "vless", "settings": map[string]any{}, "streamSettings": map[string]any{"method": method, "network": "ws"}})
		if stream := out["streamSettings"].(map[string]any); xrayNetwork(stream) != "ws" || len(stream) != 1 {
			t.Error(method, stream)
		}
	}
	for from, want := range map[string]string{" TCP ": "", "raw": "", "splithttp": "xhttp", "websocket": "ws"} {
		q := url.Values{}
		if clashTransport(map[string]any{"network": from}, q); q.Get("type") != want {
			t.Error(from, q)
		}
	}
	inside := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw@h.example:8388?mux=true"))
	for _, link := range []string{"ss://" + inside, "ss://" + inside + "?uot=1", "trojan://pw@h.example:443?mux=true",
		"vless://11111111-2222-3333-4444-555555555555@h.example:443?type=ws&security=tls&mux=true"} {
		if p := mustParse(t, link); get(p.Outbound, "multiplex", "enabled") != true || p.Outbound["server"] != "h.example" {
			t.Error(link, p.Outbound)
		}
	}
	pem := "tls_client_certificate=" + url.QueryEscape("-----BEGIN+CERTIFICATE-----\nAA+B\n-----END+CERTIFICATE-----") +
		"&tls_client_key=" + url.QueryEscape("-----BEGIN PRIVATE KEY-----,CC D,-----END+PRIVATE+KEY-----")
	masque := "masque://h.example:443?headers=" + url.QueryEscape(`{"Authorization":"Basic dTpw"}`) + "&ech=1&"
	for _, link := range []string{"trojan://pw@h.example:443?" + pem, masque + pem} {
		tls := mustParse(t, link).Outbound["tls"].(map[string]any)
		if !reflect.DeepEqual(tls["client_certificate"], []string{"-----BEGIN CERTIFICATE-----\nAA+B\n-----END CERTIFICATE-----"}) ||
			!reflect.DeepEqual(tls["client_key"], []string{"-----BEGIN PRIVATE KEY-----", "CC+D", "-----END PRIVATE KEY-----"}) {
			t.Error(link, tls)
		}
	}
	pin := strings.Repeat("ab", 32)
	if tls := mustParse(t, masque+"pcs="+pin).Outbound["tls"].(map[string]any); tls["certificate_sha256"] == nil || get(tls, "ech", "enabled") != true {
		t.Error(tls)
	}
	server := newDeployServer("qwdtt")
	server["host"], server["password"] = "5.6.7.8", "tunnelpw"
	if link := deployLink(server); !strings.HasPrefix(link, "qwdtt://config?name=qWDTT+5.6.7.8&") {
		t.Error(link)
	}
	list, err = ParseText(ovpnSample + "remote b.example 443 tcp\nfragment 1300\n")
	if err != nil || list[0].Outbound["fragment"] != nil || !strings.Contains(list[0].Note, "fragment") {
		t.Error(list, err)
	}
}

// A rule to a chain that ends in the WARP in use takes the path of that WARP, and so does one to a member of a group.
func TestRuleSharesTheRunningWarp(t *testing.T) {
	warp := Profile{Name: "w", Type: "masque", Supported: true, Endpoint: true, Outbound: map[string]any{"type": "masque", "private_key": "a"}}
	server := parseOne(t, "trojan://pw@main.example.com:443?security=tls&sni=main.example.com#main")
	chain := Profile{Name: "c", Type: "chain", Supported: true, Members: []Profile{server, warp}}
	group := Profile{Name: "g", Type: "urltest", Supported: true, Members: []Profile{server, warp}}
	for _, c := range []struct {
		main, rule Profile
		want       string
	}{{warp, chain, tagProxy}, {group, warp, tagProxy + "-1"}, {group, chain, tagProxy + "-1"}} {
		settings := DefaultSettings()
		settings.RouteServers = map[string]RouteServer{"r": {Profile: c.rule}}
		var set proxySet
		if _, err := set.addMain(c.main, settings); err != nil {
			t.Fatal(err)
		}
		route := &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{{Name: "one", Action: "proxy", DomainSuffix: []string{"a.com"}, Server: "r"}}}
		if _, err := set.addRouteServers(c.main, route, settings); err != nil || route.Rules[0].outbound != c.want {
			t.Error(c.main.Name, c.rule.Name, err, route.Rules[0].outbound)
		}
	}
}
