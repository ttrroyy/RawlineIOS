package rlios

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func mustParse(t *testing.T, link string) Profile {
	t.Helper()
	p, err := ParseLink(link)
	if err != nil {
		t.Fatalf("%s: %v", link, err)
	}
	return p
}

func get(m map[string]any, path ...string) any {
	var cur any = m
	for _, k := range path {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[k]
	}
	return cur
}

func TestVLESSReality(t *testing.T) {
	// RawlineMobile's default: REALITY runs on Xray (sing-box's client fails its verification on some servers).
	p := mustParse(t, "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=abcd&flow=xtls-rprx-vision#My%20Server")
	if p.Name != "My Server" || p.Type != "vless" || !p.Supported || p.Outbound != nil || p.Xray == nil {
		t.Fatalf("bad profile %+v", p)
	}
	x := p.Xray
	if get(x, "settings", "address") != "example.com" || get(x, "settings", "flow") != "xtls-rprx-vision" {
		t.Fatalf("bad settings %v", x["settings"])
	}
	r := get(x, "streamSettings", "realitySettings")
	if get(x, "streamSettings", "security") != "reality" || get(x, "streamSettings", "realitySettings", "serverName") != "www.microsoft.com" ||
		get(x, "streamSettings", "realitySettings", "publicKey") != "PUBKEY" || get(x, "streamSettings", "realitySettings", "shortId") != "abcd" ||
		get(x, "streamSettings", "realitySettings", "fingerprint") != "chrome" {
		t.Fatalf("bad reality %v", r)
	}
}

func TestStoredRealityMovesToXray(t *testing.T) {
	link := "vless://u@h.example:443?type=tcp&security=reality&pbk=K&sni=a.com"
	old := Profile{Type: "vless", Link: link, Supported: true, Outbound: map[string]any{"type": "vless", "server": "h.example"}}
	if p := withEngineOfLink(old); p.Xray == nil || p.Outbound != nil {
		t.Fatal("a stored REALITY profile must move to Xray")
	}
	ws := Profile{Type: "vless", Link: "vless://u@h.example:443?type=ws&security=reality&pbk=K&sni=a.com", Outbound: map[string]any{"type": "vless"}}
	if p := withEngineOfLink(ws); p.Xray != nil {
		t.Fatal("REALITY over ws stays on sing-box: Xray refuses it")
	}
}

func TestVLESSWebSocketEarlyData(t *testing.T) {
	p := mustParse(t, "vless://uuid@1.2.3.4:8443?type=ws&security=tls&host=cdn.example.com&path=%2Fws%3Fed%3D2048")
	tr := p.Outbound["transport"].(map[string]any)
	if tr["type"] != "ws" || tr["path"] != "/ws" || tr["max_early_data"] != 2048 || get(tr, "headers", "Host") != "cdn.example.com" {
		t.Fatalf("bad ws %v", tr)
	}
	if get(p.Outbound, "tls", "server_name") != nil {
		t.Fatal("an IP server without sni must not get a server_name")
	}
}

func TestVLESSXHTTPNeedsXray(t *testing.T) {
	p := mustParse(t, "vless://uuid@h.example:443?type=xhttp&security=tls")
	if p.Xray == nil || get(p.Xray, "streamSettings", "tlsSettings", "serverName") != "h.example" {
		t.Fatalf("xhttp must go to Xray: %+v", p)
	}
}

func TestVMessBase64(t *testing.T) {
	raw := `{"v":"2","ps":"vm","add":"vm.example.com","port":"443","id":"uuid","aid":"0","scy":"auto","net":"grpc","path":"svc","tls":"tls","sni":"sni.example.com"}`
	p := mustParse(t, "vmess://"+base64.StdEncoding.EncodeToString([]byte(raw)))
	if p.Name != "vm" || p.Outbound["server_port"] != 443 || get(p.Outbound, "transport", "service_name") != "svc" ||
		get(p.Outbound, "tls", "server_name") != "sni.example.com" {
		t.Fatalf("bad vmess %v", p.Outbound)
	}
}

func TestTrojanDefaultsToTLS(t *testing.T) {
	p := mustParse(t, "trojan://pass%2Fword@t.example.com:443#t")
	if p.Outbound["password"] != "pass/word" || get(p.Outbound, "tls", "enabled") != true || get(p.Outbound, "tls", "server_name") != "t.example.com" {
		t.Fatalf("bad trojan %v", p.Outbound)
	}
}

func TestShadowsocksForms(t *testing.T) {
	sip002 := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secret")) + "@ss.example.com:8388#ss1"
	p := mustParse(t, sip002)
	if p.Outbound["method"] != "aes-256-gcm" || p.Outbound["password"] != "secret" || p.Outbound["server_port"] != 8388 {
		t.Fatalf("bad sip002 %v", p.Outbound)
	}
	legacy := "ss://" + base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:p@ss:word@1.1.1.1:443")) + "#legacy"
	p = mustParse(t, legacy)
	if p.Outbound["password"] != "p@ss:word" || p.Outbound["server"] != "1.1.1.1" {
		t.Fatalf("bad legacy %v", p.Outbound)
	}
	// 2022 keys are base64 and may contain '/'.
	p = mustParse(t, "ss://2022-blake3-aes-128-gcm:abc/def+g==@h.example:443")
	if p.Outbound["password"] != "abc/def+g==" {
		t.Fatalf("bad 2022 %v", p.Outbound)
	}
	p = mustParse(t, "ss://"+base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:x"))+"@h.example:80?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com")
	if p.Outbound["plugin"] != "obfs-local" || p.Outbound["plugin_opts"] != "obfs=http;obfs-host=bing.com" {
		t.Fatalf("bad plugin %v", p.Outbound)
	}
}

func TestHysteria2PortHopping(t *testing.T) {
	p := mustParse(t, "hysteria2://secret@hy.example.com:20000-30000/?sni=real.example.com&obfs=salamander&obfs-password=xyz&insecure=1#hy")
	o := p.Outbound
	if o["server_port"] != 20000 || o["password"] != "secret" {
		t.Fatalf("bad hy2 %v", o)
	}
	if ports, _ := o["server_ports"].([]string); len(ports) != 1 || ports[0] != "20000:30000" {
		t.Fatalf("bad hop %v", o["server_ports"])
	}
	if get(o, "obfs", "password") != "xyz" || get(o, "tls", "insecure") != true || get(o, "tls", "server_name") != "real.example.com" {
		t.Fatalf("bad hy2 opts %v", o)
	}
}

func TestTUIC(t *testing.T) {
	p := mustParse(t, "tuic://uuid:pw@tu.example.com:443?congestion_control=bbr&alpn=h3&udp_relay_mode=quic#tu")
	if p.Outbound["password"] != "pw" || p.Outbound["congestion_control"] != "bbr" || p.Outbound["udp_relay_mode"] != "quic" {
		t.Fatalf("bad tuic %v", p.Outbound)
	}
}

func TestWireGuardAndAmnezia(t *testing.T) {
	p := mustParse(t, "wireguard://cHJpdmF0ZS9rZXk=@wg.example.com:51820?publickey=PUB&address=10.0.0.2,fd00::2&reserved=1,2,3&mtu=1280#wg")
	if !p.Endpoint || p.Type != "wireguard" || p.Outbound["private_key"] != "cHJpdmF0ZS9rZXk=" {
		t.Fatalf("bad wg %+v", p)
	}
	addr := p.Outbound["address"].([]string)
	if addr[0] != "10.0.0.2/32" || addr[1] != "fd00::2/128" {
		t.Fatalf("bad address %v", addr)
	}
	peer := p.Outbound["peers"].([]any)[0].(map[string]any)
	if peer["public_key"] != "PUB" || len(peer["reserved"].([]int)) != 3 {
		t.Fatalf("bad peer %v", peer)
	}
	p = mustParse(t, "awg://KEY@1.2.3.4:443?publickey=PUB&address=10.8.0.2/32&jc=4&jmin=40&jmax=70&h1=1234")
	if p.Type != "amneziawg" || get(p.Outbound, "amnezia_wg", "jc") != 4 || get(p.Outbound, "amnezia_wg", "h1") != "1234" {
		t.Fatalf("bad awg %v", p.Outbound)
	}
}

func TestPhobosAndWGConf(t *testing.T) {
	conf := "[Interface]\nPrivateKey = PRIV\nAddress = 10.0.0.2\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = PUB\nAllowedIPs = 0.0.0.0/0\n" +
		"Endpoint = 127.0.0.1:13255\nPersistentKeepalive = 25\n\n[instance]\nsource-lport = 13255\ntarget = 5.6.7.8:443\nkey = sekret\n" +
		"masking = MEDIA\nmedia-ssrc = 0x10\nmax-dummy = none\n"
	p := mustParse(t, "phobos://"+base64.RawURLEncoding.EncodeToString([]byte(conf))+"#My%20WG")
	peer := p.Outbound["peers"].([]any)[0].(map[string]any)
	obfs := p.Outbound["obfs"].(map[string]any)
	if !p.Supported || p.Name != "My WG" || !p.Endpoint || peer["address"] != "5.6.7.8" || peer["port"] != 443 ||
		obfs["type"] != "wg-obfuscator" || obfs["key"] != "sekret" || obfs["masking"] != "media" || obfs["media_ssrc"] != uint32(16) ||
		obfs["max_dummy"] != nil || p.Outbound["mtu"] != 1280 {
		t.Fatalf("%+v", p)
	}
	socks := "[instance]\nmode = socks5\ntarget = [2001:db8::1]:8443\nkey = k\n[socks5]\nlogin = u\npassword = none\n"
	p = mustParse(t, "phobos://"+base64.RawURLEncoding.EncodeToString([]byte(socks)))
	if p.Type != "phobos" || p.Outbound["server"] != "2001:db8::1" || p.Outbound["server_port"] != 8443 || p.Outbound["username"] != "u" ||
		p.Outbound["password"] != nil {
		t.Fatalf("%+v", p)
	}
	if _, err := ParseLink("phobos://" + base64.RawURLEncoding.EncodeToString([]byte("[Interface]\nPrivateKey = x\n"))); err == nil {
		t.Fatal("broken conf accepted")
	}
	list, err := ParseText("[Interface]\r\nPrivateKey = PRIV\r\nAddress = 10.0.0.2/32\r\nJc = 4\r\nH1 = 5\r\n[Peer]\r\nPublicKey = PUB\r\nEndpoint = vpn.example:51820\r\n")
	if err != nil || list[0].Type != "amneziawg" || get(list[0].Outbound, "amnezia_wg", "jc") != 4 {
		t.Fatalf("%+v %v", list, err)
	}
}

func TestHTTPSubscriptionURLIsNotAProxy(t *testing.T) {
	if _, err := ParseLink("https://sub.example.com/api/v1/client/subscribe?token=x"); !errors.Is(err, ErrSubscriptionURL) {
		t.Fatalf("got %v", err)
	}
	if _, err := ParseLink("https://sub.example.com:8443/?path=%2Fx&token=abc"); !errors.Is(err, ErrSubscriptionURL) {
		t.Fatalf("got %v", err)
	}
	p := mustParse(t, "http://user:pw@proxy.example.com:3128")
	if p.Outbound["username"] != "user" || p.Outbound["path"] != nil {
		t.Fatalf("bad http %v", p.Outbound)
	}
	p = mustParse(t, "http://proxy.example.com:3128?path=%2Fproxy")
	if p.Type != "http" || p.Outbound["path"] != "/proxy" || p.Outbound["tls"] != nil {
		t.Fatalf("path: %v", p.Outbound)
	}
	p = mustParse(t, "https://proxy.example.com:443?path=%2Fp&security=tls&tls_fragment=true&tcp_fast_open=true#a")
	if p.Outbound["path"] != "/p" || get(p.Outbound, "tls", "fragment") != true {
		t.Fatalf("exported: %v", p.Outbound)
	}
}

func TestHTTPProxyLinkVersion(t *testing.T) {
	p := mustParse(t, "https://192.0.2.1:4443/?http_version=3&disable_version_fallback=true")
	if p.Outbound["version"] != 3 || p.Outbound["disable_version_fallback"] != true {
		t.Fatalf("%v", p.Outbound)
	}
	if p = mustParse(t, "https://192.0.2.1:4443/?http_version=0&disable_version_fallback=0"); p.Outbound["version"] != nil || p.Outbound["disable_version_fallback"] != nil {
		t.Fatalf("%v", p.Outbound)
	}
	p = mustParse(t, "https://192.0.2.1:4443/?http_version=3&fp=chrome")
	var set proxySet
	if err := set.add(p, tagProxy, ""); err != nil {
		t.Fatal(err)
	}
	if built := set.outbounds[0].(map[string]any); get(built, "tls", "utls") != nil || get(built, "tls", "enabled") != true || get(p.Outbound, "tls", "utls") == nil {
		t.Fatalf("%v", built)
	}
	for link, port := range map[string]int{"https://proxy.example.com#Name": 443, "http://proxy.example.com/#Name": 80, "https://u:p@proxy.example.com": 443} {
		if p := mustParse(t, link); p.Type != "http" || p.Outbound["server_port"] != port {
			t.Errorf("%s: %v", link, p.Outbound)
		}
	}
	for _, page := range []string{"https://example.com", "https://example.com/help#Support", "https://example.com/?token=a#Name"} {
		if _, err := ParseLink(page); !errors.Is(err, ErrSubscriptionURL) {
			t.Errorf("%s: %v", page, err)
		}
	}
	for _, bad := range []string{"http_version=2&http_version=3", "http_version=9", "http_version=", "disable_version_fallback=typo"} {
		if p, err := ParseLink("https://192.0.2.1:4443/?" + bad); err == nil {
			t.Errorf("%s accepted: %v", bad, p.Outbound)
		}
	}
}

func TestMasqueLinkValues(t *testing.T) {
	link := func(query string) string { return "masque://KEY@1.2.3.4?address=172.16.0.2" + query }
	for _, bad := range []string{"&mtu=65536", "&mtu=575", "&mtu=x", "&mtu=", "&http_version=9", "&http_version=", "&http_version=1",
		"&network=h4", "&disable_version_fallback=typo", "&disable_version_fallback=", "&mtu=1280&mtu=1400"} {
		if p, err := ParseLink(link(bad)); err == nil {
			t.Errorf("%s accepted: %v", bad, p.Outbound)
		}
	}
	for query, want := range map[string][3]any{
		"":                                       {nil, nil, nil},
		"&mtu=65535&network=h2":                  {65535, 2, nil},
		"&mtu=576&http_version=3":                {576, 3, true},
		"&http_version=0":                        {nil, nil, nil},
		"&network=h3&disable_version_fallback=0": {nil, 3, nil},
		"&network=h2&disable_version_fallback=true": {nil, 2, true},
	} {
		o := mustParse(t, link(query)).Outbound
		if o["mtu"] != want[0] || o["http_version"] != want[1] || o["disable_version_fallback"] != want[2] {
			t.Errorf("%q: %v", query, o)
		}
	}
}

func TestPsiphonRegionSurvivesTCPOnlyServer(t *testing.T) {
	warp := Profile{Type: "masque", Outbound: map[string]any{"type": "masque", "http_version": 3, "handshake_region": "CH"}}
	for _, only := range []bool{false, true} {
		warp.Outbound["detour_handshake_only"] = only
		if got, err := overTCP(warp, "ssh"); err != nil || got.Outbound["http_version"] != 3 || got.Outbound["handshake_region"] != "CH" {
			t.Fatal(only, got.Outbound, err)
		}
	}
	delete(warp.Outbound, "handshake_region")
	if got, err := overTCP(warp, "ssh"); err != nil || got.Outbound["http_version"] != 3 || got.Outbound["detour_handshake_only"] != true {
		t.Fatal("the region through a server without UDP:", got.Outbound, err)
	}
}

func TestMasqueOpenedThroughServer(t *testing.T) {
	p, err := WarpProfile("masque", WarpIdentity{PrivateKey: "KEY", PeerPublicKey: "PEER", Endpoint: "162.159.198.1", IPv4: "172.16.0.2"})
	if err != nil || p.Outbound["detour_handshake_only"] != nil {
		t.Fatal(p.Outbound, err)
	}
	if p, err = openedThroughServer(p); err != nil || p.Outbound["detour_handshake_only"] != true || p.Outbound["http_version"] != 3 || p.Name != "WARP MASQUE" {
		t.Fatal(p.Outbound, p.Name, err)
	}
	b, _ := json.Marshal(p)
	if again := mustParse(t, ShareLink(string(b))); again.Outbound["detour_handshake_only"] != true || again.Outbound["private_key"] != "KEY" {
		t.Fatal(again.Outbound)
	}
}

func TestNetworkLimitIsTCPOnly(t *testing.T) {
	server := func(network any) Profile {
		return Profile{Type: "vless", Outbound: map[string]any{"type": "vless", "network": network, "transport": map[string]any{"type": "ws"}}}
	}
	for _, only := range []any{"tcp", []any{"tcp"}, []string{"tcp"}} {
		if !carriesTCPOnly(server(only)) {
			t.Errorf("%v carries UDP", only)
		}
	}
	for _, both := range []any{nil, "", "udp", []any{"tcp", "udp"}} {
		if carriesTCPOnly(server(both)) {
			t.Errorf("%v refuses UDP", both)
		}
	}
}

func TestBase64Subscription(t *testing.T) {
	body := strings.Join([]string{
		"trojan://a@h1.example:443#one",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:x")) + "@h2.example:8388#two",
		"garbage line",
	}, "\n")
	profiles, err := ParseText(base64.StdEncoding.EncodeToString([]byte(body)))
	if err != nil || len(profiles) != 2 {
		t.Fatalf("got %d profiles, %v", len(profiles), err)
	}
}

func TestSingBoxJSONImport(t *testing.T) {
	config := `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"vl","server":"x","server_port":1,"uuid":"u"}],
	"endpoints":[{"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],"private_key":"k","peers":[]}]}`
	profiles, err := ParseText(config)
	if err != nil || len(profiles) != 2 || profiles[0].Name != "vl" || !profiles[1].Endpoint {
		t.Fatalf("got %+v, %v", profiles, err)
	}
	if _, ok := profiles[0].Outbound["tag"]; ok {
		t.Fatal("tag must be dropped")
	}
}

func TestParseLinksJSON(t *testing.T) {
	out, err := ParseLinks("trojan://a@h.example:443#x")
	if err != nil {
		t.Fatal(err)
	}
	var profiles []Profile
	if err := json.Unmarshal([]byte(out), &profiles); err != nil || len(profiles) != 1 || profiles[0].Name != "x" {
		t.Fatalf("%s %v", out, err)
	}
}

func TestMoreCoreLinks(t *testing.T) {
	ssr := "ssr://" + base64.RawURLEncoding.EncodeToString([]byte("1.2.3.4:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:"+
		base64.RawURLEncoding.EncodeToString([]byte("pw"))+"/?remarks="+base64.RawURLEncoding.EncodeToString([]byte("SSR one"))+
		"&protoparam="+base64.RawURLEncoding.EncodeToString([]byte("1:abc"))))
	p := mustParse(t, ssr)
	if p.Name != "SSR one" || p.Outbound["protocol"] != "auth_aes128_md5" || p.Outbound["password"] != "pw" || p.Outbound["protocol_param"] != "1:abc" {
		t.Fatalf("ssr %+v", p)
	}
	p = mustParse(t, "shadowtls://secret@st.example.com:443?version=3&sni=www.bing.com#st")
	if p.Outbound["version"] != 3 || p.Outbound["password"] != "secret" || get(p.Outbound, "tls", "server_name") != "www.bing.com" {
		t.Fatalf("shadowtls %v", p.Outbound)
	}
	p = mustParse(t, "juicity://uuid:pw@j.example.com:443?congestion_control=bbr&sni=j.example.com")
	if p.Outbound["uuid"] != "uuid" || p.Outbound["password"] != "pw" {
		t.Fatalf("juicity %v", p.Outbound)
	}
	p = mustParse(t, "snell://psk1@s.example.com:6333?version=4&obfs=http&obfs-host=bing.com&reuse=1")
	if p.Outbound["psk"] != "psk1" || p.Outbound["obfs_mode"] != "http" || p.Outbound["reuse"] != true {
		t.Fatalf("snell %v", p.Outbound)
	}
	p = mustParse(t, "mierus://user:pw@m.example.com?protocol=TCP&port=8964&port=9000-9010&multiplexing=MULTIPLEXING_HIGH")
	if p.Outbound["server_port"] != 8964 || p.Outbound["transport"] != "TCP" || p.Outbound["server_ports"].([]string)[0] != "9000-9010" {
		t.Fatalf("mieru %v", p.Outbound)
	}
	p = mustParse(t, "ssh://root:pw@ssh.example.com:2222?host_key=ssh-ed25519%20AAAA#ssh")
	if p.Outbound["user"] != "root" || p.Outbound["server_port"] != 2222 || p.Outbound["host_key"].([]string)[0] != "ssh-ed25519 AAAA" {
		t.Fatalf("ssh %v", p.Outbound)
	}
	p = mustParse(t, "tt://u:p@tt.example.com:443?congestion_control=bbr&custom_sni=cdn.example.com")
	if p.Outbound["quic"] != true || p.Outbound["custom_sni"] != "cdn.example.com" {
		t.Fatalf("trusttunnel %v", p.Outbound)
	}
}

func TestDNSTunnelLinks(t *testing.T) {
	p := mustParse(t, "dnst://t.example.com/vaydns/socks?pubkey=ABCD&user=u&password=p&record-type=TXT#v")
	if p.Name != "v" || p.Outbound["mode"] != "vaydns" || p.Outbound["public_key"] != "abcd" || p.Outbound["record_type"] != "txt" {
		t.Fatalf("vaydns %v", p.Outbound)
	}
	if get(p.Outbound, "socks", "username") != "u" {
		t.Fatalf("socks backend %v", p.Outbound["socks"])
	}
	if r := p.Outbound["resolvers"].([]any); len(r) != 1 || r[0].(map[string]any)["type"] != "system" {
		t.Fatalf("default resolver %v", r)
	}
	js := `{"transport":{"type":"dnstt","domain":"j.example.com","pubkey":"ab"},"backend":{"type":"custom"},"resolvers":["8.8.8.8:5353","tls://dns.google"]}`
	p = mustParse(t, "dnst://"+base64.StdEncoding.EncodeToString([]byte(js))+"#j")
	r := p.Outbound["resolvers"].([]any)
	if len(r) != 2 || r[0].(map[string]any)["server_port"] != 5353 || r[1].(map[string]any)["server_port"] != 853 {
		t.Fatalf("resolvers %v", r)
	}
	p = mustParse(t, "dnst://m.example.com/masterdns/socks?mkey=k&encryption=5")
	if p.Type != "masterdns" || p.Outbound["encryption_method"] != "aes-256-gcm" || p.Outbound["mode"] != "socks5" {
		t.Fatalf("masterdns %v", p.Outbound)
	}
	p = mustParse(t, "masque://KEY@1.2.3.4?address=172.16.0.2&network=h3")
	if !p.Endpoint || p.Outbound["http_version"] != 3 || p.Outbound["disable_version_fallback"] != true || p.Outbound["address"].([]string)[0] != "172.16.0.2/32" {
		t.Fatalf("masque %v", p.Outbound)
	}
}

func TestWarpProfile(t *testing.T) {
	id := WarpIdentity{IPv4: "172.16.0.2", IPv6: "2606:4700:110:8a36::2", PrivateKey: "YNXtAzepDqRv9H52osJVDQnznT5AL11eVK3Esi4aaV4=",
		PeerPublicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", Endpoint: "engage.cloudflareclient.com:2408", Reserved: "1,2,3"}
	p, err := WarpProfile("wireguard", id)
	if err != nil || p.Name != "WARP" || !p.Endpoint || p.Outbound["mtu"] != 1280 {
		t.Fatalf("wg %v %+v", err, p)
	}
	peer := p.Outbound["peers"].([]any)[0].(map[string]any)
	if peer["public_key"] != id.PeerPublicKey || peer["persistent_keepalive_interval"] != 10 {
		t.Fatalf("peer %v", peer)
	}
	id.Endpoint = "162.159.198.2:443"
	p, err = WarpProfile("masque", id)
	if err != nil || p.Type != "masque" || p.Outbound["server"] != "162.159.198.2" || p.Outbound["http_version"] != 3 {
		t.Fatalf("masque %v %+v", err, p.Outbound)
	}
}

func TestNaiveLinks(t *testing.T) {
	p, err := ParseLink("naive+quic://user:p@ss@n.example:8443?congestion_control=bbr2&uot=1&sni=cdn.example&extra-headers=X-A%3A%201%0AX-B%3A2#My")
	if err != nil || p.Type != "naive" || p.Name != "My" {
		t.Fatal(p, err)
	}
	o := p.Outbound
	if o["password"] != "p@ss" || o["server_port"] != 8443 || o["quic"] != true || o["quic_congestion_control"] != "bbr2" ||
		o["udp_over_tcp"] != true || o["tls"].(map[string]any)["server_name"] != "cdn.example" || o["extra_headers"].(map[string]any)["X-B"] != "2" {
		t.Fatal(o)
	}
	if p, err := ParseLink("naive+https://n.example"); err != nil || p.Outbound["server_port"] != 443 {
		t.Fatal(p, err)
	}
}

func TestS3Bypass(t *testing.T) {
	cfg := `{"remarks":"Мой S3","outbounds":[{"tag":"proxy","protocol":"fedarisha","settings":{"storage":{"type":"s3","bucket":"b","endpoint":"https://storage.example","accessKey":"a","secretKey":"s"},"tuning":{"pollIntervalMs":200}}}]}`
	ps, err := ParseText(cfg)
	if err != nil || len(ps) != 1 || ps[0].Type != "s3bypass" || ps[0].Name != "Мой S3" || ps[0].Xray["protocol"] != "fedarisha" || !ps[0].Supported {
		t.Fatal(ps, err)
	}
	if _, err := ParseText(`{"type":"s3bypass","storage":{"bucket":"b","accessKey":"a","secretKey":"s"}}`); err == nil {
		t.Fatal("no endpoint or region accepted")
	}
	if ps, err := ParseText(`{"type":"s3bypass","storage":{"bucket":"b","region":"eu-west-1","accessKey":"a","secretKey":"s"}}`); err != nil || ps[0].Name != "S3 s3.eu-west-1.amazonaws.com/b" {
		t.Fatal(ps, err)
	}
}

func TestTrustTunnelDeepLink(t *testing.T) {
	tlv := func(tag byte, v string) []byte { return append([]byte{tag, byte(len(v))}, v...) }
	var b []byte
	for _, part := range [][]byte{tlv(0, "\x01"), tlv(1, "sni.example"), tlv(2, "1.2.3.4:8443"), tlv(2, "5.6.7.8:1"),
		tlv(5, "u"), tlv(6, "p"), tlv(9, "\x02"), tlv(0x0A, "\x01"), tlv(0x0C, "Мой TT"), tlv(0x30, "skip")} {
		b = append(b, part...)
	}
	p, err := ParseLink("tt://?" + base64.RawURLEncoding.EncodeToString(b))
	if err != nil || p.Name != "Мой TT" || p.Outbound["server"] != "1.2.3.4" || p.Outbound["server_port"] != 8443 || p.Outbound["quic"] != true ||
		p.Outbound["tls"].(map[string]any)["fragment"] != true || p.Outbound["tls"].(map[string]any)["server_name"] != "sni.example" {
		t.Fatal(p, err)
	}
	if _, err := ParseLink("tt://?" + base64.RawURLEncoding.EncodeToString(tlv(0, "\x05"))); err == nil {
		t.Fatal("future version accepted")
	}
}

func TestMasterDNSLinks(t *testing.T) {
	toml := "# client\n[main]\nDOMAINS = [\"T.Example.com.\", \"b.example.com\"]\nDATA_ENCRYPTION_METHOD = 2\nENCRYPTION_KEY = 'k\\ey'\nPROTOCOL_TYPE = \"TCP\"\nMAX_UPLOAD_MTU = 1_200\nMTU_TEST_TIMEOUT = 2.5\nLISTEN_PORT = 1080\n"
	p, err := ParseLink("masterdns://v1/" + base64.RawURLEncoding.EncodeToString([]byte(toml)) + "#My%20DNS")
	if err != nil || p.Name != "My DNS" || p.Outbound["encryption_method"] != "chacha20" || p.Outbound["encryption_key"] != `k\ey` ||
		p.Outbound["mode"] != "tcp" || p.Outbound["domain"].([]string)[0] != "t.example.com" ||
		p.Outbound["mtu"].(map[string]any)["max_upload"] != 1200 || p.Outbound["mtu"].(map[string]any)["test_timeout"] != "2.5s" {
		t.Fatal(p, err)
	}
	p, err = ParseLink("masterdns://v1?domains=a.example.com;b.example.com&key=xx&enc=5&resolvers=1.1.1.1,8.8.8.8&bal=4&dup=2#Y")
	if err != nil || p.Outbound["encryption_method"] != "aes-256-gcm" || len(p.Outbound["resolvers"].([]string)) != 2 ||
		p.Outbound["balancing_strategy"] != "lowest_latency" || p.Outbound["packet_duplication"] != 2 {
		t.Fatal(p, err)
	}
	js := `{"schema":"masterdns.profile","version":1,"profile":{"name":"HN","server":{"domain":"z.example.com","encryptionMethod":3,"encryptionKey":"q"}}}`
	p, err = ParseLink("masterdns://" + base64.StdEncoding.EncodeToString([]byte(js)))
	if err != nil || p.Name != "HN" || p.Outbound["encryption_method"] != "aes-128-gcm" {
		t.Fatal(p, err)
	}
	if _, err := ParseLink("masterdns://v1/" + base64.RawURLEncoding.EncodeToString([]byte("DOMAINS = [1, \n"))); err == nil {
		t.Fatal("broken toml accepted")
	}
}

func TestResolverRanges(t *testing.T) {
	rs, err := dnsttResolvers([]string{"10.0.0.0/30:5353", "system", "[2001:db8::/126]:53"})
	if err != nil || len(rs) != 6 || rs[0].(map[string]any)["server"] != "10.0.0.1" || rs[1].(map[string]any)["server_port"] != 5353 ||
		rs[3].(map[string]any)["server"] != "2001:db8::1" {
		t.Fatal(rs, err)
	}
	if _, err := dnsttResolvers([]string{"10.0.0.0/23"}); err == nil {
		t.Fatal("512-host range accepted for DNSTT")
	}
	m, err := masterDNSResolverList([]string{"10.1.0.0/16:53", "1.1.1.1:53", "[2001:db8::/112]"})
	if err != nil || m[0] != "10.1.0.0/16:53" || m[2] != "2001:db8::/112" {
		t.Fatal(m, err)
	}
	if _, err := masterDNSResolverList([]string{"10.0.0.0/15"}); err == nil {
		t.Fatal("too large MasterDNS range accepted")
	}
}

func TestOlcRTCTokenJSON(t *testing.T) {
	key := strings.Repeat("ab", 32)
	if _, err := ParseLink("olcrtc://max?dc@room1#" + key); err == nil {
		t.Fatal("MAX link without a token accepted")
	}
	ps, err := ParseText(`{"type":"olcrtc","name":"M","provider":"max","transport":"datachannel","room":"room1","key":"` + key + `","token":"t0k"}`)
	if err != nil || len(ps) != 1 || ps[0].Type != "olcrtc" || ps[0].Carrier["token"] != "t0k" || !ps[0].TCPOnly || ps[0].Name != "M" {
		t.Fatal(ps, err)
	}
	ps, err = ParseText(`{"type":"olcrtc","provider":"wbstream","transport":"dc","room":"r","key":"` + key + `","token":"x"}`)
	if err != nil || ps[0].TCPOnly {
		t.Fatal(ps, err)
	}
}

func TestFullConfig(t *testing.T) {
	cfg := `{"log":{"output":"/tmp/x"},"inbounds":[{"type":"mixed","listen":"0.0.0.0","listen_port":1080},{"type":"tun","interface_name":"utun9"}],
		"outbounds":[{"type":"direct","tag":"d"}],"route":{"final":"d"},"services":[{"type":"ssm-api"}],"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"},"cache_file":{"enabled":true,"path":"/etc/x"}}}`
	js, err := ProfileFromEditor("Мой", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var p Profile
	_ = json.Unmarshal([]byte(js), &p)
	run, err := BuildConfig(p, DefaultSettings())
	if err != nil || p.Type != "fullconfig" {
		t.Fatal(p, err)
	}
	c := run.Core
	if in := c["inbounds"].([]any); len(in) != 1 || in[0].(map[string]any)["interface_name"] != nil {
		t.Fatal(in)
	}
	if c["log"].(map[string]any)["output"] != nil || c["experimental"].(map[string]any)["clash_api"] != nil ||
		c["experimental"].(map[string]any)["cache_file"].(map[string]any)["path"] != "cache.db" ||
		c["services"].([]any)[0].(map[string]any)["type"] != "oom-killer" || c["route"].(map[string]any)["auto_detect_interface"] != true {
		t.Fatal(c)
	}
	if _, err := NewGroup("chain", "", []Profile{p, p}); err == nil {
		t.Fatal("full config accepted in a chain")
	}
}
