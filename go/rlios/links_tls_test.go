package rlios

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const testUUID = "11111111-2222-3333-4444-555555555555"

func outboundText(t *testing.T, link string) string {
	t.Helper()
	p, err := ParseLink(link)
	if err != nil {
		t.Fatalf("%s: %v", link, err)
	}
	b, _ := json.Marshal(p.Outbound)
	return string(b)
}

// Values the core refuses are dropped, and the keys RawlineMobile reads are read.
func TestLinkKeysAsOnAndroid(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	for _, c := range []struct {
		link       string
		want, deny []string
	}{
		{"vless://" + testUUID + "@h.example:443?security=tls&fp=none&flow=none&packetEncoding=none",
			[]string{`"packet_encoding":""`}, []string{"utls", "flow"}},
		{"vless://" + testUUID + "@h.example:443?security=TLS&fp=Firefox&flow=xtls-rprx-vision",
			[]string{`"fingerprint":"firefox"`, `"flow":"xtls-rprx-vision"`}, nil},
		{"vless://" + testUUID + "@h.example:443?security=tls&type=ws&flow=xtls-rprx-vision&ed=2048",
			[]string{`"max_early_data":2048`}, []string{"flow"}},
		{"trojan://p@h.example:443?security=tls&pcs=" + pin + "&cs=TLS_AES_128_GCM_SHA256:NOPE",
			[]string{`"certificate_sha256":["q6ur`, `"cipher_suites":["TLS_AES_128_GCM_SHA256"]`}, []string{"NOPE"}},
		{"vless://" + testUUID + "@h.example:443?security=tls&ech=q.example%2Bhttps%3A%2F%2F1.1.1.1%2Fdns-query",
			[]string{`"query_server_name":"q.example"`}, nil},
		{"vless://" + testUUID + "@h.example:443?sni=a.example", []string{`"server_name":"a.example"`}, nil},
		{"vless://" + testUUID + "@h.example:80?type=tcp&headerType=http&path=/a,/b", []string{`"path":"/a"`, `"method":"GET"`}, []string{"/b"}},
		{"hy2://a:b@h.example:443,2000-3000?obfs=none&obfs-password=x&hop_interval=20&upmbps=55Mbps&fp=chrome",
			[]string{`"server_ports":["443:443","2000:3000"]`, `"hop_interval":"20s"`, `"up_mbps":55`, `"password":"a:b"`, `"server_port":443`}, []string{"obfs", "utls"}},
		{"hy2://p@h.example:443?obfs-password=x&mport=5000", []string{`"type":"salamander"`, `"server_ports":["5000:5000"]`}, nil},
		{"tuic://" + testUUID + ":p@h.example:443?congestion_control=BBR&udp_over_stream=true&udp_relay_mode=quic",
			[]string{`"congestion_control":"bbr"`, `"udp_over_stream":true`}, []string{"udp_relay_mode"}},
		{"trojan://p/a@ss@h.example:443?security=tls", []string{`"password":"p/a@ss"`, `"server":"h.example"`}, nil},
		{"trojan://p@h.example:443/a@b?security=tls", []string{`"password":"p"`, `"server":"h.example"`}, nil},
		{"ss://AES-256-GCM:p%23w@h.example:8388", []string{`"method":"aes-256-gcm"`, `"password":"p#w"`}, nil},
	} {
		got := outboundText(t, c.link)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s\n  lacks %s: %s", c.link, w, got)
			}
		}
		for _, d := range c.deny {
			if strings.Contains(got, d) {
				t.Errorf("%s\n  has %s: %s", c.link, d, got)
			}
		}
	}
	for _, bad := range []string{
		"vless://" + testUUID + "@h.example:443?security=reality&sni=a.example",
		"trojan://p@h.example:443?type=nope",
		"vless://" + testUUID + "@h.example:443?type=kcp&headerType=nope",
		"vless://@h.example:443?security=tls",
	} {
		if p, err := ParseLink(bad); err == nil {
			t.Errorf("%s parsed: %v", bad, p.Outbound)
		}
	}
}

func TestKCPSeedGoesToFinalmask(t *testing.T) {
	p, err := ParseLink("vless://" + testUUID + "@h.example:443?type=kcp&headerType=wechat-video&seed=abc&mtu=1300")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p.Xray)
	for _, w := range []string{`"udp":[{"settings":{"value":"abc"},"type":"mkcp-legacy"},{"settings":{"header":"wechat"},"type":"mkcp-legacy"}]`, `"mtu":1300`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("no %s in %s", w, b)
		}
	}
}

func TestClashKeys(t *testing.T) {
	for _, c := range []struct{ yaml, want string }{
		{"{name: a, type: hysteria2, server: h.example, ports: '443,2000-3000', password: p, up: '50 Mbps', hop-interval: 15}",
			`"server_ports":["443:443","2000:3000"]`},
		{"{name: a, type: hysteria2, server: h.example, port: 443, password: p, up: '50 Mbps'}", `"up_mbps":50`},
		{"{name: a, type: tuic, server: h.example, port: 443, uuid: " + testUUID + ", password: p, reduce-rtt: true, disable-sni: true}", `"disable_sni":true`},
		{"{name: a, type: vmess, server: h.example, port: 443, uuid: " + testUUID + ", tls: true, skip-cert-verify: true}", `"insecure":true`},
		{"{name: a, type: hysteria, server: h.example, port: 443, auth-str: p, up: 10, down: 20}", `"auth_str":"p"`},
	} {
		profiles, err := ParseText("proxies:\n  - " + c.yaml + "\n")
		if err != nil || len(profiles) != 1 {
			t.Errorf("%s: %v", c.yaml, err)
			continue
		}
		if b, _ := json.Marshal(profiles[0].Outbound); !strings.Contains(string(b), c.want) {
			t.Errorf("%s\n  lacks %s: %s", c.yaml, c.want, b)
		}
	}
}

func TestRoutePortGroup(t *testing.T) {
	cfg := `{"route":{"final":"proxy","rules":[{"port":[80],"port_range":["1000:2000"],"outbound":"direct"}]}}`
	for port, want := range map[int]string{80: "direct", 1500: "direct", 443: "proxy"} {
		out, err := RouteTest(cfg, "1.2.3.4", port, "tcp", "")
		if err != nil || !strings.Contains(out, fmt.Sprintf(`"outbound":%q`, want)) {
			t.Errorf("port %d: %s %v", port, out, err)
		}
	}
}

func TestXrayFlowECHAndBareSNI(t *testing.T) {
	v := "vless://" + testUUID + "@h.example:443?"
	for _, c := range []struct{ query, want, not string }{
		{"type=xhttp&security=tls&flow=xtls-rprx-vision", `"network":"xhttp"`, `"flow"`},
		{"type=grpc&security=reality&pbk=" + strings.Repeat("A", 43) + "&flow=xtls-rprx-vision", `"network":"grpc"`, `"flow"`},
		{"type=tcp&security=reality&pbk=" + strings.Repeat("A", 43) + "&flow=xtls-rprx-vision", `"flow":"xtls-rprx-vision"`, "rawSettings"},
		{"type=xhttp&security=tls&encryption=mlkem768x25519plus.native.0rtt.abc&flow=xtls-rprx-vision", `"flow":"xtls-rprx-vision"`, `"none"`},
		{"type=tcp&headerType=http&sni=a.example", `"serverName":"a.example"`, `"flow"`},
		{"type=xhttp&security=tls&ech=1", `"echConfigList":"https://1.1.1.1/dns-query"`, `"true"`},
		{"type=xhttp&security=tls&ech=ech.example", `"echConfigList":"ech.example+https://1.1.1.1/dns-query"`, `"flow"`},
		{"type=xhttp&security=tls&ech=-_8", `"echConfigList":"+/8="`, `"flow"`},
		{"type=xhttp&security=tls&ech=!!", `"tlsSettings"`, "echConfigList"},
	} {
		p, err := ParseLink(v + c.query)
		if err != nil || p.Xray == nil {
			t.Errorf("%s: %v (Xray %v)", c.query, err, p.Xray != nil)
			continue
		}
		b, _ := json.Marshal(p.Xray)
		if s := string(b); !strings.Contains(s, c.want) || strings.Contains(s, c.not) {
			t.Errorf("%s: want %s, not %s: %s", c.query, c.want, c.not, s)
		}
	}
}

func TestUserinfoEnd(t *testing.T) {
	for link, want := range map[string][2]string{
		"trojan://p@h.example/a@b?security=tls":      {"p", "h.example"},
		"trojan://p@h.example:443/a@b.example":       {"p", "h.example"},
		"trojan://p@ss/w.ord@h.example:443":          {"p@ss/w.ord", "h.example"},
		"trojan://p@s.s/word@h.example?security=tls": {"p@s.s/word", "h.example"},
		"trojan://plain@h.example:443?path=%2Fx%40y": {"plain", "h.example"},
	} {
		p, err := ParseLink(link)
		if err != nil || p.Outbound["password"] != want[0] || p.Outbound["server"] != want[1] {
			t.Errorf("%s: %v %v %v", link, err, p.Outbound["password"], p.Outbound["server"])
		}
	}
}

func TestClashVMessTLSKeys(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	profiles, err := ParseText("proxies:\n  - {name: a, type: vmess, server: h.example, port: 443, uuid: " + testUUID +
		", tls: true, disable-sni: true, fingerprint: " + pin + ", packet-encoding: xudp, ech-opts: {enable: true, config: '-_8'}}\n")
	if err != nil || len(profiles) != 1 {
		t.Fatal(err)
	}
	b, _ := json.Marshal(profiles[0].Outbound)
	for _, w := range []string{`"certificate_sha256"`, `"disable_sni":true`, `"packet_encoding":"xudp"`, `"+/8="`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("no %s in %s", w, b)
		}
	}
}

func TestRoutePortNumberAndBadRange(t *testing.T) {
	for rule, want := range map[string]string{`"port":443`: "direct", `"port":80`: "proxy", `"port_range":"bad"`: "proxy",
		`"port_range":":500"`: "direct", `"port_range":"500:"`: "proxy"} {
		out, err := RouteTest(`{"route":{"final":"proxy","rules":[{`+rule+`,"outbound":"direct"}]}}`, "1.2.3.4", 443, "tcp", "")
		if err != nil || !strings.Contains(out, fmt.Sprintf(`"outbound":%q`, want)) {
			t.Errorf("%s: %s %v", rule, out, err)
		}
	}
}
