package rlios

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func vmessNode(more map[string]any) string {
	node := map[string]any{"v": "2", "ps": "N", "add": "cdn.example.org", "port": "443", "id": testUUID, "aid": "0", "scy": "auto"}
	for k, v := range more {
		node[k] = v
	}
	b, _ := json.Marshal(node)
	return "vmess://" + base64.StdEncoding.EncodeToString(b)
}

// What sing-box has no transport for goes to Xray, whatever the protocol and the format it came in.
func TestTransportsOnlyXrayHas(t *testing.T) {
	clash := func(typ, secret string) string {
		return "proxies:\n  - {name: 'N', type: " + typ + ", server: h.example.org, port: 443, " + secret + ", cipher: auto, tls: true, network: xhttp, xhttp-opts: {path: /a, x-padding-bytes: 100-200}}\n"
	}
	fork := func(typ string) string {
		return `{"outbounds":[{"type":"` + typ + `","tag":"N","server":"h.example.org","server_port":443,"uuid":"` + testUUID +
			`","tls":{"enabled":true,"server_name":"s.example.org"},"transport":{"type":"xhttp","path":"/a","x_padding_bytes":"100-200"}}]}`
	}
	for _, c := range []struct{ text, protocol, network string }{
		{vmessNode(map[string]any{"net": "xhttp", "tls": "tls"}), "vmess", "xhttp"},
		{vmessNode(map[string]any{"net": "splithttp"}), "vmess", "xhttp"},
		{vmessNode(map[string]any{"net": "kcp", "type": "none", "path": "seed"}), "vmess", "kcp"},
		{"vmess://" + testUUID + "@h.example.org:443?type=xhttp&security=tls&path=%2Fa#N", "vmess", "xhttp"},
		{"trojan://p%40ss%3Aword@h.example.org:443?type=xhttp&path=%2Fa#N", "trojan", "xhttp"},
		{"ss://YWVzLTI1Ni1nY206cGFzcw@h.example.org:443?type=ws&security=tls&path=%2Fa#N", "shadowsocks", "ws"},
		{clash("vmess", "uuid: "+testUUID), "vmess", "xhttp"},
		{clash("trojan", "password: pw"), "trojan", "xhttp"},
		{fork("vmess"), "vmess", "xhttp"},
		{fork("vless"), "vless", "xhttp"},
	} {
		profiles, err := ParseText(c.text)
		if err != nil || len(profiles) != 1 {
			t.Fatalf("%s: %d profiles, %v", c.text, len(profiles), err)
		}
		p := profiles[0]
		stream, _ := p.Xray["streamSettings"].(map[string]any)
		if p.Name != "N" || p.Type != c.protocol || p.Xray["protocol"] != c.protocol || stream["network"] != c.network {
			t.Errorf("%s: %+v", c.text, p)
		}
	}
	profiles, err := ParseText(vmessNode(map[string]any{"net": "xhttp", "type": "packet-up", "host": "h.example.org", "path": "/a b", "tls": "tls", "fp": "chrome"}))
	if err != nil {
		t.Fatal(err)
	}
	settings := profiles[0].Xray["settings"].(map[string]any)
	stream := profiles[0].Xray["streamSettings"].(map[string]any)
	xhttp, tls := stream["xhttpSettings"].(map[string]any), stream["tlsSettings"].(map[string]any)
	if settings["address"] != "cdn.example.org" || settings["id"] != testUUID || xhttp["path"] != "/a b" || xhttp["mode"] != "packet-up" ||
		xhttp["host"] != "h.example.org" || tls["serverName"] != "h.example.org" {
		t.Errorf("%v", profiles[0].Xray)
	}
}

func TestWhatSingBoxCarriesStaysThere(t *testing.T) {
	for _, text := range []string{vmessNode(map[string]any{"net": "ws", "tls": "tls"}), vmessNode(map[string]any{"net": "h2", "tls": "tls"}),
		vmessNode(map[string]any{"net": "tcp"}), "ss://YWVzLTI1Ni1nY206cGFzcw@h.example.org:443#N", "trojan://p@h.example.org:443#N"} {
		profiles, err := ParseText(text)
		if err != nil || len(profiles) != 1 || profiles[0].Xray != nil {
			t.Errorf("%s: %+v, %v", text, profiles, err)
		}
	}
}
