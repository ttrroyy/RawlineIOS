package rlios

import (
	"encoding/json"
	"strings"
	"testing"
)

const hopVLESS = `"protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]}`

// A server reached through another one is a chain, or does not start: never dialled on its own.
func TestFirstHopIsNeverDropped(t *testing.T) {
	xray := func(more string) string {
		return `{"outbounds":[{"tag":"exit",` + hopVLESS + `,"proxySettings":{"tag":"front"}},` + more + `]}`
	}
	sing := func(more string) string {
		return `{"outbounds":[{"type":"trojan","tag":"exit","server":"a.example","server_port":443,"password":"p","detour":"front"}` + more + `]}`
	}
	clash := func(more string) string {
		return "proxies:\n  - {name: exit, type: trojan, server: a.example, port: 443, password: p, dialer-proxy: front}\n" + more
	}
	for name, c := range map[string]struct {
		text, want string // the members in order, "" for a server that must not start
		plain      bool
	}{
		"xray server":       {xray(`{"tag":"front",` + hopVLESS + `}`), "front>exit", false},
		"xray freedom":      {xray(`{"tag":"front","protocol":"freedom"}`), "", true},
		"xray past freedom": {xray(`{"tag":"front","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"b"}}},{"tag":"b",` + hopVLESS + `}`), "b>exit", false},
		"xray other":        {xray(`{"tag":"front","protocol":"loopback"}`), "", false},
		"xray missing":      {xray(`{"tag":"x","protocol":"freedom"}`), "", false},
		"sing-box server":   {sing(`,{"type":"shadowtls","tag":"front","server":"b.example","server_port":443,"version":3,"password":"p"}`), "front>exit", false},
		"sing-box direct":   {sing(`,{"type":"direct","tag":"front"}`), "", true},
		"sing-box selector": {sing(`,{"type":"selector","tag":"front","outbounds":["x"]}`), "", false},
		"sing-box missing":  {sing(``), "", false},
		"sing-box object": {strings.Replace(sing(`,{"type":"http","tag":"front","server":"b.example","server_port":80}`),
			`"detour":"front"`, `"detour":{"tag":"front"}`, 1), "front>exit", false},
		"sing-box object with more": {strings.Replace(sing(`,{"type":"http","tag":"front","server":"b.example","server_port":80}`),
			`"detour":"front"`, `"detour":{"tag":"front","peer":"a"}`, 1), "", false},
		"sing-box other case": {strings.Replace(sing(`,{"type":"http","tag":"front","server":"b.example","server_port":80}`),
			`"detour"`, `"Detour"`, 1), "front>exit", false},
		"clash server": {clash("  - {name: front, type: trojan, server: b.example, port: 443, password: p}\n"), "front>exit", false},
		"clash group":  {clash("proxy-groups:\n  - {name: front, type: select, proxies: [exit]}\n"), "", false},
	} {
		var list []Profile
		var err error
		if strings.HasPrefix(name, "clash") {
			list, err = parseClash(c.text)
		} else {
			list, err = parseJSON(c.text)
		}
		if err != nil || len(list) == 0 {
			t.Fatal(name, err)
		}
		p := list[0]
		var hops []string
		for _, m := range p.Members {
			hops = append(hops, m.Name)
		}
		if p.Name != "exit" || strings.Join(hops, ">") != c.want || p.Supported != (c.plain || c.want != "") {
			t.Fatal(name, p.Name, hops, p.Supported, p.Note)
		}
		if _, err := BuildConfig(p, DefaultSettings()); (err == nil) != p.Supported {
			t.Fatal(name, err)
		}
	}
}

func TestFlatXrayKeepsItsDialer(t *testing.T) {
	var out map[string]any
	_ = json.Unmarshal([]byte(`{`+hopVLESS+`,"proxySettings":{"tag":"front"}}`), &out)
	flat := flatXray(out)
	if xrayDialer(flat) != "front" || flat["proxySettings"] != nil || out["proxySettings"] == nil || flat["settings"].(map[string]any)["address"] != "a.example" {
		t.Fatal(flat)
	}
	two := map[string]any{"settings": map[string]any{"servers": []any{map[string]any{}, map[string]any{}}}}
	if flatXray(two)["settings"].(map[string]any)["servers"] == nil {
		t.Fatal("two servers became one")
	}
}
