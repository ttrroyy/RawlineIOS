package rlios

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestXrayConfigList(t *testing.T) {
	server := func(tag, host, extra string) string {
		return `{"tag":"` + tag + `","protocol":"vless","settings":{"vnext":[{"address":"` + host + `","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]},"streamSettings":{"network":"tcp"` + extra + `}}`
	}
	text := `[{"remarks":"NL","outbounds":[` + server("proxy", "a.example", `,"sockopt":{"dialerProxy":"fragment"}`) + `,{"tag":"fragment","protocol":"freedom"}]},
	{"remarks":"Auto","outbounds":[` + server("p1", "b.example", "") + "," + server("p2", "c.example", `,"sockopt":{"dialerProxy":"hop"}`) + "," + server("hop", "d.example", "") + `],"routing":{"balancers":[{"tag":"b","selector":["p"]}],"rules":[{"type":"field","network":"tcp,udp","balancerTag":"b"}]}},
	{"remarks":"empty","outbounds":[{"protocol":"freedom"}]}]`
	profiles, err := parseJSON(text)
	if err != nil || len(profiles) != 2 {
		t.Fatal(err, len(profiles))
	}
	if profiles[1].Type != "urltest" || profiles[1].Name != "Auto" || len(profiles[1].Members) != 2 || profiles[1].Members[1].Type != "chain" {
		t.Fatalf("%+v", profiles[1])
	}
	run, err := BuildConfig(profiles[1], DefaultSettings())
	if core, _ := json.Marshal(run.Core); err != nil || !strings.Contains(string(core), `"type":"urltest"`) || !strings.Contains(fmt.Sprint(run.Xray), "dialerProxy:proxy-1-hop0") {
		t.Fatal(err, run)
	}
	SetSplitBalancers(true)
	defer SetSplitBalancers(false)
	profiles, err = parseJSON(text)
	if err != nil || len(profiles) != 3 {
		t.Fatal(err, len(profiles))
	}
	names := []string{profiles[0].Name, profiles[1].Name, profiles[2].Name}
	if strings.Join(names, "|") != "NL|Auto · p1|Auto · p2" {
		t.Fatal(names)
	}
	raw, _ := json.Marshal(profiles[0])
	if strings.Contains(string(raw), "dialerProxy") || profiles[2].Type != "chain" || len(profiles[2].Members) != 2 || profiles[2].Members[0].Name != "hop" {
		t.Fatal(string(raw), profiles[2])
	}
	for _, p := range profiles {
		if run, err := BuildConfig(p, DefaultSettings()); err != nil || run.Xray == nil || p.Type == "chain" && !strings.Contains(fmt.Sprint(run.Xray), "dialerProxy:proxy-hop0") {
			t.Fatal(p.Name, err)
		}
	}
	out, err := ParseLinks(text)
	if err != nil || strings.Count(out, `"supported":true`) < 3 {
		t.Fatal(err, out)
	}
}

func TestXrayMainBalancerSkipsLoopbackInbound(t *testing.T) {
	server := func(tag, host, extra string) string {
		return `{"tag":"` + tag + `","protocol":"vless","settings":{"vnext":[{"address":"` + host + `","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]},"streamSettings":{"network":"tcp"` + extra + `}}`
	}
	text := `{"remarks":"Latvia","outbounds":[` +
		server("proxy", "lv1.example", `,"sockopt":{"dialerProxy":"to-best"}`) + `,` +
		server("proxy-2", "lv2.example", "") + `,` +
		server("proxy-3", "lv3.example", "") + `,` +
		server("best", "de1.example", "") + `,` +
		server("best-2", "de2.example", "") + `,` +
		`{"tag":"to-best","protocol":"loopback","settings":{"inboundTag":"via-best"}}` +
		`],"routing":{"balancers":[{"tag":"group","selector":["proxy"]},{"tag":"best","selector":["best"]}],"rules":[` +
		`{"type":"field","inboundTag":["via-best"],"balancerTag":"best"},` +
		`{"type":"field","network":"tcp,udp","balancerTag":"group"}` +
		`]}}`
	profiles, err := parseJSON(text)
	if err != nil || len(profiles) != 1 {
		t.Fatalf("got %v, %+v", err, profiles)
	}
	if profiles[0].Type != "urltest" || profiles[0].Name != "Latvia" || len(profiles[0].Members) != 2 {
		t.Fatalf("expected 2 Latvia members, got %+v", profiles[0])
	}
	if profiles[0].Members[0].Name != "proxy-2" || profiles[0].Members[1].Name != "proxy-3" {
		t.Fatalf("unexpected members: %+v", profiles[0].Members)
	}
}

func TestXrayFallbackLoopbackChain(t *testing.T) {
	server := func(tag, host string) string {
		return `{"tag":"` + tag + `","protocol":"vless","settings":{"vnext":[{"address":"` + host + `","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]},"streamSettings":{"network":"tcp"}}`
	}
	text := `{"remarks":"Finland","outbounds":[` +
		server("c-main", "fi1.example") + `,` +
		server("c-main-2", "fi2.example") + `,` +
		server("c-mp", "fi3.example") + `,` +
		`{"tag":"to-mp","protocol":"loopback","settings":{"inboundTag":"lb-mp"}}` +
		`],"routing":{"balancers":[` +
		`{"tag":"b-main","selector":["c-main"],"fallbackTag":"to-mp"},` +
		`{"tag":"b-mp","selector":["c-mp"],"fallbackTag":"c-main"}` +
		`],"rules":[` +
		`{"type":"field","inboundTag":["lb-mp"],"balancerTag":"b-mp"},` +
		`{"type":"field","network":"tcp,udp","balancerTag":"b-main"}` +
		`]}}`
	profiles, err := parseJSON(text)
	if err != nil || len(profiles) != 1 {
		t.Fatalf("got %v, %+v", err, profiles)
	}
	if profiles[0].Type != "urltest" || profiles[0].Name != "Finland" || len(profiles[0].Members) != 3 {
		t.Fatalf("expected 3 Finland members across fallback tiers, got %+v", profiles[0])
	}
}

// Xray reads the multiplexer from the protocol's own settings and ignores the outbound's "mux".
func TestXrayMuxMoves(t *testing.T) {
	out := func(mux any) map[string]any {
		return map[string]any{"protocol": "vless", "settings": map[string]any{"address": "a", "port": 1}, "mux": mux}
	}
	got := flatXray(out(map[string]any{"enabled": true, "xudpConcurrency": float64(16), "maxConnections": float64(2), "xudpProxyUDP443": "allow"}))
	want := map[string]any{"maxInnerConns": 8, "xudpMaxInnerConns": 16, "maxConnections": 2, "xudpProxyUDP443": "allow"}
	if have := got["settings"].(map[string]any)["multiplex"]; !sameSettings(have, want) || got["mux"] != nil {
		t.Fatalf("%v", got)
	}
	for _, c := range []struct{ tcp, udp, wantTCP, wantUDP int }{{8, -1, 8, 1}, {0, -1, 8, 1}, {8, 0, 8, 0}, {-1, 16, 0, 16}} {
		got = flatXray(out(map[string]any{"enabled": true, "concurrency": float64(c.tcp), "xudpConcurrency": float64(c.udp)}))
		want := map[string]any{"maxInnerConns": c.wantTCP, "xudpMaxInnerConns": c.wantUDP}
		if have := got["settings"].(map[string]any)["multiplex"]; !sameSettings(have, want) {
			t.Fatalf("%+v: %v", c, have)
		}
	}
	got = flatXray(out(map[string]any{"enabled": true, "concurrency": float64(-1), "xudpConcurrency": float64(-1)}))
	if got["settings"].(map[string]any)["multiplex"] != nil {
		t.Fatalf("both off: %v", got)
	}
	got = flatXray(out(map[string]any{"enabled": false, "concurrency": float64(8)}))
	if got["mux"] != nil || got["settings"].(map[string]any)["multiplex"] != nil {
		t.Fatalf("%v", got)
	}
	if got = flatXray(map[string]any{"protocol": "vless", "mux": map[string]any{"enabled": true}}); got["settings"].(map[string]any)["multiplex"] == nil {
		t.Fatal("an outbound without settings")
	}
	// A multiplex written before Xray 26.12.22 gets the new names, a new one stays as it is.
	for _, own := range []map[string]any{{"concurrency": 4, "xudpConcurrency": 2}, {"maxInnerConns": 4, "xudpMaxInnerConns": 2}} {
		got = flatXray(map[string]any{"protocol": "vless", "settings": map[string]any{"address": "a", "port": 1, "multiplex": own}})
		if have := got["settings"].(map[string]any)["multiplex"]; !sameSettings(have, map[string]any{"maxInnerConns": 4, "xudpMaxInnerConns": 2}) {
			t.Fatalf("%v: %v", own, have)
		}
	}
}
