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
	{"remarks":"Auto","outbounds":[` + server("p1", "b.example", "") + "," + server("p2", "c.example", `,"sockopt":{"dialerProxy":"hop"}`) + "," + server("hop", "d.example", "") + `],"routing":{"balancers":[{"tag":"b","selector":["p"]}]}},
	{"remarks":"empty","outbounds":[{"protocol":"freedom"}]}]`
	profiles, err := parseJSON(text)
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
