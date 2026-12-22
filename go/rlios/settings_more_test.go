package rlios

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func buildText(t *testing.T, change func(*Settings)) string {
	t.Helper()
	p, err := ParseLink("trojan://pw@example.com:443?sni=example.com#main")
	if err != nil {
		t.Fatal(err)
	}
	s := DefaultSettings()
	change(&s)
	run, err := BuildConfig(p, s)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(run.Core)
	return string(b)
}

func wantAll(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("no %s in %s", p, text)
		}
	}
}

func TestDNSSettings(t *testing.T) {
	plain := buildText(t, func(*Settings) {})
	wantAll(t, plain, `"final":"dns-remote"`, `"tag":"dns-bootstrap","type":"local"`)
	for _, not := range []string{"fakeip", "optimistic", "cache_file", "predefined", "ntp"} {
		if strings.Contains(plain, not) {
			t.Errorf("%s without its setting", not)
		}
	}
	text := buildText(t, func(s *Settings) {
		s.DNS = DNSSettings{RemoteNoIPv6: true, Local: "77.88.8.8", FakeIP: true, Hosts: []string{"10.0.0.5 nas.lan # home", ""},
			Rules:      []DNSRule{{Sites: []string{"example.org", "full:a.b", "geosite:youtube"}, Server: "tls://dns.google", Direct: true}, {Disabled: true, Server: "bad://"}},
			Optimistic: true, OptimisticTimeout: "60", Capacity: 1, Timeout: "5s"}
	})
	wantAll(t, text, `"answer":["*. IN A 10.0.0.5"]`, `"domain":["nas.lan"],"query_type":["AAAA"],"rcode":"NXDOMAIN"`,
		`"domain_resolver":"dns-bootstrap","server":"dns.google","tag":"dns-user-1","type":"tls"`,
		`{"rule_set":["geosite-youtube"],"server":"dns-user-1"}`, `{"domain":["a.b"],"domain_suffix":["example.org"],"server":"dns-user-1"}`,
		`"store_fakeip":true`, `"optimistic":{"enabled":true,"timeout":"60s"}`, `"cache_capacity":1024`, `"timeout":"5s"`,
		`MetaCubeX/meta-rules-dat/sing/geo/geosite/youtube.srs`, `"server":"77.88.8.8","tag":"dns-bootstrap","type":"udp"`)
	p, _ := ParseLink("trojan://pw@example.com:443#x")
	for _, bad := range []DNSSettings{{Hosts: []string{"nas.lan"}}, {Timeout: "soon"}, {Local: "dns.google"},
		{Rules: []DNSRule{{Sites: []string{"what:x"}, Server: "1.1.1.1"}}}, {Rules: []DNSRule{{Sites: []string{"regexp:("}, Server: "1.1.1.1"}}}} {
		s := DefaultSettings()
		s.DNS = bad
		if _, err := BuildConfig(p, s); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestXrayDNS(t *testing.T) {
	for in, want := range map[string]string{"8.8.8.8": "https", "77.88.8.8": "tcp", "1.1.1.1:5353": "tcp", "quic://dns.adguard.com": "tls", "h3://1.1.1.1": "https"} {
		s, err := dnsServer(tagDNSRemote, in, tagProxy)
		if err != nil || xrayDNSServer(s)["type"] != want {
			t.Errorf("%s: %v %v", in, s, err)
		}
	}
}

func TestRoutingSwitches(t *testing.T) {
	text := buildText(t, func(s *Settings) {
		s.Adblock, s.BlockQUIC, s.RuleSetMirror, s.RuleSetHours, s.ResolveStrategy, s.SniffOverride, s.NTP = true, true, 1, 24, "prefer_ipv4", true, true
		s.RouteProfile = &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{
			{Action: "proxy", DomainSuffix: []string{"a.com"}, NetworkType: []string{"wifi"}},
			{Action: "direct", RuleSet: []string{"geosite-ru"}, IPVersion: 4},
			{Action: "block", Domain: []string{"b.com"}, RejectMethod: "drop", NoDrop: true},
		}}
	})
	wantAll(t, text, `"url":"https://testingcf.jsdelivr.net/gh/217heidai/adblockfilters@dist/adblocksingbox.srs"`,
		`"url":"https://testingcf.jsdelivr.net/gh/hiddify/hiddify-geo@rule-set/country/geosite-ru.srs"`, `"update_interval":"24h"`,
		`"initial_path":"empty-rule-set.srs"`, `"action":"resolve","strategy":"prefer_ipv4"`, `"override_destination":true`, `"ntp":{`,
		`{"action":"reject","mode":"and","no_drop":true,"rules":[{"domain_suffix":["a.com"],"network_type":["wifi"]},{"network":["udp"],"port":[443]}],"type":"logical"}`,
		`{"action":"reject","domain":["b.com"],"method":"drop"}`, `{"action":"reject","network":["udp"],"no_drop":true,"port":[443]}`)
	if n := strings.Count(RuleSetNames(), "\n") + 1; n != 2342 {
		t.Errorf("%d names", n)
	}
	for _, name := range []string{"geoip-ad", "geosite-ru-blocked", "geoip-amazon"} {
		if ruleSetLink(name) == "" {
			t.Error("no", name)
		}
	}
	if ruleSetLink("geosite-you") != "" || ruleSetLink("https:") != "" {
		t.Error("part of a name matched")
	}
}

func TestRouteShare(t *testing.T) {
	profile := `{"name":"Мой","global_proxy":false,"remote_dns":"tls://1.1.1.1","rules":[
		{"name":"a","action":"proxy","server":"ID","domain_suffix":["x.com"],"port":["443","1000:2000"],"protocol":["tls","quic"]},
		{"name":"b","action":"block","rule_set":["geosite-youtube"],"disabled":true,"network_type":["cellular"]},
		{"name":"c","action":"proxy","server":"gone","domain":["y.com"]}]}`
	link, err := RouteShareLink(profile, `{"ID":"Сервер 1"}`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseRouteShare(strings.Replace(link, "rawline://", "THRONE://", 1), map[string]string{"Сервер 1": "ID"})
	if err != nil || !got.Named || got.Profile.Name != "Мой" || got.Profile.GlobalProxy || got.RemoteDNS != "tls://1.1.1.1" || got.DirectDNS != "local" {
		t.Fatalf("%+v %v", got, err)
	}
	// Two protocols are two rules for the other apps; the rule whose server is gone is left out.
	if r := got.Profile.Rules; len(r) != 3 || r[0].Server != "ID" || strings.Join(r[0].Port, ",") != "443,1000:2000" ||
		r[1].Protocol[0] != "quic" || r[2].Action != "block" || !r[2].Disabled || r[2].NetworkType[0] != "cellular" {
		t.Fatalf("%+v", r)
	}
	list := `[{"action":"hijack-dns","protocol":"dns"},{"action":"route","ip_is_private":true,"outbound":"direct"},
		{"outbound":"direct","rule_set":["geoip-ru","geosite-ru"]},{"outbound":"proxy","package_name":["com.x"]},
		{"outbound":"Нет такого","domain":["z.com"]},{"outbound":"direct","rule_set":["what"]}]`
	got, err = parseRouteShare(base64.StdEncoding.EncodeToString([]byte(list)), nil)
	if err != nil || got.Named || len(got.Profile.Rules) != 3 || len(got.Warnings) != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	got, err = parseRouteShare("rawline://remoteroute/"+base64.StdEncoding.EncodeToString([]byte("https://a.b/c#Имя\nftp://x\nhttps://d.e/f")), nil)
	if err != nil || len(got.Remote) != 2 || got.Remote[0].Name != "Имя" || got.Remote[1].Name != "d.e" {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{"", "hello", `{"a":1}`, `[]`, `{"kind":"rawline-route-profile","raw":true}`} {
		if _, err := parseRouteShare(bad, nil); err == nil {
			t.Error("accepted", bad)
		}
	}
}
