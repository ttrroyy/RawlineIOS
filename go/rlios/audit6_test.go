package rlios

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestECHConfigForms(t *testing.T) {
	raw := string([]byte{0xfb, 0xef, 0xff, 1, 2, 3, 4, 5})
	want := base64.StdEncoding.EncodeToString([]byte(raw))
	safe := base64.RawURLEncoding.EncodeToString([]byte(raw))
	for _, in := range []string{want, safe, "-----BEGIN ECH CONFIGS-----\n" + want + "\n-----END ECH CONFIGS-----",
		`["-----BEGIN ECH CONFIGS-----","` + want + `","-----END ECH CONFIGS-----"]`} {
		if got := echConfigBody(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got := echConfigBody("-----BEGIN ECH CONFIGS-----"); got != "" {
		t.Error(got)
	}
}

func TestOpenVPNFingerprints(t *testing.T) {
	hex := strings.Repeat("AB:", 31) + "AB"
	want := []string{strings.Repeat("ab", 32)}
	for _, extra := range []string{"peer-fingerprint " + hex + "\n", "<peer-fingerprint>\n# ours\n" + hex + "\n</peer-fingerprint>\n", "verify-hash " + hex + " SHA256\n"} {
		list, err := ParseText(ovpnSample + extra)
		if err != nil {
			t.Fatal(extra, err)
		}
		if got := get(list[0].Outbound, "tls", "peer_fingerprint"); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", extra, got)
		}
	}
	if _, err := ParseText(ovpnSample + "peer-fingerprint AB:CD\n"); err == nil {
		t.Error("a short fingerprint was taken")
	}
	list, err := ParseText(ovpnSample + "comp-lzo\ncompress LZ4-v2\n")
	if err != nil || list[0].Outbound["compression"] != "lz4-v2" {
		t.Error(err, list)
	}
}

// Only a balancer that takes the rest of the traffic makes the config one server that chooses by itself.
func TestMainBalancer(t *testing.T) {
	config := func(rules string) map[string]any {
		var out map[string]any
		if err := json.Unmarshal([]byte(`{"routing":{"balancers":[{"tag":"a","selector":"p"},{"tag":"b","selector":["q"]}],"rules":[`+rules+`]}}`), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for rules, want := range map[string]string{
		`{"domain":["x.com"],"balancerTag":"a"},{"network":"tcp,udp","balancerTag":"b"}`:      "b",
		`{"domain":["x.com"],"balancerTag":"a"}`:                                              "",
		`{"network":"tcp,udp","outboundTag":"proxy"},{"network":"tcp,udp","balancerTag":"a"}`: "",
		`{"inboundTag":["api"],"outboundTag":"api"},{"network":"tcp,udp","balancerTag":"a"}`:  "a",
		``: "",
	} {
		if got := str(mainBalancer(config(rules))["tag"]); got != want {
			t.Errorf("%s: %q, want %q", rules, got, want)
		}
	}
	if got := balancerSelectors(map[string]any{"selector": "p"}); !reflect.DeepEqual(got, []string{"p"}) {
		t.Error(got)
	}
	stream := streamWithoutDialer(map[string]any{"xhttpSettings": map[string]any{"extra": map[string]any{
		"downloadSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "gone", "mark": 1}}}}})
	if text := fmt.Sprint(stream); strings.Contains(text, "dialerProxy") || !strings.Contains(text, "mark") {
		t.Error(text)
	}
}

func TestOlcRTCChecks(t *testing.T) {
	key := strings.Repeat("ab", 32)
	p, err := parseOlcRTC("olcrtc://jitsi?vp8channel<VP8-FPS=500&batch=0>@https://meet.example/room#" + key)
	if err != nil || !reflect.DeepEqual(p.Carrier["options"], map[string]any{"vp8-fps": "120", "vp8-batch": "1"}) {
		t.Error(err, p.Carrier["options"])
	}
	for _, link := range []string{
		"olcrtc://jitsi?vp8channel<fps=30&FPS=60>@https://meet.example/room#" + key,
		"olcrtc://jitsi?vp8channel@https://meet.example#" + key,
	} {
		if _, err := parseOlcRTC(link); err == nil {
			t.Error("taken:", link)
		}
	}
	for room, want := range map[string]bool{"team.bitrix24.ru/abcd1234": true, "https://team.bitrix24.com/video/abcd1234?x=1": true, "bitrix24.ru/abcd": false, "team.example.com/abcd1234": false} {
		if olcRoom("bitrix24", room) != want {
			t.Error(room, !want)
		}
	}
}

// Sites meant for the server never leave past it because their list is gone.
func TestLostProviderLists(t *testing.T) {
	was := dataDir
	defer SetDataDir(was)
	SetDataDir(t.TempDir())
	route := &ProviderRoute{GeoIPURL: "https://geo.example/geoip.dat", GeoSiteURL: "https://geo.example/geosite.dat", Rules: []RouteRule{
		{Action: "direct", RuleSet: []string{"geosite-only-theirs"}, Domain: []string{"a.com"}},
		{Action: "block", RuleSet: []string{"geosite-only-theirs"}},
	}}
	got := withoutLostLists(route, nil)
	if got.GlobalProxy || len(got.Rules) != 1 || len(got.Rules[0].RuleSet) != 0 || len(route.Rules[0].RuleSet) != 1 {
		t.Errorf("%+v", got)
	}
	for _, rule := range []RouteRule{{Action: "proxy", RuleSet: []string{"geosite-only-theirs"}}, {Action: "direct", Invert: true, RuleSet: []string{"geosite-only-theirs"}}} {
		route.Rules = []RouteRule{rule}
		if got = withoutLostLists(route, nil); !got.GlobalProxy || len(got.Rules) != 0 {
			t.Errorf("%+v", got)
		}
	}
	path := filepath.Join(dataDir, filepath.FromSlash(providerGeoName(route.GeoSiteURL, "geosite-only-theirs")))
	os.MkdirAll(filepath.Dir(path), 0o755)
	os.WriteFile(path, []byte("SRS a list"), 0o644)
	if got = withoutLostLists(route, nil); got.GlobalProxy || len(got.Rules) != 1 {
		t.Errorf("%+v", got)
	}
}

func TestListsNotDownloadedYet(t *testing.T) {
	text := buildText(t, func(s *Settings) {
		s.RouteProfile = &ProviderRoute{Rules: []RouteRule{{Action: "proxy", RuleSet: []string{"geosite-ru-blocked"}}, {Action: "block", RuleSet: []string{"geosite-ru"}}}}
	})
	if strings.Count(text, matchRuleSetBinary) != 1 || !strings.Contains(text, emptyRuleSetBinary) {
		t.Error(text)
	}
	text = buildText(t, func(s *Settings) {
		s.RouteProfile = &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{{Action: "proxy", RuleSet: []string{"geosite-ru-blocked"}}, {Action: "direct", RuleSet: []string{"geosite-ru"}}}}
	})
	if strings.Contains(text, matchRuleSetBinary) {
		t.Error(text)
	}
	rule := func(to, tag string, invert bool) any {
		return map[string]any{"outbound": to, "rule_set": []string{tag}, "invert": invert}
	}
	got := pendingGuards([]any{rule(tagDirect, "a", true), rule(tagDirect, "b", false), rule(tagProxy, "c", false), rule(tagProxy, "d", false),
		map[string]any{"action": "reject", "rule_set": "d"}}, tagDirect)
	if !reflect.DeepEqual(got, map[string]bool{"a": true, "c": true}) {
		t.Error(got)
	}
}

func TestCarrierRedactor(t *testing.T) {
	clean := carrierRedactor(map[string]any{"password": "private-pass", "hashes": []any{"private-hash"}, "username": "ab", "peer": "stable.example"})
	line := clean("Connected private-pass private-hash ab; stable.example 203.0.113.7 127.0.0.1")
	for _, secret := range []string{"private-pass", "private-hash", " ab;", "203.0.113.7"} {
		if strings.Contains(line, secret) {
			t.Error(line)
		}
	}
	if !strings.Contains(line, "stable.example") || !strings.Contains(line, "127.0.0.1") {
		t.Error(line)
	}
	if clean("CAPTCHA_SOLVE|1|https://vk.com/private-token") != "" || clean("CAPTCHA_RESULT|x") != "" {
		t.Error("a captcha line was kept")
	}
	for _, in := range []string{"Cookie: session=private-value", "https://vk.com/captcha?token=private-value"} {
		if strings.Contains(clean(in), "private-value") {
			t.Error(clean(in))
		}
	}
}

// Each server of a test runs on its own account, a group's servers on the group's.
func TestAccountsOfTestedServers(t *testing.T) {
	server := func(token string) Profile {
		p := Profile{Name: token, Type: "freeturn", Supported: true, Native: true, Account: "vk", Carrier: map[string]any{"provider": "vk"}}
		if token != "" {
			p.TestVK = &VKAccount{Token: token, DeviceID: "device"}
		}
		return p
	}
	settings := DefaultSettings()
	settings.VKAccount = &VKAccount{Token: "common", DeviceID: "device"}
	for token, want := range map[string]string{"own": "own", "": "common"} {
		run, skipped, err := buildProbeConfig([]Profile{server(token)}, settings, true)
		if err != nil || len(run.Carriers) != 1 || run.Carriers[0].Config["vk_token"] != want {
			t.Error(token, err, skipped, run.Carriers)
		}
	}
	member := server("")
	servers, _ := spreadGroups([]Profile{{Type: "urltest", TestVK: &VKAccount{Token: "group"}, Members: []Profile{member, member}}})
	if len(servers) != 2 || servers[1].TestVK == nil || servers[1].TestVK.Token != "group" || member.TestVK != nil {
		t.Error(servers)
	}
}

func TestWarpRegistrationHosts(t *testing.T) {
	got := WarpRegistration{Hosts: " https://API.example.com/v0 \n\napi.example.com\n[2606:4700::1]:443\n"}.hosts()
	if !reflect.DeepEqual(got, []string{"api.example.com", "[2606:4700::1]:443"}) {
		t.Error(got)
	}
}

// An Xray outbound on its own keeps its name in rawline://add, and S3 Bypass copied alone is read.
func TestXrayOutboundsAlone(t *testing.T) {
	list, err := ParseText(`{"protocol":"fedarisha","tag":"my","settings":{}}`)
	if err == nil && (len(list) != 1 || list[0].Name != "my") {
		t.Error(list)
	}
	if err != nil && strings.Contains(err.Error(), "type") {
		t.Error("not read as S3 Bypass:", err)
	}
}

func TestDNSRoutesOfNarrowTunnel(t *testing.T) {
	servers := []string{"172.19.0.2", "fdfe::2"}
	narrow := []Prefix{{Address: "203.0.113.0", Prefix: 24}}
	if got := withDNSRoutes(narrow, servers, false); len(got) != 2 || got[1] != (Prefix{Address: "172.19.0.2", Prefix: 32, Mask: "255.255.255.255"}) {
		t.Error(got)
	}
	if got := withDNSRoutes([]Prefix{{Address: "2001:db8::", Prefix: 32}}, servers, true); len(got) != 2 || got[1].Address != "fdfe::2" || got[1].Prefix != 128 {
		t.Error(got)
	}
	if got := withDNSRoutes([]Prefix{{Address: "0.0.0.0", Prefix: 0}}, servers, false); len(got) != 1 {
		t.Error(got)
	}
	if got := withDNSRoutes(nil, servers, true); len(got) != 0 {
		t.Error(got)
	}
}

// A rule to the WARP in use takes the path that is up; one beside a selected server that is a WARP itself runs on its own.
func TestRuleToWarpInUse(t *testing.T) {
	warp := func(key string) Profile {
		return Profile{Name: key, Type: "masque", Supported: true, Endpoint: true, Outbound: map[string]any{"type": "masque", "private_key": key}}
	}
	chosen, other := warp("a"), warp("b")
	main := parseOne(t, "trojan://pw@main.example.com:443?security=tls&sni=main.example.com#main")
	for _, c := range []struct {
		main Profile
		want string
	}{{main, tagProxy}, {other, "route-1"}} {
		settings := DefaultSettings()
		settings.Warp = &chosen
		settings.RouteServers = map[string]RouteServer{"A": {Profile: chosen}}
		route := &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{{Name: "one", Action: "proxy", DomainSuffix: []string{"a.com"}, Server: "A"}}}
		var set proxySet
		if _, err := set.addMain(c.main, settings); err != nil {
			t.Fatal(err)
		}
		names, err := set.addRouteServers(c.main, route, settings)
		if err != nil || route.Rules[0].outbound != c.want || (len(names) == 0) != (c.want == tagProxy) {
			t.Error(err, names, route.Rules[0].outbound)
		}
	}
}
