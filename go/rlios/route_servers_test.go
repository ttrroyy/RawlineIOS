package rlios

import (
	"strings"
	"testing"
)

func parseOne(t *testing.T, link string) Profile {
	t.Helper()
	p, err := ParseLink(link)
	if err != nil {
		t.Fatalf("%s: %v", link, err)
	}
	return p
}

func TestRouteServers(t *testing.T) {
	main := parseOne(t, "trojan://pw@main.example.com:443?security=tls&sni=main.example.com#main")
	ss := parseOne(t, "ss://YWVzLTEyOC1nY206cGFzcw@ss.example.com:8388#second")
	xray := parseOne(t, "vless://b831381d-6324-4d53-ad4f-8cda48b30811@x.example.com:443?type=xhttp&security=tls&sni=x.example.com&path=%2Fp#third")
	settings := DefaultSettings()
	settings.RouteServers = map[string]RouteServer{"A": {Profile: ss}, "B": {Profile: xray}, "C": {Profile: ss}}
	settings.RouteProfile = &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{
		{Name: "one", Action: "proxy", DomainSuffix: []string{"a.com"}, Server: "A"},
		{Name: "off", Action: "proxy", DomainSuffix: []string{"off.com"}, Server: "gone", Disabled: true},
		{Name: "direct", Action: "direct", DomainSuffix: []string{"d.com"}, Server: "gone"},
		// Sites and addresses split in two rules: both keep the server.
		{Name: "two", Action: "proxy", DomainSuffix: []string{"b.com"}, IPCIDR: []string{"9.9.9.0/24"}, Server: "B"},
		{Name: "again", Action: "proxy", DomainSuffix: []string{"c.com"}, Server: "A"},
		{Name: "main", Action: "proxy", DomainSuffix: []string{"m.com"}},
	}}
	run, err := BuildConfig(main, settings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(run.RouteNames, ",") != "second,third" {
		t.Fatalf("names %v", run.RouteNames)
	}
	var tags []string
	for _, o := range run.Core["outbounds"].([]any) {
		tags = append(tags, str(o.(map[string]any)["tag"]))
	}
	if got := strings.Join(tags, ","); got != "proxy,route-1,route-2,direct" {
		t.Fatalf("outbounds %s", got)
	}
	if run.Xray == nil || len(run.Xray["outbounds"].([]any)) != 1 {
		t.Fatalf("xray %v", run.Xray)
	}
	want := map[string]string{"a.com": "route-1", "b.com": "route-2", "c.com": "route-1", "m.com": "proxy", "d.com": "direct"}
	seen := 0
	for _, item := range run.Core["route"].(map[string]any)["rules"].([]any) {
		rule := item.(map[string]any)
		if s, ok := rule["domain_suffix"].([]string); ok && want[s[0]] != "" {
			seen++
			if rule["outbound"] != want[s[0]] {
				t.Fatalf("%s goes to %v", s[0], rule["outbound"])
			}
		}
		if c, ok := rule["ip_cidr"].([]string); ok && c[0] == "9.9.9.0/24" && rule["outbound"] != "route-2" {
			t.Fatalf("addresses go to %v", rule["outbound"])
		}
	}
	if seen != len(want) {
		t.Fatalf("%d rules of %d", seen, len(want))
	}
	// The caller's profile stays as it was: the tester and the next connect build from it again.
	if settings.RouteProfile.Rules[0].outbound != "" {
		t.Fatal("the stored route was changed")
	}
	settings.RouteProfile.Rules[0].Server = "gone"
	if _, err := BuildConfig(main, settings); err == nil || !strings.Contains(err.Error(), "«one»") {
		t.Fatalf("a deleted server: %v", err)
	}
}

func TestRouteServerAccounts(t *testing.T) {
	carrier := func(peer, account string) Profile {
		return Profile{Name: peer, Type: "freeturn", Supported: true, Account: account, Carrier: map[string]any{"peer": peer}}
	}
	settings := DefaultSettings()
	settings.VKAccount = &VKAccount{Token: "main-token", DeviceID: "device"}
	settings.RouteServers = map[string]RouteServer{"A": {Profile: carrier("two:1", "vk"), VKAccount: &VKAccount{Token: "other-token", DeviceID: "device"}}}
	settings.RouteProfile = &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{{Name: "r", Action: "proxy", Domain: []string{"a.com"}, Server: "A"}}}
	run, err := BuildConfig(carrier("one:1", "vk"), settings)
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Carriers) != 2 || run.Carriers[0].Config["vk_token"] != "main-token" || run.Carriers[1].Config["vk_token"] != "other-token" ||
		run.Carriers[1].Tag != "route-1" {
		t.Fatalf("carriers %+v", run.Carriers)
	}
	same := func(name string) Profile {
		return Profile{Name: name, Type: "qwdtt", Supported: true, Carrier: map[string]any{"peer": "h:1", "device_id": "d"}}
	}
	settings.RouteServers = map[string]RouteServer{"A": {Profile: same("second")}}
	if _, err := BuildConfig(same("first"), settings); err == nil || !strings.Contains(err.Error(), "«second»") {
		t.Fatalf("one session twice: %v", err)
	}
}
