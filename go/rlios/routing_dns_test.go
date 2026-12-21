package rlios

import (
	"encoding/json"
	"testing"
)

// RawlineMobile's DNS routing: the sites of the direct rules (not inverted, not disabled) resolve through
// dns-direct, in one rule; proxy and block rules add none while the DNS final is dns-remote.
func TestDNSRoutingAsRawlineMobile(t *testing.T) {
	s := DefaultSettings()
	s.DirectDomains = []string{"shared.example"}
	s.RouteProfile = &ProviderRoute{Rules: []RouteRule{{Action: "direct", Domain: []string{"ignored.example"}}}}
	s.ProviderRoute = &ProviderRoute{Rules: []RouteRule{
		{Action: "proxy", Domain: []string{"vpn.example"}},
		{Action: "direct", DomainSuffix: []string{"example"}},
		{Action: "block", Domain: []string{"ads.test"}},
		{Action: "direct", Domain: []string{"port.test"}, Port: []string{"443"}},
		{Action: "direct", RuleSet: []string{"geosite-category-ru", "geoip-ru"}},
		{Action: "direct", IPCIDR: []string{"192.0.2.0/24"}},
		{Action: "direct", Domain: []string{"disabled.test"}, Disabled: true},
		{Action: "direct", Domain: []string{"inverted.test"}, Invert: true},
	}}
	run, err := BuildConfig(mustParse(t, "trojan://pw@proxy.example:443"), s)
	if err != nil {
		t.Fatal(err)
	}
	dns := run.Core["dns"].(map[string]any)
	rules := dns["rules"].([]any)
	if len(rules) != 2 || dns["final"] != tagDNSRemote {
		t.Fatalf("unexpected DNS policy: %v", dns)
	}
	got, _ := json.Marshal(rules[1])
	want := `{"domain":["port.test"],"domain_suffix":["example"],"rule_set":["geosite-category-ru"],"server":"dns-direct"}`
	if string(got) != want {
		t.Fatalf("route DNS rule %s, want %s", got, want)
	}
}

func TestHappSitesAndAddressesAreAlternatives(t *testing.T) {
	route, err := ParseProviderRoute(`{"DirectSites":["full:local.example"],"DirectIp":["192.0.2.0/24"],"ProxySites":["full:proxy.example"]}`)
	if err != nil {
		t.Fatal(err)
	}
	// Also exercise pre-fix profiles cached on devices before this parser ran.
	legacy := &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{
		{Action: "direct", Domain: []string{"local.example"}, IPCIDR: []string{"192.0.2.0/24"}},
	}}
	for _, selected := range []*ProviderRoute{route, legacy} {
		s := DefaultSettings()
		s.ProviderRoute = selected
		run, err := BuildConfig(mustParse(t, "trojan://pw@vpn.example:443"), s)
		if err != nil {
			t.Fatal(err)
		}
		cfg, _ := json.Marshal(run.Core)
		for _, tc := range []struct{ host, outbound string }{
			{"local.example", tagDirect}, {"192.0.2.15", tagDirect}, {"198.51.100.5", tagProxy},
		} {
			v, err := RouteTest(string(cfg), tc.host, 443, "tcp", "tls")
			if err != nil {
				t.Fatal(err)
			}
			var verdict RouteVerdict
			if err := json.Unmarshal([]byte(v), &verdict); err != nil || verdict.Outbound != tc.outbound {
				t.Fatalf("%s: %s (%v)", tc.host, v, err)
			}
		}
	}
}

func TestSharedDirectRoutingInput(t *testing.T) {
	s := DefaultSettings()
	s.DirectDomains = []string{" *.EXAMPLE.COM. ", "", "example.com"}
	s.DirectCIDRs = []string{"192.0.2.5/24", "", "2001:db8::1"}
	p := mustParse(t, "trojan://pw@vpn.example:443")
	run, err := BuildConfig(p, s)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(run.Core)
	var actual map[string]any
	if err := json.Unmarshal(cfg, &actual); err != nil {
		t.Fatal(err)
	}
	for host, expected := range map[string]string{
		"sub.example.com": tagDirect, "192.0.2.100": tagDirect, "2001:db8::1": tagDirect, "other.test": tagProxy,
	} {
		got, err := RouteTest(string(cfg), host, 443, "tcp", "tls")
		var v RouteVerdict
		if err != nil || json.Unmarshal([]byte(got), &v) != nil || v.Outbound != expected {
			t.Fatalf("%s: %s (%v), want %s", host, got, err, expected)
		}
	}
	s.DirectCIDRs = []string{"broken"}
	if _, err := BuildConfig(p, s); err == nil {
		t.Fatal("invalid IP/CIDR accepted")
	}
}

// A route profile's default outbound "block" (RawlineMobile): what no rule matched is refused.
func TestRouteProfileDefaultBlock(t *testing.T) {
	s := DefaultSettings()
	s.RouteProfile = &ProviderRoute{GlobalProxy: true, DefaultBlock: true, Rules: []RouteRule{{Action: "proxy", DomainSuffix: []string{"allowed.example"}}}}
	run, err := BuildConfig(mustParse(t, "trojan://pw@vpn.example:443"), s)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(run.Core)
	for host, want := range map[string]string{"a.allowed.example": tagProxy, "other.test": "reject"} {
		v, err := RouteTest(string(cfg), host, 443, "tcp", "tls")
		var verdict RouteVerdict
		if err != nil || json.Unmarshal([]byte(v), &verdict) != nil {
			t.Fatal(host, v, err)
		}
		if verdict.Outbound != want {
			t.Fatalf("%s: %s, want %s", host, v, want)
		}
	}
}
