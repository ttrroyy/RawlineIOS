package rlios

import (
	"fmt"
	"net/netip"
	"strings"
)

// routeDNSRules is RawlineMobile's DNS routing (ConfigGenerator with enable_dns_routing, RouteProfile.directSites):
// the sites of every direct rule resolve through dns-direct, so a site that goes past the proxy gets the address
// its own network would give. As there, only unconditional rules count (not inverted; iOS has no app or network
// conditions), their ports, addresses and protocols are not looked at, and the sites go in one rule in rule order.
// Proxy sites need no rule while the DNS final is dns-remote (RawlineMobile adds them only for a direct final), and
// a block rule resolves nothing: its route rule refuses the connection.
func routeDNSRules(route *ProviderRoute) []any {
	if route == nil {
		return nil
	}
	m := map[string]any{}
	add := func(key string, values []string) {
		for _, v := range values {
			if v = strings.TrimSpace(v); v != "" {
				list, _ := m[key].([]string)
				m[key] = append(list, v)
			}
		}
	}
	for _, r := range route.Rules {
		if r.Disabled || r.Invert || r.Action != "direct" {
			continue
		}
		var geosites []string
		for _, tag := range r.RuleSet {
			if tag = strings.TrimSpace(tag); strings.HasPrefix(tag, "geosite-") {
				geosites = append(geosites, tag)
			}
		}
		add("rule_set", geosites)
		add("domain", r.Domain)
		add("domain_suffix", r.DomainSuffix)
		add("domain_keyword", r.DomainKeyword)
		add("domain_regex", r.DomainRegex)
	}
	if len(m) == 0 {
		return nil
	}
	m["server"] = tagDNSDirect
	return []any{m}
}

func directSuffixes(values []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		value = strings.TrimSuffix(strings.TrimLeft(strings.TrimPrefix(value, "*."), "."), ".")
		if value != "" && !seen[value] {
			out = append(out, value)
			seen[value] = true
		}
	}
	return out
}

func directIPRanges(values []string) ([]string, error) {
	var out []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if addr, err := netip.ParseAddr(value); err == nil && addr.Zone() == "" {
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()).String())
		} else if prefix, err := netip.ParsePrefix(value); err == nil {
			out = append(out, prefix.Masked().String())
		} else {
			return nil, fmt.Errorf("invalid direct IP/CIDR %q", value)
		}
	}
	return out, nil
}
