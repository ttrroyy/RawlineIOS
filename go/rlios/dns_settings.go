package rlios

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DNSSettings are RawlineMobile's DNS settings beyond the two servers. The zero value is the config as it was
// before they existed.
type DNSSettings struct {
	// RemoteNoIPv6 / DirectNoIPv6 answer AAAA questions of that server empty.
	RemoteNoIPv6 bool `json:"remote_no_ipv6,omitempty"`
	DirectNoIPv6 bool `json:"direct_no_ipv6,omitempty"`
	// Local finds the DNS servers' own names; empty for the system's DNS.
	Local string `json:"local,omitempty"`
	// Final is "direct" to resolve what no rule names past the server; else the remote server does.
	Final string `json:"final,omitempty"`
	// RoutingOff stops the route profile's direct sites resolving through the direct server.
	RoutingOff bool `json:"routing_off,omitempty"`
	FakeIP     bool `json:"fake_ip,omitempty"`
	FakeIPv4   bool `json:"fake_ipv4_only,omitempty"`
	// Hosts are lines of a hosts file: "10.0.0.5 nas.lan files.lan".
	Hosts []string  `json:"hosts,omitempty"`
	Rules []DNSRule `json:"rules,omitempty"`

	NoCache           bool   `json:"no_cache,omitempty"`
	NoExpire          bool   `json:"no_expire,omitempty"`
	Capacity          int    `json:"capacity,omitempty"`
	Optimistic        bool   `json:"optimistic,omitempty"`
	OptimisticTimeout string `json:"optimistic_timeout,omitempty"`
	Persist           bool   `json:"persist,omitempty"`
	Timeout           string `json:"timeout,omitempty"`
	Reverse           bool   `json:"reverse,omitempty"`
}

// DNSRule resolves the sites it lists through a server of its own (RawlineMobile's DnsRule).
type DNSRule struct {
	Disabled bool     `json:"disabled,omitempty"`
	Sites    []string `json:"sites"`
	Server   string   `json:"server"`
	Direct   bool     `json:"direct,omitempty"`
}

const (
	tagDNSFake = "dns-fake"
	// A connection to a fake address carries the site's name instead; not in fc00::/7, which "local network
	// directly" sends past the tunnel.
	fakeIPv4 = "198.18.0.0/15"
	fakeIPv6 = "2001:db8::/32"
)

// siteConditions reads sites in the v2ray forms, one an item: a bare name or domain: (with its subdomains),
// full:, keyword:, regexp:, geosite:<name> and rule-set:<name>.
func siteConditions(sites []string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, raw := range sites {
		site := strings.TrimSpace(raw)
		if site == "" || strings.HasPrefix(site, "#") {
			continue
		}
		kind, value, ok := strings.Cut(site, ":")
		if !ok {
			kind, value = "domain", site
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, fmt.Errorf("«%s»: не указан сайт", site)
		}
		switch strings.ToLower(kind) {
		case "full":
			out["domain"] = append(out["domain"], strings.ToLower(value))
		case "domain", "suffix":
			out["domain_suffix"] = append(out["domain_suffix"], strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(value, "*"), ".")))
		case "keyword":
			out["domain_keyword"] = append(out["domain_keyword"], strings.ToLower(value))
		case "regexp", "regex":
			if _, err := regexp.Compile(value); err != nil {
				return nil, fmt.Errorf("«%s»: %w", site, err)
			}
			out["domain_regex"] = append(out["domain_regex"], value)
		case "geosite":
			out["rule_set"] = append(out["rule_set"], "geosite-"+strings.ToLower(value))
		case "rule-set", "ruleset":
			out["rule_set"] = append(out["rule_set"], value)
		default:
			return nil, fmt.Errorf("«%s»: неизвестный вид «%s:»", site, kind)
		}
	}
	return out, nil
}

// hostsRules answers the hosts lines; a family a name has no address of is refused, or the other server's answer
// for it would undo the override.
func hostsRules(lines []string) ([]any, error) {
	type entry struct{ v4, v6 []string }
	names, order := map[string]*entry{}, []string{}
	for _, line := range lines {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		addr, err := netip.ParseAddr(strings.Trim(fields[0], "[]"))
		if err != nil || len(fields) < 2 {
			return nil, fmt.Errorf("запись DNS «%s»: нужны адрес и имя, например 10.0.0.5 nas.lan", strings.TrimSpace(line))
		}
		addr = addr.Unmap().WithZone("")
		for _, name := range fields[1:] {
			name = strings.ToLower(strings.TrimRight(name, "."))
			e := names[name]
			if e == nil {
				e = &entry{}
				names[name], order = e, append(order, name)
			}
			if addr.Is4() {
				e.v4 = append(e.v4, addr.String())
			} else {
				e.v6 = append(e.v6, addr.String())
			}
		}
	}
	var rules []any
	for _, name := range order {
		for _, family := range []struct {
			typ       string
			addresses []string
		}{{"A", names[name].v4}, {"AAAA", names[name].v6}} {
			rule := map[string]any{"domain": []string{name}, "query_type": []string{family.typ}, "action": "predefined", "rcode": "NXDOMAIN"}
			if len(family.addresses) > 0 {
				var answers []string
				for _, a := range family.addresses {
					answers = append(answers, "*. IN "+family.typ+" "+a)
				}
				rule["rcode"], rule["answer"] = "NOERROR", answers
			}
			rules = append(rules, rule)
		}
	}
	return rules, nil
}

// dnsRoute sends the queries conditions match to a server; with noIPv6 their AAAA questions are answered empty.
func dnsRoute(conditions map[string]any, server string, noIPv6 bool) []any {
	var rules []any
	if noIPv6 {
		guard := map[string]any{"query_type": []string{"AAAA"}, "action": "predefined"}
		for k, v := range conditions {
			guard[k] = v
		}
		rules = append(rules, guard)
	}
	route := map[string]any{"server": server}
	for k, v := range conditions {
		route[k] = v
	}
	return append(rules, route)
}

// xrayDNSServer is a server Xray's transports can carry: no UDP or QUIC. The public resolvers have DNS over HTTPS
// at the same address; another plain one is asked over TCP.
func xrayDNSServer(server map[string]any) map[string]any {
	switch server["type"] {
	case "udp":
		server["type"] = "tcp"
		_, port := server["server_port"]
		switch host, _ := server["server"].(string); host {
		case "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "94.140.14.14", "94.140.15.15":
			if !port {
				server["type"] = "https"
			}
		}
	case "quic":
		server["type"] = "tls"
	case "h3":
		server["type"] = "https"
	}
	return server
}

func validDuration(text string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", nil
	}
	if _, err := strconv.Atoi(text); err == nil {
		text += "s"
	}
	if d, err := time.ParseDuration(text); err != nil || d <= 0 {
		return "", fmt.Errorf("«%s»: укажите время, например 5s или 500ms", text)
	}
	return text, nil
}

// applyDNSSettings puts the settings into the built dns section. It returns the rule-sets their rules name and
// whether answers are to be kept in the cache file.
func applyDNSSettings(dns map[string]any, settings Settings, throughXray bool) (ruleSets []string, err error) {
	d := settings.DNS
	servers, _ := dns["servers"].([]any)
	rules, _ := dns["rules"].([]any)

	hosts, err := hostsRules(d.Hosts)
	if err != nil {
		return nil, err
	}
	head := hosts
	if d.FakeIP {
		fake := map[string]any{"type": "fakeip", "tag": tagDNSFake, "inet4_range": fakeIPv4}
		if !d.FakeIPv4 && settings.IPv6 {
			fake["inet6_range"] = fakeIPv6
		}
		servers = append(servers, fake)
	}
	var user []any
	for i, r := range d.Rules {
		if r.Disabled {
			continue
		}
		match, err := siteConditions(r.Sites)
		if err != nil {
			return nil, fmt.Errorf("правило DNS %d: %w", i+1, err)
		}
		if len(match) == 0 {
			continue
		}
		tag, detour, noIPv6 := "dns-user-"+strconv.Itoa(i+1), tagProxy, d.RemoteNoIPv6
		if r.Direct {
			detour, noIPv6 = "", d.DirectNoIPv6
		}
		server, err := dnsServer(tag, r.Server, detour)
		if err != nil {
			return nil, fmt.Errorf("правило DNS %d: %w", i+1, err)
		}
		// A server asked through the tunnel is found like the main remote one, by the direct DNS; only one asked
		// directly, as the direct DNS itself, takes the local one.
		if _, named := server["domain_resolver"]; named && r.Direct {
			server["domain_resolver"] = tagDNSBootstrap
		}
		if throughXray && !r.Direct {
			server = xrayDNSServer(server)
		}
		servers = append(servers, server)
		// Lists in a rule of their own: together with names in one rule sing-box would want both.
		if sets := match["rule_set"]; len(sets) > 0 {
			ruleSets = append(ruleSets, sets...)
			user = append(user, dnsRoute(map[string]any{"rule_set": sets}, tag, noIPv6)...)
			delete(match, "rule_set")
		}
		if len(match) > 0 {
			conditions := map[string]any{}
			for k, v := range match {
				conditions[k] = v
			}
			user = append(user, dnsRoute(conditions, tag, noIPv6)...)
		}
	}

	// The user's rules first, then the built ones (the transports' captcha pages, the direct sites).
	built := make([]any, 0, len(rules))
	for _, item := range rules {
		m, _ := item.(map[string]any)
		if d.DirectNoIPv6 && m != nil && m["server"] == tagDNSDirect {
			guard := map[string]any{"query_type": []string{"AAAA"}, "action": "predefined"}
			for k, v := range m {
				if k != "server" {
					guard[k] = v
				}
			}
			built = append(built, guard)
		}
		built = append(built, item)
	}
	all := append(append([]any{}, head...), user...)
	all = append(all, built...)
	final, noIPv6 := tagDNSRemote, d.RemoteNoIPv6
	if d.Final == "direct" {
		final, noIPv6 = tagDNSDirect, d.DirectNoIPv6
	}
	if noIPv6 {
		// Before the fake addresses, or a site would get one of IPv6 all the same.
		all = append(all, map[string]any{"query_type": []string{"AAAA"}, "action": "predefined"})
	}
	if d.FakeIP {
		// After the rules, as the answers they give are real ones: a direct site keeps its own address.
		all = append(all, map[string]any{"query_type": []string{"A", "AAAA"}, "server": tagDNSFake})
	}
	if !settings.IPv6 {
		// First of all, the user's own addresses included: no name gets an IPv6 one, as on the desktop and Android.
		all = append([]any{map[string]any{"query_type": []string{"AAAA"}, "action": "predefined"}}, all...)
	}
	dns["servers"], dns["rules"], dns["final"] = servers, all, final

	if d.NoCache {
		dns["disable_cache"] = true
	}
	if d.NoExpire {
		dns["disable_expire"] = true
	}
	if d.Capacity > 0 {
		// sing-box takes no less than 1024; more than 16384 answers would only fill the extension's memory.
		dns["cache_capacity"] = min(max(d.Capacity, 1024), 16384)
	}
	if d.Reverse {
		dns["reverse_mapping"] = true
	}
	timeout, err := validDuration(d.Timeout)
	if err != nil {
		return nil, fmt.Errorf("тайм-аут запроса DNS: %w", err)
	}
	if timeout != "" {
		dns["timeout"] = timeout
	}
	// sing-box refuses it together with either cache switch.
	if d.Optimistic && !d.NoCache && !d.NoExpire {
		stale, err := validDuration(d.OptimisticTimeout)
		if err != nil {
			return nil, fmt.Errorf("оптимистичный тайм-аут DNS: %w", err)
		}
		dns["optimistic"] = map[string]any{"enabled": true}
		if stale != "" {
			dns["optimistic"] = map[string]any{"enabled": true, "timeout": stale}
		}
	}
	return ruleSets, nil
}

// guardQUIC refuses QUIC (UDP 443) that would go through a server: the browser takes TCP at once, which the
// server's transport carries better (RawlineMobile's block_quic). Direct traffic keeps it.
func guardQUIC(rules []any, from int, finalProxy bool) []any {
	quic := func() map[string]any { return map[string]any{"network": []string{"udp"}, "port": []int{443}} }
	refuse := func(m map[string]any) map[string]any {
		// Without no_drop sing-box stops answering after 50 refusals, and apps wait for a timeout.
		m["action"], m["no_drop"] = "reject", true
		return m
	}
	out := make([]any, 0, len(rules)+4)
	for i, item := range rules {
		rule, _ := item.(map[string]any)
		if to, _ := rule["outbound"].(string); i >= from && to != "" && to != tagDirect {
			match := map[string]any{}
			for k, v := range rule {
				switch k {
				case "action", "outbound", "override_address", "override_port", "tls_fragment", "tls_fragment_fallback_delay", "tls_record_fragment":
				default:
					match[k] = v
				}
			}
			out = append(out, refuse(map[string]any{"type": "logical", "mode": "and", "rules": []any{match, quic()}}))
		}
		out = append(out, item)
	}
	if finalProxy {
		out = append(out, refuse(quic()))
	}
	return out
}

// CheckSettings builds a config with the settings and a made-up server: the app's settings screens show what is
// wrong before a connection fails on it.
func CheckSettings(settingsJSON string) error {
	p, err := ParseLink("trojan://check@192.0.2.1:443?sni=example.com#check")
	if err != nil {
		return err
	}
	settings := DefaultSettings()
	if err := json.Unmarshal([]byte(settingsJSON), &settings); err != nil {
		return err
	}
	_, err = BuildConfig(p, settings)
	return err
}
