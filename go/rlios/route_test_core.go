package rlios

// The route tester (RawlineMobile's RouteTesterActivity, the desktop's "Route path lookup"): walks a built
// config's route rules for one made-up connection and says which rule takes it and where it goes. Remote
// rule-sets cannot be read offline; a rule that needs one is reported as not judged and passed over.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// RouteStep is one rule the tester looked at.
type RouteStep struct {
	Index   int    `json:"index"`
	Rule    string `json:"rule"`
	Matched bool   `json:"matched"`
	Note    string `json:"note,omitempty"`
}

// RouteVerdict is where the connection goes: Outbound is a tag ("proxy", "direct") or the action ("reject",
// "hijack-dns"); Rule is the index of the rule that decided, -1 for the route's final.
type RouteVerdict struct {
	Outbound  string      `json:"outbound"`
	Rule      int         `json:"rule"`
	Addresses []string    `json:"addresses,omitempty"`
	Steps     []RouteStep `json:"steps"`
}

// RouteTest walks configJSON's route rules for a connection to host:port over network ("tcp"/"udp") whose
// sniffed protocol is protocol (may be empty). A host name is resolved for the IP rules, as sing-box does
// when a rule needs the address.
func RouteTest(configJSON, host string, port int, network, protocol string) (string, error) {
	var cfg struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
			Final string           `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return "", fmt.Errorf("config: %w", err)
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return "", fmt.Errorf("no address")
	}
	if network == "" {
		network = "tcp"
	}
	var addrs []netip.Addr
	domain := ""
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		addrs = []netip.Addr{a.Unmap()}
	} else {
		domain = host
	}
	resolved := false
	resolve := func() {
		if resolved || domain == "" {
			return
		}
		resolved = true
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", domain)
		if err == nil {
			for _, ip := range ips {
				addrs = append(addrs, ip.Unmap())
			}
		}
	}
	verdict := RouteVerdict{Outbound: cfg.Route.Final, Rule: -1}
	if verdict.Outbound == "" {
		verdict.Outbound = tagDirect
	}
	sniffed := false
	for i, rule := range cfg.Route.Rules {
		step := RouteStep{Index: i, Rule: describeRule(rule)}
		action, _ := rule["action"].(string)
		if action == "sniff" && len(conditionKeys(rule)) == 0 {
			sniffed = true
			step.Note = "sniffing"
			verdict.Steps = append(verdict.Steps, step)
			continue
		}
		proto := ""
		if sniffed {
			proto = protocol
		}
		matched, note := matchRule(rule, domain, &addrs, resolve, port, network, proto)
		step.Matched, step.Note = matched, note
		verdict.Steps = append(verdict.Steps, step)
		if !matched {
			continue
		}
		switch action {
		case "", "route":
			verdict.Outbound, _ = rule["outbound"].(string)
		case "sniff", "resolve", "route-options":
			continue
		default:
			verdict.Outbound = action
		}
		verdict.Rule = i
		break
	}
	for _, a := range addrs {
		verdict.Addresses = append(verdict.Addresses, a.String())
	}
	out, err := json.Marshal(verdict)
	return string(out), err
}

var conditionNames = []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "ip_is_private",
	"port", "port_range", "network", "protocol", "rule_set", "inbound", "ip_version", "network_type", "network_is_expensive", "type"}

func conditionKeys(rule map[string]any) []string {
	var keys []string
	for _, k := range conditionNames {
		if _, ok := rule[k]; ok {
			keys = append(keys, k)
		}
	}
	return keys
}

func describeRule(rule map[string]any) string {
	var parts []string
	for _, k := range conditionKeys(rule) {
		v := rule[k]
		switch t := v.(type) {
		case []any:
			items := make([]string, 0, len(t))
			for _, x := range t {
				items = append(items, fmt.Sprint(x))
			}
			if len(items) > 4 {
				items = append(items[:4], fmt.Sprintf("…+%d", len(t)-4))
			}
			parts = append(parts, k+"="+strings.Join(items, ","))
		default:
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}
	if inv, _ := rule["invert"].(bool); inv {
		parts = append(parts, "invert")
	}
	target, _ := rule["outbound"].(string)
	if a, _ := rule["action"].(string); a != "" && a != "route" {
		target = a
	}
	if len(parts) == 0 {
		return "→ " + target
	}
	return strings.Join(parts, " ") + " → " + target
}

func strs(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case float64: // "port": 443
		return []string{strconv.FormatFloat(t, 'f', -1, 64)}
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	return nil
}

// matchRule follows sing-box's default rule: the domain items match together (any of them), so do the IP
// items, and every group present must match; invert flips the result.
func matchRule(rule map[string]any, domain string, addrs *[]netip.Addr, resolve func(), port int, network, protocol string) (bool, string) {
	if len(conditionKeys(rule)) == 0 {
		return true, ""
	}
	if rule["type"] == "logical" {
		// The guard against QUIC (guardQUIC): a rule's own conditions and UDP 443.
		list, _ := rule["rules"].([]any)
		for _, item := range list {
			part, _ := item.(map[string]any)
			if ok, note := matchRule(part, domain, addrs, resolve, port, network, protocol); !ok {
				return false, note
			}
		}
		return true, ""
	}
	if inbound := strs(rule["inbound"]); len(inbound) > 0 && !slices.Contains(inbound, "tun-in") {
		return false, ""
	}
	if _, ok := rule["rule_set"]; ok {
		return false, "remote rule-set: not judged offline"
	}
	for _, k := range []string{"network_type", "network_is_expensive"} {
		if _, ok := rule[k]; ok {
			return false, "depends on the network: not judged"
		}
	}
	ok := true
	hasDomain := false
	domainHit := false
	for _, k := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex"} {
		values := strs(rule[k])
		if len(values) == 0 {
			continue
		}
		hasDomain = true
		if domain == "" {
			continue
		}
		for _, v := range values {
			v = strings.ToLower(v)
			switch k {
			case "domain":
				domainHit = domainHit || domain == v
			case "domain_suffix":
				s := strings.TrimPrefix(v, ".")
				domainHit = domainHit || domain == s || strings.HasSuffix(domain, "."+s)
			case "domain_keyword":
				domainHit = domainHit || strings.Contains(domain, v)
			case "domain_regex":
				if re, err := regexp.Compile(v); err == nil && re.MatchString(domain) {
					domainHit = true
				}
			}
		}
	}
	hasIP := false
	ipHit := false
	cidrs := strs(rule["ip_cidr"])
	private, _ := rule["ip_is_private"].(bool)
	if len(cidrs) > 0 || private {
		hasIP = true
		resolve()
		for _, a := range *addrs {
			if private && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()) {
				ipHit = true
			}
			for _, c := range cidrs {
				if p, err := netip.ParsePrefix(c); err == nil && p.Contains(a) {
					ipHit = true
				} else if ip, err := netip.ParseAddr(c); err == nil && ip == a {
					ipHit = true
				}
			}
		}
	}
	// sing-box puts domain and IP items into one group: either may match.
	if hasDomain || hasIP {
		ok = domainHit || ipHit
	}
	// Ports and port ranges are one group too.
	if ports, ranges := strs(rule["port"]), strs(rule["port_range"]); ok && len(ports)+len(ranges) > 0 {
		hit := false
		for _, p := range ports {
			if n, err := strconv.ParseFloat(p, 64); err == nil && int(n) == port {
				hit = true
			}
		}
		for _, r := range ranges {
			// "1000:2000", "1000:" or ":2000"; sing-box refuses anything else.
			from, to, isRange := strings.Cut(r, ":")
			a, b := 0, 65535
			var errA, errB error
			if from != "" {
				a, errA = strconv.Atoi(from)
			}
			if to != "" {
				b, errB = strconv.Atoi(to)
			}
			if isRange && errA == nil && errB == nil && port >= a && port <= b {
				hit = true
			}
		}
		ok = hit
	}
	if networks := strs(rule["network"]); ok && len(networks) > 0 {
		hit := false
		for _, n := range networks {
			hit = hit || n == network
		}
		ok = hit
	}
	if protocols := strs(rule["protocol"]); ok && len(protocols) > 0 {
		hit := false
		for _, p := range protocols {
			hit = hit || p == protocol
		}
		ok = hit
	}
	if version := strs(rule["ip_version"]); ok && len(version) > 0 {
		resolve()
		hit := false
		for _, a := range *addrs {
			hit = hit || a.Is6() == (version[0] == "6")
		}
		ok = hit
	}
	if inv, _ := rule["invert"].(bool); inv {
		ok = !ok
	}
	return ok, ""
}
