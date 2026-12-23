package rlios

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// The xdns mask's resolvers: Xray keeps them as objects with "addrs" ("udp://1.1.1.1:53"), the screens as one a line.

// xdnsAddress completes a typed resolver: without a scheme it is UDP, without a port 53.
func xdnsAddress(line string) string {
	line = strings.TrimSpace(line)
	scheme, rest, ok := strings.Cut(line, "://")
	if !ok {
		scheme, rest = "udp", line
	}
	if scheme != "udp" && scheme != "tcp" {
		return line
	}
	if a, err := netip.ParseAddr(strings.Trim(rest, "[]")); err == nil {
		rest = netip.AddrPortFrom(a, 53).String()
	} else if rest != "" && !strings.Contains(rest, ":") {
		rest += ":53"
	}
	return scheme + "://" + rest
}

// XDNSResolverLines gives the mask's resolvers (a JSON array) as lines, XDNSResolversFromLines the array back.
func XDNSResolverLines(resolversJSON string) string {
	var list []any
	_ = json.Unmarshal([]byte(resolversJSON), &list)
	var lines []string
	for _, item := range list {
		if text, ok := item.(string); ok {
			lines = append(lines, text)
			continue
		}
		m, _ := item.(map[string]any)
		addrs, _ := m["addrs"].([]any)
		for _, a := range addrs {
			lines = append(lines, strings.TrimSuffix(strings.TrimPrefix(str(a), "udp://"), ":53"))
		}
	}
	return strings.Join(lines, "\n")
}

func XDNSResolversFromLines(text, oldJSON string) string {
	var old []map[string]any
	_ = json.Unmarshal([]byte(oldJSON), &old)
	own := map[string]map[string]any{} // a resolver that stays keeps its settings
	for _, m := range old {
		addrs, _ := m["addrs"].([]any)
		for _, a := range addrs {
			own[xdnsAddress(str(a))] = m
		}
	}
	var plain []any
	list := []any{}
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == ',' }) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		address := xdnsAddress(line)
		if !strings.HasPrefix(address, "https://") {
			plain = append(plain, address)
			continue
		}
		m := copyMap(own[address])
		if m["tlsConfig"] == nil {
			// Xray's DoH dialer needs the name.
			if u, err := url.Parse(address); err == nil {
				m["tlsConfig"] = map[string]any{"serverName": u.Hostname()}
			}
		}
		m["addrs"] = []any{address}
		list = append(list, m)
	}
	if len(plain) > 0 {
		list = slices.Insert(list, 0, any(map[string]any{"addrs": plain}))
	}
	b, _ := json.Marshal(list)
	return string(b)
}

// upgradeXDNS turns the lists 3x-ui wrote before Xray 26.10 (domains as "name:type", resolvers as "name+udp://ip:port"
// or {type, settings.addr}) into the ones Xray reads now; it refuses the old ones.
func upgradeXDNS(settings map[string]any) map[string]any {
	oldDomains, _ := settings["domains"].([]any)
	oldResolvers, _ := settings["resolvers"].([]any)
	domains, resolvers := []any{}, []any{}
	listed := map[string]bool{}
	legacy := func(text string) {
		name, kind := strings.TrimSpace(text), ""
		if i := strings.LastIndex(name, ":"); i >= 0 {
			name, kind = name[:i], strings.ToLower(name[i+1:])
		}
		name = strings.Trim(name, ".")
		record, ok := map[string]int{"": 16, "txt": 16, "a": 1, "aaaa": 28}[kind]
		if name == "" || !ok || listed[strings.ToLower(name)] {
			return
		}
		listed[strings.ToLower(name)] = true
		domains = append(domains, map[string]any{"names": []any{name}, "types": []any{record}, "edns0": 1232})
	}
	changed := false
	for _, item := range oldDomains {
		if text, ok := item.(string); ok {
			changed = true
			legacy(text)
			continue
		}
		m, _ := item.(map[string]any)
		m = copyMap(m)
		names, _ := m["names"].([]any)
		if name := strings.TrimSpace(str(m["name"])); m["name"] != nil {
			changed = true
			delete(m, "name")
			if name != "" && !slices.Contains(names, any(name)) {
				names = append([]any{name}, names...)
			}
			m["names"] = names
		}
		for _, name := range names {
			listed[strings.ToLower(str(name))] = true
		}
		domains = append(domains, m)
	}
	for _, item := range oldResolvers {
		if text, ok := item.(string); ok {
			changed = true
			if domain, address, ok := strings.Cut(text, "+udp://"); ok {
				legacy(domain)
				resolvers = append(resolvers, map[string]any{"addrs": []any{xdnsAddress(address)}})
			} else if text = strings.TrimSpace(text); text != "" { // a line this app's form saved before 0.1.8
				resolvers = append(resolvers, map[string]any{"addrs": []any{xdnsAddress(text)}})
			}
			continue
		}
		m, _ := item.(map[string]any)
		if m["addrs"] == nil {
			changed = true
			own, _ := m["settings"].(map[string]any)
			if kind, address := strings.ToLower(str(m["type"])), str(own["addr"]); address != "" && (kind == "udp" || kind == "tcp") {
				resolvers = append(resolvers, map[string]any{"addrs": []any{kind + "://" + address}})
			}
			continue
		}
		resolvers = append(resolvers, m)
	}
	if !changed {
		return settings
	}
	settings = copyMap(settings)
	settings["domains"] = domains
	if len(resolvers) > 0 {
		settings["resolvers"] = resolvers
	} else {
		delete(settings, "resolvers")
	}
	return settings
}

// withModernXDNS is an Xray outbound whose xdns mask, if it has one, is in today's shape.
func withModernXDNS(out map[string]any) map[string]any {
	stream, _ := out["streamSettings"].(map[string]any)
	mask, _ := stream["finalmask"].(map[string]any)
	udp, _ := mask["udp"].([]any)
	for i, item := range udp {
		m, _ := item.(map[string]any)
		settings, _ := m["settings"].(map[string]any)
		if m["type"] != "xdns" || settings == nil {
			continue
		}
		udp, m, mask, stream = slices.Clone(udp), copyMap(m), copyMap(mask), copyMap(stream)
		m["settings"] = upgradeXDNS(settings)
		udp[i], mask["udp"], stream["finalmask"], out["streamSettings"] = m, udp, mask, stream
	}
	return out
}
