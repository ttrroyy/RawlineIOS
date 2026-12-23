package rlios

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// RawlineMobile's RouteShare: route profiles as rawline://route/<base64url JSON> links the phone and desktop apps
// read, and rawline://remoteroute/<base64 lines> lists of profile addresses.

const (
	routeLinkPrefix       = "rawline://route/"
	remoteRouteLinkPrefix = "rawline://remoteroute/"
	routeShareKind        = "rawline-route-profile"
	oldRouteShareKind     = "throne-route-profile"
)

// routeImport is what ParseRouteShare gives the app.
type routeImport struct {
	Profile  *ProviderRoute `json:"profile,omitempty"`
	Warnings []string       `json:"warnings,omitempty"`
	// Named is false for a bare rule list, which has no name or default outbound.
	Named  bool          `json:"named"`
	Remote []remoteRoute `json:"remote,omitempty"`
	// The profile's own DNS servers, when it has them.
	RemoteDNS string `json:"remote_dns,omitempty"`
	DirectDNS string `json:"direct_dns,omitempty"`
}

type remoteRoute struct {
	URL  string `json:"url"`
	Name string `json:"name"`
}

// RouteShareLink is the profile (the app's route profile JSON) as a rawline://route link. serversJSON is
// {"server id": "name"}; a rule whose server is not in it is left out.
func RouteShareLink(profileJSON, serversJSON string) (string, error) {
	var profile struct {
		ProviderRoute
		RemoteDNS string `json:"remote_dns"`
		DirectDNS string `json:"direct_dns"`
	}
	if err := json.Unmarshal([]byte(profileJSON), &profile); err != nil {
		return "", err
	}
	servers := map[string]string{}
	json.Unmarshal([]byte(serversJSON), &servers)
	outbound := "direct"
	if profile.DefaultBlock {
		outbound = "block"
	} else if profile.GlobalProxy {
		outbound = "proxy"
	}
	rules := []any{}
	for _, r := range profile.Rules {
		m := map[string]any{"name": r.Name, "type": "custom", "action": "route"}
		switch {
		case r.Action == "block":
			m["action"] = "reject"
			if r.RejectMethod != "" {
				m["method"] = r.RejectMethod
			}
			if r.NoDrop && r.RejectMethod != "drop" {
				m["no_drop"] = true
			}
		case r.Action == "direct":
			m["outbound"] = "direct"
		case r.Action == "warp_bypass":
			m["outbound"] = "warp-bypass"
		case r.Server != "":
			name := servers[r.Server]
			if name == "" {
				continue
			}
			m["outbound"] = name
		default:
			m["outbound"] = "proxy"
		}
		if r.Disabled {
			m["disabled"] = true
		}
		put := func(key string, values []string) {
			if len(values) > 0 {
				m[key] = values
			}
		}
		put("domain", r.Domain)
		put("domain_suffix", r.DomainSuffix)
		put("domain_keyword", r.DomainKeyword)
		put("domain_regex", r.DomainRegex)
		put("ip_cidr", r.IPCIDR)
		put("rule_set", r.RuleSet)
		put("network_type", r.NetworkType)
		// The other apps' protocol field holds one name.
		if len(r.Protocol) > 1 {
			for _, p := range r.Protocol {
				one := map[string]any{}
				for k, v := range m {
					one[k] = v
				}
				addRouteShareRest(one, r)
				one["protocol"] = p
				rules = append(rules, one)
			}
			continue
		} else if len(r.Protocol) == 1 {
			m["protocol"] = r.Protocol[0]
		}
		addRouteShareRest(m, r)
		rules = append(rules, m)
	}
	root := map[string]any{"kind": routeShareKind, "v": 1, "name": profile.Name, "default_outbound": outbound, "rules": rules}
	if profile.RemoteDNS != "" || profile.DirectDNS != "" {
		d := DefaultSettings()
		direct := firstNonEmpty(profile.DirectDNS, "localhost")
		if direct == "local" {
			direct = "localhost"
		}
		root["dns"] = map[string]any{"remote_dns": firstNonEmpty(profile.RemoteDNS, d.RemoteDNS), "direct_dns": direct,
			"dns_final_out": "remote", "enable_dns_routing": true}
	}
	b, err := json.Marshal(root)
	if err != nil {
		return "", err
	}
	return routeLinkPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func addRouteShareRest(m map[string]any, r RouteRule) {
	ports, ranges, _ := routePorts(r.Port)
	if len(ports) > 0 {
		m["port"] = ports
	}
	if len(ranges) > 0 {
		m["port_range"] = ranges
	}
	flag := func(key string, on bool) {
		if on {
			m[key] = true
		}
	}
	flag("ip_is_private", r.IPIsPrivate)
	flag("invert", r.Invert)
	flag("network_is_expensive", r.Expensive)
	if r.Network != "" {
		m["network"] = r.Network
	}
	if r.IPVersion != 0 {
		m["ip_version"] = r.IPVersion
	}
	if r.Action != "block" {
		flag("tls_fragment", r.TLSFragment)
		flag("tls_record_fragment", r.TLSRecordFragment)
		if r.OverrideAddress != "" {
			m["override_address"] = r.OverrideAddress
		}
		if r.OverridePort != 0 {
			m["override_port"] = r.OverridePort
		}
	}
}

// ParseRouteShare reads what a route profile is shared as: a rawline://route or remoteroute link (throne:// too),
// a provider's routing link, the JSON of any of these, bare or in base64, or a bare list of rules. serversJSON is
// {"server name": "id"}. A rule this app cannot express is left out with a warning, never widened.
func ParseRouteShare(text, serversJSON string) (string, error) {
	servers := map[string]string{}
	json.Unmarshal([]byte(serversJSON), &servers)
	out, err := parseRouteShare(text, servers)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(out)
	return string(b), err
}

func parseRouteShare(text string, servers map[string]string) (*routeImport, error) {
	input := strings.TrimSpace(text)
	if len(input) > 8 && strings.EqualFold(input[:9], "throne://") {
		input = "rawline://" + input[9:]
	}
	lower := strings.ToLower(input)
	if strings.HasPrefix(lower, remoteRouteLinkPrefix) {
		return parseRemoteRoutes(linkPayload(input[len(remoteRouteLinkPrefix):]))
	}
	if strings.HasPrefix(lower, routeLinkPrefix) {
		input = linkPayload(input[len(routeLinkPrefix):])
	} else if strings.Contains(lower, "://routing/") {
		route, err := ParseProviderRoute(input)
		if err != nil {
			return nil, err
		}
		if route == nil {
			return nil, errors.New("ссылка выключает маршрутизацию: это действует только для подписки")
		}
		return &routeImport{Profile: route, Named: route.Name != ""}, nil
	}
	if input == "" {
		return nil, errors.New("пустой профиль")
	}
	var doc any
	if json.Unmarshal([]byte(input), &doc) != nil {
		decoded, ok := decodeBase64(strings.Join(strings.Fields(input), ""))
		if !ok || json.Unmarshal([]byte(decoded), &doc) != nil {
			return nil, errors.New("это не профиль маршрутизации: нужна ссылка rawline://route, base64 или JSON")
		}
	}
	out := &routeImport{Profile: &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{}}}
	list, isList := doc.([]any)
	if root, ok := doc.(map[string]any); ok {
		if kind := str(root["kind"]); kind != routeShareKind && kind != oldRouteShareKind {
			return nil, errors.New("это не профиль маршрутизации Rawline")
		}
		if raw, _ := root["raw"].(bool); raw {
			return nil, errors.New("необработанный профиль настольной версии здесь не поддерживается")
		}
		out.Named = true
		out.Profile.Name = str(root["name"])
		switch v := str(root["default_outbound"]); v {
		case "", "proxy":
		case "direct":
			out.Profile.GlobalProxy = false
		case "block":
			out.Profile.DefaultBlock = true
		default:
			out.Warnings = append(out.Warnings, "Исходящий по умолчанию «"+v+"» не поддерживается, взят proxy")
		}
		if dns, ok := root["dns"].(map[string]any); ok {
			out.RemoteDNS, out.DirectDNS = importedDNS(str(dns["remote_dns"])), importedDNS(str(dns["direct_dns"]))
		}
		list, _ = root["rules"].([]any)
	} else if !isList {
		return nil, errors.New("это не профиль маршрутизации")
	}
	for i, item := range list {
		m, ok := item.(map[string]any)
		name := fmt.Sprintf("rule_%d", i+1)
		if !ok {
			out.Warnings = append(out.Warnings, fmt.Sprintf("Правило %d пропущено: это не объект", i+1))
			continue
		}
		name = firstNonEmpty(str(m["name"]), name)
		rule, note, err := importRouteRule(m, servers)
		if err != nil {
			out.Warnings = append(out.Warnings, "Правило «"+name+"» пропущено: "+err.Error())
			continue
		}
		if note != "" {
			out.Warnings = append(out.Warnings, "Правило «"+name+"»: "+note)
		}
		if rule != nil {
			rule.Name = name
			out.Profile.Rules = append(out.Profile.Rules, *rule)
		}
	}
	if isList && len(out.Profile.Rules) == 0 {
		return nil, errors.New("в списке нет правил, которые работают на iOS")
	}
	return out, nil
}

func linkPayload(text string) string {
	if i := strings.IndexAny(text, "?#"); i >= 0 {
		text = text[:i]
	}
	if s, err := url.PathUnescape(text); err == nil {
		return s
	}
	return text
}

// importedDNS takes the first of a list (this app asks one server) and drops one it cannot use.
func importedDNS(address string) string {
	address, _, _ = strings.Cut(address, ",")
	address = strings.TrimSpace(address)
	if address == "localhost" {
		address = "local"
	}
	if _, err := dnsServer("x", address, ""); err != nil {
		return ""
	}
	return address
}

func parseRemoteRoutes(payload string) (*routeImport, error) {
	data, ok := decodeBase64(payload)
	if !ok {
		return nil, errors.New("ссылка повреждена")
	}
	out := &routeImport{}
	for _, line := range strings.Split(data, "\n") {
		link, name, _ := strings.Cut(strings.TrimSpace(line), "#")
		u, err := url.Parse(link)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Scheme, "https") {
			continue
		}
		if s, err := url.PathUnescape(name); err == nil {
			name = s
		}
		out.Remote = append(out.Remote, remoteRoute{URL: link, Name: firstNonEmpty(name, u.Hostname())})
	}
	if len(out.Remote) == 0 {
		return nil, errors.New("в ссылке нет адресов профилей (https)")
	}
	return out, nil
}

// importRouteRule reads one shared rule; nil without an error for one the tunnel does by itself.
func importRouteRule(m map[string]any, servers map[string]string) (*RouteRule, string, error) {
	r := &RouteRule{}
	note := ""
	action, outbound := firstNonEmpty(str(m["action"]), "route"), m["outbound"]
	if n, ok := outbound.(float64); ok {
		outbound = map[int]string{-1: "proxy", -2: "direct", -3: "block", -4: "dns_out"}[int(n)]
	}
	to, _ := outbound.(string)
	switch action {
	case "reject":
		r.Action = "block"
	case "route", "bypass":
		switch to {
		case "", "proxy":
			r.Action = "proxy"
		case "direct", "bypass":
			r.Action = "direct"
		case "warp-bypass":
			r.Action = "warp_bypass"
		case "block":
			r.Action = "block"
		case "dns_out":
			return nil, "", nil
		default:
			r.Action = "proxy"
			if id := servers[to]; id != "" {
				r.Server = id
			} else {
				// As on Android: the main server, and the user is told.
				note = "сервер «" + to + "» не найден, взят proxy"
			}
		}
	case "hijack-dns", "sniff":
		// The tunnel always sniffs and takes DNS over, ahead of the profile's rules.
		return nil, "", nil
	default:
		return nil, "", fmt.Errorf("действие %s не поддерживается", action)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := m[k]
		items := shareStrings(v)
		one := ""
		if len(items) > 0 {
			one = items[0]
		}
		on, _ := v.(bool)
		if len(items) == 0 && !on {
			continue // empty or off: no condition
		}
		switch k {
		case "name", "action", "outbound":
		case "type":
			if strings.HasPrefix(one, "simple_process") || one == "endpoint_preferred_by" || one == "logical" {
				return nil, "", fmt.Errorf("вид %s не работает на iOS", one)
			}
		case "disabled":
			r.Disabled = on
		case "domain":
			r.Domain = items
		case "domain_suffix":
			r.DomainSuffix = items
		case "domain_keyword":
			r.DomainKeyword = items
		case "domain_regex":
			r.DomainRegex = items
		case "ip_cidr":
			r.IPCIDR = items
		case "ip_is_private":
			r.IPIsPrivate = on
		case "rule_set":
			for _, tag := range items {
				if !strings.HasPrefix(tag, "https://") && ruleSetLink(tag) == "" && !geoTag(tag) {
					return nil, "", fmt.Errorf("неизвестный набор правил %s", tag)
				}
			}
			r.RuleSet = items
		case "port", "port_range":
			if _, _, err := routePorts(items); err != nil {
				return nil, "", err
			}
			r.Port = append(r.Port, items...)
		case "network":
			if len(items) == 1 {
				if one != "tcp" && one != "udp" {
					return nil, "", fmt.Errorf("сеть %s не поддерживается", one)
				}
				r.Network = one
			}
		case "protocol":
			r.Protocol = items
		case "ip_version":
			if one != "4" && one != "6" {
				return nil, "", fmt.Errorf("версия IP %s", one)
			}
			r.IPVersion = int(one[0] - '0')
		case "network_type":
			r.NetworkType = items
		case "network_is_expensive":
			r.Expensive = on
		case "invert":
			r.Invert = on
		case "method", "reject_method":
			r.RejectMethod = one
		case "no_drop":
			r.NoDrop = on
		case "override_address":
			r.OverrideAddress = one
		case "override_port":
			fmt.Sscanf(one, "%d", &r.OverridePort)
		case "tls_fragment":
			r.TLSFragment = on || one == "segment"
			r.TLSRecordFragment = one == "record"
		case "tls_record_fragment":
			r.TLSRecordFragment = on
		case "tls_fragment_fallback_delay", "tls_spoof", "tls_spoof_method", "strategy", "override_destination", "sniffers":
			// Options of how, not of what: the rule keeps its meaning without them.
		default:
			return nil, "", fmt.Errorf("условие %s не работает на iOS", k)
		}
	}
	return r, note, nil
}

func geoTag(tag string) bool {
	return strings.HasPrefix(tag, "geosite-") || strings.HasPrefix(tag, "geoip-")
}

func shareStrings(v any) []string {
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	var out []string
	for _, x := range list {
		switch t := x.(type) {
		case string:
			if t = strings.TrimSpace(t); t != "" {
				out = append(out, t)
			}
		case float64:
			out = append(out, fmt.Sprintf("%.0f", t))
		}
	}
	return out
}
