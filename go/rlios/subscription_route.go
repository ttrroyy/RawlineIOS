package rlios

// A subscription's own routing (RawlineMobile's SubscriptionRoute): a Happ routing profile from the "routing"
// header or a happ://routing/add|onadd/<base64 or JSON> line of the body. On iOS it becomes rules of the
// tunnel config while a server of that subscription runs; DNS settings from the provider are never used.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ProviderRoute is the routing a subscription provides.
type ProviderRoute struct {
	Name        string `json:"name,omitempty"`
	GlobalProxy bool   `json:"global_proxy"`
	// DefaultBlock refuses what no rule matched (a route profile's default outbound "block", RawlineMobile's
	// OutboundIds.BLOCK); a provider's routing never sets it.
	DefaultBlock bool        `json:"default_block,omitempty"`
	Rules        []RouteRule `json:"rules"`
	Dropped      int         `json:"dropped,omitempty"`
	// Where the provider keeps the lists its categories come from (provider_geo.go).
	GeoIPURL   string `json:"geoip_url,omitempty"`
	GeoSiteURL string `json:"geosite_url,omitempty"`
}

// RouteRule sends what matches to "direct", "proxy" or "block".
type RouteRule struct {
	Action        string   `json:"action"`
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
	IPIsPrivate   bool     `json:"ip_is_private,omitempty"`
	RuleSet       []string `json:"rule_set,omitempty"`
	// The fields below come from the user's own route profiles (RawlineMobile's RouteRule); a provider's
	// routing never sets them.
	Name string `json:"name,omitempty"`
	// Disabled rules stay in the profile but are left out of the config.
	Disabled bool `json:"disabled,omitempty"`
	// Port holds ports ("443") and ranges ("1000:2000").
	Port []string `json:"port,omitempty"`
	// Network is "tcp", "udp" or empty for both.
	Network string `json:"network,omitempty"`
	// Protocol is what sniffing found: tls, http, quic, bittorrent, dns, stun…
	Protocol []string `json:"protocol,omitempty"`
	// Invert matches what the conditions do not.
	Invert bool `json:"invert,omitempty"`
	// IPVersion is 4, 6 or 0 for both; NetworkType holds wifi, cellular, ethernet, other; Expensive matches while
	// the network is one iOS calls expensive (mobile data, a hotspot).
	IPVersion   int      `json:"ip_version,omitempty"`
	NetworkType []string `json:"network_type,omitempty"`
	Expensive   bool     `json:"network_is_expensive,omitempty"`
	// How a "block" rule refuses: "" or default, drop, reply; NoDrop keeps answering after many refusals.
	RejectMethod string `json:"reject_method,omitempty"`
	NoDrop       bool   `json:"no_drop,omitempty"`
	// Options of the connections a direct or proxy rule takes.
	OverrideAddress   string `json:"override_address,omitempty"`
	OverridePort      int    `json:"override_port,omitempty"`
	TLSFragment       bool   `json:"tls_fragment,omitempty"`
	TLSRecordFragment bool   `json:"tls_record_fragment,omitempty"`
	// Server is the id of the server a "proxy" rule goes through instead of the selected one
	// (Settings.RouteServers); empty for the selected server.
	Server string `json:"server,omitempty"`
	// outbound is the tag Server runs under in this config (addRouteServers).
	outbound string
}

func (r RouteRule) empty() bool {
	return len(r.Domain)+len(r.DomainSuffix)+len(r.DomainKeyword)+len(r.DomainRegex)+len(r.IPCIDR)+len(r.RuleSet)+
		len(r.Port)+len(r.Protocol)+len(r.NetworkType)+r.IPVersion == 0 && !r.IPIsPrivate && !r.Expensive && r.Network == ""
}

var routingLineRe = regexp.MustCompile(`(?im)^\s*[a-z]+://routing/\S*`)

// ProviderRouteValue picks the routing the subscription carries: the header, else ("off" carries nothing) the
// first routing link of the body.
func ProviderRouteValue(header, body string) string {
	if header != "" && !strings.EqualFold(header, "off") {
		return header
	}
	// A base64 body is read decoded, as RawlineMobile's ProviderRouting.subscription does.
	if text := strings.TrimSpace(body); !strings.Contains(text, "://") && !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		if decoded, ok := decodeBase64(strings.Join(strings.Fields(text), "")); ok && strings.Contains(decoded, "://") {
			body = decoded
		}
	}
	if m := routingLineRe.FindString(body); m != "" {
		return strings.TrimSpace(m)
	}
	return header
}

func happValue(obj map[string]any, key string) (any, bool) {
	for k, v := range obj {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func happList(v any) []string {
	switch x := v.(type) {
	case []any:
		var out []string
		for _, i := range x {
			if s, ok := i.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		var out []string
		for _, s := range strings.Split(x, ",") {
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func isCIDROrIP(s string) bool {
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	return net.ParseIP(s) != nil
}

// ParseProviderRoute reads a Happ routing profile; "" (nil) when there is nothing to use.
func ParseProviderRoute(value string) (*ProviderRoute, error) {
	text := strings.TrimSpace(value)
	if text == "" || strings.EqualFold(text, "off") {
		return nil, nil
	}
	if i := strings.Index(strings.ToLower(text), "://routing/"); i >= 0 {
		rest := text[i+len("://routing/"):]
		verb, payload, _ := strings.Cut(rest, "/")
		verb = strings.ToLower(strings.TrimSpace(verb))
		if verb == "off" {
			return nil, nil
		}
		if verb != "add" && verb != "onadd" {
			return nil, fmt.Errorf("unknown routing link action %q", verb)
		}
		decoded, err := url.PathUnescape(payload)
		if err != nil {
			decoded = payload
		}
		text = strings.TrimSpace(decoded)
		if text == "" {
			return nil, nil
		}
	}
	if !strings.HasPrefix(text, "{") {
		b, err := subBase64(text)
		if err != nil {
			b, err = base64.StdEncoding.DecodeString(text)
		}
		if err != nil {
			return nil, errors.New("the routing profile is not valid base64")
		}
		text = string(b)
	}
	var obj map[string]any
	if json.Unmarshal([]byte(text), &obj) != nil {
		return nil, errors.New("the routing profile is not a JSON object")
	}
	known := false
	for _, k := range []string{"Name", "GlobalProxy", "DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp"} {
		if _, ok := happValue(obj, k); ok {
			known = true
		}
	}
	if !known {
		return nil, errors.New("the routing profile is not in the Happ format")
	}
	route := &ProviderRoute{GlobalProxy: true}
	if v, ok := happValue(obj, "Name"); ok {
		route.Name, _ = v.(string)
		route.Name = strings.TrimSpace(route.Name)
	}
	if v, ok := happValue(obj, "GlobalProxy"); ok {
		switch x := v.(type) {
		case bool:
			route.GlobalProxy = x
		case string:
			route.GlobalProxy = !strings.EqualFold(strings.TrimSpace(x), "false")
		}
	}
	for key, to := range map[string]*string{"Geoipurl": &route.GeoIPURL, "Geositeurl": &route.GeoSiteURL} {
		v, _ := happValue(obj, key)
		if u, err := url.Parse(strings.TrimSpace(str(v))); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			*to = u.String()
		}
	}
	var order []string
	seen := map[string]bool{}
	add := func(w string) {
		if (w == "block" || w == "proxy" || w == "direct") && !seen[w] {
			seen[w] = true
			order = append(order, w)
		}
	}
	if v, ok := happValue(obj, "RouteOrder"); ok {
		var words []string
		if list, isList := v.([]any); isList {
			words = happList(list)
		} else if s, isString := v.(string); isString {
			words = regexp.MustCompile(`[^A-Za-z]+`).Split(s, -1)
		}
		for _, w := range words {
			add(strings.ToLower(strings.TrimSpace(w)))
		}
	}
	for _, w := range []string{"block", "proxy", "direct"} {
		add(w)
	}
	keys := map[string][2]string{"block": {"BlockSites", "BlockIp"}, "proxy": {"ProxySites", "ProxyIp"}, "direct": {"DirectSites", "DirectIp"}}
	for _, action := range order {
		site := RouteRule{Action: action}
		ip := RouteRule{Action: action}
		private := false
		for i, key := range keys[action] {
			v, _ := happValue(obj, key)
			for _, raw := range happList(v) {
				e := strings.TrimSpace(raw)
				if e == "" {
					continue
				}
				if strings.HasPrefix(e, "!") || strings.Contains(e, "@") {
					route.Dropped++
					continue
				}
				if (strings.Contains(e, ".") || strings.Contains(e, ":")) && isCIDROrIP(e) {
					ip.IPCIDR = append(ip.IPCIDR, e)
					continue
				}
				prefix, value, hasColon := strings.Cut(e, ":")
				if !hasColon {
					if i == 1 {
						route.Dropped++
					} else {
						site.DomainKeyword = append(site.DomainKeyword, strings.ToLower(e))
					}
					continue
				}
				prefix, value = strings.ToLower(strings.TrimSpace(prefix)), strings.TrimSpace(value)
				switch {
				case value == "":
					route.Dropped++
				case prefix == "geoip" && strings.EqualFold(value, "private"):
					private = true
				case prefix == "geosite" && geoName.MatchString(strings.ToLower(value)):
					site.RuleSet = append(site.RuleSet, prefix+"-"+strings.ToLower(value))
				case prefix == "geoip" && geoName.MatchString(strings.ToLower(value)):
					ip.RuleSet = append(ip.RuleSet, prefix+"-"+strings.ToLower(value))
				case prefix == "domain":
					site.DomainSuffix = append(site.DomainSuffix, strings.ToLower(value))
				case prefix == "full":
					site.Domain = append(site.Domain, strings.ToLower(value))
				case prefix == "regexp":
					site.DomainRegex = append(site.DomainRegex, value)
				case prefix == "keyword":
					site.DomainKeyword = append(site.DomainKeyword, strings.ToLower(value))
				default:
					route.Dropped++
				}
			}
		}
		if private {
			route.Rules = append(route.Rules, RouteRule{Action: action, IPIsPrivate: true})
		}
		// The two lists are alternatives; keeping them in one default rule
		// would require both a domain match and an address match.
		for _, rule := range []RouteRule{site, ip} {
			if !rule.empty() {
				route.Rules = append(route.Rules, rule)
			}
		}
	}
	return route, nil
}

var geoName = regexp.MustCompile(`^[a-z0-9!@._-]+$`)

// splitCachedHappRoute upgrades already-imported Happ routes from older builds.
func splitCachedHappRoute(route *ProviderRoute) *ProviderRoute {
	copyRoute := *route
	copyRoute.Rules = nil
	for _, r := range route.Rules {
		site, ip := r, r
		site.IPCIDR, site.IPIsPrivate, site.RuleSet = nil, false, nil
		ip.Domain, ip.DomainSuffix, ip.DomainKeyword, ip.DomainRegex, ip.RuleSet = nil, nil, nil, nil, nil
		for _, tag := range r.RuleSet {
			if strings.HasPrefix(tag, "geoip-") {
				ip.RuleSet = append(ip.RuleSet, tag)
			} else {
				site.RuleSet = append(site.RuleSet, tag)
			}
		}
		// Only split the shape generated by the legacy Happ importer, never
		// rules with manually added connection predicates or an inverted match.
		if !site.empty() && !ip.empty() && !r.Invert && r.Network == "" && len(r.Port)+len(r.Protocol)+len(r.NetworkType)+r.IPVersion == 0 && !r.Expensive {
			copyRoute.Rules = append(copyRoute.Rules, site, ip)
		} else {
			copyRoute.Rules = append(copyRoute.Rules, r)
		}
	}
	return &copyRoute
}

// ParseProviderRouteJSON is ParseProviderRoute for the app: the route as JSON, "" when there is none.
func ParseProviderRouteJSON(header, body string) (string, error) {
	route, err := ParseProviderRoute(ProviderRouteValue(header, body))
	if err != nil || route == nil {
		return "", err
	}
	b, _ := json.Marshal(route)
	return string(b), nil
}

// geoRuleSet is the rule-set a rule names: one of the catalogue (rule_sets.go), an https address of its own, or
// else SagerNet's published one for geosite-X / geoip-X.
func geoRuleSet(tag string, mirror int) (map[string]any, error) {
	if link := ruleSetLink(tag); link != "" {
		return remoteRuleSet(tag, mirrorLink(link, mirror))
	}
	if strings.HasPrefix(tag, "https://") {
		return remoteRuleSet(tag, tag)
	}
	if !geoTag(tag) {
		return nil, fmt.Errorf("неизвестный набор правил «%s»: выберите имя из списка или укажите https-адрес файла .srs", tag)
	}
	repo := "sing-geosite"
	if strings.HasPrefix(tag, "geoip-") {
		repo = "sing-geoip"
	}
	return remoteRuleSet(tag, mirrorLink("https://raw.githubusercontent.com/SagerNet/"+repo+"/rule-set/"+tag+".srs", mirror))
}

// providerRouteRules turns a provider's routing into route rules and the rule-sets they need.
func providerRouteRules(route *ProviderRoute, have map[string]bool, mirror int) (rules, ruleSets []any, err error) {
	for _, r := range route.Rules {
		if r.Disabled || r.empty() {
			continue
		}
		rule := map[string]any{}
		if r.IPIsPrivate {
			rule["ip_is_private"] = true
		}
		for k, v := range map[string][]string{"domain": r.Domain, "domain_suffix": r.DomainSuffix,
			"domain_keyword": r.DomainKeyword, "domain_regex": r.DomainRegex, "ip_cidr": r.IPCIDR, "rule_set": r.RuleSet,
			"protocol": r.Protocol, "network_type": r.NetworkType} {
			if len(v) > 0 {
				rule[k] = v
			}
		}
		if r.Network != "" {
			rule["network"] = r.Network
		}
		if r.IPVersion != 0 {
			rule["ip_version"] = r.IPVersion
		}
		if r.Expensive {
			rule["network_is_expensive"] = true
		}
		if r.Invert {
			rule["invert"] = true
		}
		if len(r.Port) > 0 {
			ports, ranges, err := routePorts(r.Port)
			if err != nil {
				return nil, nil, fmt.Errorf("rule %q: %w", r.Name, err)
			}
			if len(ports) > 0 {
				rule["port"] = ports
			}
			if len(ranges) > 0 {
				rule["port_range"] = ranges
			}
		}
		for _, tag := range r.RuleSet {
			if have[tag] {
				continue
			}
			rs, err := providerGeoSet(route, tag), error(nil)
			if rs == nil {
				rs, err = geoRuleSet(tag, mirror)
			}
			if err != nil {
				return nil, nil, err
			}
			have[tag] = true
			ruleSets = append(ruleSets, rs)
		}
		switch r.Action {
		case "block":
			rule["action"] = "reject"
			switch r.RejectMethod {
			case "drop", "reply":
				rule["method"] = r.RejectMethod
			}
			if r.NoDrop && r.RejectMethod != "drop" {
				rule["no_drop"] = true
			}
			rules = append(rules, rule)
			continue
		case "direct":
			rule["outbound"] = tagDirect
		default:
			rule["outbound"] = firstNonEmpty(r.outbound, tagProxy)
		}
		if r.OverrideAddress != "" {
			rule["override_address"] = r.OverrideAddress
		}
		if r.OverridePort != 0 {
			if r.OverridePort < 1 || r.OverridePort > 65535 {
				return nil, nil, fmt.Errorf("rule %q: bad port %d", r.Name, r.OverridePort)
			}
			rule["override_port"] = r.OverridePort
		}
		// The core takes one of the two.
		if r.TLSFragment {
			rule["tls_fragment"] = true
		} else if r.TLSRecordFragment {
			rule["tls_record_fragment"] = true
		}
		rules = append(rules, rule)
	}
	return rules, ruleSets, nil
}

// routePorts splits a rule's ports into sing-box's port numbers and "from:to" ranges.
func routePorts(values []string) (ports []int, ranges []string, err error) {
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if from, to, ok := strings.Cut(strings.ReplaceAll(v, "-", ":"), ":"); ok {
			// sing-box's port_range takes an open end too: ":2000" (up to) and "1000:" (from).
			from, to = strings.TrimSpace(from), strings.TrimSpace(to)
			a, errA := strconv.Atoi(from)
			b, errB := strconv.Atoi(to)
			switch {
			case from == "" && to != "" && errB == nil && b >= 1 && b <= 65535:
				ranges = append(ranges, fmt.Sprintf(":%d", b))
			case to == "" && from != "" && errA == nil && a >= 1 && a <= 65535:
				ranges = append(ranges, fmt.Sprintf("%d:", a))
			case errA == nil && errB == nil && a >= 1 && b <= 65535 && a <= b:
				ranges = append(ranges, fmt.Sprintf("%d:%d", a, b))
			default:
				return nil, nil, fmt.Errorf("bad port range %q", v)
			}
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			return nil, nil, fmt.Errorf("bad port %q", v)
		}
		ports = append(ports, n)
	}
	return ports, ranges, nil
}
