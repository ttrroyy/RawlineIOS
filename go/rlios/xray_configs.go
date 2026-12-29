package rlios

// Whole Xray configs, one object or a list of them with "remarks": what panels give Happ and other Xray clients.
// One with a balancer becomes an auto-select group of the balancer's servers, one row in the list, or its servers one by
// one when the user asks for that (RawlineMobile's sub_split_xray_balancers); others become their servers. A server
// that dials through another of the config is a chain of the two. The config's own routing and DNS are not taken.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

var splitBalancers atomic.Bool

// SetSplitBalancers: configs with a balancer are imported as separate servers from now on.
func SetSplitBalancers(on bool) { splitBalancers.Store(on) }

// internalInbounds are inbounds that only carry internal traffic (loopback, dns, api, reverse bridges), never user
// traffic from the tunnel. Rules restricted to these inbounds are skipped when locating the main balancer.
func internalInbounds(cfg map[string]any) map[string]bool {
	internal := map[string]bool{}
	if dns, ok := cfg["dns"].(map[string]any); ok {
		if t := str(dns["tag"]); t != "" {
			internal[t] = true
		}
	}
	if api, ok := cfg["api"].(map[string]any); ok {
		if t := str(api["tag"]); t != "" {
			internal[t] = true
		}
	}
	if outs, ok := cfg["outbounds"].([]any); ok {
		for _, item := range outs {
			out, _ := item.(map[string]any)
			if strings.EqualFold(str(out["protocol"]), "loopback") {
				if settings, ok := out["settings"].(map[string]any); ok {
					if t := str(settings["inboundTag"]); t != "" {
						internal[t] = true
					}
				}
			}
		}
	}
	if rev, ok := cfg["reverse"].(map[string]any); ok {
		if bridges, ok := rev["bridges"].([]any); ok {
			for _, item := range bridges {
				if b, ok := item.(map[string]any); ok {
					if t := str(b["tag"]); t != "" {
						internal[t] = true
					}
				}
			}
		}
	}
	return internal
}

func ruleInboundTags(rule map[string]any) []string {
	switch v := rule["inboundTag"].(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// mainBalancer is the balancer everything goes to: that of the first rule without conditions (RawlineMobile's
// XrayBalancers.pool). nil when a balancer serves only some sites, or a rule before it already takes everything:
// such a config is its servers one by one.
func mainBalancer(cfg map[string]any) map[string]any {
	routing, _ := cfg["routing"].(map[string]any)
	list, _ := routing["balancers"].([]any)
	rules, _ := routing["rules"].([]any)
	internal := internalInbounds(cfg)
	for _, item := range rules {
		rule, _ := item.(map[string]any)
		if rule == nil {
			continue
		}
		plain := true
		for k := range rule {
			switch k {
			case "type", "balancerTag", "outboundTag", "ruleTag", "network", "inboundTag":
			default:
				plain = false
			}
		}
		if !plain {
			continue
		}
		if inTags := ruleInboundTags(rule); len(inTags) > 0 {
			if !slices.ContainsFunc(inTags, func(t string) bool { return !internal[t] }) {
				continue
			}
		}
		if tag := str(rule["balancerTag"]); tag != "" {
			for _, item := range list {
				if b, _ := item.(map[string]any); str(b["tag"]) == tag {
					return b
				}
			}
		}
		if rule["inboundTag"] == nil {
			return nil
		}
	}
	return nil
}

// looksLikeXrayConfig reports whether obj is an Xray config (outbounds with "protocol" and no sing-box "type").
func looksLikeXrayConfig(obj map[string]any) bool {
	list, _ := obj["outbounds"].([]any)
	for _, item := range list {
		out, _ := item.(map[string]any)
		if out != nil && str(out["protocol"]) != "" && out["type"] == nil {
			return true
		}
	}
	return false
}

// fallbackBalancerChain follows balancer["fallbackTag"] -> loopback outbound (settings.inboundTag) -> routing rule -> next balancer,
// returning all selector prefixes across the primary and fallback tiers without duplicates (e.g. Darkbit LTE/auto configs).
func fallbackBalancerSelectors(cfg map[string]any, first map[string]any) []string {
	routing, _ := cfg["routing"].(map[string]any)
	list, _ := routing["balancers"].([]any)
	rules, _ := routing["rules"].([]any)
	balancersByTag := map[string]map[string]any{}
	for _, item := range list {
		if b, _ := item.(map[string]any); str(b["tag"]) != "" {
			balancersByTag[str(b["tag"])] = b
		}
	}
	loopbackInbound := map[string]string{}
	if outs, ok := cfg["outbounds"].([]any); ok {
		for _, item := range outs {
			out, _ := item.(map[string]any)
			if strings.EqualFold(str(out["protocol"]), "loopback") && str(out["tag"]) != "" {
				if settings, ok := out["settings"].(map[string]any); ok {
					if inTag := str(settings["inboundTag"]); inTag != "" {
						loopbackInbound[str(out["tag"])] = inTag
					}
				}
			}
		}
	}
	var selectors []string
	seen := map[string]bool{}
	for cur := first; cur != nil; {
		tag := str(cur["tag"])
		if seen[tag] {
			break
		}
		seen[tag] = true
		for _, s := range balancerSelectors(cur) {
			if !slices.Contains(selectors, s) {
				selectors = append(selectors, s)
			}
		}
		fb := str(cur["fallbackTag"])
		inTag := loopbackInbound[fb]
		if inTag == "" {
			break
		}
		var next map[string]any
		for _, item := range rules {
			rule, _ := item.(map[string]any)
			if rule == nil {
				continue
			}
			if slices.Contains(ruleInboundTags(rule), inTag) {
				if bTag := str(rule["balancerTag"]); bTag != "" {
					next = balancersByTag[bTag]
					break
				}
			}
		}
		cur = next
	}
	return selectors
}

// balancerSelectors: a list of tag beginnings, or a single one as text.
func balancerSelectors(balancer map[string]any) []string {
	switch v := balancer["selector"].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func xrayDialer(out map[string]any) string {
	stream, _ := out["streamSettings"].(map[string]any)
	sockopt, _ := stream["sockopt"].(map[string]any)
	proxy, _ := out["proxySettings"].(map[string]any)
	return firstNonEmpty(str(sockopt["dialerProxy"]), str(proxy["tag"]))
}

// withoutDialer is the outbound as a server of its own: what it dialled through is another member of the chain, or
// an outbound that only cut the TLS hello and is not in this app's config.
func withoutDialer(out map[string]any) map[string]any {
	out = xrayNames(out)
	delete(out, "tag")
	delete(out, "proxySettings")
	delete(out, "sendThrough") // a local address of the computer it came from
	if stream, ok := out["streamSettings"].(map[string]any); ok {
		out["streamSettings"] = streamWithoutDialer(stream)
	}
	return out
}

// streamWithoutDialer is dialThrough undone, XHTTP's download leg included: a dialer left there names an outbound this
// app's config does not have, and Xray refuses to start. An interface is of the computer the server came from. The keys
// are as xrayNames writes them.
func streamWithoutDialer(stream map[string]any) map[string]any {
	stream = copyMap(stream)
	if sockopt, ok := stream["sockopt"].(map[string]any); ok {
		sockopt = copyMap(sockopt)
		delete(sockopt, "dialerProxy")
		delete(sockopt, "interface")
		delete(sockopt, "domainStrategy") // would outrank the core's resolver
		stream["sockopt"] = sockopt
	}
	for _, k := range []string{"xhttpSettings", "splithttpSettings"} {
		xhttp, ok := stream[k].(map[string]any)
		if !ok {
			continue
		}
		xhttp = copyMap(xhttp)
		if extra, ok := xhttp["extra"].(map[string]any); ok {
			xhttp["extra"] = copyMap(extra)
		}
		extra, _ := xhttp["extra"].(map[string]any)
		for _, at := range []map[string]any{xhttp, extra} {
			if leg, ok := at["downloadSettings"].(map[string]any); ok {
				at["downloadSettings"] = streamWithoutDialer(leg)
			}
		}
		stream[k] = xhttp
	}
	return stream
}

// xrayDialing are the Xray outbounds of a list when one of them dials through another outbound, nil when none does.
func xrayDialing(items []any) (list []any) {
	found := false
	for _, item := range items {
		obj, _ := item.(map[string]any)
		obj = xrayNames(obj)
		if _, whole := obj["outbounds"].([]any); whole || obj["type"] != nil || str(obj["protocol"]) == "" || strings.EqualFold(str(obj["protocol"]), "fedarisha") {
			continue
		}
		list = append(list, obj)
		found = found || xrayDialer(obj) != ""
	}
	if !found {
		return nil
	}
	return list
}

// xrayConfigProfiles reads one whole Xray config; ok is false when cfg is not one.
func xrayConfigProfiles(cfg map[string]any) (profiles []Profile, ok bool) {
	list, _ := cfg["outbounds"].([]any)
	byTag, dialed := map[string]map[string]any{}, map[string]bool{} // every outbound; the servers others go through
	var servers []map[string]any
	for _, item := range list {
		out, _ := item.(map[string]any)
		out = xrayNames(out)
		protocol := str(out["protocol"])
		if protocol == "" || out["type"] != nil {
			continue
		}
		ok = true
		if tag := str(out["tag"]); tag != "" {
			byTag[tag] = out
		}
		if !xrayProxyProtocols[strings.ToLower(protocol)] {
			continue
		}
		servers = append(servers, out)
	}
	for _, out := range servers {
		tag, own := xrayDialer(out), str(out["tag"])
		for steps := 0; steps < len(list) && isPassThrough(str(byTag[tag]["protocol"])); steps++ {
			tag = xrayDialer(byTag[tag])
		}
		if tag != "" && tag != own {
			dialed[tag] = true
		}
	}
	shown := servers[:0:0]
	for _, out := range servers {
		if !dialed[str(out["tag"])] {
			shown = append(shown, out)
		}
	}
	remarks := strings.TrimSpace(str(cfg["remarks"]))
	for i, out := range shown {
		label := firstNonEmpty(str(out["tag"]), strconv.Itoa(i+1))
		name := remarks
		switch {
		case remarks == "":
			name = firstNonEmpty(str(out["tag"]), str(out["protocol"]))
		case len(shown) > 1:
			name = remarks + " · " + label
		}
		server := func(name string, out map[string]any) Profile {
			return Profile{Name: name, Type: strings.ToLower(str(out["protocol"])), Xray: withoutDialer(xrayFromStored(out)), Supported: true, Note: "Xray"}
		}
		profiles = append(profiles, throughFront(server(name, out), xrayDialer(out), func(tag string) (frontHop, bool) {
			hop := byTag[tag]
			protocol := strings.ToLower(str(hop["protocol"]))
			if isPassThrough(protocol) {
				return frontHop{pass: true, next: xrayDialer(hop)}, true
			}
			return frontHop{profile: server(tag, hop), next: xrayDialer(hop)}, xrayProxyProtocols[protocol] && tag != str(out["tag"])
		}))
	}
	balancer := mainBalancer(cfg)
	if balancer == nil || splitBalancers.Load() {
		return profiles, ok
	}
	selectors := fallbackBalancerSelectors(cfg, balancer)
	var members []Profile
	for i, out := range shown {
		tag := str(out["tag"])
		if slices.ContainsFunc(selectors, func(s string) bool { return strings.HasPrefix(tag, s) }) {
			profiles[i].Name = firstNonEmpty(tag, profiles[i].Name)
			members = append(members, profiles[i])
		}
	}
	name := firstNonEmpty(remarks, str(balancer["tag"]))
	var fallbackUnsupported *Profile
	if len(members) > 0 {
		first := members[0]
		fallbackUnsupported = &first
	}
	members = slices.DeleteFunc(members, func(p Profile) bool { return !p.Supported })
	switch len(members) {
	case 0:
		if fallbackUnsupported != nil {
			fallbackUnsupported.Name = name
			return []Profile{*fallbackUnsupported}, ok
		}
		return profiles, ok
	case 1:
		members[0].Name = name
		return members, ok
	}
	return []Profile{{Name: name, Type: "urltest", Members: members, Supported: true, Note: "Xray"}}, ok
}

// flatXray is the outbound with its server named directly in "settings": Xray removed the nested vnext and servers
// lists, which panels still write and profiles saved earlier hold. More than one server or user there is left as it
// is, for Xray to refuse. proxySettings, removed too, becomes sockopt.dialerProxy: a server this run does not have
// then fails the connection, where dropping it would dial past the first hop.
func flatXray(out map[string]any) map[string]any {
	out = xrayNames(out)
	if proxy, ok := out["proxySettings"].(map[string]any); ok {
		if xrayDialer(out) == str(proxy["tag"]) && str(proxy["tag"]) != "" {
			out["streamSettings"] = dialThrough(out["streamSettings"], str(proxy["tag"]))
		}
		delete(out, "proxySettings")
	}
	settings, _ := out["settings"].(map[string]any)
	for _, k := range []string{"vnext", "servers"} {
		list, _ := settings[k].([]any)
		if len(list) != 1 {
			continue
		}
		server, _ := list[0].(map[string]any)
		users, _ := server["users"].([]any)
		if len(users) > 1 {
			continue
		}
		settings = copyMap(settings)
		delete(settings, k)
		for key, v := range server {
			if key != "users" {
				settings[key] = v
			}
		}
		if len(users) == 1 {
			user, _ := users[0].(map[string]any)
			for key, v := range user {
				settings[key] = v
			}
		}
		out["settings"] = settings
	}
	if stream, ok := out["streamSettings"].(map[string]any); ok {
		out["streamSettings"] = xrayAcceptedStream(stream)
	}
	return withModernXDNS(withMultiplex(out))
}

// realityFingerprints: REALITY servers since Xray 26.7 refuse a hello without X25519MLKEM768, which these presets lack;
// the closest browser that sends it works with old and new servers alike (RawlineMobile's REALITY_MODERN_FINGERPRINT).
// The last two Xray itself refuses there.
var realityFingerprints = map[string]string{"ios": "safari", "edge": "chrome", "qq": "chrome", "360": "chrome", "android": "chrome",
	"unsafe": "chrome", "hellogolang": "chrome"}

// xrayAcceptedStream puts right what Xray, or a REALITY server, would refuse in a stream: a profile from a link, a
// config or the editor alike, the download leg included.
func xrayAcceptedStream(stream map[string]any) map[string]any {
	stream = copyMap(stream)
	if strings.TrimSpace(str(stream["method"])) == "" {
		delete(stream, "method") // Xray takes an empty one for a name it does not know
	}
	if reality, ok := stream["realitySettings"].(map[string]any); ok {
		if now := realityFingerprints[strings.ToLower(str(reality["fingerprint"]))]; now != "" {
			reality = copyMap(reality)
			reality["fingerprint"] = now
			stream["realitySettings"] = reality
		}
	}
	for _, k := range []string{"xhttpSettings", "splithttpSettings", "wsSettings", "httpupgradeSettings"} {
		s, ok := stream[k].(map[string]any)
		if !ok {
			continue
		}
		s = copyMap(s)
		stream[k] = s
		if k == "xhttpSettings" || k == "splithttpSettings" {
			xhttpNames(s)
			if extra, ok := s["extra"].(map[string]any); ok {
				extra = copyMap(extra)
				s["extra"] = extra
				xhttpNames(extra)
				hostOfHeaders(extra, s)
			}
		}
		hostOfHeaders(s, s)
	}
	return stream
}

// hostOfHeaders moves a Host header to the host field: Xray refuses it among the headers.
func hostOfHeaders(from, to map[string]any) {
	headers, ok := from["headers"].(map[string]any)
	if !ok {
		return
	}
	headers = copyMap(headers)
	for name, v := range headers {
		if strings.EqualFold(strings.TrimSpace(name), "host") {
			if str(to["host"]) == "" {
				to["host"] = strings.TrimSpace(str(v))
			}
			delete(headers, name)
		}
	}
	from["headers"] = headers
}

// xhttpNames gives an XHTTP block's fields the names and types Xray reads: the session's keys were renamed, and some
// panels write the switches as text or numbers.
func xhttpNames(s map[string]any) {
	for before, now := range map[string]string{"sessionPlacement": "sessionIDPlacement", "sessionKey": "sessionIDKey"} {
		if v, ok := s[before]; ok {
			if s[now] == nil {
				s[now] = v
			}
			delete(s, before)
		}
	}
	for _, k := range []string{"noGRPCHeader", "noSSEHeader", "xPaddingObfsMode"} {
		if v, ok := s[k]; ok {
			if _, isBool := v.(bool); !isBool {
				s[k] = truthy(fmt.Sprint(v))
			}
		}
	}
	if leg, ok := s["downloadSettings"].(map[string]any); ok {
		s["downloadSettings"] = xrayAcceptedStream(leg)
	}
}

// withMultiplex moves a VLESS or VMess outbound's "mux" to settings.multiplex, where Xray reads it now (it ignores
// the old block with a warning), and gives a multiplex written before Xray 26.12.22 the fields' new names. -1 was
// "not through the mux" and 0 streams Xray's 8. UDP without a pool of its own now rides the TCP one, so kept out of
// a TCP mux it gets a connection per flow: 1.
func withMultiplex(out map[string]any) map[string]any {
	if protocol := strings.ToLower(str(out["protocol"])); protocol != "vless" && protocol != "vmess" {
		return out
	}
	settings, _ := out["settings"].(map[string]any)
	if own, ok := settings["multiplex"].(map[string]any); ok {
		own = copyMap(own)
		for before, now := range map[string]string{"concurrency": "maxInnerConns", "xudpConcurrency": "xudpMaxInnerConns"} {
			if v, ok := own[before]; ok {
				if own[now] == nil {
					own[now] = v
				}
				delete(own, before)
			}
		}
		settings = copyMap(settings)
		settings["multiplex"], out["settings"] = own, settings
	}
	mux, ok := out["mux"].(map[string]any)
	if !ok {
		return out
	}
	delete(out, "mux")
	settings = copyMap(settings)
	if on, _ := mux["enabled"].(bool); !on || settings["multiplex"] != nil {
		return out
	}
	streams, udp := int(num(mux["concurrency"])), int(num(mux["xudpConcurrency"]))
	if streams == 0 {
		streams = 8
	}
	if udp < 0 && streams > 0 {
		udp = 1
	}
	if streams < 0 && udp <= 0 {
		return out // neither goes through it
	}
	multiplex := map[string]any{"maxInnerConns": max(streams, 0), "xudpMaxInnerConns": max(udp, 0)}
	if n := int(num(mux["maxConnections"])); n > 0 {
		multiplex["maxConnections"] = n
	}
	stream, _ := out["streamSettings"].(map[string]any)
	// Xray refuses "skip" on XDRIVE, where nothing may leave the mux.
	network := xrayNetwork(stream)
	if v := str(mux["xudpProxyUDP443"]); v != "" && (v != "skip" || network != "xdrive") {
		multiplex["xudpProxyUDP443"] = v
	}
	settings["multiplex"], out["settings"] = multiplex, settings
	return out
}
