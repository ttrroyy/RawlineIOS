package rlios

// Whole Xray configs, one object or a list of them with "remarks": what panels give Happ and other Xray clients.
// Each becomes its servers, those of a balancer one by one (RawlineMobile's XrayBalancers.split); a server that
// dials through another of the config is a chain of the two. The config's own routing and DNS are not taken.

import (
	"strconv"
	"strings"
)

func xrayDialer(out map[string]any) string {
	stream, _ := out["streamSettings"].(map[string]any)
	sockopt, _ := stream["sockopt"].(map[string]any)
	proxy, _ := out["proxySettings"].(map[string]any)
	return firstNonEmpty(str(sockopt["dialerProxy"]), str(proxy["tag"]))
}

// withoutDialer is the outbound as a server of its own: what it dialled through is another member of the chain, or
// an outbound that only cut the TLS hello and is not in this app's config.
func withoutDialer(out map[string]any) map[string]any {
	out = copyMap(out)
	delete(out, "tag")
	delete(out, "proxySettings")
	stream, ok := out["streamSettings"].(map[string]any)
	if !ok {
		return out
	}
	sockopt, ok := stream["sockopt"].(map[string]any)
	if !ok {
		return out
	}
	stream, sockopt = copyMap(stream), copyMap(sockopt)
	delete(sockopt, "dialerProxy")
	delete(sockopt, "domainStrategy") // would outrank the core's resolver
	stream["sockopt"], out["streamSettings"] = sockopt, stream
	return out
}

// xrayConfigProfiles reads one whole Xray config; ok is false when cfg is not one.
func xrayConfigProfiles(cfg map[string]any) (profiles []Profile, ok bool) {
	list, _ := cfg["outbounds"].([]any)
	byTag, dialed := map[string]map[string]any{}, map[string]bool{} // every outbound; the servers others go through
	var servers []map[string]any
	for _, item := range list {
		out, _ := item.(map[string]any)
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
			return Profile{Name: name, Type: strings.ToLower(str(out["protocol"])), Xray: withoutDialer(out), Supported: true, Note: "Xray"}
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
	return profiles, ok
}

// flatXray is the outbound with its server named directly in "settings": Xray removed the nested vnext and servers
// lists, which panels still write and profiles saved earlier hold. More than one server or user there is left as it
// is, for Xray to refuse. proxySettings, removed too, becomes sockopt.dialerProxy: a server this run does not have
// then fails the connection, where dropping it would dial past the first hop.
func flatXray(out map[string]any) map[string]any {
	out = copyMap(out)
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
	return withModernXDNS(withMultiplex(out))
}

// withMultiplex moves a VLESS or VMess outbound's "mux" to settings.multiplex, where Xray reads it now (it ignores
// the old block with a warning). -1 was "not through the mux" and 0 streams Xray's 8. UDP without a pool of its own
// now rides the TCP one, so kept out of a TCP mux it gets a connection per flow: 1.
func withMultiplex(out map[string]any) map[string]any {
	mux, ok := out["mux"].(map[string]any)
	if protocol := strings.ToLower(str(out["protocol"])); !ok || protocol != "vless" && protocol != "vmess" {
		return out
	}
	delete(out, "mux")
	settings, _ := out["settings"].(map[string]any)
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
	multiplex := map[string]any{"concurrency": max(streams, 0), "xudpConcurrency": max(udp, 0)}
	if n := int(num(mux["maxConnections"])); n > 0 {
		multiplex["maxConnections"] = n
	}
	stream, _ := out["streamSettings"].(map[string]any)
	// Xray refuses "skip" on XDRIVE, where nothing may leave the mux.
	if v := str(mux["xudpProxyUDP443"]); v != "" && (v != "skip" || str(stream["network"]) != "xdrive") {
		multiplex["xudpProxyUDP443"] = v
	}
	settings["multiplex"], out["settings"] = multiplex, settings
	return out
}
