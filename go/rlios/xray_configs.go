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
	byTag, dialed := map[string]map[string]any{}, map[string]bool{}
	var servers []map[string]any
	for _, item := range list {
		out, _ := item.(map[string]any)
		protocol := str(out["protocol"])
		if protocol == "" || out["type"] != nil {
			continue
		}
		ok = true
		if !xrayProxyProtocols[strings.ToLower(protocol)] {
			continue
		}
		servers = append(servers, out)
		if tag := str(out["tag"]); tag != "" {
			byTag[tag] = out
		}
	}
	for _, out := range servers {
		if tag := xrayDialer(out); byTag[tag] != nil && tag != str(out["tag"]) {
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
		// The way to the server, its first hop first; a loop of dialers ends at the server it returns to.
		hops, seen := []Profile{server(name, out)}, map[string]bool{str(out["tag"]): true}
		for next := byTag[xrayDialer(out)]; next != nil && !seen[str(next["tag"])]; next = byTag[xrayDialer(next)] {
			seen[str(next["tag"])] = true
			hops = append([]Profile{server(str(next["tag"]), next)}, hops...)
		}
		if len(hops) == 1 {
			profiles = append(profiles, hops[0])
			continue
		}
		profiles = append(profiles, Profile{Name: name, Type: "chain", Members: hops, Supported: true, Note: "Xray"})
	}
	return profiles, ok
}

// flatXray is the outbound with its server named directly in "settings": Xray removed the nested vnext and servers
// lists, which panels still write and profiles saved earlier hold. Their first server and user are the ones used.
func flatXray(out map[string]any) map[string]any {
	out = copyMap(out)
	delete(out, "proxySettings") // removed too; a chain dials through sockopt.dialerProxy
	settings, _ := out["settings"].(map[string]any)
	for _, k := range []string{"vnext", "servers"} {
		list, ok := settings[k].([]any)
		if !ok {
			continue
		}
		settings = copyMap(settings)
		delete(settings, k)
		out["settings"] = settings
		if len(list) == 0 {
			continue
		}
		server, _ := list[0].(map[string]any)
		for key, v := range server {
			if key != "users" {
				settings[key] = v
			}
		}
		if users, _ := server["users"].([]any); len(users) > 0 {
			user, _ := users[0].(map[string]any)
			for key, v := range user {
				settings[key] = v
			}
		}
	}
	return out
}
