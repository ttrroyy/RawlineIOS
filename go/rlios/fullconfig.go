package rlios

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// A sing-box full config (RawlineMobile's Custom "fullconfig"): the whole core config of a profile, run as
// written except for what would open a port on the device or write a file (custom.cpp
// stripSingBoxExposure). The tunnel's own TUN inbound, a DNS server and the memory guard are added when
// missing, as ConfigGenerator.buildLeased does in VPN mode.

const typeFullConfig = "fullconfig"

// isFullConfig: an object with outbounds and inbounds, route or dns is a whole config, not one outbound.
func isFullConfig(obj map[string]any) bool {
	if _, ok := obj["outbounds"].([]any); !ok {
		return false
	}
	for _, k := range []string{"inbounds", "route", "dns"} {
		if _, ok := obj[k]; ok {
			return true
		}
	}
	return false
}

// localInbound: what stays reachable only from this device's own stack.
func localInbound(in map[string]any) bool {
	return in["type"] == "tun"
}

func fullConfigRun(p Profile, settings Settings) (RunConfig, error) {
	if p.Config == nil {
		return RunConfig{}, errors.New("full config: empty")
	}
	raw, err := json.Marshal(p.Config)
	if err != nil {
		return RunConfig{}, err
	}
	var core map[string]any
	if err := json.Unmarshal(raw, &core); err != nil {
		return RunConfig{}, err
	}
	var inbounds []any
	haveTun := false
	if list, ok := core["inbounds"].([]any); ok {
		for _, item := range list {
			if in, ok := item.(map[string]any); ok && localInbound(in) {
				// The extension hands its own utun to the core: one TUN, no interface name.
				if haveTun {
					continue
				}
				delete(in, "interface_name")
				adaptTun(in)
				haveTun = true
				inbounds = append(inbounds, in)
			}
		}
	}
	if !haveTun {
		// IPv6 is claimed either way, or iOS would send it past the tunnel (see BuildConfig).
		address := []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}
		tun := map[string]any{"type": "tun", "tag": "tun-in", "address": address, "auto_route": true}
		if settings.MTU > 0 {
			tun["mtu"] = settings.MTU
		}
		inbounds = append([]any{tun}, inbounds...)
	}
	core["inbounds"] = inbounds
	dns, _ := core["dns"].(map[string]any)
	if dns == nil {
		dns = map[string]any{}
	}
	if servers, _ := dns["servers"].([]any); len(servers) == 0 {
		dns["servers"] = []any{map[string]any{"type": "udp", "tag": tagDNSDirect, "server": "1.1.1.1"}}
	}
	core["dns"] = dns
	route, _ := core["route"].(map[string]any)
	if route == nil {
		route = map[string]any{}
	}
	route["auto_detect_interface"] = true
	if !settings.IPv6 {
		// IPv6 off: the tunnel takes IPv6 and refuses it, as the app's own config does.
		// After the config's own hijack-dns rules, when it has any (the last of them): DNS to the
		// tunnel's IPv6 address is still answered by each.
		dns["strategy"] = "ipv4_only"
		rules, _ := route["rules"].([]any)
		at := 0
		for i, r := range rules {
			if m, ok := r.(map[string]any); ok && str(m["action"]) == "hijack-dns" {
				at = i + 1
			}
		}
		reject := map[string]any{"ip_version": 6, "action": "reject"}
		route["rules"] = append(append(append([]any{}, rules[:at]...), reject), rules[at:]...)
	}
	if _, ok := route["default_domain_resolver"]; !ok {
		// Outbound hostnames (the proxy's own server) resolve directly: a server that goes through a
		// proxy or a fake-ip one would loop. The config's own direct server, else the system resolver.
		resolver := ""
		servers, _ := dns["servers"].([]any)
		for _, item := range servers {
			s, _ := item.(map[string]any)
			typ := str(s["type"])
			if typ == "" && s != nil && str(s["address"]) != "" && str(s["address"]) != "fakeip" {
				typ = "legacy" // the pre-1.12 form, address only
			}
			if s != nil && str(s["tag"]) != "" && str(s["detour"]) == "" && typ != "fakeip" && typ != "" {
				resolver = str(s["tag"])
				if typ == "local" {
					break
				}
			}
		}
		if resolver == "" {
			resolver = "rl-local"
			dns["servers"] = append(servers, map[string]any{"type": "local", "tag": resolver})
		}
		route["default_domain_resolver"] = map[string]any{"server": resolver}
	}
	core["route"] = route
	// Ports and files: services and certificate providers listen; log output, the cache file and the
	// debug listener write or open. The memory guard is the extension's own.
	core["services"] = []any{map[string]any{"type": "oom-killer", "tag": "oom-killer"}}
	delete(core, "certificate_providers")
	if log, ok := core["log"].(map[string]any); ok {
		delete(log, "output")
	}
	if _, ok := core["experimental"].(map[string]any); !ok && settings.Stats && settings.APISecret != "" {
		core["experimental"] = map[string]any{} // the statistics screen's API goes in it below
	}
	if exp, ok := core["experimental"].(map[string]any); ok {
		delete(exp, "clash_api")
		if api, ok := exp["v2ray_api"].(map[string]any); ok && str(api["listen"]) != "" {
			delete(exp, "v2ray_api")
		}
		if dbg, ok := exp["debug"].(map[string]any); ok {
			delete(dbg, "listen")
		}
		if cache, ok := exp["cache_file"].(map[string]any); ok {
			cache["path"] = "cache.db"
		}
		if settings.Stats && settings.APISecret != "" {
			exp["clash_api"] = map[string]any{"external_controller": "127.0.0.1:" + itoa(StatsAPIPort), "secret": settings.APISecret}
		}
	}
	if list, ok := core["network_namespaces"].([]any); ok {
		for _, item := range list {
			if ns, ok := item.(map[string]any); ok {
				delete(ns, "pid_file")
			}
		}
	}
	modernFragments(core)
	return RunConfig{Core: core}, nil
}
func itoa(n int) string { return strconv.Itoa(n) }

// adaptTun fits a config's own TUN inbound to the extension: the core is built without gVisor (sing-tun's
// system stack), routes come from auto_route through NetworkExtension, the utun MTU stays within what an
// extension carries well, and IPv6 is claimed so iOS does not send it past the tunnel.
func adaptTun(in map[string]any) {
	if str(in["type"]) != "tun" {
		return
	}
	if stack := str(in["stack"]); stack == "gvisor" || stack == "mixed" {
		delete(in, "stack")
	}
	in["auto_route"] = true
	if mtu, ok := in["mtu"].(float64); ok && (mtu > 4064 || mtu < 1280) {
		delete(in, "mtu")
	}
	var address []any
	switch a := in["address"].(type) {
	case []any:
		address = a
	case string:
		address = []any{a}
	}
	for _, key := range []string{"inet4_address", "inet6_address"} {
		switch a := in[key].(type) {
		case []any:
			address = append(address, a...)
		case string:
			address = append(address, a)
		}
		delete(in, key)
	}
	have4, have6 := false, false
	for _, a := range address {
		if strings.Contains(str(a), ":") {
			have6 = true
		} else if str(a) != "" {
			have4 = true
		}
	}
	if !have4 {
		address = append(address, "172.19.0.1/30")
	}
	if !have6 {
		address = append(address, "fdfe:dcba:9876::1/126")
	}
	in["address"] = address
}
