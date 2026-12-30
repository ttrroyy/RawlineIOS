package rlios

import (
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/netip"
	"strings"
)

// The search for a working WARP address and for DNS tunnel resolvers (Rawline's scanner). It runs in the app's own
// process (finder_core.go), never in the extension. What Cloudflare answers on, as Rawline's WarpPresets.h has it.
var (
	warpWireGuardRanges = []string{"162.159.192.0/24", "162.159.195.0/24", "188.114.96.0/22", "2606:4700:d0::/64", "2606:4700:d1::/64"}
	warpWireGuardPorts  = []uint16{2408, 500, 1701, 4500}
	warpWireGuardMore   = []uint16{854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968, 987,
		988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956,
		7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886}
	warpMasqueRanges = []string{"162.159.198.0/24", "162.159.199.0/24", "2606:4700:103::1/128", "2606:4700:103::2/128",
		"2606:4700:104::1/128", "2606:4700:104::2/128"}
	warpMasquePrimaryPorts = []uint16{443, 500, 1701, 4500}
	warpMasquePorts        = []uint16{443, 2408, 500, 1701, 4500, 4443, 8443, 8095}
)

// warpAddresses picks count different random addresses, the ranges taking turns.
func warpAddresses(ranges []string, ipv6 bool, count int) []netip.Addr {
	var prefixes []netip.Prefix
	for _, r := range ranges {
		if p := netip.MustParsePrefix(r); ipv6 == p.Addr().Is6() {
			prefixes = append(prefixes, p)
		}
	}
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for try := 0; len(prefixes) > 0 && len(out) < count && try < count*8; try++ {
		p := prefixes[try%len(prefixes)]
		b := p.Addr().AsSlice()
		for i := range b {
			if keep := min(max(p.Bits()-i*8, 0), 8); keep < 8 {
				b[i] |= byte(rand.IntN(256)) & (0xff >> keep)
			}
		}
		addr, _ := netip.AddrFromSlice(b)
		// The network, broadcast and .1 (a plain CDN edge for MASQUE over TCP) addresses are no WARP servers.
		if last := b[len(b)-1]; addr.Is4() && (last < 2 || last == 255) || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	return out
}

// warpTargets is every address with every port in random order.
func warpTargets(addresses []netip.Addr, ports []uint16) []netip.AddrPort {
	var out []netip.AddrPort
	for _, port := range ports {
		for _, a := range addresses {
			out = append(out, netip.AddrPortFrom(a, port))
		}
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// withWarpTarget is the WARP profile on another address. junk puts AmneziaWG's packets in front of the handshake: WARP
// ignores them, and filters that know plain WireGuard miss it.
func withWarpTarget(p Profile, target netip.AddrPort, junk bool) (Profile, error) {
	if p.Outbound == nil || len(p.Members) > 0 || !isWarp(p) {
		return Profile{}, errors.New("это не профиль WARP")
	}
	out := copyMap(p.Outbound)
	host, port := target.Addr().String(), int(target.Port())
	if out["type"] == "masque" {
		out["server"], out["server_port"] = host, port
	} else {
		peers, _ := out["peers"].([]any)
		if len(peers) == 0 {
			return Profile{}, errors.New("в профиле WARP нет сервера")
		}
		peer, _ := peers[0].(map[string]any)
		peer = copyMap(peer)
		peer["address"], peer["port"] = host, port
		out["peers"] = append([]any{peer}, peers[1:]...)
		if _, has := out["amnezia_wg"]; junk && !has {
			out["amnezia_wg"] = map[string]any{"jc": 4, "jmin": 40, "jmax": 70}
			p.Type = "amneziawg"
		}
	}
	p.Outbound, p.Link = out, ""
	return p, nil
}

// WarpWithAddress is the WARP profile's JSON on the address the search found ("host:port").
func WarpWithAddress(profileJSON, address string, junk bool) (string, error) {
	var p Profile
	if err := json.Unmarshal([]byte(profileJSON), &p); err != nil {
		return "", errors.New("profile: " + err.Error())
	}
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return "", err
	}
	if p, err = withWarpTarget(p, target, junk); err != nil {
		return "", err
	}
	b, err := json.Marshal(p)
	return string(b), err
}

// xdnsSettingsOf is the xdns mask's settings of an Xray mKCP server, nil without one.
func xdnsSettingsOf(p Profile) map[string]any {
	stream, _ := p.Xray["streamSettings"].(map[string]any)
	mask, _ := stream["finalmask"].(map[string]any)
	udp, _ := mask["udp"].([]any)
	for _, item := range udp {
		if m, _ := item.(map[string]any); m["type"] == "xdns" {
			settings, _ := m["settings"].(map[string]any)
			return settings
		}
	}
	return nil
}

// resolverSearch is the probe of a DNS tunnel profile: its protocol, and the config the core's probe reads.
func resolverSearch(p Profile) (protocol, config string, err error) {
	var doc map[string]any
	switch {
	case p.Outbound != nil && (p.Outbound["type"] == "dnstt" || p.Outbound["type"] == "masterdns"):
		var one proxySet
		if err := one.add(p, tagProxy, ""); err != nil {
			return "", "", err
		}
		protocol = str(p.Outbound["type"])
		for _, item := range one.outbounds {
			if out, _ := item.(map[string]any); out["type"] == protocol {
				doc = out
			}
		}
	case xdnsSettingsOf(p) != nil:
		protocol, doc = "xdns", upgradeXDNS(xdnsSettingsOf(p))
	}
	if doc == nil {
		return "", "", errors.New("поиск резолверов работает для DNSTT, VayDNS, MasterDNS и XDNS")
	}
	b, err := json.Marshal(doc)
	return protocol, string(b), err
}

// CanFindResolvers tells whether the profile is a DNS tunnel the search knows.
func CanFindResolvers(profileJSON string) bool {
	var p Profile
	if json.Unmarshal([]byte(profileJSON), &p) != nil {
		return false
	}
	return p.Outbound != nil && (p.Outbound["type"] == "dnstt" || p.Outbound["type"] == "masterdns") || xdnsSettingsOf(p) != nil
}

// ProfileWithResolvers is the DNS tunnel profile's JSON on the resolvers of text, one a line.
func ProfileWithResolvers(profileJSON, text string) (string, error) {
	var p Profile
	if err := json.Unmarshal([]byte(profileJSON), &p); err != nil {
		return "", errors.New("profile: " + err.Error())
	}
	lines := strings.Fields(text)
	if len(lines) == 0 {
		return "", errors.New("нет резолверов")
	}
	switch {
	case xdnsSettingsOf(p) != nil:
		old, _ := json.Marshal(xdnsSettingsOf(p)["resolvers"])
		var list []any
		_ = json.Unmarshal([]byte(XDNSResolversFromLines(strings.Join(lines, "\n"), string(old))), &list)
		xdnsSettingsOf(p)["resolvers"] = list
	case p.Outbound != nil && p.Outbound["type"] == "dnstt":
		old, _ := json.Marshal(p.Outbound["resolvers"])
		var list []any
		if err := json.Unmarshal([]byte(ResolversFromLines(strings.Join(lines, "\n"), string(old))), &list); err != nil {
			return "", err
		}
		// Repeating a cut answer over TCP is one switch of the profile, kept on each resolver.
		for _, item := range list {
			if m, _ := item.(map[string]any); strings.Contains(string(old), `"tcp_fallback":true`) && m["type"] == "udp" {
				m["tcp_fallback"] = true
			}
		}
		out := copyMap(p.Outbound)
		out["resolvers"] = list
		p.Outbound = out
	case p.Outbound != nil && p.Outbound["type"] == "masterdns":
		list, err := masterDNSResolverList(lines)
		if err != nil {
			return "", err
		}
		out := copyMap(p.Outbound)
		out["resolvers"] = list
		p.Outbound = out
	default:
		return "", errors.New("это не DNS-туннель")
	}
	p.Link = ""
	b, err := json.Marshal(p)
	return string(b), err
}

// resolverEntries reads a resolver list: an address, "address:port" or a range a line, # starts a comment.
func resolverEntries(text string) []resolverRange {
	var out []resolverRange
	for _, line := range strings.Split(strings.ReplaceAll(text, ",", "\n"), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if r, isRange, err := parseResolverRange(line); isRange {
			if err == nil {
				out = append(out, r)
			}
			continue
		}
		if a, err := netip.ParseAddrPort(line); err == nil {
			out = append(out, resolverRange{prefix: netip.PrefixFrom(a.Addr(), a.Addr().BitLen()), port: int(a.Port())})
		} else if a, err := netip.ParseAddr(strings.Trim(line, "[]")); err == nil {
			out = append(out, resolverRange{prefix: netip.PrefixFrom(a, a.BitLen())})
		}
	}
	return out
}
