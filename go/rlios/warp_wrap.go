package rlios

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The global WARP (Rawline's "Enable WARP"): the selected server's traffic leaves through Cloudflare, WARP itself
// going through that server. A rule with the action "warp_bypass" takes the server alone.

// tagNoWarp is the selected server behind WARP; the screens name every "proxy-…" tag by the selected server.
const tagNoWarp = "proxy-server"

// IsWarp tells whether the profile's own traffic leaves through WARP: it is one, or its chain ends in one.
func isWarp(p Profile) bool {
	if p.Type == "chain" && len(p.Members) > 0 {
		p = p.Members[len(p.Members)-1]
	}
	if p.Outbound == nil {
		return false
	}
	switch p.Outbound["type"] {
	case "masque":
		return true
	case "wireguard":
		if strings.HasSuffix(str(p.Outbound["server"]), ".cloudflareclient.com") {
			return true
		}
		peers, _ := p.Outbound["peers"].([]any)
		for _, item := range peers {
			peer, _ := item.(map[string]any)
			if strings.HasPrefix(str(peer["public_key"]), "bmXOC+F1FxEMF9dyiK2H5") || strings.HasSuffix(str(peer["address"]), ".cloudflareclient.com") {
				return true
			}
		}
	}
	return false
}

// warpKeys are the identities of the WARPs a profile holds, whatever their other settings: Cloudflare keeps one
// session for each.
func warpKeys(p Profile) map[string]bool {
	keys := map[string]bool{}
	hops := p.Members
	if len(hops) == 0 {
		hops = []Profile{p}
	}
	for _, hop := range hops {
		if len(hop.Members) > 0 {
			for key := range warpKeys(hop) {
				keys[key] = true
			}
		} else if key := str(hop.Outbound["private_key"]); key != "" && isWarp(hop) {
			keys[key] = true
		}
	}
	return keys
}

// exitWarpKey is the identity of the WARP the profile's traffic leaves through, "" when it is none.
func exitWarpKey(p Profile) string {
	if p.Type == "chain" && len(p.Members) > 0 {
		p = p.Members[len(p.Members)-1]
	}
	if p.Type == "urltest" || !isWarp(p) {
		return ""
	}
	return str(p.Outbound["private_key"])
}

// noteWarps remembers by which tag each WARP of the profile can be reached, for the rules that name the same one.
func (s *proxySet) noteWarps(p Profile, tag string) {
	if s.warps == nil {
		s.warps = map[string]string{}
	}
	if p.Type == "urltest" {
		for i, m := range p.Members {
			if s.withoutWarp != "" && warpKeys(m)[s.withoutWarp] {
				continue // addURLTest left it out
			}
			if rest, _ := pastRunningWarp(s.running, m); rest != nil {
				s.noteWarps(*rest, tag+"-"+strconv.Itoa(i))
			}
		}
		return
	}
	if key := exitWarpKey(p); key != "" && s.warps[key] == "" {
		s.warps[key] = tag
	}
	if p.Type != "chain" {
		return
	}
	// What goes to a hop in the middle leaves through that hop, by way of those before it (addChain's tags).
	for i, hop := range p.Members[:max(len(p.Members)-1, 0)] {
		if key := exitWarpKey(hop); key != "" && s.warps[key] == "" {
			s.warps[key] = tag + "-hop" + strconv.Itoa(i)
		}
	}
}

// pastRunningWarp looks for a WARP that runs already, by the tags of those that do: one identity cannot hold two
// sessions. via is the tag of the last one the server's traffic goes through, "" when there is none, and rest what the
// chain has after it, nil for nothing. A group is looked at member by member (addURLTest).
func pastRunningWarp(running map[string]string, p Profile) (rest *Profile, via string) {
	if p.Type == "urltest" || len(running) == 0 {
		return &p, ""
	}
	if tag := running[exitWarpKey(p)]; tag != "" {
		return nil, tag
	}
	if p.Type != "chain" {
		return &p, ""
	}
	for i := len(p.Members) - 2; i >= 0; i-- {
		tag := running[exitWarpKey(p.Members[i])]
		if tag == "" {
			continue
		}
		if i == len(p.Members)-2 {
			last := p.Members[i+1]
			return &last, tag
		}
		p.Members = p.Members[i+1:]
		return &p, tag
	}
	return &p, ""
}

// addMain puts the selected server in the set, behind WARP when the settings say so; the result is the tag of the
// server alone.
func (s *proxySet) addMain(p Profile, settings Settings) (string, error) {
	warp := settings.Warp
	if warp == nil || isWarp(p) {
		s.noteWarps(p, tagProxy)
		return tagProxy, s.add(p, tagProxy, "")
	}
	if !isWarp(*warp) {
		return "", errors.New("WARP: выбранный профиль не WARP, выберите другой в настройках WARP")
	}
	if key := exitWarpKey(*warp); warpKeys(p)[key] {
		// One identity cannot run inside itself. An auto selector goes on without such servers, anything else, a
		// chain through this very WARP among them, runs as it is.
		others := false
		for _, m := range p.Members {
			others = others || p.Type == "urltest" && !warpKeys(m)[key]
		}
		if !others {
			s.noteWarps(p, tagProxy)
			return tagProxy, s.add(p, tagProxy, "")
		}
		s.withoutWarp = key
	}
	hop, masque := *warp, warp.Outbound["type"] == "masque"
	if carriesTCPOnly(p) {
		var err error
		if hop, err = overTCP(hop, firstNonEmpty(p.Name, p.Type)); err != nil {
			return "", err
		}
	}
	if masque {
		p = visionWithQUIC(p)
	}
	if err := s.add(p, tagNoWarp, ""); err != nil {
		return "", err
	}
	if err := s.add(hop, tagProxy, tagNoWarp); err != nil {
		return "", fmt.Errorf("WARP: %w", err)
	}
	s.noteWarps(*warp, tagProxy)
	s.noteWarps(p, tagNoWarp)
	s.withoutWarp = ""
	return tagNoWarp, nil
}

// carriesTCPOnly: UDP does not get through the server, the chain or, in a group, through one of its members.
func carriesTCPOnly(p Profile) bool {
	if p.Type == "chain" && len(p.Members) > 0 {
		return chainTCPOnly(p.Members)
	}
	for _, m := range p.Members {
		if carriesTCPOnly(m) {
			return true
		}
	}
	if p.TCPOnly && p.Type != "aivpn" {
		return true
	}
	// Rawline's IsTcpOnlyTransport.
	switch p.Type {
	case "dnstt", "vaydns", "slipstream", "masterdns", "cottendns", "soar":
		return true
	}
	// An HTTP proxy that knows CONNECT-UDP is the exception.
	switch p.Outbound["type"] {
	case "ssh", "masterdns", "shadowtls", "http":
		return true
	}
	// The core's own limit, whatever the transport below: such an outbound refuses UDP. A word or a list.
	switch network := p.Outbound["network"].(type) {
	case []any:
		return len(network) == 1 && network[0] == "tcp"
	case []string:
		return len(network) == 1 && network[0] == "tcp"
	}
	return p.Outbound["network"] == "tcp"
}

// chainTCPOnly looks from the chain's exit back: a hop with UDP inside its own stream needs no more than TCP below
// it, any other sends UDP packets through the hop before.
func chainTCPOnly(members []Profile) bool {
	for i := len(members) - 1; i >= 0; i-- {
		if carriesTCPOnly(members[i]) {
			return true
		}
		if udpInStream(members[i]) {
			return false
		}
	}
	return false
}

func xrayOverUDP(settings any) bool {
	stream, _ := settings.(map[string]any)
	switch xrayNetwork(stream) {
	case "kcp", "quic", "hysteria":
		return true
	case "xhttp":
		// Xray's own test: exactly "h3", letter case included, and nothing beside it.
		tls, _ := stream["tlsSettings"].(map[string]any)
		return fmt.Sprint(tls["alpn"]) == "[h3]"
	}
	return false
}

// udpInStream: the server takes UDP inside a TCP connection.
func udpInStream(p Profile) bool {
	if p.Xray != nil {
		switch strings.ToLower(str(p.Xray["protocol"])) {
		case "vless", "vmess", "trojan":
			// XHTTP may download by a connection of its own.
			stream, _ := p.Xray["streamSettings"].(map[string]any)
			xhttp, _ := stream["xhttpSettings"].(map[string]any)
			extra, _ := xhttp["extra"].(map[string]any)
			return !xrayOverUDP(stream) && !xrayOverUDP(xhttp["downloadSettings"]) && !xrayOverUDP(extra["downloadSettings"])
		}
		return false
	}
	for _, key := range []string{"udp_over_tcp", "multiplex"} {
		switch v := p.Outbound[key].(type) {
		case bool:
			if v {
				return true
			}
		case map[string]any:
			if on, _ := v["enabled"].(bool); on {
				return true
			}
		}
	}
	switch p.Outbound["type"] {
	case "vless", "vmess", "trojan", "anytls", "mieru", "trusttunnel":
		return !runsOverUDP(p)
	case "masque-client":
		// Kept to HTTP/3; with a fallback it can go over TCP.
		return fmt.Sprint(p.Outbound["version"]) != "3" || p.Outbound["disable_version_fallback"] != true
	}
	return false
}

// overTCP is the WARP for a server that carries no UDP: MASQUE over HTTP/2, even one set to HTTP/3 alone, which could
// not connect there at all (Rawline does the same, for the connection only); WireGuard has no such way.
func overTCP(warp Profile, server string) (Profile, error) {
	if warp.Outbound["type"] != "masque" {
		return warp, fmt.Errorf("WARP в режиме WireGuard работает по UDP, а «%s» передаёт только TCP: выберите WARP в режиме MASQUE", server)
	}
	if str(warp.Outbound["handshake_region"]) != "" {
		// Psiphon needs only TCP from the server, and plain HTTP/2 would go past it and lose the region.
		return warp, nil
	}
	if warp.Outbound["detour_handshake_only"] == true {
		return warp, fmt.Errorf("WARP может перейти на прямое подключение только по UDP, а «%s» передаёт только TCP: "+
			"выберите другой сервер или выключите в WARP «Сменить регион через сервер»", server)
	}
	out := copyMap(warp.Outbound)
	out["http_version"] = 2
	delete(out, "disable_version_fallback")
	warp.Outbound = out
	return warp, nil
}

// chainWithWarp is a chain's servers, a WARP or a QUIC server among them able to run over those before it.
func chainWithWarp(members []Profile) ([]Profile, error) {
	members = append([]Profile(nil), members...)
	for i := 1; i < len(members); i++ {
		if !isWarp(members[i]) {
			continue
		}
		if chainTCPOnly(members[:i]) {
			warp, err := overTCP(members[i], firstNonEmpty(members[i-1].Name, members[i-1].Type))
			if err != nil {
				return nil, err
			}
			members[i] = warp
		}
	}
	for i := 1; i < len(members); i++ {
		if runsOverUDP(members[i]) {
			for j := range i {
				members[j] = visionWithQUIC(members[j])
			}
		}
	}
	return members, nil
}

// dialsHTTP3: an HTTP proxy or a MASQUE server of one's own that is asked by HTTP/3, if only first.
func dialsHTTP3(out map[string]any) bool {
	version := fmt.Sprint(out["version"])
	return version == "3" && out["type"] == "http" || version != "1" && version != "2" && out["type"] == "masque-client"
}

// runsOverUDP: the server itself is reached by UDP, which is QUIC to port 443 for most.
func runsOverUDP(p Profile) bool {
	if p.Xray != nil {
		return !udpInStream(p) && str(p.Xray["protocol"]) != "shadowsocks" && str(p.Xray["protocol"]) != "socks" && str(p.Xray["protocol"]) != "http"
	}
	out := p.Outbound
	transport, _ := out["transport"].(map[string]any)
	if out["quic"] == true || strings.EqualFold(str(out["transport"]), "udp") || transport["type"] == "quic" {
		return true
	}
	switch out["type"] {
	case "masque":
		return out["http_version"] != 2
	case "masque-client", "hysteria", "hysteria2", "tuic", "juicity":
		return true
	}
	return false
}

// visionWithQUIC lets Xray's Vision carry UDP to port 443, where QUIC runs: plain Vision refuses it.
func visionWithQUIC(p Profile) Profile {
	if len(p.Members) > 0 {
		members := make([]Profile, len(p.Members))
		for i, m := range p.Members {
			members[i] = visionWithQUIC(m)
		}
		p.Members = members
		return p
	}
	if p.Xray == nil {
		return p
	}
	const plain = "xtls-rprx-vision"
	var fix func(v any) any
	fix = func(v any) any {
		switch t := v.(type) {
		case map[string]any:
			out := copyMap(t)
			for k, item := range out {
				if k == "flow" && item == plain {
					out[k] = plain + "-udp443"
				} else {
					out[k] = fix(item)
				}
			}
			return out
		case []any:
			out := make([]any, len(t))
			for i, item := range t {
				out[i] = fix(item)
			}
			return out
		}
		return v
	}
	x := copyMap(p.Xray)
	x["settings"] = fix(x["settings"])
	p.Xray = x
	return p
}
