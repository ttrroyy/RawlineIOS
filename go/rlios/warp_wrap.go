package rlios

import (
	"errors"
	"fmt"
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

// addMain puts the selected server in the set, behind WARP when the settings say so; the result is the tag of the
// server alone.
func (s *proxySet) addMain(p Profile, settings Settings) (string, error) {
	warp := settings.Warp
	if warp == nil || isWarp(p) {
		return tagProxy, s.add(p, tagProxy, "")
	}
	if !isWarp(*warp) {
		return "", errors.New("WARP: выбранный профиль не WARP, выберите другой в настройках WARP")
	}
	masque := warp.Outbound != nil && warp.Outbound["type"] == "masque"
	if carriesTCPOnly(p) && !masque {
		return "", fmt.Errorf("WARP в режиме WireGuard работает по UDP, а «%s» передаёт только TCP: выберите WARP в режиме MASQUE", firstNonEmpty(p.Name, p.Type))
	}
	if masque {
		p = visionWithQUIC(p)
	}
	if err := s.add(p, tagNoWarp, ""); err != nil {
		return "", err
	}
	hop := *warp
	if masque && carriesTCPOnly(p) {
		out := copyMap(hop.Outbound)
		out["http_version"] = 2
		delete(out, "disable_version_fallback")
		hop.Outbound = out
	}
	if err := s.add(hop, tagProxy, tagNoWarp); err != nil {
		return "", fmt.Errorf("WARP: %w", err)
	}
	return tagNoWarp, nil
}

// carriesTCPOnly: a server, or one of its hops or members, that carries no UDP.
func carriesTCPOnly(p Profile) bool {
	for i, m := range p.Members {
		// ShadowTLS is a stream: what follows it brings UDP only when it wraps it in one.
		if m.Outbound != nil && m.Outbound["type"] == "shadowtls" && i+1 < len(p.Members) && udpInStream(p.Members[i+1].Outbound) {
			continue
		}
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
	switch p.Outbound["type"] {
	case "ssh", "masterdns", "shadowtls":
		return true
	}
	return p.Outbound["network"] == "tcp"
}

// udpInStream: the outbound sends UDP inside its TCP connection.
func udpInStream(out map[string]any) bool {
	for _, key := range []string{"udp_over_tcp", "multiplex"} {
		switch v := out[key].(type) {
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
	// These carry it in the stream by themselves.
	switch out["type"] {
	case "vless", "vmess", "trojan", "anytls":
		return true
	}
	return false
}

// visionWithQUIC lets Xray's Vision carry UDP to port 443, where MASQUE runs: plain Vision refuses it.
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
