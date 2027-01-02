package rlios

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// proxySet collects the sing-box outbounds/endpoints and the Xray pieces for one or more profiles,
// so single profiles, chains, auto-select groups and probe configs are built the same way.
type proxySet struct {
	outbounds, endpoints       []any
	xrayIn, xrayOut, xrayRules []any
	// backIn and backRules lead an Xray server into the sing-box hop before it (backToCore).
	backIn, backRules []any
	carriers          []CarrierSpec
	// warps are the tags the WARPs in the set answer under, by identity (warp_wrap.go).
	warps map[string]string
	// withoutWarp is the identity an auto selector leaves out: the WARP it runs behind.
	withoutWarp string
	// running are the WARPs of another set that this one joins: its groups take their tags (warp_wrap.go).
	running map[string]string
	// tests are the tags the servers of native transports are tested under, by sessionUser (held.go).
	tests map[string]string
	// taken are the WARPs the chain being built holds already, by identity: its auto selectors leave them out.
	taken map[string]bool
}

// errCannotFollow: the server cannot dial through the hop before it. An auto selector further down a chain goes on
// without such servers.
var errCannotFollow = errors.New("cannot follow another hop")

// hopError keeps its own words for the person and answers to errCannotFollow.
type hopError string

func (e hopError) Error() string        { return string(e) }
func (e hopError) Is(target error) bool { return target == errCannotFollow }

// add puts profile p in the set under tag. detour, when set, is the tag p dials through.
func (s *proxySet) add(p Profile, tag, detour string) error {
	p = withEngineOfLink(p)
	if p.Xray != nil && detour != "" {
		if sb, ok := singBoxHop(p); ok {
			p = sb
		}
	}
	switch p.Type {
	case typeFullConfig:
		return errors.New("a full sing-box config runs alone: it cannot be part of a group or a test")
	case "chain":
		return s.addChain(p, tag, detour)
	case "urltest":
		return s.addURLTest(p, tag, detour)
	}
	if isBypass(p) && detour != "" {
		return bypassHopError(p)
	}
	// ESP is neither TCP nor UDP; L2TP without a key is plain UDP and follows any server.
	if detour != "" && (p.Type == "ikev2" || p.Type == "l2tp" && str(p.Outbound["psk"]) != "") {
		return hopError(map[string]string{"ikev2": "IKEv2", "l2tp": "L2TP/IPsec"}[p.Type] + " «" + firstNonEmpty(p.Name, p.Type) + "» может быть только первым в цепочке: его пакеты не проходят через другой сервер.")
	}
	if p.Carrier != nil && p.Supported {
		if detour != "" {
			return hopError("«" + firstNonEmpty(p.Name, p.Type) + "» может быть только первым в цепочке: он подключается сам и не проходит через другой сервер.")
		}
		if len(unknownVersions(p)) > 0 {
			return versionNotChosen(p)
		}
		auth := randomAuth()
		s.carriers = append(s.carriers, CarrierSpec{Kind: p.Type, Tag: tag, Config: copyMap(p.Carrier), User: auth, Pass: auth, Account: p.Account})
		out := map[string]any{"type": "socks", "tag": tag, "server": "127.0.0.1",
			"server_port": 0, "version": "5", "username": auth, "password": auth}
		// An AIVPN profile saved before 0.1.8 says so too, though its bridge has always carried UDP.
		if p.TCPOnly && p.Type != "aivpn" {
			out["network"] = "tcp"
		}
		s.outbounds = append(s.outbounds, out)
		return nil
	}
	if !p.Supported || (p.Outbound == nil && p.Xray == nil) {
		return fmt.Errorf("%s: %s", firstNonEmpty(p.Name, p.Type), firstNonEmpty(p.Note, "not supported on iOS yet"))
	}
	if p.Xray != nil {
		out := flatXray(p.Xray)
		if detour != "" {
			// After another Xray hop it dials through that one inside Xray.
			if !s.inXray(detour) {
				detour = s.backToCore(tag+"-back", detour)
			}
			out["streamSettings"] = dialThrough(out["streamSettings"], detour)
		}
		auth := randomAuth()
		out["tag"] = tag
		inTag := tag + "-in"
		s.xrayOut = append(s.xrayOut, out)
		s.xrayIn = append(s.xrayIn, map[string]any{
			"tag": inTag, "listen": "127.0.0.1", "port": 0, "protocol": "socks",
			"settings": map[string]any{"auth": "password", "udp": true, "ip": "127.0.0.1",
				"accounts": []any{map[string]any{"user": auth, "pass": auth}}},
		})
		s.xrayRules = append(s.xrayRules, map[string]any{"type": "field", "inboundTag": []any{inTag}, "outboundTag": tag})
		s.outbounds = append(s.outbounds, map[string]any{"type": "socks", "tag": tag, "server": "127.0.0.1",
			"server_port": 0, "version": "5", "username": auth, "password": auth})
		return nil
	}
	out := copyMap(p.Outbound)
	if _, ok := out["type"].(string); !ok {
		return errors.New("outbound has no type")
	}
	out["tag"] = tag
	if detour != "" {
		out["detour"] = detour
		if out["type"] == "masque" && out["detour_handshake_only"] == true && fmt.Sprint(out["http_version"]) == "2" {
			return fmt.Errorf("%s: перейти на прямое подключение умеет только HTTP/3: поставьте в WARP HTTP/3 "+
				"или выключите «Сменить регион через сервер»", firstNonEmpty(p.Name, "WARP MASQUE"))
		}
	}
	if out["type"] == "mieru" && !strings.EqualFold(str(out["transport"]), "UDP") {
		// Mieru's streams have no window of their own: one that nobody reads stops the TCP connection it shares
		// with others, or holds megabytes (patch_memory_ios.py). Each gets its own.
		out["multiplexing"] = "MULTIPLEXING_OFF"
	}
	if out["type"] == "naive" && out["stream_receive_window"] == nil && out["connection_receive_window"] == nil && out["quic_session_receive_window"] == nil {
		// Chromium's stack, outside the Go heap: by default two paused HTTP/2 downloads fill the connection's window
		// and stop the rest, and QUIC holds up to 15 MB. The same limits as the core's own transports, 32 paused ones.
		out["stream_receive_window"], out["connection_receive_window"] = "384 KB", "12 MB"
	}
	if socks, ok := out["socks"].(map[string]any); ok && out["type"] == "dnstt" && len(socks) == 0 {
		// The core reads an empty object as none, and then sends the app's bytes to the SOCKS server without a handshake.
		out["socks"] = map[string]any{"udp_over_tcp": false}
	}
	if tls, ok := out["tls"].(map[string]any); ok && dialsHTTP3(out) {
		// HTTP/3 dials with Go's own TLS, which refuses uTLS and REALITY on every connection.
		tls = copyMap(tls)
		delete(tls, "utls")
		delete(tls, "reality")
		out["tls"] = tls
	} else if ok && out["type"] != "openvpn-client" && out["type"] != "openconnect" {
		out["tls"] = completeReality(tls)
	}
	if out["type"] == "openconnect" {
		withoutWrappers(out) // a profile in this app's own form comes past fromStored
	}
	if out["type"] == "wireguard" {
		amneziaTexts(out)
		delete(out, "dns") // the profile's own, not the core's: tunnelResolvers
		out["peers"] = routedPeers(out["peers"])
	}
	if include, ok := out["capsule_include_context_id"].(bool); ok {
		// Its name until sing-box 1.15.0-beta.5, which refuses it; saved servers and the form keep it.
		delete(out, "capsule_include_context_id")
		if !include {
			out["disable_capsule_context_id"] = true
		}
	}
	if p.Endpoint || endpointTypes[str(out["type"])] { // profiles saved before the import knew have no flag
		s.endpoints = append(s.endpoints, out)
	} else {
		s.outbounds = append(s.outbounds, out)
	}
	return nil
}

// routedPeers gives a WireGuard peer without allowed_ips everything: the core refuses an empty list. Peers with a tag
// (sing-box 1.15.0-beta.5) are picked by the rules and may have no list at all.
func routedPeers(raw any) any {
	peers, ok := raw.([]any)
	if !ok {
		return raw
	}
	peers = slices.Clone(peers)
	tagged := slices.ContainsFunc(peers, func(item any) bool {
		peer, _ := item.(map[string]any)
		return str(peer["tag"]) != ""
	})
	for i, item := range peers {
		peer, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if list, isList := peer["allowed_ips"].([]any); peer["allowed_ips"] == nil || isList && len(list) == 0 {
			peer = copyMap(peer)
			delete(peer, "allowed_ips")
			if !tagged {
				peer["allowed_ips"] = []any{"0.0.0.0/0", "::/0"}
			}
			peers[i] = peer
		}
	}
	return peers
}

// backToCore lets Xray dial through a sing-box outbound: a SOCKS outbound of Xray, whose tag is the result, leads to an
// inbound of the core that knows nothing but that outbound.
func (s *proxySet) backToCore(tag, hop string) string {
	auth := randomAuth()
	s.xrayOut = append(s.xrayOut, map[string]any{"tag": tag, "protocol": "socks",
		"settings": map[string]any{"address": "127.0.0.1", "port": 0, "user": auth, "pass": auth}}) // Xray reads no "servers" anymore
	s.backIn = append(s.backIn, map[string]any{"type": "socks", "tag": tag, "listen": "127.0.0.1", "listen_port": 0,
		"users": []any{map[string]any{"username": auth, "password": auth}}})
	s.backRules = append(s.backRules, map[string]any{"inbound": []string{tag}, "outbound": hop})
	return tag
}

func (s *proxySet) inXray(tag string) bool {
	for _, item := range s.xrayOut {
		if out, ok := item.(map[string]any); ok && out["tag"] == tag {
			return true
		}
	}
	return false
}

// dialThrough gives an Xray stream the outbound it dials through; XHTTP's separate download leg dials on its own.
func dialThrough(stream any, tag string) map[string]any {
	in, _ := stream.(map[string]any)
	out := copyMap(in)
	sockopt, _ := out["sockopt"].(map[string]any)
	sockopt = copyMap(sockopt)
	sockopt["dialerProxy"] = tag
	out["sockopt"] = sockopt
	for _, k := range []string{"xhttpSettings", "splithttpSettings"} {
		xhttp, ok := out[k].(map[string]any)
		if !ok {
			continue
		}
		xhttp = copyMap(xhttp)
		for _, holder := range []string{"", "extra"} {
			at := xhttp
			if holder != "" {
				extra, ok := xhttp[holder].(map[string]any)
				if !ok {
					continue
				}
				at = copyMap(extra)
				xhttp[holder] = at
			}
			if leg, ok := at["downloadSettings"].(map[string]any); ok {
				at["downloadSettings"] = dialThrough(leg, tag)
			}
		}
		out[k] = xhttp
	}
	return out
}

func (s *proxySet) addChain(p Profile, tag, detour string) error {
	if len(p.Members) < 2 {
		return errors.New("a chain needs at least two servers")
	}
	members, err := chainWithWarp(p.Members)
	if err != nil {
		return err
	}
	if s.taken == nil {
		// Cloudflare keeps one session for a WARP, so it runs once in the whole chain.
		s.taken = map[string]bool{}
		defer func() { s.taken = nil }()
		for _, m := range members {
			if m.Type != "urltest" {
				maps.Copy(s.taken, warpKeys(m))
			}
		}
	}
	prev := detour
	for i, m := range members {
		if len(m.Members) > 0 && m.Type != "urltest" {
			return errors.New("groups cannot be nested")
		}
		hop := tag + "-hop" + strconv.Itoa(i)
		if i == len(members)-1 {
			hop = tag
		} else {
		}
		if err := s.add(m, hop, prev); err != nil {
			return err
		}
		prev = hop
	}
	return nil
}

func (s *proxySet) addURLTest(p Profile, tag, detour string) error {
	if len(p.Members) == 0 {
		return errors.New("the group is empty")
	}
	var tags []string
	var left error
	held := map[string]bool{}
	for i, m := range p.Members {
		if len(m.Members) > 0 && m.Type != "chain" { // a balancer's server may dial through another
			return errors.New("groups cannot be nested")
		}
		if s.withoutWarp != "" && warpKeys(m)[s.withoutWarp] {
			continue // addMain: the WARP around this group; the others keep their numbers
		}
		if isBypass(m) {
			if left == nil {
				left = errBypassInSelector
			}
			continue
		}
		keys := warpKeys(m)
		if s.taken != nil && slices.ContainsFunc(slices.Collect(maps.Keys(keys)), func(key string) bool { return s.taken[key] }) {
			continue
		}
		if len(unknownVersions(m)) > 0 {
			if left == nil {
				left = versionNotChosen(m)
			}
			continue // the others still serve
		}
		t, through := tag+"-"+strconv.Itoa(i), detour
		if rest, via := pastRunningWarp(s.running, m); via != "" {
			if rest == nil {
				if !slices.Contains(tags, via) {
					tags = append(tags, via)
				}
				continue
			}
			m, through = *rest, via
		}
		was := *s
		if err := s.add(m, t, through); err != nil {
			if detour == "" || !errors.Is(err, errCannotFollow) {
				return err
			}
			// What a chain among the members had put in before the hop that does not fit.
			s.outbounds, s.endpoints, s.carriers = was.outbounds, was.endpoints, was.carriers
			s.xrayIn, s.xrayOut, s.xrayRules = was.xrayIn, was.xrayOut, was.xrayRules
			s.backIn, s.backRules = was.backIn, was.backRules
			if left == nil {
				left = err
			}
			continue
		}
		maps.Copy(held, keys)
		tags = append(tags, t)
	}
	if len(tags) == 0 {
		if left != nil {
			return left
		}
		return errors.New("the group has no server left: its WARP already runs in this chain")
	}
	if s.taken != nil {
		maps.Copy(s.taken, held)
	}
	// Probe every 5 minutes, and only while the tunnel carries traffic (idle_timeout), so the group
	// costs the extension almost nothing between uses.
	group := map[string]any{
		"type": "urltest", "tag": tag, "outbounds": tags,
		"url": "https://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 80,
	}
	if p.StallCheck {
		// Only the core's own selector loads data. It probes without traffic, too, so it keeps the same slow pace
		// (its own is every 15 seconds) and no more probes at once than urltest has.
		group["type"], group["stall_check"] = "auto-selector", true
		group["watch_interval"], group["bench_interval"], group["concurrency"] = "5m", "30m", 10
		if detour != "" {
			group["upstream"] = detour
		}
	} else {
		group["idle_timeout"] = "30m"
	}
	s.outbounds = append(s.outbounds, group)
	return nil
}

// spreadGroups takes auto-select profiles apart for a ping test: a fresh group has measured nothing yet and answers with
// its first server, dead or not. owner[i] is the profile the i-th server to test belongs to.
func spreadGroups(profiles []Profile) (servers []Profile, owner []int) {
	for i, p := range profiles {
		if p.Type != "urltest" || len(p.Members) == 0 {
			servers, owner = append(servers, p), append(owner, i)
			continue
		}
		for _, m := range p.Members {
			m.TestVK, m.TestMAX = p.TestVK, p.TestMAX
			servers, owner = append(servers, m), append(owner, i)
		}
	}
	return servers, owner
}

// groupResults brings the servers' results back to their profiles: the best so far as it lands, a failure when every
// server of the profile has failed. Calls are the caller's to serialize.
func groupResults(owner []int, report func(index int, latency int32, err string)) func(int, int32, string) {
	left, best := map[int]int{}, map[int]int32{}
	for _, i := range owner {
		left[i]++
	}
	return func(server int, latency int32, err string) {
		i := owner[server]
		left[i]--
		was, any := best[i]
		switch {
		case err == "" && latency >= 0 && (!any || latency < was):
			best[i] = latency
			report(i, latency, "")
		case left[i] == 0 && !any && (err != "" || latency < 0):
			report(i, -1, firstNonEmpty(err, "no answer"))
		}
	}
}

// xray returns the Xray config for the collected bridges, nil when there are none.
func (s *proxySet) xray(logLevel string) map[string]any {
	if len(s.xrayOut) == 0 {
		return nil
	}
	return map[string]any{
		"log": map[string]any{"loglevel": xrayLogLevel(logLevel), "access": "none"},
		// iOS memory budget: 4 KB per connection buffer, idle and half-closed streams released fast.
		"policy": map[string]any{
			"levels": map[string]any{"0": map[string]any{
				"handshake": 4, "connIdle": 120, "uplinkOnly": 1, "downlinkOnly": 1, "bufferSize": 4,
			}},
		},
		"inbounds":  s.xrayIn,
		"outbounds": s.xrayOut,
		"routing":   map[string]any{"domainStrategy": "AsIs", "rules": s.xrayRules},
	}
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// NewGroup makes a chain or auto-select profile out of stored profiles.
func NewGroup(kind, name string, members []Profile) (Profile, error) {
	if kind != "chain" && kind != "urltest" {
		return Profile{}, fmt.Errorf("unknown group type %q", kind)
	}
	for _, m := range members {
		if len(m.Members) > 0 && !(kind == "chain" && m.Type == "urltest") {
			return Profile{}, errors.New("groups cannot be nested")
		}
		if kind == "urltest" && isBypass(m) {
			return Profile{}, errBypassInSelector
		}
	}
	p := Profile{Name: name, Type: kind, Members: members, Supported: true}
	var set proxySet
	if err := set.add(p, tagProxy, ""); err != nil {
		return Profile{}, err
	}
	if name == "" {
		p.Name = map[string]string{"chain": "Цепочка", "urltest": "Автовыбор"}[kind]
	}
	return p, nil
}
