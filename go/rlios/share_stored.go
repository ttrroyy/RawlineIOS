package rlios

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// ownLinkTypes are the types whose JSON is another app's own storage: here they come by their usual links.
var ownLinkTypes = map[string]string{
	"qwdtt": "qWDTT", "wdttplus": "WDTT Plus", "csqtt": "CSQTT", "mrtt": "MRTT", "freeturn": "FreeTurn", "aivpn": "AIVPN",
	"openflux": "OpenFlux", "openfluxkey": "OpenFlux", "cottendns": "CottenDNS", "slipstream": "Slipstream", "soar": "Soar", "sstp": "SSTP",
}

var transportKeys = map[string][]string{
	"http":        {"type", "host", "path", "method", "headers", "idle_timeout", "ping_timeout"},
	"ws":          {"type", "path", "headers", "max_early_data", "early_data_header_name"},
	"quic":        {"type"},
	"grpc":        {"type", "service_name", "idle_timeout", "ping_timeout", "permit_without_stream"},
	"httpupgrade": {"type", "host", "path", "headers"},
}

func textLines(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	lines := make([]string, 0, len(list))
	for _, item := range list {
		line, ok := item.(string)
		if !ok {
			return nil, false
		}
		lines = append(lines, line)
	}
	return lines, true
}

func textList(lines []string) []any {
	list := make([]any, len(lines))
	for i, line := range lines {
		list[i] = line
	}
	return list
}

// fromStored turns an outbound as Rawline and RawlineMobile store and share it (ExportToJson) into the one the core
// takes, which refuses a key it does not know. What the core itself writes stays as it is.
func fromStored(in map[string]any) (map[string]any, error) {
	out := copyMap(in)
	// An interface or a local address of the computer the profile came from.
	for _, k := range []string{"bind_interface", "inet4_bind_address", "inet6_bind_address"} {
		delete(out, k)
	}
	for _, k := range []string{"stream_receive_window", "connection_receive_window"} {
		if text, ok := out[k].(string); ok {
			if n, err := strconv.ParseUint(strings.TrimSpace(text), 10, 63); err == nil {
				out[k] = float64(n)
			}
		}
	}
	switch out["type"] {
	case "openvpn", "openvpn-client", "openconnect":
		// The list of one-time codes and the ways to route are the other app's.
		for _, k := range []string{"otp_profile_id", "only_advertised_routes", "tunnel_dns", "block_outside_dns", "use_tunnel_dns"} {
			delete(out, k)
		}
		if out["type"] == "openconnect" {
			storedOpenConnect(out)
			break
		}
		out["type"] = "openvpn-client"
		if servers, _ := out["servers"].([]any); len(servers) > 0 {
			delete(out, "server")
			delete(out, "server_port")
		}
		for _, k := range []string{"cipher", "data_ciphers_fallback", "auth"} {
			if v, ok := out[k].(string); ok {
				out[k] = strings.ToUpper(strings.TrimSpace(v))
			}
		}
		if list, ok := textLines(out["data_ciphers"]); ok {
			for i := range list {
				list[i] = strings.ToUpper(strings.TrimSpace(list[i]))
			}
			out["data_ciphers"] = textList(list)
		}
	case "wireguard":
		if n, ok := out["worker_count"]; ok {
			if out["workers"] == nil {
				out["workers"] = n
			}
			delete(out, "worker_count")
		}
		peers, _ := out["peers"].([]any)
		peers = slices.Clone(peers)
		for i, item := range peers {
			if peer, ok := item.(map[string]any); ok && peer["allowed_ips"] == nil {
				peer = copyMap(peer)
				peer["allowed_ips"] = []any{"0.0.0.0/0", "::/0"}
				peers[i] = peer
			}
		}
		if len(peers) > 0 {
			out["peers"] = peers
		}
	case "socks":
		if uot, ok := out["uot"]; ok {
			if on, _ := uot.(bool); on {
				out["udp_over_tcp"] = true
			}
			delete(out, "uot")
		}
		if key := str(out["phobos_key"]); key != "" {
			phobos := map[string]any{"type": "phobos", "key": key}
			for _, k := range []string{"server", "server_port", "username", "password"} {
				if v, ok := out[k]; ok {
					phobos[k] = v
				}
			}
			if m := strings.ToLower(str(out["phobos_masking"])); m != "" && m != "none" {
				phobos["masking"] = m
			}
			if n, ok := out["phobos_media_ssrc"]; ok {
				phobos["media_ssrc"] = n
			}
			return phobos, nil
		}
		for _, k := range []string{"phobos_key", "phobos_masking", "phobos_media_ssrc"} {
			delete(out, k)
		}
	case "shadowsocks":
		if plugin, opts, ok := strings.Cut(str(out["plugin"]), ";"); ok {
			out["plugin"], out["plugin_opts"] = plugin, opts
		}
	case "dnstt":
		lines, ok := textLines(out["resolvers"])
		if ok || out["resolvers"] == nil {
			list, err := dnsttResolvers(lines)
			if err != nil {
				return nil, err
			}
			if again, _ := out["tcp_fallback"].(bool); again {
				for _, item := range list {
					if m := item.(map[string]any); m["type"] == "udp" {
						m["tcp_fallback"] = true
					}
				}
			}
			out["resolvers"] = list
		}
		delete(out, "tcp_fallback")
		delete(out, "resolver_list") // the number of a list in the other app
	case "masterdns":
		if lines, ok := textLines(out["resolvers"]); ok || out["resolvers"] == nil {
			list, err := masterDNSResolverList(lines)
			if err != nil {
				return nil, err
			}
			out["resolvers"] = textList(list)
		}
		delete(out, "resolver_list")
	case "hysteria":
		for k, usual := range map[string]float64{"up_mbps": 10, "down_mbps": 50} {
			if out[k] == nil && out[strings.TrimSuffix(k, "_mbps")] == nil {
				out[k] = usual
			}
		}
	case "hysteria2":
		if obfs, ok := out["obfs"].(map[string]any); ok && str(obfs["type"]) != "gecko" {
			obfs = copyMap(obfs)
			delete(obfs, "min_packet_size")
			delete(obfs, "max_packet_size")
			if str(obfs["type"]) == "" {
				obfs["type"] = "salamander"
			}
			out["obfs"] = obfs
		}
		if out["realm"] != nil {
			delete(out, "hop_interval")
		}
		if out["hop_interval"] == nil {
			delete(out, "hop_interval_max")
		}
	case "anytls":
		delete(out, "tcp_fast_open") // the core refuses it here
	}
	if transport, ok := out["transport"].(map[string]any); ok {
		if keys := transportKeys[str(transport["type"])]; keys != nil {
			transport = copyMap(transport)
			for k := range transport {
				if !slices.Contains(keys, k) {
					delete(transport, k)
				}
			}
			if host := str(transport["host"]); transport["type"] == "http" && strings.Contains(host, ",") {
				var hosts []string
				for _, one := range strings.Split(host, ",") {
					if one = strings.TrimSpace(one); one != "" {
						hosts = append(hosts, one)
					}
				}
				transport["host"] = textList(hosts)
			}
			out["transport"] = transport
		}
	}
	if tls, ok := out["tls"].(map[string]any); ok && out["type"] != "openvpn-client" && out["type"] != "openconnect" {
		out["tls"] = storedTLS(tls, str(out["type"]), out["quic"] == true)
	}
	return out, nil
}

func storedTLS(in map[string]any, typ string, quic bool) map[string]any {
	tls := copyMap(in)
	// The false hello needs raw packets, which iOS gives no app.
	for _, k := range []string{"spoof_enabled", "spoof", "spoof_method"} {
		delete(tls, k)
	}
	if ech, ok := tls["ech"].(map[string]any); ok && ech["resolver"] != nil {
		ech = copyMap(ech)
		delete(ech, "resolver")
		tls["ech"] = ech
	}
	if typ == "naive" {
		for _, k := range []string{"fragment", "record_fragment", "fragment_fallback_delay"} {
			delete(tls, k)
		}
	}
	if typ == "masque" || typ == "trusttunnel" && quic {
		delete(tls, "reality")
	}
	if typ == "trusttunnel" && quic {
		delete(tls, "utls")
	}
	// REALITY dials with a browser's hello only, and TrustTunnel's own client has Chrome's.
	if (tls["reality"] != nil || typ == "trusttunnel" && !quic) && tls["utls"] == nil {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
	}
	return tls
}

// storedOpenConnect joins the address, stored in parts, into the URL the core takes.
func storedOpenConnect(out map[string]any) {
	path, port := str(out["server_path"]), 0
	if n, ok := out["server_port"].(float64); ok {
		port = int(n)
	}
	delete(out, "server_path")
	delete(out, "server_port")
	server := str(out["server"])
	if server == "" || strings.Contains(server, "://") || path == "" && port == 0 {
		return
	}
	if port != 0 && port != 443 {
		server = net.JoinHostPort(strings.Trim(server, "[]"), strconv.Itoa(port))
	} else if strings.Contains(server, ":") && !strings.HasPrefix(server, "[") && net.ParseIP(server) != nil {
		server = "[" + server + "]"
	}
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	out["server"] = server + path
}

// xrayFromStored is fromStored for a server of Xray's: XDNS resolvers are kept beside its settings.
func xrayFromStored(in map[string]any) map[string]any {
	stream, ok := in["streamSettings"].(map[string]any)
	if !ok {
		return in
	}
	// By way of text: the settings are a tree, and the caller's stays as it was.
	text, err := json.Marshal(in)
	var out map[string]any
	if err != nil || json.Unmarshal(text, &out) != nil {
		return in
	}
	stream = out["streamSettings"].(map[string]any)
	if sockopt, ok := stream["sockopt"].(map[string]any); ok {
		if delete(sockopt, "interface"); len(sockopt) == 0 {
			delete(stream, "sockopt")
		}
	}
	lines, _ := textLines(stream["xdnsResolvers"])
	delete(stream, "xdnsResolvers")
	delete(stream, "xdnsResolverList")
	if settings := xdnsSettingsOf(Profile{Xray: out}); settings != nil && len(lines) > 0 {
		old, _ := json.Marshal(settings["resolvers"])
		var list []any
		if json.Unmarshal([]byte(XDNSResolversFromLines(strings.Join(lines, "\n"), string(old))), &list) == nil && len(list) > 0 {
			settings["resolvers"] = list
		}
	}
	return out
}

// toStored is the other way, for a link they can read: they know the core's own keys but for this type.
func toStored(in map[string]any) map[string]any {
	out := copyMap(in)
	if out["type"] == "phobos" {
		out["type"] = "socks"
		for _, k := range []string{"key", "masking", "media_ssrc"} {
			if v, ok := out[k]; ok {
				out["phobos_"+k] = v
				delete(out, k)
			}
		}
		if m := str(out["phobos_masking"]); m != "" {
			out["phobos_masking"] = strings.ToUpper(m)
		}
	}
	// Their own names, which their earlier versions read too.
	if out["type"] == "openvpn-client" {
		out["type"] = "openvpn"
	}
	if n, ok := out["workers"]; ok && out["type"] == "wireguard" {
		out["worker_count"] = n
		delete(out, "workers")
	}
	return out
}

// wdttPlusShared are the settings its usual link has no place for. The device id stays here: a server counts
// devices by it.
var wdttPlusShared = []string{"workers", "tcp_only", "turn_sni", "rt_masque", "rt_masque_server_bootstrap", "fingerprint",
	"client_ids", "vkcalls_preflight", "captcha_mode"}

func wdttPlusFromStored(obj map[string]any) (Profile, error) {
	hashes, _ := textLines(obj["hashes"])
	q := url.Values{"v": {"1"}, "host": {str(obj["server"])}, "password": {str(obj["password"])}, "hashes": {strings.Join(hashes, ",")},
		"name": {str(obj["tag"])}}
	for param, key := range map[string]string{"dtls": "server_port", "wg": "wg_port", "local": "local_port", "max_workers": "max_workers"} {
		if n := int(num(obj[key])); n > 0 {
			q.Set(param, strconv.Itoa(n))
		}
	}
	p, err := parseTarvis("wdtt://connect?" + q.Encode())
	if err != nil {
		return p, err
	}
	for _, k := range wdttPlusShared {
		if v, ok := obj[k]; ok && v != nil && v != "" {
			p.Carrier[k] = v
		}
	}
	workers := int(num(p.Carrier["workers"]))
	limit := int(num(p.Carrier["max_workers"]))
	if limit == 0 {
		limit = 108
	}
	p.Carrier["workers"] = min(max(workers/9*9, 9), limit)
	p.Supported = carrierLinked(p.Type)
	return p, nil
}

func wdttPlusToStored(p Profile) map[string]any {
	host, port, _ := net.SplitHostPort(str(p.Carrier["peer"]))
	n, _ := strconv.Atoi(port)
	out := map[string]any{"type": "wdttplus", "tag": p.Name, "server": host, "server_port": n}
	for _, k := range append([]string{"wg_port", "local_port", "password", "hashes", "max_workers"}, wdttPlusShared...) {
		if v, ok := p.Carrier[k]; ok {
			out[k] = v
		}
	}
	return out
}

func errOwnLink(typ string) error {
	return fmt.Errorf("%s: скопируйте обычную ссылку этого сервера", ownLinkTypes[typ])
}
