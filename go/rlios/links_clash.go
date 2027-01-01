package rlios

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"gopkg.in/yaml.v2"
)

// Clash / Mihomo subscriptions: a YAML document with "proxies". Every proxy is rewritten as the
// share link of its type and goes through the same parsers, so Clash and link subscriptions give
// identical profiles.

func looksLikeClash(text string) bool {
	for _, line := range strings.SplitN(text, "\n", 200) {
		if strings.HasPrefix(strings.TrimSpace(line), "proxies:") {
			return true
		}
	}
	return false
}

func parseClash(text string) ([]Profile, error) {
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, fmt.Errorf("clash YAML: %w", err)
	}
	var out []Profile
	front := map[int]string{} // dialer-proxy of a server, by its place in out
	for _, raw := range doc.Proxies {
		proxy := clashMap(raw)
		name := clashString(proxy, "name")
		link, err := clashLink(proxy)
		if err != nil {
			out = append(out, Profile{Name: name, Type: clashString(proxy, "type"), Note: err.Error()})
			continue
		}
		p, err := ParseLink(link)
		if err != nil {
			out = append(out, Profile{Name: name, Type: clashString(proxy, "type"), Note: err.Error()})
			continue
		}
		if name != "" {
			p.Name = name
		}
		if via := clashString(proxy, "dialer-proxy"); via != "" && !strings.EqualFold(via, "DIRECT") {
			front[len(out)] = via
		}
		out = append(out, p)
	}
	byName := map[string]int{}
	for i, p := range out {
		byName[p.Name] = i
	}
	plain := append([]Profile(nil), out...)
	for i, via := range front {
		if !plain[i].Supported {
			continue
		}
		out[i] = throughFront(plain[i], via, func(name string) (frontHop, bool) {
			at, ok := byName[name]
			if !ok || at == i {
				return frontHop{}, false
			}
			return frontHop{profile: plain[at], next: front[at]}, true
		})
	}
	return out, nil
}

// clashMap turns yaml.v2's map[interface{}]interface{} trees into map[string]any.
func clashMap(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = clashValue(v)
	}
	return out
}

func clashValue(v any) any {
	switch x := v.(type) {
	case map[any]any:
		m := map[string]any{}
		for k, val := range x {
			m[fmt.Sprint(k)] = clashValue(val)
		}
		return m
	case map[string]any:
		return clashMap(x)
	case []any:
		for i := range x {
			x[i] = clashValue(x[i])
		}
		return x
	}
	return v
}

func clashString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case int, int64, float64, bool:
			return fmt.Sprint(v)
		}
	}
	return ""
}

func clashBool(m map[string]any, key string) bool {
	switch v := m[key].(type) {
	case bool:
		return v
	case string:
		return v == "true" || v == "1"
	}
	return false
}

func clashObj(m map[string]any, key string) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return map[string]any{}
}

func clashList(m map[string]any, key string) []string {
	switch v := m[key].(type) {
	case []any:
		var out []string
		for _, item := range v {
			out = append(out, fmt.Sprint(item))
		}
		return out
	case string:
		return splitList(v)
	}
	return nil
}

func clashLink(p map[string]any) (string, error) {
	typ := strings.ToLower(clashString(p, "type"))
	server, port := clashString(p, "server"), clashString(p, "port")
	ports := strings.Join(clashList(p, "ports"), ",")
	if port == "" { // a port-hopping server may name its ranges only
		if hop := hopPorts(firstNonEmpty(ports, clashString(p, "port-range"))); len(hop) > 0 {
			port, _, _ = strings.Cut(hop[0], ":")
		}
	}
	if server == "" || port == "" {
		return "", fmt.Errorf("clash %s: no server", typ)
	}
	host := net.JoinHostPort(strings.Trim(server, "[]"), port)
	q := url.Values{}
	frag := "#" + url.PathEscape(clashString(p, "name"))

	tls := clashBool(p, "tls")
	if sni := clashString(p, "servername", "sni"); sni != "" {
		q.Set("sni", sni)
	}
	if clashBool(p, "skip-cert-verify") {
		q.Set("allowInsecure", "1")
	}
	if fp := clashString(p, "client-fingerprint"); fp != "" {
		q.Set("fp", fp)
	}
	if alpn := clashList(p, "alpn"); len(alpn) > 0 {
		q.Set("alpn", strings.Join(alpn, ","))
	}
	if pin := clashString(p, "fingerprint"); pin != "" {
		q.Set("pcs", pin)
	}
	if clashBool(p, "disable-sni") {
		q.Set("disable_sni", "1")
	}
	if ech := clashObj(p, "ech-opts"); clashBool(ech, "enable") {
		q.Set("ech", firstNonEmpty(clashString(ech, "config"), "1"))
	}
	reality := clashObj(p, "reality-opts")
	if pbk := clashString(reality, "public-key"); pbk != "" {
		q.Set("security", "reality")
		q.Set("pbk", pbk)
		if sid := clashString(reality, "short-id"); sid != "" {
			q.Set("sid", sid)
		}
	} else if tls {
		q.Set("security", "tls")
	}
	clashTransport(p, q)

	user := func(s string) string { return url.User(s).String() }
	switch typ {
	case "ss":
		cred := base64.RawURLEncoding.EncodeToString([]byte(clashString(p, "cipher") + ":" + clashString(p, "password")))
		if plugin := clashString(p, "plugin"); plugin != "" {
			opts := clashObj(p, "plugin-opts")
			parts := []string{map[string]string{"obfs": "obfs-local"}[plugin]}
			if parts[0] == "" {
				parts[0] = plugin
			}
			if mode := clashString(opts, "mode"); mode != "" {
				if plugin == "obfs" {
					parts = append(parts, "obfs="+mode)
				} else {
					parts = append(parts, "mode="+mode)
				}
			}
			if h := clashString(opts, "host"); h != "" {
				if plugin == "obfs" {
					parts = append(parts, "obfs-host="+h)
				} else {
					parts = append(parts, "host="+h)
				}
			}
			if plugin == "v2ray-plugin" && clashBool(opts, "tls") {
				parts = append(parts, "tls")
			}
			q = url.Values{"plugin": {strings.Join(parts, ";")}}
		} else {
			q = url.Values{}
		}
		if clashBool(p, "udp-over-tcp") {
			q.Set("uot", "1")
		}
		return "ss://" + cred + "@" + host + "?" + queryString(q) + frag, nil
	case "vmess":
		v := map[string]any{"v": "2", "ps": clashString(p, "name"), "add": strings.Trim(server, "[]"), "port": port,
			"id": clashString(p, "uuid"), "aid": clashString(p, "alterId"), "scy": firstNonEmpty(clashString(p, "cipher"), "auto"),
			"net": firstNonEmpty(q.Get("type"), "tcp"), "path": q.Get("path"), "host": q.Get("host"),
			"sni": q.Get("sni"), "alpn": q.Get("alpn"), "fp": q.Get("fp"), "allowInsecure": q.Get("allowInsecure"),
			"type": q.Get("headerType"), "pcs": q.Get("pcs"), "ech": q.Get("ech"), "disable_sni": q.Get("disable_sni"),
			"packetEncoding": clashString(p, "packet-encoding")}
		if ed := q.Get("ed"); ed != "" {
			v["path"] = firstNonEmpty(q.Get("path"), "/") + "?ed=" + ed
		}
		if q.Get("type") == "grpc" {
			v["path"] = q.Get("serviceName")
		}
		if tls {
			v["tls"] = "tls"
		}
		if streamNeedsXray("vmess", q) {
			q.Set("encryption", str(v["scy"]))
			return "vmess://" + user(clashString(p, "uuid")) + "@" + host + "?" + queryString(q) + frag, nil
		}
		b, _ := json.Marshal(v)
		return "vmess://" + base64.StdEncoding.EncodeToString(b), nil
	case "vless":
		q.Set("encryption", firstNonEmpty(clashString(p, "encryption"), "none"))
		if flow := clashString(p, "flow"); flow != "" {
			q.Set("flow", flow)
		}
		if pe := clashString(p, "packet-encoding"); pe != "" {
			q.Set("packetEncoding", pe)
		}
		return "vless://" + user(clashString(p, "uuid")) + "@" + host + "?" + queryString(q) + frag, nil
	case "trojan":
		if q.Get("security") == "" {
			q.Set("security", "tls")
		}
		return "trojan://" + user(clashString(p, "password")) + "@" + host + "?" + queryString(q) + frag, nil
	case "hysteria2", "hy2":
		if obfs := clashString(p, "obfs"); obfs != "" {
			q.Set("obfs", obfs)
			q.Set("obfs-password", clashString(p, "obfs-password"))
		}
		clashHysteria(p, q, ports)
		return "hysteria2://" + user(clashString(p, "password", "auth")) + "@" + host + "/?" + queryString(q) + frag, nil
	case "hysteria":
		clashHysteria(p, q, ports)
		q.Set("protocol", clashString(p, "protocol"))
		q.Set("auth", clashString(p, "auth-str", "auth_str"))
		q.Set("obfsParam", clashString(p, "obfs"))
		return "hysteria://" + host + "?" + queryString(q) + frag, nil
	case "mieru":
		mq := url.Values{"protocol": {firstNonEmpty(clashString(p, "transport"), "TCP")}}
		if r := clashString(p, "port-range"); r != "" {
			mq.Set("port", r)
		} else {
			mq.Set("port", port)
		}
		if m := clashString(p, "multiplexing"); m != "" {
			mq.Set("multiplexing", m)
		}
		if tp := clashString(p, "traffic-pattern"); tp != "" {
			mq.Set("traffic-pattern", tp)
		}
		return "mierus://" + url.UserPassword(clashString(p, "username"), clashString(p, "password")).String() + "@" +
			strings.TrimSuffix(net.JoinHostPort(strings.Trim(server, "[]"), ""), ":") + "?" + queryString(mq) + frag, nil
	case "tuic":
		if clashBool(p, "reduce-rtt") {
			q.Set("reduce_rtt", "1")
		}
		if clashBool(p, "udp-over-stream") {
			q.Set("udp_over_stream", "true")
		}
		if ms := clashString(p, "heartbeat-interval"); ms != "" {
			q.Set("heartbeat", ms+"ms")
		}
		q.Set("congestion_control", firstNonEmpty(clashString(p, "congestion-controller"), "bbr"))
		if m := clashString(p, "udp-relay-mode"); m != "" {
			q.Set("udp_relay_mode", m)
		}
		return "tuic://" + url.UserPassword(clashString(p, "uuid"), clashString(p, "password")).String() + "@" + host + "?" + queryString(q) + frag, nil
	case "socks5", "http":
		scheme := typ
		if typ == "http" && tls {
			scheme = "https"
		}
		auth := ""
		if u := clashString(p, "username"); u != "" {
			auth = url.UserPassword(u, clashString(p, "password")).String() + "@"
		}
		if scheme == "https" {
			if !q.Has("allowInsecure") && net.ParseIP(strings.Trim(server, "[]")) != nil {
				q.Set("allowInsecure", "0") // Clash checks the certificate against the address
			}
			return scheme + "://" + auth + host + "?" + queryString(q) + frag, nil
		}
		return scheme + "://" + auth + host + frag, nil
	case "anytls":
		for from, to := range map[string]string{"idle-session-check-interval": "idle_session_check_interval",
			"idle-session-timeout": "idle_session_timeout", "min-idle-session": "min_idle_session"} {
			if v := clashString(p, from); v != "" {
				q.Set(to, v)
			}
		}
		return "anytls://" + user(clashString(p, "password")) + "@" + host + "?" + queryString(q) + frag, nil
	case "wireguard":
		wq := url.Values{}
		wq.Set("publickey", clashString(p, "public-key"))
		var addrs []string
		for _, k := range []string{"ip", "ipv6"} {
			if a := clashString(p, k); a != "" {
				addrs = append(addrs, a)
			}
		}
		wq.Set("address", strings.Join(addrs, ","))
		if psk := clashString(p, "pre-shared-key"); psk != "" {
			wq.Set("presharedkey", psk)
		}
		if r := clashList(p, "reserved"); len(r) > 0 {
			wq.Set("reserved", strings.Join(r, ","))
		}
		if dns := clashList(p, "dns"); len(dns) > 0 && truthy(clashString(p, "remote-dns-resolve")) {
			wq.Set("dns", strings.Join(dns, ","))
		}
		if mtu := clashString(p, "mtu"); mtu != "" {
			wq.Set("mtu", mtu)
		}
		scheme := "wireguard"
		if awg := clashObj(p, "amnezia-wg-option"); len(awg) > 0 {
			scheme = "awg"
			for k, v := range awg {
				wq.Set(k, fmt.Sprint(v))
			}
		}
		return scheme + "://" + url.QueryEscape(clashString(p, "private-key")) + "@" + host + "?" + queryString(wq) + frag, nil
	case "ssr":
		b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		body := strings.Join([]string{strings.Trim(server, "[]"), port, clashString(p, "protocol"), clashString(p, "cipher"),
			clashString(p, "obfs"), b64(clashString(p, "password"))}, ":") +
			"/?remarks=" + b64(clashString(p, "name")) + "&protoparam=" + b64(clashString(p, "protocol-param")) +
			"&obfsparam=" + b64(clashString(p, "obfs-param"))
		return "ssr://" + b64(body), nil
	case "snell":
		sq := url.Values{}
		sq.Set("version", firstNonEmpty(clashString(p, "version"), "4"))
		obfs := clashObj(p, "obfs-opts")
		if m := clashString(obfs, "mode"); m != "" {
			sq.Set("obfs", m)
			sq.Set("obfs-host", clashString(obfs, "host"))
		}
		return "snell://" + user(clashString(p, "psk")) + "@" + host + "?" + queryString(sq) + frag, nil
	case "ssh":
		sq := url.Values{}
		if key := clashString(p, "private-key"); strings.Contains(key, "PRIVATE KEY") {
			sq.Set("private_key", base64.StdEncoding.EncodeToString([]byte(key)))
			if pass := clashString(p, "private-key-passphrase"); pass != "" {
				sq.Set("private_key_passphrase", pass)
			}
		} else if key != "" && clashString(p, "password") == "" {
			return "", errors.New("SSH: private-key is a path to a file on another device, put the key itself there")
		}
		if keys := clashList(p, "host-key"); len(keys) > 0 {
			sq.Set("host_key", strings.Join(keys, ","))
		}
		if names := clashList(p, "host-key-algorithms"); len(names) > 0 {
			sq.Set("host_key_algorithms", strings.Join(names, ","))
		}
		return "ssh://" + url.UserPassword(clashString(p, "username"), clashString(p, "password")).String() + "@" + host + "?" + queryString(sq) + frag, nil
	}
	return "", fmt.Errorf("clash type %q is not supported", typ)
}

// clashHysteria is what both Hysteria versions share: port hopping and the rates ("100 Mbps").
func clashHysteria(p map[string]any, q url.Values, ports string) {
	if ports != "" {
		q.Set("mport", ports)
	}
	if hop := clashString(p, "hop-interval"); hop != "" {
		q.Set("hop_interval", hop)
	}
	for from, to := range map[string]string{"up": "upmbps", "down": "downmbps"} {
		if v := clashString(p, from); v != "" {
			q.Set(to, v)
		}
	}
}

// clashTransport maps network + ws/grpc/h2/http/xhttp opts to share-link parameters.
func clashTransport(p map[string]any, q url.Values) {
	network := normalizeXrayNetwork(clashString(p, "network"))
	switch network {
	case "", "raw":
		return
	case "ws":
		q.Set("type", "ws")
		ws := clashObj(p, "ws-opts")
		q.Set("path", clashString(ws, "path"))
		if h := clashString(clashObj(ws, "headers"), "Host", "host"); h != "" {
			q.Set("host", h)
		}
		if ed := clashString(ws, "max-early-data"); ed != "" && ed != "0" {
			q.Set("ed", ed)
			if h := clashString(ws, "early-data-header-name"); h != "" {
				q.Set("early_data_header_name", h)
			}
		}
		if clashBool(ws, "v2ray-http-upgrade") {
			q.Set("type", "httpupgrade")
		}
	case "grpc":
		q.Set("type", "grpc")
		q.Set("serviceName", clashString(clashObj(p, "grpc-opts"), "grpc-service-name"))
	case "h2":
		q.Set("type", "http")
		h2 := clashObj(p, "h2-opts")
		q.Set("path", clashString(h2, "path"))
		if hosts := clashList(h2, "host"); len(hosts) > 0 {
			q.Set("host", strings.Join(hosts, ","))
		}
	case "http":
		q.Set("type", "tcp")
		q.Set("headerType", "http")
		h := clashObj(p, "http-opts")
		if paths := clashList(h, "path"); len(paths) > 0 {
			q.Set("path", paths[0])
		}
		if hosts := clashList(clashObj(h, "headers"), "Host"); len(hosts) > 0 {
			q.Set("host", strings.Join(hosts, ","))
		}
	case "xhttp":
		q.Set("type", "xhttp")
		x := clashObj(p, "xhttp-opts")
		q.Set("path", clashString(x, "path"))
		if h := clashString(x, "host"); h != "" {
			q.Set("host", h)
		}
		if m := clashString(x, "mode"); m != "" {
			q.Set("mode", m)
		}
		// Clash names a second server for the download in its own words, which Xray does not read.
		options := camelOptions(x, "path", "host", "mode", "reuse-settings", "download-settings")
		if reuse := clashObj(x, "reuse-settings"); len(reuse) > 0 {
			options["xmux"] = camelOptions(reuse)
		}
		if len(options) > 0 {
			if b, err := json.Marshal(options); err == nil {
				q.Set("extra", string(b))
			}
		}
	default:
		q.Set("type", network)
	}
}

// queryString is q.Encode() with spaces as %20: parseURL reads '+' as a literal plus (base64 keys).
func queryString(q url.Values) string { return strings.ReplaceAll(q.Encode(), "+", "%20") }
