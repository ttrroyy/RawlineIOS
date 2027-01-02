package rlios

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Share links of the in-core protocols beyond the common ones, in the forms RawlineMobile parses
// (outbound/types/<Type>.kt parseFromLink) and with the fields its build() emits.

func parseSSR(link string) (Profile, error) {
	body := strings.TrimSpace(link[len("ssr://"):])
	decoded, ok := decodeBase64(body)
	if !ok {
		return Profile{}, errors.New("bad base64")
	}
	main, query, _ := strings.Cut(decoded, "/?")
	parts := strings.Split(strings.TrimRight(main, "/"), ":")
	if len(parts) < 6 {
		return Profile{}, errors.New("short ssr link")
	}
	tail := parts[len(parts)-5:]
	server := strings.Trim(strings.Join(parts[:len(parts)-5], ":"), "[]")
	port, err := strconv.Atoi(tail[0])
	if err != nil || port <= 0 || port > 65535 {
		return Profile{}, errors.New("bad port")
	}
	password, ok := decodeBase64(tail[4])
	if !ok {
		return Profile{}, errors.New("bad password")
	}
	q, _ := url.ParseQuery(query)
	param := func(k string) string {
		v, _ := decodeBase64(q.Get(k))
		return v
	}
	out := map[string]any{
		"type": "shadowsocksr", "server": server, "server_port": port, "password": password,
		"method": strings.ToLower(tail[2]), "protocol": strings.ToLower(tail[1]), "obfs": strings.ToLower(tail[3]),
	}
	if v := param("protoparam"); v != "" {
		out["protocol_param"] = v
	}
	if v := param("obfsparam"); v != "" {
		out["obfs_param"] = v
	}
	return Profile{Name: param("remarks"), Type: "shadowsocksr", Outbound: out}, nil
}

func parseShadowTLS(link string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	version := 3
	if v := strings.TrimSpace(q.Get("version")); v != "" {
		if version, err = strconv.Atoi(v); err != nil || version < 1 || version > 3 {
			return Profile{}, fmt.Errorf("bad version %q", v)
		}
	}
	out := map[string]any{"type": "shadowtls", "server": server, "server_port": port, "version": version}
	password, _ := u.User.Password()
	if password == "" {
		password = u.User.Username()
	}
	if version > 1 && password != "" {
		out["password"] = password
	}
	out["tls"] = tlsOptions(q, server, true)
	return Profile{Name: fragmentName(link, ""), Type: "shadowtls", Outbound: out}, nil
}

func parseJuicity(link string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	password, _ := u.User.Password()
	if u.User.Username() == "" {
		return Profile{}, errors.New("missing uuid")
	}
	out := map[string]any{"type": "juicity", "server": server, "server_port": port, "uuid": u.User.Username()}
	if password != "" {
		out["password"] = password
	}
	if pin := strings.TrimSpace(q.Get("pinned_certchain_sha256")); pin != "" {
		out["pinned_certchain_sha256"] = pin
	}
	out["tls"] = quicTLSOptions(q, server)
	return Profile{Name: fragmentName(link, ""), Type: "juicity", Outbound: out}, nil
}

func parseSnell(link string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 0)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	psk := userSecret(u)
	if psk == "" {
		psk = q.Get("psk")
	}
	version := 4
	if v := q.Get("version"); v != "" {
		if version, err = strconv.Atoi(v); err != nil || version < 4 || version > 6 { // the core has no client for the rest
			return Profile{}, fmt.Errorf("unsupported version %q", v)
		}
		if version == 5 { // its servers serve version 4 clients
			version = 4
		}
	}
	out := map[string]any{"type": "snell", "server": server, "server_port": port, "version": version}
	if psk != "" {
		out["psk"] = psk
	}
	if v := q.Get("userkey"); v != "" {
		out["userkey"] = v
	}
	if q.Has("reuse") {
		raw := q.Get("reuse")
		if raw == "" || (raw != "0" && !strings.EqualFold(raw, "false")) {
			out["reuse"] = true
		}
	}
	if n := strings.ToLower(q.Get("network")); n == "tcp" || n == "udp" {
		out["network"] = n
	}
	if version == 6 {
		if m := strings.TrimSpace(q.Get("mode")); m != "" {
			out["mode"] = m
		}
	} else {
		if o := strings.ToLower(q.Get("obfs")); o != "" && o != "none" && o != "off" {
			out["obfs_mode"] = o
		}
		if h := strings.TrimSpace(q.Get("obfs-host")); h != "" {
			out["obfs_host"] = h
		}
	}
	return Profile{Name: fragmentName(link, ""), Type: "snell", Outbound: out}, nil
}

func parseMieru(link string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	if u.Hostname() == "" || u.RawQuery == "" {
		return Profile{}, errors.New("missing server or ports")
	}
	q := u.Query()
	password, _ := u.User.Password()
	out := map[string]any{"type": "mieru", "server": u.Hostname(), "username": u.User.Username(), "password": password}
	if protocols := q["protocol"]; len(protocols) > 0 {
		out["transport"] = strings.ToUpper(protocols[0])
	}
	var ranges []string
	single := 0
	for _, p := range q["port"] {
		p = strings.TrimSpace(p)
		switch {
		case p == "":
		case strings.Contains(p, "-"):
			ranges = append(ranges, p)
		case single == 0:
			single, _ = strconv.Atoi(p)
		default:
			ranges = append(ranges, p+"-"+p)
		}
	}
	if single > 0 {
		out["server_port"] = single
	}
	if len(ranges) > 0 {
		out["server_ports"] = ranges
	}
	if single == 0 && len(ranges) == 0 {
		return Profile{}, errors.New("missing port")
	}
	if m := q.Get("multiplexing"); m != "" {
		out["multiplexing"] = m
	}
	if tp := mieruPattern(q.Get("traffic-pattern")); tp != "" {
		out["traffic_pattern"] = tp
	}
	return Profile{Name: fragmentName(link, ""), Type: "mieru", Outbound: out}, nil
}

// sshLinkList reads a link's list: Rawline writes every item in base64 and joins them with "-", others write plain text
// with commas. A plain key or algorithm has dashes of its own, so all the parts must be base64 of readable text.
func sshLinkList(raw string) []string {
	var items []string
	for _, part := range strings.Split(strings.ReplaceAll(raw, " ", "+"), "-") {
		item, ok := decodeBase64(part)
		if !ok || strings.TrimSpace(item) == "" || strings.ContainsFunc(item, func(r rune) bool { return r < ' ' || r > '~' }) {
			return splitList(raw)
		}
		items = append(items, strings.TrimSpace(item))
	}
	return items
}

func parseSSH(link string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 22)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	out := map[string]any{"type": "ssh", "server": server, "server_port": port}
	user := q.Get("user")
	if user == "" {
		user = u.User.Username()
	}
	if user != "" {
		out["user"] = user
	}
	password := q.Get("password")
	if password == "" {
		password, _ = u.User.Password()
	}
	if password != "" {
		out["password"] = password
	}
	if key := q.Get("private_key"); key != "" {
		if decoded, ok := decodeBase64(strings.ReplaceAll(key, " ", "+")); ok { // a bare plus reads as a space
			out["private_key"] = decoded
		}
	}
	if pass := q.Get("private_key_passphrase"); pass != "" {
		out["private_key_passphrase"] = pass
	}
	if hk := sshLinkList(q.Get("host_key")); len(hk) > 0 {
		out["host_key"] = hk
	}
	if alg := sshLinkList(q.Get("host_key_algorithms")); len(alg) > 0 {
		out["host_key_algorithms"] = alg
	}
	if cv := strings.TrimSpace(q.Get("client_version")); cv != "" {
		out["client_version"] = cv
	}
	return Profile{Name: fragmentName(link, ""), Type: "ssh", Outbound: out}, nil
}

// parseTrustTunnel handles tt://user:pass@host:port?... and the official deep link tt://?<payload>.
func parseTrustTunnel(link string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	if u.Hostname() == "" {
		if _, payload, ok := strings.Cut(link, "?"); ok && payload != "" {
			payload, _, _ = strings.Cut(payload, "#")
			return parseTrustTunnelDeepLink(payload)
		}
		return Profile{}, errors.New("TrustTunnel: no server")
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	password, _ := u.User.Password()
	if u.User.Username() == "" || password == "" {
		return Profile{}, errors.New("missing credentials")
	}
	out := map[string]any{"type": "trusttunnel", "server": server, "server_port": port,
		"username": u.User.Username(), "password": password}
	if q.Get("health_check") == "true" {
		out["health_check"] = true
	}
	if cc := q.Get("congestion_control"); cc != "" {
		out["quic"] = true
		out["quic_congestion_control"] = strings.ToLower(cc)
	}
	for _, k := range []string{"custom_sni", "client_random", "client_random_auth_key"} {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			out[k] = v
		}
	}
	if out["quic"] == true {
		out["tls"] = quicTLSOptions(q, server)
	} else {
		out["tls"] = tlsOptions(q, server, true)
	}
	return Profile{Name: fragmentName(link, ""), Type: "trusttunnel", Outbound: out}, nil
}

// mieruPattern is the traffic pattern as the core reads it, standard base64 with its padding: links lose the "=", and
// a "+" becomes a space. "" when it is none: with one the core cannot read the server would not start at all.
func mieruPattern(text string) string {
	raw, ok := decodeBase64(strings.ReplaceAll(strings.TrimSpace(text), " ", "+"))
	if !ok || raw == "" {
		return ""
	}
	return base64.StdEncoding.EncodeToString([]byte(raw))
}
