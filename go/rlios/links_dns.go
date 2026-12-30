package rlios

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// DNS tunnels (dnstt, VayDNS, MasterDNS) from dnst:// links, and WARP-style MASQUE from masque://
// links, as RawlineMobile reads them (outbound/common/DnsTunnel.kt, types/Dnstt.kt, MasterDns.kt,
// Masque.kt).

const maxDnstLink = 64 * 1024

var dnstParams = []string{"pubkey", "cert", "record-type", "dnstt-compat", "clientid-size", "idle-timeout",
	"keepalive", "mkey", "encryption", "user", "password", "pk", "method", "keep-alive-interval", "authoritative",
	"congestion-control"}

// The first nine live in the JSON form's "transport" object, the rest in "backend".
var dnstTransportParams = map[string]bool{"pubkey": true, "cert": true, "record-type": true, "dnstt-compat": true,
	"clientid-size": true, "idle-timeout": true, "keepalive": true, "mkey": true, "encryption": true,
	"keep-alive-interval": true, "authoritative": true, "congestion-control": true}

var masterDNSMethods = []string{"none", "xor", "chacha20", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm"}

type dnstLink struct {
	tag, domain, transport, backend string
	params                          map[string]string
	resolvers                       []string
}

// decodeDnst reads both forms: dnst://domain/transport/backend?params#tag and dnst://<base64 JSON>.
func decodeDnst(link string) (dnstLink, error) {
	out := dnstLink{params: map[string]string{}}
	if len(link) > maxDnstLink {
		return out, errors.New("link too long")
	}
	rest := strings.TrimSpace(link[len("dnst://"):])
	fragment := ""
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		fragment, _ = url.PathUnescape(rest[i+1:])
		fragment = strings.TrimSpace(fragment)
		rest = rest[:i]
	}
	query := ""
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		query, rest = rest[i+1:], rest[:i]
	}
	known := map[string]bool{}
	for _, p := range dnstParams {
		known[p] = true
	}
	if strings.Contains(rest, "/") {
		parts := strings.Split(rest, "/")
		part := func(i int) string {
			if i >= len(parts) {
				return ""
			}
			v, _ := url.PathUnescape(parts[i])
			return strings.TrimSpace(v)
		}
		out.tag, out.domain = fragment, part(0)
		out.transport, out.backend = strings.ToLower(part(1)), strings.ToLower(part(2))
		for _, pair := range strings.Split(query, "&") {
			if pair == "" {
				continue
			}
			k, v, _ := strings.Cut(pair, "=")
			k, _ = url.QueryUnescape(k)
			v, _ = url.QueryUnescape(v)
			if k = strings.ToLower(strings.TrimSpace(k)); known[k] {
				out.params[k] = v
			}
		}
	} else {
		decoded, ok := decodeBase64(rest)
		if !ok {
			return out, errors.New("damaged base64")
		}
		var root struct {
			Tag       string         `json:"tag"`
			Transport map[string]any `json:"transport"`
			Backend   map[string]any `json:"backend"`
			Resolvers []string       `json:"resolvers"`
		}
		if err := json.Unmarshal([]byte(decoded), &root); err != nil {
			return out, errors.New("damaged JSON")
		}
		out.tag = firstNonEmpty(strings.TrimSpace(root.Tag), fragment)
		out.domain = strings.TrimSpace(fmt.Sprint(orEmpty(root.Transport["domain"])))
		out.transport = strings.ToLower(strings.TrimSpace(fmt.Sprint(orEmpty(root.Transport["type"]))))
		out.backend = strings.ToLower(strings.TrimSpace(fmt.Sprint(orEmpty(root.Backend["type"]))))
		for _, name := range dnstParams {
			layer := root.Backend
			if dnstTransportParams[name] {
				layer = root.Transport
			}
			if v, ok := layer[strings.ReplaceAll(name, "-", "_")]; ok && v != nil {
				out.params[name] = jsonScalar(v)
			}
		}
		out.resolvers = root.Resolvers
	}
	if out.transport == "" {
		return out, errors.New("no transport")
	}
	return out, nil
}

func orEmpty(v any) any {
	if v == nil {
		return ""
	}
	return v
}

func jsonScalar(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

func parseDnst(link string) (Profile, error) {
	d, err := decodeDnst(link)
	if err != nil {
		return Profile{}, err
	}
	switch d.transport {
	case "dnstt", "vaydns":
		return dnsttProfile(d)
	case "masterdns":
		return masterDNSProfile(d)
	case "slipstream":
		keepAlive, _ := strconv.Atoi(d.params["keep-alive-interval"])
		return slipstreamProfile(d, d.params["authoritative"] == "true" || d.params["authoritative"] == "1", keepAlive,
			strings.ToLower(d.params["congestion-control"]))
	}
	return Profile{}, fmt.Errorf("DNS tunnel %q is not supported", d.transport)
}

func dnsttProfile(d dnstLink) (Profile, error) {
	p := d.params
	out := map[string]any{"type": "dnstt", "mode": d.transport, "domain": d.domain}
	if k := strings.ToLower(strings.TrimSpace(p["pubkey"])); k != "" {
		out["public_key"] = k
	}
	if d.transport == "vaydns" {
		if rt := strings.ToLower(strings.TrimSpace(p["record-type"])); rt != "" {
			out["record_type"] = rt
		}
		if p["dnstt-compat"] == "true" || p["dnstt-compat"] == "1" {
			out["dnstt_compat"] = true
		}
		if n, err := strconv.Atoi(p["clientid-size"]); err == nil && n > 0 {
			out["client_id_size"] = n
		}
		for k, key := range map[string]string{"idle-timeout": "idle_timeout", "keepalive": "keepalive_interval"} {
			if v := strings.TrimSpace(p[k]); v != "" {
				out[key] = v
			}
		}
	}
	switch d.backend {
	case "socks":
		out["socks"] = nonEmptyMap("username", p["user"], "password", p["password"])
	case "ssh":
		ssh := nonEmptyMap("user", p["user"], "password", p["password"])
		if pk := strings.TrimSpace(p["pk"]); pk != "" {
			if !strings.Contains(pk, "-----BEGIN ") {
				return Profile{}, errors.New("SSH key in compact form: import the JSON form of this link")
			}
			ssh["private_key"] = pk
		}
		out["ssh"] = ssh
	case "shadowsocks":
		out["shadowsocks"] = map[string]any{"method": strings.ToLower(strings.TrimSpace(p["method"])), "password": p["password"]}
	case "custom":
	case "":
		return Profile{}, errors.New("no backend")
	default:
		return Profile{}, fmt.Errorf("backend %q is not supported", d.backend)
	}
	resolvers, err := dnsttResolvers(d.resolvers)
	if err != nil {
		return Profile{}, err
	}
	out["resolvers"] = resolvers
	return Profile{Name: d.tag, Type: "dnstt", Outbound: out, Note: d.transport}, nil
}

func masterDNSProfile(d dnstLink) (Profile, error) {
	method := "xor"
	if v := strings.TrimSpace(d.params["encryption"]); v != "" {
		id, err := strconv.Atoi(v)
		if err != nil || id < 0 || id >= len(masterDNSMethods) {
			return Profile{}, fmt.Errorf("bad encryption id %q", v)
		}
		method = masterDNSMethods[id]
	}
	out := map[string]any{"type": "masterdns", "domain": []string{d.domain}, "encryption_method": method}
	if k := d.params["mkey"]; k != "" {
		out["encryption_key"] = k
	}
	switch d.backend {
	case "socks":
		out["mode"] = "socks5"
	case "custom":
		out["mode"] = "tcp"
	default:
		return Profile{}, fmt.Errorf("backend %q is not supported", d.backend)
	}
	resolvers, err := masterDNSResolverList(d.resolvers)
	if err != nil {
		return Profile{}, err
	}
	out["resolvers"] = resolvers
	return Profile{Name: d.tag, Type: "masterdns", Outbound: out}, nil
}

// dnsttResolvers turns resolver lines (system, host[:port], udp|tcp|tls|https://host[:port][/path])
// into sing-box dnstt resolver objects; none means the system resolver. A range of up to 256 hosts
// becomes one UDP resolver per address.
func dnsttResolvers(lines []string) ([]any, error) {
	var out []any
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case strings.EqualFold(line, "system"):
			out = append(out, map[string]any{"type": "system"})
			continue
		}
		if r, isRange, err := parseResolverRange(line); isRange {
			if err == nil {
				err = r.checkLimit(dnsttRangeHosts, line)
			}
			if err != nil {
				return nil, err
			}
			for _, address := range r.addresses() {
				out = append(out, udpResolver(address, r.port))
			}
			continue
		}
		scheme, rest, ok := strings.Cut(line, "://")
		if !ok {
			scheme, rest = "udp", line
		}
		scheme = strings.ToLower(scheme)
		path := ""
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest, path = rest[:i], rest[i:]
		}
		if path != "" && scheme != "https" {
			return nil, fmt.Errorf("resolver %q: bad address", line)
		}
		defaults := map[string]int{"udp": 53, "tcp": 53, "tls": 853, "https": 443}
		port, ok := defaults[scheme]
		if !ok {
			return nil, fmt.Errorf("resolver %q: unknown type", line)
		}
		host := rest
		if h, p, err := net.SplitHostPort(rest); err == nil {
			host = h
			if port, err = strconv.Atoi(p); err != nil {
				return nil, fmt.Errorf("resolver %q: bad port", line)
			}
		}
		host = strings.Trim(host, "[]")
		r := map[string]any{"type": scheme, "server": host, "server_port": port}
		if path != "" {
			r["path"] = path
		}
		if scheme == "tls" || scheme == "https" {
			r["tls"] = map[string]any{"enabled": true, "server_name": host}
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		out = []any{map[string]any{"type": "system"}}
	}
	return out, nil
}

func nonEmptyMap(kv ...string) map[string]any {
	m := map[string]any{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			m[kv[i]] = kv[i+1]
		}
	}
	return m
}

// linkSwitch reads an on/off parameter that must not be guessed.
func linkSwitch(q url.Values, key string) (bool, error) {
	switch v := q.Get(key); v {
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("bad %s %q", key, v)
	}
}

// parseMasque: masque://<private key>@host[:port]?publickey=&address=&mtu=&network=h2|h3 — a WARP
// MASQUE endpoint.
func parseMasque(link string) (Profile, error) {
	u, err := parseURL(strings.TrimSpace(link))
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return Profile{}, err
	}
	if _, hasPassword := u.User.Password(); hasPassword || (u.Path != "" && u.Path != "/") {
		return Profile{}, errors.New("malformed masque link")
	}
	q := u.Query()
	for k, values := range q {
		if len(values) > 1 {
			return Profile{}, fmt.Errorf("%s is given twice", k)
		}
	}
	key := u.User.Username()
	if key == "" {
		return Profile{}, errors.New("missing private key")
	}
	var addresses []string
	for _, a := range strings.Split(q.Get("address"), ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if !strings.Contains(a, "/") {
			if strings.Contains(a, ":") {
				a += "/128"
			} else {
				a += "/32"
			}
		}
		if _, _, err := net.ParseCIDR(a); err != nil {
			return Profile{}, fmt.Errorf("bad address %q", a)
		}
		addresses = append(addresses, a)
	}
	if len(addresses) == 0 {
		return Profile{}, errors.New("missing address")
	}
	out := map[string]any{"type": "masque", "server": server, "server_port": port, "private_key": key, "address": addresses}
	if pk := q.Get("publickey"); pk != "" {
		out["peer_public_key"] = pk
	}
	// As Rawline: a wrong value refuses the link, it is not left out in silence.
	if q.Has("mtu") {
		mtu, err := strconv.Atoi(q.Get("mtu"))
		if err != nil || mtu < 576 || mtu > 65535 {
			return Profile{}, fmt.Errorf("bad mtu %q", q.Get("mtu"))
		}
		out["mtu"] = mtu
	}
	version, known := 0, false
	if q.Has("http_version") {
		version, known = map[string]int{"0": 0, "2": 2, "3": 3}[q.Get("http_version")]
	} else {
		version, known = map[string]int{"": 0, "h2": 2, "h3": 3}[q.Get("network")]
	}
	if !known {
		return Profile{}, fmt.Errorf("bad HTTP version %q", firstNonEmpty(q.Get("http_version"), q.Get("network")))
	}
	if version != 0 {
		out["http_version"] = version
	}
	fallback := version == 3
	if q.Has("disable_version_fallback") {
		if fallback, err = linkSwitch(q, "disable_version_fallback"); err != nil {
			return Profile{}, err
		}
	}
	if fallback {
		out["disable_version_fallback"] = true
	}
	if only := q.Get("detour_handshake_only"); only == "true" || only == "1" {
		out["detour_handshake_only"] = true
	}
	if region := strings.ToUpper(strings.TrimSpace(q.Get("handshake_region"))); len(region) == 2 {
		out["handshake_region"] = region
	}
	tls := tlsOptions(q, server, true)
	delete(tls, "reality")
	out["tls"] = tls
	return Profile{Name: fragmentName(link, ""), Type: "masque", Outbound: out, Endpoint: true}, nil
}
