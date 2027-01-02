package rlios

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Profile is what the app stores per server. Outbound is a sing-box outbound (or, for WireGuard, an
// endpoint) without its tag; the config builder tags it. Native transports that are not linked into
// the iOS core yet keep their link and stay Supported=false until their stage lands.
type Profile struct {
	Name     string         `json:"name"`
	Type     string         `json:"type"`
	Link     string         `json:"link,omitempty"`
	Outbound map[string]any `json:"outbound,omitempty"`
	// Xray is an Xray outbound for links sing-box cannot carry; the extension runs it behind a
	// loopback SOCKS bridge (see xray.go).
	Xray      map[string]any `json:"xray,omitempty"`
	Endpoint  bool           `json:"endpoint,omitempty"`
	Native    bool           `json:"native,omitempty"`
	Supported bool           `json:"supported"`
	Note      string         `json:"note,omitempty"`
	// Members of a group profile: Type "chain" (traffic enters Members[0] first, leaves the last)
	// or "urltest" (the core picks the fastest member). See groups.go.
	Members []Profile `json:"members,omitempty"`
	// StallCheck: the "urltest" group also sets servers aside that freeze after their first kilobytes (Rawline's key).
	StallCheck bool `json:"stall_check,omitempty"`
	// Carrier is a native transport's bridge config (Type names the transport); see carrier.go.
	Carrier map[string]any `json:"carrier,omitempty"`

	// TCPOnly: the transport's SOCKS bridge carries TCP alone (no UDP ASSOCIATE).
	TCPOnly bool `json:"tcp_only,omitempty"`

	// Config: the whole sing-box config of a "fullconfig" profile (fullconfig.go).
	Config map[string]any `json:"config,omitempty"`

	// Account: the profile runs on a bound account ("vk"), which the app adds when it connects.
	Account string `json:"account,omitempty"`
	// AccountAssumed: the link named none, the account is the relay import defaults' (relayAccount).
	AccountAssumed bool `json:"account_assumed,omitempty"`
	// The accounts this server is tested on; only the app's requests for a test carry them (buildProbeConfig).
	TestVK  *VKAccount  `json:"test_vk_account,omitempty"`
	TestMAX *MAXAccount `json:"test_max_account,omitempty"`

	needsAccount bool
	// insecureAssumed: the import turned the certificate check off by itself (https_proxy_check.go).
	insecureAssumed bool
}

// Schemes RawlineMobile imports that run through a native client process on Android. On iOS each
// one must become an in-process library first.
var nativeSchemes = map[string]string{}

// ParseText splits a pasted text, a QR payload or a subscription body into profiles. Base64
// subscription bodies, sing-box JSON (one outbound or a full config) and line lists are accepted.
func ParseText(text string) ([]Profile, error) {
	profiles, err := parseText(text)
	for i := range profiles {
		profiles[i] = withoutForeignFiles(profiles[i])
	}
	return profiles, err
}

func parseText(text string) ([]Profile, error) {
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if text == "" {
		return nil, errors.New("empty input")
	}
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		profiles, err := parseJSON(text)
		if err == nil {
			return profiles, nil
		}
		// What a link parser would say of a JSON text hides the reason.
		if unread := (errLinkList{}); errors.As(err, &unread) || json.Valid([]byte(text)) && findMrttSubs(text) == nil {
			return nil, err
		}
	}
	if looksLikeOvpn(text) {
		p, err := parseOvpn(text)
		if err != nil {
			return nil, fmt.Errorf("openvpn: %w", err)
		}
		p.Supported = true
		return []Profile{p}, nil
	}
	if looksLikeWGConf(text) {
		p, err := parseWGConf(strings.ReplaceAll(text, "\r\n", "\n"), "")
		if err != nil {
			return nil, err
		}
		p.Supported = true
		return []Profile{p}, nil
	}
	if looksLikeClash(text) {
		return parseClash(text)
	}
	if !strings.Contains(text, "://") {
		if decoded, ok := decodeBase64(text); ok && strings.Contains(decoded, "://") {
			text = decoded
		}
	}
	if subs := findMrttSubs(text); subs != nil {
		text = strings.Join(subs, "\n")
	}
	var profiles []Profile
	var failures []string
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if isAddLink(line) {
			list, err := parseAddLink(line)
			if err != nil {
				failures = append(failures, err.Error())
			}
			profiles = append(profiles, list...)
			continue
		}
		if len(line) > len(mrttSubScheme) && strings.EqualFold(line[:len(mrttSubScheme)], mrttSubScheme) {
			_, list, err := parseMrttSub(line)
			if err != nil {
				failures = append(failures, err.Error())
			}
			profiles = append(profiles, list...)
			continue
		}
		profile, err := ParseLink(line)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		profiles = append(profiles, profile)
	}
	if len(profiles) == 0 {
		if len(failures) > 0 {
			return nil, errors.New(failures[0])
		}
		return nil, errors.New("no profiles found")
	}
	return profiles, nil
}

// ParseLink parses one share link.
func ParseLink(link string) (Profile, error) {
	if len(link) > 13 && strings.EqualFold(link[:13], "qwdtt:config?") {
		link = "qwdtt://config?" + link[13:]
	}
	scheme, _, ok := strings.Cut(link, "://")
	if !ok {
		return Profile{}, fmt.Errorf("not a link: %.32s", link)
	}
	scheme = strings.ToLower(scheme)
	var (
		p   Profile
		err error
	)
	switch scheme {
	case "phobos":
		p, err = parsePhobos(link)
	case "vless":
		p, err = parseVLESS(link)
	case "vmess":
		p, err = parseVMess(link)
	case "trojan":
		p, err = parseTrojan(link)
	case "ss":
		p, err = parseShadowsocks(link)
	case "hysteria2", "hy2":
		p, err = parseHysteria2(link)
	case "hysteria":
		p, err = parseHysteria(link)
	case "tuic":
		p, err = parseTUIC(link)
	case "socks", "socks5", "socks4", "socks4a":
		p, err = parseSocks(link, scheme)
	case "http", "https":
		p, err = parseHTTP(link, scheme)
	case "wireguard", "wg", "awg", "amneziawg":
		p, err = parseWireGuard(link)
	case "anytls":
		p, err = parseAnyTLS(link)
	case "sudoku":
		p, err = parseSudoku(link)
	case "naive+https", "naive+quic":
		p, err = parseNaive(link)
	case "ssr":
		p, err = parseSSR(link)
	case "shadowtls":
		p, err = parseShadowTLS(link)
	case "juicity":
		p, err = parseJuicity(link)
	case "snell":
		p, err = parseSnell(link)
	case "mieru", "mierus":
		p, err = parseMieru(link)
	case "ssh":
		p, err = parseSSH(link)
	case "tt":
		p, err = parseTrustTunnel(link)
	case "qwdtt":
		p, err = parseQwdtt(link)
	case "aivpn":
		p, err = parseAivpn(link)
	case "sstp":
		p, err = parseSstp(link)
	case "freeturn":
		p, err = parseFreeturn(link)
	case "wdtt":
		p, err = parseWdtt(link)
	case "mrtt":
		p, err = parseMrtt(link)
	case "olcrtc":
		p, err = parseOlcRTC(link)
	case "openflux":
		p, err = parseOpenFlux(link)
	case "masterdns":
		p, err = parseMasterDNSLink(link)
	case "stormdns", "cottendns", "soar":
		p, err = parseWhiteDNS(link, scheme)
	case "dnst":
		p, err = parseDnst(link)
	case "csqtt":
		p, err = parseCsqtt(link)
	case "slipnet":
		p, err = parseSlipNet(link)
	case "masque":
		if isMasqueServerLink(link) {
			p, err = parseMasqueServer(link)
		} else {
			p, err = parseMasque(link)
		}
	default:
		if kind, native := nativeSchemes[scheme]; native {
			return Profile{
				Name: fragmentName(link, kind), Type: kind, Link: link, Native: true,
				Note: "native transport: not linked into the iOS core yet",
			}, nil
		}
		return Profile{Name: fragmentName(link, scheme), Type: scheme, Link: link,
			Note: "link type not supported on iOS yet"}, nil
	}
	if err != nil {
		return Profile{}, fmt.Errorf("%s: %w", scheme, err)
	}
	p.Link = link
	p.Supported = true
	if p.Carrier != nil && !carrierLinked(p.Type) {
		p.Supported = false
		p.Note = "native transport: not linked into this build"
	} else if p.needsAccount {
		p.Supported = false
	}
	if p.Name == "" {
		if p.Outbound != nil {
			p.Name = fmt.Sprintf("%s %v:%v", p.Type, p.Outbound["server"], p.Outbound["server_port"])
		} else {
			p.Name = p.Type
		}
	}
	return p, nil
}

func fragmentName(link, fallback string) string {
	if i := strings.LastIndexByte(link, '#'); i >= 0 {
		if name, err := url.PathUnescape(link[i+1:]); err == nil && strings.TrimSpace(name) != "" {
			return strings.TrimSpace(name)
		}
	}
	return fallback
}

func decodeBase64(s string) (string, bool) {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), true
		}
	}
	return "", false
}

// parseURL is url.Parse with the user info escaped first: base64 keys and passwords in share links
// often carry '/', which would otherwise end the authority.
func parseURL(link string) (*url.URL, error) {
	scheme, rest, ok := strings.Cut(link, "://")
	if !ok {
		return nil, errors.New("not a URL")
	}
	end := strings.IndexAny(rest, "?#")
	if end < 0 {
		end = len(rest)
	}
	if at := userinfoEnd(rest[:end]); at >= 0 {
		// Keep already percent-encoded user info intact.
		_, err := url.PathUnescape(rest[:at])
		var userinfo strings.Builder
		for i := 0; i < at; i++ {
			c := rest[i]
			switch {
			case c == '%' && err != nil, c != '%' && !userinfoByte(c):
				fmt.Fprintf(&userinfo, "%%%02X", c)
			default:
				userinfo.WriteByte(c)
			}
		}
		rest = userinfo.String() + rest[at:]
	}
	u, err := url.Parse(scheme + "://" + rest)
	if err != nil {
		return nil, err
	}
	// Share links carry base64 keys (WireGuard, SS 2022) in the query: '+' is a literal plus there,
	// not the form-encoding space url.Query() would make of it.
	u.RawQuery = strings.ReplaceAll(u.RawQuery, "+", "%2B")
	return u, nil
}

// userinfoByte is what url.Parse takes in user info as it is; the rest (a '/', a quote, a letter outside
// ASCII) goes percent-encoded.
func userinfoByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._:~!$&'()*+,;=@", c) >= 0
}

var hostWithPort = regexp.MustCompile(`^(?:\[[^\]]+\]|[^:@]+):\d+$`)

// userinfoEnd is the '@' that ends the user info: the last one, as passwords come with a raw '@' and '/' in
// them, but not one in the path behind a complete host:port (or behind a host name, when what follows the last
// '@' has no port of its own).
func userinfoEnd(authority string) int {
	last := strings.LastIndexByte(authority, '@')
	if slash := strings.IndexByte(authority, '/'); slash >= 0 && slash < last {
		if at := strings.LastIndexByte(authority[:slash], '@'); at >= 0 {
			host := authority[at+1 : slash]
			tail, _, _ := strings.Cut(authority[last+1:], "/")
			if hostWithPort.MatchString(host) || !hostWithPort.MatchString(tail) && !strings.Contains(tail, ".") && strings.Contains(host, ".") {
				return at
			}
		}
	}
	return last
}

// userSecret is the whole user part of a link as one password: a ':' inside it belongs to the password
// (trojan, anytls, hysteria2, snell), where u.User.Username() would cut it.
func userSecret(u *url.URL) string {
	if u.User == nil {
		return ""
	}
	secret := u.User.Username()
	if pw, ok := u.User.Password(); ok {
		secret += ":" + pw
	}
	return secret
}

// hostPort splits u.Host, accepting bracketed IPv6.
func hostPort(u *url.URL, defaultPort int) (string, int, error) {
	host := u.Hostname()
	if host == "" {
		return "", 0, errors.New("missing server")
	}
	portText := u.Port()
	if portText == "" {
		if defaultPort == 0 {
			return "", 0, errors.New("missing port")
		}
		return host, defaultPort, nil
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("bad port %q", portText)
	}
	return host, port, nil
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func splitList(v string) []string {
	var out []string
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func first(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			return v
		}
	}
	return ""
}

// transportOptions maps type/net + host/path/serviceName onto a sing-box V2Ray transport.
// ok=false means the transport needs Xray (xhttp/splithttp/kcp/quic), which is a later stage.
func transportOptions(network, host, path, serviceName, headerType string) (map[string]any, bool) {
	switch strings.ToLower(network) {
	case "", "tcp", "raw":
		if strings.EqualFold(headerType, "http") {
			t := map[string]any{"type": "http", "method": "GET"}
			if host != "" {
				t["host"] = splitList(host)
			}
			// The server takes any of its comma-listed paths; sing-box sends exactly one.
			if paths := splitList(path); len(paths) > 0 {
				t["path"] = paths[0]
			}
			return t, true
		}
		return nil, true
	case "ws", "websocket":
		t := map[string]any{"type": "ws"}
		if path != "" {
			p, ed := splitEarlyData(path)
			t["path"] = p
			if ed > 0 {
				t["max_early_data"] = ed
				t["early_data_header_name"] = "Sec-WebSocket-Protocol"
			}
		}
		if host != "" {
			t["headers"] = map[string]any{"Host": host}
		}
		return t, true
	case "grpc":
		t := map[string]any{"type": "grpc"}
		if serviceName == "" {
			serviceName = path
		}
		if serviceName != "" {
			t["service_name"] = serviceName
		}
		return t, true
	case "h2", "http":
		t := map[string]any{"type": "http"}
		if strings.EqualFold(network, "h2") {
			t["method"] = "GET"
		}
		if host != "" {
			t["host"] = splitList(host)
		}
		if path != "" {
			t["path"] = path
		}
		return t, true
	case "httpupgrade":
		t := map[string]any{"type": "httpupgrade"}
		if host != "" {
			t["host"] = host
		}
		if path != "" {
			t["path"] = path
		}
		return t, true
	}
	return nil, false
}

func splitEarlyData(path string) (string, int) {
	u, err := url.Parse(path)
	if err != nil {
		return path, 0
	}
	q := u.Query()
	ed, _ := strconv.Atoi(q.Get("ed"))
	if ed <= 0 {
		return path, 0
	}
	q.Del("ed")
	u.RawQuery = q.Encode()
	return u.String(), ed
}

func parseVLESS(link string) (Profile, error) { return parseVLESSWith(link, true) }

func parseVLESSWith(link string, realityToXray bool) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	if u.User.Username() == "" {
		return Profile{}, errors.New("missing uuid")
	}
	if err := linkTLSError(q); err != nil {
		return Profile{}, err
	}
	if vlessEngineXray(q, realityToXray) {
		x, err := xrayVLESSOutbound(u, q, server, port)
		if err != nil {
			return Profile{}, err
		}
		return Profile{Name: fragmentName(link, ""), Type: "vless", Xray: x,
			Note: "Xray: " + normalizeXrayNetwork(firstNonEmpty(first(q, "type", "net"), "raw"))}, nil
	}
	out := map[string]any{"type": "vless", "server": server, "server_port": port, "uuid": u.User.Username()}
	out["packet_encoding"] = "xudp"
	if pe := q.Get("packetEncoding"); pe != "" {
		out["packet_encoding"] = packetEncoding(pe)
	}
	if tls := tlsOptions(q, server, false); tls != nil {
		out["tls"] = tls
	}
	transport, ok := linkTransport(q)
	// Vision works only on TLS directly over TCP; anywhere else it fails every connection.
	if flow := vlessFlow(q.Get("flow")); flow != "" && out["tls"] != nil && transport == nil {
		out["flow"] = flow
	}
	p := Profile{Name: fragmentName(link, ""), Type: "vless", Outbound: out}
	if !ok {
		return Profile{}, fmt.Errorf("transport %q is not supported", first(q, "type", "net"))
	}
	if transport != nil {
		out["transport"] = transport
	}
	if mux := linkMultiplex(q); mux != nil {
		out["multiplex"] = mux
	}
	return p, nil
}

func parseVMess(link string) (Profile, error) {
	body := link[len("vmess://"):]
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	decoded, ok := decodeBase64(body)
	if !ok {
		// Some clients export vmess in the vless-like URI form.
		u, err := parseURL(link)
		if err != nil {
			return Profile{}, errors.New("bad base64")
		}
		server, port, err := hostPort(u, 443)
		if err != nil {
			return Profile{}, err
		}
		q := u.Query()
		out := map[string]any{"type": "vmess", "server": server, "server_port": port, "uuid": u.User.Username(),
			"security": vmessSecurity(q.Get("encryption"))}
		if u.User.Username() == "" {
			return Profile{}, errors.New("missing uuid")
		}
		if err := linkTLSError(q); err != nil {
			return Profile{}, err
		}
		if streamNeedsXray("vmess", q) {
			return xrayServer("vmess", fragmentName(link, ""), server, port, u.User.Username(), q.Get("encryption"), q)
		}
		if tls := tlsOptions(q, server, false); tls != nil {
			out["tls"] = tls
		}
		t, ok := linkTransport(q)
		if !ok {
			return Profile{}, fmt.Errorf("transport %q is not supported for VMess", first(q, "type", "net"))
		}
		if t != nil {
			out["transport"] = t
		}
		if aid, _ := strconv.Atoi(q.Get("alterId")); aid > 0 {
			out["alter_id"] = aid
		}
		if mux := linkMultiplex(q); mux != nil {
			out["multiplex"] = mux
		}
		if q.Get("globalPadding") == "true" {
			out["global_padding"] = true
		}
		if q.Get("authenticatedLength") == "true" {
			out["authenticated_length"] = true
		}
		if pe := packetEncoding(q.Get("packetEncoding")); pe != "" {
			out["packet_encoding"] = pe
		}
		return Profile{Name: fragmentName(link, ""), Type: "vmess", Outbound: out}, nil
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(decoded), &v); err != nil {
		return Profile{}, err
	}
	str := func(k string) string {
		switch x := v[k].(type) {
		case string:
			return x
		case float64:
			return strconv.Itoa(int(x))
		case bool:
			return strconv.FormatBool(x)
		}
		return ""
	}
	server := strings.Trim(str("add"), "[]")
	port, _ := strconv.Atoi(str("port"))
	if server == "" || port <= 0 || port > 65535 {
		return Profile{}, errors.New("missing server")
	}
	if str("id") == "" {
		return Profile{}, errors.New("missing uuid")
	}
	out := map[string]any{"type": "vmess", "server": server, "server_port": port, "uuid": str("id"), "security": vmessSecurity(str("scy"))}
	if aid, _ := strconv.Atoi(str("aid")); aid > 0 {
		out["alter_id"] = aid
	}
	// What the v2rayN schema has no place for: Rawline writes it as a link's query, older versions and RawlineMobile
	// under the other name.
	extra, _ := url.ParseQuery(strings.ReplaceAll(firstNonEmpty(str("rawlineExtra"), str("throneExtra")), "+", "%2B"))
	if stream := v2rayNStream(v, str, extra); streamNeedsXray("vmess", stream) {
		return xrayServer("vmess", str("ps"), server, port, str("id"), str("scy"), stream)
	}
	q := url.Values{}
	for key, values := range extra {
		q[key] = values
	}
	q.Set("security", "tls")
	// An empty field says nothing about what the extra query names.
	for _, key := range []string{"sni", "alpn", "fp", "cs", "pcs", "ech", "disable_sni"} {
		if v := str(key); v != "" {
			q.Set(key, v)
		}
	}
	if v := firstNonEmpty(str("insecure"), str("allowInsecure")); v != "" {
		q.Set("allowInsecure", v)
	}
	// Only "tls" turns it on here: an sni with an empty tls is a plain server in v2rayN's format.
	if strings.EqualFold(strings.TrimSpace(str("tls")), "tls") {
		out["tls"] = tlsOptions(q, server, true)
	}
	t, ok := transportOptions(strings.TrimSpace(str("net")), str("host"), str("path"), str("path"), str("type"))
	if !ok {
		return Profile{}, fmt.Errorf("transport %q is not supported for VMess", str("net"))
	}
	if t != nil {
		transportExtras(t, extra)
		out["transport"] = t
	}
	if mux := linkMultiplex(extra); mux != nil {
		out["multiplex"] = mux
	}
	if extra.Get("globalPadding") == "true" {
		out["global_padding"] = true
	}
	if extra.Get("authenticatedLength") == "true" {
		out["authenticated_length"] = true
	}
	if pe := packetEncoding(firstNonEmpty(extra.Get("packetEncoding"), str("packetEncoding"))); pe != "" {
		out["packet_encoding"] = pe
	}
	return Profile{Name: str("ps"), Type: "vmess", Outbound: out}, nil
}

func vmessSecurity(raw string) string {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-cfb":
		return v
	}
	return "auto"
}

func parseTrojan(link string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	out := map[string]any{"type": "trojan", "server": server, "server_port": port, "password": userSecret(u)}
	if userSecret(u) == "" {
		return Profile{}, errors.New("missing password")
	}
	if err := linkTLSError(q); err != nil {
		return Profile{}, err
	}
	if linkSecurity(q) == "" {
		q.Set("security", "tls") // Trojan is TLS unless the link says otherwise
	}
	if streamNeedsXray("trojan", q) {
		return xrayServer("trojan", fragmentName(link, ""), server, port, userSecret(u), "", q)
	}
	if linkSecurity(q) != "none" {
		out["tls"] = tlsOptions(q, server, true)
	}
	t, ok := linkTransport(q)
	if !ok {
		return Profile{}, fmt.Errorf("transport %q is not supported for Trojan", first(q, "type", "net"))
	}
	if t != nil {
		out["transport"] = t
	}
	if mux := linkMultiplex(q); mux != nil {
		out["multiplex"] = mux
	}
	return Profile{Name: fragmentName(link, ""), Type: "trojan", Outbound: out}, nil
}

func parseShadowsocks(link string) (Profile, error) {
	name := fragmentName(link, "")
	body := link[len("ss://"):]
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	// Legacy form: ss://base64(method:password@host:port)
	if !strings.Contains(body, "@") {
		query := ""
		if i := strings.IndexByte(body, '?'); i >= 0 {
			body, query = body[:i], body[i:]
		}
		decoded, ok := decodeBase64(strings.TrimSuffix(body, "/"))
		if !ok {
			return Profile{}, errors.New("bad base64")
		}
		// The method and password go in escaped: in this form they come raw, with any '?', '#' or '%' in them.
		at := strings.LastIndexByte(decoded, '@')
		if at < 0 {
			return Profile{}, errors.New("bad server info")
		}
		m, pw, _ := strings.Cut(decoded[:at], ":")
		if query != "" && strings.Contains(decoded[at:], "?") {
			query = "&" + query[1:] // options inside and beside the base64
		}
		body = url.UserPassword(m, pw).String() + decoded[at:] + query
	}
	u, err := parseURL("ss://" + body)
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 0)
	if err != nil {
		return Profile{}, err
	}
	var method, password string
	if pw, has := u.User.Password(); has {
		method, password = u.User.Username(), pw
	} else {
		decoded, ok := decodeBase64(u.User.Username())
		if !ok || !strings.Contains(decoded, ":") {
			decoded = u.User.Username() // "method%3Apassword" of SIP002's plain form
			if !strings.Contains(decoded, ":") {
				return Profile{}, errors.New("bad user info")
			}
		}
		method, password, _ = strings.Cut(decoded, ":")
	}
	method = strings.ToLower(strings.TrimSpace(method))
	if method == "" {
		return Profile{}, errors.New("missing method")
	}
	if streamNeedsXray("shadowsocks", u.Query()) {
		return xrayServer("shadowsocks", name, server, port, password, method, u.Query())
	}
	out := map[string]any{"type": "shadowsocks", "server": server, "server_port": port, "method": method, "password": password}
	if uot := strings.TrimSpace(u.Query().Get("uot")); uot == "true" || uot != "" && uot[0] >= '1' && uot[0] <= '9' {
		out["udp_over_tcp"] = true
	}
	if plugin := u.Query().Get("plugin"); plugin != "" && plugin != "none" {
		name, opts, _ := strings.Cut(plugin, ";")
		opts = firstNonEmpty(u.Query().Get("plugin-opts"), opts)
		switch name {
		case "simple-obfs", "obfs-local", "obfs":
			name = "obfs-local"
		case "v2ray-plugin":
		default:
			return Profile{}, fmt.Errorf("plugin %q is not supported", name)
		}
		out["plugin"] = name
		out["plugin_opts"] = opts
	}
	if mux := linkMultiplex(u.Query()); mux != nil {
		out["multiplex"] = mux
	}
	return Profile{Name: name, Type: "shadowsocks", Outbound: out}, nil
}

var portList = regexp.MustCompile(`^(?:[^?#]*@)?(?:\[[^\]]+\]|[^:/?#\[]+):(\d+)([,\-][\d,\-]*)`)

// cutPortList takes a port list out of the authority (hy2://auth@host:443,20000-30000), which net/url rejects:
// the link keeps its first port.
func cutPortList(link string) (string, string) {
	scheme, rest, _ := strings.Cut(link, "://")
	m := portList.FindStringSubmatchIndex(rest)
	if m == nil {
		return link, ""
	}
	return scheme + "://" + rest[:m[3]] + rest[m[5]:], rest[m[2]:m[5]]
}

// hopOptions sets a Hysteria outbound's port hopping: mport= wins over the authority's own list.
func hopOptions(out map[string]any, q url.Values, authority string) {
	if ports := hopPorts(firstNonEmpty(q.Get("mport"), authority)); len(ports) > 0 {
		out["server_ports"] = ports
		if d := linkDuration(q.Get("hop_interval")); d != "" {
			out["hop_interval"] = d
		}
	}
}

func parseHysteria2(link string) (Profile, error) {
	name := fragmentName(link, "")
	link, hop := cutPortList(link)
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	server, port, err := hostPort(u, 443)
	if err != nil {
		return Profile{}, err
	}
	password := userSecret(u)
	out := map[string]any{"type": "hysteria2", "server": server, "server_port": port, "password": password}
	hopOptions(out, q, hop)
	if most := linkDuration(q.Get("hop_interval_max")); most != "" && out["hop_interval"] != nil {
		out["hop_interval_max"] = most
	}
	if pw := first(q, "obfs-password", "obfsParam"); pw != "" {
		sizes := q.Has("min_packet_size") || q.Has("max_packet_size")
		typ := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
		switch {
		case typ == "none" || typ == "plain":
		case typ == "gecko" || typ == "" && sizes:
			obfs := map[string]any{"type": "gecko", "password": pw}
			for _, k := range []string{"min_packet_size", "max_packet_size"} {
				if n, err := strconv.Atoi(q.Get(k)); err == nil && n > 0 && n <= 2048 {
					obfs[k] = n
				}
			}
			// The core's own are 512 and 1200, and it refuses a least above the most.
			least, most := 512, 1200
			if n, ok := obfs["min_packet_size"].(int); ok {
				least = n
			}
			if n, ok := obfs["max_packet_size"].(int); ok {
				most = n
			}
			if least > most {
				delete(obfs, "min_packet_size")
				delete(obfs, "max_packet_size")
			}
			out["obfs"] = obfs
		default:
			// A password alone, or an unknown name, is salamander: the only one there was.
			out["obfs"] = map[string]any{"type": "salamander", "password": pw}
		}
	}
	if up := bandwidthMbps(q.Get("upmbps")); up > 0 {
		out["up_mbps"] = up
	}
	if down := bandwidthMbps(q.Get("downmbps")); down > 0 {
		out["down_mbps"] = down
	}
	switch v := strings.TrimSpace(q.Get("bbr_profile")); v {
	case "standard", "conservative", "aggressive":
		out["bbr_profile"] = v
	}
	if q.Get("disable_chrome_parrot") == "true" {
		out["disable_chrome_parrot"] = true
	}
	out["tls"] = quicTLSOptions(q, server)
	return Profile{Name: name, Type: "hysteria2", Outbound: out}, nil
}

func parseHysteria(link string) (Profile, error) {
	name := fragmentName(link, "")
	link, hop := cutPortList(link)
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	out := map[string]any{"type": "hysteria", "server": server, "server_port": port}
	switch p := strings.ToLower(strings.TrimSpace(q.Get("protocol"))); p {
	case "", "udp":
	default:
		return Profile{}, fmt.Errorf("protocol %q is not supported", p)
	}
	hopOptions(out, q, hop)
	up := bandwidthMbps(first(q, "upmbps", "up"))
	down := bandwidthMbps(first(q, "downmbps", "down"))
	if up <= 0 {
		up = 10
	}
	if down <= 0 {
		down = 50
	}
	out["up_mbps"], out["down_mbps"] = up, down
	if auth := first(q, "auth", "auth_str"); auth != "" {
		out["auth_str"] = auth
	}
	if auth := q.Get("auth_base64"); auth != "" {
		// The core reads "auth" as base64 bytes.
		if raw, ok := decodeBase64(auth); ok {
			out["auth"] = base64.StdEncoding.EncodeToString([]byte(raw))
			delete(out, "auth_str")
		}
	}
	if obfs := first(q, "obfsParam", "obfs-password"); obfs != "" {
		out["obfs"] = obfs
	}
	for _, k := range []string{"recv_window_conn", "recv_window"} {
		if n, err := strconv.Atoi(q.Get(k)); err == nil && n > 0 {
			out[k] = n
		}
	}
	if q.Get("disable_mtu_discovery") == "true" {
		out["disable_mtu_discovery"] = true
	}
	out["tls"] = quicTLSOptions(q, server)
	return Profile{Name: name, Type: "hysteria", Outbound: out}, nil
}

func parseTUIC(link string) (Profile, error) {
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
	out := map[string]any{"type": "tuic", "server": server, "server_port": port, "uuid": u.User.Username(), "password": password}
	if u.User.Username() == "" {
		return Profile{}, errors.New("missing uuid")
	}
	switch cc := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(first(q, "congestion_control", "congestion"))), " ", "_"); cc {
	case "cubic", "new_reno", "bbr":
		out["congestion_control"] = cc
	}
	switch mode := strings.ToLower(strings.TrimSpace(q.Get("udp_relay_mode"))); mode {
	case "native", "quic":
		out["udp_relay_mode"] = mode
	}
	if truthy(first(q, "zero_rtt_handshake", "reduce_rtt")) {
		out["zero_rtt_handshake"] = true
	}
	if truthy(q.Get("udp_over_stream")) {
		out["udp_over_stream"] = true
		delete(out, "udp_relay_mode") // the core refuses the two together
	}
	if hb := linkDuration(q.Get("heartbeat")); hb != "" {
		out["heartbeat"] = hb
	}
	out["tls"] = quicTLSOptions(q, server)
	return Profile{Name: fragmentName(link, ""), Type: "tuic", Outbound: out}, nil
}

func parseSocks(link, scheme string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	gateway := truthy(first(q, "gateway", "use_gateway"))
	if gateway && u.Hostname() == "" {
		// The address is the network's gateway, whatever stands here.
		u.Host = "192.0.2.1:" + firstNonEmpty(u.Port(), "1080")
	}
	server, port, err := hostPort(u, 1080)
	if err != nil {
		return Profile{}, err
	}
	version := "5"
	switch scheme {
	case "socks4":
		version = "4"
	case "socks4a":
		version = "4a"
	}
	// socks::ParseFromLink (RawlineMobile Socks.kt): ?version= wins over the scheme; anything but 4 and 4a is 5.
	if v := strings.ToLower(strings.TrimSpace(q.Get("version"))); q.Has("version") {
		switch v {
		case "4", "4a":
			version = v
		default:
			version = "5"
		}
	}
	out := map[string]any{"type": "socks", "server": server, "server_port": port, "version": version}
	// gateway=1: the core dials the network's gateway, a phone that shares its proxy, whatever its address is.
	if gateway {
		out["use_gateway"] = true
	}
	// uot=true or a positive number: UDP over TCP, the core's udp_over_tcp (Socks.build). SOCKS4 carries no
	// UDP at all, so it stays off there.
	uot := strings.TrimSpace(q.Get("uot"))
	if n, err := strconv.Atoi(uot); (uot == "true" || (err == nil && n > 0)) && version == "5" {
		out["udp_over_tcp"] = true
	}
	if u.User != nil {
		user := u.User.Username()
		pass, hasPass := u.User.Password()
		if !hasPass {
			if decoded, ok := decodeBase64(user); ok && strings.Contains(decoded, ":") {
				user, pass, _ = strings.Cut(decoded, ":")
			}
		}
		if user != "" {
			out["username"] = user
			out["password"] = pass
		}
	}
	return Profile{Name: fragmentName(link, ""), Type: "socks", Outbound: out}, nil
}

// ErrSubscriptionURL marks an http(s) link with a path: a subscription to fetch, not a proxy.
var ErrSubscriptionURL = errors.New("subscription URL")

// proxyLinkKeys is what Rawline writes into the link of an HTTP proxy, besides tls_… and ech_…; any other key (a
// token) means a subscription. The dial fields have no counterpart here.
var proxyLinkKeys = map[string]bool{"path": true, "headers": true,
	"security": true, "sni": true, "peer": true, "disable_sni": true, "alpn": true, "fp": true, "insecure": true,
	"allowInsecure": true, "allow_insecure": true, "http_version": true, "disable_version_fallback": true, "cs": true, "pcs": true, "ech": true, "pbk": true, "sid": true,
	"reuse_addr": true, "connect_timeout": true, "tcp_fast_open": true, "tcp_multi_path": true, "udp_fragment": true,
	"quic_opener": true, "bind_interface": true, "inet4_bind_address": true, "inet6_bind_address": true}

// linkHTTPVersion reads http_version and disable_version_fallback into the outbound, over what is there already. A
// wrong value refuses the link: "HTTP/3 only" must not turn into any version.
func linkHTTPVersion(q url.Values, out map[string]any) error {
	for _, k := range []string{"http_version", "disable_version_fallback"} {
		if len(q[k]) > 1 {
			return fmt.Errorf("%s is given twice", k)
		}
	}
	if q.Has("http_version") {
		version, known := map[string]int{"0": 0, "1": 1, "2": 2, "3": 3}[q.Get("http_version")]
		if !known {
			return fmt.Errorf("bad http_version %q", q.Get("http_version"))
		}
		if delete(out, "version"); version != 0 {
			out["version"] = version
		}
	}
	if q.Has("disable_version_fallback") {
		off, err := linkSwitch(q, "disable_version_fallback")
		if err != nil {
			return err
		}
		if delete(out, "disable_version_fallback"); off {
			out["disable_version_fallback"] = true
		}
	}
	return nil
}

func parseHTTP(link, scheme string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	// As Rawline: a proxy's link has no page and names a port, a sign-in or the profile.
	if (u.Path != "" && u.Path != "/") || u.Port() == "" && u.User == nil && u.Fragment == "" {
		return Profile{}, ErrSubscriptionURL
	}
	q := u.Query()
	for k := range q {
		if !proxyLinkKeys[k] && !strings.HasPrefix(k, "tls_") && !strings.HasPrefix(k, "ech_") {
			return Profile{}, ErrSubscriptionURL
		}
	}
	defaultPort := 80
	if scheme == "https" || linkSecurity(q) == "tls" {
		defaultPort = 443
	}
	server, port, err := hostPort(u, defaultPort)
	if err != nil {
		return Profile{}, err
	}
	out := map[string]any{"type": "http", "server": server, "server_port": port}
	if u.User != nil {
		user := u.User.Username()
		pw, _ := u.User.Password()
		if pw == "" {
			// v2rayN's base64("user:password").
			if decoded, ok := decodeBase64(user); ok && strings.Contains(decoded, ":") {
				user, pw, _ = strings.Cut(decoded, ":")
			}
		}
		if user == "" {
			user = pw // http://:token@host
		}
		out["username"] = user
		if pw != "" {
			out["password"] = pw
		}
	}
	if scheme == "https" || linkSecurity(q) == "tls" {
		out["tls"] = tlsOptions(q, server, true)
	}
	if err := linkHTTPVersion(q, out); err != nil {
		return Profile{}, err
	}
	if path := q.Get("path"); path != "" {
		out["path"] = path
	}
	// name,value,name,value: each part percent-encoded once more, so a comma inside one is %2C.
	if parts := strings.Split(q.Get("headers"), ","); len(parts) > 1 && len(parts)%2 == 0 {
		headers := map[string]any{}
		for i := 0; i < len(parts); i += 2 {
			headers[unescape(parts[i])] = unescape(parts[i+1])
		}
		out["headers"] = headers
	}
	assumed := false
	if !saysInsecure(q) {
		out, assumed = assumedInsecure(out)
	}
	return Profile{Name: fragmentName(link, ""), Type: "http", Outbound: out, insecureAssumed: assumed}, nil
}

func parseWireGuard(link string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 51820)
	if err != nil {
		return Profile{}, err
	}
	q := u.Query()
	privateKey := u.User.Username()
	if privateKey == "" {
		privateKey = first(q, "privatekey", "private_key", "secretKey")
	}
	if privateKey == "" {
		return Profile{}, errors.New("missing private key")
	}
	addresses := splitList(first(q, "address", "ip"))
	if local := q.Get("local_address"); local != "" {
		addresses = splitList(strings.ReplaceAll(local, "-", ","))
	}
	if len(addresses) == 0 {
		return Profile{}, errors.New("missing address")
	}
	for i, a := range addresses {
		if !strings.Contains(a, "/") {
			if ip := net.ParseIP(a); ip != nil && ip.To4() == nil {
				addresses[i] = a + "/128"
			} else {
				addresses[i] = a + "/32"
			}
		}
	}
	peer := map[string]any{
		"address":     server,
		"port":        port,
		"public_key":  first(q, "publickey", "public_key", "publicKey", "peer_public_key"),
		"allowed_ips": []string{"0.0.0.0/0", "::/0"},
	}
	if peer["public_key"] == "" {
		return Profile{}, errors.New("missing public key")
	}
	if psk := first(q, "presharedkey", "pre_shared_key", "preshared_key", "psk"); psk != "" {
		peer["pre_shared_key"] = psk
	}
	if reserved := splitList(q.Get("reserved")); len(reserved) == 3 {
		var r []int
		for _, s := range reserved {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 || n > 255 {
				r = nil
				break
			}
			r = append(r, n)
		}
		if r != nil {
			peer["reserved"] = r
		}
	} else if raw, ok := decodeBase64(q.Get("reserved")); ok && len(raw) == 3 {
		peer["reserved"] = []int{int(raw[0]), int(raw[1]), int(raw[2])}
	}
	if ka := keepaliveInterval(first(q, "keepalive", "persistent_keepalive", "persistent_keepalive_interval")); ka != nil {
		peer["persistent_keepalive_interval"] = ka
	}
	out := map[string]any{"type": "wireguard", "address": addresses, "private_key": privateKey, "peers": []any{peer}}
	if mtu, _ := strconv.Atoi(q.Get("mtu")); mtu > 0 {
		out["mtu"] = mtu
	}
	if dns := splitList(strings.ReplaceAll(strings.ReplaceAll(q.Get("dns"), "+", " "), " ", "")); len(dns) > 0 {
		out["dns"] = dns // tunnelResolvers
	}
	// AmneziaWG parameters (the throneproj sing-box fork's amnezia_wg block).
	awg := map[string]any{}
	for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4"} {
		if n, err := strconv.Atoi(q.Get(k)); err == nil {
			awg[k] = n
		}
	}
	for k, field := range awgTextKeys {
		v := strings.TrimSpace(q.Get(k))
		if len(k) == 2 && k[0] == 'i' {
			v = strings.ReplaceAll(v, "+", " ") // "<b 0x…><t>": spaces in the packets, written as pluses, and no plus
		}
		if v != "" {
			awg[field] = v
		}
	}
	for _, k := range []string{"random_trailers", "disable_cookies"} {
		if truthy(first(q, k, strings.ReplaceAll(k, "_", ""))) {
			awg[k] = true
		}
	}
	typ := "wireguard"
	if len(awg) > 0 {
		out["amnezia_wg"] = awg
		typ = "amneziawg"
	}
	return Profile{Name: fragmentName(link, ""), Type: typ, Outbound: out, Endpoint: true}, nil
}

func parseAnyTLS(link string) (Profile, error) {
	u, err := parseURL(link)
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return Profile{}, err
	}
	out := map[string]any{"type": "anytls", "server": server, "server_port": port, "password": userSecret(u)}
	q := u.Query()
	if userSecret(u) == "" {
		return Profile{}, errors.New("missing password")
	}
	if err := linkTLSError(q); err != nil {
		return Profile{}, err
	}
	for _, k := range []string{"idle_session_check_interval", "idle_session_timeout"} {
		if d := linkDuration(q.Get(k)); d != "" {
			out[k] = d
		}
	}
	if n, err := strconv.Atoi(q.Get("min_idle_session")); err == nil && n > 0 {
		out["min_idle_session"] = n
	}
	out["tls"] = tlsOptions(q, server, true)
	return Profile{Name: fragmentName(link, ""), Type: "anytls", Outbound: out}, nil
}

var proxyTypes = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "shadowsocks": true, "shadowsocksr": true, "hysteria": true,
	"hysteria2": true, "tuic": true, "socks": true, "http": true, "wireguard": true, "anytls": true,
	"shadowtls": true, "naive": true, "ssh": true, "mieru": true, "snell": true, "juicity": true,
	"openvpn-client": true, "openconnect": true, "masque": true, "masque-client": true, "dnstt": true, "masterdns": true, "trusttunnel": true,
	"phobos": true, "l2tp": true, "ikev2": true, "sudoku": true, "dpi": true,
}

// coreSpelling brings values that Rawline takes more freely to the form of the core: version 5 of Snell, whose servers
// serve version 4 clients, and the certificate fingerprints of OpenVPN with colons.
func coreSpelling(obj map[string]any) error {
	switch str(obj["type"]) {
	case "dpi":
		return bypassSpelling(obj)
	case "snell":
		if version, _ := obj["version"].(float64); version == 5 {
			obj["version"] = 4
		}
	case "openvpn-client":
		tls, _ := obj["tls"].(map[string]any)
		var prints []string
		switch v := tls["peer_fingerprint"].(type) {
		case string:
			prints = []string{v}
		case []any:
			for _, item := range v {
				prints = append(prints, str(item))
			}
		}
		if len(prints) == 0 {
			return nil
		}
		tls = copyMap(tls)
		delete(tls, "peer_fingerprint")
		for _, item := range prints {
			if err := ovpnPeerFingerprint(tls, item); err != nil {
				return err
			}
		}
		obj["tls"] = tls
	}
	return nil
}

// ipsecError names what an L2TP or IKEv2 server lacks, as Rawline and RawlineMobile do.
func ipsecError(obj map[string]any) error {
	user, password, psk := strings.TrimSpace(str(obj["username"])), str(obj["password"]), str(obj["psk"])
	switch str(obj["type"]) {
	case "l2tp":
		if user == "" || password == "" {
			return errors.New("для L2TP нужны имя пользователя и пароль")
		}
	case "ikev2":
		if psk == "" && (user == "" || password == "") || psk != "" && (str(obj["local_id"]) == "" || user != "" || password != "") {
			return errors.New("для IKEv2 нужны имя пользователя и пароль или общий ключ с локальным идентификатором")
		}
	}
	return nil
}

// endpointTypes are the ones the core takes under "endpoints": as an outbound they are an unknown type.
var endpointTypes = map[string]bool{"wireguard": true, "openvpn-client": true, "openconnect": true, "masque": true, "masque-client": true}

var xrayProxyProtocols = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "shadowsocks": true, "socks": true, "http": true,
	"wireguard": true, "hysteria": true,
}

// profileType is the profile's type for a core type: "openvpn-client" is "openvpn", but a MASQUE server is not WARP.
func profileType(typ string) string {
	if typ == "masque-client" {
		return typ
	}
	return strings.TrimSuffix(typ, "-client")
}

func isList(raw any) bool { _, ok := raw.([]any); return ok }

// parseJSON accepts one sing-box outbound, a list of them, or a config with outbounds/endpoints.
func parseJSON(text string) ([]Profile, error) {
	var raw any
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		return nil, err
	}
	if links := linkList(raw); links != nil {
		list, err := parseText(strings.Join(links, "\n"))
		if err != nil {
			return nil, errLinkList{err}
		}
		return list, nil
	}
	var items []any
	switch v := raw.(type) {
	case []any:
		items = v
	case map[string]any:
		if outs, ok := v["outbounds"].([]any); ok {
			// The original S3 Bypass app's Xray config: its fedarisha outbound, named by remarks.
			for _, o := range outs {
				if m, ok := o.(map[string]any); ok && m["protocol"] == "fedarisha" {
					name, _ := v["remarks"].(string)
					if tag, _ := m["tag"].(string); name == "" && tag != "proxy" {
						name = tag
					}
					settings, _ := m["settings"].(map[string]any)
					p, err := s3BypassProfile(name, settings)
					if err != nil {
						return nil, err
					}
					return []Profile{p}, nil
				}
			}
			if profiles, ok := xrayConfigProfiles(v); ok {
				if len(profiles) == 0 {
					return nil, errors.New("no servers in the Xray config")
				}
				return profiles, nil
			}
			items = append(items, outs...)
			if eps, ok := v["endpoints"].([]any); ok {
				items = append(items, eps...)
			}
		} else if eps, ok := v["endpoints"].([]any); ok {
			items = eps
		} else {
			items = []any{v}
		}
	}
	// Rawline shares a server as it stores it, not as the core takes it.
	var unread error
	items = slices.Clone(items)
	for i, item := range items {
		obj, ok := item.(map[string]any)
		if _, own := obj["supported"].(bool); !ok || own || isStoredRelay(obj) {
			continue
		}
		obj, assumed := assumedInsecure(obj)
		if assumed {
			obj[assumedKey] = true
		}
		if obj["protocol"] != nil && obj["type"] == nil {
			items[i] = xrayFromStored(obj)
		} else if stored, err := fromStored(obj); err != nil {
			unread, items[i] = err, nil
		} else {
			items[i] = stored
		}
	}
	var profiles []Profile
	byTag := map[string]map[string]any{}
	for _, item := range items {
		if obj, ok := item.(map[string]any); ok && str(obj["type"]) != "" && str(obj["tag"]) != "" {
			byTag[str(obj["tag"])] = copyMap(obj)
		}
	}
	server := func(obj map[string]any) Profile {
		typ, own := str(obj["type"]), copyMap(obj)
		delete(own, "tag")
		assumed := own[assumedKey] == true
		delete(own, assumedKey)
		for k := range own {
			if strings.EqualFold(k, "detour") {
				delete(own, k)
			}
		}
		if p, ok := singBoxXray(firstNonEmpty(str(obj["tag"]), typ), own); ok {
			p.insecureAssumed = assumed
			return p
		}
		return Profile{Name: firstNonEmpty(str(obj["tag"]), typ), Type: profileType(typ), Outbound: own, Endpoint: endpointTypes[typ], Supported: true, insecureAssumed: assumed}
	}
	dialing := xrayDialing(items)
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if _, whole := obj["outbounds"].([]any); whole && isList(raw) {
			// A list of whole configs: one that holds no server takes nothing from the others.
			if text, err := json.Marshal(obj); err == nil {
				if list, err := parseJSON(string(text)); err == nil {
					profiles = append(profiles, list...)
				}
			}
			continue
		}
		if obj["type"] == nil && strings.EqualFold(str(obj["protocol"]), "fedarisha") {
			// The S3 Bypass outbound copied on its own.
			settings, _ := obj["settings"].(map[string]any)
			name := str(obj["tag"])
			if name == "proxy" {
				name = ""
			}
			p, err := s3BypassProfile(name, settings)
			if err != nil {
				unread = err
				continue
			}
			profiles = append(profiles, p)
			continue
		}
		if protocol, ok := obj["protocol"].(string); ok && obj["type"] == nil {
			if dialing != nil {
				// One dials through another: read together, as a config's are, in the place of the first.
				if len(dialing) > 0 {
					list, _ := xrayConfigProfiles(map[string]any{"outbounds": dialing})
					profiles = append(profiles, list...)
					dialing = dialing[:0]
				}
				continue
			}
			// Xray takes a protocol in any case.
			if protocol = strings.ToLower(protocol); !xrayProxyProtocols[protocol] {
				continue
			}
			name, _ := obj["tag"].(string)
			profiles = append(profiles, Profile{Name: firstNonEmpty(name, protocol), Type: protocol, Xray: withoutDialer(obj), Supported: true, Note: "Xray"})
			continue
		}
		if p, ok := ownProfile(obj); ok {
			profiles = append(profiles, p)
			continue
		} else if _, own := obj["supported"].(bool); own && hasFold(obj, "outbound", "xray", "carrier", "members", "config") {
			unread = errors.New("the profile holds something other than a server")
			continue // its name and type alone would pass for a server
		}
		typ, _ := obj["type"].(string)
		if typ == "olcrtc" {
			p, err := parseOlcRTCJSON(obj)
			if err != nil {
				return nil, err
			}
			profiles = append(profiles, p)
			continue
		}
		if typ == "s3bypass" {
			name, _ := obj["name"].(string)
			p, err := s3BypassProfile(firstNonEmpty(name, str(obj["tag"])), obj)
			if err != nil {
				return nil, err
			}
			profiles = append(profiles, p)
			continue
		}
		if p, ours, err := storedRelay(obj); ours {
			if err != nil {
				unread = err
				continue
			}
			profiles = append(profiles, p)
			continue
		}
		if typ == "pptp" {
			unread = errors.New("PPTP работает только в Rawline для компьютера: iOS не даёт приложениям нужных ему соединений (GRE)")
			continue
		}
		if typ == "tailscale" || typ == "netbird" {
			unread = errors.New(map[string]string{"tailscale": "Tailscale", "netbird": "NetBird"}[typ] + " работает только в Rawline для компьютера и Android: для iOS он занимает слишком много памяти")
			continue
		}
		if !proxyTypes[typ] {
			continue
		}
		if err := ipsecError(obj); err != nil {
			unread = err
			continue
		}
		if err := coreSpelling(obj); err != nil {
			unread = err
			continue
		}
		profiles = append(profiles, throughFront(server(obj), singBoxDetour(obj), func(tag string) (frontHop, bool) {
			hop := byTag[tag]
			if isPassThrough(str(hop["type"])) {
				return frontHop{pass: true, next: singBoxDetour(hop)}, true
			}
			return frontHop{profile: server(hop), next: singBoxDetour(hop)}, proxyTypes[str(hop["type"])] && tag != str(obj["tag"])
		}))
	}
	if len(profiles) == 0 {
		if unread != nil {
			return nil, unread
		}
		return nil, errors.New("no outbounds in JSON")
	}
	return profiles, nil
}
