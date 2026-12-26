package rlios

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The TLS and transport keys of share links, read as RawlineMobile reads them (outbound/common/Tls.kt,
// Transport.kt): a value the core would refuse is dropped, so one odd parameter does not stop the server.

// singBoxFingerprints are the names sing-box's uTLS client takes (utls_client.go).
var singBoxFingerprints = map[string]bool{"chrome": true, "chrome_psk": true, "chrome_psk_shuffle": true,
	"chrome_padding_psk_shuffle": true, "chrome_pq": true, "chrome_pq_psk": true, "firefox": true, "edge": true,
	"safari": true, "360": true, "qq": true, "ios": true, "android": true, "random": true, "randomized": true}

// secureCipherSuites are the only names sing-box takes (Go's tls.CipherSuites).
var secureCipherSuites = map[string]bool{"TLS_AES_128_GCM_SHA256": true, "TLS_AES_256_GCM_SHA384": true,
	"TLS_CHACHA20_POLY1305_SHA256": true, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA": true,
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA": true, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA": true,
	"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA": true, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": true,
	"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": true, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": true,
	"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": true, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": true,
	"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": true}

var errRealityKey = errors.New("REALITY without its public key (pbk)")

// linkTLSError refuses a REALITY link without a key: it would quietly become plain TLS.
func linkTLSError(q url.Values) error {
	if linkSecurity(q) == "reality" && realityKey(q) == "" {
		return errRealityKey
	}
	return nil
}

func linkSecurity(q url.Values) string { return strings.ToLower(strings.TrimSpace(q.Get("security"))) }

// realityKey is pbk without the "=" padding both cores refuse.
func realityKey(q url.Values) string {
	return strings.TrimRight(strings.TrimSpace(first(q, "pbk", "publicKey")), "=")
}

// linkFingerprint is fp as sing-box spells it, or "" for none and for one it does not know.
func linkFingerprint(q url.Values) string {
	fp := strings.ToLower(strings.TrimSpace(q.Get("fp")))
	if !singBoxFingerprints[fp] {
		return ""
	}
	return fp
}

// tlsOptions maps the common v2rayN/Xray share-link TLS keys onto sing-box outbound TLS.
func tlsOptions(q url.Values, server string, forceEnabled bool) map[string]any {
	security := linkSecurity(q)
	sni := first(q, "peer", "sni", "serverName")
	pbk := realityKey(q)
	switch security {
	case "tls", "true", "1", "reality", "xtls":
	case "":
		// An sni alone still means TLS.
		if !forceEnabled && sni == "" && pbk == "" {
			return nil
		}
	default:
		if !forceEnabled {
			return nil
		}
	}
	tls := map[string]any{"enabled": true}
	if sni == "" && net.ParseIP(server) == nil {
		sni = server
	}
	if sni != "" {
		tls["server_name"] = sni
	}
	if truthy(q.Get("disable_sni")) {
		tls["disable_sni"] = true
	}
	if truthy(first(q, "allowInsecure", "insecure", "allow_insecure", "skip-cert-verify")) {
		tls["insecure"] = true
	}
	if alpn := splitList(q.Get("alpn")); len(alpn) > 0 {
		tls["alpn"] = alpn
	}
	var suites []string
	for _, s := range splitList(strings.ReplaceAll(first(q, "cs", "tls_cipher_suites"), ":", ",")) {
		if secureCipherSuites[s] {
			suites = append(suites, s)
		}
	}
	if len(suites) > 0 {
		tls["cipher_suites"] = suites
	}
	for key, field := range map[string]string{"tls_min_version": "min_version", "tls_max_version": "max_version"} {
		switch v := strings.TrimSpace(q.Get(key)); v {
		case "1.0", "1.1", "1.2", "1.3":
			tls[field] = v
		}
	}
	if pins := certificatePins(first(q, "pcs", "pinSHA256")); len(pins) > 0 {
		tls["certificate_sha256"] = pins
	}
	// A CA of one's own: PEM, its lines joined by commas.
	ca := linkPEM(q.Get("tls_certificate"))
	if tls["certificate_sha256"] == nil && len(ca) > 0 && strings.Contains(ca[0], "BEGIN CERTIFICATE") {
		tls["certificate"] = ca
	}
	// The client's own; one without the other is refused.
	cert, key := linkPEM(q.Get("tls_client_certificate")), linkPEM(q.Get("tls_client_key"))
	if len(cert) > 0 && len(key) > 0 && strings.Contains(cert[0], "BEGIN CERTIFICATE") && strings.Contains(key[0], "PRIVATE KEY-----") {
		tls["client_certificate"], tls["client_key"] = cert, key
	}
	fp := linkFingerprint(q)
	if pbk != "" {
		reality := map[string]any{"enabled": true, "public_key": pbk}
		if sid := strings.TrimSpace(first(q, "sid", "shortId")); realityShortID.MatchString(sid) {
			reality["short_id"] = sid
		}
		tls["reality"] = reality
		if fp == "" {
			fp = "chrome"
		}
	} else if ech := echOptions(q); ech != nil {
		tls["ech"] = ech
	}
	if fp != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	// sing-box 1.15 names the method: segment, disorder (its variant) or record; older links have two switches.
	fragment := strings.ToLower(strings.TrimSpace(q.Get("tls_fragment")))
	switch {
	case fragment == "segment" || fragment == "disorder" || truthy(fragment):
		tls["fragment"] = true
	case fragment == "record" || truthy(q.Get("tls_record_fragment")):
		tls["record_fragment"] = true
	}
	if delay, err := time.ParseDuration(strings.TrimSpace(q.Get("tls_fragment_fallback_delay"))); err == nil && delay > 0 && tls["fragment"] != nil {
		tls["fragment_fallback_delay"] = delay.String()
	}
	return tls
}

var realityShortID = regexp.MustCompile(`^(?:[0-9a-fA-F]{2}){1,8}$`)

// quicTLSOptions is tlsOptions for the QUIC protocols: they dial with Go's own TLS, which has no uTLS and no
// REALITY (a link with fp= would not start).
func quicTLSOptions(q url.Values, server string) map[string]any {
	tls := tlsOptions(q, server, true)
	delete(tls, "utls")
	delete(tls, "reality")
	for _, k := range []string{"fragment", "record_fragment", "fragment_fallback_delay"} {
		delete(tls, k) // there is no TCP stream to cut
	}
	return tls
}

// certificatePins reads SHA-256 certificate hashes, hex (":" or "-" between bytes allowed) or base64, into the
// base64 sing-box takes; anything else is left out.
func certificatePins(text string) []string {
	var out []string
	for _, pin := range splitList(text) {
		raw, err := hex.DecodeString(strings.NewReplacer(":", "", "-", "").Replace(pin))
		if err != nil || len(raw) != 32 {
			decoded, ok := decodeBase64(pin)
			if !ok || len(decoded) != 32 {
				continue
			}
			raw = []byte(decoded)
		}
		out = append(out, base64.StdEncoding.EncodeToString(raw))
	}
	return out
}

// linkPEM reads PEM text whose lines a link joins by commas. Links write a space as "+" and a plus as one, too: the
// marks hold spaces, the base64 only pluses.
func linkPEM(text string) []string {
	lines := splitList(text)
	for i, line := range lines {
		var out strings.Builder
		at := 0
		for _, mark := range pemMark.FindAllStringIndex(line, -1) {
			out.WriteString(strings.ReplaceAll(line[at:mark[0]], " ", "+"))
			out.WriteString(strings.ReplaceAll(line[mark[0]:mark[1]], "+", " "))
			at = mark[1]
		}
		lines[i] = out.String() + strings.ReplaceAll(line[at:], " ", "+")
	}
	return lines
}

var pemMark = regexp.MustCompile(`-----[A-Z0-9 _+]*-----`)

// echConfigBody is an ECH config as standard base64, which PEM and Xray take: links write it URL-safe too, configs as
// whole PEM text or its lines joined by commas (Rawline's NormalizeConfig). "" when it is none.
func echConfigBody(config string) string {
	config = pemMark.ReplaceAllString(strings.ReplaceAll(config, `\n`, "\n"), "")
	raw, ok := decodeBase64(strings.Map(func(r rune) rune {
		if strings.ContainsRune(",\"'[]", r) {
			return -1
		}
		return r
	}, config))
	if !ok || raw == "" {
		return ""
	}
	return base64.StdEncoding.EncodeToString([]byte(raw))
}

// echOptions reads ech: off (empty, 0, false), on (1, true: the config comes from DNS), a query name
// ("name", "name+https://resolver") or a config in base64. The resolver has no place in sing-box.
func echOptions(q url.Values) map[string]any {
	v := strings.TrimSpace(q.Get("ech"))
	config, name := strings.TrimSpace(q.Get("ech_config")), strings.TrimSpace(q.Get("ech_server_name"))
	on := v != "" && v != "0" && !strings.EqualFold(v, "false")
	if q.Has("ech_enabled") {
		on = truthy(q.Get("ech_enabled"))
	}
	if !on {
		return nil
	}
	switch {
	case v == "" || v == "1" || strings.EqualFold(v, "true"):
	case strings.Contains(v, "://"):
		if at := strings.IndexByte(v, '+'); at > 0 && at < strings.Index(v, "://") && name == "" {
			name = strings.TrimSpace(v[:at])
		}
	case strings.Contains(v, "."):
		name = firstNonEmpty(name, v)
	default:
		config = firstNonEmpty(config, v)
	}
	ech := map[string]any{"enabled": true}
	if config != "" {
		body := echConfigBody(config)
		if body == "" {
			return nil
		}
		ech["config"] = []string{"-----BEGIN ECH CONFIGS-----", body, "-----END ECH CONFIGS-----"}
	}
	if name != "" {
		ech["query_server_name"] = name
	}
	return ech
}

// linkTransport is transportOptions for a link's query, with the keys only sing-box links carry.
func linkTransport(q url.Values) (map[string]any, bool) {
	network := strings.ToLower(strings.TrimSpace(first(q, "type", "net")))
	t, ok := transportOptions(network, q.Get("host"), q.Get("path"), q.Get("serviceName"), q.Get("headerType"))
	if t == nil {
		return t, ok
	}
	transportExtras(t, q)
	return t, ok
}

// transportExtras are those keys.
func transportExtras(t map[string]any, q url.Values) {
	if t["type"] == "ws" {
		if _, have := t["max_early_data"]; !have {
			if ed, _ := strconv.Atoi(first(q, "max_early_data", "ed")); ed > 0 {
				t["max_early_data"] = ed
				t["early_data_header_name"] = "Sec-WebSocket-Protocol"
			}
		}
		if q.Has("early_data_header_name") {
			t["early_data_header_name"] = q.Get("early_data_header_name")
		}
	}
	if t["type"] == "http" {
		if m := strings.TrimSpace(q.Get("method")); m != "" {
			t["method"] = m
		}
	}
	if h := strings.Split(q.Get("headers"), "|"); len(h) > 1 && len(h)%2 == 0 && t["type"] != "grpc" {
		headers, _ := t["headers"].(map[string]any)
		if headers == nil {
			headers = map[string]any{}
		}
		for i := 0; i < len(h); i += 2 {
			headers[h[i]] = h[i+1]
		}
		t["headers"] = headers
	}
}

// linkMultiplex is sing-box's multiplex as Rawline writes it into links; nil when it is off or not named.
func linkMultiplex(q url.Values) map[string]any {
	if q.Get("mux") != "true" {
		return nil
	}
	mux := map[string]any{"enabled": true}
	switch protocol := strings.TrimSpace(q.Get("mux_protocol")); protocol {
	case "smux", "yamux", "h2mux":
		mux["protocol"] = protocol
	}
	number := func(key string) int {
		n, _ := strconv.Atoi(strings.TrimSpace(q.Get(key)))
		return max(n, 0)
	}
	// The core takes either the connections or the streams of one.
	if n := number("mux_max_connections"); n > 0 {
		mux["max_connections"] = n
		if n := number("mux_min_streams"); n > 0 {
			mux["min_streams"] = n
		}
	} else if n := number("mux_max_streams"); n > 0 {
		mux["max_streams"] = n
	}
	if q.Get("mux_padding") == "true" {
		mux["padding"] = true
	}
	if q.Get("brutal_enabled") == "true" {
		mux["brutal"] = map[string]any{"enabled": true, "up_mbps": max(number("brutal_up_mbps"), 1), "down_mbps": max(number("brutal_down_mbps"), 1)}
	}
	return mux
}

// vlessFlow is the flow the engine can use: "none" and unknown names are no flow at all.
func vlessFlow(raw string) string {
	switch f := strings.ToLower(strings.TrimSpace(raw)); f {
	case "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		return f
	}
	return ""
}

func packetEncoding(raw string) string {
	switch v := strings.TrimSpace(raw); v {
	case "xudp", "packetaddr":
		return v
	}
	return ""
}

// hopPorts turns a port list ("443,20000-30000") into sing-box's server_ports, which takes ranges with ":" only.
func hopPorts(text string) []string {
	var out []string
	for _, item := range splitList(strings.ReplaceAll(text, "/", ",")) {
		from, to, isRange := strings.Cut(strings.ReplaceAll(item, "-", ":"), ":")
		if !isRange {
			to = from
		}
		a, errA := strconv.Atoi(strings.TrimSpace(from))
		b, errB := strconv.Atoi(strings.TrimSpace(to))
		if errA != nil || errB != nil || a < 1 || b > 65535 || a > b {
			continue
		}
		out = append(out, strconv.Itoa(a)+":"+strconv.Itoa(b))
	}
	return out
}

// linkDuration is a Go duration; a bare number is seconds. "" when it is neither.
func linkDuration(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	if n, err := strconv.Atoi(text); err == nil {
		if n <= 0 {
			return ""
		}
		return text + "s"
	}
	if !goDuration.MatchString(text) {
		return ""
	}
	return text
}

var goDuration = regexp.MustCompile(`^(?:\d+(?:\.\d+)?(?:ms|s|m|h))+$`)

var bandwidthText = regexp.MustCompile(`^(\d+(?:\.\d+)?)\s*([KMGTkmgt]?)(?:([bB])(?:ps|/s)?|ps)?$`)

// bandwidthMbps reads "100", "100 Mbps", "50 MB/s", "1 Gbps"; 0 when unusable.
func bandwidthMbps(text string) int {
	m := bandwidthText.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return 0
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0
	}
	if m[2] != "" || m[3] != "" {
		scale := map[string]float64{"K": 1e-3, "M": 1, "G": 1e3, "T": 1e6, "": 1e-6}[strings.ToUpper(m[2])]
		if m[3] == "B" {
			scale *= 8
		}
		v *= scale
	}
	switch {
	case v <= 0:
		return 0
	case v < 1:
		return 1
	case v > 1e6:
		return 1e6
	}
	return int(v)
}
