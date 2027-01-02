package rlios

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Xray runs in the same Go runtime as sing-box (RawlineCore/mobile starts it in-process). On iOS it is
// used only where sing-box cannot carry the link (xhttp, mKCP, XDRIVE, VLESS Encryption, finalmask,
// ML-DSA REALITY...), the same rule as RawlineMobile's useXrayVless with its default preference minus
// "REALITY goes to Xray": sing-box is the lighter engine, which matters under the 50 MB budget.

var xrayNetworks = map[string]bool{"raw": true, "tcp": true, "xhttp": true, "splithttp": true, "ws": true, "httpupgrade": true, "grpc": true, "kcp": true, "xdrive": true}

func normalizeXrayNetwork(network string) string {
	switch n := strings.ToLower(strings.TrimSpace(network)); n {
	case "tcp":
		return "raw"
	case "splithttp":
		return "xhttp"
	case "mkcp":
		return "kcp"
	case "websocket":
		return "ws"
	default:
		return n
	}
}

// xrayNetwork is a stream's transport: "method" is its name since Xray 26, and an empty one is no choice.
func xrayNetwork(stream map[string]any) string {
	return normalizeXrayNetwork(firstNonEmpty(strings.TrimSpace(str(stream["method"])), str(stream["network"])))
}

// vlessNeedsXray mirrors OutboundFactory.useXrayVless (RawlineMobile) for the iOS preference.
func vlessNeedsXray(q url.Values) bool { return vlessEngineXray(q, true) }

// vlessEngineXray is vlessNeedsXray; realityToXray false keeps plain REALITY on sing-box (a later hop of a
// chain, which Xray outbounds here cannot be).
func vlessEngineXray(q url.Values, realityToXray bool) bool {
	transport := normalizeXrayNetwork(first(q, "type", "net"))
	encryption := q.Get("encryption")
	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	xrayOnly := q.Has("fm") || q.Has("finalmask") || q.Has("vcn") || q.Has("cs") ||
		strings.EqualFold(strings.TrimSpace(q.Get("flow")), "xtls-rprx-vision-udp443") ||
		(encryption != "" && !strings.EqualFold(encryption, "none")) ||
		q.Get("extra") != "" ||
		(security == "reality" && strings.TrimSpace(q.Get("pqv")) != "")
	if transport != "" && !xrayNetworks[transport] {
		return xrayOnly
	}
	if transport == "kcp" {
		return true
	}
	// Xray refuses REALITY over ws and httpupgrade, which sing-box carries.
	realityOnXray := transport == "" || transport == "raw" || transport == "xhttp" || transport == "grpc"
	if !xrayOnly && security == "reality" && !realityOnXray {
		return false
	}
	rawHTTPOverTLS := (transport == "" || transport == "raw") && q.Get("headerType") == "http" &&
		(security == "tls" || q.Get("sni") != "")
	// RawlineMobile's default (XhttpAndReality): XHTTP and REALITY go to Xray. sing-box's REALITY
	// client fails the verification on servers Xray connects to ("reality verification failed").
	return xrayOnly || rawHTTPOverTLS || transport == "xhttp" || transport == "xdrive" || (realityToXray && security == "reality")
}

// singBoxHop is p on sing-box when only the REALITY preference put it on Xray: a chain's later hop dials
// through the hop before it, which only sing-box outbounds do here (as before REALITY went to Xray).
func singBoxHop(p Profile) (Profile, bool) {
	if p.Type != "vless" || !strings.HasPrefix(strings.ToLower(p.Link), "vless://") {
		return p, false
	}
	sb, err := parseVLESSWith(p.Link, false)
	if err != nil || sb.Xray != nil || sb.Outbound == nil {
		return p, false
	}
	p.Xray, p.Outbound, p.Note = nil, sb.Outbound, sb.Note
	return p, true
}

// withEngineOfLink moves a VLESS profile saved before REALITY went to Xray onto the engine its link
// asks for now, so stored servers need no re-import.
func withEngineOfLink(p Profile) Profile {
	if p.Type != "vless" || p.Xray != nil || p.Config != nil || !strings.HasPrefix(strings.ToLower(p.Link), "vless://") {
		return p
	}
	u, err := parseURL(p.Link)
	if err != nil || !vlessNeedsXray(u.Query()) {
		return p
	}
	parsed, err := ParseLink(p.Link)
	if err != nil || parsed.Xray == nil {
		return p
	}
	p.Xray, p.Outbound, p.Note = parsed.Xray, nil, parsed.Note
	return p
}

// xrayVLESSOutbound builds the Xray outbound for a VLESS share link (Xray's own link format).
func xrayVLESSOutbound(u *url.URL, q url.Values, server string, port int) (map[string]any, error) {
	encryption := q.Get("encryption")
	if encryption = strings.TrimSpace(encryption); encryption == "" || strings.EqualFold(encryption, "none") {
		encryption = "none"
	}
	settings := map[string]any{"address": server, "port": port, "id": u.User.Username(), "encryption": encryption}
	stream, err := xrayStreamSettings(q, server)
	if err != nil {
		return nil, err
	}
	if flow := vlessFlow(q.Get("flow")); flow != "" && (encryption != "none" || visionStream(stream)) {
		settings["flow"] = flow
	}
	out := map[string]any{"protocol": "vless", "settings": settings, "streamSettings": stream}
	if normalizeXrayNetwork(first(q, "type", "net")) == "xdrive" {
		// Xray refuses XDRIVE without Mux.
		out["mux"] = map[string]any{"enabled": true}
	}
	return out, nil
}

// visionStream reports whether Vision works on the stream without VLESS Encryption: Xray takes it only right on
// TLS or REALITY ("XTLS only supports TLS and REALITY directly"), so any other transport fails every connection.
func visionStream(stream map[string]any) bool {
	_, header := stream["rawSettings"]
	return stream["network"] == "raw" && !header && (stream["security"] == "tls" || stream["security"] == "reality")
}

// xrayECH is ech as Xray takes it: a config in base64, or "[name+]resolver" to ask. Links and Clash also say only
// that it is on, or name the domain to ask about, which sing-box looks up in DNS: Xray needs a resolver for that.
func xrayECH(raw string) string {
	const resolver = "https://1.1.1.1/dns-query"
	v := strings.TrimSpace(raw)
	switch {
	case v == "" || v == "0" || strings.EqualFold(v, "false"):
		return ""
	case v == "1" || strings.EqualFold(v, "true"):
		return resolver
	case strings.Contains(v, "://"):
		return v
	case strings.Contains(v, "."):
		return v + "+" + resolver
	}
	return echConfigBody(v)
}

func xrayStreamSettings(q url.Values, server string) (map[string]any, error) {
	network := normalizeXrayNetwork(first(q, "type", "net"))
	if network == "" {
		network = "raw"
	}
	stream := map[string]any{"network": network}
	host, path := q.Get("host"), q.Get("path")
	switch network {
	case "raw":
		if q.Get("headerType") == "http" {
			request := map[string]any{}
			if path != "" {
				request["path"] = splitList(path)
			}
			if host != "" {
				request["headers"] = map[string]any{"Host": splitList(host)}
			}
			stream["rawSettings"] = map[string]any{"header": map[string]any{"type": "http", "request": request}}
		}
	case "xhttp":
		x := map[string]any{}
		if extra := q.Get("extra"); extra != "" {
			if err := json.Unmarshal([]byte(extra), &x); err != nil {
				return nil, fmt.Errorf("xhttp extra: %w", err)
			}
			if x == nil { // "null"
				x = map[string]any{}
			}
		}
		// The link's own host, path and mode stand above those in extra, as in Xray.
		for k, v := range map[string]string{"host": host, "path": path, "mode": q.Get("mode")} {
			if v != "" {
				x[k] = v
			}
		}
		xhttpLinkOptions(x, q)
		stream["xhttpSettings"] = x
	case "ws":
		w := map[string]any{}
		path = pathWithEarlyData(path, q.Get("ed"))
		if path != "" {
			w["path"] = path
		}
		if host != "" {
			w["host"] = host
		}
		if headers := xrayLinkHeaders(q); headers != nil {
			w["headers"] = headers
		}
		if n, err := strconv.ParseUint(strings.TrimSpace(q.Get("heartbeat_period")), 10, 31); err == nil && n > 0 {
			w["heartbeatPeriod"] = int(n)
		}
		stream["wsSettings"] = w
	case "httpupgrade":
		h := map[string]any{}
		if path = pathWithEarlyData(path, q.Get("ed")); path != "" {
			h["path"] = path
		}
		if host != "" {
			h["host"] = host
		}
		if headers := xrayLinkHeaders(q); headers != nil {
			h["headers"] = headers
		}
		stream["httpupgradeSettings"] = h
	case "grpc":
		g := map[string]any{"serviceName": first(q, "serviceName", "path")}
		if q.Get("mode") == "multi" {
			g["multiMode"] = true
		}
		if a := q.Get("authority"); a != "" {
			g["authority"] = a
		}
		stream["grpcSettings"] = g
	case "kcp":
		k := map[string]any{}
		for _, name := range []string{"mtu", "tti"} {
			n, err := strconv.Atoi(strings.TrimSpace(q.Get(name)))
			if err == nil && (name == "mtu" && n >= 576 && n <= 1460 || name == "tti" && n >= 10 && n <= 1000) {
				k[name] = n
			}
		}
		stream["kcpSettings"] = k
	case "xdrive":
		return nil, errors.New("XDRIVE has no share link: use the profile editor")
	default:
		return nil, fmt.Errorf("transport %q is not supported by Xray", network)
	}

	security := linkSecurity(q)
	switch security {
	case "true", "1", "xtls":
		security = "tls"
	}
	sni := first(q, "sni", "peer", "serverName")
	if security == "" && sni != "" && stream["rawSettings"] != nil {
		// vlessEngineXray chose Xray for the HTTP header because an sni alone means TLS here.
		security = "tls"
	}
	if sni == "" && net.ParseIP(server) == nil && security != "" && security != "none" {
		sni = server
	}
	fp := xrayFingerprint(q.Get("fp"))
	switch security {
	case "tls":
		t := map[string]any{}
		if sni != "" {
			t["serverName"] = sni
		}
		if fp != "" {
			t["fingerprint"] = fp
		}
		if alpn := splitList(q.Get("alpn")); len(alpn) > 0 {
			t["alpn"] = alpn
		}
		if truthy(first(q, "allowInsecure", "insecure")) {
			t["allowInsecure"] = true
		}
		if vcn := q.Get("vcn"); vcn != "" {
			t["verifyPeerCertByName"] = vcn
		}
		if ech := xrayECH(q.Get("ech")); ech != "" {
			t["echConfigList"] = ech
		}
		if cs := strings.ReplaceAll(q.Get("cs"), ",", ":"); cs != "" {
			t["cipherSuites"] = cs
		}
		var pins []string
		for _, pin := range certificatePins(first(q, "pcs", "pinSHA256")) {
			raw, _ := base64.StdEncoding.DecodeString(pin)
			pins = append(pins, hex.EncodeToString(raw))
		}
		if len(pins) > 0 {
			t["pinnedPeerCertSha256"] = strings.Join(pins, ",")
		}
		stream["security"] = "tls"
		stream["tlsSettings"] = t
	case "reality":
		if fp == "" {
			fp = "chrome" // flatXray replaces those REALITY servers refuse
		}
		r := map[string]any{"publicKey": realityKey(q), "fingerprint": fp}
		if sni != "" {
			r["serverName"] = sni
		}
		if sid := strings.TrimSpace(first(q, "sid", "shortId")); sid != "" {
			r["shortId"] = sid
		}
		if spx := first(q, "spx", "spiderX"); spx != "" {
			r["spiderX"] = spx
		}
		if pqv := q.Get("pqv"); pqv != "" {
			r["mldsa65Verify"] = pqv
		}
		stream["security"] = "reality"
		stream["realitySettings"] = r
	}
	if fm := first(q, "fm", "finalmask"); fm != "" {
		var m any
		if err := json.Unmarshal([]byte(fm), &m); err != nil {
			return nil, fmt.Errorf("finalmask: %w", err)
		}
		stream["finalmask"] = m
	}
	if network == "kcp" {
		if err := kcpLegacyMasks(stream, q.Get("headerType"), q.Get("seed")); err != nil {
			return nil, err
		}
	}
	return stream, nil
}

// pathWithEarlyData: Xray reads the early data's size from the path.
func pathWithEarlyData(path, ed string) string {
	if n, err := strconv.Atoi(strings.TrimSpace(ed)); err != nil || n <= 0 || strings.Contains(path, "ed=") {
		return path
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return firstNonEmpty(path, "/") + sep + "ed=" + strings.TrimSpace(ed)
}

// xrayLinkHeaders reads a link's headers, name|value|name|value; nil without any.
func xrayLinkHeaders(q url.Values) map[string]any {
	parts := strings.Split(q.Get("headers"), "|")
	if len(parts)%2 != 0 {
		return nil
	}
	headers := map[string]any{}
	for i := 0; i < len(parts); i += 2 {
		if name := strings.TrimSpace(parts[i]); name != "" {
			headers[name] = parts[i+1]
		}
	}
	return headers
}

var xrayRange = regexp.MustCompile(`^[0-9]{1,9}(-[0-9]{1,9})?$`)

// xhttpLinkOptions reads the XHTTP settings Rawline writes into a link by themselves (RawlineMobile's
// xrayXHTTP.parseFromLink); a value Xray would refuse is left out.
func xhttpLinkOptions(x map[string]any, q url.Values) {
	if headers := xrayLinkHeaders(q); headers != nil {
		x["headers"] = headers
	}
	ranges := func(to map[string]any, names map[string]string) {
		for name, field := range names {
			// Xray takes no "0" for the padding: it cannot be turned off.
			if v := strings.TrimSpace(q.Get(name)); xrayRange.MatchString(v) && (field != "xPaddingBytes" || v[0] != '0') {
				to[field] = v
			}
		}
	}
	ranges(x, map[string]string{"x_padding_bytes": "xPaddingBytes", "sc_max_each_post_bytes": "scMaxEachPostBytes",
		"sc_min_posts_interval_ms": "scMinPostsIntervalMs"})
	if q.Has("no_grpc_header") {
		x["noGRPCHeader"] = truthy(q.Get("no_grpc_header"))
	}
	own, _ := x["xmux"].(map[string]any)
	xmux := map[string]any{}
	for k, v := range own {
		xmux[k] = v
	}
	ranges(xmux, map[string]string{"max_concurrency": "maxConcurrency", "max_connections": "maxConnections",
		"max_reuse_times": "cMaxReuseTimes", "max_request_times": "hMaxRequestTimes", "max_reusable_secs": "hMaxReusableSecs"})
	if n, err := strconv.ParseInt(strings.TrimSpace(q.Get("keep_alive_period")), 10, 64); err == nil {
		xmux["hKeepAlivePeriod"] = n
	}
	if len(xmux) > 0 {
		x["xmux"] = xmux
	}
}

// xrayFingerprints is every name Xray knows (its tls.GetFingerprint): any other stops the whole core.
var xrayFingerprints = func() map[string]bool {
	names := map[string]bool{}
	for _, name := range strings.Fields(`chrome firefox safari ios android edge 360 qq random randomized randomizednoalpn unsafe
		hellofirefox_120 hellofirefox_148 hellochrome_120 hellochrome_131 hellochrome_133 hellochrome_155 helloios_13
		helloios_14 helloedge_106 hellosafari_26_3 hello360_11_0 helloqq_11_1
		hellogolang hellorandomized hellorandomizedalpn hellorandomizednoalpn hellofirefox_auto
		hellofirefox_55 hellofirefox_56 hellofirefox_63 hellofirefox_65 hellofirefox_99 hellofirefox_102
		hellofirefox_105 hellochrome_auto hellochrome_58 hellochrome_62 hellochrome_70 hellochrome_72
		hellochrome_83 hellochrome_87 hellochrome_96 hellochrome_100 hellochrome_102 hellochrome_106_shuffle
		helloios_auto helloios_11_1 helloios_12_1 helloandroid_11_okhttp helloedge_85 helloedge_auto
		hellosafari_16_0 hellosafari_auto hello360_auto hello360_7_5 helloqq_auto hellochrome_100_psk
		hellochrome_112_psk_shuf hellochrome_114_padding_psk_shuf hellochrome_115_pq hellochrome_115_pq_psk
		hellochrome_120_pq`) {
		names[name] = true
	}
	return names
}()

// xrayFingerprint is fp for Xray; "none" (not one of its names) is no fingerprint.
func xrayFingerprint(raw string) string {
	fp := strings.ToLower(strings.TrimSpace(raw))
	if xrayFingerprints[fp] {
		return fp
	}
	return singBoxOnlyFingerprints[fp]
}

// singBoxOnlyFingerprints: sing-box's names for a preset Xray calls otherwise.
var singBoxOnlyFingerprints = map[string]string{"chrome_psk": "chrome", "chrome_psk_shuffle": "chrome",
	"chrome_padding_psk_shuffle": "chrome", "chrome_pq": "chrome", "chrome_pq_psk": "chrome"}

// kcpLegacyMasks carries an mKCP link's seed and header type into finalmask, where Xray has them now: its
// kcpSettings still parse both and use neither (RawlineMobile's xrayKcpLegacyMasks).
func kcpLegacyMasks(stream map[string]any, header, seed string) error {
	header = strings.ToLower(strings.TrimSpace(header))
	switch header {
	case "", "none":
		header = ""
	case "wechat-video":
		header = "wechat"
	case "dns", "dtls", "srtp", "utp", "wireguard":
	default:
		return fmt.Errorf("mKCP header %q is not supported", header)
	}
	if header == "" && seed == "" {
		return nil
	}
	mask, _ := stream["finalmask"].(map[string]any)
	if mask == nil {
		mask = map[string]any{}
	}
	udp, _ := mask["udp"].([]any)
	at := len(udp)
	for i, m := range udp {
		switch entry, _ := m.(map[string]any); entry["type"] {
		case "mkcp-legacy":
			return nil
		case "xdns": // stays the last one
			at = min(at, i)
		}
	}
	cipher := map[string]any{"type": "mkcp-legacy"}
	if seed != "" {
		cipher["settings"] = map[string]any{"value": seed}
	}
	masks := append(append([]any{}, udp[:at]...), cipher)
	if header != "" {
		masks = append(masks, map[string]any{"type": "mkcp-legacy", "settings": map[string]any{"header": header}})
	}
	mask["udp"] = append(masks, udp[at:]...)
	stream["finalmask"] = mask
	return nil
}

func randomAuth() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func xrayLogLevel(logLevel string) string {
	switch logLevel {
	case "trace", "debug":
		return "debug"
	case "info":
		return "info"
	case "error", "fatal", "panic":
		return "error"
	case "none":
		return "none"
	}
	return "warning"
}

// AssignBridgePorts gives every Xray bridge a loopback port picked in the process that runs it,
// writing it into the Xray socks inbound and the matching sing-box socks outbound (paired by their
// random credentials).
func (r *RunConfig) AssignBridgePorts(next func() (int, error)) error {
	byAuth := map[string]int{}
	for i := range r.Carriers {
		c := &r.Carriers[i]
		var err error
		if c.SOCKSPort, err = next(); err != nil {
			return err
		}
		if c.UDPPort, err = next(); err != nil {
			return err
		}
		byAuth[c.User] = c.SOCKSPort
	}
	var ins []any
	if r.Xray != nil {
		ins, _ = r.Xray["inbounds"].([]any)
	}
	for _, in := range ins {
		m := in.(map[string]any)
		port, err := next()
		if err != nil {
			return err
		}
		m["port"] = port
		accounts := m["settings"].(map[string]any)["accounts"].([]any)
		byAuth[accounts[0].(map[string]any)["user"].(string)] = port
	}
	found := 0
	outs, _ := r.Core["outbounds"].([]any)
	for _, o := range outs {
		m := o.(map[string]any)
		if user, ok := m["username"].(string); ok && m["type"] == "socks" {
			if port, ok := byAuth[user]; ok {
				m["server_port"] = port
				found++
			}
		}
	}
	if found != len(byAuth) {
		return errors.New("xray bridge not found in config")
	}
	return r.assignBackPorts(next)
}

// assignBackPorts does the same for the way from Xray into the core (backToCore).
func (r *RunConfig) assignBackPorts(next func() (int, error)) error {
	if r.Xray == nil {
		return nil
	}
	servers := map[string]map[string]any{}
	outs, _ := r.Xray["outbounds"].([]any)
	for _, item := range outs {
		out, _ := item.(map[string]any)
		settings, _ := out["settings"].(map[string]any)
		if list, _ := settings["servers"].([]any); out["protocol"] == "socks" && len(list) == 1 {
			if server, _ := list[0].(map[string]any); server["address"] == "127.0.0.1" {
				servers[str(out["tag"])] = server
			}
		}
	}
	ins, _ := r.Core["inbounds"].([]any)
	for _, item := range ins {
		in, _ := item.(map[string]any)
		server := servers[str(in["tag"])]
		if in["type"] != "socks" || server == nil {
			continue
		}
		port, err := next()
		if err != nil {
			return err
		}
		in["listen_port"], server["port"] = port, port
	}
	return nil
}

func xrayDomainStrategy(ipv6 bool) string {
	if ipv6 {
		return "UseIPv4v6"
	}
	return "UseIPv4"
}
