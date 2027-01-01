package rlios

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// VMess, Trojan and Shadowsocks servers whose transport or protection only Xray has (XHTTP, mKCP, finalmask and
// the like). VLESS chooses its engine in vlessEngineXray; RawlineMobile keeps the same rules in XrayServers.kt.

// streamNeedsXray reports whether sing-box cannot carry the stream a link's query describes.
func streamNeedsXray(protocol string, q url.Values) bool {
	network := normalizeXrayNetwork(first(q, "type", "net"))
	switch {
	case network == "xhttp" || network == "kcp" || network == "xdrive":
		return true
	case network != "" && !xrayNetworks[network]: // HTTP/2 and QUIC are only in sing-box now
		return false
	}
	has := func(key string) bool { return strings.TrimSpace(q.Get(key)) != "" }
	if has("fm") || has("finalmask") || has("vcn") {
		return true
	}
	raw := network == "" || network == "raw"
	security := linkSecurity(q)
	if security == "reality" && (has("pqv") || protocol == "vmess") {
		return raw || network == "grpc" // the others Xray refuses REALITY over
	}
	// sing-box speaks the HTTP disguise of TCP only without TLS.
	disguised := raw && q.Get("headerType") == "http"
	if disguised && security == "tls" {
		return true
	}
	// sing-box gives Shadowsocks no transport or TLS of its own.
	return protocol == "shadowsocks" && !has("plugin") && (!raw || disguised || security == "tls" || security == "reality")
}

// xrayServer is such a server as an Xray outbound; method is the cipher of VMess or Shadowsocks.
func xrayServer(protocol, name, server string, port int, secret, method string, q url.Values) (Profile, error) {
	stream, err := xrayStreamSettings(q, server)
	if err != nil {
		return Profile{}, err
	}
	settings := map[string]any{"address": server, "port": port}
	switch protocol {
	case "vmess":
		settings["id"], settings["security"] = secret, vmessSecurity(method)
	case "shadowsocks":
		settings["password"], settings["method"] = secret, method
	default:
		settings["password"] = secret
	}
	return Profile{Name: name, Type: protocol, Note: "Xray: " + str(stream["network"]),
		Xray: map[string]any{"protocol": protocol, "settings": settings, "streamSettings": stream}}, nil
}

// v2rayNStream is the stream of v2rayN's VMess object in the words of a VLESS link: there "type" is the mode of XHTTP
// and gRPC and the disguise of TCP and mKCP, whose seed is in "path".
func v2rayNStream(v map[string]any, text func(string) string, extra url.Values) url.Values {
	q := url.Values{}
	for key, values := range extra {
		q[key] = values
	}
	put := func(key, value string) {
		if value = strings.TrimSpace(value); value != "" {
			q.Set(key, value)
		}
	}
	network, kind := normalizeXrayNetwork(text("net")), strings.TrimSpace(text("type"))
	q.Del("type")
	put("type", network)
	path := map[string]string{"kcp": "seed", "grpc": "serviceName"}[network]
	put(firstNonEmpty(path, "path"), text("path"))
	put("host", text("host"))
	if network == "xhttp" || network == "grpc" {
		if kind != "none" {
			put("mode", kind)
		}
	} else {
		put("headerType", kind)
	}
	if options, ok := v["extra"].(map[string]any); ok {
		if b, err := json.Marshal(options); err == nil {
			put("extra", string(b))
		}
	} else {
		put("extra", text("extra"))
	}
	q.Del("security")
	security := strings.ToLower(strings.TrimSpace(text("tls")))
	if security != "tls" && security != "reality" {
		q.Del("sni") // without TLS a name alone turns nothing on
		return q
	}
	q.Set("security", security)
	for _, key := range []string{"sni", "alpn", "fp", "pcs", "vcn", "ech", "cs", "fm", "pbk", "sid", "spx", "pqv"} {
		put(key, text(key))
	}
	put("allowInsecure", firstNonEmpty(text("insecure"), text("allowInsecure")))
	// v2rayN itself sends the Host as the name when the link gives none.
	if host, _, _ := strings.Cut(strings.Split(text("host"), ",")[0], ":"); q.Get("sni") == "" && net.ParseIP(strings.TrimSpace(host)) == nil {
		put("sni", host)
	}
	return q
}

// camelOptions are options as the sing-box forks (x_padding_bytes) and Clash (x-padding-bytes) spell them, in Xray's
// spelling: xPaddingBytes.
func camelOptions(from map[string]any, skip ...string) map[string]any {
	to := map[string]any{}
	for key, value := range from {
		left := false
		for _, k := range skip {
			left = left || k == key
		}
		if left {
			continue
		}
		parts := strings.FieldsFunc(key, func(r rune) bool { return r == '_' || r == '-' })
		if len(parts) == 0 {
			continue
		}
		name := parts[0]
		for _, p := range parts[1:] {
			name += strings.ToUpper(p[:1]) + p[1:]
		}
		if inner, ok := value.(map[string]any); ok && key != "headers" {
			value = camelOptions(inner)
		}
		to[name] = value
	}
	return to
}

// singBoxXray is a sing-box outbound of a fork that added XHTTP or mKCP as an Xray server; false when sing-box
// itself carries it.
func singBoxXray(name string, out map[string]any) (Profile, bool) {
	transport, _ := out["transport"].(map[string]any)
	network := normalizeXrayNetwork(str(transport["type"]))
	if network != "xhttp" && network != "kcp" {
		return Profile{}, false
	}
	q := url.Values{"type": {network}}
	put := func(key string, value any) {
		if list, ok := value.([]any); ok {
			var texts []string
			for _, item := range list {
				texts = append(texts, str(item))
			}
			value = strings.Join(texts, ",")
		}
		if text := strings.TrimSpace(str(value)); text != "" {
			q.Set(key, text)
		}
	}
	put("host", transport["host"])
	put("path", transport["path"])
	put("mode", transport["mode"])
	put("seed", transport["seed"])
	put("headerType", transport["header_type"])
	if extra := camelOptions(transport, "type", "host", "path", "mode", "seed", "header_type"); network == "xhttp" && len(extra) > 0 {
		b, _ := json.Marshal(extra)
		q.Set("extra", string(b))
	}
	tls, _ := out["tls"].(map[string]any)
	reality, _ := tls["reality"].(map[string]any)
	utls, _ := tls["utls"].(map[string]any)
	if reality["enabled"] == true {
		q.Set("security", "reality")
		put("pbk", reality["public_key"])
		put("sid", reality["short_id"])
	} else if tls["enabled"] == true {
		q.Set("security", "tls")
	}
	put("sni", tls["server_name"])
	put("alpn", tls["alpn"])
	put("fp", utls["fingerprint"])
	if tls["insecure"] == true {
		q.Set("allowInsecure", "1")
	}
	server := str(out["server"])
	port, _ := strconv.Atoi(fmt.Sprint(out["server_port"]))
	protocol := str(out["type"])
	if server == "" || port <= 0 {
		return Profile{}, false
	}
	var p Profile
	var err error
	switch protocol {
	case "vless":
		put("encryption", out["encryption"])
		put("flow", out["flow"])
		p = Profile{Name: name, Type: protocol, Note: "Xray: " + network}
		p.Xray, err = xrayVLESSOutbound(&url.URL{User: url.User(str(out["uuid"]))}, q, server, port)
	case "vmess":
		p, err = xrayServer(protocol, name, server, port, str(out["uuid"]), str(out["security"]), q)
	case "trojan", "shadowsocks":
		p, err = xrayServer(protocol, name, server, port, str(out["password"]), str(out["method"]), q)
	default:
		return Profile{}, false
	}
	p.Supported = true
	return p, err == nil
}
