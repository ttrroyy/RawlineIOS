package rlios

// wg-quick / AmneziaWG .conf text and Phobos links (RawlineMobile WireGuard.parseIni, Socks.parsePhobosConf,
// ProfileImport.phobosLink). A Phobos link is the client's whole .conf in base64url: WireGuard behind the
// wg-obfuscator client ([instance]), or its SOCKS5 mode (mode = socks5), both served by the obfs core patch.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

func looksLikeWGConf(text string) bool {
	return strings.Contains(text, "[Interface]") && strings.Contains(text, "[Peer]")
}

func parseSsrc(v string) uint32 {
	v = strings.ToLower(strings.TrimSpace(v))
	var n uint64
	var err error
	if strings.HasPrefix(v, "0x") {
		n, err = strconv.ParseUint(v[2:], 16, 32)
	} else {
		n, err = strconv.ParseUint(v, 10, 32)
	}
	if err != nil {
		return 0
	}
	return uint32(n)
}

var keepaliveRange = regexp.MustCompile(`^([0-9]{1,5})\s*-\s*([0-9]{1,5})$`)

// keepaliveInterval is a peer's keepalive as the core takes it: a number of seconds, or AmneziaWG's range "22-30".
// nil for none.
func keepaliveInterval(value string) any {
	value = strings.TrimSpace(value)
	if n, err := strconv.Atoi(value); err == nil && n > 0 && n <= 65535 {
		return n
	}
	if m := keepaliveRange.FindStringSubmatch(value); m != nil {
		from, _ := strconv.Atoi(m[1])
		to, _ := strconv.Atoi(m[2])
		if from > 0 && from <= to && to <= 65535 {
			return m[1] + "-" + m[2]
		}
	}
	return nil
}

func splitTarget(target string) (string, int, bool) {
	i := strings.LastIndex(target, ":")
	if i <= 0 {
		return "", 0, false
	}
	host := strings.Trim(strings.TrimSpace(target[:i]), "[]")
	port, err := strconv.Atoi(strings.TrimSpace(target[i+1:]))
	return host, port, err == nil && host != "" && port > 0 && port < 65536
}

// obfsInstance reads one [instance] key into the core's "obfs" object.
func obfsInstance(obfs map[string]any, key, value string, target *string) {
	switch key {
	case "key":
		obfs["key"] = value
	case "target":
		*target = value
	case "masking":
		if m := strings.ToLower(value); m != "auto" && m != "none" {
			obfs["masking"] = m
		}
	case "max-dummy":
		if n, err := strconv.Atoi(value); err == nil && n >= 0 {
			obfs["max_dummy"] = n
		}
	case "obfuscate-bytes", "media-pt", "media-clock":
		if n, err := strconv.Atoi(value); err == nil && n > 0 {
			obfs[strings.ReplaceAll(key, "-", "_")] = n
		}
	case "media-ssrc":
		if n := parseSsrc(value); n > 0 {
			obfs["media_ssrc"] = n
		}
	}
}

var awgIntKeys = map[string]bool{"jc": true, "jmin": true, "jmax": true, "s1": true, "s2": true, "s3": true, "s4": true}

var awgTextKeys = map[string]string{"h1": "h1", "h2": "h2", "h3": "h3", "h4": "h4", "i1": "i1", "i2": "i2", "i3": "i3",
	"i4": "i4", "i5": "i5", "headerprotectionkey": "header_protection_key", "header_protection_key": "header_protection_key",
	"contentpaddingaddition": "content_padding_addition", "content_padding_addition": "content_padding_addition",
	"rekeyaftertime": "rekey_after_time", "rekey_after_time": "rekey_after_time", "rekeytimeout": "rekey_timeout",
	"rekey_timeout": "rekey_timeout", "rejectaftertime": "reject_after_time", "reject_after_time": "reject_after_time",
	"keepalivetimeout": "keepalive_timeout", "keepalive_timeout": "keepalive_timeout",
	"maxhandshakeattempts": "max_handshake_attempts", "max_handshake_attempts": "max_handshake_attempts"}

// parseWGConf turns wg-quick / AmneziaWG INI text (optionally with a Phobos [instance]) into an endpoint.
func parseWGConf(text, name string) (Profile, error) {
	section, target := "", ""
	peers := 0
	var addresses, allowed, dns []string
	privateKey, mtu := "", 0
	peer := map[string]any{}
	awg := map[string]any{}
	obfs := map[string]any{}
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				if peers++; peers > 1 { // the last [Peer] wins, as on Android
					peer, allowed = map[string]any{}, nil
				}
			}
			continue
		}
		k, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value := strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(value)
		if section == "peer" && key == "allowedips" {
			allowed = append(allowed, splitList(value)...)
			continue
		}
		if strings.EqualFold(value, "none") { // Phobos writes "none" for unset fields
			continue
		}
		if section == "instance" {
			obfs["type"] = "wg-obfuscator"
			obfsInstance(obfs, key, value, &target)
			continue
		}
		switch {
		case key == "privatekey":
			privateKey = value
		case key == "address":
			addresses = append(addresses, splitList(strings.ReplaceAll(value, " ", ""))...)
		case key == "dns":
			dns = append(dns, splitList(strings.ReplaceAll(strings.ReplaceAll(value, "+", " "), " ", ""))...)
		case key == "mtu":
			mtu, _ = strconv.Atoi(value)
		case key == "publickey":
			peer["public_key"] = value
		case key == "presharedkey" || key == "preshared_key" || key == "psk":
			peer["pre_shared_key"] = value
		case key == "persistentkeepalive" || key == "persistent_keepalive":
			if v := keepaliveInterval(value); v != nil {
				peer["persistent_keepalive_interval"] = v
			}
		case key == "endpoint":
			if host, port, ok := splitTarget(value); ok {
				peer["address"], peer["port"] = host, port
			}
		case awgIntKeys[key]:
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				awg[key] = n
			}
		case awgTextKeys[key] != "":
			awg[awgTextKeys[key]] = value
		case key == "randomtrailers" || key == "random_trailers" || key == "disablecookies" || key == "disable_cookies":
			if v := strings.ToLower(value); v == "true" || v == "1" || v == "on" || v == "yes" {
				// random_trailers / disable_cookies in either spelling (not random__trailers).
				awg[map[bool]string{true: "random_trailers", false: "disable_cookies"}[strings.HasPrefix(key, "random")]] = true
			}
		}
	}
	// The peer's Endpoint points at the local obfuscator; the server is its target.
	if host, port, ok := splitTarget(target); ok {
		peer["address"], peer["port"] = host, port
	}
	if privateKey == "" || peer["public_key"] == nil || (obfs["type"] != nil && obfs["key"] == nil) {
		return Profile{}, errors.New("wireguard: no private key, public key or obfuscator key")
	}
	if peer["address"] == nil {
		return Profile{}, errors.New("wireguard: no Endpoint")
	}
	var good []string
	for _, a := range addresses {
		if !strings.Contains(a, "/") {
			if ip := net.ParseIP(a); ip != nil && ip.To4() == nil {
				a += "/128"
			} else {
				a += "/32"
			}
		}
		if _, _, err := net.ParseCIDR(a); err == nil {
			good = append(good, a)
		}
	}
	if len(good) == 0 {
		return Profile{}, errors.New("wireguard: no Address")
	}
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	peer["allowed_ips"] = allowed
	if mtu <= 0 {
		mtu = 1280 // the Android WireGuard fallback
	}
	out := map[string]any{"type": "wireguard", "address": good, "private_key": privateKey, "peers": []any{peer}, "mtu": mtu}
	if len(dns) > 0 {
		out["dns"] = dns // tunnelResolvers
	}
	typ := "wireguard"
	if len(awg) > 0 {
		out["amnezia_wg"] = awg
		typ = "amneziawg"
	}
	if obfs["type"] != nil {
		out["obfs"] = obfs
	}
	if name == "" {
		name = peer["address"].(string)
	}
	return Profile{Name: name, Type: typ, Outbound: out, Endpoint: true}, nil
}

var phobosSocksMode = regexp.MustCompile(`(?im)^\s*mode\s*=\s*socks5\s*$`)

// parsePhobosSocks reads the [instance] (mode = socks5) and [socks5] sections into the core's phobos outbound.
func parsePhobosSocks(conf, name string) (Profile, error) {
	section, target := "", ""
	out := map[string]any{"type": "phobos"}
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value := strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(value)
		if strings.EqualFold(value, "none") {
			continue
		}
		switch section {
		case "instance":
			switch key {
			case "target":
				target = value
			case "key":
				out["key"] = value
			case "masking":
				if m := strings.ToLower(value); m != "auto" {
					out["masking"] = m
				}
			case "media-ssrc":
				if n := parseSsrc(value); n > 0 {
					out["media_ssrc"] = n
				}
			case "media-pt", "media-clock":
				if n, err := strconv.Atoi(value); err == nil && n > 0 {
					out[strings.ReplaceAll(key, "-", "_")] = n
				}
			}
		case "socks5":
			switch key {
			case "login":
				out["username"] = value
			case "password":
				out["password"] = value
			}
		}
	}
	host, port, ok := splitTarget(target)
	if !ok || out["key"] == nil {
		return Profile{}, errors.New("phobos: no target or key")
	}
	out["server"], out["server_port"] = host, port
	if name == "" {
		name = host
	}
	return Profile{Name: name, Type: "phobos", Outbound: out}, nil
}

func parsePhobos(link string) (Profile, error) {
	raw := link[len("phobos://"):]
	name := ""
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		name, _ = url.PathUnescape(raw[i+1:])
		name = strings.TrimSpace(name)
		raw = raw[:i]
	}
	if name == "none" {
		name = ""
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(raw), "="))
	if err != nil {
		return Profile{}, errors.New("Invalid Phobos link")
	}
	conf := string(data)
	if phobosSocksMode.MatchString(conf) {
		return parsePhobosSocks(conf, name)
	}
	return parseWGConf(conf, name)
}

// ExportWGConf turns a stored WireGuard / AmneziaWG / WARP profile JSON into wg-quick / AmneziaWG .conf text.
// Profiles using a wg-obfuscator / wgobfs wrapper return an error.
func ExportWGConf(profileJSON string) (string, error) {
	var p Profile
	if err := json.Unmarshal([]byte(profileJSON), &p); err != nil {
		return "", err
	}
	if p.Outbound == nil || p.Outbound["type"] != "wireguard" {
		return "", errors.New("not a WireGuard profile")
	}
	if obfs, ok := p.Outbound["obfs"].(map[string]any); ok && len(obfs) > 0 {
		return "", errors.New("obfuscated WireGuard uses Phobos config")
	}
	peers, _ := p.Outbound["peers"].([]any)
	if len(peers) == 0 {
		return "", errors.New("no peer")
	}
	peer, _ := peers[0].(map[string]any)
	if peer == nil {
		return "", errors.New("invalid peer")
	}
	str := func(m map[string]any, k string) string {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case string:
				return strings.TrimSpace(t)
			case float64:
				return strconv.FormatInt(int64(t), 10)
			case bool:
				if t {
					return "true"
				}
			}
		}
		return ""
	}
	strList := func(m map[string]any, k string) []string {
		var out []string
		switch t := m[k].(type) {
		case string:
			if s := strings.TrimSpace(t); s != "" {
				out = append(out, s)
			}
		case []any:
			for _, item := range t {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
		}
		return out
	}
	priv := str(p.Outbound, "private_key")
	pub := str(peer, "public_key")
	addr := str(peer, "address")
	port := int(0)
	if v, ok := peer["port"].(float64); ok {
		port = int(v)
	}
	if priv == "" || pub == "" || addr == "" || port <= 0 || port > 65535 {
		return "", errors.New("incomplete WireGuard profile")
	}
	endpoint := fmt.Sprintf("%s:%d", addr, port)
	if strings.Contains(addr, ":") {
		endpoint = fmt.Sprintf("[%s]:%d", addr, port)
	}
	addresses := strList(p.Outbound, "address")
	dns := strList(p.Outbound, "dns")
	allowed := strList(peer, "allowed_ips")
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	for _, s := range []string{priv, pub, str(peer, "pre_shared_key"), strings.Join(addresses, ","), strings.Join(dns, ","), endpoint} {
		if strings.ContainsAny(s, "\r\n") {
			return "", errors.New("invalid newline in profile field")
		}
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + priv + "\n")
	b.WriteString("Address = " + strings.Join(addresses, ", ") + "\n")
	if len(dns) > 0 {
		b.WriteString("DNS = " + strings.Join(dns, ", ") + "\n")
	}
	if v, ok := p.Outbound["mtu"].(float64); ok && int(v) > 0 {
		b.WriteString(fmt.Sprintf("MTU = %d\n", int(v)))
	}
	if awg, ok := p.Outbound["amnezia_wg"].(map[string]any); ok && len(awg) > 0 {
		fields := [][2]string{
			{"jc", "Jc"}, {"jmin", "Jmin"}, {"jmax", "Jmax"},
			{"s1", "S1"}, {"s2", "S2"}, {"s3", "S3"}, {"s4", "S4"},
			{"h1", "H1"}, {"h2", "H2"}, {"h3", "H3"}, {"h4", "H4"},
			{"i1", "I1"}, {"i2", "I2"}, {"i3", "I3"}, {"i4", "I4"}, {"i5", "I5"},
			{"header_protection_key", "HeaderProtectionKey"},
			{"content_padding_addition", "ContentPaddingAddition"},
			{"rekey_after_time", "RekeyAfterTime"},
			{"rekey_timeout", "RekeyTimeout"},
			{"reject_after_time", "RejectAfterTime"},
			{"keepalive_timeout", "KeepaliveTimeout"},
			{"max_handshake_attempts", "MaxHandshakeAttempts"},
		}
		for _, f := range fields {
			if val := str(awg, f[0]); val != "" && !strings.ContainsAny(val, "\r\n") {
				b.WriteString(f[1] + " = " + val + "\n")
			}
		}
		if v, ok := awg["random_trailers"].(bool); ok && v {
			b.WriteString("RandomTrailers = true\n")
		}
		if v, ok := awg["disable_cookies"].(bool); ok && v {
			b.WriteString("DisableCookies = true\n")
		}
	}
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + pub + "\n")
	if psk := str(peer, "pre_shared_key"); psk != "" {
		b.WriteString("PresharedKey = " + psk + "\n")
	}
	b.WriteString("AllowedIPs = " + strings.Join(allowed, ", ") + "\n")
	b.WriteString("Endpoint = " + endpoint + "\n")
	if ka := str(peer, "persistent_keepalive_interval"); ka != "" {
		b.WriteString("PersistentKeepalive = " + ka + "\n")
	}
	if res, ok := peer["reserved"].([]any); ok && len(res) > 0 {
		var parts []string
		for _, item := range res {
			if n, ok := item.(float64); ok {
				parts = append(parts, strconv.Itoa(int(n)))
			}
		}
		if len(parts) > 0 {
			b.WriteString("# Reserved = " + strings.Join(parts, ",") + "\n")
		}
	}
	return b.String(), nil
}
