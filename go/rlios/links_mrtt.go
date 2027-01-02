package rlios

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// MRTT links (RawlineMobile's Mrtt.kt, after the MRTT app's LegacyMrttLink): mrtt://<AES-GCM of
// "connect?v=2|3&host=&peer=&password=&...">. On iOS a profile runs on the server owner's account
// (the link's server binding over HTTPS, or over MDTT — TURN over DNS — whose client runs in process too)
// or on the bound VK account; a MAX account needs MAX sign-in, which iOS does not have yet.

const mrttMaxWorkers, mrttDefaultWorkers, mrttBindingPort = 100, 9, 56002

var (
	mrttGrant    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	mrttDNSKey   = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{16,128}$`)
	mrttDomain   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	mrttKeyNames = regexp.MustCompile(`(?i)(v|name|host|peer|password|client|workers|dk|sa|binding|hashes|token|max|jitsi|seats|transport)=`)
)

func mrttDecrypt(payload string) (string, error) {
	clean := strings.NewReplacer("\n", "", "\r", "", " ", "").Replace(payload)
	raw, err := decodeB64(clean)
	if err != nil || len(raw) < 28 {
		return "", errors.New("not an MRTT link")
	}
	key := sha256.Sum256([]byte("mrtt-chiper-key"))
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, raw[:12], raw[12:], nil)
	if err != nil {
		return "", errors.New("MRTT link does not decrypt")
	}
	return string(plain), nil
}

func mrttSeal(plain string) string {
	key := sha256.Sum256([]byte("mrtt-chiper-key"))
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil))
}

// mrttQuery is Mrtt.query: a repeated key is refused; older panels' run-together parameters still read.
func mrttQuery(raw string) (map[string]string, error) {
	text := strings.ReplaceAll(raw, "&amp;", "&")
	out := map[string]string{}
	for _, part := range regexp.MustCompile(`[&;]`).Split(text, -1) {
		at := strings.IndexByte(part, '=')
		if at <= 0 {
			continue
		}
		name, err := url.QueryUnescape(part[:at])
		if err != nil {
			continue
		}
		if _, dup := out[name]; dup {
			return nil, errors.New("MRTT link repeats a parameter")
		}
		out[name] = part[at+1:]
	}
	complete := func(m map[string]string) bool { return m["v"] != "" && m["host"] != "" && m["peer"] != "" }
	if complete(out) {
		return out, nil
	}
	found := map[string]string{}
	matches := mrttKeyNames.FindAllStringSubmatchIndex(text, -1)
	for i, m := range matches {
		name := strings.ToLower(text[m[2]:m[3]])
		if _, dup := found[name]; dup {
			return nil, errors.New("MRTT link repeats a parameter")
		}
		end := len(text)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		found[name] = text[m[1]:end]
	}
	if !complete(found) {
		return nil, errors.New("MRTT link has no host or port")
	}
	return found, nil
}

func jsonObj(text string) map[string]any {
	if text == "" || len(text) > 8192 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(text), &m) != nil {
		return nil
	}
	return m
}

func mrttGrants(binding map[string]any) []map[string]any {
	list, ok := binding["bindings"].([]any)
	if !ok {
		return []map[string]any{binding}
	}
	var out []map[string]any
	for _, g := range list {
		if m, ok := g.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// validMrttGrant is TurnBindingConfig.parse of the MRTT app.
func validMrttGrant(b map[string]any, peer string) bool {
	u, err := url.Parse(str(b["url"]))
	if err != nil {
		return false
	}
	pin, dns := str(b["pin"]), str(b["dns"])
	workers := mrttMaxWorkers / 5
	if v, ok := b["workers"]; ok {
		workers = int(num(v))
	}
	if pin != "" {
		k, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(pin, "sha256/"))
		if !strings.HasPrefix(pin, "sha256/") || err != nil || len(k) != 32 {
			return false
		}
	}
	return (str(b["provider"]) == "vk" || str(b["provider"]) == "max") && str(b["peer"]) == peer &&
		u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "/api/turn-binding" && u.RawQuery == "" && u.Fragment == "" &&
		mrttGrant.MatchString(str(b["grant"])) &&
		(dns == "" || (len(dns) <= 120 && mrttDomain.MatchString(dns) && mrttDNSKey.MatchString(str(b["dk"])))) &&
		workers >= 1 && workers <= mrttMaxWorkers
}

// mrttBindingGrant is the MRTT app's bindingKey: SHA-256 of the provider and the config password.
func mrttBindingGrant(provider, password string) string {
	sum := sha256.Sum256([]byte("mrtt-turn-binding\x00" + provider + "\x00" + password))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func parseMrtt(link string) (Profile, error) {
	text := strings.TrimSpace(link)
	if len(text) > 1<<16 {
		return Profile{}, errors.New("MRTT link too long")
	}
	plain, err := mrttDecrypt(text[len("mrtt://"):])
	if err != nil {
		return Profile{}, err
	}
	if strings.Contains(plain, "://") || (!strings.Contains(plain, "host=") && !strings.Contains(plain, "connect?")) {
		return Profile{}, errors.New("not an MRTT config link")
	}
	if strings.HasPrefix(strings.ToLower(plain), "connect?") {
		plain = plain[8:]
	}
	values, err := mrttQuery(plain)
	if err != nil {
		return Profile{}, err
	}
	value := func(k string) string {
		v, err := url.QueryUnescape(values[k])
		if err != nil {
			return ""
		}
		return v
	}
	version := value("v")
	host := strings.TrimSuffix(strings.TrimPrefix(value("host"), "["), "]")
	port, _ := strconv.Atoi(value("peer"))
	secret := value("password")
	if (version != "2" && version != "3") || port < 1 || port > 65535 || host == "" || strings.ContainsAny(host, " \t/@?#") ||
		host == "0.0.0.0" || host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost") ||
		secret == "" || len(secret) > 256 || strings.ContainsAny(secret, "|\r\n\t") {
		return Profile{}, errors.New("MRTT link: bad host, port or password")
	}
	peer := net.JoinHostPort(host, strconv.Itoa(port))
	name := firstNonEmpty(strings.TrimSpace(value("name")), "MRTT "+host)
	workers := relayInt("mrtt", "workers", mrttDefaultWorkers, 1, mrttMaxWorkers)
	if n, err := strconv.Atoi(value("workers")); err == nil {
		workers = min(mrttMaxWorkers, max(1, n))
	}
	access := jsonObj(value("sa"))
	provider, useServer := "vk", true
	named := false // the link says which service it runs on
	var grant map[string]any
	if version == "3" {
		parsed := jsonObj(value("binding"))
		if parsed == nil {
			return Profile{}, errors.New("MRTT link: bad server binding")
		}
		provider, named = str(parsed["provider"]), true
		if _, ok := parsed["bindings"]; ok {
			provider = str(parsed["selected"])
		}
		for _, g := range mrttGrants(parsed) {
			if str(g["provider"]) == provider {
				grant = g
			}
		}
		if grant == nil || !validMrttGrant(grant, peer) {
			return Profile{}, errors.New("MRTT link: bad server binding")
		}
		if v, ok := parsed["server_selected"].(bool); ok {
			useServer = v
		}
	} else {
		if v, ok := access["server_selected"].(bool); ok {
			useServer = v
		}
		if p := str(access["prov"]); p == "vk" || p == "max" {
			provider, named = p, true
		} else if _, ok := values["max"]; ok || value("transport") == "max" {
			provider, named = "max", true
		}
		// A v2 link's server access derives the grant from the config password (TurnBindings.forProfile).
		if access != nil && (access["server_selected"] == true || (str(access["dk"]) != "" && str(access["dns"]) != "")) {
			pin := str(access["pin"])
			bp := mrttBindingPort
			if v, ok := access["bp"]; ok && int(num(v)) >= 1 && int(num(v)) <= 65535 {
				bp = int(num(v))
			}
			grant = map[string]any{"provider": provider, "peer": peer, "grant": mrttBindingGrant(provider, secret),
				"url": "https://" + net.JoinHostPort(host, strconv.Itoa(bp)) + "/api/turn-binding", "workers": float64(mrttMaxWorkers),
				"pin": pin, "dns": str(access["dns"]), "dk": str(access["dk"])}
			if !strings.HasPrefix(pin, "sha256/") || !validMrttGrant(grant, peer) {
				grant = nil
			}
		}
	}
	if str(access["prov"]) == "teams" {
		// Rawline's own name in sa, which MRTT's app skips: the calls of VK Teams instead of the server's accounts.
		provider, named, useServer = "teams", true, false
	}
	cfg := map[string]any{"peer": peer, "password": secret, "device_id": newDeviceID(),
		"turn_transport": relayString("mrtt", "turn_transport", "udp"), "native_srtp": relayString("mrtt", "srtp_mode", "auto"), "custom_turn_ips": "", "diag_key": value("dk"), "network_dns": publicResolvers, "workers": workers}
	p := Profile{Name: name, Type: "mrtt", Carrier: cfg, Native: true}
	// A link that names no service runs on the one chosen in the relay import defaults.
	account := provider
	if !named {
		account = relayString("mrtt", "provider", "teams")
	}
	p.AccountAssumed = !named && (!useServer || grant == nil)
	switch {
	case (!useServer || grant == nil) && account == "teams":
		p.Account = "teams"
		p.Note = "runs on VK Teams calls (no account)"
	case (!useServer || grant == nil) && account == "max":
		p.Account = "max"
		p.Note = "runs on the bound MAX account"
	case !useServer || grant == nil:
		p.Account = "vk"
		p.Note = "runs on the bound VK account"
	default:
		if v, ok := grant["workers"]; ok {
			limit := max(1, int(num(v)))
			cfg["workers"] = min(workers, limit)
			if limit < mrttMaxWorkers {
				cfg["max_workers"] = limit
			}
		}
		cfg["binding"] = map[string]any{"provider": grant["provider"], "url": grant["url"], "grant": grant["grant"],
			"pin": grant["pin"], "dns": str(grant["dns"]), "dk": str(grant["dk"])}
	}
	return p, nil
}

// parseWdtt reads the plain WDTT links (wdtt://<base64 JSON> of the WDTT panel and
// wdtt://server:dtls:wg:local:password[:hashes]): they name no client, so the settings choose it
// as in RawlineMobile: qWDTT, which speaks the WDTT servers' WRAP, or WDTT Plus (TARVIS), whose own link is
// wdtt://connect?v=1.
func parseWdtt(link string) (Profile, error) {
	return parseWdttAs(link, relayString("wdttplus", "engine", ""))
}

func parseWdttAs(link, engine string) (Profile, error) {
	text := strings.TrimSpace(link)
	if strings.HasPrefix(strings.ToLower(text), "wdtt://connect?") {
		return parseTarvis(text)
	}
	value, name := text[len("wdtt://"):], ""
	if i := strings.IndexByte(value, '#'); i >= 0 {
		value, name = value[:i], unescape(value[i+1:])
	}
	var host, password, hashes, device string
	dtls, wg, local := 56000, 0, 0
	if !strings.Contains(value, ":") {
		raw, err := decodeB64(value)
		var j map[string]any
		if err != nil || json.Unmarshal(raw, &j) != nil {
			return Profile{}, errors.New("bad WDTT link")
		}
		pick := func(keys ...string) string {
			for _, k := range keys {
				if s := strings.TrimSpace(fmt0(j[k])); s != "" {
					return s
				}
			}
			return ""
		}
		host, password, hashes, device = pick("ip", "add"), pick("pass", "id"), pick("hash"), pick("did")
		name = firstNonEmpty(name, pick("name", "ps", "vpn"))
		if v, ok := j["dtls"]; ok {
			dtls = int(num(v))
		}
	} else {
		parts := strings.Split(value, ":")
		if len(parts) < 5 || len(parts) > 6 {
			return Profile{}, errors.New("bad WDTT link")
		}
		var err error
		if dtls, err = strconv.Atoi(parts[1]); err != nil {
			return Profile{}, errors.New("bad WDTT port")
		}
		if wg, err = strconv.Atoi(parts[2]); err != nil {
			return Profile{}, errors.New("bad WDTT port")
		}
		if local, err = strconv.Atoi(parts[3]); err != nil {
			return Profile{}, errors.New("bad WDTT port")
		}
		host, password = parts[0], unescape(parts[4])
		if len(parts) == 6 {
			hashes = unescape(parts[5])
		}
	}
	if host == "" || dtls < 1 || dtls > 65535 {
		return Profile{}, errors.New("bad WDTT server")
	}
	if wg == 0 {
		wg = dtls + 1
	}
	if local == 0 {
		local = 9000
	}
	plus := "wdtt://connect?" + url.Values{"v": {"1"}, "host": {host}, "dtls": {strconv.Itoa(dtls)}, "wg": {strconv.Itoa(wg)},
		"local": {strconv.Itoa(local)}, "password": {password}, "hashes": {hashes}, "name": {name}}.Encode()
	if engine == "wdttplus" {
		p, err := parseTarvis(plus)
		if err == nil {
			p.Carrier[wdttEngine] = engine
			if device != "" {
				p.Carrier["device_id"] = device
			}
		}
		return p, err
	}
	q := url.Values{"peer": {net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(dtls))}, "pass": {password},
		"hashes": {hashes}, "mode": {relayString("wdttplus", "mode", "wg")}, "turn_transport": {"udp"}}
	if device != "" {
		q.Set("device_id", device)
	}
	p, err := parseQwdtt("qwdtt://config?" + q.Encode())
	if err == nil {
		p.Name = firstNonEmpty(name, "WDTT "+host)
		p.Carrier[wdttEngine], p.Carrier[wdttPlusForm] = engine, plus
	}
	return p, err
}

func fmt0(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	}
	return ""
}

var (
	wdttPlusClients = regexp.MustCompile(`^[0-9]+(?:,[0-9]+){0,15}$`)
	wdttPlusLabel   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// wdttPlusSNI: a host name of two labels or more and no address, or nothing, as Rawline takes it.
func wdttPlusSNI(name string) bool {
	if name == "" {
		return true
	}
	if len(name) > 253 || !strings.Contains(name, ".") || strings.Trim(name, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !wdttPlusLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// wdttPlusOwn reads what Rawline adds to the link, under names WDTT Plus itself skips. An empty turn_sni turns it off.
func wdttPlusOwn(q url.Values, cfg map[string]any, limit int) error {
	if q.Has("workers") {
		n, err := strconv.Atoi(q.Get("workers"))
		if err != nil {
			return errors.New("bad WDTT Plus workers")
		}
		cfg["workers"] = min((min(max(n, 9), 108)+4)/9*9, limit) // the nearest nine
	}
	if q.Has("turn_sni") {
		sni := strings.ToLower(strings.TrimSpace(q.Get("turn_sni")))
		if !wdttPlusSNI(sni) {
			return errors.New("bad WDTT Plus turn_sni")
		}
		cfg["turn_sni"] = sni
	}
	if v := q.Get("fingerprint"); v != "" {
		if !slices.Contains([]string{"firefox", "chrome", "safari", "ios", "android", "random"}, v) {
			return errors.New("bad WDTT Plus fingerprint")
		}
		cfg["fingerprint"] = v
	}
	if v := q.Get("client_ids"); v != "" {
		if !wdttPlusClients.MatchString(v) {
			return errors.New("bad WDTT Plus client_ids")
		}
		cfg["client_ids"] = v
	}
	for _, k := range wdttPlusFlags {
		if !q.Has(k) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(q.Get(k))) {
		case "1", "true":
			cfg[k] = true
		case "0", "false":
			cfg[k] = false
		default:
			return errors.New("bad WDTT Plus " + k)
		}
	}
	return nil
}

var wdttPlusFlags = []string{"tcp_only", "rt_masque", "rt_masque_server_bootstrap", "vkcalls_preflight"}

// wdttPlusLink is the profile's own link, as Rawline writes it: every setting by name, because whoever imports it fills
// what is missing with defaults of their own. The device id stays here, a server counts devices by it.
func wdttPlusLink(p Profile) string {
	c := p.Carrier
	host, port, err := net.SplitHostPort(str(c["peer"]))
	if err != nil {
		return ""
	}
	var hashes []string
	switch list := c["hashes"].(type) {
	case []any:
		for _, h := range list {
			hashes = append(hashes, str(h))
		}
	case []string:
		hashes = list
	}
	add := func(k, v string) string { return "&" + k + "=" + strings.ReplaceAll(url.QueryEscape(v), "+", "%20") }
	link := "wdtt://connect?v=1" + add("host", host) + add("dtls", port) + add("wg", strconv.Itoa(int(num(c["wg_port"])))) +
		add("local", strconv.Itoa(int(num(c["local_port"])))) + add("password", str(c["password"])) + add("hashes", strings.Join(hashes, ","))
	if p.Name != "" {
		link += add("name", p.Name)
	}
	workers := 18
	if limit := int(num(c["max_workers"])); limit >= 9 && limit <= 108 {
		link += add("max_workers", strconv.Itoa(limit))
		workers = limit
	}
	if n := int(num(c["workers"])); n > 0 {
		workers = n
	}
	link += add("workers", strconv.Itoa(workers))
	for _, kv := range [][2]string{{"turn_sni", ""}, {"fingerprint", "firefox"}, {"client_ids", "6287487,8202606"}} {
		link += add(kv[0], firstNonEmpty(str(c[kv[0]]), kv[1]))
	}
	for _, k := range wdttPlusFlags {
		on, ok := c[k].(bool)
		if !ok {
			on = k == "vkcalls_preflight"
		}
		link += add(k, map[bool]string{true: "1", false: "0"}[on])
	}
	return link
}

// parseTarvis reads WDTT Plus's own link, wdtt://connect?v=1&host&dtls&wg&local&password&hashes[&name]
// [&max_workers] (its TransferCodec), as WdttPlus.readTarvisLink does.
func parseTarvis(link string) (Profile, error) {
	u, err := url.Parse(link)
	if err != nil {
		return Profile{}, errors.New("bad WDTT Plus link")
	}
	q := u.Query()
	host := q.Get("host")
	dtls, err1 := strconv.Atoi(q.Get("dtls"))
	wg, err2 := strconv.Atoi(q.Get("wg"))
	local, err3 := strconv.Atoi(q.Get("local"))
	if q.Get("v") != "1" || strings.TrimSpace(host) == "" || err1 != nil || err2 != nil || err3 != nil || dtls < 1 || dtls > 65535 {
		return Profile{}, errors.New("bad WDTT Plus link")
	}
	password := q.Get("password")
	if password == "" || strings.ContainsAny(password, "\r\n") {
		return Profile{}, errors.New("WDTT Plus link has no password")
	}
	var hashes []any
	for _, h := range strings.FieldsFunc(q.Get("hashes"), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if h = stripVKHash(h); h != "" && len(hashes) < 4 {
			hashes = append(hashes, h)
		}
	}
	workers, limit := relayInt("wdttplus", "workers", 18, 9, 108), 108
	if v := q.Get("max_workers"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 9 || n > 108 || n%9 != 0 {
			return Profile{}, errors.New("bad WDTT Plus max_workers")
		}
		workers, limit = n, n
	}
	cfg := map[string]any{"peer": net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(dtls)), "wg_port": wg, "local_port": local,
		"password": password, "hashes": hashes, "device_id": newDeviceID(), "workers": min(workers, limit),
		"fingerprint": relayString("wdttplus", "fingerprint", "firefox"), "client_ids": "6287487,8202606", "turn_sni": "ya.ru",
		"vkcalls_preflight": relayBool("wdttplus", "vkcalls_preflight", true),
		"captcha_mode":      relayString("wdttplus", "captcha_mode", "auto"),
		"tcp_only":          relayBool("wdttplus", "tcp_only", false),
		"rt_masque":         relayBool("wdttplus", "rt_masque", false),

		"rt_masque_server_bootstrap": relayBool("wdttplus", "rt_masque_server_bootstrap", false)}
	if q.Get("max_workers") != "" {
		cfg["max_workers"] = limit // the server's own limit: the profile's form offers no more
	}
	if err := wdttPlusOwn(q, cfg, limit); err != nil {
		return Profile{}, err
	}
	p := Profile{Name: firstNonEmpty(q.Get("name"), u.Fragment, "WDTT Plus "+host), Type: "wdttplus", Carrier: cfg, Native: true}
	if len(hashes) == 0 {
		// No hashes: TURN comes from the bound VK account through the loopback helper
		// (qwdtt.ServeAccountTURN), or from VK Teams when the user prefers it.
		p.Account, p.AccountAssumed = relayAccount("wdttplus"), true
		p.Note = "runs on the TURN account chosen for the server"
	}
	return p, nil
}
