package rlios

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// csqttVariants: the client a profile's server speaks (Csqtt.kt "csqtt_version") → the bridge's protocol_variant.
var csqttVariants = map[string]string{"2.5.0": "legacy", "2.1.9": "compat", "2.5.3": "csqttr", "3.0.0": "csqttr3", "2.6.0": "csqtt26"}

// csqttLinkVersion is the version a link names, or what its keys mean: swg-panel marks a 2.1 server's link with its
// generation, and only the Sanity app reads calls, teams, dion and prov.
func csqttLinkVersion(q url.Values) string {
	if v := q.Get("csqtt_version"); v != "" {
		return v
	}
	if q.Has("mcrf_generation") {
		return "2.1.9"
	}
	for _, k := range []string{"calls", "teams", "dion", "prov"} {
		if q.Has(k) {
			return "2.6.0"
		}
	}
	return ""
}

const csqttShareKey = "csqtt-chiper-key"

// decryptCsqtt opens CSQTT 2.5.0's encrypted link payload: AES-256-GCM, key sha256(csqttShareKey), nonce first.
func decryptCsqtt(payload string) (string, bool) {
	clean := strings.NewReplacer("\n", "", "\r", "", " ", "").Replace(strings.TrimSpace(payload))
	raw, ok := decodeBase64(clean)
	if !ok || len(raw) < 28 {
		return "", false
	}
	key := sha256.Sum256([]byte(csqttShareKey))
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, []byte(raw[:12]), []byte(raw[12:]), nil)
	if err != nil {
		return "", false
	}
	return string(plain), true
}

// csqttVersionedLink is a CSQTT link that names the server's version: without it whoever imports the link takes the
// version chosen as their own default. Its form, encrypted or not, stays.
func csqttVersionedLink(p Profile) string {
	version := str(p.Carrier["csqtt_version"])
	if csqttVariants[version] == "" {
		return p.Link
	}
	q, _, short, err := csqttQuery(p.Link)
	if err != nil {
		return p.Link
	}
	link := ""
	if short { // it has no place for the version: nobody reads its parameters
		enc := func(v string) string { return strings.ReplaceAll(url.QueryEscape(v), "+", "%20") }
		link = "csqtt://connect?v=2&host=" + enc(q.Get("host")) + "&peer=" + q.Get("peer") + "&password=" + enc(q.Get("password")) + "&csqtt_version=" + version
		if p.Name != "" {
			link += "#" + url.PathEscape(p.Name)
		}
	} else {
		if csqttLinkVersion(q) == version {
			return p.Link
		}
		link = changeLinkQuery(p.Link, func(query string) string { return setLinkParam(query, "csqtt_version", version) })
	}
	// The link itself must name the version: read through ParseLink, this device's own default would hide its absence.
	again, _, short, err := csqttQuery(link)
	if err != nil || short || csqttLinkVersion(again) != version || again.Get("host") != q.Get("host") ||
		again.Get("peer") != q.Get("peer") || again.Get("password") != q.Get("password") {
		return p.Link
	}
	return link
}

// csqttQuery is what a link says: its parameters, the name after "#" and whether it is the short form,
// csqtt://password@host:port, which has no parameters.
func csqttQuery(link string) (q url.Values, name string, short bool, err error) {
	text := strings.TrimSpace(link)
	if len(text) < len("csqtt://") || !strings.EqualFold(text[:len("csqtt://")], "csqtt://") {
		return nil, "", false, errors.New("bad csqtt link")
	}
	body := text[len("csqtt://"):]
	if plain, ok := decryptCsqtt(strings.SplitN(body, "#", 2)[0]); ok {
		plain = strings.ReplaceAll(plain, "&amp;", "&")
		plain = strings.TrimPrefix(strings.TrimPrefix(plain, "csqtt://"), "connect?")
		q, _ = url.ParseQuery(strings.ReplaceAll(plain, ";", "&"))
		return q, "", false, nil
	}
	u, err := url.Parse(text)
	if err != nil {
		return nil, "", false, errors.New("bad csqtt link")
	}
	if strings.HasPrefix(body, "connect?") {
		return u.Query(), u.Fragment, false, nil
	}
	if u.Hostname() == "" || u.Port() == "" || u.User == nil {
		return nil, "", false, errors.New("bad csqtt link")
	}
	password := u.User.Username()
	if p, ok := u.User.Password(); ok {
		password += ":" + p
	}
	return url.Values{"v": {"2"}, "host": {u.Hostname()}, "peer": {u.Port()}, "password": {password}}, u.Fragment, true, nil
}

// parseCsqtt reads csqtt://<encrypted>, csqtt://connect?v=2&host=&peer=&password=&hashes=|token= and
// csqtt://password@host:port (Csqtt.kt). The profile runs Rawline's qWDTT bridge with the CSQTT Rust client
// in process.
func parseCsqtt(link string) (Profile, error) {
	text := strings.TrimSpace(link)
	if len(text) > 65536 {
		return Profile{}, errors.New("csqtt link too long")
	}
	q, name, _, err := csqttQuery(text)
	if err != nil {
		return Profile{}, err
	}
	if q.Get("v") != "2" {
		return Profile{}, errors.New("csqtt link: unknown version")
	}
	host := strings.TrimSpace(q.Get("host"))
	port, err := strconv.Atoi(q.Get("peer"))
	password := strings.TrimSpace(q.Get("password"))
	if host == "" || err != nil || port < 1 || port > 65535 || password == "" || strings.ContainsAny(host+password, " \t\r\n|") {
		return Profile{}, errors.New("csqtt link needs host, peer and password")
	}
	switch strings.ToLower(host) {
	case "0.0.0.0", "127.0.0.1", "localhost", "::1":
		return Profile{}, errors.New("csqtt link points at this device")
	}
	version := firstNonEmpty(csqttLinkVersion(q), relayString("csqtt", "csqtt_version", ""))
	variant, ok := csqttVariants[version]
	if !ok && version != "" { // none: ??? on the profile, asked on the first connection
		return Profile{}, errors.New("unknown CSQTT version " + version)
	}
	var hashes []any
	if raw := q.Get("hashes"); raw != "" {
		seen := map[string]bool{}
		for _, h := range strings.FieldsFunc(raw, func(r rune) bool { return r == '+' || r == ' ' }) {
			h = stripVKHash(h)
			if len(h) < 16 || seen[h] || strings.ContainsAny(h, ",| ") {
				return Profile{}, errors.New("csqtt link: bad VK hash")
			}
			seen[h] = true
			hashes = append(hashes, h)
		}
		if len(hashes) > 6 {
			return Profile{}, errors.New("csqtt link: at most six VK hashes")
		}
	}
	token := strings.TrimSpace(q.Get("token"))
	if token != "" && len(hashes) > 0 {
		return Profile{}, errors.New("csqtt link has both hashes and a token")
	}
	cfg := map[string]any{"backend": "csqtt", "protocol_variant": variant, "csqtt_version": version,
		"peer": net.JoinHostPort(host, strconv.Itoa(port)), "password": password, "hashes": hashes,
		"hash_source": "manual", "vk_anon_path": "vkcalls",
		"captcha_mode":   firstNonEmpty(q.Get("captcha_mode"), relayString("csqtt", "captcha_mode", "auto")),
		"obfs":           firstNonEmpty(q.Get("obfs"), relayString("csqtt", "obfs", "unified")),
		"turn_transport": firstNonEmpty(q.Get("turn_transport"), relayString("csqtt", "turn_transport", "udp")),
		"srtp_mode":      firstNonEmpty(q.Get("srtp_mode"), relayString("csqtt", "srtp_mode", "auto")),
		"fingerprint":    firstNonEmpty(q.Get("fingerprint"), relayString("csqtt", "fingerprint", "firefox")),
		"client_ids":     "8202606,6287487",
		"dpi_split":      relayString("csqtt", "dpi_split", "off"),
		"workers":        relayInt("csqtt", "workers", 10, 5, 100), "mode": "dtls", "go_dns": "yandex", "device_id": firstNonEmpty(q.Get("device_id"), newDeviceID())}
	p := Profile{Name: firstNonEmpty(q.Get("name"), q.Get("remark"), name, "CSQTT "+host), Type: "csqtt", Carrier: cfg, Native: true}
	switch {
	case token != "":
		cfg["vk_access_token"], cfg["hash_source"], cfg["vk_anon_path"] = token, "auto_js", "auto_js"
	case len(hashes) == 0:
		// A link without calls: the bound VK account makes them (CSQTT's Auto JS source).
		p.Account, p.AccountAssumed = relayAccount("csqtt"), true
		if q.Has("teams") {
			// The server gives guest links and no call.
			p.Account, p.AccountAssumed = "teams", false
		}
	}
	return p, nil
}
