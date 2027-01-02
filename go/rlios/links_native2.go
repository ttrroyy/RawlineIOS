package rlios

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Share links of the other native transports, read as RawlineMobile's OlcRtc.kt, OpenFlux.kt,
// OpenFluxKey.kt and DnsTunnel.kt (WhiteDNS profiles) read them.

var hex64 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// decodeB64 accepts standard and URL alphabets, with or without padding.
func decodeB64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// ── olcRTC ──

var olcProviders = map[string]bool{"jitsi": true, "telemost": true, "wbstream": true, "vkcalls": true, "vkteams": true,
	"mtslink": true, "dion": true, "salutejazz": true, "max": true, "ktalk": true, "bitrix24": true}
var olcTransports = map[string]string{"datachannel": "datachannel", "vp8channel": "vp8channel", "seichannel": "seichannel",
	"videochannel": "videochannel", "dc": "datachannel", "data": "datachannel", "vp8": "vp8channel", "sei": "seichannel", "video": "videochannel"}

// olcKeyStart finds the '#' that opens the key (OlcRtc.keyStart): 64 hex digits, then the end, '%' or '$'.
func olcKeyStart(text string, at int) int {
	first := -1
	for i := at + 1; i < len(text); i++ {
		if text[i] != '#' {
			continue
		}
		if first < 0 {
			first = i
		}
		end := i + 65
		if end <= len(text) && hex64.MatchString(text[i+1:end]) {
			rest := strings.TrimLeft(text[end:], " \t")
			if rest == "" || rest[0] == '%' || rest[0] == '$' {
				return i
			}
		}
	}
	return first
}

// parseOlcRTC reads olcrtc://PROVIDER?TRANSPORT[<k=v&...>]@ROOM#KEY[%DEVICE][$LABEL].
func parseOlcRTC(link string) (Profile, error) {
	text := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(link), "\uFEFF"))
	if len(text) > 16384 || strings.ContainsAny(text, "\r\n") {
		return Profile{}, errors.New("bad olcrtc link")
	}
	text = text[len("olcrtc://"):]
	q := strings.IndexByte(text, '?')
	if q < 1 {
		return Profile{}, errors.New("olcrtc link needs provider?transport@room#key")
	}
	at := strings.IndexByte(text[q+1:], '@')
	if at < 0 {
		return Profile{}, errors.New("olcrtc link needs provider?transport@room#key")
	}
	at += q + 1
	hash := olcKeyStart(text, at)
	if hash <= at {
		return Profile{}, errors.New("olcrtc link has no key")
	}
	tail := text[hash+1:]
	keyEnd, label := len(tail), ""
	if d := strings.IndexByte(tail, '$'); d >= 0 {
		keyEnd, label = d, unescape(strings.TrimSpace(tail[d+1:]))
	}
	key, serverKey := tail[:keyEnd], olcServerKey.FindStringSubmatch(strings.TrimSpace(tail[:keyEnd]))
	if p := strings.IndexByte(key, '%'); p >= 0 {
		key = key[:p] // the issuing app's device id: this install keeps its own
	}
	key = strings.TrimSpace(key)
	room := strings.TrimSpace(text[at+1 : hash])
	if !strings.HasPrefix(strings.ToLower(room), "https://") {
		room = unescape(room)
	}
	provider := strings.ToLower(strings.TrimSpace(text[:q]))
	spec := strings.TrimSpace(text[q+1 : at])
	cfg := map[string]any{"provider": provider, "room": room, "key": key, "dns": relayString("olcrtc", "dns", "8.8.8.8:53"), "device_id": newDeviceID()}
	if b := strings.IndexByte(spec, '<'); b >= 0 {
		if !strings.HasSuffix(spec, ">") {
			return Profile{}, errors.New("bad olcrtc options")
		}
		values, err := url.ParseQuery(spec[b+1 : len(spec)-1])
		if err != nil {
			return Profile{}, errors.New("bad olcrtc options")
		}
		options, named := map[string]any{}, map[string]bool{}
		for k, v := range values {
			// One name in two spellings is a repeat as well: which of them counted would change from run to run.
			k = strings.ToLower(strings.TrimSpace(k))
			if len(v) != 1 || named[k] {
				return Profile{}, errors.New("repeated olcrtc option")
			}
			named[k] = true
			if k != "video-bitrate" && k != "video-hw" {
				options[k] = strings.TrimSpace(v[0])
			}
		}
		if olcTransports[strings.ToLower(strings.TrimSpace(spec[:b]))] == "vp8channel" {
			options = olcVP8Options(options)
		}
		cfg["options"] = options
		spec = strings.TrimSpace(spec[:b])
	}
	if serverKey != nil {
		options, _ := cfg["options"].(map[string]any)
		if options == nil {
			options = map[string]any{}
		}
		options["server-key"] = serverKey[1]
		cfg["options"] = options
	}
	transport, ok := olcTransports[strings.ToLower(spec)]
	if !ok {
		return Profile{}, fmt.Errorf("olcrtc transport %q is not supported", spec)
	}
	cfg["transport"] = transport
	olcDefaults(cfg)
	return olcProfile(cfg, label)
}

// olcDefaults gives the channel's rate the user chose in «Режимы по умолчанию» when the link names none.
func olcDefaults(cfg map[string]any) {
	keys := map[string][]string{"vp8channel": {"vp8-fps", "vp8-batch"}, "seichannel": {"fps", "batch"}}[str(cfg["transport"])]
	options, _ := cfg["options"].(map[string]any)
	for _, k := range keys {
		if _, named := options[k]; named {
			continue
		}
		if n := relayInt("olcrtc", k, 0, 1, 120); n > 0 {
			if options == nil {
				options = map[string]any{}
				cfg["options"] = options
			}
			options[k] = strconv.Itoa(n)
		}
	}
}

// parseOlcRTCJSON reads RawlineMobile's olcRTC profile JSON, the only form that carries an account token
// (MAX, WB Stream DataChannel), a channel or a resolver.
func parseOlcRTCJSON(obj map[string]any) (Profile, error) {
	cfg := map[string]any{"provider": "jitsi", "transport": "datachannel", "dns": "8.8.8.8:53", "device_id": newDeviceID()}
	for k, v := range obj {
		switch k {
		case "type", "name", "tag", "socks", "socks_user", "socks_pass":
		case "options":
			if m, ok := v.(map[string]any); ok {
				opts := map[string]any{}
				for ok, ov := range m {
					opts[strings.ToLower(ok)] = strings.TrimSpace(fmt.Sprint(ov))
				}
				cfg["options"] = opts
			}
		default:
			cfg[k] = v
		}
	}
	for _, k := range []string{"provider", "transport"} {
		cfg[k] = strings.ToLower(strings.TrimSpace(str(cfg[k])))
	}
	if t, ok := olcTransports[str(cfg["transport"])]; ok {
		cfg["transport"] = t
	}
	return olcProfile(cfg, firstNonEmpty(str(obj["name"]), str(obj["tag"])))
}

func olcProfile(cfg map[string]any, label string) (Profile, error) {
	provider, transport, room, key := str(cfg["provider"]), str(cfg["transport"]), str(cfg["room"]), str(cfg["key"])
	if !olcProviders[provider] {
		return Profile{}, fmt.Errorf("olcrtc provider %q is not supported", provider)
	}
	switch {
	case (provider == "vkcalls" || provider == "vkteams" || provider == "mtslink" || provider == "dion") && transport != "vp8channel",
		(provider == "salutejazz" || provider == "max" || provider == "ktalk" || provider == "bitrix24") && transport != "datachannel",
		provider == "telemost" && (transport == "datachannel" || transport == "seichannel"):
		return Profile{}, fmt.Errorf("olcrtc: %s does not carry %s", provider, transport)
	case (provider == "max" || (provider == "wbstream" && transport == "datachannel")) && strings.TrimSpace(str(cfg["token"])) == "":
		return Profile{}, errors.New("olcrtc: this provider needs an account token: import the profile as JSON with \"token\"")
	}
	if dns := str(cfg["dns"]); dns != "" {
		if h, p, err := net.SplitHostPort(dns); err != nil || h == "" || p == "" {
			return Profile{}, errors.New("olcrtc: bad dns")
		}
	}
	if room == "" || strings.ContainsAny(room, "\r\n") || !hex64.MatchString(key) {
		return Profile{}, errors.New("olcrtc link needs a room and a 64-hex key")
	}
	if !olcRoom(provider, room) {
		return Profile{}, fmt.Errorf("olcrtc: %q is not a %s room", room, provider)
	}
	if options, ok := cfg["options"].(map[string]any); ok {
		if transport == "vp8channel" {
			options = olcVP8Options(options)
			cfg["options"] = options
		}
		if err := olcOptions(options); err != nil {
			return Profile{}, err
		}
	}
	host := provider
	if u, err := url.Parse(room); err == nil && u.Host != "" {
		host = u.Hostname()
	}
	// Only VP8 and the DataChannel of WB Stream, SaluteJazz and Bitrix24 carry UDP (OlcRtc.tcpOnly).
	tcpOnly := transport != "vp8channel" && !(transport == "datachannel" && (provider == "wbstream" || provider == "salutejazz" || provider == "bitrix24"))
	return Profile{Name: firstNonEmpty(label, "olcRTC "+host), Type: "olcrtc", Carrier: cfg, Native: true, TCPOnly: tcpOnly}, nil
}

var olcBitrixRoom = regexp.MustCompile(`(?i)^(https://)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.bitrix24\.(ru|by|kz|com|de|eu|es|fr|it|pl|uk|in|com\.br|com\.tr)/(video/)?[a-z0-9]{4,32}/?([?#].*)?$`)

// olcRoom checks a room as OlcRtc.valid does: Jitsi's is an https address with a room in it, Bitrix24's
// <portal>/<conference> or the whole conference link.
func olcRoom(provider, room string) bool {
	switch provider {
	case "jitsi":
		if !strings.Contains(room, "://") {
			room = "https://" + room
		}
		u, err := url.Parse(room)
		return err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != "" && len(u.Path) >= 2 && u.User == nil
	case "bitrix24":
		return olcBitrixRoom.MatchString(strings.TrimSpace(room))
	}
	return true
}

// olcVP8Options: VP8 reads vp8-fps and vp8-batch, links and older profiles also write fps and batch. The full name
// wins, a value that is not a number falls back to the other one or the default, the rest is clamped (OlcRtc.vp8Options).
func olcVP8Options(in map[string]any) map[string]any {
	out := copyMap(in)
	for _, o := range []struct {
		full, short string
		most        int
	}{{"vp8-fps", "fps", 120}, {"vp8-batch", "batch", 64}} {
		n, err := strconv.ParseInt(olcNumber(out[o.full]), 10, 32)
		if err != nil {
			n, err = strconv.ParseInt(olcNumber(out[o.short]), 10, 32)
		}
		delete(out, o.full)
		delete(out, o.short)
		if err == nil {
			out[o.full] = strconv.Itoa(min(max(int(n), 1), o.most))
		}
	}
	return out
}

func olcNumber(v any) string {
	if v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

// olcServerKey is the key a server proves itself with, behind the room's key; a link may also have it among the options.
var olcServerKey = regexp.MustCompile(`(?i)%server-key=([0-9a-f]{64})(?:%|$)`)

var olcLimits = map[string][2]int{"vp8-fps": {1, 120}, "vp8-batch": {1, 64}, "fps": {1, 120}, "batch": {1, 64}, "frag": {1, 65535},
	"ack-ms": {1, 60000}, "video-w": {1, 4096}, "video-h": {1, 4096}, "video-fps": {1, 120}, "video-qr-size": {0, 65535},
	"video-tile-module": {1, 270}, "video-tile-rs": {0, 200}}

// olcOptions refuses what the bridge would stop on, with the option's name.
func olcOptions(options map[string]any) error {
	for k, v := range options {
		text, ok := olcNumber(v), false
		switch k {
		case "video-codec":
			ok = text == "qrcode" || text == "tile"
		case "server-key":
			ok = hex64.MatchString(text)
		case "video-qr-recovery":
			ok = text == "low" || text == "medium" || text == "high" || text == "highest"
		default:
			limits, known := olcLimits[k]
			n, err := strconv.Atoi(text)
			ok = known && err == nil && n >= limits[0] && n <= limits[1]
		}
		if !ok {
			return fmt.Errorf("olcrtc: bad option %s=%s", k, text)
		}
	}
	// A tile stream is 1080 x 1080.
	for _, k := range []string{"video-w", "video-h"} {
		if v := olcNumber(options[k]); options["video-codec"] == "tile" && v != "" && v != "1080" {
			return fmt.Errorf("olcrtc: %s=%s, a tile stream is 1080 x 1080", k, v)
		}
	}
	return nil
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// ── OpenFlux ──

var openfluxTypes = map[string]bool{"yandex": true, "vyandex": true, "boards": true, "mailru": true, "cupsonline": true,
	"avito": true, "telemost": true, "direct": true}

// normalizeFluxBody is share.normalizeBody: what chats, terminals and QR apps do to base64url.
func normalizeFluxBody(body string) string {
	var b strings.Builder
	for _, c := range body {
		switch c {
		case ' ', '\t', '\r', '\n', '\u00a0', '\u200b':
		case '+':
			b.WriteByte('-')
		case '/':
			b.WriteByte('_')
		default:
			b.WriteRune(c)
		}
	}
	return strings.TrimRight(b.String(), "=")
}

// parseOpenFlux reads openflux://v1/<base64url raw-deflate JSON>[#name] (share.Decode).
func parseOpenFlux(link string) (Profile, error) {
	text := strings.TrimSpace(link)
	if strings.HasPrefix(strings.ToLower(text), "openflux://import") {
		return parseOpenFluxKey(text)
	}
	if !strings.HasPrefix(text, "openflux://v1/") || len(text) > 65536 {
		return Profile{}, errors.New("not an openflux://v1/ link")
	}
	body, name := text[len("openflux://v1/"):], ""
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body, name = body[:i], strings.TrimSpace(unescape(body[i+1:]))
	}
	packed, err := base64.RawURLEncoding.DecodeString(normalizeFluxBody(body))
	if err != nil {
		return Profile{}, errors.New("openflux link is not base64url")
	}
	data, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(packed)), 16<<10+1))
	if err != nil || len(data) > 16<<10 {
		return Profile{}, errors.New("openflux link does not inflate")
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Profile{}, errors.New("openflux link is not JSON")
	}
	return openFluxProfile(cfg, firstNonEmpty(name, str(cfg["name"])))
}

// openFluxProfile from what the link holds, which is also how Rawline stores it.
func openFluxProfile(cfg map[string]any, name string) (Profile, error) {
	for _, k := range []string{"name", "tag", "type"} {
		delete(cfg, k)
	}
	if str(cfg["context"]) == "http://openflux" {
		delete(cfg, "context")
	}
	if str(cfg["codec"]) == "batched" {
		delete(cfg, "codec")
	}
	transports, _ := cfg["transports"].([]any)
	if _, ok := cfg["negotiate"]; !ok && str(cfg["mode"]) == "" {
		for _, t := range transports {
			if m, _ := t.(map[string]any); len(transports) > 1 || str(m["type"]) == "direct" {
				cfg["negotiate"] = true
			}
		}
	}
	if err := validOpenFlux(cfg, transports); err != nil {
		return Profile{}, err
	}
	return Profile{Name: firstNonEmpty(name, "OpenFlux"), Type: "openflux", Carrier: cfg, Native: true}, nil
}

// validOpenFlux is share.Config.Validate.
func validOpenFlux(cfg map[string]any, transports []any) error {
	secret, mode := str(cfg["secret"]), str(cfg["mode"])
	negotiate, _ := cfg["negotiate"].(bool)
	if len(transports) == 0 || len(transports) > 16 {
		return errors.New("openflux: one to sixteen transports")
	}
	if mode != "" {
		first, _ := transports[0].(map[string]any)
		if mode != "stream" || len(transports) != 1 || negotiate || secret != "" ||
			(str(first["type"]) != "cupsonline" && str(first["type"]) != "mailru") {
			return errors.New("openflux: bad stream mode")
		}
	}
	if (len(transports) > 1 && !negotiate) || (negotiate && len([]rune(secret)) < 16) || (secret != "" && len([]rune(secret)) < 16) {
		return errors.New("openflux: a negotiated session needs a secret of 16+ characters")
	}
	if c := str(cfg["codec"]); c != "" && c != "batched" && c != "legacy" {
		return errors.New("openflux: unknown codec")
	}
	for _, t := range transports {
		m, ok := t.(map[string]any)
		if !ok || !openfluxTypes[str(m["type"])] {
			return errors.New("openflux: unknown transport")
		}
		switch str(m["type"]) {
		case "direct":
			if _, _, err := net.SplitHostPort(strings.TrimSpace(str(m["dial"]))); err != nil || !negotiate {
				return errors.New("openflux: direct needs host:port and a negotiated session")
			}
		case "telemost":
		default:
			if strings.TrimSpace(str(m["url"])) == "" {
				return errors.New("openflux: transport needs its url")
			}
		}
	}
	return nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

var fluxKeyTransports = map[string]bool{"yandex": true, "volga": true, "max": true, "boards": true, "mailru": true, "mts": true,
	"telemost": true, "cupsonline": true, "avito": true, "yandex_multistream": true, "dion": true, "ktalk": true, "ok": true}

// parseOpenFluxKey reads openflux://import?data=<base64url JSON> of the wlruscfd/openflux-server fork.
func parseOpenFluxKey(link string) (Profile, error) {
	text, _, _ := strings.Cut(strings.TrimSpace(link), "#")
	_, query, _ := strings.Cut(text, "?")
	var encoded string
	for _, part := range strings.Split(query, "&") {
		if strings.HasPrefix(part, "data=") {
			encoded = unescape(part[5:])
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(normalizeFluxBody(encoded))
	if err != nil {
		return Profile{}, errors.New("openflux import link has no data")
	}
	var in map[string]any
	if err := json.Unmarshal(raw, &in); err != nil {
		return Profile{}, errors.New("openflux import data is not JSON")
	}
	p, err := openFluxKeyProfile(in)
	if name := fragmentName(link, ""); err == nil && name != "" {
		p.Name = name
	}
	return p, err
}

func openFluxKeyProfile(in map[string]any) (Profile, error) {
	cfg := map[string]any{}
	for _, k := range []string{"transport", "doc_url", "doc_urls", "key_token", "control_url", "e2e_encryption", "max_token", "max_uid", "mtu",
		"dion_guests", "ok_auth_token", "ok_cookies"} {
		if v, ok := in[k]; ok {
			cfg[k] = v
		}
	}
	for _, k := range []string{"mtu", "dion_guests"} {
		if s, ok := cfg[k].(string); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
				cfg[k] = n
			}
		}
	}
	transport := strings.ToLower(firstNonEmpty(str(cfg["transport"]), "yandex"))
	cfg["transport"] = transport
	if !fluxKeyTransports[transport] {
		return Profile{}, errors.New("OpenFlux Key: unknown transport")
	}
	switch transport {
	case "mailru", "boards", "telemost", "cupsonline", "avito", "dion", "ktalk", "ok":
		delete(cfg, "e2e_encryption")
	}
	if transport != "dion" {
		delete(cfg, "dion_guests")
	} else if n, set := cfg["dion_guests"]; set && (num(n) < 1 || num(n) > 4) {
		return Profile{}, errors.New("OpenFlux Key: гостей DION может быть от 1 до 4")
	}
	if transport != "ok" {
		delete(cfg, "ok_auth_token")
		delete(cfg, "ok_cookies")
	}
	if transport != "yandex_multistream" && transport != "max" && str(cfg["doc_url"]) == "" {
		if list, _ := cfg["doc_urls"].([]any); len(list) == 1 {
			cfg["doc_url"] = strings.TrimSpace(str(list[0]))
		}
	}
	var docs []string
	switch transport {
	case "max":
		delete(cfg, "doc_url")
		delete(cfg, "doc_urls")
		return Profile{}, errors.New("OpenFlux Key: MAX needs an account token, which a link does not carry")
	case "yandex_multistream":
		delete(cfg, "doc_url")
		list, _ := cfg["doc_urls"].([]any)
		for _, d := range list {
			if s := strings.TrimSpace(str(d)); s != "" {
				docs = append(docs, s)
			}
		}
		if len(docs) < 2 {
			return Profile{}, errors.New("OpenFlux Key: several Yandex documents need two links or more")
		}
	default:
		delete(cfg, "doc_urls")
		if d := strings.TrimSpace(str(cfg["doc_url"])); d != "" {
			docs = append(docs, d)
		}
	}
	delete(cfg, "max_token")
	delete(cfg, "max_uid")
	if len(docs) == 0 {
		return Profile{}, errors.New("OpenFlux Key: the link names no document")
	}
	for _, d := range docs {
		if u, err := url.Parse(d); err != nil || u.Scheme != "https" || u.Host == "" {
			return Profile{}, errors.New("OpenFlux Key: document links are https://…")
		}
	}
	if e2e, _ := cfg["e2e_encryption"].(bool); e2e && str(cfg["key_token"]) == "" {
		return Profile{}, errors.New("OpenFlux Key: end-to-end encryption needs the key token")
	}
	if transport == "ok" {
		_, relay, _ := strings.Cut(docs[0], "#relay=")
		if relay, _, _ = strings.Cut(relay, "&"); strings.TrimSpace(relay) == "" {
			return Profile{}, errors.New("OpenFlux Key: в ссылке Одноклассников нужен адрес сервера: …#relay=адрес:порт")
		}
		if str(cfg["key_token"]) == "" {
			return Profile{}, errors.New("OpenFlux Key: для Одноклассников нужен ключ доступа")
		}
	}
	host := ""
	if u, err := url.Parse(docs[0]); err == nil {
		host = u.Hostname()
	}
	return Profile{Name: firstNonEmpty(str(in["name"]), "OpenFlux Key "+host), Type: "openfluxkey", Carrier: cfg, Native: true}, nil
}

// ── WhiteDNS profiles: stormdns://, masterdns://, cottendns://, soar:// (base64 JSON) ──

var publicResolvers = []any{"8.8.8.8", "1.1.1.1", "9.9.9.9", "77.88.8.8"}

func parseWhiteDNS(link, scheme string) (Profile, error) {
	body := link[len(scheme)+3:]
	if i := strings.IndexAny(body, "#?"); i >= 0 {
		body = body[:i]
	}
	raw, err := decodeB64(body)
	if err != nil {
		return Profile{}, errors.New("not a WhiteDNS profile link")
	}
	var j struct {
		Schema     string `json:"schema"`
		ImportType string `json:"import_type"`
		Profile    struct {
			Name      string         `json:"name"`
			Resolvers []string       `json:"resolvers"`
			Soar      map[string]any `json:"soarSettings"`
			Cotten    map[string]any `json:"cottenSettings"`
			Server    map[string]any `json:"server"`
		} `json:"profile"`
	}
	if err := json.Unmarshal(raw, &j); err != nil || j.Schema != "whitedns.profile" {
		return Profile{}, errors.New("not a WhiteDNS profile")
	}
	if scheme != "cottendns" && scheme != "soar" {
		scheme = strings.ToLower(j.ImportType)
	}
	srv := j.Profile.Server
	var domains []string
	if list, ok := srv["domains"].([]any); ok {
		for _, d := range list {
			if s := strings.TrimSuffix(strings.TrimSpace(str(d)), "."); s != "" {
				domains = append(domains, s)
			}
		}
	}
	if len(domains) == 0 {
		if d := strings.TrimSuffix(strings.TrimSpace(str(srv["domain"])), "."); d != "" {
			domains = []string{d}
		}
	}
	if len(domains) == 0 {
		return Profile{}, errors.New("WhiteDNS profile names no domain")
	}
	var resolvers []any
	for _, r := range j.Profile.Resolvers {
		if r = strings.TrimSpace(r); r != "" && !strings.ContainsAny(r, "\r\n") {
			resolvers = append(resolvers, r)
		}
	}
	name := j.Profile.Name
	if scheme == "soar" {
		key, err := decodeB64(str(srv["public_key"]))
		d := strings.ToLower(domains[0])
		if err != nil || len(key) != 32 || len(d) > 45 || !strings.Contains(d, ".") {
			return Profile{}, errors.New("Soar profile needs a short domain and a 32-byte public key")
		}
		cfg := map[string]any{"type": "soar", "domain": d, "pubkey": base64.StdEncoding.EncodeToString(key),
			"server_public_key": base64.StdEncoding.EncodeToString(key), "resolvers": anyList(resolvers),
			// The network's own DNS is not visible to Go in the extension: public resolvers stand in.
			"system_resolvers": publicResolvers}
		if len(j.Profile.Soar) > 0 {
			cfg["soar"] = j.Profile.Soar
		}
		return Profile{Name: firstNonEmpty(name, "Soar "+d), Type: "soar", Carrier: cfg, Native: true}, nil
	}
	key := firstNonEmpty(str(srv["encryption_key"]), str(srv["encryptionKey"]))
	method := 1
	for _, k := range []string{"encryption_method", "encryptionMethod"} {
		if v, ok := srv[k]; ok && v != nil {
			method = int(num(v))
			if s, ok := v.(string); ok {
				// A word or an empty text is no method: refused, not taken as 0 (no encryption).
				n, err := strconv.Atoi(strings.TrimSpace(s))
				if err != nil {
					return Profile{}, errors.New("WhiteDNS profile: encryption method must be a number 0..5")
				}
				method = n
			} else if f, isNum := v.(float64); isNum && f != float64(int(f)) {
				return Profile{}, errors.New("WhiteDNS profile: encryption method must be a number 0..5")
			} else if !isNum {
				if _, isInt := v.(int); isInt {
					break
				}
				return Profile{}, errors.New("WhiteDNS profile: encryption method must be a number 0..5")
			}
			break
		}
	}
	if key == "" || method < 0 || method > 5 {
		return Profile{}, errors.New("WhiteDNS profile needs an encryption key and method 0..5")
	}
	if scheme != "cottendns" {
		// StormDNS speaks MasterDnsVPN's protocol: RawlineCore's own masterdns outbound runs it.
		var rs []string
		for _, r := range resolvers {
			rs = append(rs, r.(string))
		}
		d := dnstLink{tag: firstNonEmpty(name, "MasterDNS "+domains[0]), domain: domains[0], backend: "socks",
			params: map[string]string{"mkey": key, "encryption": strconv.Itoa(method)}, resolvers: rs}
		p, err := masterDNSProfile(d)
		if err == nil && len(domains) > 1 {
			p.Outbound["domain"] = domains
		}
		return p, err
	}
	cfg := map[string]any{"type": "cottendns", "domain": strings.Join(domains, ","), "mkey": key, "encryption": method,
		"resolvers": anyList(resolvers), "system_resolvers": publicResolvers, "options": cottenOptions(j.Profile.Cotten, strings.Join(domains, ","))}
	if len(j.Profile.Cotten) > 0 {
		cfg["cotten"] = j.Profile.Cotten // the editor's: changing the preset makes the options anew
	}
	return Profile{Name: firstNonEmpty(name, "CottenDNS "+domains[0]), Type: "cottendns", Carrier: cfg, Native: true}, nil
}

func anyList(v []any) []any {
	if v == nil {
		return []any{}
	}
	return v
}

// cottenOptions renders WhiteDNS's cottenSettings as CottenDNS keys, as DnsTunnel.cottenOptions does
// for the profile's own domains.
func cottenOptions(s map[string]any, domain string) map[string]any {
	o := map[string]any{"STARTUP_MODE": "resolvers", "MIN_UPLOAD_MTU": 40, "MIN_DOWNLOAD_MTU": 300, "MAX_UPLOAD_MTU": 140,
		"MAX_DOWNLOAD_MTU": 3000, "MTU_TEST_TIMEOUT_RESOLVERS": 2.5, "MTU_TEST_TIMEOUT_LOGS": 2.5,
		"RESOLVER_UDP_CONNECTION_POOL_SIZE": 64, "STREAM_QUEUE_INITIAL_CAPACITY": 128, "ORPHAN_QUEUE_INITIAL_CAPACITY": 32,
		"DNS_RESPONSE_FRAGMENT_STORE_CAPACITY": 256, "SOCKS_UDP_ASSOCIATE_READ_TIMEOUT_SECONDS": 30.0}
	choice := func(key string, allowed []string, fallback string) string {
		v := strings.ToLower(strings.TrimSpace(str(s[key])))
		for _, a := range allowed {
			if v == a {
				return v
			}
		}
		return fallback
	}
	preset := choice("configPreset", []string{"default", "speed", "survival", "tcp-survival", "master-storm"}, "default")
	legacy, survival := preset == "master-storm", preset == "survival"
	transportMode := choice("transportMode", []string{"auto", "udp", "tcp", "dot", "doh", "doh3", "doq"}, "preset")
	delivery := choice("deliveryMode", []string{"txt", "txt-cname", "txt-https", "txt-aaaa", "all"}, "preset")
	qname := choice("qnameMode", []string{"off", "moderate", "aggressive"}, "preset")
	ipMode := choice("ipMode", []string{"auto", "dual", "ipv4", "ipv6"}, "preset")
	cmax := !legacy && strings.ToLower(strings.TrimSpace(str(s["tunnelMode"]))) == "cottenmax"
	o["CONFIG_PRESET"] = preset
	if legacy {
		o["CONFIG_PRESET"] = "default"
	}
	o["LEGACY_SESSION_ID"] = legacy
	if !legacy {
		o["TUNNEL_MODE"] = map[bool]string{true: "cottenmax", false: "legacy"}[cmax]
	}
	o["RESOLVER_IP_MODE"] = ipMode
	if legacy || ipMode == "preset" {
		o["RESOLVER_IP_MODE"] = "auto"
	}
	rate := 0
	if n, err := strconv.Atoi(fmt.Sprint(s["queryRateLimit"])); err == nil && n >= 1 && n <= 10 {
		rate = n
	}
	scope := choice("queryRateScope", []string{"total", "resolver", "domain"}, "total")
	o["QUERY_RATE_LIMIT_PER_SECOND"], o["QUERY_RATE_LIMIT_PER_RESOLVER_PER_SECOND"], o["QUERY_RATE_LIMIT_PER_DOMAIN_PER_SECOND"] = 0, 0, 0
	o[map[string]string{"total": "QUERY_RATE_LIMIT_PER_SECOND", "resolver": "QUERY_RATE_LIMIT_PER_RESOLVER_PER_SECOND",
		"domain": "QUERY_RATE_LIMIT_PER_DOMAIN_PER_SECOND"}[scope]] = rate
	o["QUERY_TIMING_JITTER"] = map[string]float64{"light": 0.3, "strong": 0.6}[str(s["timingMask"])]
	transport := "auto"
	switch {
	case legacy:
		transport = "udp"
	case transportMode != "preset":
		transport = transportMode
	case preset == "tcp-survival":
		transport = "tcp"
	}
	o["RESOLVER_TRANSPORT"] = transport
	port := func(key string, fallback int) int {
		if n, err := strconv.Atoi(fmt.Sprint(s[key])); err == nil && n >= 1 && n <= 65535 {
			return n
		}
		return fallback
	}
	switch transport {
	case "dot", "doh", "doh3", "doq":
		if v := strings.TrimSpace(str(s["resolverTlsServerName"])); v != "" {
			o["RESOLVER_TLS_SERVER_NAME"] = v
		}
		if v := strings.TrimSpace(str(s["resolverTlsPin"])); v != "" {
			o["RESOLVER_TLS_PIN"] = v
		}
		switch transport {
		case "doq":
			o["RESOLVER_DOQ_PORT"] = port("resolverDoTPort", 853)
		case "dot":
			o["RESOLVER_DOT_PORT"] = port("resolverDoTPort", 853)
		default:
			o["RESOLVER_DOH_PORT"] = port("resolverDoHPort", 443)
			o["RESOLVER_DOH_PATH"] = firstNonEmpty(strings.TrimSpace(str(s["resolverDoHPath"])), "/dns-query")
		}
	}
	types := []any{"TXT"}
	switch {
	case legacy:
	case delivery == "txt-cname":
		types = []any{"TXT", "CNAME"}
	case delivery == "txt-https":
		types = []any{"TXT", "HTTPS"}
	case delivery == "txt-aaaa":
		types = []any{"TXT", "AAAA"}
	case delivery == "all":
		types = []any{"TXT", "CNAME", "NULL", "HTTPS", "AAAA"}
	case delivery != "preset":
	case preset == "speed" || preset == "tcp-survival":
		types = []any{"TXT", "HTTPS"}
	case survival:
		types = []any{"TXT", "CNAME", "HTTPS", "A"}
	}
	o["QUERY_TYPES"] = types
	labels := 63
	switch {
	case legacy || qname == "off":
	case qname == "moderate":
		labels = 42
	case qname == "aggressive":
		labels = 32
	case survival:
		labels = 42
	}
	o["QNAME_LABEL_LENGTH"] = labels
	o["FAST_CONNECT"] = true
	parallel := 1
	if n, err := strconv.Atoi(fmt.Sprint(s["backgroundScanParallelism"])); err == nil {
		parallel = min(8, max(1, n))
	}
	o["MTU_BACKGROUND_PARALLELISM"] = parallel
	o["ADAPTIVE_DUPLICATION"] = !legacy
	o["DUPLICATION_PREFER_DISTINCT_DOMAINS"] = !legacy
	o["DNS_EDNS_COOKIE"] = !legacy
	o["MTU_ADAPTIVE_GROUPING"] = !legacy
	o["MTU_PROBE_SAMPLES"], o["MTU_MAX_LOSS"] = 1, 0.0
	if survival {
		o["MTU_PROBE_SAMPLES"], o["MTU_MAX_LOSS"] = 5, 0.5
	}
	if !legacy {
		o["ADAPTIVE_DUPLICATION_TARGET_DELIVERY"], o["EDNS_UDP_SIZE"] = 0.95, 4096
		if survival {
			o["ADAPTIVE_DUPLICATION_TARGET_DELIVERY"], o["EDNS_UDP_SIZE"] = 0.97, 1232
		}
		o["MTU_GROUP_GAP_RATIO"] = 0.25
	}
	fine, _ := s["cottenMaxOptions"].(map[string]any)
	if !legacy {
		cottenFine(o, fine, transport, domain, labels, cmax)
	}
	return o
}

// cottenFine adds the profile's cottenMaxOptions: two for encrypted resolvers in any mode, the rest for CottenMAX.
func cottenFine(o, m map[string]any, transport, domain string, labels int, cmax bool) {
	num := func(key string, fallback int) int {
		if _, ok := m[key]; !ok {
			return fallback
		}
		n, err := strconv.ParseFloat(strings.TrimSpace(fmt.Sprint(m[key])), 64)
		if err != nil {
			return fallback
		}
		return int(n)
	}
	on := func(key string) bool { return truthy(fmt.Sprint(m[key])) }
	words := func(text string) []string {
		return strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' })
	}
	switch transport {
	case "dot", "doh", "doh3", "doq":
		if n := num("dnsPaddingBlockSize", 0); n > 0 {
			o["DNS_PADDING_BLOCK_SIZE"] = n
		}
		if transport == "doh3" && on("doh3FallbackToDoh") {
			o["RESOLVER_HTTP3_FALLBACK"] = true
		}
	}
	if !cmax {
		return
	}
	// The server takes eight domains at most, its spare ones included.
	var all []string
	names := func(text string) (out []string) {
		for _, d := range words(text) {
			if d = strings.ToLower(strings.TrimSuffix(d, ".")); d != "" && !slices.Contains(all, d) {
				all, out = append(all, d), append(out, d)
			}
		}
		return out
	}
	primary := names(domain)
	standby := names(str(m["standbyDomains"]))
	standby = standby[:min(len(standby), max(8-len(primary), 0))]
	if len(standby) > 0 {
		o["STANDBY_DOMAINS"] = standby
	}
	// The first HELLO carries 55 base32 characters under the reserved subtree: a long domain needs a longer name.
	hello, jitter := 101, 0
	if on("labelCountJitter") {
		jitter = 3
	}
	for i, d := range append(slices.Clone(primary), standby...) {
		n := len("cottenmax-v1."+d) + 1 + 55 + 54/labels + jitter
		if i == 0 || n > hello {
			hello = n
		}
	}
	safe := max(num("safeQName", 101), hello)
	o["COTTENMAX_SAFE_QNAME"] = safe
	o["COTTENMAX_MAX_QNAME"] = max(num("maxQName", 253), safe)
	for key, from := range map[string]struct {
		name     string
		fallback int
	}{
		"COTTENMAX_FAILOVER_AFTER_MILLISECONDS": {"failoverAfterMs", 3000},
		"COTTENMAX_MAX_ANSWER":                  {"maxAnswer", 1232},
		"COTTENMAX_MAX_PATH_WINDOW":             {"maxPathWindow", 256},
		"COTTENMAX_MAX_INFLIGHT":                {"maxInflight", 256},
		"COTTENMAX_FEC_DATA_SHARDS":             {"fecDataShards", 4},
		"COTTENMAX_FEC_PARITY_SHARDS":           {"fecParityShards", 1},
		"COTTENMAX_SESSION_IDLE_MILLISECONDS":   {"sessionIdleMs", 90000},
		"COTTENMAX_HOLD_MILLISECONDS":           {"holdMs", 500},
	} {
		o[key] = num(from.name, from.fallback)
	}
	o["COTTENMAX_FEC_DOWNLOAD_ENABLED"] = on("fecDownloadEnabled")
	o["QNAME_LABEL_COUNT_JITTER"] = on("labelCountJitter")
	if on("qnameLossGuard") {
		o["COTTENMAX_QNAME_LOSS_GUARD"] = true
	}
	o["RESOLVER_DISCOVERY_ENABLED"] = on("discoveryEnabled")
	if on("discoveryEnabled") {
		o["RESOLVER_DISCOVERY_COUNTRY"] = strings.ToLower(strings.TrimSpace(str(m["discoveryCountry"])))
		o["RESOLVER_DISCOVERY_SAMPLE_RANGES"] = num("discoverySampleRanges", 0)
		o["RESOLVER_DISCOVERY_WANT"] = num("discoveryWant", 16)
		o["RESOLVER_DISCOVERY_CONCURRENCY"] = num("discoveryConcurrency", 16)
		o["RESOLVER_DISCOVERY_PACE_MILLISECONDS"] = num("discoveryPaceMs", 20)
		if list := words(str(m["discoveryCandidates"])); len(list) > 0 {
			o["RESOLVER_DISCOVERY_CANDIDATES"] = list
		}
	}
}
