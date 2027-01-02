package rlios

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
)

// The profile editor's document of a native transport: RawlineMobile's NativeTransportSettingsActivity edits one
// flat document per protocol, with every field of its screen present (its defaults fill the ones a profile left
// out). The carriers here take the settings the bridges read, some of them nested or under other names, so the
// document is made from them when the editor opens and turned back when it saves. A profile saved unchanged comes
// back exactly as it was.

// formDefaults are the values Android's screen shows for a setting the profile does not name.
var formDefaults = map[string]map[string]any{
	"qwdtt": {"diag_key": "", "custom_turn_ips": ""},
	"csqtt": {"custom_turn_ips": "", "dpi_split": "off"},
	"slipstream": {"cert": "", "authoritative": false, "congestion_control": "bbr", "keep_alive_interval": 400,
		"backend.user": "", "backend.password": "", "backend.pk": "", "backend.method": ""},
	"soar":     {"soar.discovery": true, "soar.country": "IR"},
	"sstp":     {"sni": "", "allow_insecure": false, "use_server_dns": false},
	"aivpn":    {"mask": "auto", "polymorphic": false, "adaptive_level": 0, "dns": ""},
	"openflux": {"secret": "", "context": ""},
	"openfluxkey": {"transport": "boards", "doc_url": "", "doc_urls": []any{}, "key_token": "", "e2e_encryption": false,
		"dion_guests": 1, "ok_auth_token": ""},
	"olcrtc": {"token": "", "channel": "", "dns": "8.8.8.8:53", "options.vp8-fps": "60", "options.vp8-batch": "64",
		"options.fps": "30", "options.batch": "64", "options.frag": "900", "options.ack-ms": "2000", "options.video-h": "1080",
		"options.video-fps": "30", "options.video-qr-size": "0", "options.video-tile-module": "4", "options.video-tile-rs": "0",
		"options.video-codec": "qrcode", "options.video-qr-recovery": "low"},
}

// freeturnForm names FreeTurn's fields and where its client's nested settings keep them.
var freeturnForm = map[string]string{"provider": "provider", "links": "vk.links", "wg_config": "tunnel.config", "tunnel_mode": "proxy.mode",
	"bond": "proxy.bond", "relay_transport": "turn.transport", "threads": "turn.n", "streams_per_cred": "vk.streamsPerCred",
	"obf_profile": "obf.profile", "obf_key": "obf.key", "obf_timing": "obf.timingMs", "client_id": "clientId",
	"dns_mode": "dns.mode", "dns_servers": "dns.servers", "turn_host": "turn.host"}

// fluxFields: the carriers OpenFlux's screen always offers and those it shows once a profile uses them.
var fluxFields = []string{"yandex", "mailru", "cupsonline", "vyandex", "boards", "avito", "telemost", "direct"}

func fluxValueKey(kind string) string {
	if kind == "direct" {
		return "dial"
	}
	return "url"
}

// formPath reads and writes a dotted path of nested objects.
func formPath(m map[string]any, path string) (any, bool) {
	keys := strings.Split(path, ".")
	for _, k := range keys[:len(keys)-1] {
		m, _ = m[k].(map[string]any)
	}
	v, ok := m[keys[len(keys)-1]]
	return v, ok
}

func setFormPath(m map[string]any, path string, v any) {
	keys := strings.Split(path, ".")
	for _, k := range keys[:len(keys)-1] {
		next, _ := m[k].(map[string]any)
		if next == nil {
			next = map[string]any{}
			m[k] = next
		}
		m = next
	}
	if v == nil {
		delete(m, keys[len(keys)-1])
	} else {
		m[keys[len(keys)-1]] = v
	}
}

// deepCopy also gives every number the form JSON decoding gives it.
func deepCopy(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func sameSettings(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// qwdttPorts reads diag_ports ("dtls=56000,raw=56003,direct=56002").
func qwdttPorts(c map[string]any) (dtls, raw, direct int) {
	for _, part := range strings.Split(str(c["diag_ports"]), ",") {
		name, value, _ := strings.Cut(part, "=")
		n, _ := strconv.Atoi(value)
		switch name {
		case "dtls":
			dtls = n
		case "raw":
			raw = n
		case "direct":
			direct = n
		}
	}
	return
}

// carrierForm is the document the editor opens for a transport's settings.
func carrierForm(kind string, carrier map[string]any) map[string]any {
	c := deepCopy(carrier)
	own := c
	if kind == "freeturn" {
		own, _ = c["core"].(map[string]any)
	}
	if host, port, err := net.SplitHostPort(str(own["peer"])); err == nil {
		if n, err := strconv.Atoi(port); err == nil {
			c["server"], c["server_port"] = host, n
			delete(own, "peer")
		}
	}
	switch kind {
	case "qwdtt":
		dtls, raw, direct := qwdttPorts(c)
		port := dtls
		if str(c["mode"]) == "raw" {
			port = raw
		}
		// The screen's port is the DTLS one, with the RAW and Direct ports beside it, whichever the mode uses.
		if n, _ := c["server_port"].(int); dtls > 0 && raw > 0 && direct > 0 && n == port {
			c["server_port"], c["raw_port"], c["direct_port"] = dtls, raw, direct
			delete(c, "diag_ports")
		}
	case "mrtt":
		if v, ok := c["native_srtp"]; ok {
			c["srtp_mode"] = v
			delete(c, "native_srtp")
		}
	case "freeturn":
		for field, path := range freeturnForm {
			v, ok := formPath(own, path)
			if !ok {
				v = map[string]any{"bond": false, "turn_host": "", "client_id": "", "obf_timing": 0}[field]
			}
			if v != nil {
				c[field] = v
			}
		}
		if links, ok := c["links"].([]any); ok && len(links) == 1 && str(links[0]) == "" {
			c["links"] = []any{}
		}
		delete(c, "core")
	case "soar":
		delete(c, "server_public_key")
	case "aivpn":
		if list, ok := c["dns"].([]any); ok {
			var texts []string
			for _, d := range list {
				texts = append(texts, str(d))
			}
			c["dns"] = strings.Join(texts, ", ")
		}
	case "cottendns":
		if _, ok := c["cotten"].(map[string]any); !ok {
			// A profile of an earlier version kept only what its preset came to.
			options, _ := c["options"].(map[string]any)
			preset := firstNonEmpty(str(options["CONFIG_PRESET"]), "default")
			if options["LEGACY_SESSION_ID"] == true {
				preset = "master-storm"
			}
			c["cotten"] = map[string]any{"configPreset": preset}
		}
		if v, _ := formPath(c, "cotten.configPreset"); str(v) == "" {
			setFormPath(c, "cotten.configPreset", "default")
		}
	case "openflux":
		transports, _ := c["transports"].([]any)
		for i, kind := range fluxFields {
			value, used := fluxCarrier(transports, kind)
			if used || i < 3 {
				c["transport_"+kind] = value
			}
		}
	}
	for path, v := range formDefaults[kind] {
		if _, ok := formPath(c, path); !ok {
			setFormPath(c, path, v)
		}
	}
	if kind == "olcrtc" {
		if _, ok := formPath(c, "options.video-w"); !ok {
			setFormPath(c, "options.video-w", olcWidth(c))
		}
	}
	return c
}

// olcWidth is the bridge's own picture width for the codec.
func olcWidth(c map[string]any) string {
	if v, _ := formPath(c, "options.video-codec"); str(v) == "tile" {
		return "1080"
	}
	return "1920"
}

// fluxCarrier is the first transport of a type: the one its field edits.
func fluxCarrier(transports []any, kind string) (string, bool) {
	for _, t := range transports {
		if m, _ := t.(map[string]any); str(m["type"]) == kind {
			return str(m[fluxValueKey(kind)]), true
		}
	}
	return "", false
}

// carrierFromForm turns the edited document back into the carrier's settings.
func carrierFromForm(kind string, form, was map[string]any) (map[string]any, error) {
	before := carrierForm(kind, was)
	if sameSettings(before, form) {
		return was, nil
	}
	c := deepCopy(form)
	changed := func(path string) bool {
		a, _ := formPath(before, path)
		b, _ := formPath(c, path)
		return !sameSettings(a, b)
	}
	// What the screen only showed as a default stays out of the profile.
	defaults := formDefaults[kind]
	if kind == "olcrtc" {
		defaults = map[string]any{"options.video-w": olcWidth(before)}
		for k, v := range formDefaults[kind] {
			defaults[k] = v
		}
	}
	for path := range defaults {
		if _, named := formPath(was, path); !named && !changed(path) {
			setFormPath(c, path, nil)
		} else if v, _ := formPath(c, path); v == "" {
			setFormPath(c, path, nil)
		}
		if block, _, nested := strings.Cut(path, "."); nested && was[block] == nil {
			if m, _ := c[block].(map[string]any); len(m) == 0 {
				delete(c, block)
			}
		}
	}

	server, port := strings.TrimSpace(str(c["server"])), int(num(c["server_port"]))
	peer := ""
	if _, ok := before["server"]; ok && kind != "sstp" {
		if server == "" || strings.ContainsAny(server, " \t\r\n|/") || port < 1 || port > 65535 {
			return nil, errors.New("укажите адрес сервера и порт 1–65535")
		}
		peer = net.JoinHostPort(strings.Trim(server, "[]"), strconv.Itoa(port))
		delete(c, "server")
		delete(c, "server_port")
		if kind != "freeturn" {
			c["peer"] = peer
		}
	}
	if limit := int(num(c["max_workers"])); limit > 0 && int(num(c["workers"])) > limit {
		c["workers"] = limit
	}

	switch kind {
	case "qwdtt":
		if _, ok := c["raw_port"]; ok {
			raw, direct := int(num(c["raw_port"])), int(num(c["direct_port"]))
			if raw < 1 || raw > 65535 || direct < 1 || direct > 65535 {
				return nil, errors.New("порты RAW и Direct: 1–65535")
			}
			c["diag_ports"] = fmt.Sprintf("dtls=%d,raw=%d,direct=%d", port, raw, direct)
			if str(c["mode"]) == "raw" {
				c["peer"] = net.JoinHostPort(strings.Trim(server, "[]"), strconv.Itoa(raw))
			}
			delete(c, "raw_port")
			delete(c, "direct_port")
		}
	case "csqtt":
		if changed("csqtt_version") {
			variant, ok := csqttVariants[str(c["csqtt_version"])]
			if !ok && str(c["csqtt_version"]) != "" {
				return nil, errors.New("unknown CSQTT version " + str(c["csqtt_version"]))
			}
			c["protocol_variant"] = variant
		}
	case "mrtt":
		if v, ok := c["srtp_mode"]; ok {
			c["native_srtp"] = v
			delete(c, "srtp_mode")
		}
	case "freeturn":
		return freeturnFromForm(c, was, peer)
	case "soar":
		if _, ok := was["server_public_key"]; ok {
			c["server_public_key"] = c["pubkey"]
		}
	case "aivpn":
		if text := strings.Trim(str(c["dns"]), " ,\n\t"); text != "" {
			var list []any
			for _, d := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
				ip := net.ParseIP(d)
				if ip == nil || ip.To4() == nil || len(list) == 4 {
					return nil, errors.New("AIVPN: DNS — до четырёх адресов IPv4")
				}
				list = append(list, ip.String())
			}
			c["dns"] = list
		} else if _, emptied := c["dns"].(string); emptied {
			delete(c, "dns") // an emptied field: the transport wants a list or nothing
		}
		if _, err := decodeAivpnKey(str(c["key"])); err != nil {
			return nil, err
		}
	case "cottendns":
		cotten, _ := c["cotten"].(map[string]any)
		// CottenMAX's names are as long as the domain makes them.
		if _, kept := was["cotten"]; changed("cotten") || kept && changed("domain") {
			c["options"] = cottenOptions(cotten, str(c["domain"]))
		} else if _, ok := was["cotten"]; !ok {
			delete(c, "cotten")
		}
	case "slipstream":
		pruneBackend(c)
		var resolvers []any
		list, _ := c["resolvers"].([]any)
		for _, r := range list {
			text := strings.TrimPrefix(strings.TrimSpace(fmt.Sprint(r)), "udp://")
			if text == "" {
				continue
			}
			if strings.Contains(text, "://") {
				return nil, errors.New("SlipStream resolvers are UDP addresses")
			}
			if _, _, err := net.SplitHostPort(text); err != nil {
				text = net.JoinHostPort(strings.Trim(text, "[]"), "53")
			}
			resolvers = append(resolvers, text)
		}
		c["resolvers"] = anyList(resolvers)
	case "openflux":
		transports, _ := c["transports"].([]any)
		for _, kind := range fluxFields {
			field := "transport_" + kind
			if changed(field) {
				transports = withFluxCarrier(transports, kind, strings.TrimSpace(str(c[field])))
			}
			delete(c, field)
		}
		c["transports"] = transports
		if len(transports) > 1 {
			c["negotiate"] = true
		}
		if err := validOpenFlux(c, transports); err != nil {
			return nil, err
		}
	case "openfluxkey":
		if _, err := openFluxKeyProfile(copyMap(c)); err != nil {
			return nil, err
		}
	case "olcrtc":
		if changed("transport") {
			options, _ := c["options"].(map[string]any)
			for k := range options {
				if _, known := formDefaults[kind]["options."+k]; (known || k == "video-w") && !olcOptionOf(k, str(c["transport"])) {
					delete(options, k)
				}
			}
		}
		if _, err := olcProfile(c, ""); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// olcOptionOf is the screen's optionVisible: the options each channel reads.
func olcOptionOf(key, transport string) bool {
	switch transport {
	case "videochannel":
		return strings.HasPrefix(key, "video-")
	case "vp8channel":
		return strings.HasPrefix(key, "vp8-")
	case "seichannel":
		return !strings.Contains(key, "-") || key == "ack-ms"
	}
	return false
}

// pruneBackend keeps what the chosen service behind a DNS tunnel uses, so no stale password or key stays.
func pruneBackend(c map[string]any) {
	backend, _ := c["backend"].(map[string]any)
	used := map[string]string{"ssh": "user password pk", "shadowsocks": "password method"}[str(backend["type"])]
	if used == "" {
		used = "user password"
	}
	for _, k := range []string{"user", "password", "pk", "method"} {
		if str(backend[k]) == "" || !strings.Contains(used, k) {
			delete(backend, k)
		}
	}
}

func withFluxCarrier(transports []any, kind, value string) []any {
	var out []any
	done := false
	for _, t := range transports {
		m, _ := t.(map[string]any)
		if done || str(m["type"]) != kind {
			out = append(out, t)
			continue
		}
		done = true
		if value != "" {
			m = copyMap(m)
			m[fluxValueKey(kind)] = value
			out = append(out, m)
		}
	}
	if !done && value != "" {
		out = append(out, map[string]any{"type": kind, fluxValueKey(kind): value})
	}
	return out
}

func freeturnFromForm(c, was map[string]any, peer string) (map[string]any, error) {
	core, _ := deepCopy(was)["core"].(map[string]any)
	if core == nil {
		core = map[string]any{}
	}
	if peer != "" {
		core["peer"] = peer
	}
	provider, mode, wg := str(c["provider"]), str(c["tunnel_mode"]), strings.TrimSpace(str(c["wg_config"]))
	obf := firstNonEmpty(str(c["obf_profile"]), "none")
	threads, streams := int(num(c["threads"])), int(num(c["streams_per_cred"]))
	switch {
	case (provider != "vk" && provider != "direct") || (mode != "udp" && mode != "tcp") || !freeturnObf[obf]:
		return nil, errors.New("unsupported freeturn options")
	case wg != "" && !strings.Contains(strings.ToLower(wg), "[interface]"):
		return nil, errors.New("bad WireGuard config")
	case obf != "none" && !hex64.MatchString(str(c["obf_key"])):
		return nil, errors.New("obfuscation key must be 64 hex digits")
	case threads < 0 || threads > 256 || streams < 0 || streams > 256:
		return nil, errors.New("FreeTurn: от 1 до 256 потоков")
	}
	if threads == 0 {
		threads = 12
	}
	if streams == 0 {
		streams = 12
	}
	if provider == "direct" {
		threads = 1
	}
	c["threads"], c["streams_per_cred"], c["wg_config"] = threads, streams, wg
	if obf == "none" {
		c["obf_key"], c["obf_timing"] = "", 0
	}
	if bond, _ := c["bond"].(bool); !bond || mode != "tcp" {
		c["bond"] = nil
	}
	links, _ := c["links"].([]any)
	calls := freeturnCallLinks(joinAny(links))
	if len(calls) == 0 {
		calls = []any{""}
	}
	c["links"] = calls
	for field, path := range freeturnForm {
		setFormPath(core, path, c[field])
		delete(c, field)
	}
	// The client's own tunnel runs only in the UDP mode; with TCP the configuration waits in the profile.
	tunnel := "none"
	if mode == "udp" && wg != "" {
		tunnel = "awg"
	}
	setFormPath(core, "tunnel.mode", tunnel)
	c["core"] = core
	return c, nil
}

func joinAny(list []any) string {
	var out []string
	for _, v := range list {
		out = append(out, str(v))
	}
	return strings.Join(out, "\n")
}

// ResolverLines gives a DNSTT outbound's resolvers (a JSON array) as the lines they are typed in, and
// ResolversFromLines the array back. A line that names no resolver becomes one whose type is the line itself: the
// engine then refuses the profile and names it.
func ResolverLines(resolversJSON string) string {
	var list []map[string]any
	if json.Unmarshal([]byte(resolversJSON), &list) != nil {
		return ""
	}
	var lines []string
	for _, r := range list {
		kind, host, port := firstNonEmpty(str(r["type"]), "udp"), str(r["server"]), int(num(r["server_port"]))
		if host == "" {
			lines = append(lines, kind)
			continue
		}
		address := host
		if usual := map[string]int{"udp": 53, "tcp": 53, "tls": 853, "https": 443}[kind]; port != 0 && port != usual {
			address = net.JoinHostPort(host, strconv.Itoa(port))
		} else if strings.Contains(host, ":") {
			address = "[" + host + "]"
		}
		if kind == "udp" {
			lines = append(lines, address)
		} else {
			lines = append(lines, kind+"://"+address+str(r["path"]))
		}
	}
	return strings.Join(lines, "\n")
}

func ResolversFromLines(text, oldJSON string) string {
	var old []map[string]any
	_ = json.Unmarshal([]byte(oldJSON), &old)
	out := []any{}
	for _, line := range strings.Split(strings.ReplaceAll(text, ",", "\n"), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		made, err := dnsttResolvers([]string{line})
		if err != nil {
			out = append(out, map[string]any{"type": line})
			continue
		}
		for _, r := range made {
			m, _ := r.(map[string]any)
			// A resolver that stays keeps its own settings (its TLS name, the TCP repeat).
			for _, was := range old {
				if reflect.DeepEqual(str(was["type"]), str(m["type"])) && str(was["server"]) == str(m["server"]) &&
					int(num(was["server_port"])) == int(num(m["server_port"])) && str(was["path"]) == str(m["path"]) {
					m = was
				}
			}
			out = append(out, m)
		}
	}
	b, _ := json.Marshal(out)
	return string(b)
}
