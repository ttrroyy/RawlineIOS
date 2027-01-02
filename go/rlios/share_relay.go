package rlios

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// isStoredRelay: storedRelay takes it. The core's own form of DNSTT and MasterDNS has other names for the same settings.
func isStoredRelay(obj map[string]any) bool {
	switch str(obj["type"]) {
	case "mrtt", "qwdtt", "wdttplus", "csqtt", "freeturn", "aivpn", "sstp", "openflux", "openfluxkey", "cottendns", "soar", "slipstream", "vaydns":
		return true
	case "dnstt", "masterdns":
		return obj["pubkey"] != nil || obj["mkey"] != nil || obj["backend"] != nil
	}
	return false
}

// storedRelay reads a transport of our own as Rawline and RawlineMobile store and share it (ExportToJson in
// rawline://add/ or in a file): it goes through the transport's usual link, then takes what a link has no place for.
// ok is false for a type that is not one of them.
func storedRelay(obj map[string]any) (p Profile, ok bool, err error) {
	if !isStoredRelay(obj) {
		return Profile{}, false, nil
	}
	switch str(obj["type"]) {
	case "mrtt":
		p, err = mrttFromStored(obj)
	case "qwdtt":
		p, err = qwdttFromStored(obj)
	case "wdttplus":
		// An old wdtt:// server names the client that runs it.
		engine := firstNonEmpty(str(obj["engine"]), relayString("wdttplus", "engine", ""))
		if obj["legacy"] == true && engine != "wdttplus" {
			if p, err = qwdttFromStored(obj); err == nil {
				var plus Profile
				if plus, err = wdttPlusFromStored(obj); err == nil {
					p.Carrier[wdttEngine], p.Carrier[wdttPlusForm] = engine, wdttPlusLink(plus)
				}
			}
		} else {
			p, err = wdttPlusFromStored(obj)
		}
	case "csqtt":
		p, err = csqttFromStored(obj)
	case "freeturn":
		p, err = freeturnFromStored(obj)
	case "aivpn":
		p, err = aivpnProfile(obj, storedName(obj))
	case "sstp":
		p, err = sstpFromStored(obj)
	case "openflux":
		p, err = openFluxProfile(copyMap(obj), storedName(obj))
	case "openfluxkey":
		in := copyMap(obj)
		in["name"] = storedName(obj)
		p, err = openFluxKeyProfile(in)
	case "cottendns", "soar":
		p, err = whiteDNSFromStored(obj)
	default: // the dnst:// ones
		p, err = dnstFromStored(obj)
	}
	if err != nil {
		return Profile{}, true, err
	}
	// The choice between VK Teams, the VK account and the MAX one, where the transport has one.
	if teams, given := obj["prefer_teams"].(bool); p.Type != "mrtt" && turnKinds[p.Type] {
		if max, _ := obj["prefer_max"].(bool); max || str(obj["prefer_teams"]) == "max" {
			p.Account, p.AccountAssumed = "max", false
		} else if given && teams {
			p.Account, p.AccountAssumed = "teams", false
		} else if given && p.Account != "" {
			p.Account, p.AccountAssumed = "vk", false
		}
	}
	p.Supported = p.Carrier == nil || carrierLinked(p.Type)
	p.Link = addLink(obj) // the whole of it: a usual link would lose a part
	return p, true, nil
}

func storedName(obj map[string]any) string {
	return firstNonEmpty(strings.TrimSpace(str(obj["tag"])), strings.TrimSpace(str(obj["name"])))
}

func storedInt(v any, builtin int) int {
	if s, ok := v.(string); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			return n
		}
		return builtin
	}
	if v == nil {
		return builtin
	}
	return int(num(v))
}

func storedPeer(obj map[string]any, port int) string {
	return net.JoinHostPort(strings.Trim(strings.TrimSpace(str(obj["server"])), "[]"), strconv.Itoa(storedInt(obj["server_port"], port)))
}

// storedHashes: a list, or one text with commas.
func storedHashes(obj map[string]any) string {
	if lines, ok := textLines(obj["hashes"]); ok {
		return strings.Join(lines, ",")
	}
	return str(obj["hashes"])
}

func storedChoice(cfg map[string]any, key string, v any, allowed ...string) {
	if s := str(v); slices.Contains(allowed, s) {
		cfg[key] = s
	}
}

func mrttFromStored(obj map[string]any) (Profile, error) {
	provider := str(obj["provider"])
	if provider == "" && str(obj["transport"]) == "max" {
		provider = "max"
	}
	if provider != "" && provider != "vk" && provider != "max" && provider != "teams" {
		return Profile{}, fmt.Errorf("MRTT: unknown service %q", provider)
	}
	access, binding := jsonObj(str(obj["server_access"])), jsonObj(str(obj["binding"]))
	useServer, given := obj["use_server"].(bool)
	chosen := given // said by the server itself, not guessed from its access
	if !given {
		from := binding
		if from == nil {
			from = access
		}
		if useServer, given = from["server_selected"].(bool); !given {
			useServer = true
		}
	}
	useServer = useServer && provider != "teams"
	host, port, _ := net.SplitHostPort(storedPeer(obj, 46000))
	q := url.Values{"v": {"2"}, "name": {storedName(obj)}, "host": {host}, "peer": {port}, "password": {str(obj["password"])}}
	if n := storedInt(obj["workers"], 0); n > 0 {
		q.Set("workers", strconv.Itoa(n))
	}
	if dk := str(obj["diag_key"]); dk != "" {
		q.Set("dk", dk)
	}
	if useServer && binding != nil {
		if binding["bindings"] != nil {
			for _, g := range mrttGrants(binding) {
				if provider != "" && str(g["provider"]) == provider {
					binding["selected"] = provider
				}
			}
		}
		binding["server_selected"] = true
		text, _ := json.Marshal(binding)
		q.Set("v", "3")
		q.Set("binding", string(text))
	} else {
		if access == nil {
			access = map[string]any{}
		}
		if provider != "" {
			access["prov"] = provider
		}
		if _, has := access["server_selected"]; has || chosen || !useServer {
			access["server_selected"] = useServer
		}
		text, _ := json.Marshal(access)
		q.Set("sa", string(text))
	}
	p, err := parseMrtt("mrtt://" + mrttSeal("connect?"+q.Encode()))
	if err != nil {
		return p, err
	}
	storedChoice(p.Carrier, "turn_transport", obj["turn_transport"], "udp", "tcp")
	storedChoice(p.Carrier, "native_srtp", obj["srtp_mode"], "auto", "wrap", "dtls")
	if ips := strings.TrimSpace(str(obj["custom_turn_ips"])); ips != "" {
		p.Carrier["custom_turn_ips"] = ips
	}
	if id := str(obj["device_id"]); id != "" {
		p.Carrier["device_id"] = id
	}
	return p, nil
}

// qwdttFromStored also reads an old wdtt:// server that qWDTT runs.
func qwdttFromStored(obj map[string]any) (Profile, error) {
	peer := str(obj["peer"])
	if peer == "" {
		peer = storedPeer(obj, 56000)
	}
	q := url.Values{"peer": {peer}, "hashes": {storedHashes(obj)}, "name": {storedName(obj)}}
	q.Set("pass", firstNonEmpty(str(obj["password"]), str(obj["pass"])))
	for _, k := range []string{"mode", "obfs", "go_dns", "device_id", "vk_anon_path", "captcha_mode", "hash_source", "diag_key", "custom_turn_ips", "turn_transport"} {
		if v := str(obj[k]); v != "" {
			q.Set(k, v)
		}
	}
	for _, k := range []string{"raw_port", "direct_port", "workers"} {
		if n := storedInt(obj[k], 0); n > 0 {
			q.Set(k, strconv.Itoa(n))
		}
	}
	if on, ok := obj["turn_tcp"].(bool); ok {
		q.Set("turn_tcp", map[bool]string{true: "1", false: "0"}[on])
	} else if str(obj["type"]) == "wdttplus" {
		q.Set("turn_tcp", "0") // as a wdtt:// link
	}
	return parseQwdtt("qwdtt://config?" + q.Encode())
}

func csqttFromStored(obj map[string]any) (Profile, error) {
	host, port, _ := net.SplitHostPort(storedPeer(obj, 46000))
	q := url.Values{"v": {"2"}, "host": {host}, "peer": {port}, "password": {str(obj["password"])}, "name": {storedName(obj)}}
	auto := str(obj["hash_source"]) == "auto_js" || obj["hash_source"] == nil && str(obj["vk_anon_path"]) == "auto_js"
	if token := str(obj["vk_access_token"]); auto && token != "" {
		q.Set("token", token)
	} else if !auto {
		q.Set("hashes", strings.ReplaceAll(storedHashes(obj), ",", " "))
	}
	for _, k := range []string{"csqtt_version", "device_id"} {
		if v := str(obj[k]); v != "" {
			q.Set(k, v)
		}
	}
	p, err := parseCsqtt("csqtt://connect?" + q.Encode())
	if err != nil {
		return p, err
	}
	transport := strings.NewReplacer("tcp/tls", "tcp_tls", "tcp-tls", "tcp_tls").Replace(str(obj["turn_transport"]))
	if transport == "" && obj["turn_tcp"] == true {
		transport = "tcp_tls"
	}
	storedChoice(p.Carrier, "turn_transport", transport, "udp", "tcp", "tcp_tls")
	storedChoice(p.Carrier, "srtp_mode", map[string]string{"wrap-srtp": "wrap", "wrap_srtp": "wrap", "legacy": "wrap", "dtls-srtp": "dtls",
		"dtls_srtp": "dtls", "auto": "auto", "wrap": "wrap", "dtls": "dtls"}[str(obj["srtp_mode"])], "auto", "wrap", "dtls")
	storedChoice(p.Carrier, "obfs", obj["obfs"], "audio", "video", "unified")
	storedChoice(p.Carrier, "captcha_mode", obj["captcha_mode"], "auto", "wv", "rjs")
	storedChoice(p.Carrier, "dpi_split", obj["dpi_split"], "off", "light", "medium", "heavy")
	if !auto {
		storedChoice(p.Carrier, "vk_anon_path", obj["vk_anon_path"], "vkcalls", "legacy")
	}
	for _, k := range []string{"fingerprint", "client_ids", "custom_turn_ips"} {
		if v := strings.TrimSpace(str(obj[k])); v != "" {
			p.Carrier[k] = v
		}
	}
	if n := storedInt(obj["workers"], 0); n > 0 {
		p.Carrier["workers"] = min(max(n, 5), 100)
	}
	return p, nil
}

func freeturnFromStored(obj map[string]any) (Profile, error) {
	link := map[string]any{"v": 1, "peer": storedPeer(obj, 56000), "name": storedName(obj)}
	for param, key := range map[string]string{"provider": "provider", "transport": "relay_transport", "mode": "tunnel_mode", "bond": "bond",
		"obf": "obf_profile", "key": "obf_key", "timing": "obf_timing", "n": "threads", "spc": "streams_per_cred", "cid": "client_id",
		"dns": "dns_mode", "dnss": "dns_servers", "vk": "links", "wg": "wg_config", "kcp": "kcp"} {
		if v := obj[key]; v != nil {
			link[param] = v
		}
	}
	text, err := json.Marshal(link)
	if err != nil {
		return Profile{}, err
	}
	p, err := parseFreeturn("freeturn://" + base64.RawURLEncoding.EncodeToString(text))
	if err != nil {
		return p, err
	}
	if host := strings.TrimSpace(str(obj["turn_host"])); host != "" {
		p.Carrier["core"].(map[string]any)["turn"].(map[string]any)["host"] = host
	}
	return p, nil
}

func sstpFromStored(obj map[string]any) (Profile, error) {
	q := url.Values{}
	if sni := strings.TrimSpace(str(obj["sni"])); sni != "" {
		q.Set("sni", sni)
	}
	for param, key := range map[string]string{"insecure": "allow_insecure", "use_server_dns": "use_server_dns"} {
		if obj[key] == true {
			q.Set(param, "1")
		}
	}
	u := url.URL{Scheme: "sstp", User: url.UserPassword(strings.TrimSpace(str(obj["username"])), str(obj["password"])),
		Host: storedPeer(obj, 443), RawQuery: q.Encode(), Fragment: storedName(obj)}
	return parseSstp(u.String())
}

func storedDomains(obj map[string]any) []string {
	var domains []string
	for _, d := range strings.FieldsFunc(str(obj["domain"]), func(r rune) bool { return strings.ContainsRune(", \t\r\n", r) }) {
		if d = strings.TrimRight(d, "."); d != "" {
			domains = append(domains, d)
		}
	}
	return domains
}

// dnstFromStored: DNSTT, VayDNS, SlipStream and MasterDNS keep the fields of the dnst:// format.
func dnstFromStored(obj map[string]any) (Profile, error) {
	transport, domains := copyMap(obj), storedDomains(obj)
	for _, k := range []string{"backend", "resolvers", "name", "tag"} {
		delete(transport, k)
	}
	if len(domains) > 0 {
		transport["domain"] = domains[0]
	}
	backend, _ := obj["backend"].(map[string]any)
	if backend == nil || str(obj["type"]) == "masterdns" {
		backend = map[string]any{"type": "socks"}
	}
	link := map[string]any{"tag": storedName(obj), "transport": transport, "backend": backend}
	if obj["resolvers"] != nil {
		link["resolvers"] = obj["resolvers"]
	}
	text, err := json.Marshal(link)
	if err != nil {
		return Profile{}, err
	}
	p, err := ParseLink("dnst://" + base64.RawURLEncoding.EncodeToString(text))
	if err == nil && p.Type == "masterdns" && len(domains) > 1 {
		p.Outbound["domain"] = domains
	}
	return p, err
}

func whiteDNSFromStored(obj map[string]any) (Profile, error) {
	kind, domains := str(obj["type"]), storedDomains(obj)
	server, profile := map[string]any{"domains": domains}, map[string]any{"name": storedName(obj)}
	if kind == "soar" {
		server["public_key"] = obj["pubkey"]
		if m, ok := obj["soar"].(map[string]any); ok {
			profile["soarSettings"] = m
		}
	} else {
		server["encryption_key"], server["encryption_method"] = obj["mkey"], obj["encryption"]
		if m, ok := obj["cotten"].(map[string]any); ok {
			profile["cottenSettings"] = m
		}
	}
	if obj["resolvers"] != nil {
		profile["resolvers"] = obj["resolvers"]
	}
	profile["server"] = server
	text, err := json.Marshal(map[string]any{"schema": "whitedns.profile", "version": 1, "import_type": kind, "profile": profile})
	if err != nil {
		return Profile{}, err
	}
	p, err := parseWhiteDNS(kind+"://"+base64.RawURLEncoding.EncodeToString(text), kind)
	if err != nil {
		return p, err
	}
	// The engine's own keys, set by hand over what the preset gives.
	if own, _ := obj["options"].(map[string]any); kind == "cottendns" && len(own) > 0 {
		options, _ := p.Carrier["options"].(map[string]any)
		for k, v := range own {
			options[k] = v
		}
	}
	return p, nil
}
