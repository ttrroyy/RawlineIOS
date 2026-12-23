package rlios

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func formLinks(t *testing.T) map[string]string {
	key := strings.Repeat("ab", 32)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	return map[string]string{
		"qwdtt":      "qwdtt://config?peer=203.0.113.7&pass=x&workers=54&hashes=" + strings.Repeat("a", 43) + "," + strings.Repeat("b", 43),
		"csqtt":      "csqtt://connect?v=2&host=vpn.example.com&peer=46000&password=pw&hashes=" + strings.Repeat("a", 43) + "&csqtt_version=2.5.0#C",
		"wdttplus":   "wdtt://connect?v=1&host=h.example&dtls=56000&wg=56001&local=9000&password=x&hashes=a,b&name=T&max_workers=27",
		"sstp":       "sstp://u:p@vpn.example.com:443#A",
		"olcrtc":     "olcrtc://vkcalls?vp8<fps=30&batch=8>@https://vk.com/call/join/xyz#" + key + "%dev$My%20room",
		"freeturn":   "freeturn://" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"peer":"203.0.113.9:56000","provider":"vk","n":64,"spc":24,"mode":"tcp","bond":true}`)),
		"slipstream": "dnst://" + b64(`{"tag":"t","transport":{"type":"slipstream","domain":"s.example.com"},"backend":{"type":"ssh","user":"u","password":"p"},"resolvers":["1.1.1.1"]}`),
		"cottendns":  "cottendns://" + b64(`{"schema":"whitedns.profile","profile":{"name":"C","resolvers":["8.8.8.8"],"cottenSettings":{"configPreset":"speed","transportMode":"tcp"},"server":{"domain":"c.example.com","encryption_key":"k","encryption_method":1}}}`),
		"soar":       "soar://" + b64(`{"schema":"whitedns.profile","profile":{"name":"S","server":{"domain":"s.example.com","public_key":"`+b64(strings.Repeat("k", 32))+`"}}}`),
	}
}

func storedForm(t *testing.T, kind, link string) (string, map[string]any) {
	t.Helper()
	p, err := ParseLink(link)
	if err != nil || p.Type != kind {
		t.Fatalf("%s: %q %v", kind, p.Type, err)
	}
	p.Link = link
	raw, _ := json.Marshal(p)
	text, err := CarrierEditable(string(raw))
	if err != nil {
		t.Fatalf("%s: %v", kind, err)
	}
	var form map[string]any
	_ = json.Unmarshal([]byte(text), &form)
	return string(raw), form
}

func saveForm(t *testing.T, stored string, form map[string]any) Profile {
	t.Helper()
	b, _ := json.Marshal(form)
	out, err := ProfileWithCarrier(stored, "", string(b))
	if err != nil {
		t.Fatal(err)
	}
	var p Profile
	_ = json.Unmarshal([]byte(out), &p)
	return p
}

// A profile opened and saved as it was stays byte for byte, its link too; and the document holds the fields
// Android's screen has.
func TestEditorFormKeepsEveryTransport(t *testing.T) {
	fields := map[string]string{
		"qwdtt":      "server server_port mode password raw_port direct_port diag_key workers turn_tcp custom_turn_ips obfs go_dns device_id",
		"csqtt":      "server server_port csqtt_version password workers turn_transport dpi_split srtp_mode obfs fingerprint client_ids custom_turn_ips device_id",
		"wdttplus":   "server server_port wg_port local_port password workers max_workers tcp_only turn_sni rt_masque device_id",
		"sstp":       "server server_port username password sni allow_insecure use_server_dns",
		"olcrtc":     "provider transport room key token channel dns device_id options.vp8-fps options.vp8-batch options.fps options.video-w options.video-codec",
		"freeturn":   "server server_port provider links wg_config tunnel_mode bond relay_transport threads streams_per_cred obf_profile obf_key obf_timing client_id dns_mode dns_servers turn_host",
		"slipstream": "domain cert resolvers authoritative congestion_control keep_alive_interval backend.type backend.user backend.password backend.pk backend.method",
		"cottendns":  "domain mkey encryption cotten.configPreset resolvers",
		"soar":       "domain pubkey resolvers soar.discovery soar.country",
	}
	for kind, link := range formLinks(t) {
		stored, form := storedForm(t, kind, link)
		for _, f := range strings.Fields(fields[kind]) {
			if _, ok := formPath(form, f); !ok {
				t.Errorf("%s: the form has no %s", kind, f)
			}
		}
		var before Profile
		_ = json.Unmarshal([]byte(stored), &before)
		after := saveForm(t, stored, form)
		if !sameSettings(before, after) || after.Link == "" {
			t.Errorf("%s: saved unchanged, came back different\n%v\n%v", kind, before.Carrier, after.Carrier)
		}
	}
}

func TestEditorFormWritesWhatTheBridgeReads(t *testing.T) {
	links := formLinks(t)
	edit := func(kind string, set map[string]any) Profile {
		stored, form := storedForm(t, kind, links[kind])
		for k, v := range set {
			setFormPath(form, k, v)
		}
		p := saveForm(t, stored, form)
		if p.Link != "" {
			t.Errorf("%s: an edited profile keeps its old link", kind)
		}
		return p
	}
	want := func(p Profile, path string, v any) {
		t.Helper()
		if got, _ := formPath(p.Carrier, path); !sameSettings(got, v) {
			t.Errorf("%s: %s is %v, want %v", p.Type, path, got, v)
		}
	}
	p := edit("qwdtt", map[string]any{"mode": "raw", "raw_port": 57003, "workers": 162})
	want(p, "peer", "203.0.113.7:57003")
	want(p, "diag_ports", "dtls=56000,raw=57003,direct=56002")
	want(p, "workers", 162)
	want(p, "raw_port", nil)

	p = edit("csqtt", map[string]any{"csqtt_version": "2.1.9", "workers": 100, "server_port": 46001})
	want(p, "protocol_variant", csqttVariants["2.1.9"])
	want(p, "peer", "vpn.example.com:46001")
	want(p, "workers", 100)
	want(p, "custom_turn_ips", nil)

	want(edit("wdttplus", map[string]any{"workers": 108, "turn_sni": ""}), "workers", 27) // the server's own limit
	want(edit("wdttplus", map[string]any{"workers": 9}), "workers", 9)

	p = edit("freeturn", map[string]any{"threads": 128, "relay_transport": "udp", "dns_servers": []any{"9.9.9.9"}})
	want(p, "core.turn.n", 128)
	want(p, "core.turn.transport", "udp")
	want(p, "core.vk.streamsPerCred", 24)
	want(p, "core.dns.servers", []any{"9.9.9.9"})
	want(p, "core.proxy.bond", true)
	want(p, "core.peer", "203.0.113.9:56000")
	want(p, "threads", nil)
	p = edit("freeturn", map[string]any{"provider": "direct", "tunnel_mode": "udp", "wg_config": "[Interface]\nPrivateKey = x"})
	want(p, "core.turn.n", 1)
	want(p, "core.tunnel.mode", "awg")
	want(p, "core.proxy.bond", nil)
	if p.Account != "" {
		t.Errorf("a direct FreeTurn asks for account %q", p.Account)
	}

	p = edit("cottendns", map[string]any{"cotten.configPreset": "survival"})
	want(p, "options.CONFIG_PRESET", "survival")
	want(p, "options.MTU_PROBE_SAMPLES", 5)
	want(p, "options.RESOLVER_TRANSPORT", "tcp") // the profile's other WhiteDNS settings stay

	p = edit("slipstream", map[string]any{"backend.type": "socks", "congestion_control": "dcubic", "resolvers": []any{"udp://8.8.8.8"}})
	want(p, "congestion_control", "dcubic")
	want(p, "backend.password", "p")
	want(p, "resolvers", []any{"8.8.8.8:53"})
	want(p, "keep_alive_interval", nil)

	p = edit("soar", map[string]any{"soar.country": "RU", "pubkey": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 32)))})
	want(p, "soar.country", "RU")
	want(p, "server_public_key", p.Carrier["pubkey"])

	p = edit("olcrtc", map[string]any{"provider": "jitsi", "transport": "seichannel", "options.batch": "32"})
	want(p, "options.batch", "32")
	want(p, "options.vp8-batch", nil)
	if !p.TCPOnly {
		t.Error("the SEI channel carries no UDP")
	}

	want(edit("sstp", map[string]any{"use_server_dns": true, "server": "b.example.com"}), "server", "b.example.com")
}

// A CottenDNS profile stored before its own settings were kept still changes its preset.
func TestCottenPresetOfAnOldProfile(t *testing.T) {
	stored, _ := storedForm(t, "cottendns", formLinks(t)["cottendns"])
	var p Profile
	_ = json.Unmarshal([]byte(stored), &p)
	delete(p.Carrier, "cotten")
	p.Link = ""
	raw, _ := json.Marshal(p)
	text, _ := CarrierEditable(string(raw))
	var form map[string]any
	_ = json.Unmarshal([]byte(text), &form)
	if v, _ := formPath(form, "cotten.configPreset"); v != "speed" {
		t.Fatalf("preset %v", v)
	}
	if same := saveForm(t, string(raw), form); !sameSettings(same.Carrier, p.Carrier) {
		t.Fatal("saved unchanged, came back different")
	}
	setFormPath(form, "cotten.configPreset", "master-storm")
	if got := saveForm(t, string(raw), form); got.Carrier["options"].(map[string]any)["LEGACY_SESSION_ID"] != true {
		t.Fatalf("%v", got.Carrier["options"])
	}
}

func TestOpenFluxFormEditsItsCarriers(t *testing.T) {
	p := Profile{Name: "F", Type: "openflux", Native: true, Carrier: map[string]any{"negotiate": true, "secret": strings.Repeat("s", 16),
		"transports": []any{map[string]any{"type": "yandex", "url": "https://a.example/1", "extra": 1}}}}
	raw, _ := json.Marshal(p)
	text, _ := CarrierEditable(string(raw))
	var form map[string]any
	_ = json.Unmarshal([]byte(text), &form)
	if form["transport_yandex"] != "https://a.example/1" || form["transport_mailru"] != "" || form["transport_direct"] != nil {
		t.Fatalf("form %v", form)
	}
	form["transport_yandex"], form["transport_mailru"] = "https://a.example/2", "https://b.example/"
	got := saveForm(t, string(raw), form)
	want := []any{map[string]any{"type": "yandex", "url": "https://a.example/2", "extra": 1}, map[string]any{"type": "mailru", "url": "https://b.example/"}}
	if !sameSettings(got.Carrier["transports"], want) || got.Carrier["transport_yandex"] != nil || got.Carrier["context"] != nil {
		t.Fatalf("%v", got.Carrier)
	}
}

func TestResolverLines(t *testing.T) {
	text := "system\n8.8.8.8\n1.1.1.1:5353\n[2001:db8::1]\ntls://dns.example\nhttps://dns.example/dns-query"
	made := ResolversFromLines(text, "")
	if back := ResolverLines(made); back != text {
		t.Fatalf("%q", back)
	}
	kept := strings.Replace(made, `"8.8.8.8"`, `"8.8.8.8","tcp_fallback":true`, 1)
	if got := ResolversFromLines("8.8.8.8\n9.9.9.9", kept); !strings.Contains(got, `"tcp_fallback":true`) || strings.Count(got, "tcp_fallback") != 1 {
		t.Fatal(got)
	}
	if bad := ResolversFromLines("ftp://x", ""); ResolverLines(bad) != "ftp://x" {
		t.Fatal(bad)
	}
}
