package rlios

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestAddLink(t *testing.T) {
	// All a masque:// link has no place for.
	text := `{"type":"masque-client","tag":"Свой MASQUE","server":"m.example.com","server_port":8443,"address":["10.0.0.2/32"],"mtu":1400,` +
		`"protocol":"cf-connect-ip","path":"/ip","headers":{"X-A":"b"},"version":3,"disable_version_fallback":true,"http2_connect_mode":"auto",` +
		`"capsule_include_context_id":false,"tls":{"enabled":true,"server_name":"front.example.com"}}`
	for _, link := range []string{
		"rawline://add/" + base64.RawURLEncoding.EncodeToString([]byte(text)),
		"RAWLINE://ADD/" + base64.StdEncoding.EncodeToString([]byte(text)),
		"throne://add/" + base64.RawURLEncoding.EncodeToString([]byte(text)),
	} {
		list, err := ParseText(link)
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: %v %v", link[:14], list, err)
		}
		p := list[0]
		var want map[string]any
		_ = json.Unmarshal([]byte(text), &want)
		delete(want, "tag")
		if p.Type != "masque-client" || p.Name != "Свой MASQUE" || !p.Endpoint || !p.Supported || !reflect.DeepEqual(p.Outbound, want) {
			t.Fatalf("%+v", p)
		}
		// Changed here: the link it came by is gone, the new one holds everything.
		p.Link = ""
		again, _ := json.Marshal(p)
		shared, err := ParseText(ShareLink(string(again)))
		if err != nil || !reflect.DeepEqual(shared[0].Outbound, p.Outbound) || shared[0].Name != p.Name {
			t.Fatalf("%v %v", shared, err)
		}
	}
	for _, bad := range []string{"rawline://add/%%%", "rawline://add/" + base64.RawURLEncoding.EncodeToString([]byte("[]"))} {
		if list, err := ParseText(bad); err == nil {
			t.Errorf("%s: %v", bad, list)
		}
	}
	list, err := ParseText("trojan://a@h.example:443#one\nrawline://add/" + base64.RawURLEncoding.EncodeToString([]byte(text)))
	if err != nil || len(list) != 2 {
		t.Fatalf("in a list: %v %v", list, err)
	}
}

func TestOwnProfileJSON(t *testing.T) {
	for _, link := range []string{"trojan://a@h.example:443#one", "vless://b831381d-6324-4d53-ad4f-8cda48b30811@h.example:443?type=xhttp&security=tls&path=%2Fa#x"} {
		p := mustParse(t, link)
		p.Link, p.Supported = "", true
		text, _ := json.Marshal(p)
		list, err := ParseText(string(text))
		if err != nil || len(list) != 1 || !reflect.DeepEqual(list[0].Outbound, roundTrip(p.Outbound)) || !reflect.DeepEqual(list[0].Xray, roundTrip(p.Xray)) || list[0].Name != p.Name {
			t.Errorf("%s: %+v %v", link, list, err)
		}
		if shared, err := ParseText(ShareLink(string(text))); err != nil || shared[0].Name != p.Name || !shared[0].Supported {
			t.Errorf("shared: %+v %v", shared, err)
		}
	}
	if got := ShareLink(`{"name":"g","type":"chain","members":[{"type":"ssh"},{"type":"ssh"}]}`); got != "" {
		t.Error(got)
	}
	if got := ShareLink(`{"name":"g","type":"trojan","link":"trojan://x","outbound":{"type":"trojan"}}`); got != "trojan://x" {
		t.Error(got)
	}
}

func roundTrip(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	text, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(text, &out)
	return out
}

func TestMasqueServerVersion(t *testing.T) {
	base := "masque://m.example.com:443?type=masque&security=tls&fp=chrome&headers=" + `%7B%22Authorization%22%3A%22Basic%20dTpw%22%7D`
	for query, want := range map[string][2]any{
		"&alpn=h3": {nil, nil},
		"&alpn=h2": {2, true},
		"&alpn=h3&http_version=3&disable_version_fallback=true":  {3, true},
		"&alpn=h3&http_version=3&disable_version_fallback=false": {3, nil},
		"&alpn=h2&http_version=2&disable_version_fallback=0":     {2, nil},
		"&alpn=h2&http_version=0&disable_version_fallback=0":     {nil, nil},
	} {
		p := mustParse(t, base+query)
		if p.Type != "masque-client" || p.Outbound["version"] != want[0] || p.Outbound["disable_version_fallback"] != want[1] {
			t.Errorf("%s: %v", query, p.Outbound)
		}
		if hasUTLS := get(p.Outbound, "tls", "utls") != nil; hasUTLS != (want[0] == 2) {
			t.Errorf("%s: fingerprint %v", query, hasUTLS)
		}
	}
	for _, bad := range []string{"&http_version=9", "&http_version=", "&disable_version_fallback=x", "&http_version=2&http_version=3"} {
		if _, err := ParseLink(base + bad); err == nil || strings.Contains(err.Error(), "private key") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func addText(text string) string {
	return "rawline://add/" + base64.RawURLEncoding.EncodeToString([]byte(text))
}

func TestAddLinkOfStoredProfile(t *testing.T) {
	one := func(text string) map[string]any {
		t.Helper()
		list, err := ParseText(addText(text))
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: %v %v", text, list, err)
		}
		if list[0].Xray != nil {
			return list[0].Xray
		}
		return list[0].Outbound
	}
	for _, c := range []struct{ in, want string }{
		{`{"type":"openvpn","tag":"a","servers":[{"server":"h","server_port":1194}],"cipher":"aes-256-gcm","otp_profile_id":1,"only_advertised_routes":false,"tunnel_dns":"strict"}`,
			`{"type":"openvpn-client","servers":[{"server":"h","server_port":1194}],"cipher":"AES-256-GCM"}`},
		{`{"type":"wireguard","worker_count":3,"dns":["10.0.0.1"],"peers":[{"address":"h"}]}`,
			`{"type":"wireguard","workers":3,"dns":["10.0.0.1"],"peers":[{"address":"h","allowed_ips":["0.0.0.0/0","::/0"]}]}`},
		{`{"type":"socks","server":"h","server_port":1,"uot":true}`, `{"type":"socks","server":"h","server_port":1,"udp_over_tcp":true}`},
		{`{"type":"socks","server":"h","server_port":1,"phobos_key":"k","phobos_masking":"NONE","version":"5"}`, `{"type":"phobos","server":"h","server_port":1,"key":"k"}`},
		{`{"type":"openconnect","server":"h","server_port":8443,"server_path":"g"}`, `{"type":"openconnect","server":"h:8443/g"}`},
		{`{"type":"openconnect","server":"2001:db8::1","server_port":443}`, `{"type":"openconnect","server":"[2001:db8::1]"}`},
		{`{"type":"openconnect","server":"https://h/g"}`, `{"type":"openconnect","server":"https://h/g"}`},
		{`{"type":"dnstt","resolvers":[{"type":"system"}]}`, `{"type":"dnstt","resolvers":[{"type":"system"}]}`}, // the core's own
		{`{"type":"naive","server":"h","server_port":1,"tls":{"enabled":true,"fragment":true}}`, `{"type":"naive","server":"h","server_port":1,"tls":{"enabled":true}}`},
		{`{"protocol":"vless","streamSettings":{"network":"raw","sockopt":{"interface":"eth0"}}}`, `{"protocol":"vless","streamSettings":{"network":"raw"}}`},
	} {
		var want map[string]any
		_ = json.Unmarshal([]byte(c.want), &want)
		if got := roundTrip(one(c.in)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n%v\nwant %v", c.in, got, want)
		}
	}
	if _, err := ParseText(addText(`{"type":"mrtt","tag":"a","server":"h"}`)); err == nil || !strings.Contains(err.Error(), "bad host, port or password") {
		t.Error(err)
	}
	// A Phobos SOCKS server goes out as Rawline stores it, and comes back.
	own := `{"name":"n","type":"phobos","supported":true,"outbound":{"type":"phobos","server":"h","server_port":1,"key":"k","masking":"stun","media_ssrc":7}}`
	link := ShareLink(own)
	sent, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "rawline://add/"))
	if s := string(sent); !strings.Contains(s, `"type":"socks"`) || !strings.Contains(s, `"phobos_masking":"STUN"`) || !strings.Contains(s, `"phobos_key":"k"`) {
		t.Error(s)
	}
	if list, err := ParseText(link); err != nil || list[0].Type != "phobos" || list[0].Outbound["masking"] != "stun" || list[0].Outbound["key"] != "k" {
		t.Error(list, err)
	}
}

func TestShareGoesOutInStoredNames(t *testing.T) {
	for in, want := range map[string]string{
		`{"name":"n","type":"openvpn","outbound":{"type":"openvpn-client","servers":[{"server":"h","server_port":1}]}}`: `"type":"openvpn"`,
		`{"name":"n","type":"wireguard","outbound":{"type":"wireguard","workers":3}}`:                                   `"worker_count":3`,
	} {
		link := ShareLink(in)
		sent, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "rawline://add/"))
		if !strings.Contains(string(sent), want) || strings.Contains(string(sent), `"workers"`) {
			t.Errorf("%s", sent)
		}
		var was Profile
		_ = json.Unmarshal([]byte(in), &was)
		if list, err := ParseText(link); err != nil || !reflect.DeepEqual(roundTrip(list[0].Outbound), was.Outbound) {
			t.Errorf("%v %v", list, err)
		}
	}
}

func TestShareWDTTPlus(t *testing.T) {
	list, err := ParseText(addText(`{"type":"wdttplus","tag":"a","server":"203.0.113.7","server_port":56000,"wg_port":56001,"local_port":9000,` +
		`"password":"p:w","hashes":["abc","def"],"workers":27,"max_workers":54,"device_id":"theirs","tcp_only":true,"turn_sni":"b.example",` +
		`"rt_masque":true,"rt_masque_server_bootstrap":true,"fingerprint":"chrome","client_ids":"1","vkcalls_preflight":false,"captcha_mode":"auto"}`))
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	p := list[0]
	for k, want := range map[string]any{"tcp_only": true, "turn_sni": "b.example", "rt_masque": true, "rt_masque_server_bootstrap": true,
		"fingerprint": "chrome", "vkcalls_preflight": false, "workers": 27, "max_workers": 54, "peer": "203.0.113.7:56000", "password": "p:w"} {
		if p.Carrier[k] != want {
			t.Errorf("%s = %v", k, p.Carrier[k])
		}
	}
	if p.Name != "a" || p.Carrier["device_id"] == "theirs" || p.Carrier["device_id"] == "" {
		t.Errorf("%+v", p)
	}
	// Changed here.
	own, _ := json.Marshal(p)
	form, err := CarrierEditable(string(own))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	_ = json.Unmarshal([]byte(form), &fields)
	fields["password"] = "x"
	text, _ := json.Marshal(fields)
	edited, err := ProfileWithCarrier(string(own), "b", string(text))
	if err != nil {
		t.Fatal(err)
	}
	link := ShareLink(edited)
	if !strings.HasPrefix(link, "wdtt://connect?v=1&") || strings.Contains(link, "device_id") || !strings.Contains(link, "&vkcalls_preflight=0") {
		t.Error(link)
	}
	again, err := ParseText(link)
	if err != nil || again[0].Name != "b" || again[0].Carrier["peer"] != "203.0.113.7:56000" || again[0].Carrier["tcp_only"] != true || again[0].Carrier["password"] != "x" || again[0].Carrier["workers"] != 27 {
		t.Errorf("%+v %v", again, err)
	}
	if _, err := ParseText(addText(`{"type":"wdttplus","legacy":true,"server":"h"}`)); err == nil {
		t.Error("legacy")
	}
}

func TestShareAfterRename(t *testing.T) {
	p := mustParse(t, "qwdtt://config?peer=203.0.113.7:56000&pass=pw&hashes=abc&mode=wg&workers=27#old")
	p.Name = "Новое имя"
	text, _ := json.Marshal(p)
	again, err := ParseLink(ShareLink(string(text)))
	if err != nil || again.Name != p.Name || again.Carrier["peer"] != p.Carrier["peer"] {
		t.Errorf("%s: %+v %v", ShareLink(string(text)), again, err)
	}
	if p.Name = "old"; true {
		text, _ = json.Marshal(p)
		if ShareLink(string(text)) != p.Link {
			t.Error("an unchanged profile's link changed")
		}
	}
}

func TestWDTTPlusLinkParams(t *testing.T) {
	base := "wdtt://connect?v=1&host=203.0.113.7&dtls=56000&wg=56001&local=9000&password=p%2Bw&hashes=abc&name=a%20b"
	p := mustParse(t, base+"&max_workers=54&workers=27&turn_sni=&fingerprint=ios&client_ids=1,2&tcp_only=1&rt_masque=1&rt_masque_server_bootstrap=1&vkcalls_preflight=0&unknown=1")
	want := map[string]any{"workers": 27, "max_workers": 54, "turn_sni": "", "fingerprint": "ios", "client_ids": "1,2", "tcp_only": true,
		"rt_masque": true, "rt_masque_server_bootstrap": true, "vkcalls_preflight": false, "password": "p+w"}
	for round := 0; round < 2; round++ {
		for k, v := range want {
			if p.Carrier[k] != v {
				t.Errorf("round %d: %s = %v, want %v", round, k, p.Carrier[k], v)
			}
		}
		if p.Name != "a b" {
			t.Error(p.Name)
		}
		p.Link = ""
		text, _ := json.Marshal(p)
		p = mustParse(t, ShareLink(string(text)))
	}
	// Every setting goes by name, whatever it is, and an untouched import says what it runs with.
	p = mustParse(t, base)
	full := base + "&workers=18&turn_sni=ya.ru&fingerprint=firefox&client_ids=6287487%2C8202606&tcp_only=0&rt_masque=0&rt_masque_server_bootstrap=0&vkcalls_preflight=1"
	for _, link := range []string{"", p.Link} {
		p.Link = link
		text, _ := json.Marshal(p)
		if got := ShareLink(string(text)); got != full {
			t.Errorf("%s\nwant %s", got, full)
		}
	}
	for _, bad := range []string{"&fingerprint=x", "&client_ids=a", "&turn_sni=a%20b", "&turn_sni=localhost", "&turn_sni=192.0.2.1", "&turn_sni=-a.example",
		"&workers=x", "&tcp_only=yes", "&rt_masque=", "&vkcalls_preflight=2"} {
		if _, err := ParseLink(base + bad); err == nil {
			t.Error(bad)
		}
	}
	for params, want := range map[string]int{"&workers=17": 18, "&workers=13": 9, "&workers=14": 18, "&workers=1": 9, "&workers=500": 108,
		"&max_workers=27&workers=90": 27, "&max_workers=27": 27} {
		if got := mustParse(t, base+params).Carrier["workers"]; got != want {
			t.Errorf("%s: %v", params, got)
		}
	}
	p = mustParse(t, base+"&fingerprint=&client_ids=&tcp_only=TRUE&vkcalls_preflight=False&turn_sni=A.Example")
	if c := p.Carrier; c["fingerprint"] != "firefox" || c["client_ids"] != "6287487,8202606" || c["tcp_only"] != true || c["vkcalls_preflight"] != false || c["turn_sni"] != "a.example" {
		t.Errorf("%v", c)
	}
}

// The importer's own default modes must not replace the sender's settings.
func TestSharedRelayIgnoresOwnDefaults(t *testing.T) {
	hash := strings.Repeat("a", 43)
	plus := mustParse(t, "wdtt://connect?v=1&host=203.0.113.7&dtls=56000&wg=56001&local=9000&password=p&hashes=abc&name=n")
	links := []string{"csqtt://connect?v=2&host=vpn.example.com&peer=46000&password=p%2Bw&hashes=" + hash + "#n",
		"csqtt://" + encryptCsqtt("connect?v=2&host=vpn.example.com&peer=46000&password=p%2Bw&hashes="+hash+"&name=n"),
		"csqtt://p%2Bw@vpn.example.com:46000#n"}
	var cs []Profile
	for _, link := range links {
		p := mustParse(t, link)
		if err := chooseVersion(&p, "2.5.0"); err != nil {
			t.Fatal(err)
		}
		cs = append(cs, p)
	}
	share := func(p Profile) string {
		text, _ := json.Marshal(p)
		return ShareLink(string(text))
	}
	out := share(plus)
	var shared []string
	for i := range cs {
		cs[i].Link = links[i]
		shared = append(shared, share(cs[i]))
	}
	if got := csqttVersionedLink(Profile{Link: links[0] + "", Carrier: map[string]any{}}); got != links[0] {
		t.Error(got)
	}
	_ = SetRelayImportDefaults(`{"wdttplus":{"workers":36,"tcp_only":true,"fingerprint":"chrome","rt_masque":true,"vkcalls_preflight":false},"csqtt":{"csqtt_version":"2.6.0"}}`)
	defer func() { _ = SetRelayImportDefaults("{}") }()
	if mustParse(t, links[0]).Carrier["csqtt_version"] != "2.6.0" {
		t.Fatal("the defaults are not in force")
	}
	c := mustParse(t, out).Carrier
	if c["workers"] != 18 || c["tcp_only"] != false || c["fingerprint"] != "firefox" || c["rt_masque"] != false || c["vkcalls_preflight"] != true {
		t.Errorf("%s: %v", out, c)
	}
	for i, link := range shared {
		p := mustParse(t, link)
		if p.Carrier["csqtt_version"] != "2.5.0" || p.Carrier["password"] != "p+w" || p.Name != "n" || p.Carrier["peer"] != "vpn.example.com:46000" {
			t.Errorf("%s from %s: %+v", link, links[i], p)
		}
	}
}

// Every form of link takes the new name and keeps the rest.
func TestShareAfterRenameEverywhere(t *testing.T) {
	hash := strings.Repeat("a", 43)
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	links := []string{
		"qwdtt://config?peer=203.0.113.7:56000&pass=pw&hashes=abc&name=old&mode=wg#old",
		"csqtt://connect?v=2&host=vpn.example.com&peer=46000&password=pw&hashes=" + hash + "&name=old",
		"csqtt://" + encryptCsqtt("connect?v=2&host=vpn.example.com&peer=46000&password=pw&name=old&hashes="+hash),
		"mrtt://" + mrttSeal("connect?v=2&host=203.0.113.5&peer=56000&password=pw1&name=old"),
		"vmess://" + b64(`{"v":"2","ps":"old","add":"a.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"tcp"}`),
		"dnst://" + b64(`{"tag":"old","transport":{"type":"masterdns","domain":"s.example.com","mkey":"k","encryption":1},"backend":{"type":"socks"},"resolvers":["1.1.1.1"]}`),
		"ssr://" + b64("192.0.2.1:443:origin:aes-256-cfb:plain:"+b64("pw")+"/?remarks="+b64("old")),
		"trojan://p@a.example:443?sni=a.example#old",
	}
	for _, link := range formLinks(t) {
		links = append(links, link)
	}
	for _, link := range links {
		p := mustParse(t, link)
		was := p
		p.Link, p.Name = link, "Новое & имя+1"
		text, _ := json.Marshal(p)
		again, err := ParseText(ShareLink(string(text)))
		if err != nil || len(again) != 1 || again[0].Name != p.Name || !sameServer(again[0], was) {
			t.Errorf("%s %s: %+v %v", p.Type, ShareLink(string(text)), again, err)
		}
	}
}

func TestDnstLinkKeepsResolvers(t *testing.T) {
	for _, kind := range []string{"masterdns", "dnstt", "vaydns"} {
		p := mustParse(t, "dnst://"+base64.RawURLEncoding.EncodeToString([]byte(`{"tag":"n","transport":{"type":"`+kind+`","domain":"t.example.com","pubkey":"`+
			strings.Repeat("ab", 32)+`","mkey":"k","encryption":1},"backend":{"type":"socks"},"resolvers":["1.1.1.1","9.9.9.9:5353"]}`)))
		list, _ := roundTrip(p.Outbound)["resolvers"].([]any)
		if p.Name != "n" || len(list) != 2 || !strings.Contains(jsonText(list[1]), "9.9.9.9") || !strings.Contains(jsonText(list[1]), "5353") {
			t.Errorf("%s: %v", kind, p.Outbound)
		}
	}
}

func jsonText(v any) string {
	text, _ := json.Marshal(v)
	return string(text)
}

func TestInsecureOfHTTPSProxy(t *testing.T) {
	for value, want := range map[string]bool{"true": true, "false": false, "1": true, "0": false} {
		p := mustParse(t, "https://u:p@203.0.113.7:443?allowInsecure="+value+"#n")
		if got, _ := get(p.Outbound, "tls", "insecure").(bool); got != want {
			t.Errorf("%s: %v", value, p.Outbound)
		}
		p.Link = "" // edited: what is shared says it either way
		text, _ := json.Marshal(p)
		sent, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(ShareLink(string(text)), "rawline://add/"))
		if !strings.Contains(string(sent), map[bool]string{true: `"insecure":true`, false: `"insecure":false`}[want]) {
			t.Errorf("%s", sent)
		}
	}
}

func TestShareWithoutOwnDevice(t *testing.T) {
	own := newDeployServer("qwdtt")
	own["host"], own["password"], own["name"] = "203.0.113.7", "pw", "мой + сервер"
	id := own["deviceId"]
	share := func(link, name, ids string) (string, Profile) {
		p := mustParse(t, link)
		if p.Link = link; name != "" {
			p.Name = name
		}
		text, _ := json.Marshal(p)
		out := ShareLinkWithout(string(text), ids)
		return out, mustParse(t, out)
	}
	deployed := deployLink(own)
	if mustParse(t, deployed).Carrier["device_id"] != id || id == "" {
		t.Fatal("the installed server's profile runs under its id")
	}
	for _, name := range []string{"", "новое имя"} {
		link, p := share(deployed, name, "")
		if strings.Contains(link, id) || strings.Contains(link, "device") || p.Carrier["device_id"] == id || p.Carrier["password"] != "pw" || p.Name != firstNonEmpty(name, own["name"]) {
			t.Errorf("%s %+v", link, p)
		}
	}
	// Installed by an earlier version: the link has no mark, the saved server names the id.
	older := strings.Replace(deployed, "&"+ownDeviceMark+"=1", "", 1)
	if older == deployed {
		t.Fatal(deployed)
	}
	if link, _ := share(older, "", "x,"+id); strings.Contains(link, id) {
		t.Error(link)
	}
	// Somebody else's stays, whatever servers are saved here.
	const theirs = "qwdtt://config?peer=203.0.113.7:56000&pass=pw&hashes=&device_id=their-device&name=n"
	if link, p := share(theirs, "", id); link != theirs || p.Carrier["device_id"] != "their-device" {
		t.Error(link)
	}
	if link, _ := share(theirs, "", ""); link != theirs {
		t.Error(link)
	}
}

func TestDeployedCSQTTNamesItsVersion(t *testing.T) {
	_ = SetRelayImportDefaults(`{"csqtt":{"csqtt_version":"2.6.0"}}`)
	defer func() { _ = SetRelayImportDefaults("{}") }()
	s := newDeployServer("csqtt")
	s["host"], s["password"] = "203.0.113.7", "pw"
	if p := mustParse(t, deployLink(s)); p.Carrier["csqtt_version"] != "2.5.0" || p.Carrier["protocol_variant"] != "legacy" {
		t.Errorf("%+v", p)
	}
}

// Whoever imports a CSQTT link with another version as their default gets the sender's, whatever form it came in.
func TestSharedCsqttNamesItsVersion(t *testing.T) {
	defer func() { _ = SetRelayImportDefaults("{}") }()
	full := "csqtt://connect?v=2&host=vpn.example.com&peer=46000&password=p%2Bw"
	for link, name := range map[string]string{
		"csqtt://p%2Bw@vpn.example.com:46000":          "CSQTT vpn.example.com",
		"csqtt://p%2Bw@vpn.example.com:46000?name=a":   "CSQTT vpn.example.com",
		"csqtt://p%2Bw@vpn.example.com:46000?name=a#b": "b",
		"csqtt://p%2Bw@vpn.example.com:46000#%D0%98 1": "И 1",
		full + "&name=c": "c",
		full + "#d":      "d",
		"csqtt://" + encryptCsqtt("connect?v=2&host=vpn.example.com&peer=46000&password=p%2Bw&name=e"): "e",
	} {
		for _, rename := range []string{"", "Новое имя"} {
			_ = SetRelayImportDefaults("{}")
			p := mustParse(t, link)
			if p.Name != name || p.Carrier["csqtt_version"] != "" {
				t.Fatalf("%s: %+v", link, p)
			}
			if err := chooseVersion(&p, "2.5.0"); err != nil {
				t.Fatal(err)
			}
			want := name
			if rename != "" {
				p.Name, want = rename, rename
			}
			text, _ := json.Marshal(p)
			shared := ShareLink(string(text))
			_ = SetRelayImportDefaults(`{"csqtt":{"csqtt_version":"2.6.0"}}`)
			got := mustParse(t, shared)
			if got.Name != want || got.Carrier["csqtt_version"] != "2.5.0" || got.Carrier["password"] != "p+w" || got.Carrier["peer"] != "vpn.example.com:46000" {
				t.Errorf("%s shared as %s: %+v", link, shared, got)
			}
		}
	}
}

// A new name reaches rawline://add, where the name is in the JSON; nothing else in it changes.
func TestRenamedAddLink(t *testing.T) {
	for _, text := range []string{
		`{"type":"tuic","tag":"old","server":"192.0.2.1","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111","password":"p","extra":12345678901234567890}`,
		`{"type":"http","tag":"old","server":"192.0.2.1","server_port":8080}`,
		`{"type":"socks","tag":"old","server":"192.0.2.1","server_port":1080}`,
		`{"type":"masterdns","tag":"old","domain":"t.example.com","mkey":"k","encryption":1,"resolvers":["1.1.1.1"]}`,
	} {
		link := addLinkPrefixes[0] + base64.RawURLEncoding.EncodeToString([]byte(text))
		list, err := ParseText(link)
		if err != nil || len(list) != 1 {
			t.Fatalf("%s: %v %v", text, list, err)
		}
		p := list[0]
		p.Name = "new"
		stored, _ := json.Marshal(p)
		shared := ShareLink(string(stored))
		again, err := ParseText(shared)
		if err != nil || len(again) != 1 || again[0].Name != "new" || !sameServer(again[0], list[0]) {
			t.Errorf("%s: %v %+v", shared, err, again)
		}
		payload, _ := decodeBase64(strings.TrimPrefix(shared, addLinkPrefixes[0]))
		if strings.Contains(text, "extra") && !strings.Contains(payload, "12345678901234567890") {
			t.Error(payload)
		}
	}
}

// The installer's mark is this app's own and never leaves with a link, a device id beside it or not.
func TestOwnDeviceMarkStays(t *testing.T) {
	for _, id := range []string{"", "&device_id=", "&device_id=abc"} {
		link := "qwdtt://config?peer=203.0.113.7:56000&pass=pw&hashes=abc&name=n" + id + "&own_device=1"
		p := mustParse(t, link)
		text, _ := json.Marshal(p)
		if got := ShareLink(string(text)); strings.Contains(got, "own_device") || strings.Contains(got, "device_id") {
			t.Errorf("%s: %s", link, got)
		}
	}
}
