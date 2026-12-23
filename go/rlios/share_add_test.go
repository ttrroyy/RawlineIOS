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

func addLink(text string) string {
	return "rawline://add/" + base64.RawURLEncoding.EncodeToString([]byte(text))
}

func TestAddLinkOfStoredProfile(t *testing.T) {
	one := func(text string) map[string]any {
		t.Helper()
		list, err := ParseText(addLink(text))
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
	if _, err := ParseText(addLink(`{"type":"mrtt","tag":"a","server":"h"}`)); err == nil || !strings.Contains(err.Error(), "MRTT: скопируйте") {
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
