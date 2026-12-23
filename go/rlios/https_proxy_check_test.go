package rlios

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func insecureOf(t *testing.T, text string) any {
	t.Helper()
	list, err := ParseText(text)
	if err != nil || len(list) != 1 {
		t.Fatalf("%s: %v %v", text, list, err)
	}
	return get(list[0].Outbound, "tls", "insecure")
}

func TestHTTPSProxyByAddress(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	for text, want := range map[string]any{
		"https://u:p@192.0.2.1:4443#n":                                                                                       nil, // set below
		"https://192.0.2.1:4443/?allowInsecure=false":                                                                        nil,
		"https://192.0.2.1:4443/?allow_insecure=0":                                                                           nil,
		"https://192.0.2.1:4443/?insecure=1":                                                                                 true,
		"https://192.0.2.1:4443/?sni=example.com":                                                                            nil,
		"https://192.0.2.1:4443/?pcs=" + pin:                                                                                 nil,
		"https://192.0.2.1:4443/?tls_certificate_path=ca.pem":                                                                nil,
		"https://proxy.example.com:4443#n":                                                                                   nil,
		"http://192.0.2.1:8080#n":                                                                                            nil,
		"trojan://p@192.0.2.1:443?security=tls#n":                                                                            nil,
		`{"type":"http","server":"192.0.2.1","server_port":1,"tls":{"enabled":true}}`:                                        true,
		`{"type":"http","server":"192.0.2.1","server_port":1,"tls":{"enabled":true,"insecure":false}}`:                       false,
		`{"type":"http","server":"192.0.2.1","server_port":1,"tls":{"enabled":true,"server_name":"a.example"}}`:              nil,
		`{"type":"http","server":"192.0.2.1","server_port":1,"tls":{"enabled":true,"certificate_path":"ca.pem"}}`:            nil,
		`{"type":"http","server":"192.0.2.1","server_port":1,"tls":{"enabled":false}}`:                                       nil,
		`{"type":"http","server":"192.0.2.1","server_port":1}`:                                                               nil,
		`{"name":"n","type":"http","supported":true,"outbound":{"type":"http","server":"192.0.2.1","tls":{"enabled":true}}}`: nil, // copied from this app
		"proxies:\n  - {name: n, type: http, server: 192.0.2.1, port: 4443, tls: true}":                                      nil,
		"proxies:\n  - {name: n, type: http, server: 192.0.2.1, port: 4443, tls: true, skip-cert-verify: true}":              true,
	} {
		if strings.HasPrefix(text, "https://u:p@") {
			want = true
		}
		if got := insecureOf(t, text); got != want {
			t.Errorf("%s: %v, want %v", text, got, want)
		}
	}
	for _, text := range []string{"https://[2001:db8::1]:4443#n", "http://192.0.2.1:4443?security=tls#n"} {
		if insecureOf(t, text) != true {
			t.Error(text)
		}
	}
	list, _ := ParseLinks(`{"type":"http","server":"192.0.2.1","server_port":1,"tls":{"enabled":true}}`)
	if strings.Contains(list, "assumed") {
		t.Error(list)
	}
}

// What is shared says it either way, so that a check turned on does not go off where it is imported.
func TestShareHTTPSProxyByAddress(t *testing.T) {
	add := addLinkPrefixes[0] + base64.RawURLEncoding.EncodeToString([]byte(`{"type":"http","tag":"n","server":"192.0.2.1","server_port":1,"tls":{"enabled":true}}`))
	for _, link := range []string{"https://u:p@192.0.2.1:4443#n", "https://u:p@192.0.2.1:4443/?path=%2Fa#n", "https://192.0.2.1:4443/?allowInsecure=1#n", add} {
		list, err := ParseText(link)
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []any{true, false, nil} { // nil: saved before the field
			p := list[0]
			tls := copyMap(p.Outbound["tls"].(map[string]any))
			if tls["insecure"] = value; value == nil {
				delete(tls, "insecure")
			}
			p.Outbound = copyMap(p.Outbound)
			p.Outbound["tls"] = tls
			if strings.Contains(link, "Insecure") && value != true {
				p.Link = "" // the form drops it
			}
			text, _ := json.Marshal(p)
			shared, err := ParseText(ShareLink(string(text)))
			if err != nil || len(shared) != 1 {
				t.Fatal(link, err)
			}
			if got, _ := get(shared[0].Outbound, "tls", "insecure").(bool); got != (value == true) || shared[0].insecureAssumed || shared[0].Name != "n" {
				t.Errorf("%s %v: %s", link, value, ShareLink(string(text)))
			}
		}
	}
	p := mustParse(t, "https://192.0.2.1:4443#n")
	p.Name = "new name"
	text, _ := json.Marshal(p)
	if got := ShareLink(string(text)); got != "https://192.0.2.1:4443?allowInsecure=true#new%20name" {
		t.Error(got)
	}
}

func TestSubscriptionKeepsCertificateCheck(t *testing.T) {
	old := func(value string) string {
		return `[{"name":"n","type":"http","supported":true,"outbound":{"type":"http","server":"192.0.2.1","server_port":4443,"username":"u","password":"p","tls":{"enabled":true` + value + `}}}]`
	}
	chain := func(value string) string {
		return `[{"name":"c","type":"chain","supported":true,"members":` + old(value) + `}]`
	}
	const same = "https://u:p@192.0.2.1:4443#Renamed"
	for _, c := range []struct {
		body, old string
		want      any
	}{
		{same, "[]", true},
		{same, "", true},
		{same, old(`,"insecure":true`), true},
		{same, old(`,"insecure":false`), false},
		{same, old(""), nil},
		{same, chain(`,"insecure":false`), false},
		{"https://u:p@192.0.2.2:4443#n", old(`,"insecure":false`), true},
		{"https://u:p@192.0.2.1:4443?allowInsecure=true#n", old(`,"insecure":false`), true},
		{`{"type":"http","tag":"n","server":"192.0.2.1","server_port":4443,"username":"u","password":"p","tls":{"enabled":true}}`, old(`,"insecure":false`), false},
	} {
		text, err := ParseSubscription(c.body, c.old)
		var list []Profile
		if err != nil || json.Unmarshal([]byte(text), &list) != nil || len(list) != 1 {
			t.Fatal(c.body, err)
		}
		if got := get(list[0].Outbound, "tls", "insecure"); got != c.want {
			t.Errorf("%s with %s: %v, want %v", c.body, c.old, got, c.want)
		}
	}
}
