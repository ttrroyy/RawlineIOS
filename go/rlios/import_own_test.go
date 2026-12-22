package rlios

import "testing"

// What the app's own installer and access screen hand out has to import.
func TestOwnServerLinksImport(t *testing.T) {
	if err := SetRelayImportDefaults(`{"qwdtt":{"prefer_teams":true},"mrtt":{"provider":"teams"}}`); err != nil {
		t.Fatal(err)
	}
	defer SetRelayImportDefaults("")
	s := newDeployServer("qwdtt")
	s["host"], s["password"] = "203.0.113.7", "pw"
	p, err := ParseLink(deployLink(s))
	if err != nil || p.Type != "qwdtt" || p.Account != "teams" {
		t.Fatalf("qwdtt: %v %+v", err, p)
	}
	m := newDeployServer("mrtt")
	m["host"], m["adminPin"], m["peerPort"] = "203.0.113.7", "sha256/x", "46010"
	p, err = ParseLink(adminAccessLink(m, AdminAccess{Password: "p w", Label: "дом"}))
	if err != nil || p.Name != "дом" || p.Account != "teams" || p.Carrier["password"] != "p w" || p.Carrier["peer"] != "203.0.113.7:46010" {
		t.Fatalf("mrtt: %v %+v", err, p)
	}
}

func TestEndpointTypesAreEndpoints(t *testing.T) {
	for _, typ := range []string{"openconnect", "masque", "openvpn-client", "wireguard"} {
		list, err := parseJSON(`{"endpoints":[{"type":"` + typ + `","tag":"a","server":"203.0.113.7"}]}`)
		if err != nil || len(list) != 1 || !list[0].Endpoint {
			t.Fatalf("%s: %v %+v", typ, err, list)
		}
		list[0].Endpoint = false
		run, err := BuildConfig(list[0], DefaultSettings())
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		found := false
		eps, _ := run.Core["endpoints"].([]any)
		for _, e := range eps {
			m, _ := e.(map[string]any)
			found = found || m["type"] == typ
		}
		if !found {
			t.Fatalf("%s is not an endpoint", typ)
		}
	}
}

func TestDNSTTKeepsSOCKSWithoutLogin(t *testing.T) {
	list, err := parseJSON(`{"type":"dnstt","tag":"a","domain":"t.example.com","socks":{},"resolvers":[{"type":"udp","server":"203.0.113.7"}]}`)
	if err != nil || len(list) != 1 {
		t.Fatal(err, list)
	}
	run, err := BuildConfig(list[0], DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range run.Core["outbounds"].([]any) {
		if m := o.(map[string]any); m["type"] == "dnstt" {
			if socks, _ := m["socks"].(map[string]any); len(socks) == 0 {
				t.Fatal("the core drops an empty socks object")
			}
			return
		}
	}
	t.Fatal("no outbound")
}
