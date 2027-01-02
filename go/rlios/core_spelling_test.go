package rlios

import (
	"reflect"
	"strings"
	"testing"
)

func TestSnell5RunsAsVersion4(t *testing.T) {
	for _, text := range []string{
		"snell://psk@vpn.example.com:8443?version=5#a",
		`{"type":"snell","tag":"a","server":"vpn.example.com","server_port":8443,"version":5,"psk":"psk"}`,
		"proxies:\n  - {name: a, type: snell, server: vpn.example.com, port: 8443, psk: psk, version: 5}\n",
	} {
		list, err := parseText(text)
		if err != nil || len(list) != 1 {
			t.Fatal(text, err)
		}
		if got := list[0].Outbound["version"]; got != 4 {
			t.Errorf("%s: version %v", text, got)
		}
	}
}

func TestOpenVPNFingerprintWithColons(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	colons := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	profile := func(print string) string {
		return `{"type":"openvpn-client","tag":"a","servers":[{"server":"vpn.example.com","server_port":1194}],"tls":{"peer_fingerprint":["` + print + `"]}}`
	}
	list, err := parseText(profile(colons))
	if err != nil || len(list) != 1 {
		t.Fatal(err)
	}
	if got := get(list[0].Outbound, "tls", "peer_fingerprint"); !reflect.DeepEqual(got, []string{hex}) {
		t.Errorf("fingerprint %v", got)
	}
	if _, err := parseText(profile("AB:CD")); err == nil {
		t.Error("a short fingerprint was taken")
	}
}
