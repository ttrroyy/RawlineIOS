package rlios

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestChainWithMultipleAutoSelectors(t *testing.T) {
	socks := func(name, host string) Profile {
		return Profile{
			Name:      name,
			Type:      "socks",
			Supported: true,
			Outbound:  map[string]any{"type": "socks", "server": host, "server_port": 1080},
		}
	}
	sel1, err := NewGroup("urltest", "Sel1", []Profile{socks("A1", "192.0.2.1"), socks("A2", "192.0.2.2")})
	if err != nil {
		t.Fatalf("NewGroup sel1: %v", err)
	}
	sel1.StallCheck = true
	sel2, err := NewGroup("urltest", "Sel2", []Profile{socks("B1", "192.0.2.3"), socks("B2", "192.0.2.4")})
	if err != nil {
		t.Fatalf("NewGroup sel2: %v", err)
	}
	sel2.StallCheck = true

	chain, err := NewGroup("chain", "Multi", []Profile{sel1, sel2})
	if err != nil {
		t.Fatalf("NewGroup chain with two urltests: %v", err)
	}
	var set proxySet
	if err := set.add(chain, tagProxy, ""); err != nil {
		t.Fatalf("set.add chain: %v", err)
	}
	raw, _ := json.Marshal(set.outbounds)
	outbounds := map[string]map[string]any{}
	for _, item := range set.outbounds {
		o := item.(map[string]any)
		outbounds[str(o["tag"])] = o
	}
	g1 := outbounds["proxy-hop0"]
	g2 := outbounds["proxy"]
	if g1 == nil || g2 == nil {
		t.Fatalf("expected proxy-hop0 and proxy outbounds, got %s", raw)
	}
	if g1["type"] != "auto-selector" || g2["type"] != "auto-selector" {
		t.Fatalf("expected auto-selector types, got %v / %v", g1["type"], g2["type"])
	}
	if g2["upstream"] != "proxy-hop0" {
		t.Fatalf("expected second selector upstream=proxy-hop0, got %v", g2["upstream"])
	}
	for _, tag := range g2["outbounds"].([]string) {
		if outbounds[tag]["detour"] != "proxy-hop0" {
			t.Fatalf("member %s expected detour=proxy-hop0, got %v", tag, outbounds[tag]["detour"])
		}
	}

	// A server that cannot dial through the first selector is left out of the second, and one WARP runs in one of them.
	warp := Profile{Name: "W", Type: "masque", Supported: true, Outbound: map[string]any{"type": "masque",
		"server": "162.159.198.1", "server_port": 443, "private_key": "key", "profile": "cloudflare"}}
	if !isWarp(warp) {
		t.Fatal("the test's WARP is not one")
	}
	xray := Profile{Name: "X", Type: "vless", Supported: true, Xray: map[string]any{"protocol": "vless",
		"settings": map[string]any{"address": "192.0.2.9", "port": 443, "id": "11111111-1111-1111-1111-111111111111"}}}
	first, _ := NewGroup("urltest", "First", []Profile{socks("A1", "192.0.2.1"), warp})
	second, _ := NewGroup("urltest", "Second", []Profile{xray, socks("B1", "192.0.2.3"), warp})
	mixed, err := NewGroup("chain", "Mixed", []Profile{first, second})
	if err != nil {
		t.Fatal(err)
	}
	var held proxySet
	if err := held.add(mixed, tagProxy, ""); err != nil {
		t.Fatalf("a chain with a server that does not fit: %v", err)
	}
	for _, item := range held.outbounds {
		if o := item.(map[string]any); o["tag"] == tagProxy {
			if got := o["outbounds"].([]string); len(got) != 1 || got[0] != "proxy-1" {
				t.Fatalf("second selector holds %v, want proxy-1 alone", got)
			}
		}
	}
	if len(held.xrayOut) != 0 || held.taken != nil {
		t.Fatalf("left behind: %d Xray servers, taken %v", len(held.xrayOut), held.taken)
	}
	only, _ := NewGroup("urltest", "Only", []Profile{xray})
	alone, _ := NewGroup("chain", "Alone", []Profile{first, only})
	if err := new(proxySet).add(alone, tagProxy, ""); err == nil || !strings.Contains(err.Error(), "Xray") {
		t.Fatalf("a selector with no server that fits: %v", err)
	}

	// Still forbid nesting chains inside chains or urltests inside urltests.
	if _, err := NewGroup("chain", "BadChain", []Profile{chain, socks("C", "192.0.2.5")}); err == nil || !strings.Contains(err.Error(), "nested") {
		t.Fatalf("expected nested error for chain-in-chain, got %v", err)
	}
	if _, err := NewGroup("urltest", "BadPool", []Profile{sel1}); err == nil || !strings.Contains(err.Error(), "nested") {
		t.Fatalf("expected nested error for urltest-in-urltest, got %v", err)
	}
}
