package rlios

import (
	"encoding/json"
	"strings"
	"testing"
)

const bypassText = `{"type":"dpi","tag":"Z","name":"Z","engine":"byedpi","preset":"byebyedpi:1","strategy":"-s1+s","hosts":["example.com"],"folder":"/etc"}`

func bypassOf(t *testing.T, text string) Profile {
	t.Helper()
	list, err := ParseText(text)
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %v", list, err)
	}
	return list[0]
}

func outboundOf(t *testing.T, run RunConfig, tag string) map[string]any {
	t.Helper()
	b, _ := json.Marshal(run.Core["outbounds"])
	var list []map[string]any
	_ = json.Unmarshal(b, &list)
	for _, out := range list {
		if out["tag"] == tag {
			return out
		}
	}
	t.Fatalf("no outbound %q in %s", tag, b)
	return nil
}

// The bypass is a profile of its own: imported, shared back, dialled directly and resolving blocked names past the provider.
func TestBypassProfile(t *testing.T) {
	p := bypassOf(t, bypassText)
	if p.Type != "dpi" || p.Name != "Z" || p.Outbound["name"] != nil || p.Outbound["hosts"] != nil || p.Outbound["folder"] != nil {
		t.Fatalf("%+v", p)
	}
	settings := DefaultSettings()
	settings.RemoteDNS = "https://1.1.1.1/dns-query"
	run, err := BuildConfig(p, settings)
	if err != nil {
		t.Fatal(err)
	}
	out := outboundOf(t, run, tagProxy)
	if resolver, _ := out["domain_resolver"].(map[string]any); out["type"] != "dpi" || resolver["server"] != tagDNSRemote {
		t.Errorf("%v", out)
	}
	settings.RemoteDNS = "https://dns.google/dns-query"
	if run, err = BuildConfig(p, settings); err != nil {
		t.Fatal(err)
	}
	if out = outboundOf(t, run, tagProxy); out["domain_resolver"] != nil {
		t.Errorf("a resolver given by a name would wait for itself: %v", out)
	}
	p.Link = ""
	b, _ := json.Marshal(p)
	again := bypassOf(t, ShareLink(string(b)))
	if str(again.Outbound["preset"]) != "byebyedpi:1" || again.Name != "Z" {
		t.Errorf("%+v", again)
	}
	edited, err := ProfileFromEditor("N", bypassText)
	if err != nil || !strings.Contains(edited, `"type":"dpi"`) {
		t.Errorf("%s %v", edited, err)
	}
}

func TestBypassPlaces(t *testing.T) {
	bypass := bypassOf(t, bypassText)
	server := bypassOf(t, `{"type":"trojan","tag":"S","server":"192.0.2.1","server_port":443,"password":"x","tls":{"enabled":true}}`)
	chain, err := NewGroup("chain", "", []Profile{bypass, server})
	if err != nil {
		t.Fatal(err)
	}
	run, err := BuildConfig(chain, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if out := outboundOf(t, run, "proxy-hop0"); out["type"] != "dpi" {
		t.Errorf("%v", out)
	}
	if out := outboundOf(t, run, tagProxy); out["detour"] != "proxy-hop0" {
		t.Errorf("%v", out)
	}
	if _, err = NewGroup("chain", "", []Profile{server, bypass}); err == nil || !strings.Contains(err.Error(), "первым в цепочке") {
		t.Errorf("%v", err)
	}
	if _, err = NewGroup("urltest", "", []Profile{server, bypass}); err == nil || !strings.Contains(err.Error(), "автовыборе") {
		t.Errorf("%v", err)
	}
	// One that got into a selector otherwise does not take the servers with it.
	run, err = BuildConfig(Profile{Name: "A", Type: "urltest", Supported: true, Members: []Profile{bypass, server}}, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if out := outboundOf(t, run, tagProxy); len(out["outbounds"].([]any)) != 1 {
		t.Errorf("%v", out)
	}
}

// IPsec goes out as ESP: it cannot dial through another server; L2TP without a key can.
func TestIPsecOnlyOpensAChain(t *testing.T) {
	server := bypassOf(t, `{"type":"trojan","tag":"S","server":"192.0.2.1","server_port":443,"password":"x","tls":{"enabled":true}}`)
	for text, follows := range map[string]bool{
		`{"type":"ikev2","tag":"I","server":"192.0.2.9","server_port":500,"username":"u","password":"p"}`:           false,
		`{"type":"l2tp","tag":"L","server":"192.0.2.9","server_port":1701,"username":"u","password":"p","psk":"k"}`: false,
		`{"type":"l2tp","tag":"P","server":"192.0.2.9","server_port":1701,"username":"u","password":"p"}`:           true,
	} {
		office := bypassOf(t, text)
		if _, err := NewGroup("chain", "", []Profile{server, office}); (err == nil) != follows || err != nil && !strings.Contains(err.Error(), "первым в цепочке") {
			t.Errorf("%s after a server: %v", office.Type, err)
		}
		if _, err := NewGroup("chain", "", []Profile{office, server}); err != nil {
			t.Errorf("%s first: %v", office.Type, err)
		}
	}
}

func TestBypassMistakes(t *testing.T) {
	for text, want := range map[string]string{
		`{"type":"dpi","engine":"other"}`:                                           "неизвестный способ",
		`{"type":"dpi","engine":"byedpi"}`:                                          "стратегию",
		`{"type":"dpi","engine":"byedpi","strategy":"-s1","fake_sni":"not a site"}`: "не имя сайта",
		`{"type":"dpi","engine":"zapret2","preset":"flowseal:general"}`:             "Выберите ByeDPI",
	} {
		if _, err := ParseText(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", text, err)
		}
	}
	p := bypassOf(t, `{"type":"dpi","tag":"T","engine":"tgws","cloudflare":true,"strategy":"-s1","ipset":"any"}`)
	if p.Outbound["cloudflare"] != true || p.Outbound["strategy"] != nil || p.Outbound["ipset"] != nil {
		t.Errorf("%v", p.Outbound)
	}
	p = bypassOf(t, `{"type":"dpi","tag":"N","engine":"nodpi","preset":"nodpi:youtube","strategy":"--blacklist=blacklist.txt","hosts":["a.example.com"],"exclude_hosts":["b.example.com"],"fake_sni":"c.example.com","ipset":"any"}`)
	if p.Outbound["hosts"] == nil || p.Outbound["exclude_hosts"] == nil || p.Outbound["fake_sni"] != nil || p.Outbound["ipset"] != nil {
		t.Errorf("%v", p.Outbound)
	}
	for _, text := range []string{`{"type":"dpi","engine":"nodpi"}`, `{"type":"dpi","engine":"nodpi","strategy":"--no-blacklist","hosts":["not a site"]}`} {
		if _, err := ParseText(text); err == nil {
			t.Errorf("%s was taken", text)
		}
	}
	was := dataDir
	defer SetDataDir(was)
	SetDataDir("/group/core")
	run, _, err := buildProbeConfig([]Profile{p}, DefaultSettings(), false)
	if err != nil {
		t.Fatal(err)
	}
	if out := outboundOf(t, run, ProbeTag(0)); !strings.HasSuffix(str(out["folder"]), "dpi") || out["probe"] != true {
		t.Errorf("%v", out)
	}
}
