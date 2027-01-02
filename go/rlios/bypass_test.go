package rlios

import (
	"encoding/json"
	"strings"
	"testing"
)

const zapretText = `{"type":"dpi","tag":"Z","engine":"zapret2","preset":"flowseal:general","strategy":"--filter-tcp=443 --lua-desync=fake:blob=x","hosts":["example.com"],"folder":"/etc"}`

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
	p := bypassOf(t, zapretText)
	if p.Type != "dpi" || p.Name != "Z" || p.Outbound["driver"] != true || p.Outbound["folder"] != nil {
		t.Fatalf("%+v", p)
	}
	settings := DefaultSettings()
	settings.RemoteDNS = "https://1.1.1.1/dns-query"
	run, err := BuildConfig(p, settings)
	if err != nil {
		t.Fatal(err)
	}
	out := outboundOf(t, run, tagProxy)
	if resolver, _ := out["domain_resolver"].(map[string]any); out["type"] != "dpi" || resolver["server"] != tagDNSRemote || out["ipset"] != nil {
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
	if str(again.Outbound["preset"]) != "flowseal:general" || again.Name != "Z" {
		t.Errorf("%+v", again)
	}
	edited, err := ProfileFromEditor("N", zapretText)
	if err != nil || !strings.Contains(edited, `"type":"dpi"`) {
		t.Errorf("%s %v", edited, err)
	}
}

func TestBypassPlaces(t *testing.T) {
	bypass := bypassOf(t, zapretText)
	server := bypassOf(t, `{"type":"trojan","tag":"S","server":"192.0.2.1","server_port":443,"password":"x","tls":{"enabled":true}}`)
	chain, err := NewGroup("chain", "", []Profile{bypass, server})
	if err != nil {
		t.Fatal(err)
	}
	run, err := BuildConfig(chain, DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if out := outboundOf(t, run, "proxy-hop0"); out["ipset"] != "any" {
		t.Errorf("the server's address is on no list: %v", out)
	}
	if out := outboundOf(t, run, tagProxy); out["detour"] != "proxy-hop0" {
		t.Errorf("%v", out)
	}
	if bypass.Outbound["ipset"] != nil {
		t.Error("the profile itself was changed")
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

func TestBypassMistakes(t *testing.T) {
	for text, want := range map[string]string{
		`{"type":"dpi","engine":"other"}`:                                           "неизвестный способ",
		`{"type":"dpi","engine":"byedpi"}`:                                          "стратегию",
		`{"type":"dpi","engine":"byedpi","strategy":"-s1","fake_sni":"not a site"}`: "не имя сайта",
	} {
		if _, err := ParseText(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", text, err)
		}
	}
	p := bypassOf(t, `{"type":"dpi","tag":"T","engine":"tgws","cloudflare":true,"strategy":"-s1","driver":true}`)
	if p.Outbound["cloudflare"] != true || p.Outbound["strategy"] != nil || p.Outbound["driver"] != nil {
		t.Errorf("%v", p.Outbound)
	}
	was := dataDir
	defer SetDataDir(was)
	SetDataDir("/group/core")
	run, _, err := buildProbeConfig([]Profile{p}, DefaultSettings(), false)
	if err != nil {
		t.Fatal(err)
	}
	if out := outboundOf(t, run, ProbeTag(0)); !strings.HasSuffix(str(out["folder"]), "dpi") {
		t.Errorf("%v", out)
	}
}
