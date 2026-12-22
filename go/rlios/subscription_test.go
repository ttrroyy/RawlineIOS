package rlios

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
)

// The vectors RawlineMobile's SubscriptionCryptoTest checks (app/src/test/resources/subscription_crypto).
func TestSubscriptionCryptoVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/subcrypto_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Links []struct {
			Name, Link, Text, ProviderName string
			Invalid                        any
		}
		Responses []struct{ Key, Body, Tag, Text string }
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, l := range v.Links {
		link, err := decodeProviderLink(l.Link)
		if l.Invalid != nil {
			if err == nil && link != nil {
				t.Errorf("%s: invalid link accepted", l.Name)
			}
			continue
		}
		if err != nil || link == nil || link.Data != l.Text || !link.Encrypted {
			t.Errorf("%s: %+v %v", l.Name, link, err)
			continue
		}
		if l.ProviderName != "" && link.Name != l.ProviderName {
			t.Errorf("%s: name %q", l.Name, link.Name)
		}
		checked++
	}
	if checked != 80 {
		t.Fatalf("checked %d links", checked)
	}
	for _, r := range v.Responses {
		got, err := DecryptSubscriptionResponse("https://sub.example.test/?key="+r.Key, r.Body, r.Tag, "")
		if err != nil || got != r.Text {
			t.Errorf("%s: %v", r.Key, err)
		}
	}
	if len(v.Responses) != 90 {
		t.Fatal(len(v.Responses))
	}
	first := v.Responses[0]
	if got, _ := DecryptSubscriptionResponse("https://cdn.example.test/sub", first.Body, first.Tag, "https://example.test/sub?key=key01"); got != first.Text {
		t.Fatal("original URL key")
	}
	if _, err := DecryptSubscriptionResponse("https://example.test/?key=key01&key=key02", first.Body, first.Tag, ""); err == nil {
		t.Fatal("two keys accepted")
	}
	plain := "socks://user:pass@example.test:1080#Example"
	if l, _ := decodeProviderLink("happ://add/" + plain); l == nil || l.Data != plain {
		t.Fatal("happ://add")
	}
	if l, _ := decodeProviderLink("incy://import/https%3A%2F%2Fexample.test%2F%3Fa%3Db%2Bc"); l == nil || l.Data != "https://example.test/?a=b+c" || l.Encrypted {
		t.Fatalf("%+v", l)
	}
	for _, bad := range []string{"happ://crypt6/unknown", "incy://crypt1/AA"} {
		if l, err := decodeProviderLink(bad); l != nil && err == nil {
			t.Fatal(bad)
		}
	}
	if l, _ := decodeProviderLink("https://example.test/sub"); l != nil {
		t.Fatal("plain https")
	}
	var incy string
	for _, l := range v.Links {
		if l.Name == "official-incy-vector" {
			incy = l.Link
		}
	}
	if l, err := decodeProviderLink("happ://add/" + url.QueryEscape(incy)); err != nil || l.Data != "https://sub.example.com/test-vector" {
		t.Fatal(l, err)
	}
	if l, err := decodeProviderLink("https://ssconnect.app/?q=" + url.QueryEscape(incy)); err != nil || l.Provider != "Incy" {
		t.Fatal(l, err)
	}
}

func TestSubscriptionMetadataAndFilters(t *testing.T) {
	m := SubscriptionMetadata(`{"Subscription-Userinfo":"upload=1; download=2; total=10; expire=1700000000000","Profile-Title":"base64:0J/RgNC+0LLQsNC50LTQtdGA"}`,
		"#profile-update-interval: 2d\n#announce: Привет\\nмир\n#support-url: javascript:alert(1)\nvless://x")
	var info SubscriptionInfo
	_ = json.Unmarshal([]byte(m), &info)
	if info.Upload != 1 || info.Total != 10 || info.Expire != 1700000000 || !info.HasQuota || info.Title != "Провайдер" ||
		info.IntervalHours != 48 || info.Announce != "Привет\nмир" || info.SupportURL != "" {
		t.Fatalf("%+v", info)
	}
	out, err := FilterProfiles(`[{"name":"🇩🇪 Germany"},{"name":"🇷🇺 Russia"},{"name":"Germany test"}]`, "germany", "test")
	if err != nil || !strings.Contains(out, "🇩🇪") || strings.Contains(out, "Russia") || strings.Contains(out, "test") {
		t.Fatal(out, err)
	}
	if _, err := FilterProfiles("[]", "(", ""); err == nil {
		t.Fatal("bad regexp accepted")
	}
}

func TestProviderRoute(t *testing.T) {
	happ := `{"Name":"RU","GlobalProxy":"false","RouteOrder":"proxy-direct-block","DirectSites":["geosite:category-ru","domain:yandex.ru","full:vk.com","regexp:^a\\.b$","bare","!skip"],` +
		`"DirectIp":["geoip:private","10.0.0.0/8","1.1.1.1"],"ProxySites":"domain:youtube.com,keyword:google","BlockSites":["geosite:category-ads-all"]}`
	value := ProviderRouteValue("", "vless://x\nhapp://routing/onadd/"+base64.StdEncoding.EncodeToString([]byte(happ))+"\n")
	route, err := ParseProviderRoute(value)
	if err != nil || route == nil || route.GlobalProxy || route.Name != "RU" || route.Dropped != 1 || len(route.Rules) != 5 ||
		route.Rules[0].Action != "proxy" || !route.Rules[1].IPIsPrivate || route.Rules[2].RuleSet[0] != "geosite-category-ru" ||
		len(route.Rules[2].IPCIDR) != 0 || route.Rules[3].IPCIDR[1] != "1.1.1.1" || route.Rules[4].Action != "block" {
		t.Fatalf("%+v %v", route, err)
	}
	if r, _ := ParseProviderRoute("happ://routing/off"); r != nil {
		t.Fatal("off")
	}
	s := DefaultSettings()
	s.ProviderRoute = route
	run, err := BuildConfig(mustParse(t, "trojan://pw@t.example:443#T"), s)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(run.Core)
	for _, want := range []string{`"final":"direct"`, `geosite/category-ru.srs`, `"domain_regex":["^a\\.b$"]`, `"action":"reject"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatal(want, string(raw))
		}
	}
}
