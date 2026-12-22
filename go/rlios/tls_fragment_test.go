package rlios

import "testing"

func TestModernFragments(t *testing.T) {
	c := map[string]any{"outbounds": []any{map[string]any{"tls": map[string]any{"fragment": true, "record_fragment": true}},
		map[string]any{"tls": map[string]any{"record_fragment": true}}, map[string]any{"tls": map[string]any{"fragment": "disorder"}},
		map[string]any{"tls": map[string]any{"fragment": false}}}, "route": map[string]any{"rules": []map[string]any{{"tls_record_fragment": true}}}}
	modernFragments(c)
	want := []any{"segment", "record", "disorder", nil}
	for i, o := range c["outbounds"].([]any) {
		tls := o.(map[string]any)["tls"].(map[string]any)
		if tls["fragment"] != want[i] || tls["record_fragment"] != nil {
			t.Fatal(i, tls)
		}
	}
	if c["route"].(map[string]any)["rules"].([]map[string]any)[0]["tls_fragment"] != "record" {
		t.Fatal(c)
	}
}

func TestLinkFragment(t *testing.T) {
	for query, want := range map[string]string{
		"tls_fragment=true&tls_record_fragment=true": "segment", "tls_fragment=disorder&tls_fragment_fallback_delay=300ms": "segment",
		"tls_fragment=record": "record", "tls_record_fragment=true": "record", "tls_fragment=false": "", "": "",
	} {
		p, err := ParseLink("trojan://pw@a.example:443?sni=a.example&" + query)
		if err != nil {
			t.Fatal(err)
		}
		tls := copyMap(p.Outbound["tls"].(map[string]any))
		modernFragments(tls)
		if got, _ := tls["fragment"].(string); got != want || tls["record_fragment"] != nil {
			t.Fatal(query, tls)
		}
	}
	p, err := ParseLink("hysteria2://pw@a.example:443?sni=a.example&tls_fragment=true")
	if err != nil || p.Outbound["tls"].(map[string]any)["fragment"] != nil {
		t.Fatal(err, p.Outbound)
	}
}
