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
