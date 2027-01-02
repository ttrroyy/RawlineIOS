package rlios

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
)

func formatLeaves(path string, v any, out map[string]string) {
	if object, ok := v.(map[string]any); ok {
		for k, v := range object {
			formatLeaves(path+"."+k, v, out)
		}
		return
	}
	text, _ := json.Marshal(v)
	out[path] = string(text)
}

func storedLeaves(p Profile) map[string]string {
	out := map[string]string{}
	src := p.Outbound
	if p.Xray != nil {
		src = p.Xray
	}
	if p.Type == "s3bypass" {
		src, _ = p.Xray["settings"].(map[string]any)
	}
	if p.Carrier != nil {
		src = p.Carrier
	}
	text, _ := json.Marshal(src)
	var v any
	_ = json.Unmarshal(text, &v)
	formatLeaves("", v, out)
	delete(out, ".device_id") // each phone has its own
	return out
}

// Every protocol with its fields filled: read, built for the core, opened in the editor, shared and read again.
// Rawline and RawlineMobile run the same file of profiles.
func TestProfileFormats(t *testing.T) {
	text, err := os.ReadFile("testdata/profile_formats.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []struct {
		Name    string
		Profile map[string]any
	}
	if err := json.Unmarshal(text, &list); err != nil || len(list) < 50 {
		t.Fatal(len(list), err)
	}
	refused := map[string]string{"pptp": "PPTP", "tailscale": "Tailscale", "netbird": "NetBird", "dpi zapret2": "zapret2"}
	// Ours to keep elsewhere or in another shape; the rest of a profile has to come through as it was.
	elsewhere := map[string]bool{".tag": true, ".name": true, ".type": true,
		".uot": true, ".only_advertised_routes": true, ".tunnel_dns": true}
	reshaped := map[string]bool{"openconnect .server": true, "openconnect .server_port": true, "dnstt .resolvers": true,
		"dnstt .tcp_fallback": true, "vaydns .resolvers": true}
	for _, f := range list {
		t.Run(f.Name, func(t *testing.T) {
			source, _ := json.Marshal(f.Profile)
			got, err := ParseText("rawline://add/" + base64.RawURLEncoding.EncodeToString(source))
			if why := refused[f.Name]; why != "" {
				if err == nil || !strings.Contains(err.Error(), why+" работает только") {
					t.Errorf("refused with %v", err)
				}
				return
			}
			if err != nil || len(got) != 1 {
				t.Fatalf("%d profiles, %v", len(got), err)
			}
			p := got[0]
			if p.Name != "Дом 1" {
				t.Errorf("name %q", p.Name)
			}
			have := storedLeaves(p)
			if p.Carrier == nil {
				want := map[string]string{}
				formatLeaves("", map[string]any(f.Profile), want)
				var lost []string
				for k, v := range want {
					if have[k] != v && v != `""` && !elsewhere[k] && !reshaped[f.Name+" "+k] {
						lost = append(lost, k+"="+v+" -> "+have[k])
					}
				}
				sort.Strings(lost)
				if len(lost) > 0 {
					t.Errorf("import:\n%s", strings.Join(lost, "\n"))
				}
				saved, err := json.Marshal(p.Outbound)
				if p.Xray != nil {
					saved, err = json.Marshal(p.Xray)
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ProfileFromEditor(p.Name, string(saved)); err != nil {
					t.Errorf("editor: %v", err)
				}
			}
			stored, _ := json.Marshal(p)
			again, err := ParseText(ShareLinkWithout(string(stored), ""))
			if err != nil || len(again) != 1 {
				t.Fatalf("shared: %d profiles, %v", len(again), err)
			}
			if again[0].Name != p.Name || again[0].Type != p.Type {
				t.Errorf("shared as %s %q", again[0].Type, again[0].Name)
			}
			copied := storedLeaves(again[0])
			var lost []string
			for k, v := range have {
				if copied[k] != v {
					lost = append(lost, k+"="+v+" -> "+copied[k])
				}
			}
			for k, v := range copied {
				if _, ok := have[k]; !ok {
					lost = append(lost, "+"+k+"="+v)
				}
			}
			sort.Strings(lost)
			if len(lost) > 0 {
				t.Errorf("share:\n%s", strings.Join(lost, "\n"))
			}
			if p.Carrier == nil {
				if run, err := BuildConfig(p, DefaultSettings()); err != nil || len(run.Core) == 0 {
					t.Errorf("build: %v", err)
				}
			}
		})
	}
}
