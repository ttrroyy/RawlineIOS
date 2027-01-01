package rlios

import "testing"

func TestTunnelTakesTheExitsMTU(t *testing.T) {
	const warp = "masque://AAAA@162.159.198.2:443?publickey=BBBB&address=172.16.0.2&network=h3"
	for _, c := range []struct {
		name, link string
		asked      int
		want       any
	}{
		{"WARP over MASQUE", warp + "&mtu=1280", 0, 1280},
		{"WARP without an MTU", warp, 0, 1280},
		{"a WARP of its own size", warp + "&mtu=1330", 0, 1330},
		{"a smaller one asked for", warp + "&mtu=1400", 1300, 1300},
		{"a larger one asked for", warp, 1500, 1280},
		{"WireGuard", "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@1.2.3.4:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB%3D&address=10.0.0.2/32&mtu=1376", 0, 1376},
		{"a proxy", "ss://YWVzLTEyOC1nY206cHc@1.2.3.4:443", 0, nil},
	} {
		profile, err := ParseLink(c.link + "#t")
		if err != nil {
			t.Fatal(c.name, err)
		}
		settings := DefaultSettings()
		settings.MTU = c.asked
		run, err := BuildConfig(profile, settings)
		if err != nil {
			t.Fatal(c.name, err)
		}
		if got := run.Core["inbounds"].([]any)[0].(map[string]any)["mtu"]; got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
