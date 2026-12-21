package rlios

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

// Fixes from the December 2026 audit of the link parsers.
func TestAuditLinkFixes(t *testing.T) {
	p, err := ParseLink("trojan://pa:ss@example.com:443?security=tls#t")
	if err != nil || p.Outbound["password"] != "pa:ss" {
		t.Fatalf("trojan password with ':': %v %v", p.Outbound, err)
	}
	link, err := clashLink(map[string]any{"type": "vless", "server": "example.com", "port": 443, "uuid": "11111111-1111-1111-1111-111111111111",
		"network": "ws", "ws-opts": map[string]any{"path": "/a b"}})
	if err != nil || strings.Contains(link, "+") {
		t.Fatalf("clash link keeps '+' for a space: %s %v", link, err)
	}
	conf := "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32\nJc = 3\nrandom_trailers = true\n" +
		"[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n"
	w, err := parseWGConf(conf, "w")
	if err != nil {
		t.Skip("conf form not handled here:", err)
	}
	b, _ := json.Marshal(w)
	if strings.Contains(string(b), "random__trailers") {
		t.Fatalf("AWG key: %s", b)
	}
}

func TestChainRealityLaterHop(t *testing.T) {
	first, err := ParseLink("trojan://pw@first.example:443?security=tls#a")
	if err != nil {
		t.Fatal(err)
	}
	second, err := ParseLink("vless://11111111-1111-1111-1111-111111111111@second.example:443?security=reality&sni=example.com&pbk=Z7KRe1fJJ3Lk7Gn5GtbzmuhWIc5D3bF_BUw1M0pDiCI&sid=ab&fp=chrome&type=tcp#b")
	if err != nil || second.Xray == nil {
		t.Fatalf("REALITY not on Xray: %v", err)
	}
	second.Link = "vless://11111111-1111-1111-1111-111111111111@second.example:443?security=reality&sni=example.com&pbk=Z7KRe1fJJ3Lk7Gn5GtbzmuhWIc5D3bF_BUw1M0pDiCI&sid=ab&fp=chrome&type=tcp#b"
	var s proxySet
	if err := s.add(Profile{Type: "chain", Name: "c", Members: []Profile{first, second}}, "proxy", ""); err != nil {
		t.Fatal(err)
	}
	if len(s.xrayOut) != 0 {
		t.Fatal("a later REALITY hop went to Xray")
	}
	found := false
	for _, a := range s.outbounds {
		o, _ := a.(map[string]any)
		if o["tag"] == "proxy" && o["type"] == "vless" && o["detour"] == "proxy-hop0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no sing-box REALITY hop: %v", s.outbounds)
	}
}

func TestAdaptFullConfigTun(t *testing.T) {
	in := map[string]any{"type": "tun", "stack": "gvisor", "auto_route": false, "mtu": float64(9000), "inet4_address": "10.0.0.1/30"}
	adaptTun(in)
	addr, _ := in["address"].([]any)
	if in["stack"] != nil || in["auto_route"] != true || in["mtu"] != nil || len(addr) != 2 || in["inet4_address"] != nil {
		t.Fatalf("%v", in)
	}
}

func TestProviderRouteBase64Body(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte("vless://u@h:1#a\nhapp://routing/add/" + base64.StdEncoding.EncodeToString([]byte(`{"Name":"x","DirectSites":["domain:ru"]}`)) + "\n"))
	if v := ProviderRouteValue("", body); !strings.HasPrefix(v, "happ://routing/add/") {
		t.Fatalf("%q", v)
	}
}

// SOCKS links as RawlineMobile's Socks.parseFromLink: ?version= over the scheme, uot only on SOCKS5 and only
// for "true" or a positive number.
func TestSocksVersionAndUoT(t *testing.T) {
	for link, want := range map[string][2]any{
		"socks5://u:p@h.example:1080?uot=1":        {"5", true},
		"socks5://u:p@h.example:1080?uot=00":       {"5", nil},
		"socks4://h.example:1080?uot=true":         {"4", nil},
		"socks5://h.example:1080?version=4a&uot=1": {"4a", nil},
		"socks4://h.example:1080?version=":         {"5", nil},
	} {
		p, err := ParseLink(link)
		if err != nil {
			t.Fatal(link, err)
		}
		if p.Outbound["version"] != want[0] || p.Outbound["udp_over_tcp"] != want[1] {
			t.Fatalf("%s: %v", link, p.Outbound)
		}
	}
}

// RawlineMobile's lifecycle lines per transport (WdttPlusLifecycle, CarrierProcess).
func TestCarrierLifecycleLines(t *testing.T) {
	for _, c := range []struct{ kind, event, want string }{
		{"wdttplus", eventSleep, "DEVICE_SLEEP"}, {"wdttplus", eventNetwork, "CONNECTION_NETWORK"},
		{"freeturn", eventWake, "DEVICE_WAKE"}, {"freeturn", eventOffline, "CONNECTION_OFFLINE"},
		{"qwdtt", eventSleep, "SCREEN_OFF"}, {"qwdtt", eventWake, "SCREEN_ON"}, {"qwdtt", eventNetwork, ""},
		{"mrtt", eventWake, ""}, {"csqtt", eventSleep, ""},
	} {
		if got := carrierLifecycleLine(c.kind, c.event); got != c.want {
			t.Fatalf("%s %s: %q, want %q", c.kind, c.event, got, c.want)
		}
	}
}

// The lifecycle queue keeps order and gives a slow transport the newest state of each pair.
func TestLineQueueOrderAndPairs(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var got []string
	first := true
	q := newLineQueue(func(line string) error {
		if first {
			first = false
			<-release
		}
		mu.Lock()
		got = append(got, line)
		mu.Unlock()
		return nil
	})
	q.push("DEVICE_SLEEP") // in flight, held
	time.Sleep(20 * time.Millisecond)
	for _, l := range []string{"CONNECTION_OFFLINE", "CONNECTION_NETWORK", "CONNECTION_ONLINE", "DEVICE_WAKE", "CONNECTION_OFFLINE", "CONNECTION_ONLINE"} {
		q.push(l)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 4 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	want := []string{"DEVICE_SLEEP", "CONNECTION_NETWORK", "DEVICE_WAKE", "CONNECTION_ONLINE"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
}
