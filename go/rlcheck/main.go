// Builds a config for every sample link and validates it with RawlineCore (sing-box and Xray
// checkers). CI copies this into RawlineCore/cmd/rlcheck after scripts/prepare_core_ios.sh.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"time"

	"RawlineCore/mobile"
	"RawlineCore/rlios"

	"github.com/sagernet/sing-box/common/srs"
)

// linkedCarrier stands in for a native transport the iOS build links (rlios_core files are darwin
// only): the config side of a carrier profile is what this check covers.
type linkedCarrier struct{}

func (linkedCarrier) Start(context.Context, rlios.CarrierSpec, func(string)) error { return nil }
func (linkedCarrier) Send(string) error                                            { return nil }
func (linkedCarrier) Close() error                                                 { return nil }

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// masqueSample uses fresh P-256 keys: MASQUE identities are ECDSA keys in DER, unlike WireGuard's.
func masqueSample() string {
	own, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	peer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ownDER, _ := x509.MarshalECPrivateKey(own)
	peerDER, _ := x509.MarshalPKIXPublicKey(&peer.PublicKey)
	return "masque://" + url.QueryEscape(base64.StdEncoding.EncodeToString(ownDER)) +
		"@engage.cloudflareclient.com:443?publickey=" + url.QueryEscape(base64.StdEncoding.EncodeToString(peerDER)) +
		"&address=172.16.0.2,2606:4700:110:8a36::2&network=h3"
}

func storedSamples() map[string]string {
	const dial = `"tag":"s","server":"h.example.com","server_port":443,"connect_timeout":"5s","udp_fragment":true,"bind_interface":"eth7","inet4_bind_address":"192.0.2.9"`
	const tls = `"tls":{"enabled":true,"server_name":"a.example.com","fragment":false,"record_fragment":true,"spoof_enabled":true,"spoof":"b.example.com",` +
		`"spoof_method":"wrong-sequence","tls_tricks":{"mixedcase_sni":true},"utls":{"enabled":true,"fingerprint":"chrome"}}`
	const quicTLS = `"tls":{"enabled":true,"server_name":"a.example.com","spoof_enabled":false,"ech":{"enabled":true,"query_server_name":"c.example.com","resolver":"1.1.1.1"}}`
	const quic = `"idle_timeout":"30s","stream_receive_window":"8388608","connection_receive_window":"16 MB","max_concurrent_streams":10`
	const id = `"11111111-2222-3333-4444-555555555555"`
	const key = `"YNqHbfBQKaGvzefSSbsGp0Ddv3Tlcs2JrJ1lnv9ZdF8="`
	wg := func(rest string) string {
		return `{"type":"wireguard","tag":"s","udp_fragment":true,"bind_interface":"eth7","private_key":` + key + `,"address":["10.0.0.2/32"],"mtu":1280,"worker_count":2,"dns":["10.0.0.1"],` + rest +
			`"peers":[{"address":"h.example.com","port":51820,"public_key":` + key + `,"persistent_keepalive_interval":25}]}`
	}
	ovpn, _ := rlios.ParseText(ovpnSample())
	var stored map[string]any
	text, _ := json.Marshal(ovpn[0].Outbound)
	_ = json.Unmarshal(text, &stored)
	stored["type"], stored["otp_profile_id"], stored["only_advertised_routes"], stored["tunnel_dns"] = "openvpn", 3, false, "strict"
	text, _ = json.Marshal(stored)
	return map[string]string{
		"vless":        `{"type":"vless",` + dial + `,"uuid":` + id + `,"packet_encoding":"","transport":{"type":"ws","path":"/a","headers":{"Host":"c.example.com"},"max_early_data":2048,"early_data_header_name":"Sec-WebSocket-Protocol","service_name":"x","authority":"y"},"multiplex":{"enabled":true,"protocol":"h2mux","max_connections":2},` + tls + `}`,
		"vless grpc":   `{"type":"vless",` + dial + `,"uuid":` + id + `,"packet_encoding":"xudp","transport":{"type":"grpc","path":"/a","authority":"y","service_name":"x"},` + tls + `}`,
		"vmess":        `{"type":"vmess",` + dial + `,"uuid":` + id + `,"security":"auto","transport":{"type":"http","host":"a.example.com, b.example.com","path":"/a","method":"GET"},` + tls + `}`,
		"trojan":       `{"type":"trojan",` + dial + `,"password":"p","tls":{"enabled":true,"server_name":"a.example.com","reality":{"enabled":true,"public_key":"SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc","short_id":"ab"}},"multiplex":{"enabled":false}}`,
		"shadowsocks":  `{"type":"shadowsocks",` + dial + `,"method":"aes-256-gcm","password":"p","plugin":"obfs-local;obfs=http;obfs-host=a.example.com"}`,
		"hysteria":     `{"type":"hysteria",` + dial + `,"obfs":"o","auth_str":"p",` + quicTLS + `,` + quic + `}`,
		"hysteria2":    `{"type":"hysteria2",` + dial + `,"password":"p","server_ports":["2000:3000"],"hop_interval":"20s","hop_interval_max":"40s","obfs":{"type":"salamander","password":"o","min_packet_size":0,"max_packet_size":0},` + quicTLS + `,` + quic + `}`,
		"gecko":        `{"type":"hysteria2",` + dial + `,"password":"p","hop_interval_max":"40s","obfs":{"type":"gecko","password":"o","min_packet_size":100,"max_packet_size":1200},` + quicTLS + `}`,
		"tuic":         `{"type":"tuic",` + dial + `,"uuid":` + id + `,"password":"p","congestion_control":"bbr","udp_relay_mode":"native",` + quicTLS + `,` + quic + `}`,
		"juicity":      `{"type":"juicity",` + dial + `,"uuid":` + id + `,"password":"p",` + quicTLS + `}`,
		"anytls":       `{"type":"anytls",` + dial + `,"tcp_fast_open":true,"password":"p","min_idle_session":0,` + tls + `}`,
		"trusttunnel":  `{"type":"trusttunnel",` + dial + `,"username":"u","password":"p","quic":true,"quic_congestion_control":"bbr",` + tls + `}`,
		"trusttunnel2": `{"type":"trusttunnel",` + dial + `,"username":"u","password":"p","health_check":true,"tls":{"enabled":true,"server_name":"a.example.com"}}`,
		"http":         `{"type":"http",` + dial + `,"username":"u","password":"p","headers":{"X-A":"b"},"version":3,"disable_version_fallback":true,` + tls + `}`,
		"socks":        `{"type":"socks",` + dial + `,"username":"u","password":"p","version":"4a","uot":true}`,
		"phobos socks": `{"type":"socks",` + dial + `,"username":"u","password":"p","phobos_key":"k","phobos_masking":"STUN","phobos_media_ssrc":77}`,
		"ssh":          `{"type":"ssh",` + dial + `,"user":"u","password":"p"}`,
		"mieru":        `{"type":"mieru",` + dial + `,"transport":"TCP","username":"u","password":"p","multiplexing":"MULTIPLEXING_LOW"}`,
		"snell":        `{"type":"snell",` + dial + `,"version":4,"psk":"p","obfs_mode":"http","obfs_host":"a.example.com"}`,
		"shadowsocksr": `{"type":"shadowsocksr",` + dial + `,"method":"aes-256-cfb","password":"p","protocol":"origin","obfs":"plain"}`,
		"shadowtls":    `{"type":"shadowtls",` + dial + `,"version":3,"password":"p",` + tls + `}`,
		"dnstt":        `{"type":"dnstt","tag":"s","mode":"dnstt","domain":"t.example.com","public_key":"` + strings.Repeat("ab", 32) + `","socks":{"username":"u","password":"p"},"resolvers":["1.1.1.1","tls://dns.google","system"],"resolver_list":4,"tcp_fallback":true}`,
		"masterdns":    `{"type":"masterdns","tag":"s","domain":["t.example.com"],"mode":"socks5","encryption_method":"xor","encryption_key":"k","resolvers":["1.1.1.1","9.9.9.0/30"],"resolver_list":4,"mtu":{"auto_remove_low":false}}`,
		"wireguard":    wg(""),
		"amnezia":      wg(`"amnezia_wg":{"jc":4,"jmin":10,"jmax":50},`),
		"openconnect":  `{"type":"openconnect",` + dial + `,"server_path":"grp","flavor":"anyconnect","username":"u","password":"p","otp_profile_id":1,"only_advertised_routes":true,"tunnel_dns":""}`,
		"openvpn":      string(text),
		"xray xdns": `{"tag":"s","protocol":"vless","settings":{"address":"203.0.113.9","port":53,"id":` + id + `,"encryption":"none"},"mux":{"enabled":true,"concurrency":4},` +
			`"streamSettings":{"network":"kcp","security":"none","sockopt":{"interface":"eth7"},"xdnsResolvers":["9.9.9.9","https://dns.google/dns-query"],"xdnsResolverList":3,` +
			`"finalmask":{"udp":[{"type":"xdns","settings":{"domains":["t.example.com"],"resolvers":[]}}]}}}`,
	}
}

// xrayAfter is a chain of the first hop and a server only Xray can reach, which goes back into the core for that hop.
func xrayAfter(first string) (rlios.Profile, error) {
	hop, err := rlios.ParseText(first)
	if err != nil {
		return rlios.Profile{}, err
	}
	last, err := rlios.ParseLink("vless://b831381d-6324-4d53-ad4f-8cda48b30811@x.example.com:443?type=xhttp&path=%2Fx&security=tls&sni=x.example.com#x")
	if err != nil {
		return last, err
	}
	return rlios.NewGroup("chain", "", []rlios.Profile{hop[0], last})
}

// check builds a tunnel config for p and runs both core checkers on it.
func check(p rlios.Profile) error {
	if err := checkWith(p, rlios.DefaultSettings()); err != nil {
		return err
	}
	// Every DNS and routing switch on, a second server for a rule beside the profile's.
	settings := rlios.DefaultSettings()
	second, err := rlios.ParseLink("trojan://pw@second.example.com:443?sni=second.example.com#second")
	if err != nil {
		return err
	}
	settings.DNS = rlios.DNSSettings{RemoteNoIPv6: true, DirectNoIPv6: true, Local: "1.1.1.1", FakeIP: true, Hosts: []string{"10.0.0.5 nas.lan"},
		Rules: []rlios.DNSRule{{Sites: []string{"example.org", "geosite:youtube"}, Server: "tls://dns.google"}}, Persist: true,
		Optimistic: true, OptimisticTimeout: "1h", Capacity: 4096, Timeout: "5s", Reverse: true, Final: "direct"}
	settings.Adblock, settings.BlockQUIC, settings.SniffOverride, settings.NTP = true, true, true, true
	settings.RuleSetMirror, settings.RuleSetHours, settings.ResolveStrategy = 1, 24, "prefer_ipv4"
	settings.RouteServers = map[string]rlios.RouteServer{"S": {Profile: second}}
	settings.RouteProfile = &rlios.ProviderRoute{GlobalProxy: true, Rules: []rlios.RouteRule{
		{Name: "a", Action: "proxy", Server: "S", DomainSuffix: []string{"a.com"}, NetworkType: []string{"wifi", "cellular"}, TLSFragment: true},
		{Name: "b", Action: "direct", RuleSet: []string{"geosite-ru"}, IPVersion: 4, Expensive: true, OverrideAddress: "b.com", OverridePort: 443},
		{Name: "c", Action: "direct", RuleSet: []string{"geosite-ru", "geoip-ru"}},
		{Name: "d", Action: "block", Domain: []string{"c.com"}, RejectMethod: "drop"},
	}}
	if err := checkWith(p, settings); err != nil {
		return fmt.Errorf("every setting on: %w", err)
	}
	// The global WARP behind the server, a rule past it, and the lists the app carries.
	for _, link := range []string{masqueSample(), wireguardWarp} {
		warp, err := rlios.ParseLink(link)
		if err != nil {
			return err
		}
		settings = rlios.DefaultSettings()
		settings.Warp, settings.BundledRuleSets = &warp, []string{"geosite-ru"}
		settings.RouteProfile = &rlios.ProviderRoute{GlobalProxy: true, Rules: []rlios.RouteRule{
			{Name: "past", Action: "warp_bypass", DomainSuffix: []string{"a.com"}},
			{Name: "ru", Action: "direct", RuleSet: []string{"geosite-ru"}},
		}}
		if err := checkWith(p, settings); err != nil {
			if warp.Type == "wireguard" && strings.Contains(err.Error(), "MASQUE") {
				continue // a server without UDP: the message tells the user to take the other WARP
			}
			return fmt.Errorf("behind %s WARP: %w", warp.Type, err)
		}
	}
	return nil
}

const wireguardWarp = "wireguard://aGVsbG9oZWxsb2hlbGxvaGVsbG9oZWxsb2hlbGxvaGU%3D@engage.cloudflareclient.com:2408?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&address=172.16.0.2%2F32&mtu=1280"

// masqueServer is 3x-ui's link to a MASQUE server with a sign-in.
func masqueServer(alpn string) string {
	headers := `{"Authorization":"Basic ` + base64.StdEncoding.EncodeToString([]byte("user:pw")) + `"}`
	return "masque://m.example.com:443?path=%2Fmasque&sni=m.example.com&alpn=" + alpn + "&headers=" + url.QueryEscape(headers) + "#own"
}

func checkWith(p rlios.Profile, settings rlios.Settings) error {
	// Routing features ride along so their config is checked too.
	settings.DirectRU = true
	settings.RuleSets = []rlios.RuleSet{{Name: "ads", URL: "https://example.com/ads.srs", Action: "block"}}
	settings.Stats, settings.APISecret, settings.DashboardPath = true, "check-secret", "/tmp/sb-dashboard"
	if settings.RouteProfile == nil {
		settings.ProviderRoute, _ = rlios.ParseProviderRoute(`{"GlobalProxy":false,"DirectSites":["geosite:category-ru","domain:ya.ru"],"DirectIp":["geoip:private"],"BlockSites":["regexp:^ads\\."]}`)
	}
	run, err := rlios.BuildConfig(p, settings)
	if err != nil {
		return err
	}
	port := 42000
	if err := run.AssignBridgePorts(func() (int, error) { port++; return port, nil }); err != nil {
		return err
	}
	core, _ := json.Marshal(run.Core)
	if err := mobile.CheckConfig(string(core)); err != nil {
		return err
	}
	if run.Xray != nil {
		x, _ := json.Marshal(run.Xray)
		return mobile.CheckXrayConfig(string(x))
	}
	return nil
}

// ovpnSample is a client config with a real self-signed CA and a tls-crypt key.
func ovpnSample() string {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rlcheck CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	secret := make([]byte, 256)
	_, _ = rand.Read(secret)
	var static strings.Builder
	static.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	for i := 0; i < 256; i += 16 {
		static.WriteString(hex.EncodeToString(secret[i:i+16]) + "\n")
	}
	static.WriteString("-----END OpenVPN Static key V1-----\n")
	return "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nremote vpn2.example.com 443 tcp\n" +
		"cipher AES-256-GCM\nauth SHA256\nremote-cert-tls server\n<auth-user-pass>\nuser\npass\n</auth-user-pass>\n" +
		"<ca>\n" + string(ca) + "</ca>\n<tls-crypt>\n" + static.String() + "</tls-crypt>\n"
}

// matchList reads the list that stands for one not downloaded yet, as the core will.
func matchList() error {
	set, err := srs.Read(bytes.NewReader(rlios.MatchRuleSet()), true)
	if err != nil {
		return err
	}
	rules := set.Options.Rules
	if len(rules) != 1 || !rules[0].DefaultOptions.Invert || len(rules[0].DefaultOptions.DomainKeyword) != 1 {
		return fmt.Errorf("the list that matches everything reads as %+v", rules)
	}
	return nil
}

func main() {
	if err := matchList(); err != nil {
		fmt.Println("FAIL match list:", err)
		os.Exit(1)
	}
	links := []string{
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&sni=www.microsoft.com&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=abcd&flow=xtls-rprx-vision#r",
		"vless://11111111-2222-3333-4444-555555555555@1.2.3.4:8443?type=ws&security=tls&host=cdn.example.com&path=%2Fws%3Fed%3D2048",
		"vless://11111111-2222-3333-4444-555555555555@x.example.com:443?type=xhttp&security=reality&sni=www.apple.com&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=ab&mode=packet-up&path=%2Fxh",
		"vless://11111111-2222-3333-4444-555555555555@x.example.com:443?type=xhttp&security=tls&sni=x.example.com&mode=auto&path=%2Fxh&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A%228%22%7D%7D",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"vm","add":"vm.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"grpc","path":"svc","tls":"tls","sni":"sni.example.com"}`)),
		"trojan://pass@t.example.com:443#t",
		"trojan://pass@t.example.com:443?sni=t.example.com&tls_fragment=segment&tls_record_fragment=true&tls_fragment_fallback_delay=300ms#fragment",
		"trojan://pass@t.example.com:443?sni=t.example.com&tls_fragment=record#record",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=a.example.com&fp=none&flow=none&packetEncoding=none&alpn=h2",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=a.example.com&fp=Chrome&ech=cloudflare-ech.com%2Bhttps%3A%2F%2F1.1.1.1%2Fdns-query&pcs=AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99&cs=TLS_AES_128_GCM_SHA256,TLS_BAD",
		"vless://11111111-2222-3333-4444-555555555555@example.com:80?type=tcp&headerType=http&host=a.com,b.com&path=/a,/b",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=kcp&headerType=wechat-video&seed=s33d&mtu=1300&tti=20",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=kcp&headerType=dtls",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls&sni=a.example.com&fp=none&cs=TLS_AES_128_GCM_SHA256&pcs=aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899&encryption=None",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls&sni=a.example.com&ech=1&flow=xtls-rprx-vision",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&headerType=http&sni=a.example.com&host=a.com",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls&ech=-_8&flow=xtls-rprx-vision",
		"vmess://11111111-2222-3333-4444-555555555555@vm.example.com:443?type=ws&security=tls&encryption=AES-128-GCM&path=%2Fw&ed=2048",
		"hysteria2://a:b@hy.example.com:443,20000-30000/?sni=real.example.com&obfs=GECKO&obfs-password=xyz&min_packet_size=100&max_packet_size=1200&hop_interval=30&upmbps=55Mbps&downmbps=100&fp=chrome&pinSHA256=aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99&bbr_profile=standard",
		"hysteria://hy.example.com:443?auth=x&upmbps=10&downmbps=50&peer=a.com&mport=500,1000-2000&fp=chrome&recv_window=15728640",
		"tuic://11111111-2222-3333-4444-555555555555:pw@tu.example.com:443?congestion_control=BBR&udp_over_stream=true&udp_relay_mode=quic&heartbeat=10s&disable_sni=1&fp=chrome&alpn=h3",
		"anytls://pw@a.example.com:443?sni=a.example.com&idle_session_timeout=30&min_idle_session=2&fp=none",
		"https://:token@proxy.example.com:443?sni=a.example.com",
		"ss://" + b64("aes-256-gcm:secret") + "@ss.example.com:8388#ss1",
		"ss://" + b64("aes-128-gcm:x") + "@h.example:80?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com",
		"hysteria2://secret@hy.example.com:20000-30000/?sni=real.example.com&obfs=salamander&obfs-password=xyz&insecure=1",
		"hysteria://hy.example.com:443?auth=x&upmbps=10&downmbps=50&peer=a.com",
		"tuic://11111111-2222-3333-4444-555555555555:pw@tu.example.com:443?congestion_control=bbr&alpn=h3&udp_relay_mode=quic",
		"socks5://u:p@1.2.3.4:1080",
		"http://user:pw@proxy.example.com:3128",
		"http://proxy.example.com:3128?path=%2Fproxy",
		"https://proxy.example.com:443?http_version=3&disable_version_fallback=true",
		"https://proxy.example.com:443?http_version=2",
		"wireguard://YNXtAzepDqRv9H52osJVDQnznT5AL11eVK3Esi4aaV4=@wg.example.com:51820?publickey=Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=&address=10.0.0.2,fd00::2&reserved=1,2,3&mtu=1280",
		"awg://YNXtAzepDqRv9H52osJVDQnznT5AL11eVK3Esi4aaV4=@1.2.3.4:443?publickey=Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=&address=10.8.0.2/32&jc=4&jmin=40&jmax=70&h1=1234&dns=10.8.0.1,1.1.1.1",
		"phobos://W0ludGVyZmFjZV0KUHJpdmF0ZUtleSA9IFlOWHRBemVwRHFSdjlINTJvc0pWRFFuem5UNUFMMTFlVkszRXNpNGFhVjQ9CkFkZHJlc3MgPSAxMC4wLjAuMi8zMgpbUGVlcl0KUHVibGljS2V5ID0gWjFYWExzS1lrWXh1aVlqSklrUnZ0SUtGZXBDWUhUZ09OK0d3UHE3U09WND0KRW5kcG9pbnQgPSAxMjcuMC4wLjE6MTMyNTUKW2luc3RhbmNlXQp0YXJnZXQgPSAxLjIuMy40OjQ0MwprZXkgPSBzZWNyZXRrZXkKbWFza2luZyA9IFNUVU4K#Phobos%20WG",
		"phobos://W2luc3RhbmNlXQptb2RlID0gc29ja3M1CnRhcmdldCA9IDEuMi4zLjQ6ODQ0MwprZXkgPSBzZWNyZXRrZXkKW3NvY2tzNV0KbG9naW4gPSB1CnBhc3N3b3JkID0gcAo#Phobos%20SOCKS",
		"anytls://pw@a.example.com:443?sni=a.example.com",
		"ssr://" + b64("1.2.3.4:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:"+b64("pw")+"/?remarks="+b64("r")),
		"shadowtls://secret@st.example.com:443?version=3&sni=www.bing.com",
		"juicity://11111111-2222-3333-4444-555555555555:pw@j.example.com:443?sni=j.example.com",
		"snell://psk1@s.example.com:6333?version=4&obfs=http&obfs-host=bing.com&reuse=1",
		"mierus://user:pw@m.example.com?protocol=TCP&port=8964&port=9000-9010&multiplexing=MULTIPLEXING_HIGH",
		"ssh://root:pw@ssh.example.com:2222",
		"tt://u:p@tt.example.com:443?congestion_control=bbr&custom_sni=cdn.example.com",
		"dnst://t.example.com/dnstt/socks?pubkey=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#dnstt",
		"dnst://v.example.com/vaydns/custom?pubkey=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&record-type=txt&idle-timeout=30s#vay",
		"dnst://" + base64.StdEncoding.EncodeToString([]byte(`{"tag":"json","transport":{"type":"dnstt","domain":"j.example.com","pubkey":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},"backend":{"type":"ssh","user":"u","password":"p"},"resolvers":["8.8.8.8","tls://dns.google","https://1.1.1.1/dns-query"]}`)),
		"dnst://m.example.com/masterdns/socks?mkey=secretkey&encryption=2#mdns",
		masqueSample(),
		masqueServer("h3"), masqueServer("h2"),
		"socks5://u:p@192.168.1.1:1080?gateway=1#gateway",
		"socks5://:1080?gateway=1#gateway-only",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"mux","add":"vm.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","path":"/w","tls":"tls","sni":"sni.example.com","rawlineExtra":"mux=true&mux_protocol=h2mux&mux_max_connections=4&mux_min_streams=2&mux_padding=true&brutal_enabled=true&brutal_up_mbps=20&brutal_down_mbps=50&globalPadding=true&authenticatedLength=true"}`)),
		"mierus://user:pw@m.example.com?protocol=TCP&port=8964&traffic-pattern=CCoQAQ",
		wireguardWarp,
		// What a link may set besides the usual, down to the values Xray refuses as written.
		"vless://11111111-2222-3333-4444-555555555555@x.example.com:443?type=xhttp&security=reality&sni=a.example.com&fp=edge&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=ab&path=%2Fown&headers=X-A%7Cb%7CHost%7Ch.example.com&x_padding_bytes=100-1000&no_grpc_header=1&sc_max_each_post_bytes=500000&sc_min_posts_interval_ms=10-20&max_connections=2-3&max_reuse_times=5&max_request_times=600-900&max_reusable_secs=1800-3000&keep_alive_period=30&extra=" +
			url.QueryEscape(`{"path":"/theirs","noSSEHeader":"true","sessionPlacement":"header","sessionKey":"X-S"}`),
		"vless://11111111-2222-3333-4444-555555555555@x.example.com:443?type=ws&security=tls&sni=a.example.com&vcn=b.example.com&fp=chrome_psk&headers=X-A%7Cb%7CHost%7Ch.example.com&heartbeat_period=15&ed=2048",
		"vless://11111111-2222-3333-4444-555555555555@x.example.com:443?type=httpupgrade&security=tls&sni=a.example.com&vcn=b.example.com&fp=hellonobody&headers=X-A%7Cb&ed=2048&path=%2Fu",
		"awg://YNXtAzepDqRv9H52osJVDQnznT5AL11eVK3Esi4aaV4=@1.2.3.4:443?publickey=Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=&address=10.8.0.2/32&jc=4&jmin=40&jmax=70&i1=%3Cb+0x0102%3E%3Ct%3E&keepalive=22-30",
		"wireguard://YNXtAzepDqRv9H52osJVDQnznT5AL11eVK3Esi4aaV4=@1.2.3.4:443?publickey=Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=&address=10.8.0.2/32&keepalive=22-30",
		"ss://" + b64("aes-256-gcm:secret@ss.example.com:8388?mux=true&mux_protocol=h2mux"),
		"trojan://pw@t.example.com:443?security=tls&sni=t.example.com&mux=true&mux_max_connections=4",
		"ssh://root:pw@ssh.example.com:2222?host_key_algorithms=" + b64("ssh-ed25519") + "-" + b64("rsa-sha2-256"),
	}
	failed := 0
	for _, link := range links {
		profiles, err := rlios.ParseText(link)
		if err != nil {
			fmt.Println("PARSE FAIL", link[:20], err)
			failed++
			continue
		}
		p := profiles[0]
		run, err := rlios.BuildConfig(p, rlios.DefaultSettings())
		if err != nil {
			fmt.Println("BUILD FAIL", p.Type, err)
			failed++
			continue
		}
		bridge := 40000
		_ = run.AssignBridgePorts(func() (int, error) { bridge++; return bridge, nil })
		core, _ := json.Marshal(run.Core)
		if err := mobile.CheckConfig(string(core)); err != nil {
			fmt.Println("CORE FAIL", p.Type, err)
			failed++
			continue
		}
		if run.Xray != nil {
			x, _ := json.Marshal(run.Xray)
			if err := mobile.CheckXrayConfig(string(x)); err != nil {
				fmt.Println("XRAY FAIL", p.Type, err)
				failed++
				continue
			}
		}
		fmt.Println("ok", p.Type, p.Xray != nil)
	}
	// Groups and an OpenVPN file go through the same checkers.
	var parsed []rlios.Profile
	for _, link := range links[:8] {
		if profiles, err := rlios.ParseText(link); err == nil {
			parsed = append(parsed, profiles[0])
		}
	}
	extra := map[string]func() (rlios.Profile, error){
		"masque-client": func() (rlios.Profile, error) { return rlios.ParseLink(masqueServer("h3")) },
		"wireguard":     func() (rlios.Profile, error) { return rlios.ParseLink(wireguardWarp) },
		"masque-client without context ids": func() (rlios.Profile, error) {
			p, err := rlios.ParseLink(masqueServer("h3"))
			if err == nil {
				p.Outbound["capsule_include_context_id"] = false
			}
			return p, err
		},
		"masque opened through a server": func() (rlios.Profile, error) {
			first, err := rlios.ParseLink("hysteria2://p@hy.example.com:443?sni=a.example.com")
			if err != nil {
				return first, err
			}
			warp, err := rlios.ParseLink(masqueSample() + "&detour_handshake_only=true")
			if err != nil {
				return warp, err
			}
			return rlios.NewGroup("chain", "", []rlios.Profile{first, warp})
		},
		"vless":               func() (rlios.Profile, error) { return parsed[0], nil },
		"xray":                func() (rlios.Profile, error) { return parsed[2], nil },
		"xray after a server": func() (rlios.Profile, error) { return xrayAfter("hysteria2://p@hy.example.com:443?sni=a.example.com") },
		"xray after a DPI bypass": func() (rlios.Profile, error) {
			return xrayAfter(`{"type":"dpi","tag":"z","engine":"byedpi","strategy":"-s1+s"}`)
		},
		"xray after NoDPI": func() (rlios.Profile, error) {
			return xrayAfter(`{"type":"dpi","tag":"z","engine":"nodpi","strategy":"--no-blacklist"}`)
		},
		// The resolvers as the form writes them.
		"xdns": func() (rlios.Profile, error) {
			list, err := rlios.ParseText(`{"protocol":"vless","settings":{"vnext":[{"address":"203.0.113.9","port":53,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]},"streamSettings":{"network":"mkcp","security":"none","finalmask":{"udp":[{"type":"xdns","settings":{"domains":["t.example.com"],"resolvers":["t.example.com+udp://9.9.9.9:53"]}}]}}}`)
			if err != nil {
				return rlios.Profile{}, err
			}
			p := list[0]
			b, _ := json.Marshal(p)
			out, err := rlios.ProfileWithResolvers(string(b), "8.8.8.8\n1.1.1.1:53")
			if err != nil {
				return p, err
			}
			err = json.Unmarshal([]byte(out), &p)
			return p, err
		},
		// As sing-box's own ShadowTLS example has it: the Shadowsocks outbound names no server.
		"shadowsocks over shadowtls": func() (rlios.Profile, error) {
			out, err := rlios.ParseLinks(`{"outbounds":[{"type":"shadowsocks","tag":"ss","method":"2022-blake3-aes-128-gcm","password":"8JCsPssfgS8tiRwiMlhARg==","detour":"st"},
				{"type":"shadowtls","tag":"st","server":"st.example.com","server_port":443,"version":3,"password":"p","tls":{"enabled":true,"server_name":"www.apple.com"}}]}`)
			var list []rlios.Profile
			if err == nil {
				err = json.Unmarshal([]byte(out), &list)
			}
			if err != nil || len(list) == 0 || len(list[0].Members) != 2 {
				return rlios.Profile{}, fmt.Errorf("no chain: %s %v", out, err)
			}
			return list[0], nil
		},
		"xray chain": func() (rlios.Profile, error) {
			hop := func(tag, extra string) string {
				return `{"tag":"` + tag + `","protocol":"vless","settings":{"vnext":[{"address":"` + tag + `.example.com","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/x"}` + extra + `}}`
			}
			out, err := rlios.ParseLinks(`{"remarks":"two hops","outbounds":[` + hop("exit", `,"sockopt":{"dialerProxy":"entry"}`) + "," + hop("entry", "") + `]}`)
			var list []rlios.Profile
			if err == nil {
				err = json.Unmarshal([]byte(out), &list)
			}
			for _, old := range []string{
				`{"protocol":"trojan","settings":{"servers":[{"address":"t.example.com","port":443,"password":"p"}]},"streamSettings":{"security":"tls"}}`,
				`{"protocol":"shadowsocks","settings":{"servers":[{"address":"s.example.com","port":443,"method":"aes-256-gcm","password":"p"}]}}`,
				`{"protocol":"socks","settings":{"servers":[{"address":"k.example.com","port":1080,"users":[{"user":"u","pass":"p"}]}]}}`,
				`{"protocol":"vmess","settings":{"vnext":[{"address":"m.example.com","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","security":"auto"}]}]}}`,
			} {
				var one []rlios.Profile
				text, err := rlios.ParseLinks("[" + old + "]")
				if err == nil {
					err = json.Unmarshal([]byte(text), &one)
				}
				if err == nil {
					err = check(one[0])
				}
				if err != nil {
					return rlios.Profile{}, fmt.Errorf("%s: %w", old, err)
				}
			}
			if err != nil || len(list) != 1 {
				return rlios.Profile{}, fmt.Errorf("%d servers: %v", len(list), err)
			}
			return list[0], nil
		},
		"chain": func() (rlios.Profile, error) {
			return rlios.NewGroup("chain", "", []rlios.Profile{parsed[2], parsed[5], parsed[6]})
		},
		"urltest": func() (rlios.Profile, error) { return rlios.NewGroup("urltest", "", parsed) },
		"urltest with the stall check": func() (rlios.Profile, error) {
			p, err := rlios.NewGroup("urltest", "", parsed)
			p.StallCheck = true
			return p, err
		},
		"qwdtt": func() (rlios.Profile, error) {
			rlios.RegisterCarrier("qwdtt", func() rlios.Carrier { return linkedCarrier{} })
			rlios.RegisterCarrier("sstp", func() rlios.Carrier { return linkedCarrier{} })
			return rlios.ParseLink("qwdtt://config?peer=203.0.113.7:56000&pass=pw&hashes=abc,def&mode=wg&workers=27#q")
		},
		"sstp": func() (rlios.Profile, error) {
			rlios.RegisterCarrier("sstp", func() rlios.Carrier { return linkedCarrier{} })
			return rlios.ParseLink("sstp://u:p@vpn.example.com?sni=a.example.com#s")
		},
		"freeturn": func() (rlios.Profile, error) {
			rlios.RegisterCarrier("freeturn", func() rlios.Carrier { return linkedCarrier{} })
			return rlios.ParseLink("freeturn://" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"provider":"direct","peer":"198.51.100.4:56000","mode":"tcp"}`)))
		},
		"olcrtc": func() (rlios.Profile, error) {
			rlios.RegisterCarrier("olcrtc", func() rlios.Carrier { return linkedCarrier{} })
			return rlios.ParseLink("olcrtc://jitsi?datachannel@meet.example.com/room#" + strings.Repeat("ab", 32))
		},
		"openfluxkey": func() (rlios.Profile, error) {
			rlios.RegisterCarrier("openfluxkey", func() rlios.Carrier { return linkedCarrier{} })
			return rlios.ParseLink("openflux://import?data=" + base64.RawURLEncoding.EncodeToString([]byte(`{"transport":"yandex","doc_url":"https://docs.example.com/d"}`)))
		},
		"openvpn with every directive": func() (rlios.Profile, error) {
			profiles, err := rlios.ParseText(strings.Replace(ovpnSample(), "443 tcp", "443", 1) + "topology subnet\nroute 192.168.1.0 255.255.255.0 10.8.0.1\nroute-ipv6 fd00::/64\nroute-metric 5\n" +
				"route-nopull\npull-filter ignore \"route-ipv6\"\nredirect-gateway def1 ipv6 bypass-dhcp\nblock-ipv6\nkeepalive 10 60\nreneg-sec 3600\n" +
				"reneg-bytes 1000000\nreneg-pkts 1000\ntls-timeout 2\nhand-window 60\nmssfix 1300 mtu\nfragment 1300\nreplay-window 128 30\ntun-mtu 1400\n" +
				"remote-cert-eku \"TLS Web Server Authentication\"\nremote-cert-ku 0xa0 88\nns-cert-type server\ntls-cert-profile preferred\n" +
				"tls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384:TLS-RSA-WITH-RC4-128-SHA\ntls-groups X25519:secp256r1\nexplicit-exit-notify 2\n" +
				"auth-retry interact\nstatic-challenge \"Code\" 1\n")
			if err != nil {
				return rlios.Profile{}, err
			}
			return profiles[0], nil
		},
		"openvpn": func() (rlios.Profile, error) {
			profiles, err := rlios.ParseText(ovpnSample())
			if err != nil {
				return rlios.Profile{}, err
			}
			return profiles[0], nil
		},
	}
	// As Rawline shares them, by rawline://add: its own storage, with keys the core refuses.
	for name, text := range storedSamples() {
		text := text
		extra["stored "+name] = func() (rlios.Profile, error) {
			list, err := rlios.ParseText("rawline://add/" + b64(text))
			if err != nil {
				return rlios.Profile{}, err
			}
			return list[0], nil
		}
	}
	// Every protocol with its fields filled, the file Rawline and RawlineMobile check too.
	text, err := os.ReadFile("cmd/rlcheck/profile_formats.json")
	if err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
	var formats []struct {
		Name    string
		Profile json.RawMessage
	}
	_ = json.Unmarshal(text, &formats)
	for _, f := range formats {
		list, err := rlios.ParseText("rawline://add/" + b64(string(f.Profile)))
		// Refused by design or a transport of our own, both tested in rlios. Naive is a library of the iOS build, not of this one.
		if err != nil || list[0].Carrier != nil || list[0].Outbound["type"] == "naive" {
			continue
		}
		extra["format "+f.Name] = func() (rlios.Profile, error) { return list[0], nil }
	}
	if len(formats) < 50 {
		fmt.Println("FAIL", len(formats), "profiles in profile_formats.json")
		failed++
	}
	for name, make := range extra {
		p, err := make()
		if err == nil {
			err = check(p)
		}
		if err != nil {
			fmt.Println("FAIL", name, err)
			failed++
		} else {
			fmt.Println("ok", name)
		}
	}

	// All of them in one probe config, as the app's ping test builds it.
	var all []rlios.Profile
	for _, link := range links {
		if profiles, err := rlios.ParseText(link); err == nil {
			all = append(all, profiles[0])
		}
	}
	probe, skipped, err := rlios.BuildProbeConfig(all, rlios.DefaultSettings())
	port := 41000
	if err == nil {
		err = probe.AssignBridgePorts(func() (int, error) { port++; return port, nil })
	}
	if err == nil {
		core, _ := json.Marshal(probe.Core)
		err = mobile.CheckConfig(string(core))
	}
	if err == nil && probe.Xray != nil {
		x, _ := json.Marshal(probe.Xray)
		err = mobile.CheckXrayConfig(string(x))
	}
	if err != nil || len(skipped) > 0 {
		fmt.Println("PROBE FAIL", err, skipped)
		failed++
	} else {
		fmt.Println("ok probe config with", len(all), "profiles")
	}
	if failed > 0 {
		os.Exit(1)
	}
}
