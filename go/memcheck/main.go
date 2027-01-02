// Measures what the iOS extension's core holds in memory under load, protocol by protocol, against a server
// of its own in another process. CI copies this into RawlineCore/cmd/memcheck after prepare_core_ios.sh.
//
// The load is what a phone does at its worst: many downloads at once whose readers stopped reading (paused
// videos, an app in the background), a few that run, and uploads. A transport that lets the server send
// megabytes ahead for each of them passes the 50 MB iOS gives a VPN process, and iOS kills the tunnel.
package main

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	singjson "github.com/sagernet/sing/common/json"

	"golang.org/x/crypto/ssh"

	_ "RawlineCore/internal/distro/all"
	"RawlineCore/internal/obfs"
	"RawlineCore/internal/xray"
	"RawlineCore/rlios"
)

const id = "11111111-2222-3333-4444-555555555555"

type sample struct {
	name, link string
	xray, box  map[string]any // the server's side
	endpoint   bool           // box is an endpoint, and its own address is what the client asks for
	ssh        bool           // an SSH server of our own
	serve      func()         // any other one
	more       []any          // the server's other inbounds
	outside    bool           // it lets nobody at the loopback: the address asked for is one of the documentation's
	text       string         // what is imported when it is no link
	group      int            // so many of the link behind an auto-select, as an Xray balancer comes in
	stall      bool           // that auto-select has the check for freezing servers
	relay      bool           // its server is a program of its own (relay.go), which reaches the address outside
	turns      string         // samples with the same word here take turns: their servers would be in each other's way
	program    string         // memcheck of $SERVERS that has its library: all of that process counts
	account    string         // the account its TURN is of
	set        map[string]any // settings of the transport beside the link's
	unread     bool           // nobody reads what is uploaded
	seconds    int            // each stage takes so long, when 3 is too little for its speed
	first      string         // the server before it in a chain
	held       bool           // it is also tested while connected (held.go)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func samples(dir, pin string, port int) []sample {
	tls := map[string]any{"certificates": []any{map[string]any{
		"certificateFile": filepath.Join(dir, "cert.pem"), "keyFile": filepath.Join(dir, "key.pem")}}}
	boxTLS := map[string]any{"enabled": true, "server_name": "a.test",
		"certificate_path": filepath.Join(dir, "cert.pem"), "key_path": filepath.Join(dir, "key.pem")}
	vless := func(network string, settings map[string]any, alpn ...string) map[string]any {
		t := map[string]any{}
		for k, v := range tls {
			t[k] = v
		}
		if len(alpn) > 0 {
			t["alpn"] = alpn
		}
		stream := map[string]any{"network": network, "security": "tls", "tlsSettings": t}
		for k, v := range settings {
			stream[k] = v
		}
		return map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": id}}, "decryption": "none"}, "streamSettings": stream}
	}
	base := fmt.Sprintf("vless://%s@127.0.0.1:%d?security=tls&sni=a.test&pcs=%s", id, port, pin)
	xh := map[string]any{"xhttpSettings": map[string]any{"path": "/x"}}
	user := []any{map[string]any{"username": "u", "password": "pw"}}
	named := []any{map[string]any{"name": "u", "password": "pw"}}
	in := func(kind string, more map[string]any) map[string]any {
		out := map[string]any{"type": kind, "tag": "in", "listen": "127.0.0.1", "listen_port": port}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	kcp := vless("kcp", map[string]any{"kcpSettings": map[string]any{}})
	kcp["streamSettings"].(map[string]any)["security"] = "none"
	wgServer, wgClient := wgKey(1), wgKey(2)
	const wgLink = "wireguard://%s@127.0.0.1:%d?publickey=%s&address=10.9.0.2&mtu=1280"
	pemText := func(name string) string {
		text, _ := os.ReadFile(filepath.Join(dir, name))
		return string(text)
	}
	vpn := func(kind string, more map[string]any) map[string]any {
		out := in(kind, map[string]any{"address": []string{"10.9.0.1/24"}, "users": user, "tls": boxTLS})
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	masque := func(alpn string) string {
		return fmt.Sprintf("masque://127.0.0.1:%d?path=%%2Fm&sni=a.test&insecure=1&alpn=%s&headers=%s", port, alpn, url.QueryEscape(`{"Authorization":"Basic dTpwdw=="}`))
	}
	warpMasque := fmt.Sprintf("masque://%s@127.0.0.1:%d?address=10.9.0.2&network=h3&sni=a.test&insecure=1", url.PathEscape(warpKey()), port)
	warpBox := vpn("masque-server", map[string]any{"path": "/m", "version": []int{3}, "listen_port": port + 8000})
	ovpnTLS := map[string]any{"certificate_path": filepath.Join(dir, "cert.pem"), "key_path": filepath.Join(dir, "key.pem"), "verify_client_certificate": "none"}
	ovpn := func(network string) string {
		return fmt.Sprintf("client\ndev tun\nproto %s\nremote 127.0.0.1 %d\ncipher AES-256-GCM\n<auth-user-pass>\nu\npw\n</auth-user-pass>\n<ca>\n%s</ca>\n",
			network, port, pemText("cert.pem"))
	}
	white := func(kind string, server map[string]any, more map[string]any) string {
		profile := map[string]any{"name": kind, "server": server, "resolvers": []string{fmt.Sprintf("127.0.0.1:%d", port)}}
		for k, v := range more {
			profile[k] = v
		}
		return kind + "://" + base64.StdEncoding.EncodeToString(must(json.Marshal(map[string]any{"schema": "whitedns.profile", "import_type": kind, "profile": profile})))
	}
	mux := func(protocol string, port int) string {
		return fmt.Sprintf(`{"outbounds":[{"type":"shadowsocks","tag":"ss","method":"aes-128-gcm","password":"pw","server":"127.0.0.1","server_port":%d,
			"multiplex":{"enabled":true,"protocol":"%s","max_connections":2,"min_streams":4}}]}`, port, protocol)
	}
	muxed := in("shadowsocks", map[string]any{"method": "aes-128-gcm", "password": "pw", "multiplex": map[string]any{"enabled": true}})
	const ssKey = "8JCsPssfgS8tiRwiMlhARg=="
	list := []sample{
		{name: "openvpn udp", text: ovpn("udp"), endpoint: true, box: vpn("openvpn-server", map[string]any{"network": "udp", "tls": ovpnTLS})},
		{name: "openvpn tcp", text: ovpn("tcp"), endpoint: true, box: vpn("openvpn-server", map[string]any{"network": "tcp", "tls": ovpnTLS})},
		{name: "sstp", link: fmt.Sprintf("sstp://u:pw@127.0.0.1:%d?sni=a.test&insecure=1", port), endpoint: true, box: vpn("sstp-server", nil)},
		{name: "shadowtls", text: fmt.Sprintf(`{"outbounds":[{"type":"shadowsocks","tag":"ss","method":"2022-blake3-aes-128-gcm","password":"%s","detour":"st"},
			{"type":"shadowtls","tag":"st","server":"127.0.0.1","server_port":%d,"version":3,"password":"pw","tls":{"enabled":true,"server_name":"a.test","insecure":true}}]}`, ssKey, port),
			serve: func() { tlsSite(dir, port+7000) },
			box: in("shadowtls", map[string]any{"version": 3, "users": named, "detour": "ss",
				"handshake": map[string]any{"server": "127.0.0.1", "server_port": port + 7000}}),
			more: []any{map[string]any{"type": "shadowsocks", "tag": "ss", "method": "2022-blake3-aes-128-gcm", "password": ssKey}}},
		{name: "soar", link: white("soar", map[string]any{"domain": "t.test", "public_key": base64.StdEncoding.EncodeToString(soarKey.Public().(ed25519.PublicKey))},
			map[string]any{"soarSettings": map[string]any{"discovery": false}}), serve: func() { soarServer(port) }},
		{name: "cottendns", link: white("cottendns", map[string]any{"domain": "c.test", "encryption_key": cottenKey, "encryption_method": 5}, nil),
			serve: func() { cottenServer(port) }, outside: true},
		{name: "masterdns", text: fmt.Sprintf(`{"outbounds":[{"type":"masterdns","tag":"m","domain":["m.test"],"encryption_method":"xor","encryption_key":"%s",
			"mode":"socks5","resolvers":["127.0.0.1:%d"]}]}`, cottenKey, port), serve: func() { masterServer(port) }},
		// No smux: its first version has no window of a stream, so one paused download stops its connection anywhere.
		{name: "mux yamux", text: mux("yamux", port), box: muxed},
		{name: "mux h2mux", text: mux("h2mux", port), box: muxed},
		{name: "shadowsocks", link: fmt.Sprintf("ss://%s@127.0.0.1:%d", base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw")), port),
			box: in("shadowsocks", map[string]any{"method": "aes-128-gcm", "password": "pw"})},
		{name: "vmess ws", link: fmt.Sprintf("vmess://%s@127.0.0.1:%d?type=ws&path=%%2Fw&security=tls&sni=a.test&insecure=1", id, port),
			box: in("vmess", map[string]any{"users": []any{map[string]any{"uuid": id}}, "tls": boxTLS, "transport": map[string]any{"type": "ws", "path": "/w"}})},
		{name: "vless raw tls", link: base, xray: vless("raw", nil)},
		{name: "vless h2", link: fmt.Sprintf("vless://%s@127.0.0.1:%d?type=http&path=%%2Fh&security=tls&sni=a.test&insecure=1", id, port),
			box: in("vless", map[string]any{"users": []any{map[string]any{"uuid": id}}, "tls": withALPN(boxTLS, "h2"), "transport": map[string]any{"type": "http", "path": "/h"}})},
		{name: "vless httpupgrade", link: base + "&type=httpupgrade&path=%2Fu", xray: vless("httpupgrade", map[string]any{"httpupgradeSettings": map[string]any{"path": "/u"}})},
		{name: "vless mkcp", link: fmt.Sprintf("vless://%s@127.0.0.1:%d?type=kcp", id, port), xray: kcp},
		{name: "hysteria 1", link: fmt.Sprintf("hysteria://127.0.0.1:%d?auth=pw&upmbps=100&downmbps=100&peer=a.test&insecure=1", port),
			box: in("hysteria", map[string]any{"up_mbps": 100, "down_mbps": 100, "users": []any{map[string]any{"auth_str": "pw"}}, "tls": withALPN(boxTLS, "hysteria")})},
		{name: "trusttunnel h2", link: fmt.Sprintf("tt://u:pw@127.0.0.1:%d?sni=a.test&insecure=1", port),
			box: in("trusttunnel", map[string]any{"users": user, "tls": boxTLS})},
		{name: "trusttunnel h3", link: fmt.Sprintf("tt://u:pw@127.0.0.1:%d?sni=a.test&insecure=1&congestion_control=bbr", port),
			box: in("trusttunnel", map[string]any{"users": user, "tls": boxTLS, "network": "udp"})},
		{name: "mieru tcp", link: fmt.Sprintf("mierus://u:pw@127.0.0.1?protocol=TCP&port=%d", port),
			box: in("mieru", map[string]any{"transport": "TCP", "users": named})},
		{name: "mieru udp", link: fmt.Sprintf("mierus://u:pw@127.0.0.1?protocol=UDP&port=%d", port),
			box: in("mieru", map[string]any{"transport": "UDP", "users": named})},
		{name: "snell", link: fmt.Sprintf("snell://pskpskpskpskpsk1@127.0.0.1:%d?version=4", port),
			box: in("snell", map[string]any{"version": 5, "psk": "pskpskpskpskpsk1"})},
		{name: "socks", link: fmt.Sprintf("socks5://u:pw@127.0.0.1:%d", port), box: in("socks", map[string]any{"users": user})},
		{name: "http", link: fmt.Sprintf("http://u:pw@127.0.0.1:%d", port), box: in("http", map[string]any{"users": user})},
		{name: "ssh", link: fmt.Sprintf("ssh://u:pw@127.0.0.1:%d", port), ssh: true},
		{name: "wireguard", link: fmt.Sprintf(wgLink, url.PathEscape(b64(wgClient.Bytes())), port, url.QueryEscape(b64(wgServer.PublicKey().Bytes()))), endpoint: true,
			box: map[string]any{"type": "wireguard", "tag": "in", "address": []string{"10.9.0.1/32"}, "private_key": b64(wgServer.Bytes()), "listen_port": port, "mtu": 1280,
				"peers": []any{map[string]any{"public_key": b64(wgClient.PublicKey().Bytes()), "allowed_ips": []string{"10.9.0.2/32"}}}}},
		{name: "amneziawg", link: fmt.Sprintf(wgLink, url.PathEscape(b64(wgClient.Bytes())), port, url.QueryEscape(b64(wgServer.PublicKey().Bytes()))) +
			"&jc=5&jmin=50&jmax=1000&s1=30&s2=40&h1=1001&h2=1002&h3=1003&h4=1004", endpoint: true,
			box: map[string]any{"type": "wireguard", "tag": "in", "address": []string{"10.9.0.1/32"}, "private_key": b64(wgServer.Bytes()), "listen_port": port, "mtu": 1280,
				"amnezia_wg": map[string]any{"jc": 5, "jmin": 50, "jmax": 1000, "s1": 30, "s2": 40, "h1": "1001", "h2": "1002", "h3": "1003", "h4": "1004"},
				"peers":      []any{map[string]any{"public_key": b64(wgClient.PublicKey().Bytes()), "allowed_ips": []string{"10.9.0.2/32"}}}}},
		{name: "masque h3", link: masque("h3"), endpoint: true, box: vpn("masque-server", map[string]any{"path": "/m", "version": []int{3}})},
		{name: "masque h2", link: masque("h2"), endpoint: true, box: vpn("masque-server", map[string]any{"path": "/m", "version": []int{2}})},
		// The tunnel is opened through a server and then moves to the phone's own line; the server's side sees to it that it did.
		{name: "warp masque, server first", first: fmt.Sprintf("ss://%s@127.0.0.1:%d", base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw")), port+5000),
			link: warpMasque + "&detour_handshake_only=true", endpoint: true, box: warpBox, serve: func() { cloudflare(dir, port, port+8000, true) },
			more: []any{map[string]any{"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "listen_port": port + 5000, "method": "aes-128-gcm", "password": "pw"}}},
		{name: "warp masque", link: warpMasque, endpoint: true, box: warpBox, serve: func() { cloudflare(dir, port, port+8000, false) }},
		{name: "xhttp h2 packet-up", link: base + "&type=xhttp&path=%2Fx&mode=packet-up", xray: vless("xhttp", xh)},
		{name: "xhttp h2 packet-up, upload unread", link: base + "&type=xhttp&path=%2Fx&mode=packet-up", xray: vless("xhttp", xh), unread: true},
		{name: "xhttp h2 stream-up", link: base + "&type=xhttp&path=%2Fx&mode=stream-up", xray: vless("xhttp", xh)},
		{name: "xhttp h2 stream-one", link: base + "&type=xhttp&path=%2Fx&mode=stream-one", xray: vless("xhttp", xh)},
		{name: "xhttp h3, upload unread", link: base + "&type=xhttp&path=%2Fx&alpn=h3", xray: vless("xhttp", xh, "h3"), unread: true},
		{name: "xhttp h3", link: base + "&type=xhttp&path=%2Fx&alpn=h3", xray: vless("xhttp", xh, "h3")},
		// Nothing of ByeDPI's own but the way an Xray server takes through it: out of Xray, into the core and out again.
		{name: "xhttp h2 stream-up after byedpi", first: byedpi, link: base + "&type=xhttp&path=%2Fx&mode=stream-up", xray: vless("xhttp", xh)},
		{name: "xhttp h3 after byedpi", first: byedpi, link: base + "&type=xhttp&path=%2Fx&alpn=h3", xray: vless("xhttp", xh, "h3")},
		{name: "xhttp h2 stream-up after nodpi", first: nodpi, link: base + "&type=xhttp&path=%2Fx&mode=stream-up", xray: vless("xhttp", xh)},
		{name: "vless grpc", link: base + "&type=grpc&serviceName=g", xray: vless("grpc", map[string]any{"grpcSettings": map[string]any{"serviceName": "g"}}, "h2")},
		{name: "auto-select 30 raw", link: base, xray: vless("raw", nil), group: 30},
		{name: "auto-select 30 raw, stall check", link: base, xray: vless("raw", nil), group: 30, stall: true},
		{name: "auto-select 30 xhttp, stall check", link: base + "&type=xhttp&path=%2Fx&mode=stream-up", xray: vless("xhttp", xh), group: 30, stall: true},
		{name: "auto-select 30 xhttp", link: base + "&type=xhttp&path=%2Fx&mode=stream-up", xray: vless("xhttp", xh), group: 30},
		{name: "vless ws", link: base + "&type=ws&path=%2Fw", xray: vless("ws", map[string]any{"wsSettings": map[string]any{"path": "/w"}})},
		{name: "hysteria2", link: fmt.Sprintf("hysteria2://pw@127.0.0.1:%d?sni=a.test&insecure=1", port),
			box: map[string]any{"type": "hysteria2", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
				"users": []any{map[string]any{"password": "pw"}}, "tls": boxTLS}},
		{name: "tuic", link: fmt.Sprintf("tuic://%s:pw@127.0.0.1:%d?sni=a.test&allow_insecure=1&alpn=h3&congestion_control=bbr", id, port),
			box: map[string]any{"type": "tuic", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
				"users": []any{map[string]any{"uuid": id, "password": "pw"}}, "congestion_control": "bbr",
				"tls": withALPN(boxTLS, "h3")}},
		{name: "anytls", link: fmt.Sprintf("anytls://pw@127.0.0.1:%d?sni=a.test&insecure=1", port),
			box: map[string]any{"type": "anytls", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
				"users": []any{map[string]any{"password": "pw"}}, "tls": boxTLS}},
		{name: "trojan tcp", link: fmt.Sprintf("trojan://pw@127.0.0.1:%d?sni=a.test&allowInsecure=1", port),
			box: map[string]any{"type": "trojan", "tag": "in", "listen": "127.0.0.1", "listen_port": port,
				"users": []any{map[string]any{"password": "pw"}}, "tls": boxTLS}},
	}
	return append(list, relaySamples(dir, port)...)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func wgKey(n byte) *ecdh.PrivateKey {
	k := make([]byte, 32)
	for i := range k {
		k[i] = n + byte(i)
	}
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return must(ecdh.X25519().NewPrivateKey(k))
}

// sshServer forwards direct-tcpip channels, as sshd does.
func sshServer(port int) {
	config := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	config.AddHostKey(must(ssh.NewSignerFromKey(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))))
	l := must(net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)))
	forward := func(ask ssh.NewChannel) {
		var to struct {
			Host     string
			Port     uint32
			From     string
			FromPort uint32
		}
		if ssh.Unmarshal(ask.ExtraData(), &to) != nil {
			_ = ask.Reject(ssh.ConnectionFailed, "request")
			return
		}
		out, err := net.Dial("tcp", net.JoinHostPort(to.Host, strconv.Itoa(int(to.Port))))
		if err != nil {
			_ = ask.Reject(ssh.ConnectionFailed, "dial")
			return
		}
		channel, requests, err := ask.Accept()
		if err != nil {
			out.Close()
			return
		}
		go ssh.DiscardRequests(requests)
		go func() { _, _ = io.Copy(out, channel); out.Close() }()
		_, _ = io.Copy(channel, out)
		channel.Close()
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, channels, requests, err := ssh.NewServerConn(c, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for ask := range channels {
					go forward(ask)
				}
			}()
		}
	}()
}

func withALPN(t map[string]any, alpn string) map[string]any {
	out := map[string]any{"alpn": []string{alpn}}
	for k, v := range t {
		out[k] = v
	}
	return out
}

func certificate(dir string) string {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a.test"}, DNSNames: []string{"a.test"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der := must(x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key))
	_ = os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "key.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(key))}), 0o600)
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// origin sends without an end on GET and swallows a POST, except one to /unread, which nobody reads.
func origin(addr string) {
	go func() {
		c := must(net.ListenPacket("udp", addr))
		packet := make([]byte, 2048)
		for {
			if n, from, err := c.ReadFrom(packet); err == nil {
				_, _ = c.WriteTo(packet[:n], from)
			}
		}
	}()
	block := make([]byte, 64<<10)
	_ = http.ListenAndServe(addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/unread" {
			select {}
		}
		if r.Method == http.MethodPost {
			n, _ := io.Copy(io.Discard, r.Body)
			fmt.Fprint(w, n)
			return
		}
		for {
			if _, err := w.Write(block); err != nil {
				return
			}
		}
	}))
}

func start(core, xrayConfig map[string]any) {
	if xrayConfig != nil {
		instance := must(xray.CreateXrayInstance(string(must(json.Marshal(xrayConfig)))))
		if err := instance.Start(); err != nil {
			panic(err)
		}
	}
	outbounds, endpoints := obfs.Registries() // the extension's: Juicity and what else RawlineCore adds
	ctx := box.Context(context.Background(), include.InboundRegistry(), outbounds, endpoints, include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
	options := must(singjson.UnmarshalExtendedContext[option.Options](ctx, must(json.Marshal(core))))
	if err := must(box.New(box.Options{Context: ctx, Options: options})).Start(); err != nil {
		panic(err)
	}
}

func server(s sample, originAddr string, port int) {
	go origin(originAddr)
	log := map[string]any{"disabled": true}
	if level := os.Getenv("LOG"); level != "" {
		log = map[string]any{"level": level}
	}
	core := map[string]any{"log": log, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}}
	var x map[string]any
	if s.serve != nil {
		s.serve()
	}
	if s.ssh {
		sshServer(port)
	} else if s.endpoint {
		core["endpoints"] = []any{s.box}
	} else if s.box != nil {
		core["inbounds"] = append([]any{s.box}, s.more...)
	} else if s.serve == nil {
		x = map[string]any{"log": map[string]any{"loglevel": "warning"}, "inbounds": []any{s.xray},
			"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}}}
	}
	if s.endpoint {
		core["inbounds"] = append([]any{mixed("kick", port+7000)}, s.more...)
		core["route"] = map[string]any{"rules": []any{map[string]any{"inbound": []string{"kick"}, "outbound": "in"}}}
	}
	start(core, x)
	if s.endpoint {
		kick(port+7000, "10.9.0.2")
	} else if warpToo {
		// Cloudflare's side of the WARP behind the server.
		start(map[string]any{"log": log, "inbounds": []any{mixed("kick", port+10000)},
			"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
			"route":     map[string]any{"rules": []any{map[string]any{"inbound": []string{"kick"}, "outbound": "in"}}},
			"endpoints": []any{map[string]any{"type": "wireguard", "tag": "in", "address": []string{"10.9.0.1/32"}, "private_key": b64(warpServer.Bytes()),
				"listen_port": port + 9000, "mtu": 1280, "peers": []any{map[string]any{
					"public_key": b64(warpClient.PublicKey().Bytes()), "allowed_ips": []string{"10.9.0.2/32"}}}}}}, nil)
		kick(port+10000, "10.9.0.2")
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin) // until the client goes
}

func mixed(tag string, port int) map[string]any {
	return map[string]any{"type": "mixed", "tag": tag, "listen": "127.0.0.1", "listen_port": port}
}

// kick makes a WireGuard endpoint come up and listen: it does at the first connection through it.
func kick(port int, peer string) {
	c := must(net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)))
	fmt.Fprintf(c, "CONNECT %s:1 HTTP/1.1\r\nHost: a\r\n\r\n", peer)
	time.Sleep(300 * time.Millisecond)
	c.Close()
}

// The phone's apps are a process of their own, and what they ask for comes into the core by a WireGuard endpoint:
// its network stack is the one behind the TUN of an iPhone, and like there it lives in the measured process.
var phoneKey, tunKey = wgKey(3), wgKey(4)

func phone(mixedPort, tunPort int) {
	start(map[string]any{"log": map[string]any{"disabled": true}, "inbounds": []any{mixed("in", mixedPort)},
		"route": map[string]any{"final": "wg"},
		"endpoints": []any{map[string]any{"type": "wireguard", "tag": "wg", "address": []string{"10.8.0.2/32"}, "mtu": 1400,
			"private_key": b64(phoneKey.Bytes()), "peers": []any{map[string]any{"address": "127.0.0.1", "port": tunPort,
				"public_key": b64(tunKey.PublicKey().Bytes()), "allowed_ips": []string{"0.0.0.0/0"}}}}}}, nil)
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// datagrams sends some over SOCKS and tells whether an answer came; the flow stays open.
func datagrams(proxy, target string) error {
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		return err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	answer := make([]byte, 1500)
	_, _ = c.Write([]byte{5, 1, 0})
	if _, err = io.ReadFull(c, answer[:2]); err != nil {
		return err
	}
	_, _ = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	if _, err = io.ReadFull(c, answer[:10]); err != nil {
		return err
	}
	u, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", int(answer[8])<<8|int(answer[9])))
	if err != nil {
		return err
	}
	to := netip.MustParseAddrPort(target)
	packet := append([]byte{0, 0, 0, 1}, to.Addr().AsSlice()...)
	packet = append(packet, byte(to.Port()>>8), byte(to.Port()))
	packet = append(packet, make([]byte, 1000)...)
	got := 0
	for range 20 {
		_, _ = u.Write(packet)
		_ = u.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		if n, err := u.Read(answer); err == nil && n == len(packet) {
			got++
		}
		if got == 5 {
			kept.Store(c, u)
			return nil
		}
	}
	return errors.New("no answers")
}

var kept sync.Map // open until the end

func peakOf(samples *[]uint64) uint64 {
	var peak uint64
	for _, v := range *samples {
		peak = max(peak, v)
	}
	return peak
}

// held is what the system counts: the pages the process has written and not given back, as iOS's phys_footprint, and with
// a transport in Rust its part too. The Go runtime's own sum has megabytes of tables that it asked for and never touched.
func held() uint64 { return anonymous("self") + native() }

// reserved is that sum. It cannot see what the Rust transports in the same process hold.
func reserved() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.Sys - m.HeapReleased + native()
}

// WARP=1 measures every sample with WARP for all traffic behind it (the app's setting): WireGuard inside the server.
var (
	warpToo                = os.Getenv("WARP") != ""
	warpServer, warpClient = wgKey(90), wgKey(130)
)

// byedpi is a DPI bypass with the tricks that need the most of it: pieces out of order and split TLS records.
const byedpi = `{"type":"dpi","tag":"t","engine":"byedpi","strategy":"-s1 -d3+s -s6+s -r1+s"}`

// nodpi races several connections for each one it opens: the most memory a bypass can ask for.
const nodpi = `{"type":"dpi","tag":"t","engine":"nodpi","strategy":"--no-blacklist"}`

// warpProfile leads to the test's own WireGuard server. Its second peer, which nothing goes to, has Cloudflare's key:
// by that the profile is known for a WARP. It goes once the config is made (onlyPeer): a real one has a single peer.
func warpProfile(server string, port int) *rlios.Profile {
	return &rlios.Profile{Name: "WARP", Type: "wireguard", Supported: true, Outbound: map[string]any{"type": "wireguard",
		"address": []any{"10.9.0.2/32"}, "private_key": b64(warpClient.Bytes()), "mtu": 1280, "peers": []any{
			map[string]any{"address": server, "port": port, "public_key": b64(warpServer.PublicKey().Bytes()), "allowed_ips": []any{"0.0.0.0/0"}},
			map[string]any{"address": "127.0.0.1", "port": 9, "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "allowed_ips": []any{"10.77.0.1/32"}}}}}
}

func onlyPeer(core map[string]any) {
	endpoints, _ := core["endpoints"].([]any)
	for _, item := range endpoints {
		if e, _ := item.(map[string]any); e["tag"] == "proxy" {
			if peers, _ := e["peers"].([]any); len(peers) > 1 {
				e["peers"] = peers[:1]
			}
		}
	}
}

func (s sample) profile() (rlios.Profile, error) {
	if s.group > 0 {
		var members []rlios.Profile
		for i := range s.group {
			p, err := rlios.ParseLink(fmt.Sprintf("%s#t%d", s.link, i))
			if err != nil {
				return p, err
			}
			members = append(members, p)
		}
		p, err := rlios.NewGroup("urltest", "t", members)
		p.StallCheck = s.stall
		return p, err
	}
	if s.text == "" && (s.relay || s.turns != "") {
		return rlios.ParseLink(s.link) // most of these have no name after a #
	}
	if s.first != "" {
		var first rlios.Profile
		var err error
		if strings.HasPrefix(s.first, "{") {
			first, err = parsed(s.first)
		} else {
			first, err = rlios.ParseLink(s.first + "#t")
		}
		if err != nil {
			return first, err
		}
		p, err := rlios.ParseLink(s.link + "#t")
		if err != nil {
			return p, err
		}
		return rlios.NewGroup("chain", "t", []rlios.Profile{first, p})
	}
	if s.text == "" {
		return rlios.ParseLink(s.link + "#t")
	}
	return parsed(s.text)
}

func parsed(document string) (rlios.Profile, error) {
	var list []rlios.Profile
	text, err := rlios.ParseLinks(document)
	if err == nil {
		err = json.Unmarshal([]byte(text), &list)
	}
	if err != nil || len(list) == 0 {
		return rlios.Profile{}, fmt.Errorf("no profile: %v", err)
	}
	return list[0], nil
}

func detail(name, when string) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	fmt.Printf("%-22s %s: %.1f = live and garbage %.1f, in spans %.1f, idle spans %.1f, stacks %.1f, GC %.1f, profile %.1f, other %.1f MB; %d goroutines, %d procs\n", name, when,
		mb(m.Sys-m.HeapReleased), mb(m.HeapAlloc), mb(m.HeapInuse), mb(m.HeapIdle-m.HeapReleased), mb(m.StackSys), mb(m.GCSys),
		mb(m.BuckHashSys), mb(m.MSpanSys+m.MCacheSys+m.OtherSys), runtime.NumGoroutine(), runtime.GOMAXPROCS(0))
}

func client(s sample, originAddr string, mixedPort int) error {
	debug.SetMemoryLimit(int64(envInt("LIMIT", 30)) << 20)
	debug.SetGCPercent(envInt("PERCENT", 50))
	runtime.GOMAXPROCS(envInt("PROCS", 3))
	profile, err := s.profile()
	if err != nil {
		return err
	}
	if s.account != "" {
		profile.Account = s.account
	}
	for k, v := range s.set {
		profile.Carrier[k] = v
	}
	leaseRelay(mixedPort - 2000)
	settings := rlios.DefaultSettings()
	settings.LogLevel = "error"
	if s.held {
		settings.APISecret = testSecret
	}
	settings.VKAccount = &rlios.VKAccount{Token: "memcheck", DeviceID: "memcheck"}
	if level := os.Getenv("LOG"); level != "" {
		settings.LogLevel = level
	}
	if warpToo && !s.endpoint {
		settings.Warp = warpProfile("127.0.0.1", mixedPort-2000+9000)
		if s.outside {
			settings.Warp = warpProfile("203.0.113.1", mixedPort-2000+9000)
		}
	}
	run, err := rlios.BuildConfig(profile, settings)
	if err != nil {
		return err
	}
	if err := run.AssignBridgePorts(func() (int, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port, nil
	}); err != nil {
		return err
	}
	if warpToo {
		onlyPeer(run.Core)
	}
	tests, testRules := testInbound(run.Core)
	back, backRules := backInbounds(run.Core)
	// The extension's core config with a loopback inbound in place of the tun.
	tunPort := mixedPort + 2000
	run.Core["inbounds"] = append([]any{mixed("kick", mixedPort+4000)}, back...)
	rules := append(backRules, map[string]any{"inbound": []string{"kick"}, "outbound": "tun-in"})
	if s.held {
		run.Core["inbounds"], rules = append(run.Core["inbounds"].([]any), tests), append(rules, testRules...)
	}
	run.Core["route"] = map[string]any{"final": "proxy", "rules": rules}
	endpoints, _ := run.Core["endpoints"].([]any)
	run.Core["endpoints"] = append(endpoints, map[string]any{"type": "wireguard", "tag": "tun-in", "address": []string{"10.8.0.1/32"}, "mtu": 1400,
		"private_key": b64(tunKey.Bytes()), "listen_port": tunPort, "peers": []any{map[string]any{
			"public_key": b64(phoneKey.PublicKey().Bytes()), "allowed_ips": []string{"10.8.0.2/32"}}}})
	tun.MeasureLocal = true
	delete(run.Core, "dns")
	delete(run.Core, "services")
	delete(run.Core, "experimental")
	for _, item := range run.Core["outbounds"].([]any) {
		delete(item.(map[string]any), "domain_resolver") // a bypass asks the DNS just taken out
	}
	for _, spec := range run.Carriers {
		if err := startCarrier(spec); err != nil {
			return err
		}
	}
	start(run.Core, run.Xray)
	rlios.Relieve(held)
	kick(mixedPort+4000, "10.8.0.2")
	stopPhone, err := child(s.name, "phone", "", "", strconv.Itoa(tunPort), strconv.Itoa(mixedPort))
	if err != nil {
		return err
	}
	proxy := must(url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort)))
	open := func(paused bool) (net.Conn, *bufio.Reader, error) {
		c, err := net.DialTimeout("tcp", proxy.Host, 5*time.Second)
		if err != nil {
			return nil, nil, err
		}
		if paused {
			// What matters is what the core holds, not the kernel for it. A reader that goes on has the usual buffer: with
			// 16 KB, less than a segment of the loopback, it got 1 Mbit/s whatever the transport.
			_ = c.(*net.TCPConn).SetReadBuffer(16 << 10)
		}
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", originAddr, originAddr)
		r := bufio.NewReaderSize(c, 4096)
		response, err := http.ReadResponse(r, nil)
		if err != nil {
			c.Close()
			return nil, nil, err
		}
		if response.StatusCode != 200 {
			c.Close()
			return nil, nil, fmt.Errorf("CONNECT: %s", response.Status)
		}
		return c, r, nil
	}
	get := func() (net.Conn, *bufio.Reader, error) { return open(false) }
	first, r, err := open(true)
	if err != nil {
		return err
	}
	fmt.Fprintf(first, "GET / HTTP/1.1\r\nHost: o\r\n\r\n")
	_ = first.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(r, make([]byte, 100)); err != nil {
		return fmt.Errorf("first answer: %w\n%s", err, transportSaid)
	}
	_ = first.SetReadDeadline(time.Time{})
	if s.held {
		if err := testHeld(s, profile, originAddr, get); err != nil {
			return fmt.Errorf("testing the connected server: %w\n%s", err, transportSaid)
		}
	}
	debug.FreeOSMemory()
	idle := held()
	heap(".idle")
	if os.Getenv("DETAIL") != "" {
		detail(s.name, "idle")
	}

	var peaks []uint64
	var asked uint64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				now := held()
				asked = max(asked, reserved())
				if os.Getenv("HEAP") != "" && now > peakOf(&peaks)+1<<20 {
					detail(s.name, "new peak")
					heap(".peak")
				}
				peaks = append(peaks, now)
				if n := len(peaks); os.Getenv("DETAIL") == "2" && n%10 == 0 {
					detail(s.name, fmt.Sprint(n/10, " s"))
				}
			}
		}
	}()
	// Paused downloads.
	stalled := envInt("STALLED", 40)
	wait := time.Duration(envInt("SECONDS", max(s.seconds, 3))) * time.Second // a slow way needs more to fill what is paused
	for range stalled {
		go func() {
			c, r, err := open(true)
			if err != nil {
				return
			}
			fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: o\r\n\r\n")
			_, _ = io.ReadFull(r, make([]byte, 2000))
			<-stop
			c.Close()
		}()
	}
	// Apps that talk over UDP, some at once and then quiet, like QUIC and calls.
	var answered atomic.Int64
	flows := envInt("UDP", 30)
	for range flows {
		go func() {
			if datagrams(proxy.Host, originAddr) == nil {
				answered.Add(1)
			}
			<-stop
		}()
	}
	time.Sleep(wait)
	paused := held()
	heap(".paused")
	if os.Getenv("DETAIL") != "" {
		detail(s.name, "paused")
	}
	// Running ones beside them, and uploads.
	var down, up atomic.Int64
	began := time.Now()
	for range envInt("DOWN", 6) {
		go func() {
			c, r, err := get()
			if err != nil {
				return
			}
			fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: o\r\n\r\n")
			block := make([]byte, 64<<10)
			for {
				n, err := r.Read(block)
				down.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
	}
	if os.Getenv("TRACE") != "" {
		trace(s.name, wait, &down, originAddr)
	} else {
		time.Sleep(wait)
	}
	downRate := float64(down.Load()) * 8 / time.Since(began).Seconds() / 1e6
	began = time.Now()
	path := "/"
	if s.unread {
		path = "/unread"
	}
	for range 6 {
		go func() {
			c, _, err := get()
			if err != nil {
				return
			}
			fmt.Fprintf(c, "POST "+path+" HTTP/1.1\r\nHost: o\r\nContent-Length: 100000000000\r\n\r\n")
			block := make([]byte, 32<<10)
			for {
				n, err := c.Write(block)
				up.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(wait)
	heap(".load")
	upRate := float64(up.Load()) * 8 / time.Since(began).Seconds() / 1e6
	close(stop)
	<-done
	peak := peakOf(&peaks)
	verdict := "ok"
	if limit := envInt("LIMIT_MB", 0); limit > 0 && peak > uint64(limit)<<20 {
		verdict = fmt.Sprintf("OVER %d MB", limit)
	}
	if down.Load() == 0 && envInt("DOWN", 6) > 0 || up.Load() == 0 {
		verdict = "STALLED"
	}
	fmt.Printf("%-22s idle %5.1f  %d paused %5.1f  peak %5.1f MB (asked for %5.1f)   down %6.0f up %6.0f Mbit/s  udp %2d/%d  %s\n",
		s.name, mb(idle), stalled, mb(paused), mb(peak), mb(asked), downRate, upRate, answered.Load(), flows, verdict)
	stopPhone()
	if verdict == "STALLED" {
		fmt.Printf("--- %s stalled: down %d, up %d bytes, %d goroutines; the transport said:\n%s\n---\n", s.name, down.Load(), up.Load(), runtime.NumGoroutine(), transportSaid)
	}
	if verdict != "ok" {
		os.Exit(1)
	}
	os.Exit(0)
	return nil
}

// trace prints the download's speed of each second, and what the sender at the other end says of the connection.
func trace(name string, wait time.Duration, down *atomic.Int64, origin string) {
	var rates []string
	before := down.Load()
	for i := range int(wait / time.Second) {
		time.Sleep(time.Second)
		now := down.Load()
		rates = append(rates, fmt.Sprintf("%.0f", float64(now-before)*8/1e6))
		before = now
		if i == int(wait/time.Second)-2 {
			_, port, _ := net.SplitHostPort(origin)
			said, _ := exec.Command("ss", "-tinO", "state", "established", "sport = :"+port).Output()
			for _, line := range strings.Split(string(said), "\n") {
				if strings.Contains(line, "bytes_acked") {
					fmt.Printf("%-22s sender: %s\n", name, strings.Join(strings.Fields(line), " "))
				}
			}
		}
	}
	fmt.Printf("%-22s down, each second: %s Mbit/s\n", name, strings.Join(rates, " "))
}

// heap saves what is in use now as $HEAP<when>, for go tool pprof.
func heap(when string) {
	path := os.Getenv("HEAP")
	if path == "" {
		return
	}
	f := must(os.Create(path + when))
	defer f.Close()
	_ = pprof.WriteHeapProfile(f)
	if g, err := os.Create(os.Getenv("HEAP") + when + ".goroutines"); err == nil {
		_ = pprof.Lookup("goroutine").WriteTo(g, 1)
		g.Close()
	}
}

func mb(n uint64) float64 { return float64(n) / (1 << 20) }

func envInt(name string, or int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return or
}

// psiphonCheck is psiphon.go's, in the build that has Psiphon.
var psiphonCheck func(mode string) error

func main() {
	if len(os.Args) > 1 && os.Args[1] == "live" {
		if len(os.Args) == 2 {
			live()
			return
		}
		s := liveServers()[must(strconv.Atoi(os.Args[2]))]
		s.way = os.Args[3]
		if err := liveOne(s); err != nil {
			fmt.Println(err)
			fmt.Println(transportSaid)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if psiphonCheck != nil && len(os.Args) == 3 && os.Args[1] == "psiphon" {
		if err := psiphonCheck(os.Args[2]); err != nil {
			fmt.Println("psiphon", os.Args[2], "FAILED:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) == 6 {
		port, mixedPort := must(strconv.Atoi(os.Args[4])), must(strconv.Atoi(os.Args[5]))
		if os.Args[1] == "phone" { // it is the same for every sample
			phone(mixedPort, port)
			return
		}
		for _, s := range samples(os.Args[2], os.Args[3], port) {
			if s.name != os.Getenv("SAMPLE") {
				continue
			}
			switch os.Args[1] {
			case "server":
				at := "127.0.0.1"
				if s.relay {
					at = outside
				}
				server(s, fmt.Sprintf("%s:%d", at, port+1000), port)
				return
			case "ping":
				pingHeld(s)
				return
			}
			// The endpoint's own address, which it takes for the loopback.
			originAddr := fmt.Sprintf("10.8.0.1:%d", port+1000)
			if s.endpoint || warpToo {
				originAddr = fmt.Sprintf("10.9.0.1:%d", port+1000)
			}
			if s.outside || s.relay {
				originAddr = fmt.Sprintf("%s:%d", outside, port+1000)
			}
			if err := client(s, originAddr, mixedPort); err != nil {
				fmt.Printf("%-22s FAILED: %v\n", s.name, err)
				os.Exit(1)
			}
		}
		return
	}
	dir := must(os.MkdirTemp("", "memcheck"))
	pin := certificate(dir)
	var failed atomic.Bool
	var running sync.WaitGroup
	slots := make(chan struct{}, envInt("PARALLEL", 3))
	turns, parts := map[string]*sync.Mutex{}, map[string]int{}
	for i, s := range samples(dir, pin, 0) {
		if only := os.Getenv("ONLY"); only != "" && s.name != only && (os.Getenv("EXACT") != "" || !strings.Contains(s.name, only)) {
			continue
		}
		// What takes turns stays on one runner.
		group := s.turns
		if group == "" {
			group = s.name
		}
		if turns[group] == nil {
			turns[group] = &sync.Mutex{}
			parts[group] = len(parts) % envInt("PARTS", 1)
		}
		if parts[group] != envInt("PART", 0) {
			continue
		}
		turn := turns[group]
		running.Go(func() {
			turn.Lock()
			defer turn.Unlock()
			slots <- struct{}{}
			defer func() { <-slots }()
			err := measure(s, dir, pin, i)
			if err != nil {
				// The peak depends on how the uploads and the collector meet, and a busy runner adds to it: once more.
				err = measure(s, dir, pin, i)
			}
			if err != nil {
				if os.Getenv("LOG") == "" {
					why(s)
				}
				failed.Store(true)
				fmt.Printf("%-22s %v\n", s.name, err)
			}
		})
	}
	running.Wait()
	_ = os.RemoveAll(dir)
	if failed.Load() {
		os.Exit(1)
	}
}

// why runs a sample that failed once more with everything said, and prints how that began.
func why(s sample) {
	c := exec.Command(self)
	c.Env = append(os.Environ(), "LOG=debug", "ONLY="+s.name, "EXACT=1", "PART=0", "PARTS=1")
	said := &firstLines{}
	c.Stdout, c.Stderr = said, said
	_ = c.Run()
	fmt.Printf("--- %s, once more with its log:\n%s\n---\n", s.name, said)
}

func measure(s sample, dir, pin string, i int) error {
	name, client := s.name, self
	if s.program != "" {
		client = filepath.Join(os.Getenv("SERVERS"), s.program)
	}
	port := strconv.Itoa(21000 + i)
	stop, err := child(name, "server", dir, pin, port, "0")
	if err != nil {
		return err
	}
	defer stop()
	cli := exec.Command(client, "client", dir, pin, port, strconv.Itoa(23000+i))
	cli.Env, cli.Stdout, cli.Stderr = append(os.Environ(), "SAMPLE="+name), os.Stdout, os.Stderr
	err = cli.Run()
	if err != nil && s.turns == "csqtt" {
		serverSide()
	}
	return err
}

// The transports set os.Args as if they were programs of their own.
var self = must(os.Executable())

// child starts another process of ours and waits until it says it is ready.
func child(sample string, args ...string) (stop func(), err error) {
	program := self
	if other := os.Getenv("SERVER"); other != "" && args[0] == "server" {
		program = other // memcheck built on the core as it is: a real server has none of the phone's small windows
	}
	c := exec.Command(program, args...)
	c.Env, c.Stderr = append(os.Environ(), "SAMPLE="+sample), os.Stderr
	if args[0] == "server" {
		c.Env = append(c.Env, "GODEBUG=http2xconnect=1") // MASQUE over HTTP/2 needs extended CONNECT, which Go's server has off
	}
	in, out := must(c.StdinPipe()), must(c.StdoutPipe())
	if err := c.Start(); err != nil {
		return nil, err
	}
	stop = func() {
		_ = in.Close()
		_ = c.Process.Kill()
		_ = c.Wait()
	}
	// Xray prints its deprecation notes first.
	lines := bufio.NewScanner(out)
	for ready := false; !ready; ready = lines.Text() == "ready" {
		if !lines.Scan() {
			stop()
			return nil, fmt.Errorf("the %s did not start", args[0])
		}
	}
	go func() { _, _ = io.Copy(io.Discard, out) }()
	return stop, nil
}
