package rlios

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// socksDial: CONNECT through a SOCKS5 server with user/password, by hand.
func socksDial(server, user, pass, target string) (net.Conn, error) {
	c, err := net.Dial("tcp", server)
	if err != nil {
		return nil, err
	}
	host, port, _ := net.SplitHostPort(target)
	n, _ := strconv.Atoi(port)
	msg := []byte{5, 1, 2, 1, byte(len(user))}
	msg = append(append(msg, user...), byte(len(pass)))
	msg = append(msg, pass...)
	msg = append(append(msg, 5, 1, 0, 3, byte(len(host))), host...)
	msg = append(msg, byte(n>>8), byte(n))
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	reply := make([]byte, 2+2+10)
	if _, err := io.ReadFull(c, reply[:4]); err != nil || reply[3] != 0 {
		c.Close()
		return nil, io.ErrUnexpectedEOF
	}
	if _, err := io.ReadFull(c, reply[4:]); err != nil || reply[5] != 0 {
		c.Close()
		return nil, io.ErrUnexpectedEOF
	}
	return c, nil
}

func aivpnLink(t *testing.T, fields map[string]any) string {
	data, _ := json.Marshal(fields)
	return "aivpn://" + base64.RawURLEncoding.EncodeToString(data)
}

func TestAivpnLinks(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	p, err := ParseLink(aivpnLink(t, map[string]any{"s": "vpn.example.com:443", "k": key, "p": key, "i": "10.0.0.2"}))
	if err != nil || p.Type != "aivpn" || p.Name != "vpn.example.com" || p.TCPOnly || p.Carrier["mask"] != "auto" {
		t.Fatalf("%+v %v", p, err)
	}
	k, _ := decodeAivpnKey(p.Carrier["key"].(string))
	if k.Port != 443 || len(k.PSK) != 32 || k.VPNIP != "10.0.0.2" {
		t.Fatalf("%+v", k)
	}
	for _, bad := range []map[string]any{{"s": "vpn.example.com:443"}, {"s": "", "k": key}, {"s": "h:1", "k": key, "p": "zz"}} {
		if _, err := ParseLink(aivpnLink(t, bad)); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	if _, err := aivpnProfile(map[string]any{"key": aivpnLink(t, map[string]any{"s": "h:1", "k": key}), "mask": "nope"}, ""); err == nil {
		t.Fatal("unknown mask accepted")
	}
}

func TestAivpnKeyNetwork(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	k, err := decodeAivpnKey(aivpnLink(t, map[string]any{"s": "h:1", "k": key, "i": "10.0.0.2",
		"n": map[string]any{"client_ip": "10.7.3.9", "server_vpn_ip": "10.7.0.1", "prefix_len": 20}}))
	if err != nil || k.VPNIP != "10.7.3.9" {
		t.Fatalf("%+v %v", k, err)
	}
}

// A refused key ends the transport with the server's reason; a suspended one and a lost session do not.
func TestAivpnRefusal(t *testing.T) {
	h := newTransportHealth("aivpn", nil)
	h.accept("AIVPN: the server has suspended this key, next try in 30 s")
	h.accept("AIVPN session ended (-1), reconnecting")
	if h.failure() != "" || h.needsRestart(false) {
		t.Fatal("a session that may come back was given up")
	}
	h.accept(aivpnRefusal + "5")
	if !strings.Contains(h.failure(), "отозван") {
		t.Fatal(h.failure())
	}
	if aivpnRefusalMessage("0") == "" {
		t.Fatal("no text for an unknown reason")
	}
}

func TestServeSOCKS(t *testing.T) {
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var d net.Dialer
	go serveSOCKS(ctx, l, "u", "p", d.DialContext)
	for _, password := range []string{"p", "x"} {
		c, err := socksDial(l.Addr().String(), "u", password, echo.Addr().String())
		if password == "x" {
			if err == nil {
				t.Fatal("wrong password accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("hello"))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil || !strings.EqualFold(string(buf), "hello") {
			t.Fatalf("%q %v", buf, err)
		}
		c.Close()
	}
}

func TestServeSOCKSUDP(t *testing.T) {
	echo, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var d net.Dialer
	go serveSOCKS(ctx, l, "u", "p", d.DialContext)
	c, _ := net.Dial("tcp", l.Addr().String())
	defer c.Close()
	msg := []byte{5, 1, 2, 1, 1, 'u', 1, 'p', 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	_, _ = c.Write(msg)
	reply := make([]byte, 2+2+10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[3] != 0 || reply[5] != 0 || reply[7] != 1 {
		t.Fatalf("%v %v", reply, err)
	}
	relay := &net.UDPAddr{IP: net.IP(reply[8:12]), Port: int(reply[12])<<8 | int(reply[13])}
	u, _ := net.DialUDP("udp", nil, relay)
	defer u.Close()
	port := echo.LocalAddr().(*net.UDPAddr).Port
	header := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	_, _ = u.Write(append(append([]byte(nil), header...), "ping"...))
	_ = u.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	n, err := u.Read(buf)
	if err != nil || string(buf[:n]) != string(header)+"ping" {
		t.Fatalf("%q %v", buf[:n], err)
	}
	if _, _, _, ok := socksUDPHeader([]byte{0, 0, 1, 1, 1, 2, 3, 4, 0, 53}); ok {
		t.Fatal("fragment accepted")
	}
}
