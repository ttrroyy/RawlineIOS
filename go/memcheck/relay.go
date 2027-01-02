package main

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"RawlineCore/carriers/qwdtt"

	"github.com/SUDOKU-ASCII/tsudoku/session"
	"github.com/pion/turn/v5"
)

// The transports that go through a TURN relay, and S3 Bypass. Their servers are the real ones, built by CI from the
// commits the clients are of into $SERVERS; the relay and the bucket are of this file. They need an address that is
// not the loopback (CI gives it to lo) and, for the servers' own TUN, root.
const outside = "203.0.113.1"

func relaySamples(dir string, port int) []sample {
	if os.Getenv("SERVERS") == "" {
		return nil
	}
	peer := fmt.Sprintf("%s:%d", outside, port)
	mrtt := func(workers int, transport string) sample {
		return sample{name: fmt.Sprintf("mrtt %d %s", workers, transport), link: mrttLink(dir, port, workers), relay: true, turns: "mrtt",
			held: workers == 9 && transport == "udp",
			set:  map[string]any{"turn_transport": transport}, serve: func() {
				relayServer(port)
				bindingServer(dir, port)
				list := file("mrtt.json", `{"passwords":[{"password":"pw","name":"memcheck"}]}`)
				program("mrtt", "-no-web", "-no-nat", "-allow-private-raw", "-listen", peer, "-desired", list, "-config-dir", folder(),
					"-iface", "mtcheck", "-tun-addr", "10.77.0.1/24")
			}}
	}
	wdttServer := func() {
		relayServer(port)
		program("wdttplus", "-listen", peer, "-wg-port", fmt.Sprint(port-2000), "-wg-backend", "userspace", "-password", "pw",
			"-config-dir", folder(), "-max-client-mbps", "0", "-dns", "1.1.1.1")
	}
	wdttplus := func(workers int) sample {
		// The workers come four a second: 18 of them are not all there within the usual stage, and its download may not have begun.
		seconds := map[int]int{18: 10}[workers]
		return sample{name: fmt.Sprintf("wdtt plus %d", workers), relay: true, seconds: seconds, turns: "wdtt", account: "vk", serve: wdttServer,
			link: fmt.Sprintf("wdtt://connect?v=1&host=%s&dtls=%d&wg=%d&local=9000&password=pw&workers=%d", outside, port, port-2000, workers)}
	}
	qwdtt := func(workers int) sample {
		return sample{name: fmt.Sprintf("qwdtt %d", workers), relay: true, turns: "wdtt", account: "vk", serve: wdttServer,
			link: fmt.Sprintf("qwdtt://config?peer=%s&pass=pw&workers=%d&mode=wg&turn_transport=udp", url.QueryEscape(peer), workers)}
	}
	server, client := wgKey(1), wgKey(2)
	key := strings.Repeat("ab", 32)
	freeturn := func(threads int) sample {
		link := must(json.Marshal(map[string]any{"v": 1, "peer": peer, "provider": "vk", "transport": "tcp", "mode": "udp", "obf": "rtpopus3",
			"key": key, "n": threads, "spc": 12, "cid": "memcheck", "wg": fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\nDNS = 10.9.0.1\nMTU = 1280\n"+
				"[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:%d\nPersistentKeepalive = 25\n", b64(client.Bytes()), b64(server.PublicKey().Bytes()), port-2000)}))
		return sample{name: fmt.Sprintf("freeturn %d", threads), link: "freeturn://" + base64.RawURLEncoding.EncodeToString(link), endpoint: true, turns: "freeturn",
			box: map[string]any{"type": "wireguard", "tag": "in", "address": []string{"10.9.0.1/32"}, "private_key": b64(server.Bytes()), "listen_port": port - 2000, "mtu": 1280,
				"peers": []any{map[string]any{"public_key": b64(client.PublicKey().Bytes()), "allowed_ips": []string{"10.9.0.2/32"}}}},
			serve: func() {
				relayServer(port)
				program("freeturn", "-listen", peer, "-connect", fmt.Sprintf("127.0.0.1:%d", port-2000), "-obf-profile", "rtpopus3", "-obf-key", key)
			}}
	}
	csqtt := func(version, lib string, workers int) sample {
		return sample{name: fmt.Sprintf("csqtt %s %d", version, workers), relay: true, turns: "csqtt", account: "teams", set: map[string]any{"workers": workers},
			link: fmt.Sprintf("csqtt://connect?v=2&host=%s&peer=%d&password=memcheck-pw&csqtt_version=%s", outside, port, version),
			serve: func() {
				relayServer(port)
				program(lib+"-server", "--listen", peer, "--web-port", fmt.Sprint(port-2000), "--config-dir", folder(), "--password", "memcheck-pw",
					"--web-pass", "memcheck-pw", "--dns", "1.1.1.1")
			}}
	}
	olcrtc := func(transport string) sample {
		room := fmt.Sprintf("https://%s:8443/memcheck%d", outside, port)
		// A picture carries little: 40 paused downloads fill the way for longer than ten seconds.
		seconds := map[string]int{"datachannel": 10, "vp8channel": 30}[transport]
		return sample{name: "olcrtc jitsi " + transport, relay: true, seconds: seconds, link: "olcrtc://jitsi?" + transport + "@" + room + "#" + key, serve: func() {
			program("olcrtc", file("server.yaml", fmt.Sprintf("mode: srv\nauth: { provider: jitsi }\nroom: { id: %q }\ncrypto: { key: %q }\n"+
				"net: { transport: %s, dns: \"8.8.8.8:53\" }\nudp: { enabled: true }\n", room, key, transport)))
		}}
	}
	dns := func(name, mode string, args ...string) sample {
		link := must(json.Marshal(map[string]any{"tag": name, "transport": map[string]any{"type": mode, "domain": "v.test", "pubkey": hex.EncodeToString(server.PublicKey().Bytes())},
			"backend": map[string]any{"type": "socks"}, "resolvers": []string{fmt.Sprintf("127.0.0.1:%d", port)}}))
		return sample{name: name, relay: true, seconds: 10, link: "dnst://" + base64.StdEncoding.EncodeToString(link),
			box: map[string]any{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port - 2000}, serve: func() {
				program("vaydns", append(args, "-udp", fmt.Sprintf("127.0.0.1:%d", port), "-privkey", hex.EncodeToString(server.Bytes()), "-domain", "v.test",
					"-upstream", fmt.Sprintf("127.0.0.1:%d", port-2000))...)
			}}
	}
	sudoku := func(udp string) sample {
		key := base64.RawURLEncoding.EncodeToString
		credential := must(session.Credential(key(client.Bytes())))
		return sample{name: "sudoku, udp " + udp, relay: true, text: fmt.Sprintf(`{"outbounds":[{"type":"sudoku","tag":"s","server":"%s","server_port":%d,
			"private_key":"%s","server_public_key":"%s","udp_mode":"%s","connections":4}]}`, outside, port, key(client.Bytes()), key(server.PublicKey().Bytes()), udp),
			serve: func() {
				program("tsudoku", "-c", file("sudoku.json", fmt.Sprintf(`{"listen":"%s","private-key":"%s","users":[{"alias":"u","key":"%s"}],"fallback":"127.0.0.1:1"}`,
					peer, key(server.Bytes()), credential)))
			}}
	}
	slipstream := must(json.Marshal(map[string]any{"tag": "s", "transport": map[string]any{"type": "slipstream", "domain": "s.test"},
		"backend": map[string]any{"type": "socks"}, "resolvers": []string{fmt.Sprintf("127.0.0.1:%d", port)}}))
	secret := strings.Repeat("memcheck", 4)
	flux := must(json.Marshal(map[string]any{"negotiate": true, "secret": secret, "transports": []any{map[string]any{"type": "direct", "dial": peer}}}))
	var packed bytes.Buffer
	deflate := must(flate.NewWriter(&packed, flate.BestCompression))
	_, _ = deflate.Write(flux)
	_ = deflate.Close()
	store := map[string]any{"type": "s3", "bucket": "b", "endpoint": fmt.Sprintf("http://127.0.0.1:%d", port-2000), "region": "us-east-1",
		"accessKey": "memcheck", "secretKey": "memcheck", "prefix": "p/"} // without one its server lists "/" and finds nobody
	own := maps.Clone(store)
	own["prefix"] = "p/u/"
	return []sample{
		mrtt(9, "udp"), mrtt(100, "udp"), mrtt(9, "tcp"),
		wdttplus(18), wdttplus(108),
		qwdtt(9), qwdtt(54), qwdtt(162),
		freeturn(12), freeturn(48),
		csqtt("2.5.0", "csqtt", 10), csqtt("2.5.0", "csqtt", 100),
		csqtt("2.1.9", "csqtt-compat", 10), csqtt("2.1.9", "csqtt-compat", 100),
		csqtt("2.5.3", "csqttr", 10), csqtt("2.5.3", "csqttr", 100),
		csqtt("3.0.0", "csqttr3", 10), csqtt("3.0.0", "csqttr3", 100),
		csqtt("2.6.0", "csqtt26", 10), csqtt("2.6.0", "csqtt26", 100),
		{name: "aivpn", relay: true, link: aivpnLink(peer), program: "memcheck-aivpn", serve: func() {
			at := os.Getenv("SERVERS")
			program("aivpn-server", "--listen", peer, "--config", filepath.Join(at, "aivpn.json"), "--key-file", filepath.Join(at, "aivpn.key"),
				"--clients-db", filepath.Join(at, "aivpn-clients.json"), "--audit-log", filepath.Join(folder(), "audit.log"),
				"--per-ip-pps-limit", "1000000", "--per-ip-authenticated-pps-limit", "10000000")
		}},
		dns("dnstt", "dnstt", "-dnstt-compat"), dns("vaydns", "vaydns"),
		{name: "slipstream", relay: true, link: "dnst://" + base64.StdEncoding.EncodeToString(slipstream),
			box: map[string]any{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port - 2000}, serve: func() {
				program("slipstream-server", "--dns-listen-port", fmt.Sprint(port), "--target-address", fmt.Sprintf("127.0.0.1:%d", port-2000), "--domain", "s.test",
					"--cert", filepath.Join(dir, "cert.pem"), "--key", filepath.Join(dir, "key.pem"))
			}},
		{name: "openconnect", relay: true, turns: "ocserv", text: fmt.Sprintf(`{"endpoints":[{"type":"openconnect","tag":"o","server":"https://%s","flavor":"anyconnect",
			"username":"u","password":"pw","tls":{"insecure":true}}]}`, peer), serve: func() {
			conf := file("ocserv.conf", fmt.Sprintf("auth = \"plain[passwd=%s]\"\nlisten-host = %s\ntcp-port = %d\nudp-port = %d\nrun-as-user = root\nrun-as-group = root\n"+
				"socket-file = %s/ocserv.sock\nserver-cert = %s\nserver-key = %s\nisolate-workers = false\ndevice = vpns\nipv4-network = 10.89.0.0/24\ndns = 1.1.1.1\n"+
				"route = default\ncisco-client-compat = true\ndtls-legacy = true\nkeepalive = 300\ndpd = 90\nmax-same-clients = 0\nrate-limit-ms = 0\nauth-timeout = 240\n",
				filepath.Join(os.Getenv("SERVERS"), "ocserv.passwd"), outside, port, port, folder(), filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")))
			program("ocserv", "-f", "-d", "2", "-c", conf)
		}},
		olcrtc("datachannel"), olcrtc("vp8channel"),
		{name: "byedpi", relay: true, text: byedpi, serve: func() {}}, // no server: it goes to the address itself
		{name: "nodpi", relay: true, text: nodpi, serve: func() {}},
		sudoku("on"), sudoku("force"),
		// OpenFlux over its own port; its other transports are documents and rooms of services that have no server to run.
		{name: "openflux direct", relay: true, link: "openflux://v1/" + base64.RawURLEncoding.EncodeToString(packed.Bytes()), serve: func() {
			program("openflux", "--role=exit", "--mode=l4", "--negotiate", "--transports=direct:100", "--direct-listen="+peer,
				"--encryption-key-file="+file("key", secret), "--cookie-store="+filepath.Join(folder(), "cookies.json"))
		}},
		{name: "s3 bypass", relay: true, turns: "s3",
			text: string(must(json.Marshal(map[string]any{"outbounds": []any{map[string]any{"tag": "proxy", "protocol": "fedarisha", "settings": map[string]any{"storage": own}}}}))),
			serve: func() {
				bucket(port - 2000)
				config := must(json.Marshal(map[string]any{"log": map[string]any{"loglevel": "warning"},
					"inbounds": []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "fedarisha",
						"settings": map[string]any{"storage": store, "clients": []any{map[string]any{"id": "u", "email": "u"}}}}},
					"outbounds": []any{map[string]any{"protocol": "freedom"}}}))
				program("s3bypass", "run", "-c", file("s3.json", string(config)))
			}},
		uneven(mrtt(9, "udp")), uneven(mrtt(100, "udp")), uneven(wdttplus(18)), uneven(qwdtt(9)),
		uneven(freeturn(12)), uneven(csqtt("2.5.3", "csqttr", 10)), uneven(csqtt("3.0.0", "csqttr3", 10)), uneven(csqtt("2.6.0", "csqtt26", 100)),
	}
}

func folder() string { return must(os.MkdirTemp("", "memcheck-server")) }

func file(name, text string) string {
	path := filepath.Join(folder(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		panic(err)
	}
	return path
}

// program runs a server of $SERVERS until this process ends.
func program(name string, args ...string) {
	c := exec.Command(filepath.Join(os.Getenv("SERVERS"), name), args...)
	out := &lastLines{}
	c.Stdout, c.Stderr = out, out
	if log, err := os.Create(serverLog(name)); err == nil {
		c.Stdout = io.MultiWriter(out, log)
		c.Stderr = c.Stdout
	}
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	started := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // the signal comes when the thread that started it ends
		if err := c.Start(); err != nil {
			started <- err
			return
		}
		started <- nil
		err := c.Wait()
		fmt.Fprintf(os.Stderr, "server %s ended: %v\n%s\n", name, err, out)
	}()
	if err := <-started; err != nil {
		panic(err)
	}
	time.Sleep(1500 * time.Millisecond)
}

// serverLog is where the last server of that name has written what it said.
func serverLog(name string) string { return filepath.Join(os.TempDir(), "memcheck-"+name+".log") }

// serverSide tells why a CSQTT server that runs may have answered nothing: its log and the network it has set up.
func serverSide() {
	logs, _ := filepath.Glob(serverLog("csqtt*-server"))
	newest, when := "", time.Time{}
	for _, path := range logs {
		if at, err := os.Stat(path); err == nil && at.ModTime().After(when) {
			newest, when = path, at.ModTime()
		}
	}
	said, _ := os.ReadFile(newest)
	fmt.Printf("--- %s:\n%s\n", filepath.Base(newest), said[max(0, len(said)-6000):])
	for _, ask := range []string{"ip -s addr show csqtt1", "ip rule", "ip route", "ip route show table all type local", "iptables -t mangle -S",
		"iptables -t nat -S", "iptables -vnL FORWARD", "ss -lntup"} {
		out, err := exec.Command("sh", "-c", ask).CombinedOutput()
		fmt.Printf("--- %s: %v\n%s", ask, err, out)
	}
	fmt.Println("---")
}

// lastLines keeps the end of what is written to it, and passes all of it on with $LOG.
type lastLines struct {
	access sync.Mutex
	text   []byte
}

func (l *lastLines) Write(b []byte) (int, error) {
	l.access.Lock()
	defer l.access.Unlock()
	if os.Getenv("LOG") != "" {
		_, _ = os.Stderr.Write(b)
	}
	l.text = append(l.text, b...)
	if n := len(l.text) - 6000; n > 0 {
		l.text = append([]byte(nil), l.text[n:]...)
	}
	return len(b), nil
}

// firstLines keeps the beginning.
type firstLines struct {
	access sync.Mutex
	text   []byte
}

func (l *firstLines) Write(b []byte) (int, error) {
	l.access.Lock()
	defer l.access.Unlock()
	l.text = append(l.text, b[:min(len(b), max(0, 12000-len(l.text)))]...)
	return len(b), nil
}

func (l *firstLines) String() string {
	l.access.Lock()
	defer l.access.Unlock()
	return string(l.text)
}

func (l *lastLines) String() string {
	l.access.Lock()
	defer l.access.Unlock()
	return string(l.text)
}

const turnUser, turnPass, turnRealm = "memcheck", "relay", "memcheck"

func turnPort(port int) int { return port - 1000 }

// relayServer is the call service's TURN, over UDP and TCP.
func relayServer(port int) {
	addr := fmt.Sprintf("%s:%d", outside, turnPort(port))
	relay := func() turn.RelayAddressGenerator {
		return &turn.RelayAddressGeneratorStatic{RelayAddress: net.ParseIP(outside), Address: outside}
	}
	udp := must(net.ListenPacket("udp4", addr))
	_ = udp.(*net.UDPConn).SetReadBuffer(4 << 20)
	if unevenRelay {
		udp = unevenWays(udp)
	}
	key := md5.Sum([]byte(turnUser + ":" + turnRealm + ":" + turnPass))
	must(turn.NewServer(turn.ServerConfig{Realm: turnRealm,
		AuthHandler: func(ask *turn.RequestAttributes) (string, []byte, bool) {
			return ask.Username, key[:], ask.Username == turnUser
		},
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: udp, RelayAddressGenerator: relay()}},
		ListenerConfigs:   []turn.ListenerConfig{{Listener: must(net.Listen("tcp4", addr)), RelayAddressGenerator: relay()}},
	}))
}

// unevenRelay is set in the server's process of an uneven sample.
var unevenRelay bool

// uneven is the same transport over relays that take a different time each, so that packets of one connection overtake
// one another: what the stack and the queue that orders them (qwdtt/reorder.go) hold then, and the speed.
func uneven(s sample) sample {
	serve := s.serve
	s.name += " uneven"
	s.serve = func() {
		unevenRelay = true
		serve()
	}
	return s
}

type datagram struct {
	due  time.Time
	data []byte
	addr net.Addr
}

// unevenConn delays what each client's address sends and gets by 0 to 32 ms, in order.
type unevenConn struct {
	net.PacketConn
	access sync.Mutex
	ways   map[string]*unevenWay
	came   chan datagram
}

type unevenWay struct {
	delay     time.Duration
	out, back chan datagram
}

func unevenWays(conn net.PacketConn) net.PacketConn {
	c := &unevenConn{PacketConn: conn, ways: map[string]*unevenWay{}, came: make(chan datagram, 1024)}
	go func() {
		block := make([]byte, 64<<10)
		for {
			n, addr, err := conn.ReadFrom(block)
			if err != nil {
				close(c.came)
				return
			}
			w := c.way(addr)
			w.send(w.out, block[:n], addr)
		}
	}()
	return c
}

func (c *unevenConn) way(addr net.Addr) *unevenWay {
	c.access.Lock()
	defer c.access.Unlock()
	w := c.ways[addr.String()]
	if w == nil {
		w = &unevenWay{delay: time.Duration(len(c.ways)%9) * 4 * time.Millisecond, out: make(chan datagram, 2048), back: make(chan datagram, 2048)}
		c.ways[addr.String()] = w
		go func() {
			for d := range w.out {
				time.Sleep(time.Until(d.due))
				c.came <- d
			}
		}()
		go func() {
			for d := range w.back {
				time.Sleep(time.Until(d.due))
				_, _ = c.PacketConn.WriteTo(d.data, d.addr)
			}
		}()
	}
	return w
}

// send drops what does not fit, as a relay does.
func (w *unevenWay) send(way chan datagram, data []byte, addr net.Addr) {
	select {
	case way <- datagram{time.Now().Add(w.delay), bytes.Clone(data), addr}:
	default:
	}
}

func (c *unevenConn) ReadFrom(p []byte) (int, net.Addr, error) {
	d, ok := <-c.came
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(p, d.data), d.addr, nil
}

func (c *unevenConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	w := c.way(addr)
	w.send(w.back, p, addr)
	return len(p), nil
}

// leaseRelay makes the client's account helper hand out that relay, where it would ask a call service.
func leaseRelay(port int) {
	address := fmt.Sprintf("turn:%s:%d", outside, turnPort(port))
	qwdtt.MemcheckLease = func() (string, string, []string) { return turnUser, turnPass, []string{address} }
}

// bindingServer is the part of an MRTT server that gives a config its TURN.
func bindingServer(dir string, port int) {
	go func() {
		panic(http.ListenAndServeTLS(fmt.Sprintf("%s:%d", outside, port-2000), filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"username": turnUser, "password": turnPass, "vk_call_slots": 11,
					"urls": []string{fmt.Sprintf("turn:%s:%d", outside, turnPort(port))}, "expires_at": time.Now().Add(9 * time.Minute).Unix()})
			})))
	}()
}

// mrttLink is an MRTT config whose TURN the server gives.
func mrttLink(dir string, port, workers int) string {
	cert := string(must(os.ReadFile(filepath.Join(dir, "cert.pem"))))
	der := must(base64.StdEncoding.DecodeString(strings.NewReplacer("-----BEGIN CERTIFICATE-----", "", "-----END CERTIFICATE-----", "", "\n", "").Replace(cert)))
	pin := sha256.Sum256(der)
	binding := must(json.Marshal(map[string]any{"provider": "vk", "peer": fmt.Sprintf("%s:%d", outside, port), "workers": 100, "server_selected": true,
		"grant": base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "pin": "sha256/" + base64.StdEncoding.EncodeToString(pin[:]),
		"url": fmt.Sprintf("https://%s:%d/api/turn-binding", outside, port-2000)}))
	plain := "connect?" + url.Values{"v": {"3"}, "host": {outside}, "peer": {fmt.Sprint(port)}, "password": {"pw"}, "workers": {fmt.Sprint(workers)},
		"binding": {string(binding)}}.Encode()
	key := sha256.Sum256([]byte("mrtt-chiper-key"))
	gcm := must(cipher.NewGCM(must(aes.NewCipher(key[:]))))
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return "mrtt://" + base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil))
}

// aivpnLink is the key CI had the server make (aivpn.link), with this address.
func aivpnLink(peer string) string {
	text := strings.TrimSpace(string(must(os.ReadFile(filepath.Join(os.Getenv("SERVERS"), "aivpn.link")))))
	body := strings.TrimRight(strings.TrimPrefix(text, "aivpn://"), "=")
	var key map[string]any
	if err := json.Unmarshal(must(base64.RawURLEncoding.DecodeString(strings.NewReplacer("+", "-", "/", "_").Replace(body))), &key); err != nil {
		panic(err)
	}
	key["s"] = peer
	return "aivpn://" + base64.RawURLEncoding.EncodeToString(must(json.Marshal(key)))
}

// anonymous is the memory of a process that is not of a file: what a transport that is not Go took.
func anonymous(pid string) uint64 {
	status, _ := os.ReadFile("/proc/" + pid + "/status")
	for line := range strings.Lines(string(status)) {
		if rest, ok := strings.CutPrefix(line, "RssAnon:"); ok {
			var kb uint64
			_, _ = fmt.Sscan(rest, &kb)
			return kb << 10
		}
	}
	return 0
}

// native is what the Rust transports hold. In the extension they are libraries; here CSQTT and Slipstream are child processes.
func native() uint64 {
	var sum uint64
	tasks, _ := filepath.Glob("/proc/self/task/*/children")
	for _, task := range tasks {
		list, _ := os.ReadFile(task)
		for _, pid := range strings.Fields(string(list)) {
			exe, _ := os.Readlink("/proc/" + pid + "/exe")
			if name := filepath.Base(exe); strings.HasPrefix(name, "csqtt") || strings.HasPrefix(name, "slipstream") {
				sum += anonymous(pid)
			}
		}
	}
	return sum
}

// bucket is as much of S3 as S3 Bypass uses.
func bucket(port int) {
	type object struct {
		data []byte
		at   time.Time
	}
	var access sync.Mutex
	objects := map[string]object{}
	type content struct {
		Key          string
		LastModified string
		Size         int
	}
	type prefix struct{ Prefix string }
	type listing struct {
		XMLName        xml.Name `xml:"ListBucketResult"`
		IsTruncated    bool
		Contents       []content
		CommonPrefixes []prefix
	}
	go func() {
		panic(http.ListenAndServe(fmt.Sprintf("127.0.0.1:%d", port), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/b"), "/")
			q := r.URL.Query()
			body, _ := io.ReadAll(r.Body)
			time.Sleep(20 * time.Millisecond) // a bucket is never as near as the loopback
			access.Lock()
			defer access.Unlock()
			switch {
			case r.Method == http.MethodPut:
				objects[key] = object{body, time.Now()}
			case r.Method == http.MethodDelete:
				delete(objects, key)
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodPost && q.Has("delete"):
				var ask struct {
					Object []struct{ Key string }
				}
				_ = xml.Unmarshal(body, &ask)
				for _, o := range ask.Object {
					delete(objects, o.Key)
				}
				_, _ = io.WriteString(w, `<DeleteResult></DeleteResult>`)
			case r.Method == http.MethodHead && key == "":
			case key == "":
				var out listing
				seen := map[string]bool{}
				for name, o := range objects {
					rest, ok := strings.CutPrefix(name, q.Get("prefix"))
					if !ok {
						continue
					}
					if at := strings.Index(rest, "/"); at >= 0 && q.Get("delimiter") == "/" {
						if folder := q.Get("prefix") + rest[:at+1]; !seen[folder] {
							seen[folder] = true
							out.CommonPrefixes = append(out.CommonPrefixes, prefix{folder})
						}
						continue
					}
					out.Contents = append(out.Contents, content{name, o.at.UTC().Format("2006-01-02T15:04:05.000Z"), len(o.data)})
				}
				sort.Slice(out.Contents, func(i, j int) bool { return out.Contents[i].Key < out.Contents[j].Key })
				w.Header().Set("Content-Type", "application/xml")
				_ = xml.NewEncoder(w).Encode(out)
			default:
				o, ok := objects[key]
				if !ok {
					w.Header().Set("Content-Type", "application/xml")
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
					return
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(o.data)))
				_, _ = w.Write(o.data)
			}
		})))
	}()
}
