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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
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
	singjson "github.com/sagernet/sing/common/json"

	_ "RawlineCore/internal/distro/all"
	"RawlineCore/internal/xray"
	"RawlineCore/rlios"
)

const id = "11111111-2222-3333-4444-555555555555"

type sample struct {
	name, link string
	xray, box  map[string]any // the server's side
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
	return []sample{
		{name: "xhttp h2 packet-up", link: base + "&type=xhttp&path=%2Fx&mode=packet-up", xray: vless("xhttp", xh)},
		{name: "xhttp h2 stream-up", link: base + "&type=xhttp&path=%2Fx&mode=stream-up", xray: vless("xhttp", xh)},
		{name: "xhttp h2 stream-one", link: base + "&type=xhttp&path=%2Fx&mode=stream-one", xray: vless("xhttp", xh)},
		{name: "xhttp h3", link: base + "&type=xhttp&path=%2Fx&alpn=h3", xray: vless("xhttp", xh, "h3")},
		{name: "vless grpc", link: base + "&type=grpc&serviceName=g", xray: vless("grpc", map[string]any{"grpcSettings": map[string]any{"serviceName": "g"}}, "h2")},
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
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der := must(x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key))
	_ = os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "key.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(key))}), 0o600)
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// origin sends without an end on GET and swallows a POST.
func origin(addr string) {
	block := make([]byte, 64<<10)
	_ = http.ListenAndServe(addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	ctx := include.Context(context.Background())
	options := must(singjson.UnmarshalExtendedContext[option.Options](ctx, must(json.Marshal(core))))
	if err := must(box.New(box.Options{Context: ctx, Options: options})).Start(); err != nil {
		panic(err)
	}
}

func server(s sample, originAddr string) {
	go origin(originAddr)
	core := map[string]any{"log": map[string]any{"disabled": true}, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}}
	var x map[string]any
	if s.box != nil {
		core["inbounds"] = []any{s.box}
	} else {
		x = map[string]any{"log": map[string]any{"loglevel": "warning"}, "inbounds": []any{s.xray},
			"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}}}
	}
	start(core, x)
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin) // until the client goes
}

func peakOf(samples *[]uint64) uint64 {
	var peak uint64
	for _, v := range *samples {
		peak = max(peak, v)
	}
	return peak
}

// held is what the Go runtime took from the system and did not give back: the part of the footprint that is ours.
func held() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.Sys - m.HeapReleased
}

func client(s sample, originAddr string, mixedPort int) error {
	debug.SetMemoryLimit(30 << 20)
	debug.SetGCPercent(50)
	profile, err := rlios.ParseLink(s.link + "#t")
	if err != nil {
		return err
	}
	settings := rlios.DefaultSettings()
	settings.LogLevel = "error"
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
	// The extension's core config with a loopback inbound in place of the tun.
	run.Core["inbounds"] = []any{map[string]any{"type": "mixed", "tag": "tun-in", "listen": "127.0.0.1", "listen_port": mixedPort}}
	run.Core["route"] = map[string]any{"final": "proxy"}
	delete(run.Core, "dns")
	delete(run.Core, "services")
	delete(run.Core, "experimental")
	start(run.Core, run.Xray)
	proxy := must(url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort)))
	get := func() (net.Conn, *bufio.Reader, error) {
		c, err := net.DialTimeout("tcp", proxy.Host, 5*time.Second)
		if err != nil {
			return nil, nil, err
		}
		// A phone's app leaves little unread in the kernel; what matters is what the core holds.
		_ = c.(*net.TCPConn).SetReadBuffer(16 << 10)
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
	first, r, err := get()
	if err != nil {
		return err
	}
	fmt.Fprintf(first, "GET / HTTP/1.1\r\nHost: o\r\n\r\n")
	_ = first.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(r, make([]byte, 100)); err != nil {
		return fmt.Errorf("first answer: %w", err)
	}
	_ = first.SetReadDeadline(time.Time{})
	debug.FreeOSMemory()
	idle := held()

	var peaks []uint64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				peaks = append(peaks, held())
			}
		}
	}()
	// Paused downloads.
	stalled := envInt("STALLED", 40)
	for range stalled {
		go func() {
			c, r, err := get()
			if err != nil {
				return
			}
			fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: o\r\n\r\n")
			_, _ = io.ReadFull(r, make([]byte, 2000))
			<-stop
			c.Close()
		}()
	}
	time.Sleep(3 * time.Second)
	paused := held()
	heap(".paused")
	// Running ones beside them, and uploads.
	var down, up atomic.Int64
	began := time.Now()
	for range 6 {
		go func() {
			c, r, err := get()
			if err != nil {
				return
			}
			fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: o\r\n\r\n")
			block := make([]byte, 32<<10)
			for {
				n, err := r.Read(block)
				down.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(3 * time.Second)
	downRate := float64(down.Load()) * 8 / time.Since(began).Seconds() / 1e6
	began = time.Now()
	for range 6 {
		go func() {
			c, _, err := get()
			if err != nil {
				return
			}
			fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: o\r\nContent-Length: 100000000000\r\n\r\n")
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
	time.Sleep(3 * time.Second)
	heap(".load")
	upRate := float64(up.Load()) * 8 / time.Since(began).Seconds() / 1e6
	close(stop)
	<-done
	peak := peakOf(&peaks)
	verdict := "ok"
	if limit := envInt("LIMIT_MB", 0); limit > 0 && peak > uint64(limit)<<20 {
		verdict = fmt.Sprintf("OVER %d MB", limit)
	}
	if down.Load() == 0 || up.Load() == 0 {
		verdict = "STALLED"
	}
	fmt.Printf("%-22s idle %5.1f  %d paused %5.1f  peak %5.1f MB   down %6.0f up %6.0f Mbit/s  %s\n",
		s.name, mb(idle), stalled, mb(paused), mb(peak), downRate, upRate, verdict)
	if verdict != "ok" {
		os.Exit(1)
	}
	os.Exit(0)
	return nil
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
}

func mb(n uint64) float64 { return float64(n) / (1 << 20) }

func envInt(name string, or int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return or
}

func main() {
	if len(os.Args) == 6 {
		port, mixed := must(strconv.Atoi(os.Args[4])), must(strconv.Atoi(os.Args[5]))
		for _, s := range samples(os.Args[2], os.Args[3], port) {
			if s.name != os.Getenv("SAMPLE") {
				continue
			}
			originAddr := fmt.Sprintf("127.0.0.1:%d", port+1000)
			if os.Args[1] == "server" {
				server(s, originAddr)
				return
			}
			if err := client(s, originAddr, mixed); err != nil {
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
	for i, s := range samples(dir, pin, 0) {
		if only := os.Getenv("ONLY"); only != "" && !strings.Contains(s.name, only) {
			continue
		}
		slots <- struct{}{}
		running.Go(func() {
			defer func() { <-slots }()
			if err := measure(s.name, dir, pin, i); err != nil {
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

func measure(name, dir, pin string, i int) error {
	port := strconv.Itoa(21000 + i)
	env := append(os.Environ(), "SAMPLE="+name)
	srv := exec.Command(os.Args[0], "server", dir, pin, port, "0")
	srv.Env, srv.Stderr = env, os.Stderr
	in, out := must(srv.StdinPipe()), must(srv.StdoutPipe())
	if err := srv.Start(); err != nil {
		return err
	}
	defer func() {
		_ = in.Close()
		_ = srv.Process.Kill()
		_ = srv.Wait()
	}()
	// Xray prints its deprecation notes first.
	lines := bufio.NewScanner(out)
	for ready := false; !ready; ready = lines.Text() == "ready" {
		if !lines.Scan() {
			return errors.New("the server did not start")
		}
	}
	go func() { _, _ = io.Copy(io.Discard, out) }()
	cli := exec.Command(os.Args[0], "client", dir, pin, port, strconv.Itoa(23000+i))
	cli.Env, cli.Stdout, cli.Stderr = env, os.Stdout, os.Stderr
	return cli.Run()
}
