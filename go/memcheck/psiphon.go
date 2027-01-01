//go:build memcheck_psiphon

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	masquetransport "github.com/sagernet/sing-box/transport/warpmasque"
	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"RawlineCore/internal/psiphon"
	"RawlineCore/internal/warp"
	"RawlineCore/rlios"
)

// WARP with a region of Psiphon, which the extension runs inside its own process (rlios/psiphon_ios_core.go, whose
// bridge CI copies beside this file). Its servers and Cloudflare's are the real ones, so this check needs the Internet.
func init() { psiphonCheck = checkPsiphon }

// Several, as each limits the shared addresses of Psiphon at times.
var bigFiles = [][2]string{
	{"dl.google.com", "/go/go1.22.0.linux-amd64.tar.gz"},
	{"cachefly.cachefly.net", "/100mb.test"},
	{"archive.ubuntu.com", "/ubuntu/ls-lR.gz"},
	{"deb.debian.org", "/debian/ls-lR.gz"},
	{"speed.cloudflare.com", "/__down?bytes=50000000"},
}

func checkPsiphon(mode string) error {
	debug.SetMemoryLimit(int64(envInt("LIMIT", 30)) << 20)
	debug.SetGCPercent(envInt("PERCENT", 50))
	runtime.GOMAXPROCS(envInt("PROCS", 3))
	region := os.Getenv("REGION")
	if region == "" {
		region = "CH"
	}
	bridge := &inProcessPsiphonBridge{}
	masquetransport.PsiphonHandshakeDialer = func(_ context.Context, region string, _ N.Dialer) (N.Dialer, func(), error) {
		dir, err := os.MkdirTemp("", "psiphon")
		if err != nil {
			return nil, nil, err
		}
		config, err := psiphon.BuildConfigJSON(region, dir, 0)
		if err != nil {
			return nil, nil, err
		}
		began := time.Now()
		port, err := bridge.Start(string(config), 45)
		fmt.Printf("  psiphon: up in %.1f s, %v; the process holds %.1f MB\n", time.Since(began).Seconds(), err, mb(held()))
		if err != nil {
			return nil, nil, err
		}
		stop := func() {
			bridge.Stop()
			_ = os.RemoveAll(dir)
			fmt.Printf("  psiphon: stopped; the process holds %.1f MB\n", mb(held()))
		}
		return socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(port)), socks.Version5, "", ""), stop, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	id, err := warp.Register(ctx, warp.TunnelMASQUE, "", nil, warp.TLSFragmentOptions{})
	cancel()
	if err != nil {
		return fmt.Errorf("a WARP for the check: %w", err)
	}
	profile, err := rlios.WarpProfile("masque", rlios.WarpIdentity{IPv4: id.IPv4, IPv6: id.IPv6, PrivateKey: id.PrivateKey, PeerPublicKey: id.PeerPublicKey, Endpoint: id.Endpoint})
	if err != nil {
		return err
	}
	if mode != "warp" {
		profile.Outbound["handshake_region"] = region
	}
	if mode == "region" {
		profile.Outbound["detour_handshake_only"] = true
	}
	settings := rlios.DefaultSettings()
	settings.LogLevel = "error"
	if level := os.Getenv("LOG"); level != "" {
		settings.LogLevel = level
	}
	run, err := rlios.BuildConfig(profile, settings)
	if err != nil {
		return err
	}
	mixedPort := envInt("PORT", 25000)
	tunPort := mixedPort + 2000
	run.Core["inbounds"] = []any{mixed("kick", mixedPort+4000), mixed("beside", mixedPort+5000)}
	run.Core["route"] = map[string]any{"final": "proxy", "rules": []any{map[string]any{"inbound": []string{"kick"}, "outbound": "tun-in"}}}
	endpoints, _ := run.Core["endpoints"].([]any)
	run.Core["endpoints"] = append(endpoints, map[string]any{"type": "wireguard", "tag": "tun-in", "address": []string{"10.8.0.1/32"}, "mtu": 1280,
		"private_key": b64(tunKey.Bytes()), "listen_port": tunPort, "peers": []any{map[string]any{
			"public_key": b64(phoneKey.PublicKey().Bytes()), "allowed_ips": []string{"10.8.0.2/32"}}}})
	for _, part := range []string{"dns", "services", "experimental"} {
		delete(run.Core, part)
	}
	targets := make([]string, len(bigFiles))
	for i, file := range bigFiles {
		addresses, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", file[0])
		if err != nil {
			return err
		}
		targets[i] = net.JoinHostPort(addresses[0].String(), "80")
	}
	tun.MeasureLocal = true
	start(run.Core, run.Xray)
	rlios.Relieve(held)
	// Past the phone's side: tells a tunnel that carries nothing from a fault of this check.
	if beside, err := (&http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(must(url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort+5000))))}}).Get("http://1.1.1.1/cdn-cgi/trace"); err != nil {
		fmt.Println("  beside the phone:", err)
	} else {
		text, _ := io.ReadAll(beside.Body)
		beside.Body.Close()
		for line := range strings.Lines(string(text)) {
			if strings.HasPrefix(line, "warp=") || strings.HasPrefix(line, "loc=") {
				fmt.Print("  beside the phone: ", line)
			}
		}
	}
	kick(mixedPort+4000, "10.8.0.2")
	stopPhone, err := child("psiphon", "phone", "", "", strconv.Itoa(tunPort), strconv.Itoa(mixedPort))
	if err != nil {
		return err
	}
	defer stopPhone()

	var peak, asked atomic.Uint64
	go func() {
		for range time.Tick(50 * time.Millisecond) {
			peak.Store(max(peak.Load(), held()))
			asked.Store(max(asked.Load(), reserved()))
		}
	}()
	proxy := must(url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort)))
	var chosen, refused atomic.Int64
	fetch := func(via string, which int64, paused bool) (net.Conn, io.Reader, error) {
		target, file := targets[which], bigFiles[which]
		c, err := net.DialTimeout("tcp", via, 5*time.Second)
		if err != nil {
			return nil, nil, err
		}
		if paused {
			_ = c.(*net.TCPConn).SetReadBuffer(16 << 10)
		}
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		r := bufio.NewReaderSize(c, 4096)
		if response, err := http.ReadResponse(r, nil); err != nil || response.StatusCode != 200 {
			c.Close()
			return nil, nil, fmt.Errorf("CONNECT: %v %v", response, err)
		}
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n", file[1], file[0])
		response, err := http.ReadResponse(r, nil)
		if err != nil {
			c.Close()
			return nil, nil, err
		}
		if response.StatusCode != 200 {
			c.Close()
			refused.Add(1)
			return nil, nil, fmt.Errorf("%s: %s", file[0], response.Status)
		}
		_, err = io.ReadFull(r, make([]byte, 2000))
		return c, r, err
	}
	get := func(paused bool) (net.Conn, io.Reader, error) { return fetch(proxy.Host, chosen.Load(), paused) }
	// What each host gives through the phone and, next to it, past the phone: packets against the core's own connections.
	var probes sync.WaitGroup
	var usable atomic.Int64
	usable.Store(-1)
	for i := range bigFiles {
		for way, via := range map[string]string{"phone": proxy.Host, "beside": fmt.Sprintf("127.0.0.1:%d", mixedPort+5000)} {
			probes.Go(func() {
				from, n, told := time.Now(), int64(0), "fine"
				c, r, err := fetch(via, int64(i), false)
				if c != nil && err == nil {
					_ = c.SetDeadline(time.Now().Add(10 * time.Second))
					n, err = io.Copy(io.Discard, io.LimitReader(r, 1<<20))
				}
				if c != nil {
					c.Close()
				}
				if err != nil {
					told = err.Error()
				} else if way == "phone" {
					usable.CompareAndSwap(-1, int64(i))
				}
				fmt.Printf("  host %s %s: %d KB in %.1f s, %s\n", bigFiles[i][0], way, n>>10, time.Since(from).Seconds(), told)
			})
		}
	}
	probes.Wait()
	chosen.Store(max(usable.Load(), 0))
	refused.Store(0)
	began := time.Now()
	for {
		c, _, err := get(true)
		if c != nil {
			c.Close()
		}
		if err == nil {
			break
		}
		fmt.Println("  not yet:", err)
		chosen.Store((chosen.Load() + 1) % int64(len(bigFiles)))
		if time.Since(began) > 40*time.Second {
			return fmt.Errorf("nothing came through: %w", err)
		}
	}
	connected, connectPeak := time.Since(began), peak.Load()
	time.Sleep(3 * time.Second)
	idle := held()
	peak.Store(0)
	// One download with nothing beside it: tells a slow way from one that the paused connections block.
	alone := 0.0
	if c, r, err := get(false); err == nil {
		from := time.Now()
		_ = c.SetDeadline(from.Add(6 * time.Second))
		n, _ := io.Copy(io.Discard, r)
		alone = float64(n) * 8 / time.Since(from).Seconds() / 1e6
		c.Close()
	}
	var paused, running atomic.Int64
	for range envInt("STALLED", 40) {
		go func() {
			if c, _, err := get(true); err == nil {
				paused.Add(1)
				defer c.Close()
				select {}
			}
		}()
	}
	time.Sleep(8 * time.Second)
	for range envInt("DOWN", 6) {
		go func() {
			_, r, err := get(false)
			if err != nil {
				return
			}
			block := make([]byte, 64<<10)
			for {
				n, err := r.Read(block)
				running.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(10 * time.Second)
	verdict := "ok"
	if running.Load() == 0 {
		verdict = "STALLED"
	}
	if limit := envInt("LIMIT_MB", 0); limit > 0 && max(peak.Load(), connectPeak) > uint64(limit)<<20 {
		verdict = fmt.Sprintf("OVER %d MB", limit)
	}
	fmt.Printf("psiphon %-8s %s: connected in %.1f s with a peak of %.1f MB, idle %.1f, %d paused and 6 running %.1f MB (asked for %.1f), down %.2f Mbit/s, one alone %.2f, %s refused %d  %s\n",
		mode, region, connected.Seconds(), mb(connectPeak), mb(idle), paused.Load(), mb(peak.Load()), mb(asked.Load()), float64(running.Load())*8/10/1e6, alone, bigFiles[chosen.Load()][0], refused.Load(), verdict)
	if verdict != "ok" {
		return fmt.Errorf("%s", verdict)
	}
	return nil
}
