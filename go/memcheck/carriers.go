package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"RawlineCore/carriers/cottendns/cmd/rawline-cottendns"
	cottenserver "RawlineCore/carriers/cottendns/server"
	soarlib "RawlineCore/carriers/soar"
	"RawlineCore/carriers/soar/cmd/rawline-soar"
	"RawlineCore/carriers/sstp"
	"RawlineCore/rlios"

	"github.com/sagernet/sing-box/transport/masterdns/masterdnstest"
	N "github.com/sagernet/sing/common/network"
)

// The native transports whose server can be had here. The extension runs them the same way (carrier_program_core.go):
// in its own process, behind a SOCKS bridge.
var programs = map[string]func([]string, io.Reader, io.Writer) error{"sstp": sstp.Run, "soar": soar.Run, "cottendns": cottendns.Run}

func init() {
	for kind := range programs {
		rlios.RegisterCarrier(kind, func() rlios.Carrier { return nil }) // BuildConfig asks only whether it is linked
	}
}

func startCarrier(spec rlios.CarrierSpec) error {
	cfg := spec.PrivateConfig()
	if cfg["system_resolvers"] != nil {
		cfg["system_resolvers"] = cfg["resolvers"] // nothing of this leaves the computer
	}
	file := filepath.Join(os.TempDir(), fmt.Sprintf("memcheck-%s-%d.json", spec.Kind, os.Getpid()))
	if err := os.WriteFile(file, must(json.Marshal(cfg)), 0o600); err != nil {
		return err
	}
	var out io.Writer = io.Discard
	if os.Getenv("LOG") != "" {
		out = os.Stderr
	}
	stdin, _ := io.Pipe()
	ended := make(chan error, 1)
	go func() {
		ended <- programs[spec.Kind]([]string{"--rawline-config", file}, stdin, out)
	}()
	defer os.Remove(file)
	for range 150 {
		select {
		case err := <-ended:
			return fmt.Errorf("%s ended: %v", spec.Kind, err)
		case <-time.After(100 * time.Millisecond):
		}
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", spec.SOCKSPort)); err == nil {
			c.Close()
			return nil
		}
	}
	return fmt.Errorf("%s did not come up", spec.Kind)
}

var soarKey = ed25519.NewKeyFromSeed([]byte("rawline memcheck, not a secret 1"))

var cottenKey = strings.Repeat("ab", 16)

func soarServer(port int) {
	pc := must(net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port)))
	go func() {
		panic(soarlib.Serve(context.Background(), pc, soarlib.ServerConfig{Zone: "t.test", PrivateKey: soarKey, Dial: (&net.Dialer{}).DialContext}))
	}()
}

func dialHere(ctx context.Context, network, address string) (net.Conn, error) {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+port)
}

func cottenServer(port int) {
	server := must(cottenserver.New(context.Background(), cottenserver.Config{Domain: "c.test", Key: cottenKey, DialContext: dialHere,
		ExchangeDNS: func(context.Context, []byte) ([]byte, error) { return nil, io.EOF }, Allowed: func() bool { return true }}))
	pc := must(net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port)))
	go func() {
		for {
			packet := make([]byte, 4096)
			n, from, err := pc.ReadFrom(packet)
			if err != nil {
				continue
			}
			go func() {
				if answer := server.HandleDNS(packet[:n]); answer != nil {
					_, _ = pc.WriteTo(answer, from)
				}
			}()
		}
	}()
}

// masterServer answers sing-box's own MasterDNS outbound.
func masterServer(port int) {
	server := must(masterdnstest.NewServer(masterdnstest.Options{Domain: "m.test", EncryptionMethod: "xor", EncryptionKey: cottenKey, Dialer: N.SystemDialer}))
	go server.ServePacket(must(net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))))
}

// tlsSite is the site whose handshake ShadowTLS shows.
func tlsSite(dir string, port int) {
	cert := must(tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")))
	l := must(tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{Certificates: []tls.Certificate{cert}}))
	go func() {
		for {
			if c, err := l.Accept(); err == nil {
				go func() { _, _ = io.Copy(io.Discard, c); c.Close() }()
			}
		}
	}()
}
