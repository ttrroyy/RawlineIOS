package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"time"

	"golang.org/x/net/proxy"

	"RawlineCore/rlios"
)

// A server is tested while the tunnel is connected to it (rlios/held.go): through the tunnel, and MRTT with other
// settings by its own handshake from another process, as the app is one.

const testSecret = "memcheck"

// arguments are this process's: the transports put their own in os.Args when they start.
var arguments = os.Args

// testInbound is the config's inbound for the tests and its rules.
func testInbound(core map[string]any) (in any, rules []any) {
	for _, item := range core["inbounds"].([]any) {
		if m, ok := item.(map[string]any); ok && m["tag"] == "test-in" {
			in = item
		}
	}
	route, _ := core["route"].(map[string]any)
	list, _ := route["rules"].([]any)
	for _, item := range list {
		if from, ok := item.(map[string]any)["inbound"].([]string); ok && from[0] == "test-in" {
			rules = append(rules, item)
		}
	}
	return in, rules
}

// backInbounds are the way an Xray server takes back into the core, to the hop before it (rlios backToCore).
func backInbounds(core map[string]any) (in, rules []any) {
	tags := map[string]bool{}
	for _, item := range core["inbounds"].([]any) {
		if m, ok := item.(map[string]any); ok && m["type"] == "socks" {
			in, tags[m["tag"].(string)] = append(in, item), true
		}
	}
	route, _ := core["route"].(map[string]any)
	list, _ := route["rules"].([]any)
	for _, item := range list {
		if from, ok := item.(map[string]any)["inbound"].([]string); ok && tags[from[0]] {
			rules = append(rules, item)
		}
	}
	return in, rules
}

func heldProfile(running, p rlios.Profile, ping bool) (out rlios.Profile, err error) {
	was, _ := json.Marshal([]rlios.Profile{running})
	asked, _ := json.Marshal(p)
	answer := rlios.HeldProfile(string(was), string(asked), testSecret, ping)
	if err := json.Unmarshal([]byte(answer), &out); err != nil {
		return out, fmt.Errorf("not tested: %q", answer)
	}
	return out, nil
}

func testHeld(s sample, running rlios.Profile, origin string, get func() (net.Conn, *bufio.Reader, error)) error {
	p, err := heldProfile(running, running, true)
	if err != nil {
		return err
	}
	at := fmt.Sprintf("127.0.0.1:%d", rlios.TestPort)
	ask := func(password string) (time.Duration, error) {
		began := time.Now()
		dialer, err := proxy.SOCKS5("tcp", at, &proxy.Auth{User: p.Outbound["username"].(string), Password: password}, proxy.Direct)
		if err != nil {
			return 0, err
		}
		c, err := dialer.Dial("tcp", origin)
		if err != nil {
			return 0, err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: o\r\n\r\n")
		_, err = io.ReadFull(c, make([]byte, 100))
		return time.Since(began), err
	}
	through, err := ask(testSecret)
	if err != nil {
		return fmt.Errorf("through the tunnel: %w", err)
	}
	if _, err := ask("wrong"); err == nil {
		return errors.New("the test inbound let in a wrong password")
	}
	if running.Type == "mrtt" {
		stop, err := child(s.name, append([]string{"ping"}, arguments[2:]...)...)
		if err != nil {
			return err
		}
		stop()
	}
	// The tunnel is still there.
	c, r, err := get()
	if err != nil {
		return fmt.Errorf("after the tests: %w", err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: o\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(r, make([]byte, 100)); err != nil {
		return fmt.Errorf("after the tests: %w", err)
	}
	fmt.Printf("%-22s tested while connected: %d ms through the tunnel, which stays\n", s.name, through.Milliseconds())
	return nil
}

// pingHeld is the app: a ping of the connected MRTT server with other settings.
func pingHeld(s sample) {
	running := must(s.profile())
	maps.Copy(running.Carrier, s.set)
	other := running
	other.Carrier = maps.Clone(running.Carrier)
	other.Carrier["workers"], other.Carrier["obfs"] = 18, "video"
	ms, err := rlios.MRTTPing(must(heldProfile(running, other, true)))
	if err != nil {
		fmt.Fprintln(os.Stderr, "ping:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "%-22s its handshake: %d ms\n", s.name, ms)
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
}
