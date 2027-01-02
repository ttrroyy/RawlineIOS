package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"RawlineCore/rlios"
)

// liveServer is one server of E2E_PROTOCOLS: base64 of a gzipped list, a repository secret. Only names are printed.
type liveServer struct {
	Name    string            `json:"name"`
	Profile json.RawMessage   `json:"profile"`
	Link    string            `json:"link"`
	Hops    []json.RawMessage `json:"hops"`
	TCP     bool              `json:"tcp"`
	Slow    bool              `json:"slow"`
	// A DPI bypass: it has no server.
	Direct bool `json:"direct"`
	// How the check uses it (WAYS): "" alone, "rule", "first", "last", "selector".
	way string
}

// ways are the uses of every server to check: a rule leads one site to it, it is a hop of a chain with a SOCKS server,
// or the only member of an auto selector.
func ways() []string {
	list := strings.FieldsFunc(os.Getenv("WAYS"), func(r rune) bool { return r == ',' || r == ' ' })
	if len(list) == 0 {
		return []string{"alone"}
	}
	return list
}

// chosen tells whether ONLY, parts of the names by commas, leaves the server in.
func (s liveServer) chosen() bool {
	parts := strings.FieldsFunc(os.Getenv("ONLY"), func(r rune) bool { return r == ',' })
	return len(parts) == 0 || slices.ContainsFunc(parts, func(part string) bool {
		return strings.Contains(s.Name, strings.TrimSpace(part))
	})
}

func (s liveServer) fits(way string) bool {
	return way == "alone" || s.Hops == nil && s.Name != "socks5" && !(way == "selector" && s.Direct)
}

func liveServers() []liveServer {
	packed := must(base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("E2E_PROTOCOLS"))))
	var list []liveServer
	if err := json.NewDecoder(must(gzip.NewReader(bytes.NewReader(packed)))).Decode(&list); err != nil {
		panic(err)
	}
	return list
}

func (s liveServer) profile() (rlios.Profile, error) {
	one := func(text string) (rlios.Profile, error) {
		list, err := rlios.ParseText(text)
		if err != nil {
			return rlios.Profile{}, err
		}
		if len(list) != 1 {
			return rlios.Profile{}, fmt.Errorf("%d profiles imported", len(list))
		}
		return list[0], nil
	}
	add := func(profile json.RawMessage) string {
		return "rawline://add/" + base64.RawURLEncoding.EncodeToString(profile)
	}
	if s.Hops != nil {
		var hops []rlios.Profile
		for _, hop := range s.Hops {
			p, err := one(add(hop))
			if err != nil {
				return rlios.Profile{}, err
			}
			hops = append(hops, p)
		}
		return rlios.NewGroup("chain", "t", hops)
	}
	if s.Link != "" {
		return one(s.Link)
	}
	return one(add(s.Profile))
}

// live connects to every server as the extension does, each in a process of its own.
func live() {
	failed := []string{}
	list := liveServers()
	var hidden []string
	var hide func(v any)
	hide = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, inner := range v {
				if k != "name" && k != "tag" && k != "type" && k != "method" && k != "network" && k != "mode" {
					hide(inner)
				}
			}
		case []any:
			for _, inner := range v {
				hide(inner)
			}
		case string:
			if len(v) > 6 {
				hidden = append(hidden, v)
			}
		}
	}
	for _, s := range list {
		var raw any
		_ = json.Unmarshal(must(json.Marshal(s)), &raw)
		hide(raw)
	}
	type use struct {
		index int
		way   string
	}
	var uses []use
	for _, way := range ways() {
		for i, s := range list {
			if s.chosen() && s.fits(way) {
				uses = append(uses, use{i, way})
			}
		}
	}
	for _, u := range uses {
		s := list[u.index]
		if u.way != "alone" {
			s.Name = u.way + " " + s.Name
		}
		c := exec.Command(self, "live", strconv.Itoa(u.index), u.way)
		var said bytes.Buffer
		c.Stdout, c.Stderr = &said, &said
		timer := time.AfterFunc(100*time.Second, func() { _ = c.Process.Kill() })
		err := c.Run()
		timer.Stop()
		text := said.String()
		for _, secret := range hidden {
			text = strings.ReplaceAll(text, secret, "***")
		}
		lines := strings.Split(strings.TrimSpace(text), "\n")
		if err == nil {
			fmt.Println("PASS", s.Name, lines[len(lines)-1])
			continue
		}
		if u.way != "alone" && strings.HasPrefix(text, notTaken) {
			fmt.Println("NOT TAKEN", s.Name, strings.TrimPrefix(lines[0], notTaken))
			continue
		}
		failed = append(failed, s.Name)
		fmt.Println("FAIL", s.Name, err)
		for _, line := range lines[max(0, len(lines)-12):] {
			fmt.Println("    |", line[:min(len(line), 300)])
		}
	}
	fmt.Println(len(uses)-len(failed), "of", len(uses), "pass or are refused with a reason; failed:", strings.Join(failed, ", "))
	// A check of nothing is no success.
	if len(failed) > 0 || len(uses) == 0 {
		os.Exit(1)
	}
}

// notTaken opens the answer about a combination that the app refuses with a reason.
const notTaken = "not taken: "

func liveOne(s liveServer) error {
	profile, err := s.profile()
	if err != nil {
		return fmt.Errorf("import: %w", err)
	}
	settings := rlios.DefaultSettings()
	settings.LogLevel = "warn"
	if s.way != "alone" {
		var other rlios.Profile
		for _, o := range liveServers() {
			if o.Name == "socks5" {
				other = must(o.profile())
			}
		}
		switch s.way {
		case "first":
			profile, err = rlios.NewGroup("chain", "t", []rlios.Profile{profile, other})
		case "last":
			profile, err = rlios.NewGroup("chain", "t", []rlios.Profile{other, profile})
		case "selector":
			profile, err = rlios.NewGroup("urltest", "t", []rlios.Profile{profile})
		case "rule":
			settings.RouteServers = map[string]rlios.RouteServer{"t": {Profile: profile}}
			settings.RouteProfile = &rlios.ProviderRoute{GlobalProxy: true, Rules: []rlios.RouteRule{
				{Name: "t", Action: "proxy", Server: "t", Domain: []string{"www.cloudflare.com", "speed.cloudflare.com"}},
				{Name: "u", Action: "proxy", Server: "t", IPCIDR: []string{"162.159.200.1/32"}}}}
			profile = other
		default:
			err = errors.New("unknown way " + s.way)
		}
		if err != nil {
			return errors.New(notTaken + err.Error())
		}
	}
	run, err := rlios.BuildConfig(profile, settings)
	if err != nil {
		if s.way != "alone" {
			return errors.New(notTaken + err.Error())
		}
		return err
	}
	free := func() (int, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port, nil
	}
	if err := run.AssignBridgePorts(free); err != nil {
		return err
	}
	port, err := free()
	if err != nil {
		return err
	}
	// A loopback inbound in place of the tun; routing and DNS stay the extension's.
	inbounds := []any{mixed("tun-in", port)}
	for _, in := range run.Core["inbounds"].([]any) {
		if in.(map[string]any)["type"] == "socks" { // Xray's way back into the core
			inbounds = append(inbounds, in)
		}
	}
	run.Core["inbounds"] = inbounds
	delete(run.Core, "services")
	delete(run.Core, "experimental")
	for _, spec := range run.Carriers {
		if err := startCarrier(spec); err != nil {
			return err
		}
	}
	began := time.Now()
	start(run.Core, run.Xray)
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(must(url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))))}}
	get := func(address string) ([]byte, error) {
		answer, err := client.Get(address)
		if err != nil {
			return nil, err
		}
		defer answer.Body.Close()
		return io.ReadAll(answer.Body)
	}
	var page []byte
	for range 10 { // a tunnel that is still being set up refuses at once
		if page, err = get("https://www.cloudflare.com/cdn-cgi/trace"); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return fmt.Errorf("page: %w", err)
	}
	_, exit, _ := strings.Cut(string(page), "\nip=")
	exit, _, _ = strings.Cut(exit, "\n")
	if exit == "" || !s.Direct && !strings.Contains(string(must(json.Marshal(liveServers()))), exit) {
		return errors.New("the page came past the server")
	}
	came, size := time.Since(began), 5_000_000
	if s.Slow {
		size = 200_000
	}
	client.Timeout = 50 * time.Second
	from := time.Now()
	file, err := get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size))
	if err != nil || len(file) != size {
		return fmt.Errorf("file: %d of %d bytes: %v", len(file), size, err)
	}
	speed := float64(size) / 1e6 / time.Since(from).Seconds()
	udp := askTime(port)
	if udp != nil && !s.TCP {
		return fmt.Errorf("udp: %w", udp)
	}
	fmt.Printf("page in %.1f s, %.1f MB/s, udp %v\n", came.Seconds(), speed, udp == nil)
	return nil
}

// askTime asks a time server through the SOCKS side of the inbound: DNS would be answered by the client itself.
func askTime(port int) error {
	control, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(20 * time.Second))
	answer := make([]byte, 10)
	if _, err = control.Write([]byte{5, 1, 0}); err == nil {
		_, err = io.ReadFull(control, answer[:2])
	}
	if err == nil {
		_, err = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	}
	if err == nil {
		_, err = io.ReadFull(control, answer)
	}
	if err != nil || answer[1] != 0 {
		return fmt.Errorf("no association: %v %d", err, answer[1])
	}
	relay, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", binary.BigEndian.Uint16(answer[8:])))
	if err != nil {
		return err
	}
	defer relay.Close()
	question := append([]byte{0, 0, 0, 1, 162, 159, 200, 1, 0, 123, 0x1b}, make([]byte, 47)...)
	got := make([]byte, 2048)
	for range 4 {
		_, _ = relay.Write(question)
		_ = relay.SetReadDeadline(time.Now().Add(3 * time.Second))
		if n, err := relay.Read(got); err == nil && n >= 58 && got[10]&7 == 4 {
			return nil
		}
	}
	return errors.New("no answer")
}
