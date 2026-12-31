//go:build rlios_core && darwin

package rlios

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"RawlineCore/internal/scan"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/warpmasque"
	"github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing/common/control"
	singjson "github.com/sagernet/sing/common/json"
	"golang.org/x/sys/unix"
)

// FinderCallback receives what a search found. junk: the address answers behind AmneziaWG's junk packets.
type FinderCallback interface {
	OnResult(address string, latencyMs int32, junk bool)
	OnProgress(done, total int32)
	OnDone(err string)
}

const (
	warpSearchBudget = 90 * time.Second
	warpSearchEnough = 5
	// iOS gives a process 256 files, sockets included.
	finderSockets   = 48
	resolversEnough = 20
)

var finder struct {
	sync.Mutex
	cancel context.CancelFunc
}

func startFinder(budget time.Duration) (context.Context, context.CancelFunc) {
	StopFinder()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	finder.Lock()
	finder.cancel = cancel
	finder.Unlock()
	return ctx, cancel
}

// StopFinder ends the running search; its OnDone still comes.
func StopFinder() {
	finder.Lock()
	defer finder.Unlock()
	if finder.cancel != nil {
		finder.cancel()
		finder.cancel = nil
	}
}

// finderEgress keeps the probes on the physical network, past the running tunnel (SetProbeInterface).
type finderEgress struct{}

func (finderEgress) InterfaceFor(netip.Addr) *control.Interface { return nil }

func (finderEgress) Control() (control.Func, error) {
	name := currentProbeInterface()
	if name == "" {
		return func(string, string, syscall.RawConn) error { return nil }, nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, scan.ErrNoEgress
	}
	return func(network, _ string, conn syscall.RawConn) error {
		var failed error
		err := conn.Control(func(fd uintptr) {
			if network == "tcp6" || network == "udp6" {
				failed = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, iface.Index)
			} else {
				failed = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			}
		})
		return errors.Join(err, failed)
	}, nil
}

type warpHandshake func(ctx context.Context, target netip.AddrPort) (time.Duration, error)

// warpProber makes one handshake a call, the way the profile's own endpoint does.
func warpProber(p Profile) (warpHandshake, error) {
	var one proxySet
	if err := one.add(p, tagProxy, ""); err != nil {
		return nil, err
	}
	if len(one.endpoints) != 1 {
		return nil, errors.New("это не профиль WARP")
	}
	config, err := json.Marshal(one.endpoints[0])
	if err != nil {
		return nil, err
	}
	endpoint, err := singjson.UnmarshalExtendedContext[option.Endpoint](include.Context(context.Background()), config)
	if err != nil {
		return nil, err
	}
	switch options := endpoint.Options.(type) {
	case *option.WireGuardEndpointOptions:
		return func(ctx context.Context, target netip.AddrPort) (time.Duration, error) {
			bind, err := finderEgress{}.Control()
			if err != nil {
				return 0, err
			}
			return wireguard.ProbeHandshake(ctx, *options, target, bind)
		}, nil
	case *option.WARPMASQUEEndpointOptions:
		if t := options.TLS; t != nil && t.ECH != nil && t.ECH.Enabled && len(t.ECH.Config) == 0 {
			// The probe has no DNS of a running core to fetch the key with.
			tls := *t
			tls.ECH = nil
			options.TLS = &tls
		}
		return func(ctx context.Context, target netip.AddrPort) (time.Duration, error) {
			bind, err := finderEgress{}.Control()
			if err != nil {
				return 0, err
			}
			return warpmasque.ProbeHandshake(ctx, *options, target, bind)
		}, nil
	}
	return nil, errors.New("это не профиль WARP")
}

type warpAnswer struct {
	target  netip.AddrPort
	latency time.Duration
}

func probeWarp(ctx context.Context, shake warpHandshake, targets []netip.AddrPort, parallel int, timeout time.Duration) []warpAnswer {
	var (
		mu    sync.Mutex
		found []warpAnswer
		wg    sync.WaitGroup
	)
	slots := make(chan struct{}, parallel)
	for _, target := range targets {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			one, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			if latency, err := shake(one, target); err == nil {
				mu.Lock()
				found = append(found, warpAnswer{target, latency})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	slices.SortFunc(found, func(a, b warpAnswer) int { return cmp.Compare(a.latency, b.latency) })
	return found
}

var finderPresetName = "balanced"

// SetFinderPreset configures the WARP scanner profile: turbo, fast, balanced, thorough, ironclad.
func SetFinderPreset(preset string) {
	finderPresetName = strings.ToLower(strings.TrimSpace(preset))
}

func scaleFinder(parallel int, timeout time.Duration) (int, time.Duration) {
	switch finderPresetName {
	case "turbo":
		return min(64, parallel*3/2), max(500*time.Millisecond, timeout*7/10)
	case "fast":
		return min(48, parallel*5/4), max(700*time.Millisecond, timeout*85/100)
	case "thorough":
		return max(4, parallel*3/4), min(6*time.Second, timeout*13/10)
	case "ironclad":
		return max(4, parallel/2), min(8*time.Second, timeout*18/10)
	default:
		return parallel, timeout
	}
}

// FindWarp looks for addresses the WARP profile works on: handshakes with random addresses of Cloudflare's ranges on
// the usual ports, then on all known ones, then with junk packets in front, then with more patience. An address counts
// when a page opened through it, as filters often let the handshake alone through.
func FindWarp(profileJSON, settingsJSON, testURL string, ipv6, extendedPorts bool, callback FinderCallback) error {
	if callback == nil {
		return errors.New("nil callback")
	}
	var p Profile
	if err := json.Unmarshal([]byte(profileJSON), &p); err != nil {
		return errors.New("profile: " + err.Error())
	}
	if !isWarp(p) || len(p.Members) > 0 {
		return errors.New("это не профиль WARP")
	}
	plain, err := warpProber(p)
	if err != nil {
		return err
	}
	settings := DefaultSettings()
	if settingsJSON != "" {
		_ = json.Unmarshal([]byte(settingsJSON), &settings)
	}
	if testURL == "" {
		testURL = "https://www.google.com/generate_204"
	}
	type pass struct {
		shake     warpHandshake
		junk      bool
		addresses int
		ports     []uint16
		parallel  int
		timeout   time.Duration
	}
	var passes []pass
	ranges := warpWireGuardRanges
	if p.Outbound["type"] == "masque" {
		ranges = warpMasqueRanges
		masquePorts := warpMasquePrimaryPorts
		if extendedPorts {
			masquePorts = warpMasquePorts
		}
		// More TLS handshakes at once lose answers.
		passes = []pass{{plain, false, 8, masquePorts, 16, 1500 * time.Millisecond}, {plain, false, 4, masquePorts, 8, 4 * time.Second}}
	} else {
		all := slices.Concat(warpWireGuardPorts, warpWireGuardMore)
		passes = []pass{{plain, false, 12, warpWireGuardPorts, finderSockets, time.Second}}
		if extendedPorts {
			passes = append(passes, pass{plain, false, 4, all, finderSockets, time.Second})
		}
		if _, has := p.Outbound["amnezia_wg"]; !has {
			hidden, err := withWarpTarget(p, netip.MustParseAddrPort("162.159.192.10:2408"), true)
			if err != nil {
				return err
			}
			junked, err := warpProber(hidden)
			if err != nil {
				return err
			}
			passes = append(passes, pass{junked, true, 12, warpWireGuardPorts, finderSockets, time.Second})
			if extendedPorts {
				passes = append(passes, pass{junked, true, 4, all, finderSockets, time.Second})
			}
		}
		passes = append(passes, pass{plain, false, 6, warpWireGuardPorts, finderSockets, 3 * time.Second})
	}
	for i := range passes {
		passes[i].parallel, passes[i].timeout = scaleFinder(passes[i].parallel, passes[i].timeout)
	}
	ctx, cancel := startFinder(warpSearchBudget)
	began := time.Now()
	// Its own tests: neither a stop on another screen ends them nor its end theirs.
	var search testScope
	context.AfterFunc(ctx, search.stop)
	go func() {
		defer cancel()
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				callback.OnProgress(int32(time.Since(began).Seconds()), int32(warpSearchBudget.Seconds()))
				continue
			case <-ctx.Done():
			}
			return
		}
	}()
	go func() {
		defer cancel()
		confirmed, answered := 0, 0
		for _, s := range passes {
			if ctx.Err() != nil || confirmed > 0 {
				break
			}
			answers := probeWarp(ctx, s.shake, warpTargets(warpAddresses(ranges, ipv6, s.addresses), s.ports), s.parallel, s.timeout)
			answered += len(answers)
			// The nearest ones, a few at a time; a pass whose first eight carry no data is over.
			for tried := 0; tried < len(answers) && ctx.Err() == nil && confirmed < warpSearchEnough && (confirmed > 0 || tried < 8); tried += 4 {
				batch := answers[tried:min(tried+4, len(answers))]
				var group []Profile
				for _, a := range batch {
					if one, err := withWarpTarget(p, a.target, s.junk); err == nil {
						group = append(group, one)
					}
				}
				indices := make([]int, len(group))
				for i := range indices {
					indices[i] = i
				}
				var mu sync.Mutex
				runURLGroup(group, indices, settings, false, testURL, 5000, int32(len(group)), testRun{&search, ctx}, func(i int, latency int32, reason string) {
					mu.Lock()
					defer mu.Unlock()
					if reason == "" && latency >= 0 && ctx.Err() == nil {
						confirmed++
						callback.OnResult(batch[i].target.String(), latency, s.junk)
					}
				})
			}
		}
		switch {
		case confirmed > 0:
			callback.OnDone("")
		case errors.Is(ctx.Err(), context.Canceled):
			callback.OnDone("Поиск остановлен")
		case answered > 0:
			callback.OnDone("Адреса отвечают, но данные через них не идут. Попробуйте другой режим WARP.")
		default:
			callback.OnDone("Рабочих адресов не нашлось. Попробуйте другой режим WARP или другую сеть.")
		}
	}()
	return nil
}

// FindResolvers tries each resolver of text (addresses and ranges, one a line) with the DNS tunnel profile and reports
// those the tunnel's own server answers through; it ends after resolversEnough of them.
func FindResolvers(profileJSON, text string, callback FinderCallback) error {
	if callback == nil {
		return errors.New("nil callback")
	}
	var p Profile
	if err := json.Unmarshal([]byte(profileJSON), &p); err != nil {
		return errors.New("profile: " + err.Error())
	}
	protocol, config, err := resolverSearch(p)
	if err != nil {
		return err
	}
	entries := resolverEntries(text)
	if len(entries) == 0 {
		return errors.New("в списке нет адресов")
	}
	request := scan.ProbeRequest{Concurrency: finderSockets, MaxTargets: 4 * finderSockets,
		DNS: scan.DNSOptions{Enabled: true, Protocol: protocol, ConfigJSON: config, Timeout: 6 * time.Second}}
	if protocol == scan.DNSProtocolXDNS {
		request.DNS.Level = scan.DNSLevelQName
	}
	request.Spec = scan.Spec{DefaultPorts: []int32{53}, Shuffle: true, Seed: uint64(time.Now().UnixNano())}
	for _, e := range entries {
		request.Spec.Entries = append(request.Spec.Entries, scan.Entry{CIDR: e.prefix.String(), Port: int32(e.port)})
	}
	session, release, err := scan.Acquire("rlios-resolvers-" + time.Now().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	ctx, cancel := startFinder(time.Hour)
	go func() {
		defer cancel()
		defer release()
		found := 0
		for {
			response, err := scan.Probe(ctx, session, finderEgress{}, request)
			for _, r := range response.Results {
				if r.Passed {
					found++
					callback.OnResult(scan.DisplayTarget(r.Addr, r.ProbePort), r.DNSMs, false)
				}
			}
			callback.OnProgress(int32(min(response.NextCursor, 1<<30)), int32(min(response.Total, 1<<30)))
			switch {
			case errors.Is(ctx.Err(), context.Canceled) && found == 0:
				callback.OnDone("Поиск остановлен")
			case err != nil && ctx.Err() == nil:
				callback.OnDone(err.Error())
			case ctx.Err() == nil && found < resolversEnough && response.NextCursor < response.Total && response.NextCursor > request.Cursor:
				request.Cursor = response.NextCursor
				continue
			case found == 0:
				callback.OnDone("Ни один резолвер из списка не подошёл")
			default:
				callback.OnDone("")
			}
			return
		}
	}()
	return nil
}
