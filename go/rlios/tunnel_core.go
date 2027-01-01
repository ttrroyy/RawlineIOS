//go:build rlios_core && darwin

package rlios

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"RawlineCore/mobile"

	"github.com/sagernet/sing/common/memory"

	"golang.org/x/sys/unix"
)

// TunnelHost is implemented in Swift by PacketTunnelProvider.
type TunnelHost interface {
	// ApplyNetworkSettings must block until setTunnelNetworkSettings completes. settingsJSON is
	// NetworkSettings below.
	ApplyNetworkSettings(settingsJSON string) error
	WriteLog(level int32, message string)
}

type NetworkSettings struct {
	MTU          int32      `json:"mtu"`
	IPv4         []Prefix   `json:"ipv4,omitempty"`
	IPv6         []Prefix   `json:"ipv6,omitempty"`
	IPv4Included []Prefix   `json:"ipv4_included,omitempty"`
	IPv4Excluded []Prefix   `json:"ipv4_excluded,omitempty"`
	IPv6Included []Prefix   `json:"ipv6_included,omitempty"`
	IPv6Excluded []Prefix   `json:"ipv6_excluded,omitempty"`
	DNSServers   []string   `json:"dns_servers,omitempty"`
	HTTPProxy    *HTTPProxy `json:"http_proxy,omitempty"`
}

type HTTPProxy struct {
	Server string   `json:"server"`
	Port   int32    `json:"port"`
	Bypass []string `json:"bypass,omitempty"`
	Match  []string `json:"match,omitempty"`
}

// The extension's jetsam limit is ~50 MB; keep the Go heap well below it.
const extensionMemoryLimit = 30 << 20

// coreProcs: each processor of the Go runtime keeps pools of buffers of its own, 2 to 5 MB at the peak with an iPhone's
// six. Three still carry hundreds of megabits.
const coreProcs = 3

type Tunnel struct {
	host     TunnelHost
	access   sync.Mutex
	instance *mobile.Instance
	carriers []*runningCarrier
	captcha  string
	watchdog chan struct{}
	relief   *memoryRelief

	ifaceAccess sync.Mutex
	listener    mobile.InterfaceUpdateListener
	ifaceName   string
	ifaceIndex  int32
	expensive   bool
	constrained bool
	haveIface   bool
	offline     bool
	gateways    []string
}

type logSink struct{ host TunnelHost }

func (s logSink) Write(level int32, message string) { s.host.WriteLog(level, message) }

// NewTunnel prepares the core inside the extension. basePath holds geo assets and rule sets,
// workingPath the cache file, tempPath scratch files; all three live in the app group container.
func NewTunnel(host TunnelHost, basePath, workingPath, tempPath string, debugLog bool) (*Tunnel, error) {
	SetDataDir(basePath)
	if host == nil {
		return nil, errors.New("nil host")
	}
	debug.SetMemoryLimit(extensionMemoryLimit)
	debug.SetGCPercent(50)
	runtime.GOMAXPROCS(min(runtime.NumCPU(), coreProcs))
	if err := mobile.Setup(&mobile.SetupOptions{
		BasePath: basePath, WorkingPath: workingPath, TempPath: tempPath, LogMaxLines: 2048, Debug: debugLog,
	}); err != nil {
		return nil, err
	}
	if err := writeEmptyRuleSets(basePath); err != nil {
		host.WriteLog(2, "rule-sets: "+err.Error())
	}
	mobile.SetLogSink(logSink{host})
	// The native transports keep small files relative to the current directory (vk_profile.json and
	// the captcha fingerprint, MRTT's DNS binding files); an extension starts in a directory it cannot
	// write, so their saves failed silently and every start began from nothing.
	if err := os.Chdir(workingPath); err != nil {
		host.WriteLog(2, "working directory: "+err.Error())
	}
	return &Tunnel{host: host}, nil
}

// Start runs a RunConfig (from BuildConfigJSON). For an Xray profile the loopback bridge port is
// picked here, and Xray starts lazily behind RawlineCore's gate: it only lives while connections use
// it and retires after xrayIdle, so an idle tunnel does not carry Xray's memory.
func (t *Tunnel) Start(runConfig string) error {
	t.access.Lock()
	defer t.access.Unlock()
	if t.instance != nil {
		return errors.New("already started")
	}
	options, carriers, err := startOptions(runConfig)
	if err != nil {
		return err
	}
	if err := t.startCarriers(carriers); err != nil {
		return err
	}
	instance, err := mobile.NewInstance(&platform{t}, options)
	if err != nil {
		t.stopCarriers()
		return err
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		t.stopCarriers()
		return err
	}
	t.instance = instance
	t.relief = newMemoryRelief(t.host.WriteLog)
	var run struct {
		LANAutoOff bool `json:"lan_auto_off"`
	}
	if json.Unmarshal([]byte(runConfig), &run) == nil && run.LANAutoOff {
		go t.watchLAN(instance)
	}
	return nil
}

// watchLAN closes the proxy for the local network once no other device has used it for lanIdleLimit seconds.
func (t *Tunnel) watchLAN(instance *mobile.Instance) {
	const lanIdleLimit = 600
	for {
		time.Sleep(time.Minute)
		t.access.Lock()
		running := t.instance == instance
		t.access.Unlock()
		if !running {
			return
		}
		if instance.LanIdleSeconds() < lanIdleLimit {
			continue
		}
		_ = instance.StopLanSharing()
		t.host.WriteLog(2, "Раздача в локальную сеть выключена: 10 минут никто не подключался")
		return
	}
}

const xrayIdleSeconds = 300

func startOptions(runConfig string) (*mobile.StartOptions, []CarrierSpec, error) {
	var run RunConfig
	if err := json.Unmarshal([]byte(runConfig), &run); err != nil {
		return nil, nil, errors.New("run config: " + err.Error())
	}
	if run.Core == nil {
		return nil, nil, errors.New("run config has no core config")
	}
	options := &mobile.StartOptions{}
	if err := run.AssignBridgePorts(freeLoopbackPort); err != nil {
		return nil, nil, err
	}
	if run.Xray != nil {
		xray, err := json.Marshal(run.Xray)
		if err != nil {
			return nil, nil, err
		}
		options.NeedXray = true
		options.XrayConfig = string(xray)
		options.XrayOutboundDNSStrategy = run.XrayDNSStrategy
		options.XrayLazyStart = true
		options.XrayIdleSeconds = xrayIdleSeconds
	}
	placeRuleSets(run.Core, dataDir)
	core, err := json.Marshal(run.Core)
	if err != nil {
		return nil, nil, err
	}
	options.CoreConfig = string(core)
	return options, run.Carriers, nil
}

// runningCarrier is one started native transport with its health (RawlineMobile's CarrierProcess.Running).
type runningCarrier struct {
	spec     CarrierSpec
	carrier  Carrier
	health   *transportHealth
	restarts int
	failure  string
	// events writes the lifecycle lines to the current carrier, in order (carrierEvent).
	events *lineQueue
}

// startCarriers starts the run's native transports before the core that dials them, then the watchdog.
func (t *Tunnel) startCarriers(specs []CarrierSpec) error {
	for _, spec := range specs {
		r := &runningCarrier{spec: spec}
		if err := t.launchCarrier(r); err != nil {
			t.stopCarriers()
			return fmt.Errorf("%s: %w", spec.Kind, err)
		}
		t.carriers = append(t.carriers, r)
	}
	if len(t.carriers) > 0 {
		t.watchdog = make(chan struct{})
		go t.watch(t.watchdog)
	}
	return nil
}

func (t *Tunnel) launchCarrier(r *runningCarrier) error {
	c, health, err := t.newCarrier(r.spec)
	if err != nil {
		return err
	}
	r.carrier, r.health, r.events = c, health, newLineQueue(c.Send)
	t.tellNetwork(r.spec.Kind, r.events)
	return nil
}

// tellNetwork gives a transport started (or restarted) after the network was known its state, as
// RawlineMobile's WdttPlusLifecycle tells a new one at once.
func (t *Tunnel) tellNetwork(kind string, events *lineQueue) {
	t.ifaceAccess.Lock()
	known, online := t.haveIface, !t.offline
	t.ifaceAccess.Unlock()
	if !known {
		return
	}
	event := eventOnline
	if !online {
		event = eventOffline
	}
	events.push(carrierLifecycleLine(kind, event))
}

// newCarrier starts a native transport for spec, with its health fed by its output lines.
func (t *Tunnel) newCarrier(spec CarrierSpec) (Carrier, *transportHealth, error) {
	c, err := newCarrier(spec.Kind)
	if err != nil {
		return nil, nil, err
	}
	health := newTransportHealth(spec.Kind, nil)
	kind, redact := spec.Kind, carrierRedactor(spec.PrivateConfig())
	if err := c.Start(context.Background(), spec, func(line string) {
		health.accept(line)
		t.carrierLine(kind, line, redact)
	}); err != nil {
		return nil, nil, err
	}
	return c, health, nil
}

// watch is the native transports' watchdog: every 5 s a transport that lost its connection is restarted on
// the same bridge ports (the core's socks outbound keeps pointing at it), one that never authenticates is
// stopped with "wrong password", as RawlineMobile's CarrierProcess does. Restarts back off up to 2 minutes.
func (t *Tunnel) watch(stop chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	next := map[*runningCarrier]time.Time{}
	lastTick := time.Now()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		// A tick long after the last one: the process was frozen without a wake() (iOS suspends an
		// extension it is not giving time to). Judge the transports from now, not across the freeze.
		frozen := time.Since(lastTick) > 15*time.Second
		lastTick = time.Now()
		if frozen {
			t.resumeCarriers()
			continue
		}
		t.ifaceAccess.Lock()
		captchaWaiting := t.captcha != ""
		t.ifaceAccess.Unlock()
		// Decide under the lock; close and restart outside it (a transport may take 5 s to stop), so the
		// app's status and captcha calls, sleep and stop do not wait on the watchdog.
		type action struct {
			r       *runningCarrier
			old     Carrier
			restart bool
		}
		var actions []action
		t.access.Lock()
		if t.watchdog != stop {
			t.access.Unlock()
			return
		}
		for _, r := range t.carriers {
			if r.failure != "" || r.health == nil {
				continue
			}
			if reason := r.health.failure(); reason != "" {
				r.failure = reason
				actions = append(actions, action{r: r, old: r.carrier})
				t.host.WriteLog(3, r.spec.Kind+": "+reason)
				continue
			}
			if r.health.wrongPassword(captchaWaiting) {
				r.failure = "неверный пароль сервера"
				actions = append(actions, action{r: r, old: r.carrier})
				t.host.WriteLog(3, r.spec.Kind+": the server does not accept the password; the transport is stopped")
				continue
			}
			if !r.health.needsRestart(captchaWaiting) || time.Now().Before(next[r]) {
				continue
			}
			t.host.WriteLog(2, r.spec.Kind+": connection lost, restarting the transport")
			r.restarts++
			if r.spec.Kind == "qwdtt" && r.health.unavailableCallSeen() {
				// The call behind the first hash is gone: start from the next one (NativeSessionPolicy.rotatedHashes).
				rotateHashes(r.spec.Config, 1)
			}
			actions = append(actions, action{r: r, old: r.carrier, restart: true})
			next[r] = time.Now().Add(min(time.Duration(r.restarts)*15*time.Second, 2*time.Minute))
		}
		t.access.Unlock()
		for _, a := range actions {
			if a.old != nil {
				_ = a.old.Close()
			}
			if !a.restart {
				continue
			}
			c, health, err := t.newCarrier(a.r.spec)
			if err != nil {
				t.host.WriteLog(3, a.r.spec.Kind+": restart failed: "+err.Error())
				continue
			}
			t.access.Lock()
			current := t.watchdog == stop && a.r.carrier == a.old
			events := newLineQueue(c.Send)
			if current {
				a.r.carrier, a.r.health, a.r.events = c, health, events
			}
			t.access.Unlock()
			if !current {
				// The tunnel stopped (or the transport was replaced) while this one started.
				_ = c.Close()
				continue
			}
			t.tellNetwork(a.r.spec.Kind, events)
		}
	}
}

// TransportStatus is the native transports' state for the app: a JSON array of {kind, stage, workers,
// restarts, error}; workers is -1 before the client's first report.
func (t *Tunnel) TransportStatus() string {
	t.access.Lock()
	defer t.access.Unlock()
	out := []map[string]any{}
	for _, r := range t.carriers {
		stage, workers := stagePreparing, -1
		if r.health != nil {
			stage, workers = r.health.status()
		}
		out = append(out, map[string]any{"kind": r.spec.Kind, "stage": stage, "workers": workers,
			"restarts": r.restarts, "error": r.failure})
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func (t *Tunnel) stopCarriers() {
	if t.watchdog != nil {
		close(t.watchdog)
		t.watchdog = nil
	}
	// Together: each may take its 5 s, and the provider gives the whole stop 3.
	var closing sync.WaitGroup
	for _, r := range t.carriers {
		if r.carrier == nil {
			continue
		}
		closing.Add(1)
		go func(c Carrier) {
			defer closing.Done()
			if err := c.Close(); err != nil {
				t.host.WriteLog(3, err.Error())
			}
		}(r.carrier)
	}
	closing.Wait()
	t.carriers = nil
	t.ifaceAccess.Lock()
	t.captcha = ""
	t.ifaceAccess.Unlock()
}

// carrierLine handles a transport's output line: a VK captcha request is kept for the app
// (PendingCaptcha), everything else goes to the log.
func (t *Tunnel) carrierLine(kind, line string, redact func(string) string) {
	if strings.HasPrefix(line, "CAPTCHA_SOLVE|") {
		t.ifaceAccess.Lock()
		t.captcha = line
		t.ifaceAccess.Unlock()
		t.host.WriteLog(2, kind+": VK asks for a captcha; open Rawline to solve it")
		return
	}
	if line = redact(line); line != "" {
		t.host.WriteLog(2, kind+": "+line)
	}
}

// PendingCaptcha is the transport's last "CAPTCHA_SOLVE|mode|redirect_uri|session_token" line, or "".
func (t *Tunnel) PendingCaptcha() string {
	t.ifaceAccess.Lock()
	defer t.ifaceAccess.Unlock()
	return t.captcha
}

// SubmitCaptcha passes the app's web view result to the transports as CAPTCHA_RESULT|<result>.
func (t *Tunnel) SubmitCaptcha(result string) error {
	if strings.ContainsAny(result, "\r\n") {
		return errors.New("invalid captcha result")
	}
	t.ifaceAccess.Lock()
	t.captcha = ""
	t.ifaceAccess.Unlock()
	var carriers []Carrier
	t.access.Lock()
	for _, r := range t.carriers {
		if r.carrier != nil {
			carriers = append(carriers, r.carrier)
		}
	}
	t.access.Unlock()
	// Outside the lock, each on its own: a transport that does not read its control lines would hold the
	// others' answer and the tunnel's stop.
	for _, c := range carriers {
		go func(c Carrier) { _ = c.Send("CAPTCHA_RESULT|" + result) }(c)
	}
	return nil
}

// freeLoopbackPort is a loopback port free for TCP and for UDP both: the bridges (Xray's socks inbound,
// the transports' SOCKS) carry UDP on the same port.
func freeLoopbackPort() (int, error) {
	var last error
	for try := 0; try < 16; try++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := l.Addr().(*net.TCPAddr).Port
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		_ = l.Close()
		if err == nil {
			_ = u.Close()
			return port, nil
		}
		last = err
	}
	return 0, last
}

// CheckRunConfig validates both configs of a RunConfig without starting them (the app calls it
// before handing the config to the extension).
func CheckRunConfig(runConfig string) error {
	options, _, err := startOptions(runConfig)
	if err != nil {
		return err
	}
	if err := mobile.CheckConfig(options.CoreConfig); err != nil {
		return err
	}
	if options.NeedXray {
		return mobile.CheckXrayConfig(options.XrayConfig)
	}
	return nil
}

// AutoSelectStates are the states of the auto-select group's servers by tag ("ok", "dead", "stalled"...), "{}" when the
// group is a plain urltest one: only the core's own selector has them.
func (t *Tunnel) AutoSelectStates() string {
	t.access.Lock()
	instance := t.instance
	t.access.Unlock()
	states := map[string]string{}
	if instance != nil {
		for groups := instance.QueryAutoSelectors(); groups.HasNext(); {
			for members := groups.Next().Members(); members.HasNext(); {
				member := members.Next()
				states[member.Tag] = member.State
			}
		}
	}
	b, _ := json.Marshal(states)
	return string(b)
}

// MemoryStatus is a JSON snapshot for the app ({"footprint":..,"heap":..,"limit":..} in bytes):
// footprint is what jetsam counts against the extension.
func (t *Tunnel) MemoryStatus() string {
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	b, _ := json.Marshal(map[string]uint64{
		"footprint": memory.Total(),
		"heap":      stats.HeapInuse,
		"limit":     appleExtensionLimit,
	})
	return string(b)
}

const appleExtensionLimit = 50 << 20

func (t *Tunnel) Stop() error {
	t.access.Lock()
	defer t.access.Unlock()
	if t.instance == nil {
		return nil
	}
	err := t.instance.Close()
	t.instance = nil
	t.stopCarriers()
	t.relief.close()
	t.relief = nil
	return err
}

// Sleep/Wake mirror NEPacketTunnelProvider.sleep/wake.
func (t *Tunnel) Sleep() {
	t.access.Lock()
	if t.instance != nil {
		t.instance.Pause()
	}
	t.access.Unlock()
	// Outside the lock: carrierEvent takes it, and the tunnel's other calls need not wait on the GC.
	t.carrierEvent(eventSleep)
	// The pause lets the heap go: back to the system before iOS weighs the extension (its 50 MB). The
	// provider calls this on its own queue with a deadline, so the time it takes holds nothing up.
	debug.FreeOSMemory()
}

func (t *Tunnel) Wake() {
	t.access.Lock()
	if t.instance != nil {
		t.instance.Wake()
	}
	t.access.Unlock()
	t.resumeCarriers()
	t.carrierEvent(eventWake)
	t.reliefSoon()
}

func (t *Tunnel) reliefSoon() {
	t.access.Lock()
	r := t.relief
	t.access.Unlock()
	r.soon()
}

// NetworkLost is the path monitor's "no network" (unsatisfied): the transports hear CONNECTION_OFFLINE once.
func (t *Tunnel) NetworkLost() {
	t.ifaceAccess.Lock()
	was := t.offline
	t.offline = true
	t.ifaceAccess.Unlock()
	if !was {
		t.carrierEvent(eventOffline)
	}
}

// resumeCarriers gives every native transport a fresh start for its health thresholds after a freeze.
func (t *Tunnel) resumeCarriers() {
	t.access.Lock()
	defer t.access.Unlock()
	for _, r := range t.carriers {
		if r.health != nil {
			r.health.resumed()
		}
	}
}

// SetGateways names the current network's gateways (NWPath's, comma-separated), before UpdateDefaultInterface: a SOCKS
// proxy on the phone that shares its network is dialled there (use_gateway).
func (t *Tunnel) SetGateways(list string) {
	t.ifaceAccess.Lock()
	defer t.ifaceAccess.Unlock()
	t.gateways = splitList(list)
}

// UpdateDefaultInterface is fed by NWPathMonitor in the extension.
func (t *Tunnel) UpdateDefaultInterface(name string, index int32, expensive, constrained bool) {
	t.ifaceAccess.Lock()
	handover := t.haveIface
	t.ifaceName, t.ifaceIndex, t.expensive, t.constrained, t.haveIface = name, index, expensive, constrained, true
	t.offline = false
	listener := t.listener
	t.ifaceAccess.Unlock()
	// RawlineMobile's WdttPlusLifecycle: a handover is CONNECTION_NETWORK, then the network's state.
	if handover {
		t.carrierEvent(eventNetwork)
		// A new network drops the old connections: their buffers go back to the system.
		t.reliefSoon()
	}
	t.carrierEvent(eventOnline)
	if listener != nil {
		listener.UpdateDefaultInterface(name, index, expensive, constrained)
	}
	t.access.Lock()
	instance := t.instance
	t.access.Unlock()
	if instance != nil {
		instance.ResetNetwork()
	}
}

func CoreVersion() string { return "sing-box " + mobile.Version() + ", Xray " + mobile.XrayVersion() }

func GoVersion() string { return mobile.GoVersion() }

// platform implements mobile.PlatformInterface for iOS.
type platform struct{ t *Tunnel }

var _ mobile.PlatformInterface = (*platform)(nil)

// LocalDNSTransport answers the `local` DNS server (dns-direct: the servers' own names, and direct traffic)
// with the system resolver, as Xray's dialer does in the same extension. sing-box's own path on iOS talks to
// mDNSResponder over its socket scoped to the default interface, and inside the Network Extension that came
// back empty: a SOCKS (or any sing-box) server given by name never resolved, so nothing went through it
// while Xray profiles with names worked. The provider's own lookups do not enter its tunnel.
func (p *platform) LocalDNSTransport() mobile.LocalDNSTransport { return systemDNS{} }

type systemDNS struct{}

func (systemDNS) Raw() bool { return false }

func (systemDNS) Exchange(*mobile.ExchangeContext, []byte) error {
	return errors.New("raw DNS is not used on iOS")
}

func (systemDNS) Lookup(ctx *mobile.ExchangeContext, network string, domain string) error {
	// The query's own context ends with the core's (a network reset, sleep, stop): the lookup ends with it.
	lookupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx.OnCancel(cancelFunc(cancel))
	addrs, err := net.DefaultResolver.LookupNetIP(lookupCtx, network, strings.TrimSuffix(domain, "."))
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			// getaddrinfo says EAI_NONAME both for a name that does not exist and for one without this
			// family (an IPv4-only name asked for ip6): an empty answer, never NXDOMAIN, which would be
			// cached against the name for both families.
			ctx.Success("")
			return nil
		}
		return err
	}
	var lines []string
	for _, addr := range addrs {
		lines = append(lines, addr.Unmap().String())
	}
	ctx.Success(strings.Join(lines, "\n"))
	return nil
}

type cancelFunc context.CancelFunc

func (f cancelFunc) Invoke() error { f(); return nil }

// Sockets of a packet tunnel provider never route into its own tunnel, so there is nothing to bind;
// answering true keeps sing-box from binding sockets to the physical interface itself.
func (p *platform) DeviceHostname() string { return "" }

func (p *platform) UsePlatformAutoDetectInterfaceControl() bool { return true }

func (p *platform) AutoDetectInterfaceControl(fd int32) error { return nil }

func (p *platform) OpenTun(options mobile.TunOptions) (int32, error) {
	settings := NetworkSettings{MTU: options.GetMTU()}
	settings.IPv4 = prefixes(options.GetInet4Address())
	settings.IPv6 = prefixes(options.GetInet6Address())
	if options.GetAutoRoute() {
		settings.IPv4Included = prefixes(options.GetInet4RouteAddress())
		settings.IPv6Included = prefixes(options.GetInet6RouteAddress())
		if len(settings.IPv4Included) == 0 && len(settings.IPv4) > 0 {
			settings.IPv4Included = []Prefix{{Address: "0.0.0.0", Prefix: 0, Mask: "0.0.0.0"}}
		}
		if len(settings.IPv6Included) == 0 && len(settings.IPv6) > 0 {
			settings.IPv6Included = []Prefix{{Address: "::", Prefix: 0}}
		}
		settings.IPv4Excluded = prefixes(options.GetInet4RouteExcludeAddress())
		settings.IPv6Excluded = prefixes(options.GetInet6RouteExcludeAddress())
	}
	if servers, err := options.GetDNSServerAddress(); err == nil && servers != nil {
		for servers.HasNext() {
			settings.DNSServers = append(settings.DNSServers, servers.Next())
		}
	}
	if options.GetAutoRoute() {
		settings.IPv4Included = withDNSRoutes(settings.IPv4Included, settings.DNSServers, false)
		settings.IPv6Included = withDNSRoutes(settings.IPv6Included, settings.DNSServers, true)
	}
	if options.IsHTTPProxyEnabled() {
		settings.HTTPProxy = &HTTPProxy{
			Server: options.GetHTTPProxyServer(), Port: options.GetHTTPProxyServerPort(),
			Bypass: strings_(options.GetHTTPProxyBypassDomain()), Match: strings_(options.GetHTTPProxyMatchDomain()),
		}
	}
	b, err := json.Marshal(settings)
	if err != nil {
		return -1, err
	}
	if err := p.t.host.ApplyNetworkSettings(string(b)); err != nil {
		return -1, err
	}
	fd := TunnelFileDescriptor()
	if fd < 0 {
		return -1, errors.New("utun file descriptor not found")
	}
	return fd, nil
}

// TunnelFileDescriptor finds the utun socket NEPacketTunnelProvider opened, as sing-box's libbox
// does: the control socket whose UTUN_OPT_IFNAME is utunN. No private API involved.
func TunnelFileDescriptor() int32 {
	const (
		sysprotoControl = 2 // SYSPROTO_CONTROL
		utunOptIfname   = 2 // UTUN_OPT_IFNAME
	)
	for fd := 0; fd < 1024; fd++ {
		name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
		if err == nil && strings.HasPrefix(name, "utun") {
			return int32(fd)
		}
	}
	return -1
}

func (p *platform) UseProcFS() bool { return false }

func (p *platform) FindConnectionOwner(int32, string, int32, string, int32) (*mobile.ConnectionOwner, error) {
	return nil, errors.New("not supported on iOS")
}

func (p *platform) PackageNamesByUid(int32) (mobile.StringIterator, error) {
	return nil, errors.New("not supported on iOS")
}

func (p *platform) StartDefaultInterfaceMonitor(listener mobile.InterfaceUpdateListener) error {
	t := p.t
	t.ifaceAccess.Lock()
	t.listener = listener
	have, name, index, expensive, constrained := t.haveIface, t.ifaceName, t.ifaceIndex, t.expensive, t.constrained
	t.ifaceAccess.Unlock()
	if !have {
		// NWPathMonitor has not reported yet: take the first up, non-loopback, non-utun interface.
		if ifaces, err := net.Interfaces(); err == nil {
			for _, iface := range ifaces {
				if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 && !strings.HasPrefix(iface.Name, "utun") &&
					(strings.HasPrefix(iface.Name, "en") || strings.HasPrefix(iface.Name, "pdp_ip")) {
					name, index, have = iface.Name, int32(iface.Index), true
					break
				}
			}
		}
	}
	if have {
		listener.UpdateDefaultInterface(name, index, expensive, constrained)
	}
	return nil
}

func (p *platform) CloseDefaultInterfaceMonitor(listener mobile.InterfaceUpdateListener) error {
	t := p.t
	t.ifaceAccess.Lock()
	if t.listener == listener {
		t.listener = nil
	}
	t.ifaceAccess.Unlock()
	return nil
}

func (p *platform) GetInterfaces() (mobile.NetworkInterfaceIterator, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	p.t.ifaceAccess.Lock()
	current, known := p.t.ifaceIndex, p.t.gateways
	p.t.ifaceAccess.Unlock()
	var out []*mobile.NetworkInterface
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		var addresses []string
		for _, a := range addrs {
			addresses = append(addresses, a.String())
		}
		typ := mobile.InterfaceTypeOther
		switch {
		case strings.HasPrefix(iface.Name, "en"):
			typ = mobile.InterfaceTypeWIFI
		case strings.HasPrefix(iface.Name, "pdp_ip"):
			typ = mobile.InterfaceTypeCellular
		}
		var gateways []string
		if int32(iface.Index) == current {
			gateways = known
		}
		out = append(out, &mobile.NetworkInterface{
			Index: int32(iface.Index), MTU: int32(iface.MTU), Name: iface.Name,
			Addresses: &stringIterator{values: addresses}, Flags: int32(iface.Flags), Type: typ,
			DNSServer: &stringIterator{}, Gateway: &stringIterator{values: gateways},
		})
	}
	return &interfaceIterator{values: out}, nil
}

// SSID needs the Access WiFi Information entitlement plus location permission; wifi_ssid rules are
// a later stage.
func (p *platform) ReadWIFIState() *mobile.WIFIState { return mobile.NewWIFIState("", "") }

func (p *platform) ClearDNSCache() {}

func (p *platform) SendNotification(n *mobile.Notification) error {
	p.t.host.WriteLog(mobile.LogLevelInfo, "notification: "+n.Title+": "+n.Body)
	return nil
}

func (p *platform) CancelNotification(string, int32) error { return nil }

// The root mode of Android: a transparent proxy and redirected traffic, which iOS has no place for.
func (p *platform) UsePlatformAutoRedirect() bool { return false }

func (p *platform) CreateAutoRedirect([]byte, mobile.AutoRedirectHandler) (mobile.AutoRedirectSession, error) {
	return nil, os.ErrInvalid
}

func (p *platform) ControlTransparentSocket(int32, string, int32) error { return os.ErrInvalid }

func prefixes(it mobile.RoutePrefixIterator) []Prefix {
	var out []Prefix
	if it == nil {
		return out
	}
	for it.HasNext() {
		p := it.Next()
		out = append(out, Prefix{Address: p.Address(), Prefix: p.Prefix(), Mask: p.Mask()})
	}
	return out
}

func strings_(it mobile.StringIterator) []string {
	var out []string
	if it == nil {
		return out
	}
	for it.HasNext() {
		out = append(out, it.Next())
	}
	return out
}

type stringIterator struct {
	values []string
	i      int
}

func (s *stringIterator) Len() int32    { return int32(len(s.values)) }
func (s *stringIterator) HasNext() bool { return s.i < len(s.values) }
func (s *stringIterator) Next() string {
	if s.i >= len(s.values) {
		return ""
	}
	s.i++
	return s.values[s.i-1]
}

type interfaceIterator struct {
	values []*mobile.NetworkInterface
	i      int
}

func (s *interfaceIterator) HasNext() bool { return s.i < len(s.values) }
func (s *interfaceIterator) Next() *mobile.NetworkInterface {
	if s.i >= len(s.values) {
		return nil
	}
	s.i++
	return s.values[s.i-1]
}

// OpenConnectAuth is the sign-in form an OpenConnect server waits for, as {"Tag", "Challenge"} JSON, or "".
func (t *Tunnel) OpenConnectAuth() string {
	t.access.Lock()
	instance := t.instance
	t.access.Unlock()
	if instance == nil {
		return ""
	}
	out, _ := instance.OpenConnectAuth()
	return out
}

// ReplyOpenConnectAuth answers that form with the field values ({"name": "value"} JSON), or cancels it.
func (t *Tunnel) ReplyOpenConnectAuth(tag, challengeID, valuesJSON string, cancel bool) error {
	t.access.Lock()
	instance := t.instance
	t.access.Unlock()
	if instance == nil {
		return errors.New("the tunnel is not running")
	}
	return instance.ReplyOpenConnectAuth(tag, challengeID, valuesJSON, cancel)
}
