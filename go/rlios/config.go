package rlios

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Settings are the app's VPN settings (Settings screen), stored as JSON in the app group.
type Settings struct {
	LogLevel    string `json:"log_level,omitempty"`
	RemoteDNS   string `json:"remote_dns,omitempty"`
	DirectDNS   string `json:"direct_dns,omitempty"`
	MTU         int    `json:"mtu,omitempty"`
	IPv6        bool   `json:"ipv6"`
	BypassLAN   bool   `json:"bypass_lan"`
	Sniff       bool   `json:"sniff"`
	StrictRoute bool   `json:"strict_route,omitempty"`
	// Extra direct domains/suffixes and CIDRs (split tunnelling by destination; iOS has no per-app VPN
	// for a consumer app).
	DirectDomains []string `json:"direct_domains,omitempty"`
	DirectCIDRs   []string `json:"direct_cidrs,omitempty"`
	// DirectRU sends Russian sites straight out: .ru/.su/.рф by suffix (free) and Russian IP ranges
	// by SagerNet's geoip-ru rule-set (a few hundred KB in memory).
	DirectRU bool `json:"direct_ru,omitempty"`
	// RuleSets are user rule-sets (sing-box .srs or .json by URL), each sent direct, through the
	// proxy or blocked, in this order.
	RuleSets []RuleSet `json:"rule_sets,omitempty"`
	// VKAccount is the bound VK account (the app's "Аккаунт VK"): the app adds it to the settings it
	// passes when it connects, with a fresh calls token; it is never saved with the settings.
	VKAccount *VKAccount `json:"vk_account,omitempty"`
	// MAXAccount is the bound MAX account (Настройки → Аккаунт MAX), added the same way.
	MAXAccount *MAXAccount `json:"max_account,omitempty"`
	// Stats serves the clash API on loopback for the app's traffic and connections screens (RawlineMobile's
	// LiveStats / CurrentConnections); APISecret guards it and the dashboard.
	Stats     bool   `json:"stats,omitempty"`
	APISecret string `json:"api_secret,omitempty"`
	// ProviderRoute is the routing the selected server's subscription provides (the app adds it when it
	// connects); its rules come after the user's own, and without GlobalProxy unmatched traffic goes direct.
	ProviderRoute *ProviderRoute `json:"provider_route,omitempty"`
	// RouteProfile is the user's current route profile (RawlineMobile's RouteProfile): its rules come after
	// the shared ones, and without GlobalProxy unmatched traffic goes direct. A provider's routing, when the
	// app passes one, takes its place, as Android's locked provider routing does.
	RouteProfile *ProviderRoute `json:"route_profile,omitempty"`
	// DNS holds the DNS settings beyond the two servers (dns_settings.go).
	DNS DNSSettings `json:"dns"`
	// RuleSetMirror fetches the catalogue's rule-sets through jsDelivr (mirrorLink); 0 is GitHub itself.
	RuleSetMirror int `json:"rule_set_mirror,omitempty"`
	// RuleSetHours is how often downloaded rule-sets are asked for anew; 0 is once a week.
	RuleSetHours int `json:"rule_set_hours,omitempty"`
	// Adblock refuses the sites of the adblockfilters list.
	Adblock bool `json:"adblock,omitempty"`
	// BlockQUIC refuses QUIC that would go through the server (guardQUIC).
	BlockQUIC bool `json:"block_quic,omitempty"`
	// SniffOverride sends the server the sniffed name instead of the address.
	SniffOverride bool `json:"sniff_override,omitempty"`
	// ResolveStrategy (ipv4_only, ipv6_only, prefer_ipv4, prefer_ipv6) resolves names before the rules see them;
	// empty leaves them as they are.
	ResolveStrategy string `json:"resolve_strategy,omitempty"`
	// XrayLogLevel is Xray's own; empty follows LogLevel.
	XrayLogLevel string `json:"xray_log_level,omitempty"`
	// NTP keeps the core's clock by a time server, for servers that refuse a clock that is off.
	NTP       bool   `json:"ntp,omitempty"`
	NTPServer string `json:"ntp_server,omitempty"`
	// RouteServers are the servers the rules of RouteProfile name (RouteRule.Server), by their id: each one
	// runs beside the selected server, for its rules only.
	RouteServers map[string]RouteServer `json:"route_servers,omitempty"`
	// Warp, when set, is the WARP profile the selected server's traffic leaves through (warp_wrap.go).
	Warp *Profile `json:"warp,omitempty"`
	// BundledRuleSets are the lists the app brought along and copied under the core's base path (rule_sets.go).
	BundledRuleSets []string `json:"bundled_rule_sets,omitempty"`
	// DashboardPath, when set, serves the sing-box dashboard the app unpacked there through the core's api
	// service (RawlineMobile's SingBoxDashboard).
	DashboardPath string `json:"dashboard_path,omitempty"`
	// LANShare serves a mixed (SOCKS5 + HTTP) proxy to the local network on LANPort, as RawlineMobile's
	// "allow LAN access": other devices on the same Wi-Fi or this iPhone's hotspot point their proxy setting
	// at it. LANUser/LANPass, when both set, require a login.
	LANShare bool   `json:"lan_share,omitempty"`
	LANPort  int    `json:"lan_port,omitempty"`
	LANUser  string `json:"lan_user,omitempty"`
	LANPass  string `json:"lan_pass,omitempty"`
	// LANAutoOff closes the proxy after lanIdleLimit without another device, until the next start.
	LANAutoOff bool `json:"lan_auto_off,omitempty"`
}

// DefaultLANPort is the LAN proxy's port when none is set.
const DefaultLANPort = 2080

// lanInbound is the LAN proxy's inbound, nil when sharing is off.
func lanInbound(settings Settings) (map[string]any, error) {
	if !settings.LANShare {
		return nil, nil
	}
	port := settings.LANPort
	if port == 0 {
		port = DefaultLANPort
	}
	if port < 1024 || port > 65535 || port == StatsAPIPort || port == DashboardAPIPort || port == TestPort {
		return nil, fmt.Errorf("LAN proxy port %d: use 1024-65535", port)
	}
	in := map[string]any{"type": "mixed", "tag": "lan-in", "listen": "0.0.0.0", "listen_port": port}
	// Without both a login and a password the proxy is open to the network (the settings say so);
	// one of them alone would leave it open while looking protected.
	if (settings.LANUser == "") != (settings.LANPass == "") {
		return nil, errors.New("LAN proxy: set both the login and the password, or neither")
	}
	if settings.LANUser != "" && settings.LANPass != "" {
		in["users"] = []any{map[string]any{"username": settings.LANUser, "password": settings.LANPass}}
	}
	return in, nil
}

// Loopback ports of the clash API and the dashboard's api service.
const (
	StatsAPIPort     = 19190
	DashboardAPIPort = 19191
)

// VKAccount is what a transport needs of a bound VK account: a calls token and this install's device id
// (RawlineMobile's AccountLab.slotTurnAccount).
type VKAccount struct {
	Token    string `json:"token"`
	DeviceID string `json:"device_id"`
}

// MAXAccount is a MAX web client binding (RawlineMobile's MaxAccount.Binding): its token, the group the calls
// are made in, the web session's device and MRTT's user_agent map.
type MAXAccount struct {
	Token     string         `json:"token"`
	Group     string         `json:"group"`
	DeviceID  string         `json:"device_id"`
	UserAgent map[string]any `json:"user_agent,omitempty"`
	// Renewal is where the TURN helper leaves a session MAX renewed ({path, key}, qwdtt's acctRenewal).
	Renewal map[string]any `json:"renewal,omitempty"`
}

// RuleSet is one remote sing-box rule-set the user added.
type RuleSet struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Action string `json:"action"` // direct, proxy or block
}

const geoipRU = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs"

// Rule-sets are fetched directly (not through a proxy that may itself be blocked) once a week and
// kept in the core's cache file between starts.
func remoteRuleSet(tag, link string) (map[string]any, error) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("rule-set %q: an https URL is required", link)
	}
	format, initial := "binary", emptyRuleSetBinary
	if strings.HasSuffix(strings.ToLower(u.Path), ".json") {
		format, initial = "source", emptyRuleSetSource
	}
	// initial_path: a list not downloaded yet starts empty and is fetched at once in the background. Without it
	// one unreachable list stopped the whole connection.
	return map[string]any{"type": "remote", "tag": tag, "format": format, "url": link, "initial_path": initial,
		"download_detour": tagDirect, "update_interval": "168h"}, nil
}

func DefaultSettings() Settings {
	return Settings{
		LogLevel:  "info",
		RemoteDNS: "https://1.1.1.1/dns-query",
		DirectDNS: "local",
		// 0: sing-box picks 4064 inside a Network Extension (utun slows down sharply above it).
		MTU:       0,
		IPv6:      true,
		BypassLAN: true,
		Sniff:     true,
	}
}

const (
	tagProxy     = "proxy"
	tagDirect    = "direct"
	tagDNSRemote = "dns-remote"
	tagDNSDirect = "dns-direct"
	// The system resolver that finds a hostname direct DNS server (dns.google of tls://dns.google).
	tagDNSBootstrap = "dns-bootstrap"
)

// dnsServer turns "https://1.1.1.1/dns-query", "tls://dns.google", "udp://8.8.8.8:53", "8.8.8.8" or
// "local" into a sing-box 1.12+ DNS server.
func dnsServer(tag, address, detour string) (map[string]any, error) {
	address = strings.TrimSpace(address)
	if address == "" || address == "local" {
		return map[string]any{"type": "local", "tag": tag}, nil
	}
	if !strings.Contains(address, "://") {
		address = "udp://" + address
	}
	u, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("dns %q: %w", address, err)
	}
	server := map[string]any{"tag": tag, "server": u.Hostname()}
	switch u.Scheme {
	case "udp", "tcp", "tls", "quic":
		server["type"] = u.Scheme
	case "https":
		server["type"] = "https"
		if u.Path != "" && u.Path != "/dns-query" {
			server["path"] = u.Path
		}
	case "h3":
		server["type"] = "h3"
		if u.Path != "" && u.Path != "/dns-query" {
			server["path"] = u.Path
		}
	default:
		return nil, fmt.Errorf("dns %q: unsupported scheme", address)
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("dns %q: bad port", address)
		}
		server["server_port"] = port
	}
	if detour != "" {
		server["detour"] = detour
	}
	// A hostname server needs a resolver that does not loop through itself.
	if net.ParseIP(u.Hostname()) == nil {
		if tag == tagDNSDirect {
			server["domain_resolver"] = tagDNSBootstrap
		} else {
			server["domain_resolver"] = tagDNSDirect
		}
	}
	return server, nil
}

// RunConfig is what the extension runs: a sing-box config and, for Xray profiles, an Xray config
// behind loopback SOCKS bridges whose ports the running process assigns (AssignBridgePorts).
type RunConfig struct {
	Core map[string]any `json:"core"`
	Xray map[string]any `json:"xray,omitempty"`
	// Xray outbound domain strategy for RawlineCore's Xray DNS through sing-box.
	XrayDNSStrategy string `json:"xray_dns_strategy,omitempty"`
	// Native transports the extension starts before the core (carrier.go).
	Carriers []CarrierSpec `json:"carriers,omitempty"`
	// RouteNames are the names of the rule servers, RouteServerTag(i) being the i-th: for the app's screens.
	RouteNames []string `json:"route_names,omitempty"`
	LANAutoOff bool     `json:"lan_auto_off,omitempty"`
}

// BuildConfig assembles the configs the extension runs for one profile.
func BuildConfig(profile Profile, settings Settings) (RunConfig, error) {
	d := DefaultSettings()
	if settings.LogLevel == "" {
		settings.LogLevel = d.LogLevel
	}
	if settings.RemoteDNS == "" {
		settings.RemoteDNS = d.RemoteDNS
	}

	if profile.Type == typeFullConfig {
		return fullConfigRun(profile, settings)
	}
	var run RunConfig
	var set proxySet
	noWarp, err := set.addMain(profile, settings)
	if err != nil {
		return RunConfig{}, err
	}
	set.noteTest(profile, noWarp)
	for i := range set.carriers {
		if err := bindAccount(&set.carriers[i], settings); err != nil {
			return RunConfig{}, err
		}
	}
	route := settings.RouteProfile
	if settings.ProviderRoute != nil {
		route = settings.ProviderRoute
	}
	if route != nil {
		route = normalizedRoute(route)
		names, err := set.addRouteServers(profile, route, settings)
		if err != nil {
			return RunConfig{}, err
		}
		run.RouteNames = names
		for i := range route.Rules {
			if route.Rules[i].Action == "warp_bypass" {
				route.Rules[i].outbound = noWarp
			}
		}
		route = withoutLostLists(route, settings.BundledRuleSets)
		// Sites and addresses of one rule match either way (an app's geosite list and its IP ranges):
		// sing-box merges them only for a one-rule rule-set, so they go as two rules.
		route = splitCachedHappRoute(route)
	}
	throughXray := len(set.xrayOut) > 0
	if x := set.xray(firstNonEmpty(settings.XrayLogLevel, settings.LogLevel)); x != nil {
		run.Xray = x
		run.XrayDNSStrategy = xrayDomainStrategy(settings.IPv6)
	}
	run.Carriers = set.carriers

	lan, err := lanInbound(settings)
	if err != nil {
		return RunConfig{}, err
	}
	remoteDNS, err := dnsServer(tagDNSRemote, settings.RemoteDNS, tagProxy)
	if err != nil {
		return RunConfig{}, err
	}
	resolvers := tunnelResolvers(profile)
	if len(resolvers) > 0 {
		// They live behind the server itself, WARP does not reach them.
		if remoteDNS, err = dnsServer(tagDNSRemote, resolvers[0], noWarp); err != nil {
			return RunConfig{}, err
		}
	} else if throughXray {
		remoteDNS = xrayDNSServer(remoteDNS)
	}
	set.resolveBypassRemotely(profile, remoteDNS)
	directDNS, err := dnsServer(tagDNSDirect, settings.DirectDNS, "")
	if err != nil {
		return RunConfig{}, err
	}
	bootstrapDNS := map[string]any{"type": "local", "tag": tagDNSBootstrap}
	if local := settings.DNS.Local; local != "" {
		if bootstrapDNS, err = dnsServer(tagDNSBootstrap, local, ""); err != nil {
			return RunConfig{}, err
		}
		if _, named := bootstrapDNS["domain_resolver"]; named {
			return RunConfig{}, fmt.Errorf("локальный DNS «%s»: укажите IP-адрес сервера, его имя найти нечем", local)
		}
	}
	strategy := "prefer_ipv4"
	// The tunnel claims IPv6 even with IPv6 off: iOS sends a family the tunnel has no route for past it,
	// outside the VPN (Android's VpnService blocks such a family instead). With IPv6 off it is refused below.
	address := []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}
	if !settings.IPv6 {
		strategy = "ipv4_only"
	}

	var rules []any
	if settings.Sniff {
		sniff := map[string]any{"action": "sniff"}
		if settings.SniffOverride {
			sniff["override_destination"] = true
		}
		rules = append(rules, sniff)
	} else {
		// hijack-dns matches by the sniffed protocol: with Sniffing off, DNS alone is still sniffed.
		rules = append(rules, map[string]any{"action": "sniff", "sniffer": []string{"dns"}})
	}
	rules = append(rules, map[string]any{"protocol": "dns", "action": "hijack-dns"})
	if !settings.IPv6 {
		// Apps fall back to IPv4 at once on the refusal.
		rules = append(rules, map[string]any{"ip_version": 6, "action": "reject"})
	}
	if lan != nil {
		// Devices on the LAN proxy never reach this phone's own loopback services (the clash API,
		// the dashboard, the Xray and transport bridges).
		// Names are refused by name and, resolved first, by address too (a public name may point at 127.0.0.1).
		rules = append(rules,
			map[string]any{"inbound": []string{"lan-in"}, "domain_suffix": []string{"localhost", "localhost."}, "action": "reject"},
			map[string]any{"inbound": []string{"lan-in"}, "action": "resolve"},
			map[string]any{"inbound": []string{"lan-in"}, "ip_cidr": []string{"127.0.0.0/8", "::1/128", "0.0.0.0/32", "::/128"}, "action": "reject"})
	}
	switch settings.ResolveStrategy {
	case "":
	case "ipv4_only", "ipv6_only", "prefer_ipv4", "prefer_ipv6":
		rules = append(rules, map[string]any{"action": "resolve", "strategy": settings.ResolveStrategy})
	default:
		return RunConfig{}, fmt.Errorf("unknown domain strategy %q", settings.ResolveStrategy)
	}
	quicFrom := len(rules)
	if settings.BypassLAN {
		// As in Rawline: these VPNs lead into the server's own network, so only the one the iPhone is in stays direct.
		remote := settings.Warp == nil && (profile.Type == "sstp" || profile.Type == "l2tp" || profile.Type == "ikev2")
		if local := localNetworks(); remote && len(local) > 0 {
			rules = append(rules, map[string]any{"ip_cidr": local, "outbound": tagDirect}, map[string]any{"ip_is_private": true, "outbound": tagProxy})
		} else {
			rules = append(rules, map[string]any{"ip_is_private": true, "outbound": tagDirect})
		}
		// my.keenetic.net: the router answers for this public address itself.
		rules = append(rules, map[string]any{"ip_cidr": []string{"78.47.125.180/32"}, "outbound": tagDirect})
	}
	if len(set.carriers) > 0 {
		// A native VK transport may stop for a captcha before its bridge is up; the app's web view
		// that solves it would otherwise wait on that same bridge.
		if !settings.Sniff {
			rules = append(rules, map[string]any{"action": "sniff"})
		}
		rules = append(rules, map[string]any{"domain_suffix": vkCaptchaDomains, "outbound": tagDirect})
	}
	directDomains := directSuffixes(settings.DirectDomains)
	directCIDRs, err := directIPRanges(settings.DirectCIDRs)
	if err != nil {
		return RunConfig{}, err
	}
	if len(directDomains) > 0 {
		rules = append(rules, map[string]any{"domain_suffix": directDomains, "outbound": tagDirect})
	}
	if len(directCIDRs) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": directCIDRs, "outbound": tagDirect})
	}
	var ruleSets []any
	if settings.Adblock {
		rs, _ := remoteRuleSet(adblockTag, mirrorLink(adblockURL, settings.RuleSetMirror))
		ruleSets = append(ruleSets, rs)
		rules = append(rules, map[string]any{"rule_set": []string{adblockTag}, "action": "reject", "no_drop": true})
	}
	ruSuffixes := []string{"ru", "su", "xn--p1ai"}
	if settings.DirectRU {
		rs, _ := remoteRuleSet("geoip-ru", mirrorLink(geoipRU, settings.RuleSetMirror))
		ruleSets = append(ruleSets, rs)
		rules = append(rules,
			map[string]any{"domain_suffix": ruSuffixes, "outbound": tagDirect},
			map[string]any{"rule_set": []string{"geoip-ru"}, "outbound": tagDirect})
	}
	for i, r := range settings.RuleSets {
		tag := "user-" + strconv.Itoa(i)
		rs, err := remoteRuleSet(tag, r.URL)
		if err != nil {
			return RunConfig{}, err
		}
		ruleSets = append(ruleSets, rs)
		rule := map[string]any{"rule_set": []string{tag}}
		switch r.Action {
		case "direct":
			rule["outbound"] = tagDirect
		case "block":
			rule["action"] = "reject"
		case "proxy", "":
			rule["outbound"] = tagProxy
		default:
			return RunConfig{}, fmt.Errorf("rule-set %q: unknown action %q", r.Name, r.Action)
		}
		rules = append(rules, rule)
	}
	final := tagProxy
	have := map[string]bool{"geoip-ru": settings.DirectRU, adblockTag: settings.Adblock}
	if route != nil {
		extra, sets, err := providerRouteRules(route, have, settings.RuleSetMirror)
		if err != nil {
			return RunConfig{}, err
		}
		rules = append(rules, extra...)
		ruleSets = append(ruleSets, sets...)
		if !route.GlobalProxy {
			final = tagDirect
		}
		if route.DefaultBlock {
			// Everything no rule took, as RawlineMobile's BLOCK_FINAL: an unconditional refusal as the last
			// rule (a route final is an outbound), the final itself direct.
			rules = append(rules, map[string]any{"action": "reject"})
			final = tagDirect
		}
	}

	dnsRules := []any{}
	if len(set.carriers) > 0 {
		dnsRules = append(dnsRules, map[string]any{"domain_suffix": vkCaptchaDomains, "server": tagDNSDirect})
	}
	if len(directDomains) > 0 {
		dnsRules = append(dnsRules, map[string]any{"domain_suffix": directDomains, "server": tagDNSDirect})
	}
	if settings.DirectRU {
		dnsRules = append(dnsRules, map[string]any{"domain_suffix": ruSuffixes, "server": tagDNSDirect})
	}
	if !settings.DNS.RoutingOff {
		dnsRules = append(dnsRules, routeDNSRules(route)...)
	}
	if settings.BypassLAN {
		names := routerNames
		if !leadsToNetwork(profile) && len(resolvers) == 0 {
			names = append(slices.Clone(names), "lan", "local", "home.arpa")
		}
		dnsRules = append(dnsRules, map[string]any{"domain_suffix": names, "server": tagDNSBootstrap})
	}
	rest := final
	if route != nil && route.DefaultBlock {
		rest = "" // what no list took is refused, not sent past the server
	}
	guarded := pendingGuards(rules, rest)
	if settings.BlockQUIC {
		rules = guardQUIC(rules, quicFrom, final == tagProxy)
	}
	if !settings.Sniff || (!settings.SniffOverride && !rulesNeedTCPSniff(rules[1:])) {
		// Keep UDP (DNS/QUIC) and TCP/53 DNS sniffing, while letting non-DNS TCP flows bypass extra TCP
		// sniffing/termination across all protocols (WireGuard, qWDTT, relays, etc.) when no domain/protocol rules follow.
		// L3 PreMatchFlow directly into WireGuard/VPN endpoints without double TCP termination.
		udpSniff := map[string]any{"network": "udp", "action": "sniff"}
		tcpDnsSniff := map[string]any{"network": "tcp", "port": 53, "action": "sniff"}
		if !settings.Sniff {
			udpSniff["sniffer"] = []string{"dns"}
			tcpDnsSniff["sniffer"] = []string{"dns"}
		}
		rules = append([]any{udpSniff, tcpDnsSniff}, rules[1:]...)
	}
	dns := map[string]any{"servers": []any{remoteDNS, directDNS, bootstrapDNS}, "rules": dnsRules, "strategy": strategy}
	dnsSets, err := applyDNSSettings(dns, settings, throughXray)
	if err != nil {
		return RunConfig{}, err
	}
	if err := orderResolvers(dns, resolvers, noWarp); err != nil {
		return RunConfig{}, err
	}
	for _, tag := range dnsSets {
		if have[tag] {
			continue
		}
		rs, err := geoRuleSet(tag, settings.RuleSetMirror)
		if err != nil {
			return RunConfig{}, err
		}
		have[tag] = true
		ruleSets = append(ruleSets, rs)
	}
	startFromBundled(ruleSets, settings.BundledRuleSets)
	matchUntilLoaded(ruleSets, guarded)
	ruleSets = splitDirectDNSLists(ruleSets, dns)
	if settings.RuleSetHours > 0 {
		for _, rs := range ruleSets {
			rs.(map[string]any)["update_interval"] = strconv.Itoa(settings.RuleSetHours) + "h"
		}
	}

	tun := map[string]any{
		"type":         "tun",
		"tag":          "tun-in",
		"address":      address,
		"auto_route":   true,
		"strict_route": settings.StrictRoute,
		// No "stack": sing-box 1.15 uses sing-tun's own TCP/IP stack, lighter than gVisor; gVisor is
		// not even linked into the iOS build (scripts/build_core_ios.sh).
	}
	if settings.MTU > 0 {
		tun["mtu"] = settings.MTU
	}
	boundMTU(tun, set.endpoints)
	inbounds := []any{tun}
	if lan != nil {
		inbounds = append(inbounds, lan)
	}
	if in, first := set.testInbound(settings.APISecret); in != nil {
		inbounds, rules = append(inbounds, in), append(first, rules...)
	}
	// An Xray server's own connections: no rule of the user's may turn them elsewhere.
	inbounds, rules = append(inbounds, set.backIn...), append(slices.Clone(set.backRules), rules...)
	config := map[string]any{
		"log":       map[string]any{"level": settings.LogLevel, "timestamp": true},
		"dns":       dns,
		"inbounds":  inbounds,
		"outbounds": append(set.outbounds, map[string]any{"type": "direct", "tag": tagDirect}),
		"route": map[string]any{
			"rules":                   rules,
			"final":                   final,
			"auto_detect_interface":   true,
			"default_domain_resolver": tagDNSDirect,
		},
		// In a Network Extension (UnderNetworkExtension, patch_core_ios.py) sing-box watches
		// DISPATCH_MEMORYPRESSURE against the 50 MB budget and closes connections under pressure, so
		// heavy transports (xhttp through Xray, QUIC) shed load instead of jetsam killing the tunnel.
		"services": []any{map[string]any{"type": "oom-killer", "tag": "oom-killer"}},
	}
	if len(set.endpoints) > 0 {
		config["endpoints"] = set.endpoints
	}
	experimental := map[string]any{}
	if len(ruleSets) > 0 {
		config["route"].(map[string]any)["rule_set"] = ruleSets
	}
	if len(ruleSets) > 0 || settings.DNS.FakeIP || settings.DNS.Persist {
		// Keeps downloaded rule-sets between starts (relative to the core's working directory), and the names
		// behind fake addresses: apps remember those longer than the tunnel lives.
		cache := map[string]any{"enabled": true, "path": "cache.db"}
		if settings.DNS.FakeIP {
			cache["store_fakeip"] = true
		}
		if settings.DNS.Persist {
			cache["store_dns"] = true
		}
		experimental["cache_file"] = cache
	}
	if settings.NTP {
		config["ntp"] = map[string]any{"enabled": true, "server": firstNonEmpty(strings.TrimSpace(settings.NTPServer), "time.apple.com"),
			"detour": tagDirect}
	}
	if settings.Stats && settings.APISecret != "" {
		experimental["clash_api"] = map[string]any{"external_controller": fmt.Sprintf("127.0.0.1:%d", StatsAPIPort), "secret": settings.APISecret}
	}
	if len(experimental) > 0 {
		config["experimental"] = experimental
	}
	if settings.DashboardPath != "" && settings.APISecret != "" {
		origin := fmt.Sprintf("http://127.0.0.1:%d", DashboardAPIPort)
		config["services"] = append(config["services"].([]any), map[string]any{"type": "api", "tag": "api",
			"listen": "127.0.0.1", "listen_port": DashboardAPIPort, "secret": settings.APISecret,
			"access_control_allow_origin": []string{origin},
			"dashboard":                   map[string]any{"enabled": true, "path": settings.DashboardPath}})
	}
	modernFragments(config)
	run.Core = config
	run.LANAutoOff = settings.LANShare && settings.LANAutoOff
	return run, nil
}

func rulesNeedTCPSniff(rules []any) bool {
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if rule["type"] == "logical" {
			if sub, ok := rule["rules"].([]any); ok && rulesNeedTCPSniff(sub) {
				return true
			}
			continue
		}
		if netVal, hasNet := rule["network"]; hasNet {
			allowsTCP := false
			switch v := netVal.(type) {
			case string:
				allowsTCP = strings.EqualFold(v, "tcp")
			case []string:
				for _, s := range v {
					if strings.EqualFold(s, "tcp") {
						allowsTCP = true
						break
					}
				}
			case []any:
				for _, s := range v {
					if str, ok := s.(string); ok && strings.EqualFold(str, "tcp") {
						allowsTCP = true
						break
					}
				}
			default:
				allowsTCP = true
			}
			if !allowsTCP {
				continue
			}
		}
		for _, k := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "geosite", "client"} {
			if _, exists := rule[k]; exists {
				return true
			}
		}
		// A geoip set holds addresses alone.
		var sets []any
		switch v := rule["rule_set"].(type) {
		case string:
			sets = []any{v}
		case []any:
			sets = v
		case []string:
			for _, tag := range v {
				sets = append(sets, tag)
			}
		}
		for _, tag := range sets {
			if !strings.HasPrefix(strings.ToLower(fmt.Sprint(tag)), "geoip-") {
				return true
			}
		}
		if protoVal, hasProto := rule["protocol"]; hasProto {
			switch v := protoVal.(type) {
			case string:
				if !strings.EqualFold(v, "dns") {
					return true
				}
			case []string:
				for _, s := range v {
					if !strings.EqualFold(s, "dns") {
						return true
					}
				}
			case []any:
				for _, s := range v {
					if str, ok := s.(string); !ok || !strings.EqualFold(str, "dns") {
						return true
					}
				}
			default:
				return true
			}
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// ProbeTag is the outbound tag of profiles[i] in a probe config.
func ProbeTag(i int) string { return "probe-" + strconv.Itoa(i) }

// BuildProbeConfig puts many profiles into one config for URL tests in the app (never in the
// extension, whose memory is reserved for the tunnel): no inbounds, each profile tagged ProbeTag(i),
// Xray profiles behind their own bridges in one shared Xray config. Profiles that cannot run are
// returned in skipped (index -> reason). Bridge ports are 0 until AssignProbePorts.
func BuildProbeConfig(profiles []Profile, settings Settings) (RunConfig, map[int]string, error) {
	return buildProbeConfig(profiles, settings, false)
}

// buildProbeConfig with native set also probes native-transport profiles: their carriers come back in
// RunConfig.Carriers for the caller to start in its own process. A program carrier runs one launch at a
// time, so one profile per transport kind is probed in a batch.
func buildProbeConfig(profiles []Profile, settings Settings, native bool) (RunConfig, map[int]string, error) {
	skipped := map[int]string{}
	kinds := map[string]bool{}
	var set proxySet
	for i, p := range profiles {
		// Each profile in a scratch set first, so a broken one leaves no half-added pieces.
		var one proxySet
		if err := one.add(p, ProbeTag(i), ""); err != nil {
			skipped[i] = err.Error()
			continue
		}
		if len(one.carriers) > 0 {
			if !native {
				skipped[i] = "native transports are measured by the app's own test"
				continue
			}
			kind := one.carriers[0].Kind
			if kinds[kind] || len(one.carriers) > 1 {
				skipped[i] = "one " + kind + " profile per test: test it on its own"
				continue
			}
			own := settings
			if p.TestVK != nil || p.TestMAX != nil {
				own.VKAccount, own.MAXAccount = p.TestVK, p.TestMAX
			}
			if err := bindAccount(&one.carriers[0], own); err != nil {
				skipped[i] = err.Error()
				continue
			}
			kinds[kind] = true
			set.carriers = append(set.carriers, one.carriers...)
		}
		set.outbounds = append(set.outbounds, one.outbounds...)
		set.endpoints = append(set.endpoints, one.endpoints...)
		set.xrayIn = append(set.xrayIn, one.xrayIn...)
		set.xrayOut = append(set.xrayOut, one.xrayOut...)
		set.xrayRules = append(set.xrayRules, one.xrayRules...)
		set.backIn, set.backRules = append(set.backIn, one.backIn...), append(set.backRules, one.backRules...)
	}
	if len(skipped) == len(profiles) {
		return RunConfig{}, skipped, errors.New("nothing to test")
	}
	for _, item := range set.outbounds {
		if out, _ := item.(map[string]any); out["type"] == "dpi" {
			// A strategy that cannot run must not stop the test of the others.
			out["probe"] = true
			// The app has no working directory of the core: its tests find the downloaded strategies by their path.
			if folder := bypassFolder(); folder != "" {
				out["folder"] = folder
			}
		}
	}
	strategy := "prefer_ipv4"
	if !settings.IPv6 {
		strategy = "ipv4_only"
	}
	core := map[string]any{
		"log":       map[string]any{"level": "warn"},
		"dns":       map[string]any{"servers": []any{map[string]any{"type": "local", "tag": tagDNSDirect}}, "strategy": strategy},
		"outbounds": append(set.outbounds, map[string]any{"type": "direct", "tag": tagDirect}),
		"route":     map[string]any{"final": tagDirect, "default_domain_resolver": tagDNSDirect},
	}
	if len(set.endpoints) > 0 {
		core["endpoints"] = set.endpoints
	}
	if len(set.backIn) > 0 {
		core["inbounds"] = set.backIn
		core["route"].(map[string]any)["rules"] = set.backRules
	}
	modernFragments(core)
	run := RunConfig{Core: core, Carriers: set.carriers}
	if x := set.xray("warn"); x != nil {
		run.Xray = x
		run.XrayDNSStrategy = xrayDomainStrategy(settings.IPv6)
	}
	bindProbeToInterface(&run, currentProbeInterface())
	return run, skipped, nil
}

// boundMTU gives the phone's tunnel the packet size of the WireGuard or WARP that everything leaves by, as the other
// clients do. Calls and QUIC reach those as packets, and a larger one is dropped with an answer that many apps ignore.
func boundMTU(tun map[string]any, endpoints []any) {
	for _, item := range endpoints {
		exit, _ := item.(map[string]any)
		if exit["tag"] != tagProxy || exit["type"] != "wireguard" && exit["type"] != "masque" {
			continue
		}
		var mtu int
		switch v := exit["mtu"].(type) {
		case int:
			mtu = v
		case float64:
			mtu = int(v)
		}
		if mtu == 0 && exit["type"] == "masque" {
			mtu = 1280
		}
		now, set := tun["mtu"].(int)
		if mtu >= 1280 && (!set || mtu < now) { // IPv6 needs 1280, and the system refuses less for it
			tun["mtu"] = mtu
		}
	}
}

// leadsToNetwork tells a VPN into another network: names like nas.lan may just as well be that network's own.
func leadsToNetwork(p Profile) bool {
	switch p.Type {
	case "sstp", "l2tp", "ikev2", "openvpn", "openconnect":
		return true
	}
	return false
}

// routerNames are known to the router alone: any other resolver gives a stranger's address or none.
var routerNames = []string{"my.keenetic.net", "tplinkwifi.net", "tplinklogin.net", "tplinkmodem.net", "router.asus.com", "asusrouter.com", "miwifi.com", "routerlogin.net", "routerlogin.com", "tendawifi.com", "netis.cc", "mwlogin.net", "fritz.box"}

// localNetworks are the private IPv4 networks of Wi-Fi and of the iPhone's own hotspot.
func localNetworks() []string {
	interfaces, _ := net.Interfaces()
	var out []string
	for _, i := range interfaces {
		if i.Name != "en0" && !strings.HasPrefix(i.Name, "bridge") {
			continue
		}
		addresses, _ := i.Addrs()
		for _, address := range addresses {
			if network, ok := address.(*net.IPNet); ok && network.IP.To4() != nil && network.IP.IsPrivate() {
				out = append(out, (&net.IPNet{IP: network.IP.Mask(network.Mask), Mask: network.Mask}).String())
			}
		}
	}
	return out
}
