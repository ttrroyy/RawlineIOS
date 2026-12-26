package rlios

import (
	"crypto/tls"
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The .ovpn directives beyond those a connection cannot do without: routes, timers, certificate checks and the data
// channel (RawlineMobile's OpenVpn.parseOvpnConfig). A value the core would refuse is left out with a note: one bad
// option keeps the whole tunnel from starting.

// ovpnReader collects what a file asks for besides its servers.
type ovpnReader struct {
	out, tls map[string]any
	notes    []string
	// ifconfig waits for topology, which may come after it.
	local, remote string
}

func (r *ovpnReader) note(text string) {
	if !slices.Contains(r.notes, text) {
		r.notes = append(r.notes, text)
	}
}

func (r *ovpnReader) bad(key, value string) {
	r.note(strings.TrimSpace(key+" "+value) + " is not applied")
}

// number stores a whole number within the bounds; 0 is the core's own default and needs no field.
func (r *ovpnReader) number(field, key, value string, least, most int64) {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	switch {
	case err != nil || n < 0 || n > most || n > 0 && n < least:
		r.bad(key, value)
	case n > 0:
		r.out[field] = n
	}
}

// seconds stores a directive's time.
func (r *ovpnReader) seconds(field, key, value string, most int64) {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		if d, derr := time.ParseDuration(strings.TrimSpace(value)); derr == nil {
			n, err = int64(d/time.Second), nil
		}
	}
	switch {
	case err != nil || n < 0 || n > most:
		r.bad(key, value)
	case n > 0:
		r.out[field] = strconv.FormatInt(n, 10) + "s"
	}
}

// oneOf stores a word the core knows.
func (r *ovpnReader) oneOf(to map[string]any, field, key, value string, words ...string) {
	if value = strings.ToLower(strings.TrimSpace(value)); slices.Contains(words, value) {
		to[field] = value
	} else {
		r.bad(key, value)
	}
}

func (r *ovpnReader) add(to map[string]any, field, value string) {
	list, _ := to[field].([]string)
	if !slices.Contains(list, value) {
		to[field] = append(list, value)
	}
}

const ovpnMostSeconds = 10 * 365 * 24 * 3600

var ovpnKeyUsage = regexp.MustCompile(`^(0[xX])?[0-9a-fA-F]{1,4}$`)

var ovpnObjectID = regexp.MustCompile(`^[0-2](\.[0-9]{1,9}){2,}$`)

var ovpnPurposes = map[string]bool{"TLS Web Server Authentication": true, "TLS Web Client Authentication": true}

var ovpnGroups = map[string]bool{"X25519": true, "CURVE25519": true, "X25519MLKEM768": true, "SECP256R1": true, "PRIME256V1": true,
	"P-256": true, "NISTP256": true, "SECP384R1": true, "P-384": true, "NISTP384": true, "SECP521R1": true, "P-521": true, "NISTP521": true}

// ovpnUnsupported are directives nothing in the core carries, though the connection may depend on them.
var ovpnUnsupported = map[string]bool{"askpass": true, "capath": true, "extra-certs": true, "http-proxy": true, "http-proxy-option": true,
	"link-mtu": true, "no-replay": true, "pkcs11-id": true, "pkcs11-providers": true, "socks-proxy": true, "tls-ciphersuites": true,
	"x509-username-field": true}

func ovpnRouteWord(v string) bool {
	switch v {
	case "vpn_gateway", "net_gateway", "remote_host", "default", "dhcp":
		return true
	}
	return false
}

// ovpnPrefix is an address with a mask (dotted, a length or none) as a network; "" when it is neither.
func ovpnPrefix(address, mask string) string {
	if strings.Contains(address, "/") {
		address, mask, _ = strings.Cut(address, "/")
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" {
		return ""
	}
	bits := ip.BitLen()
	if n, err := strconv.Atoi(mask); err == nil {
		bits = n
	} else if mask != "" {
		dotted := net.ParseIP(mask).To4()
		if dotted == nil || !ip.Is4() {
			return ""
		}
		ones, size := net.IPMask(dotted).Size()
		if size == 0 {
			return ""
		}
		bits = ones
	}
	prefix, err := ip.Prefix(bits)
	if err != nil {
		return ""
	}
	return prefix.String()
}

// read takes one directive a; unknown ones are passed over.
func (r *ovpnReader) read(a []string) {
	key, value := a[0], ""
	if len(a) > 1 {
		value = a[1]
	}
	out := r.out
	switch key {
	case "ifconfig":
		if len(a) > 2 {
			r.local, r.remote = a[1], a[2]
		}
	case "ifconfig-ipv6":
		if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Addr().Is6() {
			r.add(out, "address", prefix.String())
			if len(a) > 2 {
				if peer, err := netip.ParseAddr(a[2]); err == nil && peer.Is6() {
					out["peer_address_ipv6"] = peer.String()
				}
			}
		} else {
			r.bad(key, value)
		}
	case "topology":
		r.oneOf(out, "topology", key, value, "net30", "p2p", "subnet")
	case "auth-retry":
		r.oneOf(out, "auth_retry", key, value, "none", "nointeract", "interact")
	case "static-challenge":
		if value != "" {
			out["static_challenge"] = value
			if len(a) > 2 && a[2] == "1" {
				out["static_challenge_echo"] = true
			}
		}
	case "remote-cert-ku":
		for _, usage := range a[1:] {
			if ovpnKeyUsage.MatchString(usage) {
				r.add(r.tls, "remote_certificate_ku", strings.TrimPrefix(strings.ToLower(usage), "0x"))
			} else {
				r.bad(key, usage)
			}
		}
	case "remote-cert-eku":
		if ovpnPurposes[value] || ovpnObjectID.MatchString(value) {
			r.tls["remote_certificate_eku"] = value
		} else {
			r.bad(key, value)
		}
	case "ns-cert-type":
		r.oneOf(r.tls, "ns_certificate_type", key, value, "server", "client")
	case "tls-cert-profile":
		r.oneOf(r.tls, "certificate_profile", key, value, "legacy", "preferred", "insecure", "suiteb")
	case "tls-cipher":
		var suites []string
		for _, name := range strings.Split(value, ":") {
			name = strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(name)), "-", "_")
			if !slices.ContainsFunc(append(tls.CipherSuites(), tls.InsecureCipherSuites()...), func(s *tls.CipherSuite) bool {
				return s.Name == name && s.SupportedVersions[0] < tls.VersionTLS13
			}) {
				r.bad(key, value) // without it the core's own suites apply
				return
			}
			suites = append(suites, name)
		}
		r.tls["cipher"] = strings.Join(suites, ":")
	case "tls-groups":
		groups := strings.Split(strings.ToUpper(strings.TrimSpace(value)), ":")
		if slices.ContainsFunc(groups, func(g string) bool { return !ovpnGroups[g] }) {
			r.bad(key, value)
			return
		}
		r.tls["groups"] = strings.Join(groups, ":")
	case "mssfix":
		if value == "0" {
			out["mss_fix_disabled"] = true
		} else if value != "" {
			r.number("mss_fix", key, value, 1, 65535)
			if out["mss_fix"] != nil && len(a) > 2 && (a[2] == "mtu" || a[2] == "fixed") {
				out["mss_fix_mode"] = a[2]
			}
		}
	case "fragment":
		r.number("fragment", key, value, 68, 65535)
	case "replay-window":
		r.number("replay_window", key, value, 1, 65536)
		if len(a) > 2 {
			r.seconds("replay_window_time", key, a[2], 600)
		}
	case "tun-mtu":
		r.number("mtu", key, value, 576, 65535)
	case "route-nopull":
		out["route_no_pull"] = true
	case "pull-filter":
		if len(a) > 2 && a[2] != "" && (value == "accept" || value == "ignore" || value == "reject") {
			list, _ := out["pull_filters"].([]any)
			out["pull_filters"] = append(list, map[string]any{"action": value, "text": a[2]})
		} else {
			r.bad(key, value)
		}
	case "route", "route-ipv6":
		r.route(key, a[1:])
	case "route-gateway":
		if _, err := netip.ParseAddr(value); err == nil {
			out["route_gateway"] = value
		} else if value != "" && !ovpnRouteWord(value) {
			r.bad(key, value)
		}
	case "route-metric":
		r.number("route_metric", key, value, 1, math.MaxInt32)
	case "redirect-gateway", "redirect-private":
		out[strings.ReplaceAll(key, "-", "_")] = true
		for _, flag := range a[1:] {
			switch flag = strings.ToLower(flag); flag {
			case "bypass-dhcp", "bypass-dns": // host routes, which this app has none of
			case "block-local":
				r.bad(key, flag)
			default:
				r.add(out, "redirect_gateway_flags", flag)
			}
		}
	case "block-ipv6":
		out["block_ipv6"] = true
	case "keepalive":
		if len(a) > 2 {
			r.seconds("ping_interval", key, a[1], ovpnMostSeconds)
			r.seconds("ping_restart", key, a[2], ovpnMostSeconds)
		}
	case "ping":
		r.seconds("ping_interval", key, value, ovpnMostSeconds)
	case "ping-restart":
		if value == "0" {
			out["ping_restart_disabled"] = true
		} else {
			r.seconds("ping_restart", key, value, ovpnMostSeconds)
		}
	case "reneg-sec":
		if value == "0" {
			out["renegotiate_disabled"] = true
		} else {
			r.seconds("renegotiate_interval", key, value, ovpnMostSeconds)
		}
	case "reneg-bytes":
		r.number("renegotiate_bytes", key, value, 1, math.MaxInt64)
	case "reneg-pkts":
		r.number("renegotiate_packets", key, value, 1, math.MaxInt64)
	case "tls-timeout":
		r.seconds("tls_timeout", key, value, ovpnMostSeconds)
	case "hand-window":
		r.seconds("handshake_window", key, value, ovpnMostSeconds)
	case "explicit-exit-notify":
		if value == "" {
			value = "1"
		}
		r.number("explicit_exit_notify", key, value, 1, math.MaxInt32)
	default:
		if ovpnUnsupported[key] {
			r.note(key + " is not supported")
		}
	}
}

func (r *ovpnReader) route(key string, a []string) {
	if len(a) == 0 {
		return
	}
	next, prefix := 1, ""
	if key == "route" && len(a) > 1 && !strings.Contains(a[0], "/") && strings.Contains(a[1], ".") {
		prefix, next = ovpnPrefix(a[0], a[1]), 2
	} else {
		prefix = ovpnPrefix(a[0], "")
	}
	if prefix == "" {
		// A host name or a word like net_gateway: the core needs an address.
		r.bad(key, strings.Join(a, " "))
		return
	}
	r.add(r.out, "routes", prefix)
	if key == "route" && len(a) > next && r.out["route_gateway"] == nil {
		if _, err := netip.ParseAddr(a[next]); err == nil {
			r.out["route_gateway"] = a[next]
		}
	}
}

// finish settles what depends on several directives.
func (r *ovpnReader) finish() {
	if r.local != "" {
		// Only a subnet topology makes the second argument a netmask.
		subnet := r.out["topology"] == "subnet" || strings.HasPrefix(r.remote, "255.")
		mask := "32"
		if subnet {
			mask = r.remote
		}
		ip, err := netip.ParseAddr(r.local)
		network := ovpnPrefix(r.local, mask)
		if err != nil || network == "" {
			r.bad("ifconfig", r.local)
		} else {
			_, bits, _ := strings.Cut(network, "/")
			r.add(r.out, "address", ip.String()+"/"+bits)
			if peer, err := netip.ParseAddr(r.remote); err == nil && !subnet {
				r.out["peer_address"] = peer.String()
			}
		}
	}
	// remote-cert-tls is a KU and an EKU check of its own: the explicit EKU replaces it, as on Android.
	if r.tls["remote_certificate_eku"] != nil {
		delete(r.tls, "remote_certificate_tls")
	}
}
