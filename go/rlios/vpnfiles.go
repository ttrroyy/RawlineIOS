package rlios

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// OpenVPN client configs (.ovpn) → the core's openvpn-client endpoint, following RawlineMobile's
// OpenVpn.parseOvpnConfig for the directives a client file uses. Everything must be inline: an
// iOS extension has no access to files named in the config.

func looksLikeOvpn(text string) bool {
	hasRemote, hasClient := false, false
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "remote":
			hasRemote = true
		case "client", "tls-client", "pull", "<ca>", "dev":
			hasClient = true
		}
	}
	return hasRemote && hasClient
}

var ovpnServerOnly = map[string]bool{"server": true, "server-bridge": true, "client-config-dir": true, "ifconfig-pool": true,
	"dh": true, "push": true, "client-to-client": true, "duplicate-cn": true}

var errOvpnPKCS12 = errors.New("PKCS#12 bundles are not supported: export the certificate and key as PEM")

func ovpnTokens(line string) []string {
	var out []string
	var cur strings.Builder
	quote := rune(0)
	inToken := false
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, inToken = r, true
		case r == ' ' || r == '\t':
			if inToken {
				out = append(out, cur.String())
				cur.Reset()
				inToken = false
			}
		case (r == '#' || r == ';') && !inToken:
			return out
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out
}

func ovpnNetwork(proto string) string {
	switch strings.ToLower(proto) {
	case "udp", "udp4", "udp6", "tcp4", "tcp6":
		return strings.ToLower(proto)
	case "tcp", "tcp-client":
		return "tcp"
	case "tcp4-client":
		return "tcp4"
	case "tcp6-client":
		return "tcp6"
	}
	return ""
}

func ovpnKeyDirection(v string) string {
	switch v {
	case "0":
		return "server"
	case "1":
		return "client"
	}
	return ""
}

func parseOvpn(text string) (Profile, error) {
	out := map[string]any{"type": "openvpn-client"}
	tls := map[string]any{}
	var remotes []map[string]any
	defaultPort, network, name := 1194, "", ""
	needsCredentials, hasCredentials := false, false
	more := &ovpnReader{out: out, tls: tls}
	direction := ""

	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		raw := strings.TrimSpace(lines[i])
		if strings.HasPrefix(raw, "#") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(raw[1:]), "OVPN_FRIENDLY_PROFILE_NAME="); ok {
				name = strings.TrimSpace(v)
			}
			continue
		}
		if strings.HasPrefix(raw, "<") && strings.HasSuffix(raw, ">") && !strings.HasPrefix(raw, "</") {
			tag := raw[1 : len(raw)-1]
			var body []string
			for i++; i < len(lines) && strings.TrimSpace(lines[i]) != "</"+tag+">"; i++ {
				if l := strings.TrimRight(lines[i], "\r"); strings.TrimSpace(l) != "" {
					body = append(body, l)
				}
			}
			switch tag {
			case "ca":
				tls["certificate"] = body
			case "cert":
				tls["client_certificate"] = body
			case "key":
				tls["client_key"] = body
			case "tls-auth", "tls-crypt", "tls-crypt-v2":
				tls["control_wrap"] = map[string]any{"type": strings.ReplaceAll(tag, "-", "_"), "key": body}
			case "secret":
				out["mode"] = "static_key"
				out["static_key"] = body
			case "peer-fingerprint":
				for _, line := range body {
					if line = strings.TrimSpace(line); line == "" || line[0] == '#' || line[0] == ';' {
						continue
					}
					if err := ovpnPeerFingerprint(tls, line); err != nil {
						return Profile{}, err
					}
				}
			case "auth-user-pass":
				if len(body) > 0 {
					out["username"] = strings.TrimSpace(body[0])
					hasCredentials = true
				}
				if len(body) > 1 {
					out["password"] = strings.TrimSpace(body[1])
				}
			case "connection":
				r := map[string]any{}
				for _, l := range body {
					a := ovpnTokens(l)
					if len(a) > 1 && a[0] == "remote" {
						r["server"] = a[1]
						if len(a) > 2 {
							r["server_port"], _ = strconv.Atoi(a[2])
						}
						if len(a) > 3 {
							if n := ovpnNetwork(a[3]); n != "" {
								r["network"] = n
							}
						}
					} else if len(a) > 1 && a[0] == "proto" {
						if n := ovpnNetwork(a[1]); n != "" {
							r["network"] = n
						}
					} else if len(a) > 1 && (a[0] == "port" || a[0] == "rport") {
						if p, err := strconv.Atoi(a[1]); err == nil && p > 0 && p < 65536 && (r["server_port"] == nil || r["server_port"] == 0) {
							r["server_port"] = p
						}
					}
				}
				if r["server"] != nil {
					remotes = append(remotes, r)
				}
			case "pkcs12":
				return Profile{}, errOvpnPKCS12
			default: // <crl-verify> among them: the core reads a revocation list from a file only
				more.note("<" + tag + "> is not supported")
			}
			continue
		}
		a := ovpnTokens(raw)
		if len(a) == 0 {
			continue
		}
		key, value := a[0], ""
		if len(a) > 1 {
			value = a[1]
		}
		if ovpnServerOnly[key] || (key == "mode" && value == "server") {
			return Profile{}, fmt.Errorf("this is an OpenVPN server config (%s)", key)
		}
		switch key {
		case "dev", "dev-type":
			if strings.HasPrefix(value, "tap") {
				return Profile{}, errors.New("TAP (layer 2) configs are not supported")
			}
		case "remote":
			r := map[string]any{"server": value}
			if len(a) > 2 {
				r["server_port"], _ = strconv.Atoi(a[2])
			}
			if len(a) > 3 {
				if n := ovpnNetwork(a[3]); n != "" {
					r["network"] = n
				}
			}
			remotes = append(remotes, r)
		case "proto":
			network = ovpnNetwork(value)
		case "port", "rport":
			if p, err := strconv.Atoi(value); err == nil && p > 0 && p < 65536 {
				defaultPort = p
			}
		case "remote-random":
			out["remote_random"] = true
		case "auth-user-pass":
			needsCredentials = true
		case "key-direction":
			direction = firstNonEmpty(ovpnKeyDirection(value), direction)
		case "pkcs12":
			return Profile{}, errOvpnPKCS12
		case "tls-auth", "tls-crypt", "tls-crypt-v2", "ca", "cert", "key", "secret":
			if value != "" && value != "[inline]" {
				return Profile{}, fmt.Errorf("%s points to a file (%s): inline it as <%s>…</%s>", key, value, key, key)
			}
			if (key == "tls-auth" || key == "secret") && len(a) > 2 {
				direction = firstNonEmpty(ovpnKeyDirection(a[2]), direction)
			}
		case "crl-verify":
			if value != "[inline]" { // the block itself says so
				more.note("crl-verify is not supported")
			}
		case "remote-cert-tls":
			tls["remote_certificate_tls"] = value
		case "verify-x509-name":
			tls["server_name"] = value
			if len(a) > 2 {
				tls["server_name_type"] = a[2]
			} else {
				tls["server_name_type"] = "subject"
			}
		case "tls-version-min":
			tls["version_min"] = value
		case "tls-version-max":
			tls["version_max"] = value
		case "cipher":
			out["cipher"] = strings.ToUpper(value)
		case "data-ciphers", "ncp-ciphers":
			var list []string
			for _, c := range strings.Split(value, ":") {
				if c = strings.TrimSpace(c); c != "" {
					list = append(list, strings.ToUpper(c))
				}
			}
			out["data_ciphers"] = list
		case "data-ciphers-fallback":
			out["data_ciphers_fallback"] = strings.ToUpper(value)
		case "auth":
			out["auth"] = strings.ToUpper(value)
		case "compress":
			// As RawlineMobile: the core spells "compress lzo" as the same comp-lzo mode.
			switch value = strings.ToLower(value); value {
			case "lzo":
				out["compression_lzo"] = "yes"
			case "":
				out["compression"] = "stub"
			case "migrate":
				out["compression"] = "none"
			default:
				out["compression"] = value
			}
		case "comp-lzo":
			if value == "" {
				value = "adaptive"
			}
			out["compression_lzo"] = strings.ToLower(value)
		case "allow-compression":
			out["allow_compression"] = strings.ToLower(value)
		case "peer-fingerprint", "verify-hash":
			if value == "[inline]" || value == "" {
				break
			}
			// A file with "peer-fingerprint" names no CA: without it any server would do. "verify-hash" comes on top
			// of a CA, and the older SHA-1 form has no place in the core.
			if err := ovpnPeerFingerprint(tls, value); err != nil && key == "peer-fingerprint" {
				return Profile{}, err
			} else if err != nil {
				more.note("verify-hash with SHA-1 is not checked")
			}
		case "setenv":
			if value == "FRIENDLY_NAME" && len(a) > 2 {
				name = a[2]
			}
		default:
			more.read(a)
		}
	}
	more.finish()
	if len(remotes) == 0 {
		return Profile{}, errors.New("no remote in the OpenVPN config")
	}
	// OpenVPN 2.5+: in TLS mode the legacy "cipher" only names the fallback data cipher.
	if c, ok := out["cipher"]; ok && out["mode"] != "static_key" {
		delete(out, "cipher")
		if out["data_ciphers_fallback"] == nil {
			out["data_ciphers_fallback"] = c
		}
	}
	for _, r := range remotes {
		if r["server_port"] == nil || r["server_port"] == 0 {
			r["server_port"] = defaultPort
		}
		if r["network"] == nil && network != "" {
			r["network"] = network
		}
	}
	for _, r := range remotes {
		// OpenVPN's own rule, too: it cuts datagrams only, and the core refuses it beside a TCP server.
		if out["fragment"] != nil && strings.HasPrefix(str(r["network"]), "tcp") {
			delete(out, "fragment")
			more.note("fragment is not applied over TCP")
		}
	}
	if len(remotes) == 1 {
		for k, v := range remotes[0] {
			out[k] = v
		}
		if out["network"] == nil {
			out["network"] = "udp"
		}
	} else {
		list := make([]any, len(remotes))
		for i, r := range remotes {
			list[i] = r
		}
		out["servers"] = list
		if network != "" {
			out["network"] = network
		}
	}
	// key-direction binds to the control-channel wrap in TLS mode, to the secret in static-key mode
	// (RawlineMobile OpenVpn.kt): the core reads tls.control_wrap.direction for <tls-auth>.
	if direction != "" {
		if wrap, _ := tls["control_wrap"].(map[string]any); wrap["type"] == "tls_auth" {
			wrap["direction"] = direction
		} else if out["mode"] == "static_key" {
			out["key_direction"] = direction
		}
	}
	if len(tls) > 0 {
		out["tls"] = tls
	}
	if name == "" {
		name = fmt.Sprintf("OpenVPN %v", remotes[0]["server"])
	}
	p := Profile{Name: name, Type: "openvpn", Outbound: out, Endpoint: true, Note: strings.Join(more.notes, "; ")}
	if needsCredentials && !hasCredentials {
		p.Note = strings.Join(append([]string{"needs username and password: add them in the editor"}, more.notes...), "; ")
	}
	return p, nil
}

// ovpnPeerFingerprint adds the SHA-256 of a trusted server certificate, which the core takes as 64 bare lowercase hex
// digits and files write with colons.
func ovpnPeerFingerprint(tls map[string]any, raw string) error {
	hex := strings.ToLower(strings.Map(func(r rune) rune {
		if r == ':' || r == ' ' || r == '-' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw)))
	if !hex64.MatchString(hex) {
		return fmt.Errorf("the certificate fingerprint %q is not SHA-256", raw)
	}
	list, _ := tls["peer_fingerprint"].([]string)
	tls["peer_fingerprint"] = append(list, hex)
	return nil
}
