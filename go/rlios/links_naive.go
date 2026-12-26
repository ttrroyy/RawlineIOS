package rlios

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// parseNaive reads naive+https:// and naive+quic:// links (RawlineMobile's Naive.parseFromLink): the
// credentials, uot, insecure-concurrency, extra-headers ("Name: value" lines), the QUIC congestion control
// and sni / tls_fragment of the TLS block. The core's naive outbound runs on cronet (with_naive_outbound).
func parseNaive(link string) (Profile, error) {
	scheme, rest, _ := strings.Cut(link, "://")
	// A password may hold a raw "@": only the last one ends the user info.
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if at := strings.LastIndex(rest[:end], "@"); at > 0 {
		user := rest[:at]
		if strings.Count(user, "@") > 0 {
			rest = strings.ReplaceAll(user, "@", "%40") + rest[at:]
		}
	}
	u, err := url.Parse(scheme + "://" + rest)
	if err != nil || u.Hostname() == "" {
		return Profile{}, errors.New("naive: bad link")
	}
	port := 443
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return Profile{}, errors.New("naive: bad port")
		}
	}
	q := u.Query()
	out := map[string]any{"type": "naive", "server": u.Hostname(), "server_port": port}
	if name := u.User.Username(); name != "" {
		out["username"] = name
	}
	if pass, ok := u.User.Password(); ok && pass != "" {
		out["password"] = pass
	}
	if v := q.Get("uot"); v == "true" || (v != "" && v != "0" && v != "false") {
		out["udp_over_tcp"] = true
	}
	if n, err := strconv.Atoi(strings.TrimSpace(q.Get("insecure-concurrency"))); err == nil && n > 0 {
		out["insecure_concurrency"] = n
	}
	if raw := q.Get("extra-headers"); raw != "" {
		headers := map[string]any{}
		for _, line := range strings.Split(raw, "\n") {
			name, value, ok := strings.Cut(strings.TrimSuffix(line, "\r"), ":")
			if ok && strings.TrimSpace(name) != "" {
				headers[strings.TrimSpace(name)] = strings.TrimSpace(value)
			}
		}
		if len(headers) > 0 {
			out["extra_headers"] = headers
		}
	}
	if strings.EqualFold(scheme, "naive+quic") {
		out["quic"] = true
		switch cc := strings.TrimSpace(q.Get("congestion_control")); cc {
		case "bbr", "bbr2", "cubic", "reno":
			out["quic_congestion_control"] = cc
		}
	}
	tls := map[string]any{"enabled": true, "server_name": u.Hostname()}
	if sni := q.Get("sni"); sni != "" {
		tls["server_name"] = sni
	}
	// The two TLS settings Chromium's stack takes: a CA of one's own and ECH.
	exact, _ := url.ParseQuery(strings.ReplaceAll(u.RawQuery, "+", "%2B")) // a plus in base64 is no space
	from := tlsOptions(exact, u.Hostname(), true)
	for _, key := range []string{"certificate", "ech"} {
		if v, ok := from[key]; ok {
			tls[key] = v
		}
	}
	out["tls"] = tls
	return Profile{Name: fragmentName(link, u.Hostname()), Type: "naive", Outbound: out}, nil
}
