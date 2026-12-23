package rlios

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

// MASQUE to a server of one's own (Rawline's masque-client: 3x-ui's masque:// link with an HTTP Basic sign-in).
// Every other masque:// link is Cloudflare WARP (parseMasque).

// masqueLinkHeaders reads the link's headers value, a JSON object whose values are texts or lists of them.
func masqueLinkHeaders(link string) map[string]string {
	link, _, _ = strings.Cut(link, "#")
	_, query, _ := strings.Cut(link, "?")
	values, _ := url.ParseQuery(query)
	var raw map[string]any
	if json.Unmarshal([]byte(values.Get("headers")), &raw) != nil {
		return nil
	}
	out := map[string]string{}
	for k, v := range raw {
		switch t := v.(type) {
		case string:
			out[k] = t
		case []any:
			var parts []string
			for _, item := range t {
				parts = append(parts, str(item))
			}
			out[k] = strings.Join(parts, ", ")
		}
	}
	return out
}

func basicSignIn(value string) (user, password string, ok bool) {
	kind, encoded, _ := strings.Cut(strings.TrimSpace(value), " ")
	if !strings.EqualFold(kind, "Basic") {
		return "", "", false
	}
	text, ok := decodeBase64(strings.TrimSpace(encoded))
	if !ok {
		return "", "", false
	}
	return strings.Cut(text, ":")
}

// isMasqueServerLink tells a server with a sign-in from WARP.
func isMasqueServerLink(link string) bool {
	for k, v := range masqueLinkHeaders(link) {
		if _, _, ok := basicSignIn(v); ok && strings.EqualFold(k, "Authorization") {
			return true
		}
	}
	return false
}

func parseMasqueServer(link string) (Profile, error) {
	u, err := parseURL(strings.TrimSpace(link))
	if err != nil {
		return Profile{}, err
	}
	server, port, err := hostPort(u, 443)
	if err != nil {
		return Profile{}, err
	}
	if server == "" {
		return Profile{}, errors.New("missing server")
	}
	q := u.Query()
	out := map[string]any{"type": "masque-client", "server": server, "server_port": port}
	headers := map[string]any{}
	for k, v := range masqueLinkHeaders(link) {
		if user, password, ok := basicSignIn(v); ok && strings.EqualFold(k, "Authorization") {
			out["username"], out["password"] = user, password
			continue
		}
		headers[k] = v
	}
	if len(headers) > 0 {
		out["headers"] = headers
	}
	// alpn picks the HTTP version; the TLS layer sets its own.
	alpn := "," + strings.ReplaceAll(strings.ToLower(q.Get("alpn")), " ", "") + ","
	switch {
	case strings.Contains(alpn, ",h3,"):
	case strings.Contains(alpn, ",h2,"):
		out["version"], out["disable_version_fallback"] = 2, true
	case strings.Contains(alpn, ",http/1.1,"):
		out["version"], out["disable_version_fallback"] = 1, true
	}
	// alpn cannot tell "HTTP/3 only" from the automatic choice; these say it, and win.
	if err := linkHTTPVersion(q, out); err != nil {
		return Profile{}, err
	}
	if path := strings.TrimSpace(q.Get("path")); path != "" {
		out["path"] = path
	}
	q.Del("alpn")
	tls := tlsOptions(q, server, true)
	delete(tls, "reality")
	if out["version"] == nil || out["version"] == 3 {
		delete(tls, "utls") // HTTP/3 refuses a uTLS config on every connection
	}
	out["tls"] = tls
	return Profile{Name: fragmentName(link, ""), Type: "masque-client", Outbound: out, Endpoint: true}, nil
}
