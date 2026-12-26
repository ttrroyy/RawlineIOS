package rlios

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// What native transports print goes to the tunnel's log file, which users share: the profile's own secrets, the
// bridge's sign-in and the account's cookies never reach it (RawlineMobile's CarrierLogRedactor).

var (
	redactKey     = regexp.MustCompile(`(?i)pass|secret|token|cookie|key|hash|seed|user|login`)
	redactHeader  = regexp.MustCompile(`(?i)(\b(?:cookie|set-cookie|authorization|proxy-authorization)\s*:\s*)[^\r\n]+`)
	redactURL     = regexp.MustCompile(`\b([a-zA-Z][a-zA-Z0-9+.\-]*)://([^\s/@"'<>]*@)?([^\s/?#"'<>]+)([^\s"'<>]*)`)
	redactPair    = regexp.MustCompile(`(?i)\b([\w\-]*(?:password|passwd|secret|token|cookie|psk|username)[\w\-]*"?\s*[:=]\s*)("[^"]*"|[^\s,;&}\]]+)`)
	redactUUID    = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	redactLong    = regexp.MustCompile(`[A-Za-z0-9+/_\-.]{32,}={0,2}`)
	redactIPv4    = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	redactPrivate = []string{"CAPTCHA_SOLVE|", "CAPTCHA_RESULT|", "VK_AUTH_REQUIRED|", "TURN_CREDS|", "TURN_ACCOUNT|", "START_CONFIG|"}
)

const redacted = "<redacted>"

// carrierRedactor cleans one transport's lines; "" is a line that must not be kept at all.
func carrierRedactor(config map[string]any) func(string) string {
	seen := map[string]bool{}
	var collect func(v any, secret bool)
	collect = func(v any, secret bool) {
		switch t := v.(type) {
		case map[string]any:
			for k, item := range t {
				collect(item, secret || redactKey.MatchString(k))
			}
		case []any:
			for _, item := range t {
				collect(item, secret)
			}
		case []string:
			for _, item := range t {
				collect(item, secret)
			}
		case string:
			if t = strings.TrimSpace(t); secret && t != "" {
				seen[t] = true
			}
		}
	}
	collect(config, false)
	var secrets []string
	var short []*regexp.Regexp
	for s := range seen {
		if len(s) >= 4 {
			secrets = append(secrets, s)
		} else {
			short = append(short, regexp.MustCompile(`(^|[^\w])`+regexp.QuoteMeta(s)+`($|[^\w])`))
		}
	}
	// The longest first: one secret may be the beginning of another.
	slices.SortFunc(secrets, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	pairs := make([]string, 0, 2*len(secrets))
	for _, s := range secrets {
		pairs = append(pairs, s, redacted)
	}
	known := strings.NewReplacer(pairs...)
	return func(line string) string {
		for _, prefix := range redactPrivate {
			if strings.HasPrefix(line, prefix) {
				return ""
			}
		}
		line = known.Replace(line)
		for _, re := range short {
			// Twice: of two in a row the first takes the separator the second needs.
			for range 2 {
				line = re.ReplaceAllString(line, "${1}"+redacted+"${2}")
			}
		}
		line = redactHeader.ReplaceAllString(line, "${1}"+redacted)
		line = redactURL.ReplaceAllStringFunc(line, func(link string) string {
			m := redactURL.FindStringSubmatch(link)
			out := m[1] + "://"
			if m[2] != "" {
				out += redacted + "@"
			}
			if out += m[3]; m[4] != "" && m[4] != "/" {
				out += "/" + redacted
			}
			return out
		})
		line = redactPair.ReplaceAllString(line, "${1}"+redacted)
		line = redactUUID.ReplaceAllString(line, "<uuid>")
		line = redactLong.ReplaceAllStringFunc(line, func(word string) string {
			lower, upper := strings.ToUpper(word) != word, strings.ToLower(word) != word
			if lower && upper && strings.ContainsAny(word, "0123456789") {
				return "<key>"
			}
			return word
		})
		line = redactIPv4.ReplaceAllStringFunc(line, func(ip string) string {
			if a, err := netip.ParseAddr(ip); err != nil || a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() {
				return ip
			}
			return "<ip>"
		})
		if runes := []rune(line); len(runes) > 8192 {
			line = string(runes[:8192])
		}
		return line
	}
}
