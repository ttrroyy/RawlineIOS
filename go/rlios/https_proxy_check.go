package rlios

// An HTTPS proxy named by a bare IP address, with no server name and no certificate of its own, has nothing its
// certificate could be checked against. When what is imported says nothing about the check, the profile gets
// tls.insecure and the form shows the switch on, as in Rawline and RawlineMobile. Servers saved before that are
// left as they are: without the field the check is on.

import (
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// assumedKey marks an outbound inside parseJSON; no profile keeps it.
const assumedKey = "rawline_insecure_assumed"

// bareHTTPSProxy: the outbound is such a proxy, whatever it says about the check.
func bareHTTPSProxy(out map[string]any) bool {
	tls, _ := out["tls"].(map[string]any)
	if out["type"] != "http" || tls["enabled"] != true || net.ParseIP(strings.Trim(str(out["server"]), "[]")) == nil {
		return false
	}
	for _, k := range []string{"server_name", "certificate", "certificate_path", "certificate_sha256", "certificate_public_key_sha256"} {
		switch v := tls[k].(type) {
		case nil:
		case string:
			if v != "" {
				return false
			}
		case []any:
			if len(v) > 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// saysInsecure: the link itself settles whether the certificate is checked, or names a certificate.
func saysInsecure(q url.Values) bool {
	for k := range q {
		if k == "allowInsecure" || k == "allow_insecure" || k == "insecure" || strings.HasPrefix(k, "tls_certificate") {
			return true
		}
	}
	return false
}

// assumedInsecure is the imported outbound with the check off, and whether that was assumed here.
func assumedInsecure(out map[string]any) (map[string]any, bool) {
	tls, _ := out["tls"].(map[string]any)
	if _, said := tls["insecure"]; said || !bareHTTPSProxy(out) {
		return out, false
	}
	out, tls = copyMap(out), copyMap(tls)
	tls["insecure"] = true
	out["tls"] = tls
	return out, true
}

// shareHTTPSProxy is the link of such a proxy, which says outright whether the certificate is checked: a bare one
// would turn the check off again where it is imported. Empty when the profile's own link serves.
func shareHTTPSProxy(p Profile) string {
	if p.Type != "http" || !bareHTTPSProxy(p.Outbound) {
		return ""
	}
	insecure, _ := p.Outbound["tls"].(map[string]any)["insecure"].(bool)
	if list, err := ParseText(p.Link); err != nil || len(list) != 1 || !list[0].insecureAssumed {
		return ""
	}
	if isAddLink(p.Link) {
		out := toStored(p.Outbound)
		out["tag"] = p.Name
		return addLink(out)
	}
	body, fragment, named := strings.Cut(namedLink(p), "#")
	mark := "?"
	if strings.Contains(body, "?") {
		mark = "&"
	}
	body += mark + "allowInsecure=" + strconv.FormatBool(insecure)
	if named {
		body += "#" + fragment
	}
	return body
}

// ParseSubscription is ParseLinks for a subscription's body: a proxy of the same address and sign-in among oldJSON (an
// array of the subscription's profiles so far) whose certificate is checked stays so when the body says nothing of it.
func ParseSubscription(text, oldJSON string) (string, error) {
	profiles, err := ParseText(text)
	if err != nil {
		return "", err
	}
	var old []Profile
	_ = json.Unmarshal([]byte(oldJSON), &old)
	// The value a checked one had: false, or none where it was saved before the field.
	checked := map[string]any{}
	var collect func([]Profile)
	collect = func(list []Profile) {
		for _, p := range list {
			collect(p.Members)
			if !bareHTTPSProxy(p.Outbound) {
				continue
			}
			if value := p.Outbound["tls"].(map[string]any)["insecure"]; value != true {
				checked[httpProxyKey(p.Outbound)] = value
			}
		}
	}
	collect(old)
	var keep func([]Profile)
	keep = func(list []Profile) {
		for _, p := range list {
			keep(p.Members)
			if !p.insecureAssumed {
				continue
			}
			if value, ok := checked[httpProxyKey(p.Outbound)]; ok {
				tls := p.Outbound["tls"].(map[string]any)
				if tls["insecure"] = value; value == nil {
					delete(tls, "insecure")
				}
			}
		}
	}
	keep(profiles)
	b, err := json.Marshal(profiles)
	return string(b), err
}

func httpProxyKey(out map[string]any) string {
	key, _ := json.Marshal([]any{net.ParseIP(strings.Trim(str(out["server"]), "[]")).String(), int(num(out["server_port"])), str(out["username"]), str(out["password"])})
	return string(key)
}
