package rlios

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Rawline's own form of a server, for what its link cannot carry or a type without one: rawline://add/ and the
// outbound's JSON in base64url, its name as the tag. throne:// is the older name.
var addLinkPrefixes = []string{"rawline://add/", "throne://add/"}

func isAddLink(link string) bool {
	for _, prefix := range addLinkPrefixes {
		if len(link) > len(prefix) && strings.EqualFold(link[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

// parseAddLink reads one: the JSON goes the way of a pasted one, so it may hold several servers.
func parseAddLink(link string) ([]Profile, error) {
	_, rest, _ := strings.Cut(link, "://")
	payload, _, _ := strings.Cut(rest[len("add/"):], "#")
	text, ok := decodeBase64(payload)
	if !ok {
		return nil, errors.New("rawline://add: the payload is not base64")
	}
	list, err := parseJSON(text)
	if err != nil {
		return nil, fmt.Errorf("rawline://add: %w", err)
	}
	if len(list) == 1 {
		list[0].Link = link
	}
	return list, nil
}

// ShareLink is the profile's link: the one it came by, else, for a server made or changed here, Rawline's own form.
// Empty for what only this app describes (groups, native transports): their JSON is copied instead.
func ShareLink(profileJSON string) string { return ShareLinkWithout(profileJSON, "") }

// ownDeviceMark stands in a link made by this app's installer: its device_id is this device's own.
const ownDeviceMark = "own_device"

// ShareLinkWithout is ShareLink without this device's own qWDTT ids: ownDevices (a comma between them) and marked ones.
// Two people with one id are one device to the server. An id that came in somebody's link stays: an older server is
// bound to it and accepts no other.
func ShareLinkWithout(profileJSON, ownDevices string) string {
	var p Profile
	if json.Unmarshal([]byte(profileJSON), &p) != nil {
		return ""
	}
	if p.Type == "qwdtt" && p.Link != "" {
		link := changeLinkQuery(p.Link, func(query string) string {
			q, _ := url.ParseQuery(query)
			id := q.Get("device_id")
			if !q.Has(ownDeviceMark) && (id == "" || !slices.Contains(strings.Split(ownDevices, ","), id)) {
				return query
			}
			return dropLinkParams(query, "device_id", ownDeviceMark)
		})
		p.Link = firstNonEmpty(link, p.Link)
	}
	// Settings a link leaves out are the defaults of whoever imports it, so these two always name theirs.
	if plus := strings.ToLower(p.Link); p.Type == "wdttplus" && p.Carrier != nil && (strings.HasPrefix(plus, "wdtt://connect?") || isAddLink(p.Link)) {
		if link := wdttPlusLink(p); link != "" {
			return link
		}
	}
	if p.Type == "csqtt" && p.Carrier != nil && p.Link != "" {
		p.Link = csqttVersionedLink(p)
	}
	if p.Link != "" {
		if link := shareHTTPSProxy(p); link != "" {
			return link
		}
		return namedLink(p)
	}
	if p.Type == "wdttplus" && p.Carrier != nil {
		return wdttPlusLink(p)
	}
	out := p.Outbound
	if p.Xray != nil {
		out = p.Xray
	}
	if out == nil || len(p.Members) > 0 || p.Carrier != nil || p.Config != nil {
		return ""
	}
	out = toStored(out)
	out["tag"] = p.Name
	return addLink(out)
}

func addLink(out map[string]any) string {
	text, err := json.Marshal(out)
	if err != nil {
		return ""
	}
	return addLinkPrefixes[0] + base64.RawURLEncoding.EncodeToString(text)
}

// namedLink is the profile's link under the name it has now: a native transport keeps its link when only the name
// was changed. The name goes where the link has it: after "#", in a parameter, inside an encrypted payload or in JSON.
func namedLink(p Profile) string {
	if isAddLink(p.Link) {
		return namedAddLink(p)
	}
	was, err := ParseLink(p.Link)
	if err != nil || was.Name == p.Name || p.Name == "" {
		return p.Link
	}
	body, _, _ := strings.Cut(p.Link, "#")
	named := body + "#" + url.PathEscape(p.Name)
	rename := func(query string) string { return setLinkParam(query, "name", p.Name) }
	links := []string{named, changeLinkQuery(named, rename), changeLinkQuery(body, rename), jsonNamed(body, p.Name)}
	if was.Type == "olcrtc" {
		start, _, _ := strings.Cut(p.Link, "$")
		links = append(links, start+"$"+url.PathEscape(p.Name))
	}
	for _, link := range links {
		if again, err := ParseLink(link); err == nil && again.Name == p.Name && sameServer(again, was) {
			return link
		}
	}
	if p.Outbound != nil && p.Carrier == nil && len(p.Members) == 0 {
		out := toStored(p.Outbound)
		out["tag"] = p.Name
		return addLink(out)
	}
	return p.Link
}

// namedAddLink writes the name into the JSON itself: whoever imports the link reads nothing after "#".
func namedAddLink(p Profile) string {
	_, rest, _ := strings.Cut(p.Link, "://")
	payload, _, _ := strings.Cut(rest[len("add/"):], "#")
	text, _ := decodeBase64(payload)
	var out map[string]any
	numbers := json.NewDecoder(strings.NewReader(text))
	numbers.UseNumber()
	if numbers.Decode(&out) != nil || str(out["type"]) == "" && str(out["protocol"]) == "" {
		return p.Link
	}
	was, err := parseAddLink(p.Link)
	if err != nil || len(was) != 1 || p.Name == "" || was[0].Name == p.Name {
		return p.Link
	}
	out["tag"] = p.Name
	link := addLink(out)
	if again, err := parseAddLink(link); err != nil || len(again) != 1 || again[0].Name != p.Name || !sameServer(again[0], was[0]) {
		return p.Link
	}
	return link
}

// sameServer: two readings differ in the name alone (a device id is made anew each time).
func sameServer(a, b Profile) bool {
	settings := func(p Profile) string {
		carrier := copyMap(p.Carrier)
		delete(carrier, "device_id")
		text, _ := json.Marshal([]any{p.Type, p.Outbound, p.Xray, carrier})
		return string(text)
	}
	return settings(a) == settings(b)
}

// changeLinkQuery passes the link's parameters through change, inside MRTT's and CSQTT's encrypted payloads too. Empty
// for a link without parameters.
func changeLinkQuery(link string, change func(string) string) string {
	link = strings.TrimSpace(link)
	scheme, rest, _ := strings.Cut(link, "://")
	body, fragment, named := strings.Cut(rest, "#")
	seal := func(string) string { return "" }
	plain, sealed := "", false
	switch strings.ToLower(scheme) {
	case "mrtt":
		text, err := mrttDecrypt(body)
		plain, sealed, seal = text, err == nil, mrttSeal
	case "csqtt":
		plain, sealed = decryptCsqtt(body)
		seal = encryptCsqtt
	}
	out := ""
	if sealed {
		at := 0
		if i := strings.Index(plain, "connect?"); i >= 0 {
			at = i + len("connect?")
		}
		out = scheme + "://" + seal(plain[:at]+change(plain[at:]))
	} else if path, query, ok := strings.Cut(body, "?"); ok {
		out = scheme + "://" + path + "?" + change(query)
	} else {
		return ""
	}
	if named {
		out += "#" + fragment
	}
	return out
}

// setLinkParam sets one parameter of a query and leaves the others as they are written.
func setLinkParam(query, key, value string) string {
	param := key + "=" + strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
	if at := regexp.MustCompile(`(?:^|[&;])(` + key + `=[^&;]*)`).FindStringSubmatchIndex(query); at != nil {
		return query[:at[2]] + param + query[at[3]:]
	}
	if query == "" {
		return param
	}
	return query + "&" + param
}

// dropLinkParams leaves the other parameters of a query as they are written.
func dropLinkParams(query string, keys ...string) string {
	return strings.Join(slices.DeleteFunc(strings.Split(query, "&"), func(part string) bool {
		key, _, _ := strings.Cut(part, "=")
		return slices.Contains(keys, key)
	}), "&")
}

// jsonNamed renames a link that is base64 of JSON with the name inside.
func jsonNamed(body, name string) string {
	scheme, payload, _ := strings.Cut(body, "://")
	text, ok := decodeBase64(payload)
	var v map[string]any
	numbers := json.NewDecoder(strings.NewReader(text))
	numbers.UseNumber()
	if !ok || numbers.Decode(&v) != nil || v == nil { // "null" decodes without an error
		return ""
	}
	if profile, ok := v["profile"].(map[string]any); ok {
		profile["name"] = name
	} else if key := map[string]string{"vmess": "ps", "dnst": "tag"}[strings.ToLower(scheme)]; key != "" {
		v[key] = name
	} else {
		v["name"] = name
	}
	out, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	encoding := base64.RawURLEncoding // the alphabet the link came in
	if strings.EqualFold(scheme, "vmess") || strings.ContainsAny(payload, "+/=") {
		encoding = base64.StdEncoding
	}
	return scheme + "://" + encoding.EncodeToString(out)
}

// ownProfile reads what this app copies as a profile's JSON (Profile itself). A whole config comes in by its own way
// only (fullconfig.go), inside a group too.
func ownProfile(obj map[string]any) (Profile, bool) {
	if _, ok := obj["supported"].(bool); !ok || str(obj["type"]) == "" || obj["config"] != nil {
		return Profile{}, false
	}
	text, err := json.Marshal(obj)
	if err != nil {
		return Profile{}, false
	}
	var p Profile
	if json.Unmarshal(text, &p) != nil || p.Outbound == nil && p.Xray == nil && p.Carrier == nil && len(p.Members) == 0 {
		return Profile{}, false
	}
	return ownServer(p, 0)
}

// ownServer checks such a profile, which may be anybody's: servers only, without what is of the device it comes from.
func ownServer(p Profile, depth int) (Profile, bool) {
	if p.Config != nil || depth > 2 { // a group holds chains, a chain holds servers
		return Profile{}, false
	}
	if p.Outbound != nil {
		if p.Carrier == nil && !proxyTypes[str(p.Outbound["type"])] {
			return Profile{}, false
		}
		p.Outbound = copyMap(p.Outbound)
		for _, k := range []string{"bind_interface", "inet4_bind_address", "inet6_bind_address"} {
			delete(p.Outbound, k)
		}
		if p.Outbound["type"] == "openconnect" {
			withoutWrappers(p.Outbound)
		}
	}
	if p.Xray != nil {
		if p.Carrier == nil && !xrayProxyProtocols[strings.ToLower(str(p.Xray["protocol"]))] {
			return Profile{}, false
		}
		p.Xray = xrayFromStored(p.Xray)
	}
	for i, m := range p.Members {
		member, ok := ownServer(m, depth+1)
		if !ok {
			return Profile{}, false
		}
		p.Members[i] = member
	}
	return p, true
}
