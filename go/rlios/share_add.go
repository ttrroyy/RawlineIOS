package rlios

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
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
func ShareLink(profileJSON string) string {
	var p Profile
	if json.Unmarshal([]byte(profileJSON), &p) != nil {
		return ""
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
// was changed.
func namedLink(p Profile) string {
	was, err := ParseLink(p.Link)
	if err != nil || was.Name == p.Name || p.Name == "" {
		return p.Link
	}
	body, _, _ := strings.Cut(p.Link, "#")
	link := body + "#" + url.PathEscape(p.Name)
	if again, err := ParseLink(link); err == nil && again.Name == p.Name && again.Type == was.Type {
		return link
	}
	return p.Link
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
	for _, m := range p.Members {
		if m.Config != nil {
			return Profile{}, false
		}
	}
	return p, true
}
