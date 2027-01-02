package rlios

// What a subscription update keeps of a relay profile (RawlineMobile's NativeHashPolicy.preserve and
// preserveOther): the server, the room and the keys are the subscription's, how this device reaches them is the
// user's. Above all the device id: links rarely name one, each parse makes a new one, and a relay server counts
// devices by it, so a kept server would come back as another device after every update.

import (
	"encoding/json"
	"net"
	"regexp"
	"strings"
)

// relayKept lists, per transport, the carrier settings that stay the user's.
var relayKept = map[string][]string{
	"qwdtt": {"device_id", "turn_tcp", "captcha_mode", "obfs", "vk_anon_path", "go_dns", "workers"},
	"csqtt": {"device_id", "turn_transport", "srtp_mode", "obfs", "fingerprint", "client_ids", "custom_turn_ips",
		"csqtt_version", "protocol_variant", "dpi_split", "captcha_mode", "workers"},
	"wdttplus": {"device_id", "tcp_only", "turn_sni", "rt_masque", "rt_masque_server_bootstrap", "fingerprint", "client_ids",
		"vkcalls_preflight", "captcha_mode", "workers"},
	"mrtt":     {"device_id", "turn_transport", "native_srtp", "custom_turn_ips", "workers"},
	"freeturn": {},
	"olcrtc":   {"device_id", "dns"},
}

var diagPortRe = regexp.MustCompile(`(dtls|raw)=(\d+)`)

// KeepRelaySettings returns freshJSON, a profile the subscription brings, with the settings the user chose for the
// same server in oldJSON. Profiles of other types, or of two different types, come back unchanged.
func KeepRelaySettings(freshJSON, oldJSON string) string {
	var fresh, old Profile
	if json.Unmarshal([]byte(freshJSON), &fresh) != nil || json.Unmarshal([]byte(oldJSON), &old) != nil {
		return freshJSON
	}
	keepVersion(&fresh, old)
	keys, ok := relayKept[fresh.Type]
	if !ok || fresh.Type != old.Type || fresh.Carrier == nil || old.Carrier == nil {
		return freshJSON
	}
	c, was := fresh.Carrier, old.Carrier
	for _, k := range keys {
		if (k == "csqtt_version" || k == "protocol_variant") && len(unknownVersions(old)) > 0 {
			continue // never chosen: what the new link says stands
		}
		if v, ok := was[k]; ok {
			c[k] = v
		}
	}
	// The server's own limit is today's, whatever was chosen before.
	if limit := int(num(c["max_workers"])); limit > 0 && int(num(c["workers"])) > limit {
		c["workers"] = limit
	}
	switch fresh.Type {
	case "qwdtt":
		keepQwdttMode(c, was)
		keepCallAccess(c, was, "hashes", "hash_source")
	case "csqtt":
		if !hasCallAccess(c) {
			keepCallAccess(c, was, "hashes", "hash_source", "vk_access_token", "vk_anon_path")
		}
	case "wdttplus":
		keepCallAccess(c, was, "hashes")
	case "freeturn":
		keepNested(c, was, "turn", "n", "transport")
		keepNested(c, was, "vk", "streamsPerCred")
		keepNested(c, was, "dns", "mode")
	case "olcrtc":
		if str(c["transport"]) == str(was["transport"]) {
			options, _ := c["options"].(map[string]any)
			chosen, _ := was["options"].(map[string]any)
			for _, k := range []string{"vp8-fps", "vp8-batch", "fps", "batch"} {
				if v, ok := chosen[k]; ok {
					if options == nil {
						options = map[string]any{}
						c["options"] = options
					}
					options[k] = v
				}
			}
		}
	}
	// The account a server without calls runs on: the guest service or a bound account is the user's choice. One
	// that now runs on calls of its own needs no account, whatever ran it before.
	guest := func(a string) bool { return a == "vk" || a == "teams" || a == "max" }
	if guest(fresh.Account) && guest(old.Account) {
		// Only a service the link has come to name stands above one that was this device's default.
		if fresh.AccountAssumed || !old.AccountAssumed {
			fresh.Account, fresh.AccountAssumed = old.Account, old.AccountAssumed
		}
	} else if fresh.Account != "" && old.Account == "" && hasCallAccess(c) {
		fresh.Account = ""
	}
	out, err := json.Marshal(fresh)
	if err != nil {
		return freshJSON
	}
	return string(out)
}

// hasCallAccess: the profile carries calls or a token of its own.
func hasCallAccess(c map[string]any) bool {
	hashes, _ := c["hashes"].([]any)
	return len(hashes) > 0 || str(c["vk_access_token"]) != ""
}

// keepCallAccess keeps the calls the user added to a server whose link brings none.
func keepCallAccess(c, was map[string]any, keys ...string) {
	if hasCallAccess(c) || !hasCallAccess(was) {
		return
	}
	for _, k := range keys {
		if v, ok := was[k]; ok {
			c[k] = v
		}
	}
}

// keepQwdttMode keeps the tunnel mode with the port that serves it (diag_ports names both).
func keepQwdttMode(c, was map[string]any) {
	mode := str(was["mode"])
	if mode == "" || mode == str(c["mode"]) {
		return
	}
	want := "dtls"
	if mode == "raw" {
		want = "raw"
	}
	host, _, err := net.SplitHostPort(str(c["peer"]))
	if err != nil {
		return
	}
	for _, m := range diagPortRe.FindAllStringSubmatch(str(c["diag_ports"]), -1) {
		if m[1] == want {
			c["mode"], c["peer"] = mode, net.JoinHostPort(host, m[2])
			return
		}
	}
}

func keepNested(c, was map[string]any, block string, keys ...string) {
	core, _ := c["core"].(map[string]any)
	before, _ := was["core"].(map[string]any)
	to, _ := core[block].(map[string]any)
	from, _ := before[block].(map[string]any)
	if to == nil {
		return
	}
	for _, k := range keys {
		if v, ok := from[k]; ok {
			to[k] = v
		}
	}
}

// RelayAddress names the server a relay profile connects to (its room for olcRTC), "" for other profiles: the
// server of a subscription is found by it when its link and its name have both changed.
func RelayAddress(profileJSON string) string {
	var p Profile
	if json.Unmarshal([]byte(profileJSON), &p) != nil || p.Carrier == nil {
		return ""
	}
	if _, ok := relayKept[p.Type]; !ok {
		return ""
	}
	address := str(p.Carrier["peer"])
	switch p.Type {
	case "olcrtc":
		address = str(p.Carrier["provider"]) + " " + str(p.Carrier["room"])
	case "freeturn":
		core, _ := p.Carrier["core"].(map[string]any)
		address = str(core["peer"])
	case "qwdtt", "csqtt", "wdttplus", "mrtt":
		address += " " + str(p.Carrier["password"])
	}
	if strings.TrimSpace(address) == "" {
		return ""
	}
	return p.Type + " " + address
}
