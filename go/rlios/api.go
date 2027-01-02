package rlios

import (
	"encoding/json"
	"errors"
	"strings"
)

// The functions below are the gomobile surface the Swift app calls (RliosParseLinks, ...). They take
// and return JSON strings so the Swift side never depends on Go struct layouts.

// ParseLinks returns a JSON array of Profile for a pasted text, a QR payload or a subscription body.
func ParseLinks(text string) (string, error) {
	profiles, err := ParseText(text)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(profiles)
	return string(b), err
}

// DefaultSettingsJSON is what a fresh install stores.
func DefaultSettingsJSON() string {
	b, _ := json.Marshal(DefaultSettings())
	return string(b)
}

// BuildConfigJSON turns a stored profile and the settings into a RunConfig JSON
// ({"core": sing-box config, "xray": Xray config or absent}).
func BuildConfigJSON(profileJSON, settingsJSON string) (string, error) {
	var profile Profile
	if err := json.Unmarshal([]byte(profileJSON), &profile); err != nil {
		return "", errors.New("profile: " + err.Error())
	}
	settings := DefaultSettings()
	if settingsJSON != "" {
		if err := json.Unmarshal([]byte(settingsJSON), &settings); err != nil {
			return "", errors.New("settings: " + err.Error())
		}
	}
	run, err := BuildConfig(profile, settings)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(run)
	return string(b), err
}

// EditableJSON is what the profile editor shows: the profile's sing-box outbound/endpoint, or its
// Xray outbound, indented. Profiles without either (native transports) start from a template.
func EditableJSON(profileJSON string) (string, error) {
	var profile Profile
	if err := json.Unmarshal([]byte(profileJSON), &profile); err != nil {
		return "", errors.New("profile: " + err.Error())
	}
	var obj map[string]any
	switch {
	case len(profile.Members) > 0:
		return "", errors.New("groups are edited by building a new one")
	case profile.Carrier != nil:
		return "", errors.New("native transports are edited through their link")
	case profile.Config != nil:
		obj = profile.Config
	case profile.Xray != nil:
		obj = profile.Xray
	case profile.Outbound != nil:
		obj = profile.Outbound
	default:
		obj = map[string]any{"type": "socks", "server": "", "server_port": 1080}
	}
	b, err := json.MarshalIndent(obj, "", "  ")
	return string(b), err
}

// ProfileFromEditor reads one sing-box outbound/endpoint or Xray outbound typed or edited in the
// editor and returns the profile JSON, named name. The result still goes through CheckRunConfig
// before it is saved.
func ProfileFromEditor(name, editedJSON string) (string, error) {
	var probe map[string]any
	if err := json.Unmarshal([]byte(editedJSON), &probe); err != nil {
		return "", errors.New("JSON: " + err.Error())
	}
	if isFullConfig(probe) && !looksLikeXrayConfig(probe) {
		p := Profile{Name: firstNonEmpty(name, "Полный конфиг"), Type: typeFullConfig, Config: probe, Supported: true,
			Note: "sing-box"}
		b, err := json.Marshal(p)
		return string(b), err
	}
	if str(probe["type"]) == "direct" {
		// Only from the editor: in a config or a subscription it is no server.
		delete(probe, "tag")
		b, err := json.Marshal(Profile{Name: firstNonEmpty(name, "Direct"), Type: "direct", Outbound: probe, Supported: true})
		return string(b), err
	}
	profiles, err := parseJSON(editedJSON)
	if err != nil {
		return "", err
	}
	if len(profiles) != 1 {
		return "", errors.New("the editor holds exactly one outbound")
	}
	p := profiles[0]
	if p.Outbound == nil && p.Xray == nil {
		return "", errors.New("not a sing-box or Xray outbound")
	}
	p.Supported = true
	p.Link = ""
	if name != "" {
		p.Name = name
	}
	b, err := json.Marshal(p)
	return string(b), err
}

// NewGroupJSON makes a chain ("chain") or auto-select ("urltest") profile from a JSON array of
// stored profiles and returns its profile JSON.
func NewGroupJSON(kind, name, membersJSON string) (string, error) {
	var members []Profile
	if err := json.Unmarshal([]byte(membersJSON), &members); err != nil {
		return "", errors.New("members: " + err.Error())
	}
	p, err := NewGroup(kind, name, members)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(p)
	return string(b), err
}

// dataDir keeps transports' device state (AIVPN's device key: JIT enrollment needs the same key on
// every connect); the app and the extension set it to the app group container.
var dataDir string

// SetDataDir names the folder (in the app group container) where transports keep device state.
func SetDataDir(path string) { dataDir = path }

// editorCarrier is the profile's carrier with CottenDNS's own settings, which a profile of an earlier version has
// only in its link.
func editorCarrier(p Profile) map[string]any {
	if p.Type == "cottendns" && p.Carrier["cotten"] == nil && p.Link != "" {
		if again, err := ParseLink(p.Link); err == nil && again.Carrier["cotten"] != nil {
			c := copyMap(p.Carrier)
			c["cotten"] = again.Carrier["cotten"]
			return c
		}
	}
	return p.Carrier
}

// CarrierEditable returns a native transport profile's settings for the editor (RawlineMobile's
// NativeTransportSettingsActivity edits the same document): its carrier config, type included.
func CarrierEditable(profileJSON string) (string, error) {
	var profile Profile
	if err := json.Unmarshal([]byte(profileJSON), &profile); err != nil {
		return "", errors.New("profile: " + err.Error())
	}
	if profile.Carrier == nil {
		return "", errors.New("not a native transport")
	}
	obj := carrierForm(profile.Type, editorCarrier(profile))
	obj["type"] = profile.Type
	b, err := json.Marshal(obj)
	return string(b), err
}

// ProfileWithCarrier stores edited carrier settings into the profile, named name. An edit makes
// the share link stale, so a changed profile drops it (sharing then offers the JSON).
func ProfileWithCarrier(profileJSON, name, carrierJSON string) (string, error) {
	var profile Profile
	if err := json.Unmarshal([]byte(profileJSON), &profile); err != nil {
		return "", errors.New("profile: " + err.Error())
	}
	var carrier map[string]any
	if err := json.Unmarshal([]byte(carrierJSON), &carrier); err != nil {
		return "", errors.New("JSON: " + err.Error())
	}
	if t, ok := carrier["type"].(string); ok && t != "" && t != profile.Type {
		return "", errors.New("the transport type cannot change in the editor")
	}
	// The editor shows the profile type as "type"; a carrier that has its own keeps it.
	if own, ok := profile.Carrier["type"]; ok {
		carrier["type"] = own
	} else {
		delete(carrier, "type")
	}
	name = strings.TrimSpace(name)
	// The form's «Имя профиля» is the carrier's own name too (MRTT keeps it in tag), as on Android.
	for _, key := range []string{"name", "tag"} {
		if _, ok := carrier[key]; ok && name != "" {
			carrier[key] = name
		}
	}
	was := editorCarrier(profile)
	carrier, err := carrierFromForm(profile.Type, carrier, was)
	if err != nil {
		return "", err
	}
	if !sameSettings(was, carrier) {
		profile.Carrier = carrier
		profile.Link = ""
		switch profile.Type {
		case "olcrtc":
			// Which channels carry UDP follows the service and the channel.
			if p, err := olcProfile(copyMap(carrier), ""); err == nil {
				profile.TCPOnly = p.TCPOnly
			}
		case "freeturn":
			if provider, _ := formPath(carrier, "core.provider"); provider == "direct" {
				profile.Account, profile.AccountAssumed, profile.Note = "", false, ""
			} else if profile.Account == "" {
				profile.Account, profile.AccountAssumed = relayAccount("freeturn"), true
			}
		}
	}
	if name != "" {
		profile.Name = name
	}
	b, err := json.Marshal(profile)
	return string(b), err
}

// UpgradeProfile returns the profile moved onto the engine its link asks for now (a VLESS REALITY
// server saved on sing-box goes to Xray, as on RawlineMobile), or "" when nothing changes.
func UpgradeProfile(profileJSON string) (string, error) {
	var profile Profile
	if err := json.Unmarshal([]byte(profileJSON), &profile); err != nil {
		return "", errors.New("profile: " + err.Error())
	}
	upgraded := withEngineOfLink(profile)
	if upgraded.Xray == nil || profile.Xray != nil {
		return "", nil
	}
	b, err := json.Marshal(upgraded)
	return string(b), err
}
