package rlios

// Protocols whose link does not say which of several incompatible versions its server runs: CSQTT (five engines under
// one csqtt:// form) and the old wdtt:// links (qWDTT or WDTT Plus). Such a profile is imported undecided, the app
// shows ??? on it and asks on the first connection (UnknownServerVersions, ChooseServerVersion).

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// wdttEngine is the engine of a profile that came by an old wdtt:// link, "" until chosen; wdttPlusForm is the same
// server as a WDTT Plus link, for the day that engine is chosen.
const (
	wdttEngine   = "wdtt_engine"
	wdttPlusForm = "wdtt_plus_link"
)

type serverVersion struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

var csqttVersions = []serverVersion{{"2.5.0", "CSQTT 2.5.0"}, {"2.1.9", "CSQTT 2.1.9"}, {"3.0.0", "csqttr 3.1"}, {"2.5.3", "csqttr 2.5.3"}, {"2.6.0", "Sanity"}}

// unknownVersions lists what the profile's server may run while nobody has said, nil once it is known.
func unknownVersions(p Profile) []serverVersion {
	if p.Carrier == nil {
		return nil
	}
	switch p.Type {
	case "csqtt":
		// A profile of an early build names only the variant.
		if str(p.Carrier["csqtt_version"]) == "" && str(p.Carrier["protocol_variant"]) == "" {
			return csqttVersions
		}
	case "qwdtt":
		if engine, ok := p.Carrier[wdttEngine]; ok && str(engine) == "" {
			return []serverVersion{{"qwdtt", "qWDTT"}, {"wdttplus", "TARVIS (WDTT Plus)"}}
		}
	}
	return nil
}

// undecided is the profile itself or the first hop of a chain that still waits for the choice.
func undecided(p *Profile) *Profile {
	if len(unknownVersions(*p)) > 0 {
		return p
	}
	if p.Type == "chain" {
		for i := range p.Members {
			if found := undecided(&p.Members[i]); found != nil {
				return found
			}
		}
	}
	return nil
}

// UnknownServerVersions is what to ask the user, as JSON {"name","versions":[{"value","label"}]}, "" when there is
// nothing to ask. A chain is asked about hop by hop.
func UnknownServerVersions(profileJSON string) string {
	var p Profile
	if json.Unmarshal([]byte(profileJSON), &p) != nil {
		return ""
	}
	ask := undecided(&p)
	if ask == nil {
		return ""
	}
	out, _ := json.Marshal(map[string]any{"name": ask.Name, "versions": unknownVersions(*ask)})
	return string(out)
}

// ChooseServerVersion returns the profile with the version its server runs.
func ChooseServerVersion(profileJSON, version string) (string, error) {
	var p Profile
	if err := json.Unmarshal([]byte(profileJSON), &p); err != nil {
		return "", err
	}
	ask := undecided(&p)
	if ask == nil {
		return "", errors.New("the server version is known")
	}
	if err := chooseVersion(ask, version); err != nil {
		return "", err
	}
	out, err := json.Marshal(p)
	return string(out), err
}

// AssumeServerVersion is the profile with any version in place of an undecided one, for checking the rest of it.
func AssumeServerVersion(profileJSON string) string {
	var p Profile
	if json.Unmarshal([]byte(profileJSON), &p) != nil || undecided(&p) == nil {
		return profileJSON
	}
	for ask := undecided(&p); ask != nil; ask = undecided(&p) {
		if chooseVersion(ask, unknownVersions(*ask)[0].Value) != nil {
			return profileJSON
		}
	}
	out, err := json.Marshal(p)
	if err != nil {
		return profileJSON
	}
	return string(out)
}

// ForgetServerVersion is the profile with its version undecided again, for the menu that changes it; "" for a
// profile whose protocol has one version, or whose link names the engine by its form.
func ForgetServerVersion(profileJSON string) string {
	var p Profile
	if json.Unmarshal([]byte(profileJSON), &p) != nil || p.Carrier == nil {
		return ""
	}
	_, old := p.Carrier[wdttEngine]
	switch {
	case p.Type == "csqtt":
		p.Carrier["csqtt_version"], p.Carrier["protocol_variant"] = "", ""
	case p.Type == "qwdtt" && old:
		p.Carrier[wdttEngine] = ""
	case p.Type == "wdttplus" && old:
		c := p.Carrier
		host, port, err := net.SplitHostPort(str(c["peer"]))
		if err != nil {
			return ""
		}
		var hashes []string
		list, _ := c["hashes"].([]any)
		for _, h := range list {
			hashes = append(hashes, str(h))
		}
		if strings.Contains(host, ":") {
			return "" // the old form has no place for an IPv6 address
		}
		was, err := parseWdttAs("wdtt://"+strings.Join([]string{host, port, strconv.Itoa(int(num(c["wg_port"]))), strconv.Itoa(int(num(c["local_port"]))),
			url.PathEscape(str(c["password"])), strings.Join(hashes, ",")}, ":"), "")
		if err != nil {
			return ""
		}
		was.Carrier["device_id"] = c["device_id"]
		p.Type, p.Carrier, p.TCPOnly = was.Type, was.Carrier, was.TCPOnly
	default:
		return ""
	}
	out, _ := json.Marshal(p)
	return string(out)
}

func chooseVersion(p *Profile, version string) error {
	known := false
	for _, v := range unknownVersions(*p) {
		known = known || v.Value == version
	}
	if !known {
		return errors.New("unknown server version " + version)
	}
	if p.Type == "csqtt" {
		p.Carrier["csqtt_version"], p.Carrier["protocol_variant"] = version, csqttVariants[version]
		return nil
	}
	if version == "wdttplus" {
		plus, err := parseTarvis(str(p.Carrier[wdttPlusForm]))
		if err != nil {
			return err
		}
		c := plus.Carrier
		for _, k := range []string{"device_id", "hash_source"} {
			if v, ok := p.Carrier[k]; ok {
				c[k] = v
			}
		}
		if hashes, _ := p.Carrier["hashes"].([]any); len(hashes) > 0 {
			c["hashes"] = hashes[:min(len(hashes), 4)]
		}
		p.Type, p.Carrier, p.TCPOnly = plus.Type, c, plus.TCPOnly
		p.Supported = p.Supported && carrierLinked(p.Type)
	}
	p.Carrier[wdttEngine] = version
	return nil
}

// keepVersion carries the version chosen for a server over to what the subscription brings for it now.
func keepVersion(fresh *Profile, old Profile) {
	if len(unknownVersions(*fresh)) == 0 || old.Carrier == nil || len(unknownVersions(old)) > 0 {
		return
	}
	version := str(old.Carrier[wdttEngine])
	if fresh.Type == "csqtt" {
		if old.Type != "csqtt" {
			return
		}
		version = str(old.Carrier["csqtt_version"])
	} else if version == "" && (old.Type == "qwdtt" || old.Type == "wdttplus") {
		version = old.Type // imported before the app could ask, by the default of that time
	}
	_ = chooseVersion(fresh, version)
}

func versionNotChosen(p Profile) error {
	return errors.New(firstNonEmpty(p.Name, p.Type) + ": не выбрана версия сервера. Подключите этот профиль кнопкой и выберите её в окне или укажите в его настройках.")
}
