package rlios

import (
	"encoding/json"
	"strings"
	"testing"
)

func hashCount(p Profile) int {
	list, _ := p.Carrier["hashes"].([]any)
	return len(list)
}

// A link that does not name the server's version: the app asks once, and a subscription update keeps the answer.
func TestUnknownServerVersions(t *testing.T) {
	for _, kind := range []string{"csqtt", "qwdtt", "wdttplus"} {
		if !carrierLinked(kind) {
			RegisterCarrier(kind, func() Carrier { return fakeCarrier{} })
			defer func() { carrierAccess.Lock(); delete(carriers, kind); carrierAccess.Unlock() }()
		}
	}
	hash := strings.Repeat("a", 43)
	text := func(p Profile) string { b, _ := json.Marshal(p); return string(b) }
	read := func(s string) (p Profile) {
		if err := json.Unmarshal([]byte(s), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []struct{ link, version, kind, key, want string }{
		{"csqtt://connect?v=2&host=vpn.example.com&peer=46000&password=pw&hashes=" + hash + "#C", "2.6.0", "csqtt", "protocol_variant", "csqtt26"},
		{"csqtt://pw@vpn.example.com:46000#C", "2.1.9", "csqtt", "csqtt_version", "2.1.9"},
		{"wdtt://203.0.113.7:56000:0:0:secret:" + hash + "#W", "qwdtt", "qwdtt", "peer", "203.0.113.7:56000"},
		{"wdtt://203.0.113.7:56000:0:0:secret:" + hash + "#W", "wdttplus", "wdttplus", "peer", "203.0.113.7:56000"},
	} {
		p := read(text(mustParse(t, c.link)))
		if UnknownServerVersions(text(p)) == "" {
			t.Errorf("%s: nothing to ask", c.link)
			continue
		}
		if _, err := BuildConfigJSON(text(p), "{}"); err == nil || !strings.Contains(err.Error(), "не выбрана версия") {
			t.Errorf("%s starts without a version: %v", c.link, err)
		}
		if again := mustParse(t, ShareLink(text(p))); UnknownServerVersions(text(again)) == "" {
			t.Errorf("%s is shared with a version nobody chose", c.link)
		}
		out, err := ChooseServerVersion(text(p), c.version)
		if err != nil {
			t.Errorf("%s: %v", c.link, err)
			continue
		}
		got := read(out)
		if UnknownServerVersions(out) != "" || got.Type != c.kind || str(got.Carrier[c.key]) != c.want || got.Name != p.Name || got.Link != p.Link || !got.Supported ||
			got.Carrier["device_id"] != p.Carrier["device_id"] || hashCount(got) != hashCount(p) {
			t.Errorf("%s as %s: %s", c.link, c.version, out)
		}
		kept := read(KeepRelaySettings(text(mustParse(t, c.link)), out))
		if kept.Type != c.kind || str(kept.Carrier[c.key]) != c.want || UnknownServerVersions(text(kept)) != "" {
			t.Errorf("%s as %s: the update forgot the choice: %+v", c.link, c.version, kept)
		}
		if _, err := ChooseServerVersion(out, c.version); err == nil {
			t.Errorf("%s: chosen twice", c.link)
		}
		// The menu changes a wrong choice.
		if back := ForgetServerVersion(out); UnknownServerVersions(back) == "" || read(back).Carrier["password"] != p.Carrier["password"] ||
			read(back).Carrier["peer"] != p.Carrier["peer"] || read(back).Carrier["device_id"] != p.Carrier["device_id"] {
			t.Errorf("%s as %s does not go back: %s", c.link, c.version, back)
		}
		if _, err := BuildConfigJSON(AssumeServerVersion(text(p)), "{}"); err != nil {
			t.Errorf("%s: %v", c.link, err)
		}
	}
	// A version the link has come to name stands when none was chosen.
	old := mustParse(t, "csqtt://connect?v=2&host=vpn.example.com&peer=46000&password=pw&hashes="+hash)
	fresh := mustParse(t, "csqtt://connect?v=2&host=vpn.example.com&peer=46000&password=pw&csqtt_version=3.0.0&hashes="+hash)
	if p := read(KeepRelaySettings(text(fresh), text(old))); p.Carrier["protocol_variant"] != "csqttr3" {
		t.Errorf("%+v", p.Carrier)
	}
	// Rawline's and RawlineMobile's stored forms: an engine not chosen yet stays so.
	stored := `{"type":"wdttplus","legacy":true,"engine":"%","server":"203.0.113.7","server_port":56000,"password":"pw","hashes":["` + hash + `"],"tag":"n"}`
	var obj map[string]any
	_ = json.Unmarshal([]byte(strings.Replace(stored, "%", "", 1)), &obj)
	if p, _, err := storedRelay(obj); err != nil || UnknownServerVersions(text(p)) == "" {
		t.Errorf("stored: %v %+v", err, p)
	}
	obj["engine"] = "wdttplus"
	if p, _, err := storedRelay(obj); err != nil || p.Type != "wdttplus" {
		t.Errorf("stored TARVIS: %v %+v", err, p)
	}
}
