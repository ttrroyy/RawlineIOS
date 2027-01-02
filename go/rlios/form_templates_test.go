package rlios

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every protocol the "new server" list offers can be saved, shared and read back.
func TestFormTemplatesAreAccepted(t *testing.T) {
	source, err := os.ReadFile("../../App/ProfileForm.swift")
	if err != nil {
		t.Skip("the app's sources are not here")
	}
	templates := regexp.MustCompile(`\("([^"]+)", #"(\{.*\})"#\)`).FindAllStringSubmatch(string(source), -1)
	if len(templates) < 15 {
		t.Fatalf("%d templates found", len(templates))
	}
	for _, found := range templates {
		var obj map[string]any
		if err := json.Unmarshal([]byte(found[2]), &obj); err != nil {
			t.Errorf("%s: %v", found[1], err)
			continue
		}
		for key, value := range map[string]any{"server": "vpn.example", "username": "alice", "password": "pw"} {
			if _, named := obj[key]; named {
				obj[key] = value
			}
		}
		if obj["type"] == "dpi" {
			obj["strategy"] = "-s1+s" // the editor puts a ready one here
		}
		filled, _ := json.Marshal(obj)
		saved, err := ProfileFromEditor("home", string(filled))
		if err != nil {
			t.Errorf("%s: %v", found[1], err)
			continue
		}
		if obj["type"] == "l2tp" || obj["type"] == "ikev2" || obj["type"] == "direct" {
			var p Profile
			_ = json.Unmarshal([]byte(saved), &p)
			if run, err := BuildConfig(p, DefaultSettings()); err != nil || len(run.Core) == 0 {
				t.Errorf("%s: %v", found[1], err)
			}
		}
	}
}

func TestL2TPAndIKEv2FromOtherClients(t *testing.T) {
	for text, want := range map[string]string{
		`{"type":"l2tp","tag":"home","server":"vpn.example","server_port":1701,"username":"alice","password":"pw","psk":""}`:                    "",
		`{"type":"l2tp","tag":"home","server":"vpn.example","username":"alice","password":"pw","psk":"key"}`:                                    "",
		`{"type":"l2tp","tag":"home","server":"vpn.example","psk":"key"}`:                                                                       "L2TP",
		`{"type":"ikev2","tag":"home","server":"vpn.example","username":"alice","password":"pw","psk":"","local_id":"","remote_id":"","ca":""}`: "",
		`{"type":"ikev2","tag":"home","server":"vpn.example","psk":"key"}`:                                                                      "IKEv2",
		`{"type":"pptp","tag":"home","server":"vpn.example","username":"alice","password":"pw"}`:                                                "PPTP",
	} {
		list, err := parseText("rawline://add/" + base64.StdEncoding.EncodeToString([]byte(text)))
		if want != "" {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v %v", text, list, err)
			}
			continue
		}
		if err != nil || len(list) != 1 || list[0].Name != "home" {
			t.Errorf("%s: %v %v", text, list, err)
			continue
		}
		run, err := BuildConfig(list[0], DefaultSettings())
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		if core, _ := json.Marshal(run.Core["outbounds"]); !strings.Contains(string(core), `"alice"`) || !strings.Contains(string(core), `"pw"`) {
			t.Errorf("%s: %s", text, core)
		}
	}
}
