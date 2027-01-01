package main

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"github.com/openlibrecommunity/olcrtc/internal/auth/ktalk"
	olc "github.com/openlibrecommunity/olcrtc/internal/client"
	"github.com/openlibrecommunity/olcrtc/pkg/olcrtc/client"
	"strings"
	"testing"
)

func fixture() config {
	return config{Provider: "jitsi", Transport: "datachannel", Room: "https://example.org/room", Key: strings.Repeat("01", 32), DNS: "8.8.8.8:53", SOCKS: "127.0.0.1:1080", SOCKSUser: "user", SOCKSPass: "pass", DeviceID: "persistent-test-device"}
}
func TestOptionsAndIdentity(t *testing.T) {
	for _, transport := range []string{"datachannel", "vp8channel", "seichannel", "videochannel"} {
		c := fixture()
		c.Transport = transport
		c.Options = map[string]json.RawMessage{"vp8-fps": json.RawMessage(`"60"`), "video-codec": json.RawMessage(`"tile"`)}
		got, err := makeClient(c)
		if err != nil {
			t.Fatal(err)
		}
		if got.DeviceID != c.DeviceID || got.RoomURL != c.Room || got.KeyHex != c.Key || got.LocalAddr != c.SOCKS {
			t.Fatal("session identity or endpoint changed")
		}
		switch transport {
		case "vp8channel":
			if got.TransportOptions.(client.VP8Options).FPS != 60 {
				t.Fatal("VP8 URI option lost")
			}
		case "seichannel":
			if got.TransportOptions.(client.SEIOptions).FragmentSize != 900 {
				t.Fatal("SEI default lost")
			}
		case "videochannel":
			if got.TransportOptions.(client.VideoOptions).Codec != "tile" {
				t.Fatal("video option lost")
			}
		}
	}
}
func TestRejectsUnsupportedAndUnsafeConfigurations(t *testing.T) {
	changes := []func(*config){func(c *config) { c.Provider = "telemost" }, func(c *config) { c.Provider = "wbstream" }, func(c *config) { c.SOCKS = "0.0.0.0:1080" }, func(c *config) { c.DeviceID = "" }, func(c *config) { c.SOCKSPass = "" }, func(c *config) { c.Key = "short" }, func(c *config) {
		c.Transport = "videochannel"
		c.Options = map[string]json.RawMessage{"video-w": json.RawMessage(`1`), "video-codec": json.RawMessage(`"tile"`)}
	}}
	for _, change := range changes {
		c := fixture()
		change(&c)
		if _, err := makeClient(c); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	c := fixture()
	c.Provider = "wbstream"
	c.Token = "test-publish-token"
	if _, err := makeClient(c); err != nil {
		t.Fatal("moderator-token mode rejected")
	}
}

func TestVP8DefaultsMatchOriginalClient(t *testing.T) {
	c := fixture()
	c.Transport = "vp8channel"
	got, err := makeClient(c)
	if err != nil {
		t.Fatal(err)
	}
	if o := got.TransportOptions.(client.VP8Options); o.FPS != 60 || o.BatchSize != 64 {
		t.Fatalf("vp8 defaults %+v, olcrtc uses 60 fps and batches of 64", o)
	}
	if got.SOCKSUser != "user" || got.SOCKSPass != "pass" {
		t.Fatal("bridge credentials not passed to the listener")
	}
}

func TestGhostlaneCallsUseVP8(t *testing.T) {
	for _, provider := range []string{"vkcalls", "vkteams", "mtslink"} {
		c := fixture()
		c.Provider = provider
		if _, err := makeClient(c); err == nil {
			t.Fatalf("%s accepted a data channel", provider)
		}
		c.Transport = "vp8channel"
		got, err := makeClient(c)
		if err != nil || got.Provider != provider || got.RoomURL != c.Room {
			t.Fatalf("%s VP8 configuration: %v", provider, err)
		}
	}
}

func TestGuestDataChannelServices(t *testing.T) {
	for provider, room := range map[string]string{"ktalk": "https://acme.ktalk.ru/abcdefghijkl", "bitrix24": "https://acme.bitrix24.ru/video/abcd1234"} {
		c := fixture()
		c.Provider, c.Room = provider, room
		if _, err := makeClient(c); err != nil {
			t.Fatal(err)
		}
		c.Transport = "vp8channel"
		if _, err := makeClient(c); err == nil {
			t.Fatalf("%s accepted a VP8 channel", provider)
		}
	}
}

func TestServerKeyAndFailureNames(t *testing.T) {
	c := fixture()
	c.Options = map[string]json.RawMessage{"server-key": json.RawMessage(`"` + strings.Repeat("ab", 32) + `"`)}
	if got, err := makeClient(c); err != nil || got.ServerKey != strings.Repeat("ab", 32) {
		t.Fatal("the server key of the link is lost")
	}
	for err, want := range map[error]string{
		olc.ErrPeerSilent: "OLCRTC_FAILED: silent", olc.ErrNoPeer: "OLCRTC_FAILED: no-server", olc.ErrKeyMismatch: "FATAL_OLCRTC: key",
		ktalk.ErrGuestsRefused: "FATAL_OLCRTC: guests",
		fmt.Errorf("%w: %w", ktalk.ErrUnreachable, x509.UnknownAuthorityError{}): "OLCRTC_FAILED: certificate",
	} {
		if got := failure(fmt.Errorf("client: %w", err)); got != want {
			t.Fatalf("%v: %q", err, got)
		}
	}
}
