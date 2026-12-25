package rlios

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func mrttEncrypt(plain string) string {
	key := sha256.Sum256([]byte("mrtt-chiper-key"))
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(plain))
	nonce := mac.Sum(nil)[:12]
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	return "mrtt://" + base64.RawURLEncoding.EncodeToString(append(nonce, gcm.Seal(nil, nonce, []byte(plain), nil)...))
}

func TestMrttLinks(t *testing.T) {
	RegisterCarrier("mrtt", func() Carrier { return fakeCarrier{} })
	pin := "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	sa := url.QueryEscape(`{"pin":"` + pin + `","server_selected":true}`)
	p, err := ParseLink(mrttEncrypt("connect?v=2&name=Srv&host=203.0.113.5&peer=46000&password=pw1&workers=30&sa=" + sa))
	if err != nil || !p.Supported || p.Name != "Srv" {
		t.Fatalf("v2 binding %v %+v", err, p)
	}
	b := p.Carrier["binding"].(map[string]any)
	if b["url"] != "https://203.0.113.5:56002/api/turn-binding" || b["grant"] != mrttBindingGrant("vk", "pw1") || p.Carrier["workers"] != 30 {
		t.Fatalf("binding %v", p.Carrier)
	}
	own, err := ParseLink(mrttEncrypt("connect?v=2&host=203.0.113.5&peer=46000&password=pw1"))
	if err != nil || !own.Supported || own.Account != "teams" {
		t.Fatalf("own account %v %+v", err, own)
	}
	if _, err := ParseLink(mrttEncrypt("connect?v=2&host=localhost&peer=1&password=x")); err == nil {
		t.Fatal("loopback host accepted")
	}
}

func TestWdttLegacyLinks(t *testing.T) {
	RegisterCarrier("qwdtt", func() Carrier { return fakeCarrier{} })
	defer func() { carrierAccess.Lock(); delete(carriers, "qwdtt"); carrierAccess.Unlock() }()
	p, err := ParseLink("wdtt://203.0.113.7:56000:0:0:secret:abcdef#Home")
	if err != nil || !p.Supported || p.Name != "Home" || p.Type != "qwdtt" || p.Carrier["peer"] != "203.0.113.7:56000" {
		t.Fatalf("legacy %v %+v", err, p)
	}
	b := base64.StdEncoding.EncodeToString([]byte(`{"ip":"203.0.113.8","dtls":56010,"pass":"pw","hash":"h1","name":"Panel"}`))
	if p, err := ParseLink("wdtt://" + b); err != nil || p.Name != "Panel" || p.Carrier["peer"] != "203.0.113.8:56010" {
		t.Fatalf("panel %v %+v", err, p)
	}
	RegisterCarrier("wdttplus", func() Carrier { return fakeCarrier{} })
	p, err = ParseLink("wdtt://connect?v=1&host=h.example&dtls=56000&wg=56001&local=9000&password=x&hashes=a,b&name=T&max_workers=27")
	if err != nil || !p.Supported || p.Name != "T" || p.Carrier["workers"] != 27 || len(p.Carrier["hashes"].([]any)) != 2 {
		t.Fatalf("tarvis %v %+v", err, p)
	}
	defer SetRelayImportDefaults("")
	SetRelayImportDefaults(`{"wdttplus":{"mode":"raw"}}`)
	if p, err = ParseLink("wdtt://203.0.113.7:56000:0:0:secret:abcdef"); err != nil || p.Type != "qwdtt" || p.Carrier["peer"] != "203.0.113.7:56003" {
		t.Fatalf("raw %v %+v", err, p)
	}
	SetRelayImportDefaults(`{"wdttplus":{"engine":"wdttplus"}}`)
	p, err = ParseLink("wdtt://203.0.113.7:56000:0:0:secret:abcdef#Home")
	if err != nil || p.Type != "wdttplus" || p.Name != "Home" || p.Carrier["wg_port"] != 56001 || p.Carrier["local_port"] != 9000 {
		t.Fatalf("engine %v %+v", err, p)
	}
}

func TestBindVKAccount(t *testing.T) {
	RegisterCarrier("mrtt", func() Carrier { return fakeCarrier{} })
	p, _ := ParseLink(mrttEncrypt("connect?v=2&host=203.0.113.5&peer=46000&password=pw1"))
	p.Account = "vk" // chosen for the server
	if _, err := BuildConfig(p, DefaultSettings()); err == nil {
		t.Fatal("built without a VK account")
	}
	s := DefaultSettings()
	s.VKAccount = &VKAccount{Token: "tok", DeviceID: "dev"}
	run, err := BuildConfig(p, s)
	if err != nil {
		t.Fatal(err)
	}
	acct := run.Carriers[0].Config["turn_account"].(map[string]any)
	if acct["token"] != "tok" || acct["provider"] != "vk" {
		t.Fatalf("turn_account %v", acct)
	}
}

func TestMAXAccountBinding(t *testing.T) {
	spec := CarrierSpec{Kind: "mrtt", Account: "max", Config: map[string]any{"binding": map[string]any{}}}
	if err := bindAccount(&spec, Settings{}); err == nil {
		t.Fatal("no MAX account accepted")
	}
	m := &MAXAccount{Token: strings.Repeat("t", 40), Group: "-123456", DeviceID: "dev-1", UserAgent: map[string]any{"deviceType": "WEB"},
		Renewal: map[string]any{"path": "/group/accounts/renewed-1", "key": "k"}}
	if err := bindAccount(&spec, Settings{MAXAccount: m}); err != nil {
		t.Fatal(err)
	}
	acct := spec.Config["turn_account"].(map[string]any)
	if spec.Config["binding"] != nil {
		t.Fatal("the server's binding beside an account")
	}
	if acct["provider"] != "max" || acct["group_id"] != "-123456" || acct["user_agent"].(map[string]any)["deviceType"] != "WEB" {
		t.Fatal(acct)
	}
	// Every transport that goes through TURN takes it from this service too.
	for _, kind := range []string{"qwdtt", "wdttplus", "csqtt", "freeturn"} {
		other := CarrierSpec{Kind: kind, Account: "max", Config: map[string]any{"hashes": []any{"x"}, "vk_auth": "teams", "vk_token": "t"}}
		if err := bindAccount(&other, Settings{MAXAccount: m}); err != nil {
			t.Fatal(kind, err)
		}
		acct, _ := other.Config["turn_account"].(map[string]any)
		// Without the place for a renewed session the account in the app goes stale.
		if renewal, _ := acct["renewal"].(map[string]any); acct["provider"] != "max" || renewal["path"] != m.Renewal["path"] {
			t.Fatal(kind, other.Config)
		}
		switch kind {
		case "qwdtt", "wdttplus":
			if len(other.Config["hashes"].([]any)) != 0 || other.Config["vk_auth"] != nil {
				t.Fatal(kind, other.Config)
			}
		case "csqtt":
			if other.Config["hash_source"] != "manual" || len(other.Config["hashes"].([]any)) != 1 {
				t.Fatal(kind, other.Config)
			}
		case "freeturn":
			if other.Config["teams"] != true || other.Config["vk_token"] != "" {
				t.Fatal(kind, other.Config)
			}
		}
	}
	if bindAccount(&CarrierSpec{Kind: "aivpn", Account: "max", Config: map[string]any{}}, Settings{MAXAccount: m}) == nil {
		t.Fatal("MAX for AIVPN accepted")
	}
}

func TestTeamsBinding(t *testing.T) {
	mrtt := CarrierSpec{Kind: "mrtt", Account: "teams", Config: map[string]any{"binding": map[string]any{}, "turn_account": map[string]any{}}}
	if err := bindAccount(&mrtt, Settings{}); err != nil || mrtt.Config["teams"] != true || mrtt.Config["binding"] != nil || mrtt.Config["turn_account"] != nil {
		t.Fatal(mrtt.Config, err)
	}
	q := CarrierSpec{Kind: "qwdtt", Account: "teams", Config: map[string]any{"hashes": []any{"x"}}}
	if err := bindAccount(&q, Settings{}); err != nil || q.Config["vk_auth"] != "teams" || len(q.Config["hashes"].([]any)) != 0 {
		t.Fatal(q.Config, err)
	}
	f := CarrierSpec{Kind: "freeturn", Account: "teams", Config: map[string]any{"vk_token": "t", "core": map[string]any{"vk": map[string]any{"links": []any{}}}}}
	if err := bindAccount(&f, Settings{}); err != nil || f.Config["vk_token"] != "" ||
		f.Config["core"].(map[string]any)["vk"].(map[string]any)["links"].([]any)[0] != "https://vk.com/call/join/vkteams" {
		t.Fatal(f.Config, err)
	}
	if bindAccount(&CarrierSpec{Kind: "aivpn", Account: "teams", Config: map[string]any{}}, Settings{}) == nil {
		t.Fatal("teams for aivpn accepted")
	}
}

func TestHashCheckLines(t *testing.T) {
	hashes := []string{"abcdefgh12", "zyxwvuts98"}
	if i, _, _, fin, ok := hashCheckLine("HASH_CHECK_START|2|zyxwvuts98\n", hashes); !ok || i != 1 || fin {
		t.Fatal("start")
	}
	if _, st, msg, fin, ok := hashCheckLine("HASH_CHECK|1|abcdefgh12|full|https://vk.com/call/x", hashes); !ok || st != "full" || !fin || strings.Contains(msg, "vk.com") {
		t.Fatal("result", msg)
	}
	if _, _, _, _, ok := hashCheckLine("HASH_CHECK|1|other|ok|", hashes); ok {
		t.Fatal("foreign hash accepted")
	}
	if validHashes([]string{"a/b"}) == nil || ProfileHashes(`{"type":"qwdtt","carrier":{"hashes":["abcdefgh12"]}}`) != "abcdefgh12" {
		t.Fatal("hashes")
	}
}

func TestCSQTTHashLines(t *testing.T) {
	hashes := []string{"aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"}
	slots, status, msg := csqttHashLine(`log HASH_CHECK:{"hash":"bbbbbbbbbbbbbbbb","status":"valid","message":"https://vk.com/call/x"}`, hashes)
	if len(slots) != 1 || slots[0] != 1 || status != "ok" || strings.Contains(msg, "vk.com") {
		t.Fatal(slots, status, msg)
	}
	if c := csqttClient(`{"type":"csqtt","carrier":{"protocol_variant":"compat"}}`); c != "csqtt-compat" {
		t.Fatal(c)
	}
	if ProfileHashes(`{"type":"csqtt","carrier":{"hashes":["aaaaaaaaaaaaaaaa"]}}`) != "aaaaaaaaaaaaaaaa" {
		t.Fatal("csqtt hashes")
	}
}

func TestWarpAmnezia(t *testing.T) {
	p, err := WarpProfile("amnezia", WarpIdentity{IPv4: "172.16.0.2/32", PrivateKey: "cHJpdg==", PeerPublicKey: "cHVi",
		Endpoint: "engage.cloudflareclient.com:2408", Reserved: "1,2,3", AmneziaPackets: []string{"<b 0x01>", "<b 0x02>"}})
	if err != nil || p.Type != "amneziawg" {
		t.Fatal(p, err)
	}
	awg := p.Outbound["amnezia_wg"].(map[string]any)
	if awg["jc"] != 4 || awg["h1"] != "1" || awg["i2"] != "<b 0x02>" || awg["i3"] != nil {
		t.Fatal(awg)
	}
	if _, err := WarpProfile("amnezia", WarpIdentity{IPv4: "a", PrivateKey: "k", PeerPublicKey: "p", Endpoint: "e"}); err == nil {
		t.Fatal("no packets accepted")
	}
}
