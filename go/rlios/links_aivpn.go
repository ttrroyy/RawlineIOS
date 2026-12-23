package rlios

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
)

// aivpnMasks are the masks aivpn accepts by name; "auto" leaves the choice to the server (Aivpn.kt).
var aivpnMasks = map[string]bool{"auto": true, "webrtc_zoom_v3": true, "quic_https_v2": true,
	"webrtc_yandex_telemost_v1": true, "webrtc_vk_teams_v1": true, "webrtc_sberjazz_v1": true,
	"telegram_calls_v1": true, "whatsapp_voip_v1": true, "vk_video_v1": true, "sber_salute_v1": true, "avito_api_v1": true}

// aivpnKey is an aivpn:// connection key: base64url (padding optional) of a JSON object with the server
// "s" (host:port), its X25519 key "k", and optionally the PSK "p", the VPN address "i", the ServerHello
// signing key "sk" and the mask operator key "mop".
type aivpnKey struct {
	Host      string
	Port      int
	ServerKey []byte
	PSK       []byte
	VPNIP     string
	Signing   []byte
	MaskOp    []byte
}

// aivpnRefusal and the reason the server gave: a line of the transport after which it is not tried again.
const (
	aivpnRefusal            = "FATAL_AIVPN:"
	aivpnCertificateRefused = 4
)

func aivpnRefusalMessage(reason string) string {
	switch strings.TrimSpace(reason) {
	case "1":
		return "Одноразовый ключ AIVPN уже использован. Получите новый ключ на сервере"
	case "2":
		return "Срок действия ключа AIVPN истёк. Продлите доступ на сервере"
	case "4":
		return "Сервер AIVPN не принял сертификат устройства"
	case "5":
		return "Доступ по этому ключу AIVPN отозван на сервере"
	}
	return "Сервер AIVPN отказал в доступе"
}

func decodeAivpnKey(link string) (aivpnKey, error) {
	body := strings.TrimSpace(link)
	if len(body) < 8 || !strings.EqualFold(body[:8], "aivpn://") {
		return aivpnKey{}, errors.New("an AIVPN key starts with aivpn://")
	}
	raw := strings.TrimRight(body[8:], "=")
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		if data, err = base64.RawStdEncoding.DecodeString(raw); err != nil {
			return aivpnKey{}, errors.New("bad AIVPN key")
		}
	}
	var in map[string]any
	if err := json.Unmarshal(data, &in); err != nil {
		return aivpnKey{}, errors.New("bad AIVPN key")
	}
	k := aivpnKey{VPNIP: str(in["i"])}
	// A key of a newer server carries its network, whose address goes before the old field.
	if network, ok := in["n"].(map[string]any); ok {
		k.VPNIP = str(network["client_ip"])
	}
	host, port, err := net.SplitHostPort(str(in["s"]))
	if err != nil {
		host, port = strings.Trim(str(in["s"]), "[]"), "443"
	}
	k.Host = host
	if k.Port, err = strconv.Atoi(port); err != nil || k.Port < 1 || k.Port > 65535 || host == "" {
		return aivpnKey{}, errors.New("AIVPN key: bad server address")
	}
	if k.ServerKey = key32(str(in["k"])); k.ServerKey == nil {
		return aivpnKey{}, errors.New("AIVPN key: bad server key")
	}
	if p := str(in["p"]); p != "" {
		if k.PSK = key32(p); k.PSK == nil {
			return aivpnKey{}, errors.New("AIVPN key: bad PSK")
		}
	}
	if sk := str(in["sk"]); sk != "" {
		k.Signing = key32(sk)
	}
	if mop := str(in["mop"]); mop != "" {
		k.MaskOp = key32(mop)
	}
	return k, nil
}

// key32: standard base64 of 32 bytes, or 64 hex digits (the iOS app's fallback).
func key32(s string) []byte {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b
	}
	return nil
}

// parseAivpn: an aivpn:// key, run by aivpn's own iOS core (aivpn-ios-core) in process.
func parseAivpn(link string) (Profile, error) {
	return aivpnProfile(map[string]any{"key": strings.TrimSpace(link)}, "")
}

// aivpnProfile from the desktop/Android JSON {"type":"aivpn","key","mask","polymorphic","adaptive_level","dns"}.
func aivpnProfile(in map[string]any, name string) (Profile, error) {
	key, err := decodeAivpnKey(str(in["key"]))
	if err != nil {
		return Profile{}, err
	}
	mask := firstNonEmpty(str(in["mask"]), "auto")
	if !aivpnMasks[mask] {
		return Profile{}, errors.New("AIVPN: unknown mask " + mask)
	}
	level, _ := in["adaptive_level"].(float64)
	if level < 0 || level > 3 {
		return Profile{}, errors.New("AIVPN: adaptive level is 0..3")
	}
	polymorphic, _ := in["polymorphic"].(bool)
	cfg := map[string]any{"key": strings.TrimSpace(str(in["key"])), "mask": mask, "polymorphic": polymorphic,
		"adaptive_level": int(level)}
	var dns []any
	for _, d := range strings.Split(str(in["dns"]), ",") {
		if ip := net.ParseIP(strings.TrimSpace(d)); ip != nil && ip.To4() != nil {
			dns = append(dns, ip.String())
		}
	}
	if len(dns) > 0 {
		cfg["dns"] = dns
	}
	return Profile{Name: firstNonEmpty(name, key.Host), Type: "aivpn", Carrier: cfg, Native: true}, nil
}
