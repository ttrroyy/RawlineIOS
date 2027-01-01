package rlios

import (
	"encoding/json"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// RawlineMobile's NativeSessionPolicy: what a transport's line says about its remote session.

var callErrorCode = regexp.MustCompile(`(?i)error_code\s*[:=]\s*["']?([0-9]+)`)

// unavailableCall: the VK call behind a hash is gone ("Call not found", codes 951, 954, 9xxx).
func unavailableCall(line string) bool {
	if strings.Contains(strings.ToLower(line), "call not found") {
		return true
	}
	if m := callErrorCode.FindStringSubmatch(line); m != nil {
		code, _ := strconv.Atoi(m[1])
		return code == 951 || code == 954 || (code >= 9000 && code <= 9999)
	}
	return false
}

// rotateHashes starts the hash list at attempt % len, so a restart after an unavailable call tries the next one.
func rotateHashes(cfg map[string]any, attempt int) {
	list, _ := cfg["hashes"].([]any)
	if attempt == 0 || len(list) < 2 {
		return
	}
	offset := attempt % len(list)
	cfg["hashes"] = append(append([]any{}, list[offset:]...), list[:offset]...)
}

const deviceBound = "Пароль уже привязан к другому устройству. Для этого устройства или клиента создайте на сервере отдельный доступ или сбросьте привязку"

func rejectionMessage(code string) string {
	switch code {
	case "wrong_password":
		return "Сервер отклонил пароль подключения. Проверьте пароль в профиле"
	case "expired":
		return "Срок действия пароля истёк. Продлите доступ на сервере"
	case "device_mismatch":
		return deviceBound
	case "deactivated":
		return "Доступ отключён на сервере"
	case "server_storage":
		return "Сервер не смог сохранить привязку устройства. Повторите позже или проверьте сервер"
	case "protocol":
		return "Клиент и сервер несовместимы по версии протокола. Обновите сервер или клиент"
	}
	return "Сервер отказал в доступе"
}

var rejectionCode = regexp.MustCompile(`(?:SERVER_REJECTED_V1\||DENIED:)([a-z_]+)`)

// olcRTCFailures are the fixed words the olcRTC helper ends with, as the user reads them.
var olcRTCFailures = map[string]string{
	"key":         "Ключ olcRTC не подходит к серверу. Возьмите у владельца сервера новую ссылку",
	"protocol":    "Версии olcRTC у клиента и сервера несовместимы. Обновите сервер olcRTC",
	"server-key":  "В комнате отвечает другой сервер olcRTC: его ключ не совпал с ключом из ссылки",
	"guests":      "Контур.Толк не пускает гостей в эту комнату. Разрешите вход без регистрации или возьмите другую комнату",
	"room":        "Контур.Толк не знает такой комнаты. Проверьте ссылку",
	"no-server":   "В комнате olcRTC нет сервера. Проверьте, что он запущен и вошёл в эту же комнату",
	"silent":      "Сервер olcRTC в комнате есть, но не отвечает. Перезапустите или обновите его",
	"certificate": "Сертификат сервиса olcRTC не прошёл проверку. Проверьте дату на устройстве и не подменяет ли сеть сертификаты",
	"unreachable": "Контур.Толк не отвечает из этой сети",
}

var olcRTCFailed = regexp.MustCompile(`^(FATAL_OLCRTC|OLCRTC_FAILED): ([a-z-]+)$`)

// exitReason is what a transport says when it stops for something the next attempt may pass.
func exitReason(line string) string {
	if m := olcRTCFailed.FindStringSubmatch(line); m != nil {
		return olcRTCFailures[m[2]]
	}
	return ""
}

func after(line, marker string) string {
	_, rest, _ := strings.Cut(line, marker)
	return strings.TrimSpace(rest)
}

// startupFailure is a line after which the transport will not connect by retrying (NativeSessionPolicy.startupFailure);
// the text is what the app shows. Empty for any other line.
func startupFailure(line string) string {
	boundElsewhere := strings.Contains(line, "привязан к другому устройству") || strings.Contains(line, "уже привязан")
	switch {
	case strings.HasPrefix(line, "Soar:"):
		return "Ошибка Soar: " + after(line, "Soar:")
	case (strings.Contains(line, "FATAL_AUTH:") && boundElsewhere) || strings.Contains(line, "Пароль CSQTT привязан к другому устройству"):
		return deviceBound
	case rejectionCode.MatchString(line):
		return rejectionMessage(rejectionCode.FindStringSubmatch(line)[1])
	case strings.Contains(line, "FATAL_AUTH:") && strings.Contains(strings.ToLower(line), "срок действия пароля истёк"):
		return rejectionMessage("expired")
	case strings.Contains(line, "[MRTT] FATAL_AUTH:"):
		return after(line, "[MRTT] FATAL_AUTH:")
	case strings.Contains(line, "[MRTT] FATAL_PROTOCOL:"):
		return after(line, "[MRTT] FATAL_PROTOCOL:")
	case strings.HasPrefix(line, aivpnRefusal):
		return aivpnRefusalMessage(after(line, aivpnRefusal))
	case strings.Contains(line, "FATAL_FREETURN:"):
		return "Ошибка FreeTurn: " + after(line, "FATAL_FREETURN:")
	case strings.HasPrefix(line, "FATAL_OLCRTC:"):
		return exitReason(line)
	case strings.Contains(line, "SSTP_AUTH_FAILED"):
		return "Сервер SSTP отклонил авторизацию: проверьте имя пользователя и пароль"
	case strings.Contains(line, "SSTP_TLS_FAILED"):
		return "Ошибка TLS SSTP: проверьте сертификат сервера и SNI"
	case strings.Contains(line, "FATAL_SSTP:"):
		return "Ошибка SSTP: " + after(line, "FATAL_SSTP:")
	case strings.Contains(line, "FATAL_AUTH:") || strings.Contains(line, "Сервер отказал в авторизации CSQTT"):
		return "Сервер отклонил авторизацию: проверьте пароль, срок доступа и привязку устройства"
	case strings.Contains(line, "FATAL_PROTOCOL:") || strings.Contains(line, "Клиент и сервер CSQTT несовместимы"):
		return rejectionMessage("protocol")
	}
	return ""
}

// SharesRemoteSession reports whether two profiles' native transports would use one remote session (same
// MRTT/CSQTT/qWDTT/WDTT Plus server account and device, one SSTP login, one OpenFlux carrier or board): a
// test of one in the app would take the session over from the tunnel running the other.
func SharesRemoteSession(firstJSON, secondJSON string) bool {
	var a, b Profile
	if json.Unmarshal([]byte(firstJSON), &a) != nil || json.Unmarshal([]byte(secondJSON), &b) != nil {
		return false
	}
	if a.Type != b.Type || a.Carrier == nil || b.Carrier == nil {
		return false
	}
	x, y := a.Carrier, b.Carrier
	same := func(keys ...string) bool {
		for _, k := range keys {
			if str(x[k]) == "" || str(x[k]) != str(y[k]) {
				return false
			}
		}
		return true
	}
	switch a.Type {
	case "mrtt":
		hx, _, _ := net.SplitHostPort(str(x["peer"]))
		hy, _, _ := net.SplitHostPort(str(y["peer"]))
		return hx != "" && strings.EqualFold(hx, hy) && same("password") && str(x["device_id"]) == str(y["device_id"])
	case "csqtt":
		return same("peer", "password")
	case "qwdtt", "wdttplus":
		return same("peer", "device_id")
	case "sstp":
		return same("server", "username") && str(x["server_port"]) == str(y["server_port"])
	case "openfluxkey":
		return meets(fluxDocuments(x), fluxDocuments(y))
	case "openflux":
		return meets(fluxCarriers(x), fluxCarriers(y))
	}
	return false
}

func meets(a, b []string) bool {
	return slices.ContainsFunc(a, func(s string) bool { return slices.Contains(b, s) })
}

// fluxDocuments is every document an OpenFlux Key profile works through.
func fluxDocuments(cfg map[string]any) []string {
	list, _ := cfg["doc_urls"].([]any)
	var out []string
	for _, d := range append([]any{cfg["doc_url"]}, list...) {
		if s := strings.TrimSpace(str(d)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// fluxCarriers is every carrier of an OpenFlux profile: its type with the address or document it uses.
func fluxCarriers(cfg map[string]any) []string {
	list, _ := cfg["transports"].([]any)
	var out []string
	for _, item := range list {
		t, _ := item.(map[string]any)
		kind := strings.ToLower(str(t["type"]))
		place := str(t["url"])
		if kind == "direct" {
			place = str(t["dial"])
		}
		if place = strings.TrimSpace(place); place != "" {
			out = append(out, kind+" "+place)
		}
	}
	return out
}
