package rlios

// Servers the app installs over SSH, as RawlineMobile's deploy/ (DeployServer.kt, DeployProtocol.kt,
// DeployPorts, CsqttDeployPolicy.kt, FreeturnRpc, MrttBundle, WdttPlusSshInput.kt): the saved server is a flat
// map of strings, the same JSON the Android app keeps; the installers and their contracts are the originals'.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type deployServer map[string]string

var deployKinds = []string{"qwdtt", "csqtt", "mrtt", "wdttplus", "freeturn", "olcrtc"}

func randomUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// newDeployServer: DeployServer.create.
func newDeployServer(kind string) deployServer {
	s := deployServer{"id": randomUUID(), "kind": kind, "name": "", "user": "root", "auth": "password", "sshPort": "22",
		"peerPort": "56000", "localPort": "9000", "dns": "", "wgPort": "56001", "directPort": "56002", "rawPort": "56003",
		"adminPort": "56002", "webPort": "46002", "dns1": "1.1.1.1", "dns2": "1.0.0.1", "deviceId": randomUUID(),
		"adminToken": randomUUID() + randomUUID()}
	if kind == "csqtt" || kind == "mrtt" {
		s["peerPort"] = "46000"
	}
	if kind == "mrtt" {
		s["mrttRawPort"] = "46003"
	}
	if kind == "csqtt" {
		s["secretPath"] = randomUUID()
		s["password"] = csqttDeployPassword()
	}
	if kind == "freeturn" {
		for k, v := range map[string]string{"wgPort": "51820", "ftMethod": "docker", "ftBackend": "new", "ftMode": "udp", "ftObf": "rtpopus3"} {
			s[k] = v
		}
	}
	return s
}

func csqttDeployPassword() string {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

func (s deployServer) port(key string) (int, error) {
	value := s[key]
	if s["kind"] == "csqtt" && s["manualPorts"] != "true" {
		switch key {
		case "sshPort":
			value = "22"
		case "peerPort":
			if s["autoPorts"] != "true" {
				value = "46000"
			}
		case "webPort":
			if s["autoPorts"] != "true" {
				value = "46002"
			}
		}
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("порт %s: укажите число от 1 до 65535", key)
	}
	return n, nil
}

func (s deployServer) mustPort(key string) int {
	n, _ := s.port(key)
	return n
}

var (
	deployHostRe   = regexp.MustCompile(`^[A-Za-z0-9.:_-]+$`)
	deployUserRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	deployDomainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	deployJitsiRe  = regexp.MustCompile(`^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/[a-zA-Z0-9._/-]+$`)
	deployTeamsRe  = regexp.MustCompile(`^https://calls\.myteam\.mail\.ru/join/[a-zA-Z0-9_-]+$`)
	deployCodeRe   = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	deployUUIDRe   = regexp.MustCompile(`^[a-fA-F0-9-]{36}$`)
)

// teamsRoom: a VK Teams invite or its bare code, as olcRTC's provider takes them; "" for anything else.
func teamsRoom(value string) string {
	v := strings.TrimSpace(value)
	if deployCodeRe.MatchString(v) {
		v = "https://calls.myteam.mail.ru/join/" + v
	}
	if deployTeamsRe.MatchString(v) {
		return v
	}
	return ""
}

func deployIPLiteral(v string) bool {
	ip := net.ParseIP(v)
	return ip != nil && (strings.Contains(v, ":") || strings.Count(v, ".") == 3)
}

// externalAddress: FreeTurn install.sh's --connect, host:port with an IPv6 host in brackets.
func externalAddress(v string) bool {
	host, port, err := net.SplitHostPort(v)
	n, _ := strconv.Atoi(port)
	if err != nil || host == "" || n < 1 || n > 65535 {
		return false
	}
	if strings.Contains(host, ":") {
		return strings.HasPrefix(v, "[") && deployIPLiteral(host)
	}
	return !strings.ContainsAny(host, "[]")
}

// validate: DeployServer.validate.
func (s deployServer) validate(install bool) error {
	kind := s["kind"]
	known := false
	for _, k := range deployKinds {
		known = known || k == kind
	}
	if !known {
		return fmt.Errorf("неизвестный протокол %q", kind)
	}
	if !deployHostRe.MatchString(s["host"]) {
		return errors.New("Укажите IP или домен без схемы и порта")
	}
	if !deployUserRe.MatchString(s["user"]) {
		return errors.New("Укажите логин SSH")
	}
	auth := func() error {
		if s["auth"] == "key" {
			if strings.TrimSpace(s["key"]) == "" {
				return errors.New("Загрузите SSH-ключ")
			}
		} else if s["sshPassword"] == "" {
			return errors.New("Введите пароль SSH")
		}
		return nil
	}
	if kind == "olcrtc" {
		if _, err := s.port("sshPort"); err != nil {
			return err
		}
		if err := auth(); err != nil {
			return err
		}
		if !deployUUIDRe.MatchString(s["id"]) {
			return errors.New("некорректный идентификатор сервера")
		}
		room := strings.TrimSpace(s["olcRoom"])
		if s["olcService"] == "vkteams" {
			if install && room != "" && teamsRoom(room) == "" {
				return errors.New("Укажите приглашение VK Teams (https://calls.myteam.mail.ru/join/код или сам код) или оставьте поле пустым")
			}
		} else if install && !deployJitsiRe.MatchString(room) {
			return errors.New("Укажите адрес комнаты Jitsi вида https://сервер/комната")
		}
		return nil
	}
	if kind == "mrtt" && strings.Contains(s["host"], ":") {
		return errors.New("Укажите IP или домен без порта")
	}
	keys := []string{"sshPort", "peerPort"}
	switch kind {
	case "qwdtt":
		keys = append(keys, "wgPort", "rawPort", "adminPort", "directPort")
	case "wdttplus":
		keys = append(keys, "wgPort", "localPort")
	case "freeturn":
		keys = append(keys, "wgPort")
	case "mrtt":
		keys = append(keys, "adminPort")
	default:
		keys = append(keys, "webPort")
	}
	for _, k := range keys {
		if _, err := s.port(k); err != nil {
			return err
		}
	}
	if err := auth(); err != nil {
		return err
	}
	if kind == "csqtt" {
		peer, web, sshPort := s.mustPort("peerPort"), s.mustPort("webPort"), s.mustPort("sshPort")
		switch {
		case peer == sshPort:
			return errors.New("Порт туннеля совпадает с портом SSH")
		case peer == 80:
			return errors.New("Порт туннеля не может быть 80: его не принимает установщик CSQTT")
		case web == sshPort:
			return errors.New("Порт панели совпадает с портом SSH")
		case peer == web:
			return errors.New("Порт туннеля совпадает с портом панели")
		}
	}
	if kind == "freeturn" && s["ftBackend"] != "external" && s.mustPort("peerPort") == s.mustPort("wgPort") {
		return errors.New("Порт WireGuard должен отличаться от порта FreeTurn")
	}
	if kind == "mrtt" {
		if s["manualPorts"] == "true" && s["mrttRawPort"] != "" {
			raw, err := s.port("mrttRawPort")
			if err != nil {
				return err
			}
			if raw == s.mustPort("peerPort") {
				return errors.New("UDP-порты RAW и MRTT должны различаться")
			}
		}
		p, a, h := s.mustPort("peerPort"), s.mustPort("adminPort"), s.mustPort("sshPort")
		if p == a || p == h || a == h {
			return errors.New("Порты MRTT, API и SSH должны различаться")
		}
		if d := s["mdttDomain"]; d != "" && (len(d) > 120 || !deployDomainRe.MatchString(d)) {
			return errors.New("Некорректный домен MDTT")
		}
	}
	if !install {
		return nil
	}
	switch kind {
	case "mrtt":
		if len(s["adminToken"]) < 32 {
			return errors.New("Нет токена API: создайте сервер заново")
		}
		return nil
	case "freeturn":
		if s["ftBackend"] == "external" && !externalAddress(s["ftConnect"]) {
			return errors.New("Укажите адрес VPN на сервере: хост:порт (порт 1–65535, IPv6 в квадратных скобках)")
		}
		return nil
	}
	if s["password"] == "" || strings.Contains(s["password"], "|") {
		return errors.New("Задайте пароль туннеля")
	}
	for _, k := range []string{"password", "webUser", "webPassword", "botToken"} {
		if strings.ContainsAny(s[k], "\r\n\x00") {
			return errors.New("поля не должны содержать переносы строк")
		}
	}
	switch kind {
	case "wdttplus":
		if n := len([]rune(s["password"])); n < 8 || n > 256 {
			return errors.New("Главный пароль: от 8 до 256 символов")
		}
		if dns := s["dns"]; dns != "" {
			list := strings.Split(dns, ",")
			if len(list) > 4 {
				return errors.New("DNS: не больше четырёх адресов")
			}
			for _, a := range list {
				if !deployIPLiteral(a) {
					return fmt.Errorf("DNS: некорректный адрес «%s»", a)
				}
			}
		}
	case "csqtt":
		if !regexp.MustCompile(`^[A-Za-z0-9]{16}$`).MatchString(s["password"]) {
			return errors.New("Пароль туннеля: ровно 16 латинских букв и цифр")
		}
		alnum := regexp.MustCompile(`^[A-Za-z0-9]+$`)
		if !alnum.MatchString(s["webUser"]) || !alnum.MatchString(s["webPassword"]) {
			return errors.New("Логин и пароль панели: латиница и цифры")
		}
		if !regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`).MatchString(s["secretPath"]) {
			return errors.New("Создайте секретный путь панели")
		}
	default:
		for _, r := range s["adminId"] {
			if r < '0' || r > '9' {
				return errors.New("ID администратора: только цифры")
			}
		}
		for _, k := range []string{"dns1", "dns2"} {
			if ip := net.ParseIP(s[k]); ip == nil || ip.To4() == nil || strings.Contains(s[k], ":") {
				return errors.New("DNS должен быть IPv4-адресом")
			}
		}
	}
	return nil
}

// Automatic ports (DeployPorts): the installers' defaults, moved up in steps of 10 until no other service saved
// for the same host holds one of them.
var deployPortKeys = []string{"peerPort", "wgPort", "rawPort", "directPort", "adminPort", "webPort", "localPort"}

func deployDefaultPorts(kind string) map[string]int {
	peer, wg := 56000, 56001
	if kind == "csqtt" || kind == "mrtt" {
		peer = 46000
	}
	if kind == "freeturn" {
		wg = 51820
	}
	return map[string]int{"peerPort": peer, "wgPort": wg, "rawPort": 56003, "directPort": 56002, "adminPort": 56002,
		"webPort": 46002, "localPort": 9000}
}

func (s deployServer) heldPorts() map[int]bool {
	var used []string
	switch s["kind"] {
	case "qwdtt":
		used = []string{"peerPort", "wgPort", "rawPort", "adminPort", "directPort"}
	case "wdttplus":
		used = []string{"peerPort", "wgPort", "localPort"}
	case "mrtt":
		used = []string{"peerPort", "adminPort"}
		if s["manualPorts"] == "true" {
			used = append(used, "mrttRawPort")
		}
	case "olcrtc":
	case "freeturn":
		used = []string{"peerPort", "wgPort"}
	default:
		used = []string{"peerPort", "webPort"}
	}
	out := map[int]bool{}
	for _, k := range used {
		if n, err := s.port(k); err == nil {
			out[n] = true
		}
	}
	return out
}

func chooseAutoPorts(s deployServer, saved []deployServer) {
	host := strings.ToLower(strings.TrimSpace(s["host"]))
	taken := map[int]bool{}
	for _, o := range saved {
		if o["id"] != s["id"] && strings.ToLower(strings.TrimSpace(o["host"])) == host {
			for p := range o.heldPorts() {
				taken[p] = true
			}
		}
	}
	s["autoPorts"] = "true"
	if s["installed"] == "true" {
		current := s.heldPorts()
		free := len(current) > 0
		for p := range current {
			free = free && !taken[p]
		}
		if free {
			return
		}
	}
	base := deployDefaultPorts(s["kind"])
	set := func(step int) {
		for _, k := range deployPortKeys {
			s[k] = strconv.Itoa(base[k] + step*10)
		}
	}
	for step := 0; step < 100; step++ {
		set(step)
		ok := true
		for p := range s.heldPorts() {
			ok = ok && !taken[p] && p <= 65535
		}
		if ok {
			return
		}
	}
	set(0)
}

// shellQuote: DeployProtocol.quote.
func shellQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", `'"'"'`) + "'" }

func deployProgress(kind, line string) (int, string, bool) {
	prefix := map[string]string{"qwdtt": "WDTT_PROGRESS", "wdttplus": "WDTT_PROGRESS", "csqtt": "CSQTT_PROGRESS", "mrtt": "MRTT_PROGRESS"}[kind]
	parts := strings.SplitN(strings.TrimSpace(line), "|", 3)
	if prefix == "" || len(parts) != 3 || parts[0] != prefix {
		return 0, "", false
	}
	v, err := strconv.ParseFloat(parts[1], 64)
	if err != nil || v < 0 || v > 1 {
		return 0, "", false
	}
	p := int(v * 100)
	if p > 99 {
		p = 99
	}
	return p, parts[2], true
}

var (
	qwdttPinRe   = regexp.MustCompile(`WDTT_ADMIN_PIN\|(sha256/[A-Za-z0-9+/=]+)`)
	mrttPinRe    = regexp.MustCompile(`(?m)^MRTT_ADMIN_PIN\|(sha256/[A-Za-z0-9+/=]{44})\s*$`)
	mrttKeyRe    = regexp.MustCompile(`(?m)^MRTT_DNS_KEY\|([0-9a-f]{32})\s*$`)
	mrttDNSErrRe = regexp.MustCompile(`(?m)^MRTT_DNS_ERROR\|(.*)$`)
	foreignRe    = regexp.MustCompile(`(?m)^QWDTT_FOREIGN=([01])\s*$`)
)

func hasLine(output, want string) bool {
	for _, l := range strings.Split(output, "\n") {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}

func deploySuccessful(kind string, exit int, output string) bool {
	if exit != 0 {
		return false
	}
	switch kind {
	case "qwdtt":
		return strings.Contains(output, "WDTT_DEPLOY_OK") && qwdttPinRe.MatchString(output)
	case "csqtt":
		return hasLine(output, "CSQTT_DEPLOY_OK")
	case "mrtt":
		return hasLine(output, "MRTT_DEPLOY_OK")
	}
	return false
}

// qwdttForeignProbe: WDTT Plus's markers on the paths qWDTT's deploy.sh cleans.
func qwdttForeignProbe() string {
	return "p=''\nunit=\"$p/etc/systemd/system/wdtt.service\"\nif [ -e \"$p/var/lib/wdtt-server-installer/ownership\" ] || [ -L \"$p/var/lib/wdtt-server-installer/ownership\" ] ||\n   [ -e \"$p/var/lib/wdtt-server-installer/transaction\" ] || [ -L \"$p/var/lib/wdtt-server-installer/transaction\" ] ||\n   [ -e \"$p/etc/wdtt/.android-deploy-preserved\" ] || [ -L \"$p/etc/wdtt/.android-deploy-preserved\" ] ||\n   { [ -f \"$unit\" ] && grep -Eq '^# (Managed by WDTT Plus|WDTT deploy compatibility:)' \"$unit\"; }; then\n  printf 'QWDTT_FOREIGN=1\\n'\nelse\n  printf 'QWDTT_FOREIGN=0\\n'\nfi"
}

const qwdttForeignRefusal = "На сервере установлен WDTT Plus или хранятся его ключи: установщик qWDTT использует те же файлы и удалил бы их. " +
	"Выберите другой VPS или сначала удалите WDTT Plus из Rawline, сохранив резервную копию"

// qwdttGuardedInstall: the old unit, binary and /etc/wdtt are copied first and put back unless WDTT_DEPLOY_OK appears.
func qwdttGuardedInstall(installer string) string {
	return "set -u\np=''\nunit=\"$p/etc/systemd/system/wdtt.service\"; bin=\"$p/usr/local/bin/wdtt-server\"; conf=\"$p/etc/wdtt\"\nkeep=\"$p/var/backups/rawline-qwdtt\"; log=\"$keep.log\"\nhad=0\nif [ -f \"$unit\" ] && [ ! -L \"$unit\" ] && [ -f \"$bin\" ] && [ ! -L \"$bin\" ]; then\n  rm -rf \"$keep\" && mkdir -p \"$keep\" && chmod 700 \"$keep\" &&\n    cp -p \"$unit\" \"$keep/wdtt.service\" && cp -p \"$bin\" \"$keep/wdtt-server\" &&\n    { [ ! -d \"$conf\" ] || cp -a \"$conf\" \"$keep/wdtt\"; } || { echo 'WDTT_BACKUP_FAILED=1'; exit 70; }\n  had=1\nfi\n" +
		installer + " 2>&1 | tee \"$log\"\nrc=${PIPESTATUS[0]}\nif [ \"$rc\" = 0 ] && grep -q WDTT_DEPLOY_OK \"$log\"; then\n  rm -rf \"$keep\" \"$log\"\n  exit 0\nfi\nrm -f \"$log\"\nif [ \"$had\" = 1 ]; then\n  systemctl stop wdtt >/dev/null 2>&1 || true\n  rm -rf \"$conf\" && { [ ! -d \"$keep/wdtt\" ] || cp -a \"$keep/wdtt\" \"$conf\"; } &&\n    mkdir -p \"$(dirname \"$bin\")\" && cp -p \"$keep/wdtt-server\" \"$bin\" && cp -p \"$keep/wdtt.service\" \"$unit\" &&\n    systemctl daemon-reload && systemctl enable --now wdtt >/dev/null 2>&1 &&\n    { rm -rf \"$keep\"; echo 'WDTT_RESTORED=1'; } || echo 'WDTT_RESTORED=0'\nfi\nexit 1"
}

func qwdttInstallFailure(exit int, output string) string {
	switch {
	case strings.Contains(output, "WDTT_BACKUP_FAILED=1"):
		return "Не удалось сохранить копию работающего сервера qWDTT. Установка не начиналась, сервис не изменён"
	case strings.Contains(output, "WDTT_RESTORED=1"):
		return fmt.Sprintf("Установка новой версии qWDTT не удалась (код %d); прежний сервер восстановлен и запущен", exit)
	case strings.Contains(output, "WDTT_RESTORED=0"):
		return fmt.Sprintf("Установка qWDTT не удалась (код %d), и прежний сервер не запустился. Копия осталась в /var/backups/rawline-qwdtt", exit)
	}
	return fmt.Sprintf("Установщик завершился с кодом %d", exit)
}

// safeQwdttServer: a qWDTT server built for wdtt0 and /etc/wdtt, not the old wg0 one.
// clip cuts text to at most n bytes without splitting a letter: gomobile hands Swift nothing at all for a
// string that is not valid UTF-8, and the error would vanish.
func clip(text string, n int) string {
	if len(text) > n {
		text = text[:n]
	}
	return strings.ToValidUTF8(text, "")
}

func safeQwdttServer(b []byte) bool {
	s := string(b)
	return !strings.Contains(s, "/etc/wireguard") && (!strings.Contains(s, "wg0") || strings.Contains(s, "wdtt0"))
}

func csqttEnvValue(value string, docker bool) string {
	clean := strings.NewReplacer("\n", " ", "\r", " ").Replace(value)
	if docker {
		return clean
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(clean) + `"`
}

func csqttDeployFailure(exit int, output string) string {
	detail := ""
	for _, l := range strings.Split(output, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "CSQTT_DEPLOY_ERROR|") {
			if p := strings.SplitN(l, "|", 3); len(p) == 3 {
				detail = p[2]
				detail = clip(detail, 360)
			}
		}
	}
	var msg string
	switch {
	case hasLine(output, "CSQTT_DEPLOY_ROLLBACK_FAILED") || exit == 31:
		msg = "Установка не завершена, автоматический откат не удался. Проверьте сервер по SSH"
	case hasLine(output, "CSQTT_DEPLOY_ROLLED_BACK") || exit == 30:
		msg = "Установка не завершена; прежняя установка восстановлена"
	case exit == 20:
		msg = "Новый сервер не прошёл предзапусковую проверку; работающая установка не останавливалась"
	case exit == 2:
		msg = "Установщик отклонил параметры развёртывания"
	default:
		msg = fmt.Sprintf("Установщик CSQTT завершился с кодом %d", exit)
	}
	if detail == "" {
		return msg
	}
	return msg + ": " + detail
}

// Root commands (WdttPlusSshInput.kt): sudo's password and the script travel on stdin, framed.
const (
	stdinFrameStart = "__WDTT_ADMIN_STDIN_V1__"
	stdinFrameEnd   = "__WDTT_ADMIN_STDIN_END_V1__"
)

func framedStdinCommand(command, shell string) string {
	invalid := "echo 'error: invalid WDTT admin stdin frame' >&2; exit 97"
	start, end := shellQuote(stdinFrameStart), shellQuote(stdinFrameEnd)
	return "IFS= read -r wdtt_frame_first || { " + invalid + "; }; " +
		"IFS= read -r wdtt_frame_second || { " + invalid + "; }; " +
		"if [ \"$wdtt_frame_first\" = " + start + " ] && [ \"$wdtt_frame_second\" = " + end + " ]; then :; " +
		"elif [ \"$wdtt_frame_second\" = " + start + " ]; then " +
		"IFS= read -r wdtt_frame_third || { " + invalid + "; }; " +
		"[ \"$wdtt_frame_third\" = " + end + " ] || { " + invalid + "; }; " +
		"else " + invalid + "; fi; exec " + shell + " -c " + shellQuote(command)
}

func rootStdinPlan(command, sudoPassword, payload, shell string) (string, string, error) {
	if strings.ContainsAny(sudoPassword, "\r\n\x00") {
		return "", "", errors.New("Пароль sudo не должен содержать перенос строки")
	}
	forward := shellQuote(framedStdinCommand(command, shell))
	root := "if [ \"$(id -u)\" = 0 ]; then exec " + shell + " -c " + forward + "; " +
		"elif command -v sudo >/dev/null 2>&1; then exec sudo -S -p '' " + shell + " -c " + forward + "; " +
		"else echo 'error: root privileges required and sudo not found'; exit 1; fi"
	return root, sudoPassword + "\n" + stdinFrameStart + "\n" + stdinFrameEnd + "\n" + payload, nil
}

// rootCommand: the Android engine's root(): bash as root, through sudo when the SSH user is not root.
func rootCommand(command string) string {
	return "if [ \"$(id -u)\" = 0 ]; then bash -c " + shellQuote(command) + "; else sudo -S -p '' bash -c " + shellQuote(command) + "; fi"
}

// FreeTurn's own install.sh, pinned to the release of the client this app carries.
const (
	freeturnVersion   = "v5.1.0"
	freeturnInstaller = "https://github.com/hackdiaz-dev/free-turn-proxy/releases/download/" + freeturnVersion + "/install.sh"
	freeturnSHA256    = "970c2a6dda802bc2ba58be8ad94e66e2d602fb0248c4c00003eba7b77eefe14b"
	freeturnScript    = "/opt/free-turn-proxy/install-rawline.sh"
)

func freeturnApplyArguments(s deployServer) []string {
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	args := []string{"--method=" + or(s["ftMethod"], "docker"), "--backend=" + or(s["ftBackend"], "new"), "--host=" + s["host"],
		"--listen-port=" + strconv.Itoa(s.mustPort("peerPort"))}
	if s["ftBackend"] == "external" {
		args = append(args, "--connect="+s["ftConnect"], "--mode="+or(s["ftMode"], "udp"))
	} else {
		args = append(args, "--wg-port="+strconv.Itoa(s.mustPort("wgPort")))
	}
	return append(args, "--obf-profile="+or(s["ftObf"], "rtpopus3"), "--version="+freeturnVersion)
}

// freeturnData: the data object of install.sh's last JSON answer; a refusal becomes its own message.
func freeturnData(output string) (map[string]any, error) {
	var answer string
	for _, l := range strings.Split(output, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, `{"proto"`) {
			answer = l
		}
	}
	if answer == "" {
		return nil, errors.New("Установщик FreeTurn не вернул ответ")
	}
	var j struct {
		Result string         `json:"result"`
		Msg    string         `json:"msg"`
		Code   string         `json:"code"`
		Data   map[string]any `json:"data"`
	}
	if json.Unmarshal([]byte(answer), &j) != nil {
		return nil, errors.New("Не удалось прочитать ответ установщика FreeTurn")
	}
	if j.Result != "ok" {
		return nil, errors.New(firstNonEmpty(j.Msg, j.Code, "FreeTurn отказал"))
	}
	if j.Data == nil {
		j.Data = map[string]any{}
	}
	return j.Data, nil
}

// MRTT 2.6's server release (MrttBundle).
const (
	mrttBundleURL    = "https://github.com/ttrroyy/MRTT/releases/download/v2.6/mrtt_server-v2.6.tar.gz"
	mrttBundleSHA256 = "2dce5185a56729802e9f3c5051f8b8ed253921e79655ee97f28245e6a0d23599"
	mrttBundleDir    = "mrtt-server-v2.6/"
)

func deployArch(machine string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(machine)) {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	case "armv7l", "armv7", "armhf":
		return "armv7", nil
	}
	return "", fmt.Errorf("Архитектура VPS %s пока не поддерживается. Поддерживаются: x86_64, aarch64, armv7l", strings.TrimSpace(machine))
}

func mrttFailure(output string) string {
	reason := ""
	for _, l := range strings.Split(output, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "MRTT_DEPLOY_ERROR|") {
			if r := strings.TrimSpace(l[len("MRTT_DEPLOY_ERROR|"):]); r != "" {
				reason = r
			}
		}
	}
	if reason == "" {
		for _, l := range strings.Split(output, "\n") {
			if i := strings.Index(l, "[✗]"); i >= 0 {
				if r := strings.TrimSpace(l[i+len("[✗]"):]); r != "" {
					reason = r
				}
			}
		}
	}
	if reason == "" {
		reason = "Установщик не подтвердил запуск MRTT"
	}
	reason = clip(reason, 360)
	if hasLine(output, "MRTT_DEPLOY_CLEANUP_FAILED") {
		reason += ". Частичную установку убрать не удалось: проверьте службы mrtt и mdtt на VPS"
	}
	return reason
}

// mrttEnvironment: what MRTT's app passes to deploy.sh.
func mrttEnvironment(s deployServer, dir string) string {
	var dns []string
	for _, k := range []string{"dns1", "dns2"} {
		if s[k] != "" {
			dns = append(dns, s[k])
		}
	}
	d := strings.Join(dns, ",")
	if d == "" {
		d = "1.1.1.1,1.0.0.1"
	}
	docker := "0"
	if s["docker"] == "true" {
		docker = "1"
	}
	env := "env MRTT_UPLOAD_DIR=" + shellQuote(dir) + " MRTT_DNS_SERVERS=" + shellQuote(d) + " MRTT_DTLS_PORT=" + strconv.Itoa(s.mustPort("peerPort"))
	if s["manualPorts"] == "true" && s["mrttRawPort"] != "" {
		env += " MRTT_RAW_PORT=" + strconv.Itoa(s.mustPort("mrttRawPort"))
	}
	return env + " MRTT_ADMIN_PORT=" + strconv.Itoa(s.mustPort("adminPort")) + " MRTT_DOCKER=" + docker +
		" MRTT_SSH_PORT=" + strconv.Itoa(s.mustPort("sshPort")) + " MRTT_DNS_TUNNEL_DOMAIN=" + shellQuote(s["mdttDomain"])
}

// encryptCsqtt: CSQTT 2.5.0's link payload, AES-256-GCM with the nonce from HMAC-SHA256 of the text.
func encryptCsqtt(plain string) string {
	key := sha256.Sum256([]byte(csqttShareKey))
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(plain))
	nonce := mac.Sum(nil)[:12]
	block, _ := aes.NewCipher(key[:])
	gcm, _ := cipher.NewGCM(block)
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(append([]byte{}, nonce...), nonce, []byte(plain), nil))
}

func csqttQueryEscape(v string) string { return strings.ReplaceAll(url.QueryEscape(v), "+", "%20") }

// deployLink: DeployConfig.link, the qWDTT admin link and the CSQTT panel's encrypted v2 link.
func deployLink(s deployServer) string {
	host := s["host"]
	if s["kind"] == "csqtt" {
		q := "connect?v=2&host=" + csqttQueryEscape(host) + "&peer=" + strconv.Itoa(s.mustPort("peerPort")) +
			"&password=" + csqttQueryEscape(s["password"]) + "&csqtt_version=2.5.0" // what the installer sets up (v2.5.0-legacy)
		if s["name"] != "" {
			q += "&name=" + csqttQueryEscape(s["name"])
		}
		return "csqtt://" + encryptCsqtt(q)
	}
	v := url.Values{}
	name := s["name"]
	if strings.TrimSpace(name) == "" {
		name = "qWDTT " + strings.Trim(host, "[]") // not the password, as the original does: the list shows the name
	}
	link := "qwdtt://config?name=" + url.QueryEscape(name) +
		"&peer=" + url.QueryEscape(net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(s.mustPort("peerPort")))) +
		"&hashes=&workers=18&port=9000" +
		"&raw=" + strconv.Itoa(s.mustPort("rawPort")) + "&direct=" + strconv.Itoa(s.mustPort("directPort"))
	if s["diagKey"] != "" {
		v.Set("dk", s["diagKey"])
	}
	v.Set("pass", s["password"])
	if s["deviceId"] != "" {
		v.Set("device_id", s["deviceId"])
		v.Set(ownDeviceMark, "1")
	}
	return link + "&" + v.Encode()
}
