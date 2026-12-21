package rlios

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The WDTT Plus server's admin interface (RawlineMobile's WdttPlusAdmin, as its own app's ServerAdminClient drives
// it): over SSH as root, `wdtt-server admin --request-stdin` reads {"main_password", "args"} and answers with one
// JSON line. Only the host key trusted at deploy is accepted.

func wdttPlusFriendly(raw string) string {
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "no_passwords_json"):
		return "На сервере не найдена база WDTT Plus. Сначала выполните деплой."
	case strings.Contains(lower, "admin_socket_unavailable"):
		return "Сервер не поддерживает управление без перезапуска. Обновите сервер."
	case strings.Contains(lower, "main_password") || strings.Contains(lower, "unauthorized"):
		return "Главный пароль не подходит к серверу."
	}
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	return clip(last, 300)
}

// wdttPlusAnswer finds the admin's JSON answer: the last line that is one JSON object.
func wdttPlusAnswer(out string) (map[string]any, error) {
	lines := strings.Split(out, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "{") || !strings.HasSuffix(line, "}") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if ok, _ := m["ok"].(bool); !ok {
			msg, _ := m["message"].(string)
			return nil, errors.New(wdttPlusFriendly(firstNonEmpty(msg, line)))
		}
		return m, nil
	}
	if strings.TrimSpace(out) == "" {
		out = "сервер не вернул ответ"
	}
	return nil, errors.New(wdttPlusFriendly(out))
}

func wdttPlusCall(serverJSON string, timeout time.Duration, args ...string) (map[string]any, error) {
	s, err := parseDeployServer(serverJSON)
	if err != nil {
		return nil, err
	}
	if s["kind"] != "wdttplus" || s["installed"] != "true" || s["hostKey"] == "" || s["password"] == "" {
		return nil, errors.New("сервер WDTT Plus не установлен из приложения")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+30*time.Second)
	defer cancel()
	r := &deployRun{ctx: ctx, cancel: cancel, l: silentListener{}, s: s, trust: make(chan bool), answer: make(chan int)}
	if err := r.connect(); err != nil {
		return nil, err
	}
	defer r.client.Close()
	request, _ := json.Marshal(map[string]any{"main_password": s["password"], "args": args})
	root, input, err := rootStdinPlan("/usr/local/bin/wdtt-server admin --config-dir /etc/wdtt --request-stdin",
		r.sudoPassword(), string(request)+"\n", "sh")
	if err != nil {
		return nil, err
	}
	_, out, err := r.exec(root, timeout, true, strings.NewReader(input))
	if err != nil {
		// The server's own output may carry the passwords sent to it: masked as deploy errors are.
		return nil, errors.New(r.redact(err.Error()))
	}
	answer, err := wdttPlusAnswer(out)
	if err != nil {
		return nil, errors.New(r.redact(err.Error()))
	}
	return answer, nil
}

func wdttPlusJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// WdttPlusAdminList returns {"server": {...}, "passwords": [...]} with each access's wdtt://connect link added.
func WdttPlusAdminList(serverJSON string) (string, error) {
	out, err := wdttPlusCall(serverJSON, 45*time.Second, "list")
	if err != nil {
		return "", err
	}
	s, _ := parseDeployServer(serverJSON)
	srv, _ := out["server"].(map[string]any)
	if srv == nil {
		srv = map[string]any{}
	}
	list, _ := out["passwords"].([]any)
	for _, item := range list {
		if a, ok := item.(map[string]any); ok {
			if link := wdttPlusAccessLink(s, srv, a); link != "" {
				a["link"] = link
			}
		}
	}
	return wdttPlusJSON(map[string]any{"server": srv, "passwords": list}), nil
}

// wdttPlusAccessLink is an access's wdtt://connect?v=1 link (WdttPlusAdmin.link).
func wdttPlusAccessLink(s deployServer, srv, a map[string]any) string {
	ports := strings.Split(firstNonEmpty(str(a["ports"]), str(srv["default_ports"]), "56000,56001,9000"), ",")
	if len(ports) != 3 {
		return ""
	}
	var p [3]int
	for i, v := range ports {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 1 || n > 65535 {
			return ""
		}
		p[i] = n
	}
	host := firstNonEmpty(str(srv["effective_public_ip"]), str(srv["public_ip"]), s["host"])
	var hashes []string
	for _, h := range strings.FieldsFunc(str(a["vk_hash"]), func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		if h = strings.TrimSpace(h); h != "" {
			hashes = append(hashes, h)
		}
	}
	q := url.Values{}
	q.Set("v", "1")
	q.Set("host", host)
	q.Set("dtls", strconv.Itoa(p[0]))
	q.Set("wg", strconv.Itoa(p[1]))
	q.Set("local", strconv.Itoa(p[2]))
	q.Set("password", str(a["password"]))
	q.Set("hashes", strings.Join(hashes, ","))
	if name := firstNonEmpty(str(a["label"]), str(a["password"])); name != "" {
		q.Set("name", name)
	}
	return "wdtt://connect?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}

func clampDays(days int) string { return strconv.Itoa(min(max(days, 0), 365)) }

// WdttPlusAdminCreate creates an access; password may be empty (the server makes one).
func WdttPlusAdminCreate(serverJSON, label, hashes string, days int, password string) (string, error) {
	args := []string{"create", "--days", clampDays(days)}
	if label = strings.TrimSpace(label); label != "" {
		args = append(args, "--label", label)
	}
	if hashes = strings.TrimSpace(hashes); hashes != "" {
		args = append(args, "--vk-hash", hashes)
	}
	if password = strings.TrimSpace(password); password != "" {
		args = append(args, "--client-password", password)
	}
	out, err := wdttPlusCall(serverJSON, 45*time.Second, args...)
	if err != nil {
		return "", err
	}
	return wdttPlusJSON(out["password"]), nil
}

// WdttPlusAdminAction runs one access command: activate, deactivate, delete, reset-device, ...
func WdttPlusAdminAction(serverJSON, command, password string) error {
	switch command {
	case "activate", "deactivate", "delete", "reset-device", "reset-traffic":
	default:
		return errors.New("неизвестная команда " + command)
	}
	_, err := wdttPlusCall(serverJSON, 45*time.Second, command, "--password", password)
	return err
}

// WdttPlusAdminSet changes one field of an access: expiry (days), label, hash or password.
func WdttPlusAdminSet(serverJSON, password, field, value string) error {
	var args []string
	switch field {
	case "expiry":
		days, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("введите число дней")
		}
		args = []string{"set-expiry", "--password", password, "--days", clampDays(days)}
	case "label":
		args = []string{"set-label", "--password", password, "--label", value}
	case "hash":
		args = []string{"set-hash", "--password", password, "--vk-hash", value}
	case "password":
		if strings.TrimSpace(value) == "" {
			return errors.New("введите новый пароль")
		}
		args = []string{"set-password", "--password", password, "--new-password", value}
	default:
		return errors.New("неизвестное поле " + field)
	}
	_, err := wdttPlusCall(serverJSON, 45*time.Second, args...)
	return err
}

// WdttPlusAdminSettings updates the server's DNS, client limit, default ports and public host.
func WdttPlusAdminSettings(serverJSON, dns string, limit int, ports, publicHost string) error {
	_, err := wdttPlusCall(serverJSON, 45*time.Second, "update-settings", "--dns", dns,
		"--limit", strconv.Itoa(min(max(limit, 1), 500)), "--ports", ports, "--public-ip", firstNonEmpty(strings.TrimSpace(publicHost), "auto"))
	return err
}

// WdttPlusAdminBackups returns the backup status; op is "status", "create", "configure", "verify" or "delete".
func WdttPlusAdminBackups(serverJSON, op, id string, enabled bool, intervalHours, retention int) (string, error) {
	var args []string
	key := "backup_status"
	switch op {
	case "status":
		args = []string{"backup-status"}
	case "create":
		args = []string{"backup-create", "--reason", "manual"}
	case "configure":
		args = []string{"backup-configure", "--enabled", strconv.FormatBool(enabled),
			"--interval-hours", strconv.Itoa(min(max(intervalHours, 6), 168)), "--retention", strconv.Itoa(min(max(retention, 2), 90))}
	case "verify":
		args, key = []string{"backup-verify", "--id", id}, "backup"
	case "delete":
		args = []string{"backup-delete", "--id", id, "--confirm", "УДАЛИТЬ"}
	default:
		return "", errors.New("неизвестная операция " + op)
	}
	out, err := wdttPlusCall(serverJSON, 3*time.Minute, args...)
	if err != nil {
		return "", err
	}
	return wdttPlusJSON(out[key]), nil
}
