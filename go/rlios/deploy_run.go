package rlios

// The SSH side of server installs (RawlineMobile's DeployEngine and MrttDeploy): one operation at a time in the
// app process. The host key is verified before any password or key is sent; an unknown key waits for the
// user's answer (DeployApproveHost), a changed one refuses. Cancel closes the connection: steps already done
// on the VPS are not undone, as on Android.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed deployassets/olcrtc_install.sh deployassets/rawline_create.go.txt
var deployAssets embed.FS

// DeployListener receives an operation's progress; the app implements it.
type DeployListener interface {
	Progress(percent int, step string)
	Log(line string)
	// Trust asks the user to accept an unknown host key (answer with DeployApproveHost).
	Trust(fingerprint string)
	// Question asks the user to pick one of the options, a JSON array (answer with DeployAnswer).
	Question(title, message, optionsJSON string)
	// Finished ends the operation: the server as it should be saved now (host key, ports, link) and an error text.
	Finished(serverJSON, config, errorText string)
}

type deployRun struct {
	ctx    context.Context
	cancel context.CancelFunc
	l      DeployListener
	s      deployServer
	trust  chan bool
	answer chan int
	// percent, stopping and conn are also read by DeployCancel, from another thread: under mu.
	mu       sync.Mutex
	percent  int
	stopping bool
	conn     net.Conn
	client   *ssh.Client
	// leftovers are this run's files under /tmp of the VPS, secrets among them; installing: the installer reads them.
	leftovers  []string
	installing bool
}

// tidy removes the leftovers. A stopped run has no connection any more, so it makes a short one of its own.
func (r *deployRun) tidy() {
	if len(r.leftovers) == 0 {
		return
	}
	command := "rm -rf"
	for _, path := range r.leftovers {
		command += " " + shellQuote(path)
	}
	r.leftovers = nil
	command = rootCommand(command) // the installer may have added files of its own as root
	if r.ctx.Err() == nil {
		if _, _, err := r.exec(command, 30*time.Second, true, nil); err == nil || r.installing {
			return // the link is lost, but the installer may still be at work on the VPS with these files
		}
	}
	if r.s["hostKey"] == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	again := &deployRun{ctx: ctx, cancel: cancel, l: silentListener{}, s: r.s, trust: make(chan bool), answer: make(chan int)}
	stop := context.AfterFunc(ctx, func() { // connect waits longer than this one may
		again.mu.Lock()
		defer again.mu.Unlock()
		if again.conn != nil {
			_ = again.conn.Close()
		}
	})
	defer stop()
	if again.connect() != nil {
		return
	}
	defer again.client.Close()
	_, _, _ = again.exec(command, 15*time.Second, true, nil)
}

var (
	deployMu      sync.Mutex
	deployCurrent *deployRun
)

func (r *deployRun) update(percent int, step string) {
	r.mu.Lock()
	r.percent = percent
	r.mu.Unlock()
	r.l.Progress(percent, step)
}

func (r *deployRun) redact(text string) string {
	for _, k := range []string{"sshPassword", "key", "keyPassword", "sudoPassword", "password", "webPassword", "botToken", "adminToken", "secretPath"} {
		if v := r.s[k]; v != "" {
			text = strings.ReplaceAll(text, v, "[скрыто]")
		}
	}
	return strings.ToValidUTF8(ansiCodes.ReplaceAllString(text, ""), "\uFFFD")
}

var ansiCodes = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")

func (r *deployRun) log(line string) { r.l.Log(r.redact(line)) }

func (r *deployRun) ask(title, message string, options ...string) int {
	b, _ := json.Marshal(options)
	r.l.Question(title, message, string(b))
	select {
	case c := <-r.answer:
		return c
	case <-r.ctx.Done():
		return -1
	}
}

func (r *deployRun) hostKey(_ string, _ net.Addr, key ssh.PublicKey) error {
	fingerprint := ssh.FingerprintSHA256(key)
	if expected := r.s["hostKey"]; expected != "" {
		if expected != fingerprint {
			return errors.New("ключ SSH-сервера изменился: подключение остановлено (ожидался " + expected + ")")
		}
		return nil
	}
	r.l.Trust(fingerprint)
	select {
	case ok := <-r.trust:
		if !ok {
			return errors.New("ключ SSH-сервера не подтверждён")
		}
	case <-time.After(120 * time.Second):
		return errors.New("ключ SSH-сервера не подтверждён")
	case <-r.ctx.Done():
		return r.ctx.Err()
	}
	r.s["hostKey"] = fingerprint
	return nil
}

func (r *deployRun) connect() error {
	port, err := r.s.port("sshPort")
	if err != nil {
		return err
	}
	var auth []ssh.AuthMethod
	if r.s["auth"] == "key" {
		var signer ssh.Signer
		if r.s["keyPassword"] != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(r.s["key"]), []byte(r.s["keyPassword"]))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(r.s["key"]))
		}
		if err != nil {
			return errors.New("не удалось прочитать SSH-ключ: " + err.Error())
		}
		auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	} else {
		password := r.s["sshPassword"]
		auth = []ssh.AuthMethod{ssh.Password(password), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = password
			}
			return answers, nil
		})}
	}
	address := net.JoinHostPort(strings.Trim(strings.TrimSpace(r.s["host"]), "[]"), strconv.Itoa(port))
	dialer := net.Dialer{Timeout: 30 * time.Second}
	conn, err := dialer.DialContext(r.ctx, "tcp", address)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.conn = conn
	stopping := r.stopping
	r.mu.Unlock()
	if stopping {
		_ = conn.Close()
		return context.Canceled
	}
	_ = conn.SetDeadline(time.Now().Add(150 * time.Second)) // handshake, host key question included
	c, chans, reqs, err := ssh.NewClientConn(conn, address, &ssh.ClientConfig{User: r.s["user"], Auth: auth,
		HostKeyCallback: r.hostKey, Timeout: 30 * time.Second})
	if err != nil {
		conn.Close()
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	r.client = ssh.NewClient(c, chans, reqs)
	go func(client *ssh.Client) { // as ServerAliveInterval 15 s, CountMax 4: a minute of silence ends it
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-time.After(15 * time.Second):
			}
			// On a dead link SendRequest itself waits for ever: Close ends it, and the command with it.
			answered := make(chan error, 1)
			go func() {
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				answered <- err
			}()
			select {
			case <-r.ctx.Done():
				return
			case err := <-answered:
				if err != nil {
					client.Close()
					return
				}
			case <-time.After(45 * time.Second):
				client.Close()
				return
			}
		}
	}(r.client)
	return nil
}

func (r *deployRun) sudoPassword() string {
	return firstNonEmpty(r.s["sudoPassword"], r.s["sshPassword"])
}

// exec runs a command with its output merged; lines go to the log (unless quiet) and progress markers to the bar.
func (r *deployRun) exec(command string, timeout time.Duration, quiet bool, stdin io.Reader) (int, string, error) {
	if stdin == nil {
		stdin = strings.NewReader("")
		if strings.Contains(command, "sudo -S") { // deployStdinPlan: long scripts and sudo's password through stdin
			root, input, err := rootStdinPlan("exec sh -s", r.sudoPassword(), command+"\n", "sh")
			if err != nil {
				return -1, "", err
			}
			command, stdin = root, strings.NewReader(input)
		}
	}
	session, err := r.client.NewSession()
	if err != nil {
		return -1, "", err
	}
	defer session.Close()
	reader, writer := io.Pipe()
	session.Stdout = writer
	session.Stdin = stdin
	var output strings.Builder
	scanned := make(chan struct{})
	go func() {
		defer close(scanned)
		buf := make([]byte, 8192)
		pending := ""
		for {
			n, err := reader.Read(buf)
			part := string(buf[:n])
			if output.Len() < 2_000_000 {
				output.WriteString(part)
			}
			pending += part
			for {
				i := strings.IndexByte(pending, '\n')
				if i < 0 {
					break
				}
				line := strings.TrimRight(pending[:i], "\r")
				pending = pending[i+1:]
				if p, step, ok := deployProgress(r.s["kind"], line); ok {
					r.update(p, step)
				} else if !quiet && !strings.HasPrefix(line, "MRTT_DEPLOY_") && !strings.HasPrefix(line, "MRTT_DNS_KEY|") {
					r.log(line)
				}
			}
			if err != nil {
				if strings.TrimSpace(pending) != "" && !quiet {
					r.log(pending)
				}
				return
			}
		}
	}()
	done := make(chan error, 1)
	go func() { done <- session.Run(command + " 2>&1"); writer.Close() }()
	select {
	case err = <-done:
	case <-r.ctx.Done():
		session.Close()
		writer.Close()
		<-scanned
		return -1, output.String(), r.ctx.Err()
	case <-time.After(timeout):
		session.Close()
		writer.Close()
		<-scanned
		return -1, output.String(), errors.New("Превышено время ожидания SSH-команды")
	}
	<-scanned
	var exit *ssh.ExitError
	switch {
	case err == nil:
		return 0, output.String(), nil
	case errors.As(err, &exit):
		return exit.ExitStatus(), output.String(), nil
	}
	var missing *ssh.ExitMissingError
	if errors.As(err, &missing) {
		return -1, output.String(), nil
	}
	return -1, output.String(), err
}

// upload writes a file as the SSH user (Android's SFTP put + chmod).
func (r *deployRun) upload(path string, data []byte, mode os.FileMode) error {
	if strings.HasPrefix(path, "/tmp/") && strings.Count(path, "/") == 2 { // mrtt's go with their folder
		r.leftovers = append(r.leftovers, path)
	}
	code, out, err := r.exec(uploadCommand(path, mode), 10*time.Minute, true, bytes.NewReader(data))
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("не удалось передать %s: %s", path, strings.TrimSpace(r.redact(out)))
	}
	return nil
}

// uploadCommand writes stdin to path. The installers (RawlineMobile's deploy.sh, shared with it) take their
// secrets at fixed /tmp paths, where anyone can leave a file or a link first: there the data goes to a new
// file of mktemp's own, which then replaces whatever is at the path (a rename never follows a link).
func uploadCommand(path string, mode os.FileMode) string {
	if strings.HasPrefix(path, "/tmp/") {
		// A directory (or a link to one) planted at the path would take the file inside it: refused. The
		// trap removes the temporary file however the session ends.
		q := shellQuote(path)
		return fmt.Sprintf(`umask 077; if [ -d %s ]; then echo "%s: каталог на месте файла" >&2; exit 1; fi; `+
			`t=$(mktemp /tmp/.rawline-upload.XXXXXXXX) || exit 1; trap 'rm -f "$t"' EXIT HUP INT TERM; `+
			`cat > "$t" && chmod %o "$t" && mv -f "$t" %s`, q, path, mode, q)
	}
	return fmt.Sprintf("umask 077; cat > %s && chmod %o %s", shellQuote(path), mode, shellQuote(path))
}

func deployCacheDir() string {
	if dataDir != "" {
		return filepath.Join(dataDir, "deploy-cache")
	}
	d, _ := os.UserCacheDir()
	return filepath.Join(d, "rawline-deploy")
}

// artifact downloads a pinned installer once, verified by its SHA-256.
func (r *deployRun) artifact(link, sum string) ([]byte, error) {
	dir := deployCacheDir()
	path := filepath.Join(dir, "deploy-"+sum)
	if b, err := os.ReadFile(path); err == nil {
		if h := sha256.Sum256(b); hex.EncodeToString(h[:]) == sum {
			return b, nil
		}
	}
	req, err := http.NewRequestWithContext(r.ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Не удалось загрузить установщик: HTTP %d", resp.StatusCode)
	}
	var buf bytes.Buffer
	chunk := make([]byte, 65536)
	r.mu.Lock()
	start := r.percent
	r.mu.Unlock()
	for {
		n, err := resp.Body.Read(chunk)
		buf.Write(chunk[:n])
		if buf.Len() > 80_000_000 {
			return nil, errors.New("установщик слишком большой")
		}
		if resp.ContentLength > 0 {
			r.l.Progress(start+int(int64(buf.Len())*20/resp.ContentLength), "Загрузка установщика")
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if h := sha256.Sum256(buf.Bytes()); hex.EncodeToString(h[:]) != sum {
		return nil, errors.New("Контрольная сумма установщика не совпала")
	}
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(path, buf.Bytes(), 0o600)
	return buf.Bytes(), nil
}

func zipEntry(archive []byte, name string) ([]byte, error) {
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	for _, f := range z.File {
		if f.Name != name {
			continue
		}
		if f.UncompressedSize64 < 1 || f.UncompressedSize64 > 30_000_000 {
			return nil, errors.New("Нет файла установщика " + name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, 30_000_000))
	}
	return nil, errors.New("Нет файла установщика " + name)
}

func tarGzFiles(archive []byte, prefix string, names ...string) (map[string][]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	out := map[string][]byte{}
	t := tar.NewReader(gz)
	for len(out) < len(want) {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(strings.TrimPrefix(h.Name, "./"), prefix)
		if want[name] && h.Typeflag == tar.TypeReg {
			if out[name], err = io.ReadAll(io.LimitReader(t, 60_000_000)); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (r *deployRun) run(uninstall bool) (string, error) {
	if err := r.s.validate(!uninstall); err != nil {
		return "", err
	}
	if r.s["kind"] == "wdttplus" {
		// WDTT Plus's install keeps its own rollback and data checks (WdttPlusDeploySafety/WdttPlusExit, ~5.6k
		// lines on Android): not ported, and a plain run of its deploy.sh could lose clients. iOS attaches to a
		// server installed elsewhere instead: the host key is trusted here and the main password checked by its admin.
		if uninstall {
			return "", errors.New("Удаление WDTT Plus из iOS недоступно: используйте Rawline на Android или компьютере")
		}
		return r.attachWdttPlus()
	}
	r.update(1, "Подключение")
	if err := r.connect(); err != nil {
		return "", err
	}
	defer r.client.Close()
	defer r.tidy()
	switch r.s["kind"] {
	case "olcrtc":
		return r.olcrtc(uninstall)
	case "freeturn":
		return r.freeturn(uninstall)
	case "mrtt":
		return r.mrtt(uninstall)
	}
	return r.qwdttOrCsqtt(uninstall)
}

func (r *deployRun) machine() (string, error) {
	_, out, err := r.exec("uname -m", 30*time.Second, true, strings.NewReader(""))
	return strings.TrimSpace(out), err
}

func (r *deployRun) qwdttOrCsqtt(uninstall bool) (string, error) {
	s := r.s
	kind := s["kind"]
	machine, err := r.machine()
	if err != nil {
		return "", err
	}
	if kind == "qwdtt" {
		code, out, err := r.exec(rootCommand(qwdttForeignProbe()), 30*time.Second, true, nil)
		m := foreignRe.FindStringSubmatch(out)
		if err != nil || code != 0 || m == nil {
			return "", errors.New("Не удалось проверить, чья установка WDTT на сервере. Операция qWDTT остановлена до изменений")
		}
		if m[1] == "1" {
			return "", errors.New(qwdttForeignRefusal)
		}
	}
	source := [2]string{"https://github.com/ttrroyy/MRTT/releases/download/v2.5.0-legacy/CSQTT-universal.apk",
		"bbc261eff2fce56b0ee774271416b0764b34ee16349e9e250ce3c8d45d660d0f"}
	if kind == "qwdtt" {
		source = [2]string{"https://github.com/SpaceNeuroX/proxy-turn-vk-android/releases/download/v1.5.1/qwdtt-1.5.1-universal.apk",
			"f2fd464e22083fa7e60c5d5fc83ab1596e2e35789e97ebe25fc9411c40ee5f9a"}
	}
	r.update(5, "Загрузка официального установщика")
	apk, err := r.artifact(source[0], source[1])
	if err != nil {
		return "", err
	}
	binaryName := "assets/server"
	if kind == "qwdtt" {
		if machine != "x86_64" && !uninstall {
			return "", errors.New("Официальный qWDTT установщик содержит сервер только для x86_64")
		}
	} else if !uninstall {
		arch, err := deployArch(machine)
		if err != nil {
			return "", err
		}
		binaryName = "assets/csqtt-linux-" + arch
	}
	script, err := zipEntry(apk, "assets/deploy.sh")
	if err != nil {
		return "", err
	}
	if err := r.upload("/tmp/deploy.sh", script, 0o600); err != nil {
		return "", err
	}
	if !uninstall {
		r.update(30, "Передача файлов на VPS")
		binary, err := zipEntry(apk, binaryName)
		if err != nil {
			return "", err
		}
		if kind == "qwdtt" {
			if !safeQwdttServer(binary) {
				return "", errors.New("Устаревший сервер qWDTT: требуется сборка для wdtt0 и /etc/wdtt")
			}
			for path, data := range map[string][]byte{"/tmp/wdtt-server": binary, "/tmp/wdtt-main.password": []byte(s["password"]),
				"/tmp/wdtt-admin.token": []byte(s["adminToken"]), "/tmp/wdtt-bot.token": []byte(s["botToken"])} {
				if err := r.upload(path, data, 0o600); err != nil {
					return "", err
				}
			}
		} else {
			docker := s["docker"] == "true"
			env := ""
			for _, kv := range [][2]string{{"CSQTT_WEB_USER", s["webUser"]}, {"CSQTT_WEB_PASS", s["webPassword"]},
				{"CSQTT_PUBLIC_IP", s["host"]}, {"CSQTT_WEB_SECRET_PATH", s["secretPath"]}} {
				env += kv[0] + "=" + csqttEnvValue(kv[1], docker) + "\n"
			}
			overrides, _ := json.Marshal(map[string]string{"main_password": s["password"]})
			for path, data := range map[string][]byte{"/tmp/.csqtt-upload-server": binary, "/tmp/.csqtt-upload-web.env": []byte(env),
				"/tmp/.csqtt-upload-overrides.json": overrides} {
				if err := r.upload(path, data, 0o600); err != nil {
					return "", err
				}
			}
		}
	}
	p := func(k string) string { return strconv.Itoa(s.mustPort(k)) }
	var env string
	if kind == "qwdtt" {
		env = "WDTT_DTLS_PORT=" + p("peerPort") + " WDTT_WG_PORT=" + p("wgPort") + " WDTT_RAW_PORT=" + p("rawPort") +
			" WDTT_DIRECT_PORT=" + p("directPort") + " WDTT_ADMIN_PORT=" + p("adminPort") + " WDTT_SSH_PORT=" + p("sshPort") +
			" WDTT_ADMIN_ID=" + shellQuote(s["adminId"]) + " WDTT_DNS_SERVERS=" + shellQuote(s["dns1"]+","+s["dns2"])
	} else {
		mode := "systemd"
		if s["docker"] == "true" {
			mode = "docker"
		}
		env = "CSQTT_PEER_PORT=" + p("peerPort") + " CSQTT_WEB_PORT=" + p("webPort") + " CSQTT_SSH_PORT=" + p("sshPort") +
			" CSQTT_DEPLOY_MODE=" + mode + " CSQTT_PUBLIC_IP=" + shellQuote(s["host"]) + " CSQTT_WEB_SECRET_PATH=" + shellQuote(s["secretPath"])
	}
	action := "install"
	if uninstall {
		action = "uninstall"
		r.update(45, "Удаление")
	} else {
		r.update(45, "Установка и запуск сервиса")
	}
	installer := "env " + env + " bash /tmp/deploy.sh " + action
	command := installer
	if kind == "qwdtt" && !uninstall {
		command = qwdttGuardedInstall(installer)
	}
	r.installing = true
	code, out, err := r.exec(rootCommand(command), 30*time.Minute, false, nil)
	if err != nil {
		return "", err
	}
	if code != 0 {
		if kind == "csqtt" {
			return "", errors.New(csqttDeployFailure(code, out))
		}
		return "", errors.New(qwdttInstallFailure(code, out))
	}
	if uninstall {
		s["installed"], s["config"] = "false", ""
		r.update(100, "Удаление завершено")
		return "", nil
	}
	if !deploySuccessful(kind, code, out) {
		return "", errors.New("Установщик не подтвердил запуск сервиса")
	}
	if kind == "qwdtt" {
		s["adminPin"] = qwdttPinRe.FindStringSubmatch(out)[1]
	}
	link := deployLink(s)
	s["installed"], s["config"] = "true", link
	r.update(100, "Установка завершена")
	return link, nil
}

func (r *deployRun) mrtt(uninstall bool) (string, error) {
	s := r.s
	machine, err := r.machine()
	if err != nil {
		return "", err
	}
	files := []string{"deploy.sh"}
	arch := ""
	if !uninstall {
		if arch, err = deployArch(machine); err != nil {
			return "", err
		}
		files = append(files, "mrtt-server-linux-"+arch)
		if s["mdttDomain"] != "" {
			files = append(files, "mdtt-server-linux-"+arch)
		}
	}
	r.update(5, "Загрузка файлов сервера")
	archive, err := r.artifact(mrttBundleURL, mrttBundleSHA256)
	if err != nil {
		return "", err
	}
	bundle, err := tarGzFiles(archive, mrttBundleDir, files...)
	if err != nil {
		return "", err
	}
	_, out, err := r.exec("mktemp -d /tmp/mrtt-deploy.XXXXXXXX", 30*time.Second, true, strings.NewReader(""))
	dir := strings.TrimSpace(out)
	if err != nil || !regexp.MustCompile(`^/tmp/mrtt-deploy\.[A-Za-z0-9]{8}$`).MatchString(dir) {
		return "", errors.New("Не удалось создать временную папку на VPS")
	}
	r.leftovers = append(r.leftovers, dir)
	upload := [][2]string{{"deploy.sh", "deploy.sh"}}
	if !uninstall {
		upload = append(upload, [2]string{"mrtt-server", "mrtt-server-linux-" + arch})
		if s["mdttDomain"] != "" {
			upload = append(upload, [2]string{"mdtt-server", "mdtt-server-linux-" + arch})
		}
	}
	r.update(10, "Загрузка нового сервера")
	for _, u := range upload {
		data := bundle[u[1]]
		if len(data) == 0 {
			return "", errors.New("В релизе MRTT нет файла " + u[1])
		}
		if err := r.upload(dir+"/"+u[0], data, 0o600); err != nil {
			return "", err
		}
	}
	if !uninstall {
		if err := r.upload(dir+"/mrtt-admin.token", []byte(s["adminToken"]), 0o600); err != nil {
			return "", err
		}
	}
	env := mrttEnvironment(s, dir)
	r.installing = true
	if uninstall {
		r.update(30, "Удаление через deploy.sh")
		code, _, err := r.exec(rootCommand(env+" bash "+shellQuote(dir+"/deploy.sh")+" uninstall"), 10*time.Minute, false, nil)
		if err != nil {
			return "", err
		}
		if code != 0 {
			// deploy.sh and sudo report a failure by the exit code only: the server is not marked removed then.
			return "", fmt.Errorf("Удаление MRTT завершилось с ошибкой (код %d). Проверьте журнал и пароль sudo, затем повторите удаление", code)
		}
		s["installed"], s["config"] = "false", ""
		r.update(100, "Удаление завершено")
		return "", nil
	}
	r.update(15, "Установка сервера")
	code, out, err := r.exec(rootCommand(env+" bash "+shellQuote(dir+"/deploy.sh")+" install"), 30*time.Minute, false, nil)
	if err != nil {
		return "", err
	}
	if !deploySuccessful("mrtt", code, out) {
		return "", errors.New(mrttFailure(out))
	}
	pin := mrttPinRe.FindStringSubmatch(out)
	if pin == nil {
		return "", errors.New("Не получен TLS-отпечаток API")
	}
	s["adminPin"], s["mdttKey"] = pin[1], ""
	if s["mdttDomain"] != "" {
		if k := mrttKeyRe.FindStringSubmatch(out); k != nil {
			s["mdttKey"] = k[1]
		} else if e := mrttDNSErrRe.FindStringSubmatch(out); e != nil {
			r.log("MDTT не установлен: " + strings.TrimSpace(e[1]))
		}
	}
	// MRTT 2.1+ has no owner password: configs are made on the server.
	r.log("Сервер установлен. Создайте конфиг в управлении сервером: пароль выдаёт сервер.")
	s["installed"], s["config"] = "true", ""
	r.update(100, "Установка завершена")
	return "", nil
}

func (r *deployRun) freeturn(uninstall bool) (string, error) {
	s := r.s
	r.update(10, "Загрузка установщика FreeTurn")
	script, err := r.artifact(freeturnInstaller, freeturnSHA256)
	if err != nil {
		return "", err
	}
	if err := r.upload("/tmp/.freeturn-install.sh", script, 0o600); err != nil {
		return "", err
	}
	target := shellQuote(freeturnScript)
	prepare := "install -D -m 0700 /tmp/.freeturn-install.sh " + target + " && rm -f /tmp/.freeturn-install.sh && bash " + target + " "
	args := []string{"uninstall", "--target=all", "--purge"}
	if uninstall {
		r.update(25, "Удаление")
	} else {
		args = append([]string{"apply"}, freeturnApplyArguments(s)...)
		r.update(25, "Установка и запуск сервиса")
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuote(a)
	}
	// The answer holds the client's keys: only the script's log lines reach the console.
	r.installing = true
	code, out, err := r.exec(rootCommand(prepare+strings.Join(quoted, " ")), 30*time.Minute, true, nil)
	if err != nil {
		return "", err
	}
	data, err := freeturnData(out)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("Установщик FreeTurn завершился с кодом %d", code)
	}
	if uninstall {
		s["installed"], s["config"] = "false", ""
		r.update(100, "Удаление завершено")
		return "", nil
	}
	owner, _ := data["owner"].(map[string]any)
	link, _ := owner["link"].(string)
	if link == "" {
		return "", errors.New("Установщик FreeTurn не вернул ссылку")
	}
	s["installed"], s["config"] = "true", link
	r.log("Сервер установлен. Добавьте ссылку на звонок VK в импортированный профиль.")
	r.update(100, "Установка завершена")
	return link, nil
}

var (
	olcKeyRe  = regexp.MustCompile(`(?m)^OLCRTC_KEY=([a-f0-9]{64})\r?$`)
	olcRoomRe = regexp.MustCompile(`(?m)^OLCRTC_ROOM=(https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?/[a-zA-Z0-9._/-]+)\r?$`)
)

func (r *deployRun) olcrtc(uninstall bool) (string, error) {
	s := r.s
	script, _ := deployAssets.ReadFile("deployassets/olcrtc_install.sh")
	text := strings.ReplaceAll(string(script), "\r\n", "\n")
	action := "install"
	if uninstall {
		action = "remove"
	}
	teams := s["olcService"] == "vkteams"
	room := strings.TrimSpace(s["olcRoom"])
	if teams && room != "" {
		room = teamsRoom(room)
	}
	command := "bash -c " + shellQuote(text) + " olcrtc " + shellQuote(action) + " " + shellQuote(s["id"]) + " " + shellQuote(room)
	if teams {
		asset := func(name string) string {
			b, _ := deployAssets.ReadFile("deployassets/" + name)
			return base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(string(b), "\r\n", "\n")))
		}
		command += " vkteams " + asset("rawline_create.go.txt")
	}
	r.update(20, "olcRTC: подготовка сервиса на VPS")
	code, out, err := r.exec(rootCommand(command), 20*time.Minute, true, nil)
	if err != nil {
		return "", err
	}
	if code != 0 {
		lines := strings.Split(strings.TrimSpace(out), "\n")
		return "", fmt.Errorf("Установка или удаление olcRTC завершилось с кодом %d. %s", code, clip(strings.TrimSpace(lines[len(lines)-1]), 300))
	}
	if uninstall {
		s["installed"], s["config"] = "false", ""
		r.update(100, "Удаление завершено")
		return "", nil
	}
	key := olcKeyRe.FindStringSubmatch(out)
	if key == nil {
		return "", errors.New("Установщик olcRTC не вернул ключ подключения")
	}
	joined := room
	if m := olcRoomRe.FindStringSubmatch(out); m != nil {
		joined = m[1]
	}
	if joined == "" {
		return "", errors.New("Установщик olcRTC не вернул звонок VK Teams")
	}
	prefix := "olcrtc://jitsi?datachannel@"
	if teams {
		prefix = "olcrtc://vkteams?vp8channel@"
	}
	link := prefix + joined + "#" + key[1] + "$" + strings.ReplaceAll(url.QueryEscape(s["name"]), "+", "%20")
	s["installed"], s["config"] = "true", link
	r.update(100, "Установка завершена")
	return link, nil
}

// attachWdttPlus checks an installed WDTT Plus server (`wdtt-server admin list` with the main password) and
// marks it installed, so its admin screens work; the profile link is its first active access.
func (r *deployRun) attachWdttPlus() (string, error) {
	r.update(5, "Подключение")
	if err := r.connect(); err != nil {
		return "", err
	}
	defer r.client.Close()
	r.update(50, "Проверка главного пароля")
	request, _ := json.Marshal(map[string]any{"main_password": r.s["password"], "args": []string{"list"}})
	root, input, err := rootStdinPlan("/usr/local/bin/wdtt-server admin --config-dir /etc/wdtt --request-stdin",
		r.sudoPassword(), string(request)+"\n", "sh")
	if err != nil {
		return "", err
	}
	_, out, err := r.exec(root, 45*time.Second, true, strings.NewReader(input))
	if err != nil {
		return "", err
	}
	answer, err := wdttPlusAnswer(out)
	if err != nil {
		return "", err
	}
	srv, _ := answer["server"].(map[string]any)
	if srv == nil {
		srv = map[string]any{}
	}
	config := ""
	list, _ := answer["passwords"].([]any)
	for _, item := range list {
		if a, ok := item.(map[string]any); ok && str(a["status"]) == "active" {
			if config = wdttPlusAccessLink(r.s, srv, a); config != "" {
				break
			}
		}
	}
	r.s["installed"], r.s["config"] = "true", config
	r.log(fmt.Sprintf("Сервер WDTT Plus подключён: доступов %d.", len(list)))
	r.update(100, "Готово")
	return config, nil
}
