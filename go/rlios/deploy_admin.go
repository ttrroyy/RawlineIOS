package rlios

// The qWDTT / MRTT server's admin API (RawlineMobile's QwdttAdmin): HTTPS on the admin port with the
// certificate pinned to the fingerprint the installer printed and the admin token as Bearer. MRTT's admin
// port is reached through SSH to its loopback (often filtered on the way to the VPS), still pinned.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// AdminAccess is one access password with its limits and usage (/admin/passwords), plus its links.
type AdminAccess struct {
	Password      string   `json:"password"`
	Label         string   `json:"label"`
	VKHash        string   `json:"vk_hash"`
	MaxDevices    int      `json:"max_devices"`
	DeviceIDs     []string `json:"device_ids"`
	ExpiresAt     int64    `json:"expires_at"`
	Deactivated   bool     `json:"is_deactivated"`
	DownBytes     int64    `json:"down_bytes"`
	UpBytes       int64    `json:"up_bytes"`
	ActiveDevices int      `json:"active_devices"`
	DiagKey       string   `json:"diag_key,omitempty"`
	RawPort       int      `json:"raw_port,omitempty"`
	DirectPort    int      `json:"direct_port,omitempty"`
	Link          string   `json:"link,omitempty"`
}

func (a AdminAccess) hashes() []string {
	var out []string
	for _, h := range strings.FieldsFunc(a.VKHash, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}

type adminClient struct {
	s      deployServer
	http   *http.Client
	base   string
	closer func()
}

func newAdminClient(serverJSON string) (*adminClient, error) {
	s, err := parseDeployServer(serverJSON)
	if err != nil {
		return nil, err
	}
	if s["kind"] != "qwdtt" && s["kind"] != "mrtt" {
		return nil, errors.New("админ-панель есть только у qWDTT и MRTT")
	}
	pin := s["adminPin"]
	if s["installed"] != "true" || !strings.HasPrefix(pin, "sha256/") || len(s["adminToken"]) < 16 {
		return nil, errors.New("отпечаток админ-панели не сохранён: обновите сервер из приложения")
	}
	expected, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(pin, "sha256/"))
	if err != nil || len(expected) != sha256.Size {
		return nil, errors.New("неверный отпечаток админ-панели")
	}
	port, err := s.port("adminPort")
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true, // the pin below is the check: the installer's self-signed certificate
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("server certificate is missing")
			}
			sum := sha256.Sum256(raw[0])
			if subtle.ConstantTimeCompare(sum[:], expected) != 1 {
				return errors.New("сертификат сервера не совпадает с сохранённым")
			}
			return nil
		},
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: false, ResponseHeaderTimeout: 15 * time.Second}
	c := &adminClient{s: s, closer: transport.CloseIdleConnections}
	host := strings.Trim(s["host"], "[]")
	if s["kind"] == "mrtt" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		r := &deployRun{ctx: ctx, cancel: cancel, l: silentListener{}, s: s, trust: make(chan bool), answer: make(chan int)}
		if s["hostKey"] == "" {
			cancel()
			return nil, errors.New("сервер MRTT не установлен из приложения")
		}
		if err := r.connect(); err != nil {
			cancel()
			return nil, err
		}
		transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return r.client.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		}
		c.closer = func() { transport.CloseIdleConnections(); _ = r.client.Close(); cancel() }
	}
	c.base = "https://" + net.JoinHostPort(host, strconv.Itoa(port))
	c.http = &http.Client{Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return c, nil
}

func (c *adminClient) call(path string, form url.Values) (map[string]any, error) {
	var req *http.Request
	var err error
	if form == nil {
		req, err = http.NewRequest(http.MethodGet, c.base+path, nil)
	} else {
		req, err = http.NewRequest(http.MethodPost, c.base+path, bytes.NewBufferString(form.Encode()))
		if req != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.s["adminToken"])
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return adminAnswer(resp)
}

// adminAnswer reads an admin reply: an object, or nothing at all, which is a plain "done". Anything else (a
// proxy's page, a cut reply) is an error, or the app would report a change the server never made.
func adminAnswer(resp *http.Response) (map[string]any, error) {
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	out := map[string]any{}
	var parseErr error
	if len(bytes.TrimSpace(body)) > 0 {
		parseErr = json.Unmarshal(body, &out)
	}
	if msg, _ := out["error"].(string); msg != "" {
		return nil, errors.New(strings.ToValidUTF8(msg, ""))
	}
	switch {
	case resp.StatusCode/100 != 2:
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	case readErr != nil:
		return nil, readErr
	case parseErr != nil:
		return nil, errors.New("сервер ответил не в том формате")
	}
	if out == nil { // the body was "null"
		out = map[string]any{}
	}
	return out, nil
}

// callJSON posts a JSON body (the MRTT subscription API).
func (c *adminClient) callJSON(path string, body map[string]any) (map[string]any, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.s["adminToken"])
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return adminAnswer(resp)
}

// nodeAddress is the server's admin endpoint as other nodes of a subscription reach it (QwdttAdmin.nodeAddress).
func (c *adminClient) nodeAddress() (string, error) {
	port, err := c.s.port("adminPort")
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(strings.Trim(strings.TrimSpace(c.s["host"]), "[]"), strconv.Itoa(port)), nil
}

func (c *adminClient) access(m map[string]any) AdminAccess {
	var a AdminAccess
	b, _ := json.Marshal(m)
	_ = json.Unmarshal(b, &a)
	if a.MaxDevices == 0 {
		a.MaxDevices = 1
	}
	a.Link = adminAccessLink(c.s, a)
	return a
}

// adminAccessLink is the access's qwdtt:// or mrtt:// link.
func adminAccessLink(s deployServer, a AdminAccess) string {
	if s["kind"] == "mrtt" {
		return mrttAccessLink(s, a)
	}
	if s["kind"] != "qwdtt" {
		return ""
	}
	one := deployServer{}
	for k, v := range s {
		one[k] = v
	}
	one["password"], one["diagKey"] = a.Password, a.DiagKey
	if a.Label != "" {
		one["name"] = a.Label
	} else {
		one["name"] = a.Password
	}
	if a.RawPort > 0 {
		one["rawPort"] = strconv.Itoa(a.RawPort)
	}
	if a.DirectPort > 0 {
		one["directPort"] = strconv.Itoa(a.DirectPort)
	}
	one["deviceId"] = ""
	link := deployLink(one)
	return strings.Replace(link, "&hashes=&", "&hashes="+url.QueryEscape(strings.Join(a.hashes(), ","))+"&", 1)
}

// mrttAccessLink is MrttAdmin.link for an access without a server account: the app's own calls carry it.
func mrttAccessLink(s deployServer, a AdminAccess) string {
	host := strings.Trim(strings.TrimSpace(s["host"]), "[]")
	name := []rune(firstNonEmpty(a.Label, "MRTT "+host))
	fields := []string{"v=2", "name=" + url.QueryEscape(string(name[:min(len(name), 100)])), "host=" + url.QueryEscape(host), "peer=" + s["peerPort"],
		"password=" + url.QueryEscape(a.Password), "client=9000", "workers=" + strconv.Itoa(mrttDefaultWorkers)}
	if a.DiagKey != "" {
		fields = append(fields, "dk="+url.QueryEscape(a.DiagKey))
	}
	if pin := s["adminPin"]; pin != "" {
		access := map[string]any{"pin": pin, "server_selected": false}
		if port, err := strconv.Atoi(s["adminPort"]); err == nil && port > 0 && port != mrttBindingPort {
			access["bp"] = port
		}
		if s["mdttDomain"] != "" && s["mdttKey"] != "" {
			access["dns"], access["dk"] = s["mdttDomain"], s["mdttKey"]
		}
		b, _ := json.Marshal(access)
		fields = append(fields, "sa="+url.QueryEscape(string(b)))
	}
	return "mrtt://" + mrttSeal("connect?"+strings.Join(fields, "&"))
}

func adminDo(serverJSON string, f func(*adminClient) (any, error)) (string, error) {
	c, err := newAdminClient(serverJSON)
	if err != nil {
		return "", err
	}
	defer c.closer()
	v, err := f(c)
	if err != nil || v == nil {
		return "", err
	}
	b, _ := json.Marshal(v)
	return string(b), nil
}

func (c *adminClient) one(path string, form url.Values) (any, error) {
	out, err := c.call(path, form)
	if err != nil {
		return nil, err
	}
	return c.access(out), nil
}

// AdminList returns the server's access passwords (AdminAccess JSON array), without the owner's own one.
func AdminList(serverJSON string) (string, error) {
	return adminDo(serverJSON, func(c *adminClient) (any, error) {
		out, err := c.call("/admin/passwords", nil)
		if err != nil {
			return nil, err
		}
		list := []AdminAccess{}
		rows, _ := out["passwords"].([]any)
		for _, row := range rows {
			if m, ok := row.(map[string]any); ok {
				a := c.access(m)
				if a.Password != "" && a.Password == c.s["password"] {
					continue
				}
				list = append(list, a)
			}
		}
		return list, nil
	})
}

// AdminCreate adds an access: days 0 never expire; hashes are comma-separated (qWDTT only).
func AdminCreate(serverJSON, label, hashes string, days, maxDevices int) (string, error) {
	return adminDo(serverJSON, func(c *adminClient) (any, error) {
		form := url.Values{"days": {strconv.Itoa(days)}, "max_devices": {strconv.Itoa(maxDevices)}}
		if c.s["kind"] != "mrtt" {
			form.Set("vk_hash", hashes)
		}
		if strings.TrimSpace(label) != "" {
			form.Set("label", label)
		}
		return c.one("/admin/passwords", form)
	})
}

// AdminUpdate changes the fields patchJSON names: label, vk_hash, max_devices, days.
func AdminUpdate(serverJSON, password, patchJSON string) (string, error) {
	var patch map[string]any
	if err := json.Unmarshal([]byte(patchJSON), &patch); err != nil {
		return "", err
	}
	return adminDo(serverJSON, func(c *adminClient) (any, error) {
		form := url.Values{"password": {password}}
		for _, k := range []string{"label", "vk_hash", "max_devices", "days"} {
			switch v := patch[k].(type) {
			case string:
				form.Set(k, v)
			case float64:
				form.Set(k, strconv.Itoa(int(v)))
			}
		}
		return c.one("/admin/passwords/update", form)
	})
}

// AdminSetActive turns an access on or off.
func AdminSetActive(serverJSON, password string, active bool) (string, error) {
	path := "/admin/passwords/deactivate"
	if active {
		path = "/admin/passwords/activate"
	}
	return adminDo(serverJSON, func(c *adminClient) (any, error) { return c.one(path, url.Values{"password": {password}}) })
}

// AdminUnbind frees a device's place on an access.
func AdminUnbind(serverJSON, password, deviceID string) (string, error) {
	return adminDo(serverJSON, func(c *adminClient) (any, error) {
		return c.one("/admin/passwords/unbind-device", url.Values{"password": {password}, "device_id": {deviceID}})
	})
}

// AdminDelete removes an access.
func AdminDelete(serverJSON, password string) error {
	_, err := adminDo(serverJSON, func(c *adminClient) (any, error) {
		_, err := c.call("/admin/passwords/delete", url.Values{"password": {password}})
		return nil, err
	})
	return err
}

// AdminSubscription is one MRTT subscription: accesses of one or more nodes sold together (QwdttAdmin.Subscription).
type AdminSubscription struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	Enabled bool          `json:"enabled"`
	Nodes   []string      `json:"nodes"`
	Devices int           `json:"devices"`
	Limit   int           `json:"max_devices"`
	Expires int64         `json:"expires_at"`
	Members []AdminAccess `json:"members"`
}

// AdminSubscriptions lists an MRTT server's subscriptions (AdminSubscription JSON array).
func AdminSubscriptions(serverJSON string) (string, error) {
	return adminDo(serverJSON, func(c *adminClient) (any, error) {
		if c.s["kind"] != "mrtt" {
			return nil, errors.New("подписки есть только у MRTT")
		}
		out, err := c.call("/admin/subscriptions", nil)
		if err != nil {
			return nil, err
		}
		rows, _ := out["subscriptions"].([]any)
		subs := []AdminSubscription{}
		for _, row := range rows {
			m, _ := row.(map[string]any)
			if m == nil {
				continue
			}
			sub := AdminSubscription{ID: str(m["id"]), Name: firstNonEmpty(str(m["name"]), str(m["id"])), Members: []AdminAccess{}}
			sub.Enabled, _ = m["enabled"].(bool)
			if n, ok := m["max_devices"].(float64); ok {
				sub.Limit = int(n)
			}
			if n, ok := m["expires_at"].(float64); ok {
				sub.Expires = int64(n)
			}
			if d, ok := m["devices"].([]any); ok {
				sub.Devices = len(d)
			}
			if nodes, ok := m["nodes"].([]any); ok {
				for _, n := range nodes {
					sub.Nodes = append(sub.Nodes, str(n))
				}
			}
			if members, ok := m["members"].([]any); ok {
				for _, mm := range members {
					if a, ok := mm.(map[string]any); ok {
						if acc := c.access(a); acc.Password != "" {
							sub.Members = append(sub.Members, acc)
						}
					}
				}
			}
			subs = append(subs, sub)
		}
		return subs, nil
	})
}

// AdminCreateSubscription creates an MRTT subscription on one or more nodes (QwdttAdmin.createSubscription).
// sourcesJSON is [{"server": <server JSON>, "passwords": [...]}], the first one being the main node: it sets the
// expiry the others share and admits them with a one-time token. Everything is saved disabled first and enabled
// once all nodes accepted it; on a failure the nodes already written are rolled back.
func AdminCreateSubscription(name, provider string, days, limit int, sourcesJSON string) error {
	var sources []struct {
		Server    json.RawMessage `json:"server"`
		Passwords []string        `json:"passwords"`
	}
	if err := json.Unmarshal([]byte(sourcesJSON), &sources); err != nil || len(sources) == 0 {
		return errors.New("выберите серверы подписки")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("введите название подписки")
	}
	var clients []*adminClient
	defer func() {
		for _, c := range clients {
			c.closer()
		}
	}()
	var nodes []string
	for _, src := range sources {
		c, err := newAdminClient(string(src.Server))
		if err != nil {
			return err
		}
		clients = append(clients, c)
		if c.s["kind"] != "mrtt" {
			return errors.New("подписки есть только у MRTT")
		}
		addr, err := c.nodeAddress()
		if err != nil {
			return err
		}
		for _, n := range nodes {
			if n == addr {
				return errors.New("один сервер выбран дважды")
			}
		}
		nodes = append(nodes, addr)
	}
	idBytes := make([]byte, 16)
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(idBytes); err != nil {
		return err
	}
	if _, err := rand.Read(tokenBytes); err != nil {
		return err
	}
	idBytes[6], idBytes[8] = idBytes[6]&0x0f|0x40, idBytes[8]&0x3f|0x80
	h := hex.EncodeToString(idBytes)
	id := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	token := hex.EncodeToString(tokenBytes)
	send := func(c *adminClient, op string, data map[string]any) (map[string]any, error) {
		data["id"], data["op"] = id, op
		return c.callJSON("/admin/subscriptions", data)
	}
	var touched []*adminClient
	var expiry int64
	err := func() error {
		for i, c := range clients {
			passwords := sources[i].Passwords
			if passwords == nil {
				passwords = []string{}
			}
			data := map[string]any{"name": name, "provider": provider, "enabled": false, "sources": passwords,
				"nodes": nodes, "max_devices": limit}
			if len(nodes) > 1 {
				admission := map[string]any{"token": token}
				if i > 0 {
					admission["endpoint"], admission["pin"] = nodes[0], clients[0].s["adminPin"]
				}
				data["admission"] = admission
			}
			if i == 0 {
				data["days"] = days
			} else {
				data["shared_expiry"] = expiry
			}
			touched = append(touched, c)
			out, err := send(c, "save", data)
			if err != nil {
				return err
			}
			if i == 0 {
				saved, _ := out["subscriptions"].([]any)
				for _, row := range saved {
					if m, ok := row.(map[string]any); ok && str(m["id"]) == id {
						if v, ok := m["expires_at"].(float64); ok {
							expiry = int64(v)
						}
					}
				}
				if days != 0 && expiry <= 0 {
					return errors.New("не удалось подтвердить срок подписки")
				}
			}
		}
		for _, c := range touched {
			if _, err := send(c, "enable", map[string]any{"enabled": true}); err != nil {
				return err
			}
		}
		return nil
	}()
	if err != nil {
		var unchecked []string
		for i := len(touched) - 1; i >= 0; i-- {
			if _, derr := send(touched[i], "delete", map[string]any{}); derr != nil {
				addr, _ := touched[i].nodeAddress()
				unchecked = append(unchecked, addr)
			}
		}
		if len(unchecked) > 0 {
			return fmt.Errorf("проверьте подписку «%s» на %s", name, strings.Join(unchecked, ", "))
		}
		return err
	}
	return nil
}
