package mobile

// Added by Rawline to the fork's bridge package: the SOCKS5 mode StartSocks5Proxy runs, with the
// transport this package builds for the fork's exit nodes, but behind username/password auth on a
// loopback listener the caller opens once the transport is up, and with the provider's check
// (EventCaptchaRequired) handed to the caller, which answers with the browser's cookies.

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/p1neappleXpress/OpenFlux/nodetunnel"
	"github.com/p1neappleXpress/OpenFlux/socks5"
	"github.com/p1neappleXpress/OpenFlux/transport"
	"github.com/p1neappleXpress/OpenFlux/transport/dion"
	"github.com/p1neappleXpress/OpenFlux/transport/ktalk"
	"github.com/p1neappleXpress/OpenFlux/transport/okrelay"
	"github.com/p1neappleXpress/OpenFlux/transport/yandex"
)

// RawlineSession is one running profile.
type RawlineSession struct {
	raw     transport.Transport
	trans   transport.Transport
	tun     *nodetunnel.TCPTunnel
	server  *socks5.SOCKS5Server
	mu      sync.Mutex
	captcha string
}

// StartRawline starts the transport; Connected reports when it is up.
func StartRawline(configJSON string) (*RawlineSession, error) {
	var cfg Config
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.Mode = "manual"
	// The Yandex carriers are built here as buildTransport builds them, keeping the raw transport:
	// the wrappers pass neither its events nor its cookies on.
	tc := transport.DefaultConfig()
	var raw, trans transport.Transport
	switch cfg.Transport {
	case "boards":
		if cfg.DocURL == "" {
			return nil, fmt.Errorf("doc_url is required")
		}
		boards := yandex.NewBoardsTransport(cfg.DocURL, tc)
		boards.SetCaptchaSolveMode(yandex.CaptchaSolveModeExternal)
		raw, trans = boards, wrapBoardsBatched(boards, cfg)
	case "", "yandex":
		if cfg.DocURL == "" {
			return nil, fmt.Errorf("doc_url is required")
		}
		yd := yandex.NewYandexDocsTransport(cfg.DocURL, tc)
		yd.SetCaptchaSolveMode(yandex.CaptchaSolveModeExternal)
		raw, trans = yd, wrapYandex(yd, cfg, -1)
	case "dion", "ktalk", "ok":
		// The carriers of the fork's current version (graft.py), as its own bridge builds them.
		built, err := conference(configJSON, tc)
		if err != nil {
			return nil, err
		}
		raw, trans = built, built
	default:
		built, err := buildTransport(cfg, tc)
		if err != nil {
			return nil, err
		}
		raw, trans = built, built
	}
	s := &RawlineSession{raw: raw, trans: trans}
	transport.SetEventCallback(raw, func(code, detail string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch code {
		case transport.EventCaptchaRequired:
			s.captcha = detail
		case transport.EventConnected:
			s.captcha = ""
		}
	})
	if err := trans.Start(); err != nil {
		return nil, fmt.Errorf("start transport: %w", err)
	}
	s.tun = nodetunnel.NewTCPTunnel(trans, false)
	s.tun.TuneFor(cfg.Transport)
	if cfg.MTU > 0 {
		s.tun.SetMTU(uint32(cfg.MTU))
	}
	return s, nil
}

func conference(configJSON string, tc transport.TransportConfig) (transport.Transport, error) {
	var cfg struct {
		Transport   string `json:"transport"`
		DocURL      string `json:"doc_url"`
		KeyToken    string `json:"key_token"`
		DionGuests  int    `json:"dion_guests"`
		OKAuthToken string `json:"ok_auth_token"`
		OKCookies   string `json:"ok_cookies"`
	}
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	room := strings.TrimSpace(cfg.DocURL)
	if room == "" {
		return nil, fmt.Errorf("%s: doc_url is required", cfg.Transport)
	}
	switch cfg.Transport {
	case "dion":
		inner, err := dion.NewClientTransport(room, tc, map[string]interface{}{"guests": cfg.DionGuests}, false)
		if err != nil {
			return nil, err
		}
		return transport.NewBatchedTransport(inner), nil
	case "ktalk":
		return transport.NewBatchedTransport(ktalk.NewTransport(room, nil, tc)), nil
	}
	_, relay, _ := strings.Cut(room, "#relay=")
	relay, _, _ = strings.Cut(relay, "&")
	if relay = strings.TrimSpace(relay); relay == "" || cfg.KeyToken == "" {
		return nil, fmt.Errorf("ok: the link must carry #relay=host:port and the profile its key token")
	}
	auth, cookies := cfg.OKAuthToken, cfg.OKCookies
	if cookies == "" && strings.ContainsAny(auth, "=;") {
		auth, cookies = "", auth
	}
	return okrelay.NewClientWithAuth(room, relay, cfg.KeyToken, auth, cookies, tc), nil
}

func (s *RawlineSession) Connected() bool { return s.trans.IsConnected() }

// PendingCaptcha is the page the provider wants passed, "" when nothing is pending.
func (s *RawlineSession) PendingCaptcha() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.captcha
}

// SubmitCookies hands a Cookie header from the browser to the transport, which reconnects with it.
func (s *RawlineSession) SubmitCookies(header string) error {
	provider, ok := s.raw.(transport.CookieProvider)
	if !ok {
		return fmt.Errorf("this transport does not take cookies")
	}
	s.mu.Lock()
	s.captcha = ""
	s.mu.Unlock()
	provider.ProvideCookies(header)
	return nil
}

// Listen opens the authenticated SOCKS5 listener.
func (s *RawlineSession) Listen(addr, user, pass string) error {
	s.server = socks5.NewSOCKS5Server(addr, s.tun)
	s.server.SetAuth(user, pass)
	if err := s.server.Bind(); err != nil {
		return err
	}
	go func() { _ = s.server.Start() }()
	return nil
}

func (s *RawlineSession) Stop() {
	if s.server != nil {
		_ = s.server.Close()
	}
	_ = s.trans.Stop()
	s.tun.Close()
}
