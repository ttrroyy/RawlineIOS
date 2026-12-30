package rlios

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// transportHealth is RawlineMobile's NativeTransportHealth: it reads a native transport's output lines for its
// connection stage and worker count, and decides, as the original apps' watchdogs do, when a transport has lost
// its connection (restart it) or never authenticates (wrong password: stop). Only lifecycle markers are read;
// URLs, hashes and captcha tokens never become status text.
type transportHealth struct {
	mu                  sync.Mutex
	clock               func() time.Time
	minimumRecoveryPeak int
	freeTurn            bool

	startedAt, zeroSince, lastStats, zeroEventAt, serverRestartAt time.Time
	everActive, statsSeen                                         bool
	peak, wrapTimeouts                                            int
	workers                                                       *int
	transientFailure, credentialsFailed, exited, callGone         bool
	fatal                                                         string
	stage                                                         string
}

// Stages as the app shows them (NativeConnectionStage).
const (
	stagePreparing    = "preparing"
	stageAuthorizing  = "authorizing"
	stageCaptcha      = "captcha"
	stageWaitingVK    = "waiting_vk"
	stageConnecting   = "connecting"
	stageHandshake    = "handshake"
	stageWorkers      = "workers"
	stageConnected    = "connected"
	stageReconnecting = "reconnecting"
)

var (
	healthCaptchaFailure = regexp.MustCompile(`(?i)капча не решена|ошибка решения капчи|автоцепочка не прошла|captcha (?:chain )?failed|captcha attempts exhausted|webview captcha (?:failed|timed out)`)
	healthCaptchaSolved  = regexp.MustCompile(`(?i)Smart Captcha решена|решила капчу|решил капчу|Капча решена|solve succeeded`)
	healthActive         = regexp.MustCompile(`(?i)(?:Активных:\s*|\bactive=)([0-9]+)`)
	healthFlood          = regexp.MustCompile(`error_code[\s:=]+9\b`)
)

func newTransportHealth(kind string, clock func() time.Time) *transportHealth {
	if clock == nil {
		clock = time.Now
	}
	now := clock()
	return &transportHealth{clock: clock, minimumRecoveryPeak: 9, freeTurn: kind == "freeturn",
		startedAt: now, zeroSince: now, lastStats: now, stage: stagePreparing}
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

func (h *transportHealth) accept(line string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock()
	if !h.freeTurn || strings.HasPrefix(line, "[FreeTurn] phase=") {
		if m := healthActive.FindStringSubmatch(line); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil {
				if n == 0 && (h.workers == nil || *h.workers != 0) {
					h.zeroSince = now
				}
				h.workers = &n
				h.lastStats, h.statsSeen = now, true
				if n > 0 {
					h.everActive, h.wrapTimeouts = true, 0
				}
			}
		}
	}
	if h.workers != nil && *h.workers > h.peak {
		h.peak = *h.workers
	}
	if strings.Contains(line, "[CSQTT diagnostic] ACTIVE_ZERO") || strings.Contains(line, "[MRTT diagnostic] ACTIVE_ZERO") {
		zero := 0
		h.workers, h.zeroEventAt = &zero, now
	}
	if strings.Contains(line, "[CSQTT diagnostic] SERVER_RESTART") || strings.Contains(line, "[MRTT diagnostic] SERVER_RESTART") {
		h.serverRestartAt = now
	}
	if containsFold(line, "WRAP_AUTH_TIMEOUT") {
		if h.active() > 0 {
			h.wrapTimeouts = 0
		} else {
			h.wrapTimeouts++
		}
	}
	if strings.Contains(line, "[READY]") || strings.Contains(line, "[CSQTT diagnostic] READY") || strings.Contains(line, "[MRTT diagnostic] READY") ||
		containsFold(line, "socks5 listening") || containsFold(line, "socks5 server listening") ||
		containsFold(line, "proxy listening") || containsFold(line, "tunnel ready") ||
		containsFold(line, "session established") || containsFold(line, "dtls connected") {
		n := max(1, h.active())
		h.workers = &n
		h.everActive, h.wrapTimeouts = true, 0
	}
	if strings.HasPrefix(line, "transport stopped:") {
		h.exited = true
	}
	if unavailableCall(line) {
		h.callGone = true
	}
	if h.fatal == "" {
		h.fatal = startupFailure(line)
	}
	flood := containsFold(line, "Flood control") || healthFlood.MatchString(line)
	if flood || healthCaptchaFailure.MatchString(line) || containsFold(line, "timeout") || containsFold(line, "timed out") ||
		containsFold(line, "connection reset") || containsFold(line, "network is unreachable") {
		h.transientFailure = true
	}
	if containsFold(line, "Ошибка кредов") {
		h.credentialsFailed = true
	}
	switch {
	case h.active() > 0:
		h.stage = stageConnected
	case flood:
		h.stage = stageWaitingVK
	case strings.HasPrefix(line, "CAPTCHA_SOLVE|") || strings.Contains(line, "Решаю VK Smart Captcha") || containsFold(line, "решение капчи"):
		h.stage = stageCaptcha
	case healthCaptchaSolved.MatchString(line), containsFold(line, "Запрос кредов"), containsFold(line, "VK Auth"):
		h.stage = stageAuthorizing
	case strings.Contains(line, "DTLS ОК") || strings.Contains(line, "[DTLS] Соединение установлено") || strings.Contains(line, "[ПРЯМОЙ]"):
		h.stage = stageWorkers
	case strings.Contains(line, "Relay:") || strings.Contains(line, "[DTLS] Рукопожатие"):
		h.stage = stageHandshake
	case strings.Contains(line, "TURN TCP") || strings.Contains(line, "TURN UDP") || strings.Contains(line, "Креды OK") ||
		strings.Contains(line, "Первые креды") || strings.Contains(line, "[WRAP]") || strings.Contains(line, "[TURN]"):
		h.stage = stageConnecting
	case h.workers != nil && *h.workers == 0:
		h.stage = stageReconnecting
	}
	return h.stage
}

func (h *transportHealth) active() int {
	if h.workers == nil {
		return 0
	}
	return *h.workers
}

// wrongPassword: three WRAP timeouts and no worker ever up after 30 s (the original watchdog's verdict).
func (h *transportHealth) wrongPassword(captchaWaiting bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !captchaWaiting && !h.everActive && h.wrapTimeouts >= 3 && h.clock().Sub(h.startedAt) > 30*time.Second
}

// needsRestart is NativeTransportHealth.needsRestart for a running transport (starting=false), plus a
// transport that stopped on its own.
func (h *transportHealth) needsRestart(captchaWaiting bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock()
	if h.exited {
		return true
	}
	// FreeTurn's session owns recovery while it runs, zero active streams included.
	if h.freeTurn {
		return false
	}
	if captchaWaiting {
		h.zeroSince, h.lastStats = now, now
		return false
	}
	if !h.serverRestartAt.IsZero() && now.Sub(h.serverRestartAt) >= 4*time.Second {
		return true
	}
	if !h.zeroEventAt.IsZero() && h.peak >= h.minimumRecoveryPeak && h.active() < h.peak && now.Sub(h.zeroEventAt) >= 4*time.Second {
		return true
	}
	if h.active() >= h.peak {
		h.zeroEventAt = time.Time{}
	}
	if h.active() > 0 {
		h.zeroSince = now
		// Workers report every few seconds; silence means a hung client (only clients that report stats).
		return h.statsSeen && now.Sub(h.startedAt) > 120*time.Second && now.Sub(h.lastStats) > 90*time.Second
	}
	// Never restart just because no user traffic flows.
	return now.Sub(h.zeroSince) >= 90*time.Second && h.workers != nil && *h.workers == 0
}

// resumed forgets the time the extension spent frozen (iOS sleep, or a suspended process): the
// silence was the freeze, not a dead connection. TURN allocations and DTLS sessions outlive short
// freezes, so restarting the transport for them only costs a fresh VK login and maybe a captcha
// (vk-turn-proxy-ios ignores sleep() for the same reason). A connection that really died shows
// itself again within the usual thresholds, counted from now.
func (h *transportHealth) resumed() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock()
	h.zeroSince = now
	if h.statsSeen {
		h.lastStats = now
	}
}

// status is what the app shows: the stage and the workers the client last reported (-1 before a report).
func (h *transportHealth) status() (string, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.workers == nil {
		return h.stage, -1
	}
	return h.stage, *h.workers
}

// failure is the server's refusal the transport reported, after which retrying does not help.
func (h *transportHealth) failure() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.fatal
}

// unavailableCallSeen: the VK call behind the current hash is gone (qWDTT rotates its hashes on restart).
func (h *transportHealth) unavailableCallSeen() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.callGone
}
