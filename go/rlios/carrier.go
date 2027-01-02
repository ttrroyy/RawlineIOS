package rlios

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Carrier is the in-process replacement for the native client processes RawlineMobile starts
// (libqwdtt.so, libmrtt.so, libfreeturn.so, ...). An iOS Network Extension cannot spawn processes, so
// every transport is linked into this one Go framework (one Go runtime per process) and started on
// goroutines. A carrier serves SOCKS5 on the loopback address in its spec; the config builder points
// a sing-box socks outbound at it, as CarrierPlan does on Android.
type Carrier interface {
	Start(ctx context.Context, spec CarrierSpec, log func(string)) error
	// Send writes one control line, as RawlineMobile writes to the child's stdin.
	Send(line string) error
	Close() error
}

// CarrierSpec is one native transport of a run config: its private bridge config (the JSON
// RawlineMobile's privateConfig() writes for the child process) and the SOCKS bridge it serves.
type CarrierSpec struct {
	Kind   string         `json:"kind"`
	Tag    string         `json:"tag"`
	Config map[string]any `json:"config"`
	User   string         `json:"user"`
	Pass   string         `json:"pass"`
	// Account names the bound account the transport runs on ("vk"); empty when it needs none.
	Account string `json:"account,omitempty"`
	// Filled by AssignBridgePorts in the process that runs it.
	SOCKSPort int `json:"socks_port,omitempty"`
	UDPPort   int `json:"udp_port,omitempty"`
}

type CarrierFactory func() Carrier

var (
	carrierAccess sync.Mutex
	carriers      = map[string]CarrierFactory{}
)

// RegisterCarrier is called from each transport's init (files carrier_<name>_core.go).
func RegisterCarrier(kind string, factory CarrierFactory) {
	carrierAccess.Lock()
	defer carrierAccess.Unlock()
	carriers[kind] = factory
}

func carrierLinked(kind string) bool {
	carrierAccess.Lock()
	defer carrierAccess.Unlock()
	_, ok := carriers[kind]
	return ok
}

func newCarrier(kind string) (Carrier, error) {
	carrierAccess.Lock()
	defer carrierAccess.Unlock()
	factory, ok := carriers[kind]
	if !ok {
		return nil, fmt.Errorf("transport %s is not linked into this build", kind)
	}
	return factory(), nil
}

// LinkedCarriers lists the native transports compiled into this build, comma-separated (for About).
func LinkedCarriers() string {
	carrierAccess.Lock()
	defer carrierAccess.Unlock()
	kinds := make([]string, 0, len(carriers))
	for kind := range carriers {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	return strings.Join(kinds, ",")
}

// PrivateConfig is the bridge config the transport reads, as RawlineMobile's privateConfig()
// writes it: the profile's settings plus this launch's loopback ports and SOCKS credentials.
func (c CarrierSpec) PrivateConfig() map[string]any {
	out := copyMap(c.Config)
	out["listen"] = "127.0.0.1:" + strconv.Itoa(c.UDPPort)
	out["socks"] = "127.0.0.1:" + strconv.Itoa(c.SOCKSPort)
	out["socks_user"] = c.User
	out["socks_pass"] = c.Pass
	delete(out, wdttEngine)
	delete(out, wdttPlusForm)
	if c.Kind == "csqtt" {
		// The profile's form changes the version alone: it decides which client runs.
		if variant, ok := csqttVariants[str(out["csqtt_version"])]; ok {
			out["protocol_variant"] = variant
		}
	}
	return out
}

// vkCaptchaDomains are the hosts of the captcha pages native transports ask the app to show (VK's,
// and Yandex SmartCaptcha for OpenFlux) and their assets, as RawlineMobile's MobileCaptchaController
// loads them. They go direct while a native transport runs: its bridge may wait for that captcha.
var vkCaptchaDomains = []string{"vk.com", "vk.ru", "vk.me", "vkontakte.ru", "vkuser.net", "userapi.com",
	"vk-cdn.net", "vkuseraudio.net", "mycdn.me", "okcdn.ru",
	"yandex.ru", "yandex.net", "yandex.com", "ya.ru", "yastatic.net", "yandexcloud.net"}

var maxGroupRe = regexp.MustCompile(`^-?[0-9]{1,64}$`)

// turnKinds are the transports that go through a TURN relay: each takes it from any service (bindAccount).
var turnKinds = map[string]bool{"mrtt": true, "qwdtt": true, "wdttplus": true, "csqtt": true, "freeturn": true}

// helperTURN gives a transport its TURN account, and points a CSQTT or FreeTurn at the TURN helper (qwdtt's turn_account.go), which hands out relays of
// any service in one form; their own call links are then only placeholders.
func helperTURN(spec *CarrierSpec, account map[string]any) {
	spec.Config["turn_account"] = account
	switch spec.Kind {
	case "mrtt":
		// An account chosen for the server stands in for the server's own: the client takes one of the two.
		delete(spec.Config, "binding")
	case "csqtt":
		// The client takes TURN from the bridge (csqtt_turn_account.py); its one "hash" only names the call set.
		spec.Config["hashes"], spec.Config["hash_source"], spec.Config["vk_anon_path"] = []any{"rawlinevkteamsguest"}, "manual", "vkcalls"
		delete(spec.Config, "vk_access_token")
	case "freeturn":
		spec.Config["teams"], spec.Config["vk_token"] = true, ""
		if core, ok := spec.Config["core"].(map[string]any); ok {
			if vk, ok := core["vk"].(map[string]any); ok {
				if links, _ := vk["links"].([]any); len(links) == 0 || links[0] == "" {
					vk["links"] = []any{"https://vk.com/call/join/vkteams"}
				}
			}
		}
	}
}

// bindAccount gives a transport the TURN account chosen for it: MRTT, qWDTT and WDTT Plus read turn_account,
// CSQTT and FreeTurn go to the TURN helper; on a VK account FreeTurn reads vk_token and CSQTT makes the calls
// itself (as RawlineMobile's launch configs carry them).
func bindAccount(spec *CarrierSpec, settings Settings) error {
	if core, _ := spec.Config["core"].(map[string]any); spec.Account == "" || spec.Kind == "freeturn" && str(core["provider"]) == "direct" {
		return nil // no relay, no account
	}
	if spec.Account == "teams" {
		// VK Teams guest calls: TURN without an account or hashes (RawlineMobile's CarrierPlan "teams").
		delete(spec.Config, "turn_account")
		switch spec.Kind {
		case "mrtt":
			delete(spec.Config, "binding")
			spec.Config["teams"] = true
		case "qwdtt", "wdttplus":
			spec.Config["vk_auth"], spec.Config["hashes"] = "teams", []any{}
		case "csqtt", "freeturn":
			helperTURN(spec, map[string]any{"provider": "teams"})
		default:
			return fmt.Errorf("%s: VK Teams is not supported", spec.Kind)
		}
		return nil
	}
	if spec.Account == "max" {
		m := settings.MAXAccount
		if !turnKinds[spec.Kind] {
			return fmt.Errorf("%s: a MAX account is not supported", spec.Kind)
		}
		if m == nil || len(m.Token) < 32 || !maxGroupRe.MatchString(m.Group) || len(m.DeviceID) < 4 ||
			strings.ContainsAny(m.Token+m.DeviceID, " \t\r\n|") {
			return fmt.Errorf("%s: привяжите аккаунт MAX (Изменить сервер → Добавить TURN аккаунт)", spec.Kind)
		}
		account := map[string]any{"provider": "max", "token": m.Token, "device_id": m.DeviceID, "group_id": m.Group}
		if len(m.UserAgent) > 0 {
			account["user_agent"] = m.UserAgent
		}
		if len(m.Renewal) > 0 {
			account["renewal"] = m.Renewal
		}
		// qWDTT and WDTT Plus on the account name no hashes and no guest sign-in of their own.
		if spec.Kind == "qwdtt" || spec.Kind == "wdttplus" {
			spec.Config["hashes"] = []any{}
			delete(spec.Config, "vk_auth")
		}
		helperTURN(spec, account)
		return nil
	}
	vk := settings.VKAccount
	if spec.Account != "vk" {
		return fmt.Errorf("%s: account %q is not supported", spec.Kind, spec.Account)
	}
	if vk == nil || vk.Token == "" || vk.DeviceID == "" || strings.ContainsAny(vk.Token+vk.DeviceID, " \t\r\n|") {
		return fmt.Errorf("%s: привяжите аккаунт VK (Изменить сервер → Добавить TURN аккаунт)", spec.Kind)
	}
	switch spec.Kind {
	case "freeturn":
		spec.Config["vk_token"] = vk.Token
	case "csqtt":
		// CSQTT's Auto JS source: calls made with the account's own access token.
		spec.Config["vk_access_token"], spec.Config["hash_source"], spec.Config["vk_anon_path"] = vk.Token, "auto_js", "auto_js"
	default:
		if spec.Kind == "qwdtt" || spec.Kind == "wdttplus" {
			delete(spec.Config, "vk_auth")
		}
		helperTURN(spec, map[string]any{"provider": "vk", "token": vk.Token, "device_id": vk.DeviceID})
	}
	return nil
}
