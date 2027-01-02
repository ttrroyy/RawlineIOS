package rlios

import (
	"errors"
	"net"
	"path/filepath"
	"regexp"
	"strings"
)

// A DPI bypass ("dpi") goes straight to the site and hides from the provider's filter on the way (RawlineCore's
// internal/dpi). It is a profile like any other with two limits: only what dials from this device meets the filter, so it
// is the first hop or none, and it measures nothing an auto selector could choose by.

func isBypass(p Profile) bool { return p.Type == "dpi" }

var bypassHost = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$`)

// bypassSpelling checks an imported or edited bypass and fills in what Rawline and RawlineMobile take as the default.
func bypassSpelling(obj map[string]any) error {
	delete(obj, "folder") // where this device keeps the strategies is not for a link to say
	engine := str(obj["engine"])
	switch engine {
	case "tgws":
		for _, k := range []string{"preset", "strategy", "disabled", "fake_sni"} {
			delete(obj, k)
		}
	case "zapret2", "byedpi":
		if str(obj["preset"]) == "" && strings.TrimSpace(str(obj["strategy"])) == "" {
			return errors.New("выберите готовую стратегию или впишите свою")
		}
		delete(obj, "cloudflare")
		delete(obj, "cloudflare_domains")
	default:
		return errors.New("неизвестный способ обхода: " + engine)
	}
	if engine != "zapret2" {
		for _, k := range []string{"driver", "game_filter", "ipset", "youtube", "hosts", "exclude_hosts"} {
			delete(obj, k)
		}
	} else if _, set := obj["driver"].(bool); !set {
		obj["driver"] = true
	}
	for _, k := range []string{"hosts", "exclude_hosts", "cloudflare_domains", "fake_sni"} {
		var names []any
		switch v := obj[k].(type) {
		case string:
			if v != "" {
				names = []any{v}
			}
		case []any:
			names = v
		}
		for _, name := range names {
			if !bypassHost.MatchString(str(name)) {
				return errors.New("это не имя сайта: " + str(name))
			}
		}
		if len(names) == 0 {
			delete(obj, k)
		}
	}
	return nil
}

var errBypassInSelector = errors.New("обход DPI не может быть в автовыборе: он не сервер, и выбирать между ним и серверами по пингу нельзя. Поставьте его первым в цепочку или выберите в правиле маршрутизации")

func bypassHopError(p Profile) error {
	return hopError("Обход DPI «" + firstNonEmpty(p.Name, "DPI") + "» может быть только первым в цепочке: он меняет то, что видит ваш провайдер.")
}

// beforeServer is the bypass in front of a server, whose address is on no list of blocked ones.
func beforeServer(p Profile) Profile {
	if isBypass(p) && str(p.Outbound["engine"]) == "zapret2" {
		p.Outbound = copyMap(p.Outbound)
		p.Outbound["ipset"] = "any"
	}
	return p
}

// resolveBypassRemotely: the provider's resolver lies about blocked names. The remote one is reached through the bypass
// itself, which is a loop only when it is given by a name.
func (s *proxySet) resolveBypassRemotely(p Profile, remoteDNS map[string]any) {
	if !isBypass(p) || str(remoteDNS["detour"]) != tagProxy || net.ParseIP(str(remoteDNS["server"])) == nil {
		return
	}
	for _, item := range s.outbounds {
		if out, _ := item.(map[string]any); out["tag"] == tagProxy && out["type"] == "dpi" && out["domain_resolver"] == nil {
			out["domain_resolver"] = map[string]any{"server": tagDNSRemote}
		}
	}
}

// bypassFolder holds the downloaded strategies: the folder "dpi" of the extension's working directory (AppGroup.workingPath),
// which the app's own tests and screens share. Empty without the app group: the built-in strategies alone.
func bypassFolder() string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(filepath.Clean(dataDir)), "work", "dpi")
}
