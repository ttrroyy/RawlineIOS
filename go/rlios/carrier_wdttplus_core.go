//go:build rlios_core && darwin

package rlios

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"RawlineCore/carriers/qwdtt"
	"RawlineCore/carriers/wdttplus"
)

// WDTT Plus (TARVIS) runs its own go_client as its app runs it: flags, then the hashes and password on
// stdin as START_CONFIG (RawlineMobile's WdttPlus.privateConfig and CarrierProcess).
func init() {
	RegisterCarrier("wdttplus", func() Carrier {
		return &programCarrier{kind: "wdttplus", run: wdttplus.Run, launch: wdttPlusLaunch, prepare: wdttPlusAccount}
	})
}

// wdttPlusAccount serves a bound VK/MAX account's TURN on loopback to the client, as RawlineMobile's
// TurnAccountHelper does with `libqwdtt.so -turn-account-config`; the client finds it through the environment
// (Rawline desktop's prepare_wdttplus_account.py patch). One WDTT Plus runs per tunnel, so the variables are its own.
func wdttPlusAccount(ctx context.Context, cfg map[string]any) (func(), error) {
	account, ok := cfg["turn_account"].(map[string]any)
	if !ok {
		// Hashes only: no helper of another transport may stand in for them.
		clearTurnAccountEnv()
		return func() {}, nil
	}
	data, _ := json.Marshal(account)
	address, key, err := qwdtt.ServeAccountTURN(ctx, data)
	if err != nil {
		return nil, fmt.Errorf("Аккаунт не выдал TURN для WDTT Plus: %w", err)
	}
	return setTurnAccountEnv(address, key), nil
}

func wdttPlusLaunch(cfg map[string]any) ([]string, string, error) {
	var hashes []string
	if list, ok := cfg["hashes"].([]any); ok {
		for _, h := range list {
			if s, _ := h.(string); s != "" {
				hashes = append(hashes, s)
			}
		}
	}
	password, device := str(cfg["password"]), str(cfg["device_id"])
	workers := min(108, max(9, int(num(cfg["workers"]))/9*9))
	_, account := cfg["turn_account"].(map[string]any)
	// VK Teams guest calls (bindAccount's "teams"): no hashes at all, -vk-teams=true (WdttPlus.privateConfig).
	teams := str(cfg["vk_auth"]) == "teams"
	if teams {
		hashes = nil
	} else if account {
		// With the bound account, one call per nine workers, four at most, named as Android names them (WdttPlus.privateConfig).
		hashes = nil
		for i := 1; i <= min(4, (workers+8)/9); i++ {
			hashes = append(hashes, "account-group-"+strconv.Itoa(i))
		}
	}
	if (len(hashes) == 0 && !teams) || password == "" || device == "" || strings.ContainsAny(password+device, "\r\n") {
		return nil, "", errors.New("wdttplus: the profile needs its «Первый мессенджер Пашки» hashes, password and device id")
	}
	boolFlag := func(key string, def bool) string {
		if v, ok := cfg[key].(bool); ok {
			return strconv.FormatBool(v)
		}
		return strconv.FormatBool(def)
	}
	info, _ := json.Marshal(map[string]any{"name": "iPhone", "manufacturer": "Apple", "brand": "Apple", "model": "iPhone",
		"app_version": "Rawline iOS"})
	args := []string{"-peer", str(cfg["peer"]), "-startup-config-stdin=true",
		"-n", strconv.Itoa(workers), "-listen", str(cfg["listen"]),
		"-transport-experiment", "auto", "-mode", "socks5",
		"-socks-listen", str(cfg["socks"]), "-socks-udp=true", "-socks-auth=true",
		"-fingerprint", firstNonEmpty(str(cfg["fingerprint"]), "firefox"), "-client-ids", firstNonEmpty(str(cfg["client_ids"]), "6287487,8202606"),
		"-vkcalls-preflight=" + boolFlag("vkcalls_preflight", true), "-turn-stream-first=" + boolFlag("tcp_only", false),
		"-connection-udp-backoff=0", "-rt-masque=" + boolFlag("rt_masque", false),
		"-device-id", device, "-device-info", string(info), "-config-first-start=true"}
	masque, err := wdttPlusMasqueArgs(cfg, ".") // the working directory, like the Teams state below
	if err != nil {
		return nil, "", err
	}
	args = append(args, masque...)
	if teams {
		args = append(args, "-vk-teams=true")
	}
	if sni := str(cfg["turn_sni"]); sni != "" {
		args = append(args, "-turn-sni", sni)
	}
	if len(hashes) > 1 {
		args = append(args, "-hash-fallback=true")
	}
	args = append(args, "-captcha-mode", firstNonEmpty(str(cfg["captcha_mode"]), "auto"))
	startConfig := map[string]any{"vk_hashes": strings.Join(hashes, ","), "connection_password": password,
		"custom_vk_client_id": "", "custom_vk_client_secret": "",
		"socks_username": str(cfg["socks_user"]), "socks_password": str(cfg["socks_pass"])}
	if teams {
		// The Teams session is kept per server, device and password, as CarrierProcess does on Android:
		// in the working directory (the app group container, NewTunnel's Chdir).
		peer := str(cfg["peer"])
		id := sha256.Sum256([]byte("wdttplus/teams/id\x00" + peer + "\x00" + device + "\x00" + password))
		secret := sha256.Sum256([]byte("wdttplus/teams/key\x00" + device + "\x00" + password + "\x00" + peer))
		dir, err := filepath.Abs(filepath.Join("wdttplus", "teams"))
		if err == nil {
			err = os.MkdirAll(dir, 0o700)
		}
		if err != nil {
			return nil, "", fmt.Errorf("wdttplus: «Первый мессенджер Пашки» Teams state: %w", err)
		}
		startConfig["teams_store"] = filepath.Join(dir, hex.EncodeToString(id[:16])+".enc")
		startConfig["teams_key"] = base64.RawURLEncoding.EncodeToString(secret[:])
	}
	start, err := json.Marshal(startConfig)
	if err != nil {
		return nil, "", fmt.Errorf("wdttplus: %w", err)
	}
	return args, "START_CONFIG|" + base64.RawURLEncoding.EncodeToString(start), nil
}
