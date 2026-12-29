package rlios

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

func sudokuQueryVal(raw string) any {
	t := strings.TrimSpace(raw)
	var v any
	if json.Unmarshal([]byte(t), &v) == nil {
		return v
	}
	return t
}

func parseSudoku(link string) (Profile, error) {
	beforeFrag := strings.SplitN(link, "#", 2)[0]
	if !strings.Contains(beforeFrag, "@") {
		return Profile{}, errors.New("only Sudoku v2 is supported")
	}
	u, err := url.Parse(link)
	if err != nil {
		return Profile{}, err
	}
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if err != nil || host == "" || port < 1 || port > 65535 {
		return Profile{}, errors.New("invalid sudoku server address or port")
	}
	serverPub := ""
	privKey := ""
	if u.User != nil {
		serverPub = strings.TrimSpace(u.User.Username())
		if p, ok := u.User.Password(); ok {
			privKey = strings.TrimSpace(p)
		}
	}
	if serverPub == "" || privKey == "" {
		return Profile{}, errors.New("sudoku requires server_public_key and private_key")
	}
	out := map[string]any{
		"type":              "sudoku",
		"server":            host,
		"server_port":       port,
		"server_public_key": serverPub,
		"private_key":       privKey,
	}
	q := u.Query()
	if raw := q.Get("udp"); raw != "" {
		if s, ok := sudokuQueryVal(raw).(string); ok && (s == "on" || s == "off" || s == "force") {
			out["udp_mode"] = s
		}
	}
	if raw := q.Get("conns"); raw != "" {
		if f, ok := sudokuQueryVal(raw).(float64); ok && f >= 1 && f <= 256 {
			out["connections"] = int(f)
		}
	}
	if raw := q.Get("padding-rate"); raw != "" {
		if v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil && v >= 0 && v <= 1 {
			out["padding_rate"] = v
		}
	}
	if raw := q.Get("low-entropy"); raw != "" {
		if b, ok := sudokuQueryVal(raw).(bool); ok && b {
			out["table_type"] = "prefer_entropy"
		}
	}
	if raw := q.Get("httpht"); raw != "" {
		if obj, ok := sudokuQueryVal(raw).(map[string]any); ok {
			if enable, _ := obj["enable"].(bool); enable {
				hm := map[string]any{"enabled": true}
				if h, _ := obj["host"].(string); strings.TrimSpace(h) != "" {
					if hu, herr := url.Parse(strings.TrimSpace(h)); herr == nil && hu.Host != "" {
						hm["host"] = hu.Host
						if strings.EqualFold(hu.Scheme, "https") {
							out["tls"] = map[string]any{"enabled": true, "server_name": hu.Hostname()}
						}
					}
				}
				out["http_mask"] = hm
			}
		}
	}
	name := u.Fragment
	if name == "" {
		name = host
	}
	return Profile{
		Name:      name,
		Type:      "sudoku",
		Supported: true,
		Link:      link,
		Outbound:  out,
	}, nil
}
