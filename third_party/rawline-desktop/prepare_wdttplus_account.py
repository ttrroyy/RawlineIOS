"""WDTT Plus takes TURN of a bound VK account from Rawline's bridge: VK closed anonymous joins."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
creds = root / "creds.go"
source = creds.read_text(encoding="utf-8")
marker = "func fetchVkCreds(ctx context.Context, link string, streamID int) (fetchedTurnCredentials, error) {\n"
assert source.count(marker) == 1, "WDTT Plus credential fetcher changed"
if "rawlineAccountCreds" not in source:
    source = source.replace(marker, marker + "\tif creds, ok, err := rawlineAccountCreds(ctx, link, streamID); ok {\n\t\treturn creds, err\n\t}\n")
    creds.write_text(source, encoding="utf-8", newline="\n")
# Its proxies were made for one browser and close every connection past the 64th; here a whole device comes through them.
for name, old, new in (("proxy_server.go", "const proxyMaxClients = 64\n", "const proxyMaxClients = 1024\n"),
                       ("socks5_server.go", "clientSlots := make(chan struct{}, 64)\n", "clientSlots := make(chan struct{}, 1024)\n")):
    source = (root / name).read_text(encoding="utf-8")
    assert source.count(old) + source.count(new) == 1, f"WDTT Plus {name} changed"
    (root / name).write_text(source.replace(old, new), encoding="utf-8", newline="\n")
(root / "rawline_account.go").write_text('''package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	neturl "net/url"
	"os"
	"time"
)

// rawlineAccountCreds asks Rawline's bridge for the bound account's TURN; ok is false without a bound account.
func rawlineAccountCreds(ctx context.Context, link string, streamID int) (fetchedTurnCredentials, bool, error) {
	source := os.Getenv("RAWLINE_TURN_ACCOUNT_URL")
	if source == "" {
		return fetchedTurnCredentials{}, false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source+"?group="+neturl.QueryEscape(link), nil)
	if err != nil {
		return fetchedTurnCredentials{}, true, err
	}
	request.Header.Set("Authorization", "Bearer "+os.Getenv("RAWLINE_TURN_ACCOUNT_KEY"))
	response, err := (&http.Client{}).Do(request)
	if err != nil {
		return fetchedTurnCredentials{}, true, fmt.Errorf("bound account: %w", err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if response.StatusCode != http.StatusOK {
		return fetchedTurnCredentials{}, true, fmt.Errorf("bound account: %s", body)
	}
	var payload struct {
		User string   `json:"u"`
		Pass string   `json:"p"`
		URLs []string `json:"urls"`
	}
	if json.Unmarshal(body, &payload) != nil || payload.User == "" || payload.Pass == "" {
		return fetchedTurnCredentials{}, true, fmt.Errorf("bound account: invalid TURN")
	}
	var addrs []string
	for _, url := range payload.URLs {
		if normalized := normalizeTURNURL(url); normalized != "" {
			addrs = append(addrs, normalized)
		}
	}
	if len(addrs) == 0 {
		return fetchedTurnCredentials{}, true, fmt.Errorf("bound account: no TURN addresses")
	}
	log.Printf("[STREAM %d] [VK Auth] TURN from the bound account (urls=%d)", streamID, len(addrs))
	return fetchedTurnCredentials{Username: payload.User, Password: payload.Pass, ServerAddrs: addrs,
		Lifetime: 9 * time.Minute, Provider: "rawline-account"}, true, nil
}
''', encoding="utf-8", newline="\n")
