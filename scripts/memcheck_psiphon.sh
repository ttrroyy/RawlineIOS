#!/usr/bin/env bash
# CI on Linux: what the extension holds with Psiphon running inside it, against the real servers. WARP alone first, then
# the region with direct traffic, then everything through Psiphon.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CORE="$RUNNER_TEMP/Rawline/core"
# The extension's own bridge, without what makes it a part of rlios.
python3 - "$ROOT/go/rlios/psiphon_ios_core.go" "$CORE/cmd/memcheck/psiphon_bridge.go" <<'PY'
import sys
from pathlib import Path
text = Path(sys.argv[1]).read_text(encoding="utf-8")
for old, new in [("//go:build rlios_core && ios\n", "//go:build memcheck_psiphon\n"), ("package rlios\n", "package main\n"),
                 ('\t"RawlineCore/internal/psiphon"\n\n', ""), ("func init() {\n\tpsiphon.RegisterIOSBridge(&inProcessPsiphonBridge{})\n}\n", "")]:
    assert text.count(old) == 1, old
    text = text.replace(old, new)
Path(sys.argv[2]).write_text(text, encoding="utf-8", newline="\n")
PY
cd "$CORE"
# Only Linux builds this one, and Psiphon's version of it does not fit the core's vishvananda/netlink.
GOFLAGS=-mod=mod go get github.com/tailscale/netlink@v1.1.1-0.20240822203006-4d49adab4de7
TAGS=memcheck,memcheck_psiphon,with_quic,with_wireguard,with_utls,with_clash_api,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0,with_purego,with_low_memory,with_sstp
CGO_ENABLED=0 GOFLAGS=-mod=mod go build -ldflags=-checklinkname=0 -tags "$TAGS" -o "$RUNNER_TEMP/psiphoncheck" ./cmd/memcheck
echo never | sudo tee /sys/kernel/mm/transparent_hugepage/enabled > /dev/null
failed=0
for mode in warp region through; do
  for try in 1 2 3; do
    if LIMIT_MB=50 "$RUNNER_TEMP/psiphoncheck" psiphon "$mode" 2>&1 | grep -v '"noticeType"'; then ok=1; break; fi
    ok=0 # their servers are not ours: a try can fail for reasons of theirs
  done
  [ $ok = 1 ] || failed=1
done
exit $failed
