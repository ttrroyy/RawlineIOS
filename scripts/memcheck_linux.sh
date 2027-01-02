#!/usr/bin/env bash
# CI on Linux: builds go/memcheck and the servers it needs into $RUNNER_TEMP/servers, where the Rust parts already are
# (build_memcheck_rust.sh), and runs it. iOS ends the extension at 50 MB: 40 paused downloads, then running ones, over
# every kind of transport. $PART of $PARTS is the share of this runner.
set -euo pipefail
trap 'echo "line $LINENO: $BASH_COMMAND" >&2; cat "$RUNNER_TEMP/aivpn.out" 2>/dev/null || true' ERR
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CORE_DIR="$RUNNER_TEMP/Rawline"
export CGO_ENABLED=0 SERVERS="$RUNNER_TEMP/servers"
cd "$CORE_DIR/core"
TAGS=memcheck,with_quic,with_wireguard,with_utls,with_clash_api,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0,with_purego,with_low_memory,with_sstp
go build -ldflags=-checklinkname=0 -tags $TAGS -o "$SERVERS/memcheck" ./cmd/memcheck
# Sudoku's server, of the version the client is of.
go -C "$(go list -m -f '{{.Dir}}' github.com/SUDOKU-ASCII/tsudoku)" build -o "$SERVERS/tsudoku" ./cmd/tsudoku
# AIVPN is a library of Rust, so this one has cgo.
CGO_ENABLED=1 CGO_LDFLAGS="-L$SERVERS -laivpn_core -Wl,-rpath,$SERVERS" go build -ldflags=-checklinkname=0 -tags $TAGS,memcheck_aivpn -o "$SERVERS/memcheck-aivpn" ./cmd/memcheck
# The relay transports' own servers, of the commits prepare_core_ios.sh took the clients from.
SRC="$CORE_DIR/.rlios-src"
export GOTOOLCHAIN=auto # some of them ask for a newer Go than the core has
go -C "$SRC/mrtt" build -o "$SERVERS/mrtt" ./server
go -C "$SRC/wdttplus" build -o "$SERVERS/wdttplus" .
go -C "$SRC/free-turn-proxy" build -o "$SERVERS/freeturn" ./cmd/server
go -C "$SRC/fedarisha" build -o "$SERVERS/s3bypass" ./main
go -C "$SRC/openflux" build -o "$SERVERS/openflux" .
# Its server refuses what is not on the Internet, and the check's address is not.
sed -i 's/UnsafeAllowPrivateTargets: cfg.UnsafeAllowPrivateTargets,/UnsafeAllowPrivateTargets: true,/' "$SRC/olcrtc/internal/app/session/run.go"
go -C "$SRC/olcrtc" build -o "$SERVERS/olcrtc" ./cmd/olcrtc
go -C "$SRC/dnstun" build -o "$SERVERS/vaydns" ./vaydns-server
sudo apt-get update -qq && sudo apt-get install -y -qq ocserv > /dev/null
sudo systemctl disable --now ocserv.socket ocserv.service 2>/dev/null || true
printf 'pw\npw\n' | ocpasswd -c "$SERVERS/ocserv.passwd" u
chmod +x "$SERVERS"/*
ln -s "$(command -v ocserv || echo /usr/sbin/ocserv)" "$SERVERS/ocserv"
(umask 077; head -c 32 /dev/urandom > "$SERVERS/aivpn.key")
echo '{"network_config":{"server_vpn_ip":"10.88.0.1","prefix_len":24,"mtu":"auto","keepalive_secs":8,"ipv6_enabled":false,"ipv6_prefix":"fd10:cafe::/48"},"mask_dir":"'"$SERVERS/masks"'"}' > "$SERVERS/aivpn.json"
sudo "$SERVERS/aivpn-server" --listen 203.0.113.1:443 --server-ip 203.0.113.1 --config "$SERVERS/aivpn.json" --key-file "$SERVERS/aivpn.key" --clients-db "$SERVERS/aivpn-clients.json" --audit-log "$RUNNER_TEMP/aivpn-audit.log" --add-client memcheck > "$RUNNER_TEMP/aivpn.out" 2>&1 || cat "$RUNNER_TEMP/aivpn.out"
grep -oE 'aivpn://[A-Za-z0-9_=+/-]+' "$RUNNER_TEMP/aivpn.out" | head -1 > "$SERVERS/aivpn.link"
# They open TUN interfaces, and need an address that is not the loopback.
sudo ip addr add 203.0.113.1/32 dev lo
bash "$ROOT/scripts/jitsi_for_memcheck.sh" "$SERVERS"
# iOS has no huge pages, which count whole when a part of one is written.
echo never | sudo tee /sys/kernel/mm/transparent_hugepage/enabled > /dev/null
# What the core holds before anything runs (Go's tables of the packages), and what the ones nearest to the limit hold.
case "${PART:-0}" in
0)
  (GODEBUG=inittrace=1 "$SERVERS/memcheck" none "$RUNNER_TEMP" x 1 1 2>&1 || true) |
    awk '/^init /{print $8, $2; sum += $8} END {print sum, "all of them"}' | sort -rn | sed -n 1,30p
  nearest=("xhttp h3" "mrtt 100 udp") ;;
1) nearest=("cottendns" "s3 bypass") ;;
2) nearest=("sstp" "vless mkcp") ;;
*) nearest=("csqtt 2.1.9 100" "auto-select 30 xhttp") ;;
esac
for name in "${nearest[@]}"; do
  sudo env GODEBUG=memprofilerate=65536 ONLY="$name" EXACT=1 PART=0 PARTS=1 HEAP="$RUNNER_TEMP/heap" DETAIL=1 SERVERS="$SERVERS" "$SERVERS/memcheck" || true
  for when in idle paused peak; do
    echo "heap of $name, $when"
    # Pools and the runtime hidden: what is theirs goes to who asked.
    go tool pprof -top -nodecount=40 -hide='^sync\.|^runtime\.|common/buf\.|bytespool' -sample_index=inuse_space "$SERVERS/memcheck" "$RUNNER_TEMP/heap.$when" 2>/dev/null | sed -n 5,46p || true
  done
done
# The speed over uneven relays, one download with nothing beside it: the packets as they come, then in order.
if [ "${PART:-0}" = 0 ]; then
  for hold in 1ns off; do
    echo "speed over uneven relays, $([ $hold = off ] && echo "packets in order" || echo "packets as they come"):"
    sudo env ONLY=" uneven" MEMCHECK_HOLD=$hold STALLED=0 UDP=0 DOWN=1 SECONDS=6 PARALLEL=1 PART=0 PARTS=1 SERVERS="$SERVERS" "$SERVERS/memcheck" || true
  done
  # And why: each second of it, the sender's view, and with the windows of a computer.
  for window in "" 1024,8192; do
    for name in "mrtt 9 udp" "mrtt 9 udp uneven" "qwdtt 9" "qwdtt 9 uneven" "csqtt 2.5.3 10 uneven" "wdtt plus 18 uneven" "freeturn 12" "wireguard" "vless raw tls"; do
      echo "one download, ${window:-our windows}:"
      sudo env ONLY="$name" EXACT=1 TRACE=1 MEMCHECK_WINDOW=$window STALLED=0 UDP=0 DOWN=1 SECONDS=8 PART=0 PARTS=1 SERVERS="$SERVERS" "$SERVERS/memcheck" || true
    done
  done
  echo "all samples:"
fi
sudo env LIMIT_MB=50 PARALLEL=2 PART="${PART:-0}" PARTS="${PARTS:-1}" SERVERS="$SERVERS" SSL_CERT_FILE="$SERVERS/jitsi-ca.pem" "$SERVERS/memcheck"
