#!/bin/bash
# Prepares a RawlineCore checkout (ttrroyy/Rawline, core/) for the iOS bind: adds the darwin
# platform helpers to core/mobile, applies the REALITY overlay the Android build uses and copies the
# rlios package in. Usage: prepare_core_ios.sh <Rawline checkout>
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RAWLINE=${1:?Rawline checkout}
CORE="$RAWLINE/core"

test -f "$CORE/mobile/sys_other.go"
sed -i.bak 's|^//go:build !linux$|//go:build !linux \&\& !darwin|' "$CORE/mobile/sys_other.go"
rm -f "$CORE/mobile/sys_other.go.bak"
grep -q '^//go:build !linux && !darwin$' "$CORE/mobile/sys_other.go"
cp "$ROOT/go/patches/mobile/"*.go "$CORE/mobile/"

rm -rf "$CORE/rlios"
mkdir -p "$CORE/rlios"
find "$ROOT/go/rlios" -maxdepth 1 -name '*.go' ! -name '*_test.go' -exec cp {} "$CORE/rlios/" \;
cp "$ROOT/go/rlios/rulesets.txt" "$CORE/rlios/"
cp -R "$ROOT/go/rlios/deployassets" "$ROOT/go/rlios/subcrypto" "$ROOT/go/rlios/routeprofiles" "$CORE/rlios/"

# The core patches of the Android RawlineCore.aar build, in its order (.github/actions/rawline-core
# of RawlineMobile): TrustTunnel fallback + mobile APIs, SOCKS UDP isolation, WireGuard obfuscators /
# Phobos / IPsec, WARP registration through the live core.
PY=${PYTHON:-python3}
PATCHES="$ROOT/third_party/rawlinemobile/scripts"
"$PY" "$PATCHES/patch_mobile_trusttunnel.py" "$CORE"
"$PY" "$PATCHES/patch_mobile_socks.py" "$CORE"
"$PY" "$PATCHES/patch_mobile_xray_socks.py" "$CORE"
"$PY" "$PATCHES/patch_mobile_obfs.py" "$CORE"
"$PY" "$PATCHES/patch_mobile_warp.py" "$CORE"
# iOS: UnderNetworkExtension (oom-killer in NE mode, MTU 4064).
"$PY" "$ROOT/go/patches/patch_core_ios.py" "$CORE"

# Native transports, in process (an extension cannot start the child processes Android uses):
# Rawline's qwdtt/ (qWDTT) becomes RawlineCore/carriers/qwdtt, RawlineMobile's Go carriers
# RawlineCore/carriers/<name>; their modules join RawlineCore's go.mod (go/patches/merge_gomod.py:
# RawlineCore's own versions stay). go.sum is filled for iOS and for the Linux checks in CI.
CARRIERS="$ROOT/third_party/rawlinemobile/carriers"
rm -f "$CORE/carriers/packages.txt"
fetch_upstream() { # <dir> <url> <commit>
  if [ "$(git -C "$1" rev-parse HEAD 2>/dev/null)" != "$3" ]; then
    rm -rf "$1"
    git init -q "$1"
    git -C "$1" fetch -q --depth=1 "$2" "$3"
    git -C "$1" checkout -q --detach FETCH_HEAD
  fi
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
}
# qWDTT from the Rawline commit RawlineMobile builds its carriers from (THRONE_CORE_REF, scripts/
# build_carrier_clients.sh): VK Teams for CSQTT and FreeTurn and the TURN helper that serves it.
QWDTT_REF=$(sed -n 's/^QWDTT_REF=//p' "$ROOT/core.properties" | tr -d '\r[:space:]')
fetch_upstream "$RAWLINE/.rlios-src/rawline-qwdtt" https://github.com/ttrroyy/Rawline.git "$QWDTT_REF"
QWDTT_SRC="$RAWLINE/.rlios-src/rawline-qwdtt"
"$PY" "$ROOT/go/patches/patch_qwdtt_ios.py" "$QWDTT_SRC" "$CORE"
"$PY" "$ROOT/go/patches/merge_gomod.py" "$QWDTT_SRC/qwdtt/go.mod" "$CORE"
"$PY" "$ROOT/go/patches/patch_carriers_ios.py" "$CARRIERS" "$CORE"
"$PY" "$ROOT/go/patches/merge_gomod.py" "$CARRIERS/sstp/go.mod" "$CORE"
# FreeTurn: free-turn-proxy at the commit RawlineMobile's scripts/build_freeturn.sh pins.
FREETURN=f254ba7ba83985fd30452254fc314df9b096dac9
FT_SRC="$RAWLINE/.rlios-src/free-turn-proxy"
if [ "$(git -C "$FT_SRC" rev-parse HEAD 2>/dev/null)" != "$FREETURN" ]; then
  rm -rf "$FT_SRC"
  git init -q "$FT_SRC"
  git -C "$FT_SRC" fetch -q --depth=1 https://github.com/hackdiaz-dev/free-turn-proxy.git "$FREETURN"
  git -C "$FT_SRC" checkout -q FETCH_HEAD
fi
test "$(git -C "$FT_SRC" rev-parse HEAD)" = "$FREETURN"
RLIOS_RAWLINE_QWDTT="$QWDTT_SRC" "$PY" "$ROOT/go/patches/patch_freeturn_ios.py" "$FT_SRC" "$CARRIERS" "$CORE"
"$PY" "$ROOT/go/patches/merge_gomod.py" "$FT_SRC/go.mod" "$CORE"
# The other transports RawlineMobile builds from an upstream checkout plus its own client, at the
# commits its scripts/build_olcrtc.sh, build_carrier_clients.sh and build_dns_engines.sh pin
# (fetch_upstream is defined above, with qWDTT).
# MRTT's go_client takes Rawline's own launch from script/prepare_mrtt.py of the same commit as qWDTT, and all of them
# the order of the packets that came over many relays (qwdtt/reorder.go).
export RLIOS_RAWLINE_QWDTT="$QWDTT_SRC"
while read -r name url commit dir; do
  fetch_upstream "$RAWLINE/.rlios-src/$name" "$url" "$commit"
  # Carriers of the fork's current version next to those it dropped.
  if [ "$name" = openfluxkey ]; then "$PY" "$CARRIERS/openfluxkey/graft.py" "$RAWLINE/.rlios-src/$name"; fi
  if [ "$name" = dnstun ]; then
    git -C "$RAWLINE/.rlios-src/$name" checkout -q -- client
    "$PY" "$CARRIERS/dnstun/old_records.py" "$RAWLINE/.rlios-src/$name"
  fi
  # An assignment, not "for mod in $(...)": there a failed patch would go unnoticed.
  mods=$("$PY" "$ROOT/go/patches/patch_upstream_ios.py" "$name" "$RAWLINE/.rlios-src/$name/${dir:-.}" "$CARRIERS" "$CORE" | tr -d '\r')
  for mod in $mods; do
    "$PY" "$ROOT/go/patches/merge_gomod.py" "$mod" "$CORE"
  done
done <<'EOF_UPSTREAM'
olcrtc https://github.com/ghostlane-project/olcrtc.git 4c094480ebf1edc6b54ab8b2f24baa0d15f1e4de
openflux https://github.com/p1neappleXpress/OpenFlux.git 0a4e645da6b38efea019ed92c7b46e4b17634d1b
openfluxkey https://github.com/wlruscfd/openflux-server.git be7482d04eb7f80d87530226243cf86030225a0e
cottendns https://github.com/TaJirax/cottenDNS.git ac8e86ed83a5006ab320468daaebe759d9574da6
soar https://github.com/getlantern/soar.git 5beedbb3b14b966fff8045ee0892b66ca035dcfb
dnstun https://github.com/net2share/vaydns.git 56d744083cfbb4b96d7c9b81f740e29e67ad2a59
mdtt https://github.com/ttrroyy/MRTT.git 6e6e0498add687374d9ac001213747ac2306db22 mdtt
mrtt https://github.com/ttrroyy/MRTT.git 6e6e0498add687374d9ac001213747ac2306db22 go_client
wdttplus https://github.com/Ivan4537/WDTT-Plus.git 838e36beaa97d08c12c1448d9c9d97918eed78d3 go_client
EOF_UPSTREAM
# S3 Bypass: the fedarisha protocol of Xray-core-fedarisha at the commit RawlineMobile's
# scripts/build_carrier_clients.sh pins, grafted into the core's own Xray.
fetch_upstream "$RAWLINE/.rlios-src/fedarisha" https://github.com/Fedarisha/Xray-core-fedarisha.git 5a3184e175b4126f585060f6a991d749844bdd56
"$PY" "$ROOT/go/patches/merge_gomod.py" "$("$PY" "$ROOT/go/patches/patch_fedarisha_ios.py" "$RAWLINE/.rlios-src/fedarisha" "$CORE" | tr -d '\r')" "$CORE"
# Psiphon (CluvexStudio/psiphon-tunnel-core, same pinned commit as Rawline's script/build_psiphon.sh):
# linked in-process for temporary WARP MASQUE region handshakes (an extension cannot spawn child binaries)
# and stopped + GC'd immediately after the handshake completes.
PSIPHON=83aa73b9b982e7421e00117f5b0c5aceb5dda452
fetch_upstream "$RAWLINE/.rlios-src/psiphon" https://github.com/CluvexStudio/psiphon-tunnel-core.git "$PSIPHON"
# Go 1.27 added LocalCertificate [][]byte to crypto/tls.ConnectionState; psiphon-tls asserts exact struct match in init().
PSIPHON_VENDOR="$RAWLINE/.rlios-src/psiphon/vendor"
PSIPHON_TLS="$PSIPHON_VENDOR/github.com/Psiphon-Labs/psiphon-tls"
PSIPHON_WEBRTC="$PSIPHON_VENDOR/github.com/Psiphon-Labs/pion-webrtc/v4"
PSIPHON_QUIC="$PSIPHON_VENDOR/github.com/Psiphon-Labs/quic-go"
printf 'module github.com/Psiphon-Labs/psiphon-tls\n\ngo 1.26\n' > "$PSIPHON_TLS/go.mod"
printf 'module github.com/Psiphon-Labs/pion-webrtc/v4\n\ngo 1.26\n' > "$PSIPHON_WEBRTC/go.mod"
printf 'module github.com/Psiphon-Labs/quic-go\n\ngo 1.26\n' > "$PSIPHON_QUIC/go.mod"
rm -rf "$PSIPHON_QUIC/internal/qpackv4"
cp -R "$PSIPHON_VENDOR/github.com/quic-go/qpack" "$PSIPHON_QUIC/internal/qpackv4"
"$PY" - "$PSIPHON_TLS/common.go" "$PSIPHON_WEBRTC/dtlstransport.go" "$PSIPHON_QUIC/http3" "$(go version)" <<'PY'
import re, sys
from pathlib import Path

tls_common, dtls_transport, http3_dir, go_ver = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
if re.search(r"go1\.(2[7-9]|[3-9][0-9])", go_ver):
    text = tls_common.read_text(encoding="utf-8")
    if "LocalCertificate [][]byte" not in text:
        anchor = "\tHelloRetryRequest bool\n\n\t// ekm is a closure exposed via ExportKeyingMaterial.\n"
        assert text.count(anchor) == 1, "psiphon-tls ConnectionState anchor changed"
        tls_common.write_text(text.replace(anchor, "\tHelloRetryRequest bool\n\n\tLocalCertificate [][]byte\n\n\t// ekm is a closure exposed via ExportKeyingMaterial.\n", 1), encoding="utf-8", newline="\n")

# RawlineCore uses newer pion/srtp/v3 (transport/v5) while Psiphon's pion-webrtc uses transport/v4; inproxy WebRTC is disabled.
dtls_text = dtls_transport.read_text(encoding="utf-8")
buf_line = "\t\tBufferFactory: t.api.settingEngine.BufferFactory,\n"
if buf_line in dtls_text:
    dtls_transport.write_text(dtls_text.replace(buf_line, "", 1), encoding="utf-8", newline="\n")

# RawlineCore uses newer quic-go/qpack; point Psiphon's quic-go/http3 at its own vendored qpack v0.4.0.
for f in http3_dir.glob("*.go"):
    t = f.read_text(encoding="utf-8")
    if '"github.com/quic-go/qpack"' in t:
        f.write_text(t.replace('"github.com/quic-go/qpack"', '"github.com/Psiphon-Labs/quic-go/internal/qpackv4"'), encoding="utf-8", newline="\n")
PY
(cd "$CORE" && go mod edit \
  -require=github.com/Psiphon-Labs/psiphon-tunnel-core@v0.0.0 \
  -replace=github.com/Psiphon-Labs/psiphon-tunnel-core=../.rlios-src/psiphon \
  -replace=github.com/Psiphon-Labs/psiphon-tls=../.rlios-src/psiphon/vendor/github.com/Psiphon-Labs/psiphon-tls \
  -replace=github.com/Psiphon-Labs/pion-webrtc/v4=../.rlios-src/psiphon/vendor/github.com/Psiphon-Labs/pion-webrtc/v4 \
  -replace=github.com/Psiphon-Labs/quic-go=../.rlios-src/psiphon/vendor/github.com/Psiphon-Labs/quic-go)
"$PY" "$ROOT/go/patches/merge_gomod.py" "$RAWLINE/.rlios-src/psiphon/go.mod" "$CORE"
# The core's own pin of DTLS, which merge_gomod.py keeps, is older than two holes closed in 3.1.13: a server could be
# impersonated (GHSA-7c2r-jhm9-43vf) and could fill the memory (GHSA-jm57-r6vj-mwg9). FreeTurn asks for this one.
(cd "$CORE" && go mod edit -require=github.com/pion/dtls/v3@v3.1.16)
# go.sum for every transport program, for iOS and for the Linux checks in CI.
for os in ios linux; do
  (cd "$CORE" && GOFLAGS=-mod=mod GOOS=$os GOARCH=arm64 CGO_ENABLED=0 go list -deps \
    -tags with_quic,with_wireguard,with_utls,badlinkname,tfogo_checklinkname0,rlios_core $(cat carriers/packages.txt) > /dev/null)
done
# go.sum for the bind itself (rlios with the grafted fedarisha and psiphon packages).
for os in ios linux; do
  (cd "$CORE" && GOFLAGS=-mod=mod GOOS=$os GOARCH=arm64 CGO_ENABLED=0 go list -deps \
    -tags with_quic,with_wireguard,with_utls,with_clash_api,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0,with_low_memory,rlios_core ./mobile ./rlios > /dev/null)
done

# Same REALITY client overlay as script/build_android.sh, but for its patch_windows.py: the 96 MB it lets a connection
# receive are not for a process of 50 MB, and patch_memory_ios.py keeps paused downloads from stopping a tunnel. Its
# Mieru half stays: the client's cache against replayed packets took up to hundreds of megabytes.
(cd "$CORE" && "$PY" -c '
import sys
sys.path.insert(0, "../script")
import patch_windows, reality_overlay
reality_overlay.patch_windows = lambda work, sing_box: patch_windows.patch_mieru(work, None, None)
sys.argv = ["reality_overlay.py", "--in-place"]
reality_overlay.main()')
# Buffers for a process that iOS ends at 50 MB.
"$PY" "$ROOT/go/patches/patch_memory_ios.py" "$CORE"
"$PY" "$ROOT/go/patches/patch_start_ios.py" "$CORE"
echo "RawlineCore prepared for iOS"
