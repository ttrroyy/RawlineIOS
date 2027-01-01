#!/usr/bin/env bash
# One of the Rust transport clients Rawline runs as a child process, as an iOS dynamic framework the Network
# Extension opens when a profile needs it (go/patches/rust_ios.py has the changes):
#   csqtt         RlCsqtt.xcframework        CSQTT 2.5.0 Legacy (ttrroyy/MRTT legacy-2.5.0)
#   csqtt-compat  RlCsqttCompat.xcframework  CSQTT 2.1.9 (ttrroyy/MRTT legacy-2.1.9)
#   csqttr        RlCsqttr.xcframework       csqttr 2.5.3 (Afteroid/csqttr)
#   csqttr3       RlCsqttr3.xcframework      csqttr 3.1 (Afteroid/csqttr)
#   csqtt26       RlCsqtt26.xcframework      Sanity (SanityProtocol/csqtt 2.6.1)
#   slipstream    RlSlipstream.xcframework   slipstream-rust's client (Mygod/slipstream-rust)
# Pins, toolchain and Rawline's own adaptations as Rawline's script/build_csqtt.sh (Rawline e5f59f8) and
# RawlineMobile's scripts/build_carrier_clients.sh. Device and arm64 simulator slices.
set -euo pipefail
LIB=${1:?csqtt, csqtt-compat, csqttr, csqttr3, csqtt26 or slipstream}
OUT=${2:?output folder}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TOOLCHAIN=1.97.1
# Rawline's script/ (rust.properties): its prepare_csqtt*.py add VK Teams TURN
# from the bridge (csqtt_turn_account.py), which the qWDTT of that commit serves.
RAWLINE_PIN=$(sed -n 's/^RUST_RAWLINE_REF=//p' "$ROOT/rust.properties" | tr -d '\r[:space:]')
test -n "$RAWLINE_PIN"
WORK=$(mktemp -d "${RUNNER_TEMP:-/tmp}/rlrust.XXXXXX")
export IPHONEOS_DEPLOYMENT_TARGET=16.0
# Host tools some C dependencies build first (LuaJIT's buildvm for CSQTTR) ask for it.
export MACOSX_DEPLOYMENT_TARGET=11.0
# LuaJIT's make runs with -e: its host tools (minilua, buildvm) must be macOS binaries, which
# IPHONEOS_DEPLOYMENT_TARGET would otherwise turn into iOS ones (killed at launch).
# iOS builds LuaJIT without the JIT, so buildvm must generate its tables the same way.
export HOST_CC="/usr/bin/clang -target arm64-apple-macos11.0 -DLUAJIT_DISABLE_JIT"

fetch() { # <dir> <url> <commit>
  git init -q "$1"
  git -C "$1" fetch -q --depth=1 "$2" "$3"
  git -C "$1" checkout -q --detach FETCH_HEAD
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
}
rawline_script() { # Rawline's own preparation, at the pin the core is built from
  if [ ! -d "$WORK/rawline" ]; then
    git init -q "$WORK/rawline"
    git -C "$WORK/rawline" fetch -q --depth=1 --filter=blob:none https://github.com/ttrroyy/Rawline.git "$RAWLINE_PIN"
    git -C "$WORK/rawline" checkout -q FETCH_HEAD -- script
  fi
  echo "$WORK/rawline/script/$1"
}

case "$LIB" in
  csqtt) NAME=RlCsqtt; SYMBOL=rlios_csqtt_main; URL=https://github.com/ttrroyy/MRTT.git
    PIN=2066156119a5afe7d63e104aefdc8e0849999d03; PREPARE=prepare_csqtt.py ;;
  csqtt-compat) NAME=RlCsqttCompat; SYMBOL=rlios_csqtt_compat_main; URL=https://github.com/ttrroyy/MRTT.git
    PIN=446293aa2e873ac5323ef6fd2316d9b81d966c11; PREPARE=prepare_csqtt_compat.py ;;
  csqttr) NAME=RlCsqttr; SYMBOL=rlios_csqttr_main; URL=https://github.com/Afteroid/csqttr.git
    PIN=cdea5ccda317a5c2398b89b135cd47719ecca81d; PREPARE=prepare_csqtt.py ;;
  csqttr3) NAME=RlCsqttr3; SYMBOL=rlios_csqttr3_main; URL=https://github.com/Afteroid/csqttr.git
    PIN=7ec0635c5e351e4954d28dea8478fc70f357cfeb; PREPARE=prepare_csqttr3.py ;;
  csqtt26) NAME=RlCsqtt26; SYMBOL=rlios_csqtt26_main; URL=https://github.com/SanityProtocol/csqtt.git
    PIN=2f2b8554effc9ca076aa5fa37bea84dcd21f5f7d; PREPARE=prepare_csqtt.py ;;
  slipstream) NAME=RlSlipstream; URL=https://github.com/Mygod/slipstream-rust.git
    PIN=7de506b222c83ae97a19a618e33fe26899af1bd5 ;;
  *) echo "unknown library $LIB" >&2; exit 2 ;;
esac

SRC="$WORK/src"
fetch "$SRC" "$URL" "$PIN"
for try in 1 2 3; do rustup toolchain install "$TOOLCHAIN" --profile minimal && break; [ "$try" -lt 3 ]; sleep 20; done
rustup target add --toolchain "$TOOLCHAIN" aarch64-apple-ios aarch64-apple-ios-sim
# The release profiles strip and (slipstream) abort on panic: a library keeps its exported entry point and
# unwinds to it, so a failure ends the connection, not the extension.
export CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_PANIC=unwind
export CARGO_TARGET_DIR="$WORK/target"

if [ "$LIB" = slipstream ]; then
  git -C "$SRC" submodule update -q --init --recursive --depth 1
  python3 "$ROOT/go/patches/rust_ios.py" slipstream "$SRC"
  # build_picoquic.sh needs bash 4 (case conversion); macOS ships 3.2.
  if [ "${BASH_VERSINFO[0]}" -lt 4 ] || ! bash -c 'x=A; : "${x,,}"' 2>/dev/null; then
    brew list bash >/dev/null 2>&1 || brew install bash
    export PATH="$(brew --prefix)/bin:$PATH"
  fi
  sed -i '' "1s|.*|#!$(command -v bash)|" "$SRC/scripts/build_picoquic.sh"
  mkdir -p "$WORK/no-pkgconfig"
  for target in aarch64-apple-ios aarch64-apple-ios-sim; do
    (cd "$SRC" && PICOQUIC_BUILD_DIR="$WORK/picoquic-$target" PKG_CONFIG_LIBDIR="$WORK/no-pkgconfig" PKG_CONFIG_PATH= \
      cargo +"$TOOLCHAIN" build --release --locked -p slipstream-client --lib --target "$target" \
        --features openssl-vendored,picoquic-minimal-build)
  done
  DYLIB=librlslipstream.dylib
  LICENSE="$SRC/LICENSE"
else
  python3 "$(rawline_script "$PREPARE")" "$SRC"
  python3 "$ROOT/go/patches/rust_ios.py" csqtt "$SRC/rust-client" "$SYMBOL" "$NAME"
  for target in aarch64-apple-ios aarch64-apple-ios-sim; do
    cargo +"$TOOLCHAIN" build --release --locked --lib --target "$target" --manifest-path "$SRC/rust-client/Cargo.toml"
  done
  DYLIB=lib$(echo "$NAME" | tr '[:upper:]' '[:lower:]').dylib
  LICENSE="$SRC/LICENSE"
  if [ "$LIB" = csqttr3 ]; then
    # The 3.0.0 source names its licence (PolyForm Noncommercial) without the text: it is the one of 2.5.3.
    grep -q PolyForm-Noncommercial "$SRC/rust-client/Cargo.toml"
    fetch "$WORK/license" "$URL" cdea5ccda317a5c2398b89b135cd47719ecca81d
    LICENSE="$WORK/license/LICENSE"
  fi
fi

framework() { # <target> <platform> <dir>
  local fw="$3/$NAME.framework"
  mkdir -p "$fw"
  # Debug information goes here and not in rustc, whose strip leaves the string table where Xcode 27's ld refuses it.
  # Checked before the framework goes into the cache, not only in the finished app.
  cp "$CARGO_TARGET_DIR/$1/release/$DYLIB" "$fw/$NAME"
  xcrun strip -S "$fw/$NAME"
  install_name_tool -id "@rpath/$NAME.framework/$NAME" "$fw/$NAME"
  if ! python3 "$ROOT/scripts/check_macho_align.py" "$fw/$NAME"; then
    echo "strip moved the tables: the library stays as the linker made it"
    cp "$CARGO_TARGET_DIR/$1/release/$DYLIB" "$fw/$NAME"
    install_name_tool -id "@rpath/$NAME.framework/$NAME" "$fw/$NAME"
    python3 "$ROOT/scripts/check_macho_align.py" "$fw/$NAME"
  fi
  cat > "$fw/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>$NAME</string>
  <key>CFBundleIdentifier</key><string>app.rawline.ios.$(echo "$NAME" | tr '[:upper:]' '[:lower:]')</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>$NAME</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleSupportedPlatforms</key><array><string>$2</string></array>
  <key>MinimumOSVersion</key><string>$IPHONEOS_DEPLOYMENT_TARGET</string>
</dict>
</plist>
PLIST
  # The entry point the extension looks up with dlsym.
  nm -gU "$fw/$NAME" | grep " _rlios_" > /dev/null || { echo "$NAME exports no rlios entry point" >&2; exit 1; }
}
framework aarch64-apple-ios iPhoneOS "$WORK/fw-ios"
framework aarch64-apple-ios-sim iPhoneSimulator "$WORK/fw-sim"
rm -rf "$OUT/$NAME.xcframework"
mkdir -p "$OUT"
xcodebuild -create-xcframework -framework "$WORK/fw-ios/$NAME.framework" -framework "$WORK/fw-sim/$NAME.framework" \
  -output "$OUT/$NAME.xcframework"
cp "$LICENSE" "$OUT/$NAME.xcframework/LICENSE"
if [ -f "$SRC/NOTICE" ]; then cat "$SRC/NOTICE" >> "$OUT/$NAME.xcframework/LICENSE"; fi
printf '%s %s\nRawline %s\nRust %s\n' "$URL" "$PIN" "$RAWLINE_PIN" "$TOOLCHAIN" > "$OUT/$NAME.xcframework/SOURCES.txt"
du -sh "$OUT/$NAME.xcframework"/*/
