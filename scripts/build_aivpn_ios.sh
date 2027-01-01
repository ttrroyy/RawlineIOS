#!/usr/bin/env bash
# AivpnCore.xcframework: aivpn's own iOS core (infosave2007/aivpn crates/aivpn-ios-core, MIT) as a dynamic
# framework for the device and the simulator. RawlineCore's AIVPN carrier (go/rlios/carrier_aivpn_core.go)
# calls aivpn_run_tunnel on a socket pair; the app embeds this framework and the extension links it from there.
# Not static: rust_eh_personality would be a fourth personality routine in the extension, which Xcode 26's ld rejects.
set -euo pipefail
OUT=${1:?output folder}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
AIVPN=76fbbc4305ecdb6a0960deff8d60a62e0a615d2e
TOOLCHAIN=1.97.1
WORK=$(mktemp -d "${RUNNER_TEMP:-/tmp}/aivpn.XXXXXX")
git init -q "$WORK/aivpn"
git -C "$WORK/aivpn" fetch -q --depth=1 https://github.com/infosave2007/aivpn.git "$AIVPN"
git -C "$WORK/aivpn" checkout -q --detach FETCH_HEAD
test "$(git -C "$WORK/aivpn" rev-parse HEAD)" = "$AIVPN"
for try in 1 2 3; do rustup toolchain install "$TOOLCHAIN" --profile minimal && break; [ "$try" -lt 3 ]; sleep 20; done
rustup target add --toolchain "$TOOLCHAIN" aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
export IPHONEOS_DEPLOYMENT_TARGET=16.0
# rustc's own strip leaves the string table where Xcode 27's ld refuses it (scripts/check_macho_align.py).
export CARGO_PROFILE_RELEASE_STRIP=none
cd "$WORK/aivpn"
# No SSH installer (the app has no server installer); the tunnel alone.
for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
  cargo +"$TOOLCHAIN" rustc --release --locked -p aivpn-ios-core --lib --crate-type cdylib --no-default-features \
    --target "$target"
done

mkdir -p "$WORK/sim"
lipo -create target/aarch64-apple-ios-sim/release/libaivpn_core.dylib target/x86_64-apple-ios/release/libaivpn_core.dylib \
  -output "$WORK/sim/libaivpn_core.dylib"

framework() { # <dylib> <platform> <dir>
  local fw="$3/AivpnCore.framework"
  mkdir -p "$fw/Headers"
  cp "$1" "$fw/AivpnCore"
  xcrun strip -x "$fw/AivpnCore"
  install_name_tool -id @rpath/AivpnCore.framework/AivpnCore "$fw/AivpnCore"
  if ! python3 "$ROOT/scripts/check_macho_align.py" "$fw/AivpnCore"; then
    echo "strip moved the tables: the library stays as the linker made it"
    cp "$1" "$fw/AivpnCore"
    install_name_tool -id @rpath/AivpnCore.framework/AivpnCore "$fw/AivpnCore"
    python3 "$ROOT/scripts/check_macho_align.py" "$fw/AivpnCore"
  fi
  cp crates/aivpn-ios-core/include/aivpn_core.h "$fw/Headers/"
  cat > "$fw/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>AivpnCore</string>
  <key>CFBundleIdentifier</key><string>app.rawline.ios.aivpncore</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>AivpnCore</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleSupportedPlatforms</key><array><string>$2</string></array>
  <key>MinimumOSVersion</key><string>$IPHONEOS_DEPLOYMENT_TARGET</string>
</dict>
</plist>
PLIST
  nm -gU "$fw/AivpnCore" | grep " _aivpn_run_tunnel$" > /dev/null || { echo "AivpnCore exports no aivpn_run_tunnel" >&2; exit 1; }
}
framework target/aarch64-apple-ios/release/libaivpn_core.dylib iPhoneOS "$WORK/fw-ios"
framework "$WORK/sim/libaivpn_core.dylib" iPhoneSimulator "$WORK/fw-sim"
rm -rf "$OUT/AivpnCore.xcframework"
mkdir -p "$OUT"
xcodebuild -create-xcframework -framework "$WORK/fw-ios/AivpnCore.framework" \
  -framework "$WORK/fw-sim/AivpnCore.framework" -output "$OUT/AivpnCore.xcframework"
cp LICENSE "$OUT/AivpnCore.xcframework/AIVPN-LICENSE"
printf 'aivpn %s\nRust %s\n' "$AIVPN" "$TOOLCHAIN" > "$OUT/AivpnCore.xcframework/SOURCES.txt"
du -sh "$OUT/AivpnCore.xcframework"/*/
