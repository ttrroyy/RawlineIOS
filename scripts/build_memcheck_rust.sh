#!/usr/bin/env bash
# For the memory check on Linux (go/memcheck): a Rust transport the extension has, of the same commit and with the same
# changes, and its server. Both from the pins of build_rust_ios.sh and build_aivpn_ios.sh.
#   csqtt, csqtt-compat, csqttr, csqttr3, csqtt26:  <the client as the qWDTT bridge starts it>, <lib>-server
#   aivpn:                                 libaivpn_core.so, aivpn-server, masks/
#   slipstream:                            slipstream-client (the library with a main of its own), slipstream-server
set -euo pipefail
LIB=${1:?csqtt, csqtt-compat, csqttr, csqttr3, csqtt26, slipstream or aivpn}
OUT=${2:?output folder}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d "${RUNNER_TEMP:-/tmp}/memrust.XXXXXX")
TARGET=x86_64-unknown-linux-gnu
fetch() { # <dir> <url> <commit>
  git init -q "$1"
  git -C "$1" fetch -q --depth=1 "$2" "$3"
  git -C "$1" checkout -q --detach FETCH_HEAD
}
if [ "$LIB" = aivpn ]; then
  eval "$(grep -E '^(AIVPN|TOOLCHAIN)=' "$ROOT/scripts/build_aivpn_ios.sh")"
  fetch "$WORK/src" https://github.com/infosave2007/aivpn.git "$AIVPN"
  for try in 1 2 3; do rustup toolchain install "$TOOLCHAIN" --profile minimal && break; [ "$try" -lt 3 ]; sleep 20; done
  cd "$WORK/src"
  cargo +"$TOOLCHAIN" rustc --release --locked -p aivpn-ios-core --lib --crate-type cdylib --no-default-features --target "$TARGET"
  cargo +"$TOOLCHAIN" build --release --locked -p aivpn-server --bin aivpn-server --target "$TARGET"
  cp "target/$TARGET/release/libaivpn_core.so" "target/$TARGET/release/aivpn-server" "$OUT/"
  cp -r assets/masks "$OUT/masks"
  exit
fi
eval "$(grep '^TOOLCHAIN=' "$ROOT/scripts/build_rust_ios.sh")"
eval "$(sed -n "/^  $LIB) NAME=/,/;;/p" "$ROOT/scripts/build_rust_ios.sh" | sed "s/^  $LIB) //; s/;;.*//")"
fetch "$WORK/src" "$URL" "$PIN"
if [ "$LIB" = slipstream ]; then
  git -C "$WORK/src" submodule update -q --init --recursive --depth 1
  for try in 1 2 3; do rustup toolchain install "$TOOLCHAIN" --profile minimal && break; [ "$try" -lt 3 ]; sleep 20; done
  # The server is of the original: the changes for the phone's memory are in what both share.
  cp -r "$WORK/src" "$WORK/server"
  (cd "$WORK/server" && PICOQUIC_BUILD_DIR="$WORK/picoquic-server" cargo +"$TOOLCHAIN" build --release --locked -p slipstream-server \
    --features openssl-vendored,picoquic-minimal-build)
  cp "$WORK/server/target/release/slipstream-server" "$OUT/"
  python3 "$ROOT/go/patches/rust_ios.py" slipstream "$WORK/src"
  (cd "$WORK/src" && PICOQUIC_BUILD_DIR="$WORK/picoquic-client" CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_STRIP=none \
    cargo +"$TOOLCHAIN" build --release --locked -p slipstream-client --lib --features openssl-vendored,picoquic-minimal-build)
  cp "$WORK/src/target/release/librlslipstream.so" "$OUT/"
  echo 'int rlios_slipstream_main(int, char **); int main(int n, char **v) { return rlios_slipstream_main(n, v); }' > "$WORK/main.c"
  gcc -o "$OUT/slipstream-client" "$WORK/main.c" -L"$OUT" -lrlslipstream -Wl,-rpath,'$ORIGIN'
  exit
fi
RAWLINE_PIN=$(sed -n 's/^RUST_RAWLINE_REF=//p' "$ROOT/rust.properties" | tr -d '\r[:space:]')
git init -q "$WORK/rawline"
git -C "$WORK/rawline" fetch -q --depth=1 --filter=blob:none https://github.com/ttrroyy/Rawline.git "$RAWLINE_PIN"
git -C "$WORK/rawline" checkout -q FETCH_HEAD -- script
for try in 1 2 3; do rustup toolchain install "$TOOLCHAIN" --profile minimal && break; [ "$try" -lt 3 ]; sleep 20; done
rustup target add --toolchain "$TOOLCHAIN" "$TARGET"
# The server first: the preparation is of the client alone.
if [ "$LIB" = csqttr3 ]; then
  # 3.0.0 carries its server ready-made, without the source.
  SERVER="$WORK/src/frontend/android/app/src/main/assets/csqtt-linux-amd64"
  echo "caa2ae3eaa205af10f594d5b6bd7a34311cecec0e97d975c5299dd1e3e163f09  $SERVER" | sha256sum -c
  install -m755 "$SERVER" "$OUT/$LIB-server"
else
  (cd "$WORK/src/rust-server" && cargo +"$TOOLCHAIN" build --release --locked --target "$TARGET")
  cp "$WORK/src/rust-server/target/$TARGET/release/csqtt" "$OUT/$LIB-server"
fi
python3 "$WORK/rawline/script/$PREPARE" "$WORK/src"
# The library of the phone, with a main of its own.
python3 "$ROOT/go/patches/rust_ios.py" csqtt "$WORK/src/rust-client" "$SYMBOL" "$NAME"
CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_STRIP=none \
  cargo +"$TOOLCHAIN" build --release --locked --lib --manifest-path "$WORK/src/rust-client/Cargo.toml"
case "$LIB" in
  csqtt-compat) CLIENT=csqtt-compat ;;
  *) CLIENT=$LIB-transport ;;
esac
RUST=$(echo "$NAME" | tr '[:upper:]' '[:lower:]')
cp "$WORK/src/rust-client/target/release/lib$RUST.so" "$OUT/"
echo "int $SYMBOL(void); int main(void) { return $SYMBOL(); }" > "$WORK/main.c"
gcc -o "$OUT/$CLIENT" "$WORK/main.c" -L"$OUT" "-l$RUST" -Wl,-rpath,'$ORIGIN'
