#!/usr/bin/env bash
# CI on Linux: the Rawline core of core.properties in $RUNNER_TEMP/Rawline as the iOS build has it, with the checking
# programs of go/ in it.
set -euo pipefail
CORE_DIR="$RUNNER_TEMP/Rawline"
git init -q "$CORE_DIR"
git -C "$CORE_DIR" remote add origin https://github.com/ttrroyy/Rawline
git -C "$CORE_DIR" fetch -q --depth 1 origin "$RAWLINE_CORE_REF"
git -C "$CORE_DIR" checkout -q --detach FETCH_HEAD
bash scripts/prepare_core_ios.sh "$CORE_DIR"
mkdir -p "$CORE_DIR/core/cmd/rlcheck"
cp go/rlcheck/main.go go/rlios/testdata/profile_formats.json "$CORE_DIR/core/cmd/rlcheck/"
mkdir -p "$CORE_DIR/core/cmd/carriercheck"
cp go/carriercheck/main.go "$CORE_DIR/core/cmd/carriercheck/"
mkdir -p "$CORE_DIR/core/cmd/memcheck"
cp go/memcheck/*.go "$CORE_DIR/core/cmd/memcheck/"
python3 go/memcheck/prepare.py "$CORE_DIR/core"
