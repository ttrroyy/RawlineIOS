#!/bin/bash
# Fetches the rule lists the app carries (Resources/rule-sets): routing by country works from the first start, with
# nothing downloaded. The core still fetches newer ones itself. Addresses as go/rlios/rulesets.txt has them.
# Usage: fetch_rulesets.sh [target dir]
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
target=${1:-$here/Resources/rule-sets}
names="geoip-cn geosite-cn geosite-geolocation-cn geosite-category-anticensorship geosite-gfw geosite-greatfire
geoip-ir geosite-ir geoip-ru geosite-ru geosite-category-ru geosite-ru-available-only-inside geoip-ru-blocked geosite-ru-blocked"
mkdir -p "$target"
fetch() {
  local name=$1 url
  url=$(awk -v n="$name" '$1 == n { print $2; exit }' "$here/go/rlios/rulesets.txt")
  if [ -z "$url" ]; then
    grep -qx "$name" "$here/go/rlios/rulesets.txt" || { echo "$name is not a list of ours" >&2; return 1; }
    url="https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/${name%%-*}/${name#*-}.srs"
  fi
  curl -fsSL --retry 3 --max-time 60 -o "$target/$name.srs.part" "$url"
  [ "$(head -c 3 "$target/$name.srs.part")" = SRS ] || { echo "$name: not a rule list ($url)" >&2; return 1; }
  mv "$target/$name.srs.part" "$target/$name.srs"
}
failed=0
for name in $names; do fetch "$name" || failed=1; done
du -sh "$target"
exit $failed
