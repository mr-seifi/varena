#!/usr/bin/env bash
# Deploy the static demo site (site/) to a directory served by the web server.
#
#   tools/deploy_site.sh /var/www/example.com/vulnfix-arena
#
# Copies index.html, assets/ and data/ only (never site/logs), stamps the asset URLs with the
# current commit so long-lived CSS/JS caching does not serve stale files, and swaps the new copy
# in with a rename so visitors never see a half-written site. Refuses to deploy from a dirty tree.
set -euo pipefail

dest="${1:?usage: tools/deploy_site.sh <destination dir>}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"

if [[ -n "$(git status --porcelain -- site)" ]]; then
  echo "site/ has uncommitted changes; commit first so the deployed copy matches a commit" >&2
  exit 1
fi
sha="$(git rev-parse --short HEAD)"

parent="$(dirname "$dest")"
stage="$(mktemp -d "$parent/.vfa-stage.XXXXXX")"
trap 'rm -rf "$stage"' EXIT

cp site/index.html "$stage/"
cp -r site/assets site/data "$stage/"
sed -i "s#assets/style.css\"#assets/style.css?v=$sha\"#; s#assets/app.js\"#assets/app.js?v=$sha\"#" "$stage/index.html"
grep -q "app.js?v=$sha" "$stage/index.html" || { echo "asset stamping failed" >&2; exit 1; }
find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -exec chmod 644 {} +

if [[ -d "$dest" ]]; then
  old="$dest.old-$(date +%Y%m%d%H%M%S)"
  mv "$dest" "$old"
  mv "$stage" "$dest"
  rm -rf "$old"
else
  mv "$stage" "$dest"
fi
trap - EXIT
echo "deployed $sha -> $dest"
