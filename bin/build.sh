#!/usr/bin/env bash
# Builds dist/urlsniff-<version>.zip containing only runtime files under a urlsniff/ folder.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(grep -m1 -E '^ \* Version:' urlsniff.php | sed -E 's/.*Version:[[:space:]]*//')
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/urlsniff" dist
cp -r urlsniff.php uninstall.php readme.txt USER-GUIDE.md LICENSE includes assets "$stage/urlsniff/"
cp changelog.md "$stage/urlsniff/CHANGELOG.md"
rm -f "dist/urlsniff-$version.zip"
(cd "$stage" && zip -qr "$OLDPWD/dist/urlsniff-$version.zip" urlsniff)
echo "dist/urlsniff-$version.zip"
