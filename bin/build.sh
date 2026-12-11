#!/usr/bin/env bash
# Builds dist/urlsniff-<version>.zip containing only runtime files under a urlsniff/ folder.
# Uses `zip` when it is installed; otherwise (for example Git Bash on Windows) falls back to Python's zipfile module.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(grep -m1 -E '^ \* Version:' urlsniff.php | sed -E 's/.*Version:[[:space:]]*//')
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/urlsniff" dist
cp -r urlsniff.php uninstall.php readme.txt USER-GUIDE.md LICENSE includes assets "$stage/urlsniff/"
cp changelog.md "$stage/urlsniff/CHANGELOG.md"
rm -f "dist/urlsniff-$version.zip"
if command -v zip >/dev/null 2>&1; then
	(cd "$stage" && zip -qr "$OLDPWD/dist/urlsniff-$version.zip" urlsniff)
else
	python_bin=$(command -v python3 || command -v python || true)
	if [ -z "$python_bin" ]; then
		echo "Neither zip nor Python is installed, so the package cannot be built." >&2
		exit 1
	fi
	"$python_bin" - "$stage" "dist/urlsniff-$version.zip" <<'PY'
import os
import sys
import zipfile

stage, target = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
    for folder, _dirs, files in os.walk(os.path.join(stage, "urlsniff")):
        for name in sorted(files):
            path = os.path.join(folder, name)
            # Entry names always use forward slashes, whatever the host operating system.
            archive.write(path, os.path.relpath(path, stage).replace(os.sep, "/"))
PY
fi
echo "dist/urlsniff-$version.zip"
