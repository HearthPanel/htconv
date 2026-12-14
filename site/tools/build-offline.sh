#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Offline version of the site: archive dist-offline/htconv-offline-<version>-<core>.zip. Inside is the same site for the server
# root (/), without the report form and without outside requests; README.md explains how to open it locally.
# The core must be built beforehand: npm run wasm (src/wasm/htconv.wasm).
set -euo pipefail
cd "$(dirname "$0")/.."

[[ -f src/wasm/htconv.wasm && -f src/wasm/wasm_exec.js ]] || { echo "no src/wasm/htconv.wasm — run npm run wasm first" >&2; exit 1; }
command -v zip >/dev/null || { echo "the zip utility is needed" >&2; exit 1; }

version=$(node -p 'require("./package.json").version')
core=$(cat src/wasm/core-version.txt 2>/dev/null || echo dev)
name=htconv-offline-$version-$core
out=dist-offline
site=$out/$name

rm -rf "$out"
npx tsc --noEmit
HTCONV_BASE=/ HTCONV_OFFLINE=1 HTCONV_INDEX=0 npx vite build --outDir "$site" --emptyOutDir --logLevel warn
cp offline/README.md "$site/README.md"
# license: in the public repository LICENSE and NOTICE are in the root (../ from site/)
for f in LICENSE NOTICE; do if [[ -f ../$f ]]; then cp "../$f" "$site/"; fi; done
# the offline build must contain neither the report form nor the receiver address
if grep -rlE 'id="fb"|/api/report' "$site" >/dev/null; then echo "the report form is left in the offline build" >&2; exit 1; fi
# nor the conversion counter (no requests outside the folder)
if grep -rlE '/api/e([^a-z]|$)' "$site" >/dev/null; then echo "the conversion counter is left in the offline build" >&2; exit 1; fi
(cd "$out" && zip -qr "$name.zip" "$name")
echo "$out/$name.zip ($(du -h "$out/$name.zip" | cut -f1))"
