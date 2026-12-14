#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds the converter core into WebAssembly for the site, plus the core message catalog.
#
# Where the core is (a Go module with cmd/htconv-wasm and the rules package webrules/):
#   HTCONV_CORE=<dir>  — the core module directory, built as is;
#   default            — .. (the repository root: go.mod "module github.com/HearthPanel/htconv"), built as is;
#   wasm-core.local.sh — if there is such a file next to this script, it is sourced instead: it sets $core and
#                        $rules (and may set a cleanup trap) for other source layouts. The argument is passed to it.
#
#   ./build-wasm.sh [--tree]
#
# Output: src/wasm/htconv.wasm, src/wasm/wasm_exec.js (from the same Go), src/wasm/core-version.txt,
# src/i18n/core-messages.json.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mode=${1:-head}

rules=
if [[ -n ${HTCONV_CORE:-} ]]; then
  core=$(cd "$HTCONV_CORE" && pwd)
elif [[ -f $here/wasm-core.local.sh ]]; then
  # shellcheck source=/dev/null
  source "$here/wasm-core.local.sh"
else
  grep -qs '^module github.com/HearthPanel/htconv$' "$here/../go.mod" ||
    { echo "core not found: set HTCONV_CORE=<core module directory>" >&2; exit 1; }
  core=$(cd "$here/.." && pwd)
fi
[[ -n $rules ]] || rules=$core/webrules

mkdir -p "$here/src/wasm"
(cd "$core" && GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "$here/src/wasm/htconv.wasm" ./cmd/htconv-wasm)
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$here/src/wasm/wasm_exec.js"
go run "$here/tools/extract-messages.go" "$rules" > "$here/src/i18n/core-messages.json"
# core version for reports: the git commit when there is one, else the VERSION file of the core, else "dev"
{ git -C "$core" rev-parse --short HEAD 2>/dev/null || cat "$core/VERSION" 2>/dev/null || echo dev; } | head -1 > "$here/src/wasm/core-version.txt"
ls -l "$here/src/wasm/htconv.wasm" | awk '{print "htconv.wasm:", $5, "bytes"}'
