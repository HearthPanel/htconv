#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Release binaries of htconv: linux / darwin / windows × amd64 / arm64 into dist/, one archive per platform
# (tar.gz, zip for Windows) with LICENSE, NOTICE, THIRD_PARTY_LICENSES, README.md, README.ru.md, CHANGELOG.md and
# CHANGELOG.ru.md, plus SHA256SUMS.
#
#   scripts/release.sh            # version from the VERSION file
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
ver=$(tr -d '[:space:]' < VERSION)
rm -rf dist
mkdir -p dist
go test ./...
for os in linux darwin windows; do
  for arch in amd64 arm64; do
    name=htconv-$ver-$os-$arch
    exe=htconv
    [[ $os == windows ]] && exe=htconv.exe
    mkdir -p "dist/$name"
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$ver" \
      -o "dist/$name/$exe" ./cmd/htconv
    cp LICENSE NOTICE THIRD_PARTY_LICENSES README.md README.ru.md CHANGELOG.md CHANGELOG.ru.md "dist/$name/"
    if [[ $os == windows ]]; then
      (cd dist && zip -qrX "$name.zip" "$name")
    else
      # owner root:root in the archive (GNU tar or bsdtar), no macOS metadata
      if tar --version 2>/dev/null | grep -q GNU; then
        tar -C dist --owner=0 --group=0 --numeric-owner -czf "dist/$name.tar.gz" "$name"
      else
        COPYFILE_DISABLE=1 tar -C dist --uid 0 --gid 0 --uname root --gname root --no-mac-metadata \
          -czf "dist/$name.tar.gz" "$name"
      fi
    fi
    rm -rf "dist/$name"
  done
done
(cd dist && { sha256sum -- *.tar.gz *.zip 2>/dev/null || shasum -a 256 -- *.tar.gz *.zip; } > SHA256SUMS)
cat dist/SHA256SUMS
