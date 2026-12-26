#!/bin/sh
# A snapshot skips GitHub publication, so stage the manifest under the same
# name used by GoReleaser in the checksums and signed release.
set -eu
cd dist
set -- terraform-provider-shell_*_SHA256SUMS
test "$#" -eq 1 && test -f "$1" || exit 1
prefix=${1%_SHA256SUMS}
cp ../terraform-registry-manifest.json "${prefix}_manifest.json"
for os in linux darwin windows freebsd; do
  for arch in amd64 arm64; do
    archive="${prefix}_${os}_${arch}.zip"
    unzip -tq "$archive"
    grep -Fq "  $archive" "$1"
  done
done
grep -Fq "  ${prefix}_manifest.json" "$1"
if command -v sha256sum >/dev/null; then
  sha256sum -c "$1"
else
  shasum -a 256 -c "$1"
fi
