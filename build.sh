#!/usr/bin/env sh
# Build ertrace for all three targets (windows/amd64, linux/amd64, linux/arm64).
# Usage: ./build.sh [version]
# Output: dist/ertrace.exe, dist/ertrace-linux-amd64, dist/ertrace-linux-arm64
set -eu

VER="${1:-0.2.2}"
cd "$(dirname "$0")"

# Prefer the portable toolchain used during development; fall back to PATH.
if [ -x "${HOME:-}/.zcode/tools/go1.27.5/go/bin/go" ]; then
  GOROOT="${HOME}/.zcode/tools/go1.27.5/go"
  PATH="${GOROOT}/bin:${PATH}"
  export GOROOT
fi
if ! command -v go >/dev/null 2>&1; then
  echo "[build] Go toolchain not found. Install Go 1.26+ or unpack the portable copy to ~/.zcode/tools/go1.27.5/go" >&2
  exit 1
fi

GOTOOLCHAIN=local
CGO_ENABLED=0
GOPROXY=off
GOCACHE="${GOCACHE:-${HOME:-/tmp}/.zcode/tools/gocache}"
GOPATH="${GOPATH:-${HOME:-/tmp}/.zcode/tools/gopath}"
export GOTOOLCHAIN CGO_ENABLED GOPROXY GOCACHE GOPATH

LDFLAGS="-s -w -X ertrace/internal/cli.Version=${VER}"
mkdir -p dist

echo "[build] version ${VER}"
echo "[build] windows/amd64"
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/ertrace.exe .
echo "[build] linux/amd64"
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/ertrace-linux-amd64 .
echo "[build] linux/arm64"
GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/ertrace-linux-arm64 .

if cmp -s dist/ertrace-linux-amd64 dist/ertrace-linux-arm64; then
  echo "[build] ERROR: arm64 binary is identical to amd64 — GOARCH did not take effect" >&2
  exit 1
fi

echo "[build] done:"
ls -l dist
