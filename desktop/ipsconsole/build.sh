#!/usr/bin/env bash
# Build the IPS console for Windows and macOS from any machine with Go.
#
#   ./build.sh            → dist/SecurityOneIPS-{windows-amd64.exe,windows-arm64.exe,darwin-arm64,darwin-amd64}
#
# Pure Go (CGO off): the Windows tray uses the Win32 API directly, and on macOS
# the menu bar app is the tray, so nothing here needs a C toolchain or a Mac.
set -euo pipefail
cd "$(dirname "$0")"

VERSION="${VERSION:-$(git describe --always --dirty 2>/dev/null || echo dev)}"
mkdir -p dist

build() {
    local os=$1 arch=$2 out=$3 ldflags="-s -w -X main.version=${VERSION}"
    # No console window behind the tray icon.
    [[ $os == windows ]] && ldflags+=" -H=windowsgui"
    echo "==> $os/$arch"
    GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" -o "dist/$out" .
}

go vet ./...
go test ./...

build windows amd64 SecurityOneIPS-windows-amd64.exe
build windows arm64 SecurityOneIPS-windows-arm64.exe
build darwin  arm64 SecurityOneIPS-darwin-arm64
build darwin  amd64 SecurityOneIPS-darwin-amd64

( cd dist && sha256sum SecurityOneIPS-* > SHA256SUMS )

# Pin what was just built. Hosts install an asset only if its SHA-256 matches
# this file, which they receive through git — see IpsConsoleProvisioner.
if [[ -n "${RELEASE_TAG:-}" ]]; then
    python3 - "$RELEASE_TAG" "${RELEASE_REPO:-Cyber-Security-One/security-one-ids}" <<'PY'
import hashlib, json, sys
tag, repo = sys.argv[1], sys.argv[2]
assets = {}
for key, name in [("windows-amd64", "SecurityOneIPS-windows-amd64.exe"), ("windows-arm64", "SecurityOneIPS-windows-arm64.exe"),
                  ("darwin-arm64", "SecurityOneIPS-darwin-arm64"), ("darwin-amd64", "SecurityOneIPS-darwin-amd64")]:
    assets[key] = {"name": name, "sha256": hashlib.sha256(open("dist/" + name, "rb").read()).hexdigest()}
json.dump({"repo": repo, "tag": tag, "assets": assets}, open("release.json", "w"), indent=2)
open("release.json", "a").write("\n")
PY
    echo "==> release.json pinned to $RELEASE_TAG"
fi
ls -la dist
