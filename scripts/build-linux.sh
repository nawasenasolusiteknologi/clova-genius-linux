#!/usr/bin/env bash
# Build clova-installer-linux (statis, x86_64) dari source di repo ini.
# Kebutuhan: Go >= 1.23 (diunduh ke .tools/ bila belum ada) dan
# aarch64-linux-gnu-gcc untuk clova-nand-tool arm64 yang di-embed.
set -euo pipefail
cd "$(dirname "$0")/.."

GO_VERSION="1.23.6"
GO_TARBALL="go${GO_VERSION}.linux-amd64.tar.gz"
GO_SHA256="9379441ea310de000f33a4dc767bd966e72ab2826270e038e78b2c53c2e7802d"

go_ok() {
  command -v go >/dev/null 2>&1 || return 1
  local v
  v="$(go version | sed -E 's/.*go([0-9]+)\.([0-9]+).*/\1\2/')"
  [ "${v:-0}" -ge 123 ]
}

if [ -x ".tools/go/bin/go" ]; then
  export PATH="$PWD/.tools/go/bin:$PATH"
elif ! go_ok; then
  echo "[build] Go >= 1.23 tidak ditemukan, mengunduh Go ${GO_VERSION} ke .tools/ ..."
  mkdir -p .tools
  curl -fL --retry 3 -o ".tools/$GO_TARBALL" "https://go.dev/dl/$GO_TARBALL"
  echo "${GO_SHA256}  .tools/$GO_TARBALL" | sha256sum -c -
  tar -xzf ".tools/$GO_TARBALL" -C .tools
  export PATH="$PWD/.tools/go/bin:$PATH"
fi
echo "[build] $(go version)"

if ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
  echo "aarch64-linux-gnu-gcc tidak ditemukan." >&2
  echo "Di Pop!_OS/Ubuntu: sudo apt-get install -y gcc-aarch64-linux-gnu" >&2
  echo "atau jalankan bash scripts/setup-popos.sh" >&2
  exit 1
fi

echo "[build] Compile clova-nand-tool arm64 (statis, O_RDONLY)..."
mkdir -p installer/internal/sshflash/assets
aarch64-linux-gnu-gcc -O2 -static -s -Wall -Wextra \
  -o installer/internal/sshflash/assets/clova-nand-tool-arm64 \
  tools/clova_nand_tool.c

echo "[build] Unit test..."
(cd installer && go test ./...)

echo "[build] Build binary Linux..."
(cd installer && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w" -o ../clova-installer-linux ./cmd/installer)

echo "[build] OK: ./clova-installer-linux"
echo "Berikutnya: bash scripts/fetch-payload.sh lalu sudo ./clova-installer-linux -cli -action test-ramboot"
