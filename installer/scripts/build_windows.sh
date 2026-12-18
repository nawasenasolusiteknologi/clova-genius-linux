#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WIN_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
GO_BIN="${GO_BIN:-$(command -v go || echo ${CLOVA_BUILD_ROOT:-/path/to/clova-build}/go/bin/go)}"
OUT_EXE="${1:-${CLOVA_RELEASE_STAGING:-/path/to/clova-genius/release-staging}/Clova-Xiaozhi-v1.2.1-Windows-x64-Universal-RC1/ClovaXiaozhiInstaller.exe}"

cd "$WIN_DIR"
NAND_TOOL_BIN="$WIN_DIR/internal/sshflash/assets/clova-nand-tool-arm64"
NAND_TOOL_SRC="$(cd "$WIN_DIR/.." && pwd)/core-firmware/tools/clova_nand_tool.c"
if [ ! -f "$NAND_TOOL_BIN" ] || [ "$NAND_TOOL_SRC" -nt "$NAND_TOOL_BIN" ]; then
  ARM64_GCC="${ARM64_GCC:-${CLOVA_BUILD_ROOT:-/path/to/clova-build}/kws-build/aarch64--glibc--stable-2024.05-1/bin/aarch64-buildroot-linux-gnu-gcc}"
  echo "[0/4] Cross-compiling static ARM64 clova-nand-tool (O_RDONLY ECC + RAW+OOB)..."
  mkdir -p "$(dirname "$NAND_TOOL_BIN")"
  "$ARM64_GCC" -O2 -static -s -Wall -Wextra -o "$NAND_TOOL_BIN" "$NAND_TOOL_SRC"
fi

echo "[1/4] Generating AMD64 Windows UAC + ComCtl32 v6 + DPI manifest (.syso)..."
python3 scripts/make_win_syso.py cmd/installer/rsrc_windows_amd64.syso

echo "[2/4] Running Go unit tests..."
"$GO_BIN" test -v ./...

echo "[3/4] Running Windows x64 go vet..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 "$GO_BIN" vet ./...

echo "[4/4] Cross-compiling native Windows 10/11 64-bit GUI executable..."
mkdir -p "$(dirname "$OUT_EXE")"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 "$GO_BIN" build \
  -trimpath \
  -buildvcs=false \
  -ldflags="-H=windowsgui -s -w" \
  -o "$OUT_EXE" \
  ./cmd/installer

ls -lh "$OUT_EXE"
file "$OUT_EXE" || true
sha256sum "$OUT_EXE"
echo "[DONE] Native Windows 64-bit GUI Installer built successfully!"
