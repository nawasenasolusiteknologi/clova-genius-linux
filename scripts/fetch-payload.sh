#!/usr/bin/env bash
# Unduh payload RAM-boot (DTB + kernel + initrd) dari rilis resmi
# bapul-droid/clova-genius RC6.1, verifikasi SHA256 ZIP dan tiap file,
# lalu letakkan di firmware/. File firmware flashing (fresh121.gz, delta
# klien) sengaja TIDAK diambil: build ini tahap aman, tanpa flash.
set -euo pipefail
cd "$(dirname "$0")/.."

ZIP_NAME="Clova-Xiaozhi-v1.2.1-Windows-x64-Universal-RC6.1.zip"
ZIP_URL="https://github.com/bapul-droid/clova-genius/releases/download/v1.2.1-universal-rc6.1/${ZIP_NAME}"
ZIP_SHA256="add300acfc7ba87b9fa190bc49651232a0ab15198e897007c194142fd1a34182"
CACHE=".cache"
mkdir -p "$CACHE" firmware

if [ ! -f "$CACHE/$ZIP_NAME" ]; then
  echo "[fetch] Mengunduh $ZIP_URL"
  curl -fL --retry 3 -o "$CACHE/$ZIP_NAME.part" "$ZIP_URL"
  mv "$CACHE/$ZIP_NAME.part" "$CACHE/$ZIP_NAME"
fi

echo "[fetch] Memverifikasi SHA256 ZIP..."
echo "${ZIP_SHA256}  $CACHE/$ZIP_NAME" | sha256sum -c -

rm -rf "$CACHE/extract"
mkdir -p "$CACHE/extract"
unzip -o -q "$CACHE/$ZIP_NAME" '*/firmware/*' -d "$CACHE/extract"
SRC="$(find "$CACHE/extract" -type d -name firmware | head -n 1)"
[ -n "$SRC" ] || { echo "folder firmware tidak ditemukan di ZIP" >&2; exit 1; }

for f in clova-128m-final.dtb vmlinuz-6.12.32-current-meson64 initrd-clova-installer.cpio.gz; do
  cp "$SRC/$f" "firmware/$f"
done
grep -E 'clova-128m-final\.dtb|vmlinuz|initrd' "$SRC/SHA256SUMS.txt" > firmware/SHA256SUMS.txt

echo "[fetch] Memverifikasi SHA256 payload..."
(cd firmware && sha256sum -c SHA256SUMS.txt)
echo "[fetch] OK: firmware/ siap (DTB + kernel + initrd RAM-boot saja)."
