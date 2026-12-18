#!/usr/bin/env bash
# Dependensi sistem di Pop!_OS / Ubuntu untuk build + menjalankan installer.
set -euo pipefail

sudo apt-get update
sudo apt-get install -y gcc-aarch64-linux-gnu unzip curl ca-certificates iproute2

echo "[setup] Selesai. Lanjut: bash scripts/build-linux.sh && bash scripts/fetch-payload.sh"
