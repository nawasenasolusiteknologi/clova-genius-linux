# Clova Genius — Port Linux Tahap Aman

Port Linux (CLI) dari installer [bapul-droid/clova-genius](https://github.com/bapul-droid/clova-genius)
branch `release/universal-rc6.1` untuk Clova ON+ **NL-S300KRL**:
**detect + test RAM boot read-only + backup + fresh-dryrun/restore-dryrun
lokal**, plus `fresh` dan `restore` di balik konfirmasi ketik eksplisit
(`FLASH-CLOVA` / `RESTORE-CLOVA`). Mode `update`/`configure`/`ssh-access`
tetap dikunci.
Decode MP3 bunyi boot di Linux memakai decoder pure-Go, menggantikan
PowerShell/MediaFoundation di Windows.

## Clone dan siapkan (Pop!_OS x86_64)

```bash
git clone https://github.com/nawasenasolusiteknologi/clova-genius-linux.git
cd clova-genius-linux
bash scripts/setup-popos.sh     # gcc aarch64, unzip, curl, iproute2
bash scripts/build-linux.sh     # unduh Go bila perlu, unit test, build binary
bash scripts/fetch-payload.sh   # payload resmi RC6.1 lengkap, terverifikasi SHA256
```

Lalu ikuti langkah test di bawah. Intinya: jalankan perintah **dulu**,
baru colok kabel USB data (adaptor Clova tercabut, tanpa hub, tanpa
menahan Mute/Action):

```bash
sudo ./clova-installer-linux -cli -action test-ramboot 2>&1 | tee log-test-ramboot.txt
```

---

## Persiapan

- Satu Clova saja, kabel USB **data** langsung ke port USB-A PC, tanpa hub.
- Adaptor daya Clova **dicabut** selama proses USB. Clova menyala dari USB.
- Ruang kosong minimal 1 GB untuk backup.
- PC jangan sampai sleep selama proses; untuk backup pakai `systemd-inhibit`
  seperti contoh di bawah.

Opsional, supaya node USB bisa diakses tanpa sudo (test/backup tetap butuh
sudo untuk mengatur IP interface RNDIS):

```bash
sudo cp 99-clova-uboot.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

## Fresh-dryrun (lokal, tanpa menyentuh perangkat)

Setelah backup lengkap terverifikasi ada, rakit image fresh install secara
lokal untuk memastikan revisi pabrik unitmu dikenali dan semua gerbang
host-side lulus. Ini tidak terhubung ke Clova dan tidak menulis apa pun:

```bash
./clova-installer-linux -cli -action fresh-dryrun -backup-dir ./backups 2>&1 | tee log-fresh-dryrun.txt
```

Kirim `log-fresh-dryrun.txt` untuk ditinjau sebelum fresh install dibuka.
Folder backup tetap jangan diunggah ke mana pun.

Validasi jalur pulang juga bisa lokal:

```bash
./clova-installer-linux -cli -action restore-dryrun -backup-dir ./backups 2>&1 | tee log-restore-dryrun.txt
```

## Fresh Install (menulis NAND)

Hanya setelah fresh-dryrun dan restore-dryrun lulus pada backup unit yang
sama. Password Wi-Fi diminta interaktif dan tidak ditampilkan; proses
meminta mengetik `FLASH-CLOVA` sebelum apa pun ditulis. Backup penuh baru
dibuat dan diverifikasi dulu di sesi yang sama.

```bash
sudo ./clova-installer-linux -cli -action fresh -ssid "SSID-2.4GHz" -wake alexa -backup-dir ./backups 2>&1 | tee log-fresh.txt
# opsional SSH: tambah -ssh-pubkey ~/.ssh/id_ed25519.pub
```

Urutan colok sama seperti test-ramboot: adaptor daya dicabut, jalankan
perintah sampai menunggu U-Boot, colok kabel USB data langsung tanpa hub,
jangan tahan tombol apa pun. Jangan cabut kabel/daya selama proses.

Restore Original (kembali ke firmware pabrik dari backup unit yang sama)
meminta mengetik `RESTORE-CLOVA`:

```bash
sudo ./clova-installer-linux -cli -action restore -backup-dir ./backups/clova-full-backup-YYYYMMDD-HHMMSS 2>&1 | tee log-restore.txt
```

## Langkah 1 — detect (tanpa menyentuh perangkat)

Jalankan perintahnya **dulu**, baru colok kabel USB. Jendela U-Boot hanya
sekitar 2-3 detik; installer menunggu sampai 120 detik dan menangkapnya
otomatis saat kabel dicolok.

```bash
./clova-installer-linux -cli -action detect
```

`detect` hanya membaca sysfs pada saat perintah jalan, jadi wajar kalau
hasilnya "Tidak terdeteksi" sebelum kabel dicolok, atau mode normal/ADB
(`18D1:4E26`) kalau jendela U-Boot sudah lewat dan Clova boot ke firmware
pabrik. Itu bukan kegagalan.

## Langkah 2 — test RAM boot (read-only)

Jalankan perintah dulu, **baru** colok kabel USB (adaptor tetap tercabut,
tanpa menahan Mute/Action):

```bash
sudo ./clova-installer-linux -cli -action test-ramboot 2>&1 | tee log-test-ramboot.txt
```

Yang terjadi: installer mengunggah DTB/kernel/initrd ke RAM Clova, Clova
muncul sebagai jaringan USB RNDIS, installer memasang IP `192.168.77.2/30`
di interface bermac `02:43:4c:56:00:02` (NetworkManager diminta tidak
mengelola interface itu), masuk SSH ke RAM Linux, memverifikasi model
Amlogic AXG + layout partisi `mtd0..mtd3`, lalu audit NAND read-only.

Lulus kalau baris terakhir berbunyi `Test RAM Boot Only LULUS`.
**Berhenti dan kirim log ke Remy** kalau ada peringatan ECC, layout MTD
tidak cocok, atau error apa pun. Jangan lanjut ke backup sendiri.

Setelah test selesai, Clova masih menjalankan Linux dari RAM. Cabut kabel
USB, colok adaptor normal, dan Clova boot kembali ke firmware pabrik
seperti semula. Tidak ada yang berubah di NAND.

## Langkah 3 — backup lengkap (hanya setelah test lulus dan log ditinjau)

```bash
systemd-inhibit --what=sleep:idle --why="Backup Clova" \
  sudo ./clova-installer-linux -cli -action backup -backup-dir ./backups 2>&1 | tee log-backup.txt
```

Sama seperti test: jalankan perintah dulu, baru colok kabel USB.
Backup membaca seluruh `mtd0..mtd3` secara read-only (ECC + RAW+OOB),
lalu mount sistem `mtd1` read-only untuk arsip tar, dan memverifikasi
SHA256 semua file di disk. Jangan cabut kabel / matikan PC di tengah.

Folder `backups/` berisi identitas dan konfigurasi unitmu. **Jangan
unggah, jangan kirim ke siapa pun**, simpan salinannya di tempat aman.
Yang boleh dikirim ke Remy hanya `log-test-ramboot.txt` dan
`log-backup.txt`.

## Kalau gagal

- `permission denied` membuka `/dev/bus/usb/...` atau mengatur interface:
  jalankan dengan `sudo` seperti contoh, atau pasang udev rule di atas
  lalu colok ulang.
- U-Boot tidak tertangkap 120 detik: coba kabel data / port USB-A lain,
  pastikan adaptor Clova tercabut, dan colok kabel **setelah** perintah
  jalan. Cek `lsusb` sesaat setelah colok: targetnya `1b8e:c003`.
- RNDIS tidak muncul / SSH timeout: cek `lsmod | grep rndis` dan
  `ip link` (interface baru bermac `02:43:4c:56:00:02`). Pastikan tidak
  ada jaringan lain yang memakai `192.168.77.0/30`.
- Apa pun yang gagal sebelum tahap penulisan (build ini memang tidak bisa
  menulis firmware): simpan log-nya, cabut USB, nyalakan Clova dengan
  adaptor normal, kirim log ke Remy.

## Provenance

- Source installer: `bapul-droid/clova-genius` main `c9fe1d3`, ditambah
  backend Linux (`internal/usb/usb_linux.go`, `internal/netcfg/rndis_linux.go`),
  penguncian mode flash, dan pesan netral OS. Source port disertakan di
  `source-linux-port.tar.gz`.
- `clova-nand-tool-arm64` (di-embed di binary) dicompile statis dari
  `core-firmware/tools/clova_nand_tool.c` di repo yang sama; tool itu
  hanya membuka `/dev/mtd*ro` dengan `O_RDONLY`.
- Payload RAM-boot: rilis resmi `v1.2.1-universal-rc6.1`, checksum ZIP dan
  file firmware cocok dengan yang diterbitkan.
- Unit test Go lulus semua; binary Linux statis x86_64, tanpa dependensi
  libusb (usbfs langsung) dan tanpa Python.
