package usb

// BootCondition is the plain-language condition of the Clova USB boot-mode link.
// The installer shows it together with checks an ordinary user can perform, so a
// failed attempt never leaves only a raw device state behind.
type BootCondition int

const (
	CondNotDetected BootCondition = iota
	CondBootModeDetected
	CondDriverMissing
	CondCommFailed
	CondReady
)

func (c BootCondition) String() string {
	switch c {
	case CondNotDetected:
		return "Perangkat belum terdeteksi"
	case CondBootModeDetected:
		return "USB Boot Mode terdeteksi (VID 1B8E, PID C003)"
	case CondDriverMissing:
		return "Driver USB belum sesuai"
	case CondCommFailed:
		return "Komunikasi USB gagal atau timeout"
	case CondReady:
		return "Perangkat siap diproses"
	}
	return "Kondisi tidak diketahui"
}

// DiagnoseBootMode turns a detected USB state, and an optional transfer error,
// into one condition plus the checks the user can actually perform.
func DiagnoseBootMode(det DetectedDevice, commErr error) (BootCondition, string) {
	if commErr != nil {
		return CondCommFailed, "Perangkat sudah terdeteksi tetapi komunikasi USB gagal atau timeout. " +
			"Periksa: (1) pakai kabel USB-A ke micro-USB/USB-C yang mendukung data (hindari kabel charge-only dan kabel USB C-to-C), " +
			"(2) colok langsung ke port USB-A di PC (hindari hub), " +
			"(3) cabut lalu colokkan kembali kabel USB Clova, " +
			"(4) bila driver belum sesuai, klik 'Install Driver WinUSB' lalu ulangi."
	}
	switch det.State {
	case StateUBootNeedsDriver:
		return CondDriverMissing, "Clova sudah masuk USB Boot Mode (1B8E:C003) tetapi driver WinUSB belum terpasang. " +
			"Klik 'Install Driver WinUSB', lalu cabut dan colokkan kembali kabel USB Clova."
	case StateUBootInitializing:
		return CondBootModeDetected, "Clova terdeteksi di USB Boot Mode (VID 1B8E, PID C003); Windows sedang menyiapkan driver WinUSB. " +
			"Tunggu beberapa detik. Bila lebih dari 10 detik tetap sama: cabut & colokkan kembali kabel, atau klik 'Install Driver WinUSB'."
	case StateUBootReady, StateRAMLinuxRNDIS:
		return CondReady, "Perangkat siap diproses. Jalankan 'Test RAM Boot Only' dulu untuk memastikan NAND tidak tersentuh."
	case StateLegacyOrADB:
		return CondNotDetected, "Clova terdeteksi di mode normal/ADB (18D1:4E26), bukan USB Boot Mode. " +
			"Cabut adaptor daya Clova, colok kabel USB data langsung ke PC tanpa menekan tombol, sampai muncul 1B8E:C003."
	default:
		return CondNotDetected, "Clova belum terdeteksi. Periksa: (1) kabel USB data (bukan charge-only), " +
			"(2) port USB-A langsung di PC, " +
			"(3) cara masuk USB Boot Mode: cabut adaptor daya Clova, colok kabel USB data langsung ke PC tanpa menekan tombol."
	}
}
