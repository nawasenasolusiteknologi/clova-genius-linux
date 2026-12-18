package usb

import "fmt"

const (
	VIDUBoot uint16 = 0x1B8E
	PIDUBoot uint16 = 0xC003

	VIDRNDIS uint16 = 0x1D6B
	PIDRNDIS uint16 = 0x0104

	VIDLegacy uint16 = 0x18D1
	PIDLegacy uint16 = 0x4E26
)

type DeviceState int

const (
	StateDisconnected DeviceState = iota
	StateUBootNeedsDriver
	StateUBootInitializing
	StateUBootReady
	StateRAMLinuxRNDIS
	StateLegacyOrADB
)

func (s DeviceState) String() string {
	switch s {
	case StateDisconnected:
		return "Tidak terdeteksi"
	case StateUBootNeedsDriver:
		return "Clova U-Boot (1B8E:C003) — Driver USB belum siap"
	case StateUBootInitializing:
		return "Clova U-Boot (1B8E:C003) — USB sedang inisialisasi..."
	case StateUBootReady:
		return "Clova U-Boot (1B8E:C003) — Siap (USB)"
	case StateRAMLinuxRNDIS:
		return "Clova RAM Linux (USB RNDIS) — Siap Flash/Backup"
	case StateLegacyOrADB:
		return "Clova Mode ADB/Normal (18D1:4E26) — Masuk mode U-Boot dulu"
	default:
		return "Tidak diketahui"
	}
}

type DetectedDevice struct {
	State       DeviceState
	VID         uint16
	PID         uint16
	Description string
	Service     string
	InstanceID  string
	DevicePath  string
}

func (d DetectedDevice) Summary() string {
	if d.State == StateDisconnected {
		return d.State.String()
	}
	drv := d.Service
	if drv == "" {
		drv = "belum ada driver"
	}
	return fmt.Sprintf("%s [VID:%04X PID:%04X, driver=%s]", d.State.String(), d.VID, d.PID, drv)
}

// Transport abstracts low-level USB control & bulk transfers so ramboot can be tested offline.
type Transport interface {
	ControlIn(reqType, req byte, val, idx uint16, length int) ([]byte, error)
	ControlOut(reqType, req byte, val, idx uint16, data []byte) error
	BulkWrite(data []byte) (int, error)
	BulkRead(buf []byte) (int, error)
	ResetBulkPipes() error
	Info() string
	Close() error
}
