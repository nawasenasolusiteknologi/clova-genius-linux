//go:build linux

package usb

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// Linux backend for the Clova ON+ U-Boot USB burn mode (1B8E:C003).
//
// It talks to the kernel usbfs device node (/dev/bus/usb/BBB/DDD) directly
// with USBDEVFS_CONTROL / USBDEVFS_BULK ioctls, so the binary stays pure Go
// (CGO_ENABLED=0) with no libusb dependency, mirroring the pure-Go WinUSB
// backend on Windows.
//
// Safety rules carried over from the Windows backend:
//   - Never CLEAR_FEATURE(ENDPOINT_HALT) before the Identify handshake; it
//     stalls the Amlogic AXG U-Boot gadget. ResetBulkPipes is only called by
//     the ramboot layer when recovering from a stalled bulk transfer.
//   - Interface claiming is host-side only and is deferred until the first
//     bulk write, after Identify has locked the U-Boot window.
//   - No SET_CONFIGURATION / SET_INTERFACE traffic is generated.

const (
	usbdevfsControl          = 0xC0185500 // _IOWR('U', 0, struct usbdevfs_ctrltransfer)  (24 bytes)
	usbdevfsBulk             = 0xC0185502 // _IOWR('U', 2, struct usbdevfs_bulktransfer)  (24 bytes)
	usbdevfsClaimInterface   = 0x8004550F // _IOR('U', 15, unsigned int)
	usbdevfsReleaseInterface = 0x80045510 // _IOR('U', 16, unsigned int)
	usbdevfsClearHalt        = 0x80045515 // _IOR('U', 21, unsigned int)
	usbdevfsDisconnectClaim  = 0x8108551B // _IOR('U', 27, struct usbdevfs_disconnect_claim) (264 bytes)

	controlTimeoutMs = 5000
	bulkTimeoutMs    = 15000
)

type ctrlTransfer struct {
	bRequestType byte
	bRequest     byte
	wValue       uint16
	wIndex       uint16
	wLength      uint16
	timeout      uint32
	_            uint32 // padding before pointer on 64-bit
	data         unsafe.Pointer
}

type bulkTransfer struct {
	ep      uint32
	length  uint32
	timeout uint32
	_       uint32 // padding before pointer on 64-bit
	data    unsafe.Pointer
}

type disconnectClaim struct {
	iface  uint32
	flags  uint32
	driver [256]byte
}

func ioctl(fd uintptr, request uintptr, arg unsafe.Pointer) (uintptr, syscall.Errno) {
	r1, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(arg))
	return r1, errno
}

// sysfsUSBDevice is one physical USB device as seen under /sys/bus/usb/devices.
type sysfsUSBDevice struct {
	name       string // e.g. "1-2"
	vid, pid   uint16
	busNum     int
	devNum     int
	product    string
	driver     string // driver bound to interface 0, if any
	devicePath string // /dev/bus/usb/BBB/DDD
}

func readSysfsTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func scanSysfsUSB() []sysfsUSBDevice {
	const root = "/sys/bus/usb/devices"
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []sysfsUSBDevice
	for _, e := range entries {
		name := e.Name()
		if strings.Contains(name, ":") {
			continue // interface entry, not a device
		}
		dir := filepath.Join(root, name)
		vidStr := readSysfsTrim(filepath.Join(dir, "idVendor"))
		pidStr := readSysfsTrim(filepath.Join(dir, "idProduct"))
		if vidStr == "" || pidStr == "" {
			continue
		}
		vid, err1 := strconv.ParseUint(vidStr, 16, 16)
		pid, err2 := strconv.ParseUint(pidStr, 16, 16)
		busNum, err3 := strconv.Atoi(readSysfsTrim(filepath.Join(dir, "busnum")))
		devNum, err4 := strconv.Atoi(readSysfsTrim(filepath.Join(dir, "devnum")))
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		driver := ""
		if link, err := os.Readlink(filepath.Join(dir, name+":1.0", "driver")); err == nil {
			driver = filepath.Base(link)
		}
		out = append(out, sysfsUSBDevice{
			name:       name,
			vid:        uint16(vid),
			pid:        uint16(pid),
			busNum:     busNum,
			devNum:     devNum,
			product:    readSysfsTrim(filepath.Join(dir, "product")),
			driver:     driver,
			devicePath: fmt.Sprintf("/dev/bus/usb/%03d/%03d", busNum, devNum),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// DetectClovaDevices scans sysfs for the Clova ON+ in RAM-Linux RNDIS,
// U-Boot burn mode, or legacy/ADB mode, in that priority order.
func DetectClovaDevices() DetectedDevice {
	devices := scanSysfsUSB()
	var best DetectedDevice
	best.State = StateDisconnected

	for _, d := range devices {
		switch {
		case d.vid == VIDRNDIS && d.pid == PIDRNDIS:
			return DetectedDevice{
				State:       StateRAMLinuxRNDIS,
				VID:         d.vid,
				PID:         d.pid,
				Description: d.product,
				Service:     d.driver,
				InstanceID:  d.name,
				DevicePath:  d.devicePath,
			}
		case d.vid == VIDUBoot && d.pid == PIDUBoot:
			svc := d.driver
			if svc == "" {
				svc = "usbfs"
			}
			best = DetectedDevice{
				State:       StateUBootReady,
				VID:         d.vid,
				PID:         d.pid,
				Description: d.product,
				Service:     svc,
				InstanceID:  d.name,
				DevicePath:  d.devicePath,
			}
		case d.vid == VIDLegacy && d.pid == PIDLegacy && best.State == StateDisconnected:
			best = DetectedDevice{
				State:       StateLegacyOrADB,
				VID:         d.vid,
				PID:         d.pid,
				Description: d.product,
				Service:     d.driver,
				InstanceID:  d.name,
				DevicePath:  d.devicePath,
			}
		}
	}
	return best
}

// LinuxUSBDevice implements Transport over a usbfs device node.
type LinuxUSBDevice struct {
	file       *os.File
	devicePath string
	sysfsName  string
	vid, pid   uint16
	bulkOut    byte
	bulkIn     byte
	maxPktOut  uint16
	claimed    bool
}

// OpenUBoot opens the Clova U-Boot device node. It deliberately does not
// claim the interface or clear endpoint halts here; see the package notes.
func OpenUBoot(devicePath string) (Transport, error) {
	if devicePath == "" {
		det := DetectClovaDevices()
		if det.State != StateUBootReady || det.DevicePath == "" {
			return nil, fmt.Errorf("perangkat Clova U-Boot tidak siap: %s", det.Summary())
		}
		devicePath = det.DevicePath
	}

	f, err := os.OpenFile(devicePath, os.O_RDWR, 0)
	if err != nil {
		if os.IsPermission(err) {
			return nil, fmt.Errorf("permission denied membuka %s: jalankan dengan sudo, atau pasang udev rule 99-clova-uboot.rules yang disertakan lalu colok ulang USB", devicePath)
		}
		return nil, fmt.Errorf("membuka %s gagal: %w", devicePath, err)
	}

	d := &LinuxUSBDevice{
		file:       f,
		devicePath: devicePath,
		vid:        VIDUBoot,
		pid:        PIDUBoot,
		bulkOut:    0x02,
		bulkIn:     0x81,
		maxPktOut:  512,
	}
	d.discoverEndpoints()
	return d, nil
}

// discoverEndpoints reads bulk endpoint addresses from sysfs (no USB traffic,
// so it cannot disturb the short U-Boot window). Defaults stay 0x02/0x81.
func (d *LinuxUSBDevice) discoverEndpoints() {
	for _, dev := range scanSysfsUSB() {
		if dev.devicePath != d.devicePath {
			continue
		}
		d.sysfsName = dev.name
		d.vid, d.pid = dev.vid, dev.pid
		ifaceDir := filepath.Join("/sys/bus/usb/devices", dev.name+":1.0")
		entries, err := os.ReadDir(ifaceDir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), "ep_") {
				continue
			}
			epDir := filepath.Join(ifaceDir, e.Name())
			// bmAttributes transfer type bits: 2 = bulk.
			attrStr := readSysfsTrim(filepath.Join(epDir, "bmAttributes"))
			attr, err := strconv.ParseUint(attrStr, 16, 8)
			if err != nil || attr&0x03 != 0x02 {
				continue
			}
			addrStr := readSysfsTrim(filepath.Join(epDir, "bEndpointAddress"))
			addr, err := strconv.ParseUint(addrStr, 16, 8)
			if err != nil {
				continue
			}
			if addr&0x80 != 0 {
				d.bulkIn = byte(addr)
			} else {
				d.bulkOut = byte(addr)
				if pktStr := readSysfsTrim(filepath.Join(epDir, "wMaxPacketSize")); pktStr != "" {
					if pkt, err := strconv.ParseUint(pktStr, 16, 16); err == nil && pkt > 0 {
						d.maxPktOut = uint16(pkt)
					}
				}
			}
		}
		return
	}
}

func (d *LinuxUSBDevice) Info() string {
	return fmt.Sprintf("VID=%04X PID=%04X sysfs=%s node=%s bulkOut=0x%02X(max=%d) bulkIn=0x%02X",
		d.vid, d.pid, d.sysfsName, d.devicePath, d.bulkOut, d.maxPktOut, d.bulkIn)
}

func (d *LinuxUSBDevice) claimInterface() error {
	if d.claimed {
		return nil
	}
	var iface uint32
	_, errno := ioctl(d.file.Fd(), usbdevfsClaimInterface, unsafe.Pointer(&iface))
	if errno == syscall.EBUSY {
		// A kernel driver holds interface 0; disconnect it and claim.
		// This is the U-Boot burn-mode gadget, so no host driver is needed.
		dc := disconnectClaim{iface: 0, flags: 0}
		_, errno = ioctl(d.file.Fd(), usbdevfsDisconnectClaim, unsafe.Pointer(&dc))
	}
	if errno != 0 {
		return fmt.Errorf("claim interface 0 gagal: %w", errno)
	}
	d.claimed = true
	return nil
}

func (d *LinuxUSBDevice) ControlIn(reqType, req byte, val, idx uint16, length int) ([]byte, error) {
	buf := make([]byte, length)
	var dataPtr unsafe.Pointer
	if length > 0 {
		dataPtr = unsafe.Pointer(&buf[0])
	}
	ct := ctrlTransfer{
		bRequestType: reqType,
		bRequest:     req,
		wValue:       val,
		wIndex:       idx,
		wLength:      uint16(length),
		timeout:      controlTimeoutMs,
		data:         dataPtr,
	}
	for {
		r1, errno := ioctl(d.file.Fd(), usbdevfsControl, unsafe.Pointer(&ct))
		if errno == syscall.EINTR {
			continue // control-IN is idempotent, safe to retry
		}
		if errno != 0 {
			return nil, fmt.Errorf("USBDEVFS_CONTROL IN (0x%02x) gagal: %w", req, errno)
		}
		n := int(r1)
		if n > length {
			n = length
		}
		return buf[:n], nil
	}
}

func (d *LinuxUSBDevice) ControlOut(reqType, req byte, val, idx uint16, data []byte) error {
	var dataPtr unsafe.Pointer
	if len(data) > 0 {
		dataPtr = unsafe.Pointer(&data[0])
	}
	ct := ctrlTransfer{
		bRequestType: reqType,
		bRequest:     req,
		wValue:       val,
		wIndex:       idx,
		wLength:      uint16(len(data)),
		timeout:      controlTimeoutMs,
		data:         dataPtr,
	}
	r1, errno := ioctl(d.file.Fd(), usbdevfsControl, unsafe.Pointer(&ct))
	if errno != 0 {
		return fmt.Errorf("USBDEVFS_CONTROL OUT (0x%02x) gagal: %w", req, errno)
	}
	if int(r1) != len(data) {
		return fmt.Errorf("USBDEVFS_CONTROL OUT (0x%02x) short write: %d/%d B", req, int(r1), len(data))
	}
	return nil
}

func (d *LinuxUSBDevice) BulkWrite(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if err := d.claimInterface(); err != nil {
		return 0, err
	}
	bt := bulkTransfer{
		ep:      uint32(d.bulkOut),
		length:  uint32(len(data)),
		timeout: bulkTimeoutMs,
		data:    unsafe.Pointer(&data[0]),
	}
	r1, errno := ioctl(d.file.Fd(), usbdevfsBulk, unsafe.Pointer(&bt))
	if errno != 0 {
		return int(r1), fmt.Errorf("USBDEVFS_BULK OUT (0x%02x, %dB) gagal: %w", d.bulkOut, len(data), errno)
	}
	return int(r1), nil
}

func (d *LinuxUSBDevice) BulkRead(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	if err := d.claimInterface(); err != nil {
		return 0, err
	}
	bt := bulkTransfer{
		ep:      uint32(d.bulkIn),
		length:  uint32(len(buf)),
		timeout: bulkTimeoutMs,
		data:    unsafe.Pointer(&buf[0]),
	}
	r1, errno := ioctl(d.file.Fd(), usbdevfsBulk, unsafe.Pointer(&bt))
	if errno != 0 {
		return int(r1), fmt.Errorf("USBDEVFS_BULK IN (0x%02x) gagal: %w", d.bulkIn, errno)
	}
	return int(r1), nil
}

// ResetBulkPipes clears endpoint halts, which also resyncs the USB
// DATA0/DATA1 toggle. Only for stall recovery, never before Identify.
func (d *LinuxUSBDevice) ResetBulkPipes() error {
	for _, ep := range []byte{d.bulkOut, d.bulkIn} {
		ep32 := uint32(ep)
		_, _ = ioctl(d.file.Fd(), usbdevfsClearHalt, unsafe.Pointer(&ep32))
	}
	return nil
}

func (d *LinuxUSBDevice) Close() error {
	if d.file == nil {
		return nil
	}
	if d.claimed {
		var iface uint32
		_, _ = ioctl(d.file.Fd(), usbdevfsReleaseInterface, unsafe.Pointer(&iface))
		d.claimed = false
	}
	err := d.file.Close()
	d.file = nil
	return err
}

// LaunchDriverInstaller has no Windows-driver equivalent on Linux; access is
// governed by udev permissions on the usbfs node.
func LaunchDriverInstaller(baseDir string, logFn func(string)) error {
	return fmt.Errorf("di Linux tidak ada driver yang perlu dipasang: jalankan dengan sudo, atau pasang udev rule 99-clova-uboot.rules yang disertakan")
}
