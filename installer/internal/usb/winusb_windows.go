//go:build windows

package usb

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modSetupAPI = windows.NewLazySystemDLL("setupapi.dll")
	modWinUSB   = windows.NewLazySystemDLL("winusb.dll")

	procSetupDiGetClassDevsW             = modSetupAPI.NewProc("SetupDiGetClassDevsW")
	procSetupDiEnumDeviceInfo            = modSetupAPI.NewProc("SetupDiEnumDeviceInfo")
	procSetupDiGetDeviceRegistryPropW    = modSetupAPI.NewProc("SetupDiGetDeviceRegistryPropertyW")
	procSetupDiGetDeviceInstanceIdW      = modSetupAPI.NewProc("SetupDiGetDeviceInstanceIdW")
	procSetupDiOpenDevRegKey             = modSetupAPI.NewProc("SetupDiOpenDevRegKey")
	procSetupDiEnumDeviceInterfaces      = modSetupAPI.NewProc("SetupDiEnumDeviceInterfaces")
	procSetupDiGetDeviceInterfaceDetailW = modSetupAPI.NewProc("SetupDiGetDeviceInterfaceDetailW")
	procSetupDiDestroyDeviceInfoList     = modSetupAPI.NewProc("SetupDiDestroyDeviceInfoList")

	procWinUsbInitialize             = modWinUSB.NewProc("WinUsb_Initialize")
	procWinUsbFree                   = modWinUSB.NewProc("WinUsb_Free")
	procWinUsbGetDescriptor          = modWinUSB.NewProc("WinUsb_GetDescriptor")
	procWinUsbQueryInterfaceSettings = modWinUSB.NewProc("WinUsb_QueryInterfaceSettings")
	procWinUsbQueryPipe              = modWinUSB.NewProc("WinUsb_QueryPipe")
	procWinUsbSetPipePolicy          = modWinUSB.NewProc("WinUsb_SetPipePolicy")
	procWinUsbResetPipe              = modWinUSB.NewProc("WinUsb_ResetPipe")
	procWinUsbAbortPipe              = modWinUSB.NewProc("WinUsb_AbortPipe")
	procWinUsbControlTransfer        = modWinUSB.NewProc("WinUsb_ControlTransfer")
	procWinUsbWritePipe              = modWinUSB.NewProc("WinUsb_WritePipe")
	procWinUsbReadPipe               = modWinUSB.NewProc("WinUsb_ReadPipe")
	procWinUsbGetOverlappedResult    = modWinUSB.NewProc("WinUsb_GetOverlappedResult")
)

const (
	digcfPresent         = 0x00000002
	digcfAllClasses      = 0x00000004
	digcfDeviceInterface = 0x00000010

	spdrpDeviceDesc = 0x00000000
	spdrpHardwareID = 0x00000001
	spdrpService    = 0x00000004

	dicsFlagGlobal = 0x00000001
	diregDev       = 0x00000001

	pipePolicyShortPacketTerminate = 0x01
	pipePolicyAutoClearStall       = 0x02
	pipePolicyTransferTimeout      = 0x03

	usbdPipeTypeBulk = 2
)

// GUID_DEVINTERFACE_USB_DEVICE = {A5DCBF10-6530-11D2-901F-00C04FB951ED}
var guidDevInterfaceUSBDevice = windows.GUID{
	Data1: 0xA5DCBF10,
	Data2: 0x6530,
	Data3: 0x11D2,
	Data4: [8]byte{0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED},
}

type spDevInfoData struct {
	cbSize    uint32
	classGUID windows.GUID
	devInst   uint32
	reserved  uintptr
}

type spDeviceInterfaceData struct {
	cbSize             uint32
	interfaceClassGUID windows.GUID
	flags              uint32
	reserved           uintptr
}

type usbInterfaceDescriptor struct {
	bLength            byte
	bDescriptorType    byte
	bInterfaceNumber   byte
	bAlternateSetting  byte
	bNumEndpoints      byte
	bInterfaceClass    byte
	bInterfaceSubClass byte
	bInterfaceProtocol byte
	iInterface         byte
}

type winusbPipeInfo struct {
	pipeType          uint32
	pipeID            byte
	_                 byte
	maximumPacketSize uint16
	interval          byte
	_                 [3]byte
}

// DetectClovaDevices scans Windows SetupAPI for Clova ON+ in U-Boot, RNDIS RAM-Linux, or ADB mode.
func DetectClovaDevices() DetectedDevice {
	usbEnum, _ := windows.UTF16PtrFromString("USB")
	hDevInfo, _, _ := procSetupDiGetClassDevsW.Call(
		0,
		uintptr(unsafe.Pointer(usbEnum)),
		0,
		digcfPresent|digcfAllClasses,
	)
	if hDevInfo == 0 || hDevInfo == uintptr(windows.InvalidHandle) {
		return DetectedDevice{State: StateDisconnected}
	}
	defer procSetupDiDestroyDeviceInfoList.Call(hDevInfo)

	var best DetectedDevice
	best.State = StateDisconnected

	for idx := uint32(0); ; idx++ {
		var devInfo spDevInfoData
		devInfo.cbSize = uint32(unsafe.Sizeof(devInfo))
		ret, _, _ := procSetupDiEnumDeviceInfo.Call(hDevInfo, uintptr(idx), uintptr(unsafe.Pointer(&devInfo)))
		if ret == 0 {
			break
		}

		hwIDs := strings.ToUpper(getDeviceRegPropString(hDevInfo, &devInfo, spdrpHardwareID))
		if hwIDs == "" {
			continue
		}
		service := getDeviceRegPropString(hDevInfo, &devInfo, spdrpService)
		desc := getDeviceRegPropString(hDevInfo, &devInfo, spdrpDeviceDesc)
		instID := getDeviceInstanceID(hDevInfo, &devInfo)

		// Priority 1: RAM Linux RNDIS Installer (1D6B:0104)
		if strings.Contains(hwIDs, "VID_1D6B&PID_0104") {
			return DetectedDevice{
				State:       StateRAMLinuxRNDIS,
				VID:         VIDRNDIS,
				PID:         PIDRNDIS,
				Description: desc,
				Service:     service,
				InstanceID:  instID,
			}
		}

		// Priority 2: Amlogic U-Boot USB Burn Mode (1B8E:C003)
		if strings.Contains(hwIDs, "VID_1B8E&PID_C003") {
			svcLower := strings.ToLower(strings.TrimSpace(service))
			if svcLower == "winusb" {
				devPath := findWinUSBInterfacePath(hDevInfo, &devInfo, "vid_1b8e&pid_c003")
				if devPath != "" {
					return DetectedDevice{
						State:       StateUBootReady,
						VID:         VIDUBoot,
						PID:         PIDUBoot,
						Description: desc,
						Service:     service,
						InstanceID:  instID,
						DevicePath:  devPath,
					}
				}
				// WinUSB is bound in registry, but PnP interface symbolic link is still initializing
				return DetectedDevice{
					State:       StateUBootInitializing,
					VID:         VIDUBoot,
					PID:         PIDUBoot,
					Description: desc,
					Service:     service,
					InstanceID:  instID,
				}
			}
			best = DetectedDevice{
				State:       StateUBootNeedsDriver,
				VID:         VIDUBoot,
				PID:         PIDUBoot,
				Description: desc,
				Service:     service,
				InstanceID:  instID,
			}
		}

		// Priority 3: ADB / Legacy Mode (18D1:4E26)
		if strings.Contains(hwIDs, "VID_18D1&PID_4E26") && best.State == StateDisconnected {
			best = DetectedDevice{
				State:       StateLegacyOrADB,
				VID:         VIDLegacy,
				PID:         PIDLegacy,
				Description: desc,
				Service:     service,
				InstanceID:  instID,
			}
		}
	}

	return best
}

func getDeviceRegPropString(hDevInfo uintptr, devInfo *spDevInfoData, prop uint32) string {
	buf := make([]uint16, 1024)
	var reqSize uint32
	ret, _, _ := procSetupDiGetDeviceRegistryPropW.Call(
		hDevInfo,
		uintptr(unsafe.Pointer(devInfo)),
		uintptr(prop),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)*2),
		uintptr(unsafe.Pointer(&reqSize)),
	)
	if ret == 0 {
		return ""
	}
	// Convert REG_SZ or REG_MULTI_SZ (replace embedded NULs with spaces)
	var parts []string
	start := 0
	for i := 0; i < len(buf); i++ {
		if buf[i] == 0 {
			if i > start {
				parts = append(parts, syscall.UTF16ToString(buf[start:i]))
			}
			if i+1 < len(buf) && buf[i+1] == 0 {
				break
			}
			start = i + 1
		}
	}
	return strings.Join(parts, " ")
}

func getDeviceInstanceID(hDevInfo uintptr, devInfo *spDevInfoData) string {
	buf := make([]uint16, 512)
	var reqSize uint32
	ret, _, _ := procSetupDiGetDeviceInstanceIdW.Call(
		hDevInfo,
		uintptr(unsafe.Pointer(devInfo)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&reqSize)),
	)
	if ret == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

func readDeviceInterfaceGUIDs(hDevInfo uintptr, devInfo *spDevInfoData) []windows.GUID {
	var out []windows.GUID
	hKey, _, _ := procSetupDiOpenDevRegKey.Call(
		hDevInfo,
		uintptr(unsafe.Pointer(devInfo)),
		dicsFlagGlobal,
		0,
		diregDev,
		windows.KEY_READ,
	)
	if hKey != 0 && hKey != uintptr(windows.InvalidHandle) {
		defer windows.RegCloseKey(windows.Handle(hKey))
		for _, valName := range []string{"DeviceInterfaceGUIDs", "DeviceInterfaceGUID"} {
			vPtr, _ := windows.UTF16PtrFromString(valName)
			buf := make([]uint16, 512)
			bufBytes := uint32(len(buf) * 2)
			var valType uint32
			if err := windows.RegQueryValueEx(windows.Handle(hKey), vPtr, nil, &valType, (*byte)(unsafe.Pointer(&buf[0])), &bufBytes); err == nil {
				start := 0
				for i := 0; i < int(bufBytes/2); i++ {
					if buf[i] == 0 {
						if i > start {
							s := strings.TrimSpace(syscall.UTF16ToString(buf[start:i]))
							if g, err := windows.GUIDFromString(s); err == nil {
								out = append(out, g)
							}
						}
						start = i + 1
					}
				}
			}
		}
	}
	out = append(out, guidDevInterfaceUSBDevice)
	return out
}

func findWinUSBInterfacePath(hDevInfo uintptr, devInfo *spDevInfoData, needleLower string) string {
	guids := readDeviceInterfaceGUIDs(hDevInfo, devInfo)
	for _, g := range guids {
		if p := enumerateInterfacePathByGUID(g, needleLower); p != "" {
			return p
		}
	}
	return ""
}

func enumerateInterfacePathByGUID(guid windows.GUID, needleLower string) string {
	hIf, _, _ := procSetupDiGetClassDevsW.Call(
		uintptr(unsafe.Pointer(&guid)),
		0,
		0,
		digcfPresent|digcfDeviceInterface,
	)
	if hIf == 0 || hIf == uintptr(windows.InvalidHandle) {
		return ""
	}
	defer procSetupDiDestroyDeviceInfoList.Call(hIf)

	for idx := uint32(0); ; idx++ {
		var ifData spDeviceInterfaceData
		ifData.cbSize = uint32(unsafe.Sizeof(ifData))
		ret, _, _ := procSetupDiEnumDeviceInterfaces.Call(
			hIf,
			0,
			uintptr(unsafe.Pointer(&guid)),
			uintptr(idx),
			uintptr(unsafe.Pointer(&ifData)),
		)
		if ret == 0 {
			break
		}

		var reqSize uint32
		procSetupDiGetDeviceInterfaceDetailW.Call(
			hIf,
			uintptr(unsafe.Pointer(&ifData)),
			0,
			0,
			uintptr(unsafe.Pointer(&reqSize)),
			0,
		)
		if reqSize < 8 || reqSize > 4096 {
			continue
		}

		raw := make([]byte, reqSize)
		// On Windows 64-bit (amd64), SP_DEVICE_INTERFACE_DETAIL_DATA_W.cbSize MUST be 8.
		*(*uint32)(unsafe.Pointer(&raw[0])) = 8

		ret, _, _ = procSetupDiGetDeviceInterfaceDetailW.Call(
			hIf,
			uintptr(unsafe.Pointer(&ifData)),
			uintptr(unsafe.Pointer(&raw[0])),
			uintptr(reqSize),
			uintptr(unsafe.Pointer(&reqSize)),
			0,
		)
		if ret == 0 {
			continue
		}
		// DevicePath starts at byte offset 4 (UTF-16LE null-terminated)
		u16Count := (len(raw) - 4) / 2
		u16Slice := unsafe.Slice((*uint16)(unsafe.Pointer(&raw[4])), u16Count)
		path := syscall.UTF16ToString(u16Slice)
		if strings.Contains(strings.ToLower(path), needleLower) {
			return path
		}
	}
	return ""
}

// WinUSBDevice implements Transport using Windows native winusb.dll (ZERO libusb-1.0.dll).
// Uses explicit OVERLAPPED I/O matching libusb's Windows WinUSB backend.
type WinUSBDevice struct {
	fileHandle   windows.Handle
	winusbHandle uintptr
	bulkOutPipe  byte
	bulkInPipe   byte
	maxPktOut    uint16
	vid          uint16
	pid          uint16
	bcdDevice    uint16
	numConfigs   byte
	numEndpoints byte
	devicePath   string
}

// OpenUBoot opens a WinUSB-bound Clova U-Boot device, initializes WinUSB, queries descriptors &
// bulk endpoints, and configures pipe timeouts WITHOUT sending CLEAR_FEATURE(ENDPOINT_HALT)
// (calling WinUsb_ResetPipe before Identify 0x20 stalls Amlogic AXG U-Boot's USB gadget!).
func OpenUBoot(devicePath string) (Transport, error) {
	if devicePath == "" {
		det := DetectClovaDevices()
		if det.State != StateUBootReady || det.DevicePath == "" {
			return nil, fmt.Errorf("perangkat Clova U-Boot (WinUSB) tidak siap: %s", det.Summary())
		}
		devicePath = det.DevicePath
	}

	pUTF16, err := windows.UTF16PtrFromString(devicePath)
	if err != nil {
		return nil, err
	}
	fh, err := windows.CreateFile(
		pUTF16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OVERLAPPED,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("CreateFile WinUSB gagal (%s): %w", devicePath, err)
	}

	var wh uintptr
	ret, _, callErr := procWinUsbInitialize.Call(uintptr(fh), uintptr(unsafe.Pointer(&wh)))
	if ret == 0 {
		_ = windows.CloseHandle(fh)
		return nil, fmt.Errorf("WinUsb_Initialize gagal: %w", callErr)
	}

	d := &WinUSBDevice{
		fileHandle:   fh,
		winusbHandle: wh,
		bulkOutPipe:  0x02,
		bulkInPipe:   0x81,
		maxPktOut:    512,
		devicePath:   devicePath,
	}

	// Read USB Device Descriptor (type 1, 18 bytes) for diagnostics & liveness check
	var desc [18]byte
	var descLen uint32
	rDesc, _, _ := procWinUsbGetDescriptor.Call(
		wh,
		1, // USB_DEVICE_DESCRIPTOR_TYPE
		0,
		0,
		uintptr(unsafe.Pointer(&desc[0])),
		uintptr(len(desc)),
		uintptr(unsafe.Pointer(&descLen)),
	)
	if rDesc != 0 && descLen >= 18 {
		d.vid = uint16(desc[8]) | (uint16(desc[9]) << 8)
		d.pid = uint16(desc[10]) | (uint16(desc[11]) << 8)
		d.bcdDevice = uint16(desc[12]) | (uint16(desc[13]) << 8)
		d.numConfigs = desc[17]
	}

	// Query interface 0 endpoints to confirm exact bulk pipe addresses
	var ifDesc usbInterfaceDescriptor
	ret, _, _ = procWinUsbQueryInterfaceSettings.Call(wh, 0, uintptr(unsafe.Pointer(&ifDesc)))
	if ret != 0 {
		d.numEndpoints = ifDesc.bNumEndpoints
		for ep := byte(0); ep < ifDesc.bNumEndpoints; ep++ {
			var pi winusbPipeInfo
			r2, _, _ := procWinUsbQueryPipe.Call(wh, 0, uintptr(ep), uintptr(unsafe.Pointer(&pi)))
			if r2 != 0 && pi.pipeType == usbdPipeTypeBulk {
				if (pi.pipeID & 0x80) != 0 {
					d.bulkInPipe = pi.pipeID
				} else {
					d.bulkOutPipe = pi.pipeID
					if pi.maximumPacketSize > 0 {
						d.maxPktOut = pi.maximumPacketSize
					}
				}
			}
		}
	}

	// Configure reliable WinUSB pipe policies on bulk endpoints only.
	// EP0 timeout is enforced via explicit OVERLAPPED + WaitForSingleObject.
	// IMPORTANT: Do NOT call ResetBulkPipes() here — CLEAR_FEATURE before Identify (0x20)
	// can stall/disconnect Amlogic AXG U-Boot's minimal burn-mode gadget.
	d.configurePipe(d.bulkOutPipe, 15000)
	d.configurePipe(d.bulkInPipe, 15000)
	return d, nil
}

func (d *WinUSBDevice) Info() string {
	return fmt.Sprintf("VID=%04X PID=%04X bcdDevice=%04X cfg=%d eps=%d bulkOut=0x%02X(max=%d) bulkIn=0x%02X",
		d.vid, d.pid, d.bcdDevice, d.numConfigs, d.numEndpoints, d.bulkOutPipe, d.maxPktOut, d.bulkInPipe)
}

func (d *WinUSBDevice) setPipeTimeout(pipeID byte, timeoutMs uint32) {
	procWinUsbSetPipePolicy.Call(
		d.winusbHandle,
		uintptr(pipeID),
		pipePolicyTransferTimeout,
		4,
		uintptr(unsafe.Pointer(&timeoutMs)),
	)
}

func (d *WinUSBDevice) configurePipe(pipeID byte, timeoutMs uint32) {
	d.setPipeTimeout(pipeID, timeoutMs)
	// AUTO_CLEAR_STALL = 1
	one := byte(1)
	procWinUsbSetPipePolicy.Call(
		d.winusbHandle,
		uintptr(pipeID),
		pipePolicyAutoClearStall,
		1,
		uintptr(unsafe.Pointer(&one)),
	)
	// SHORT_PACKET_TERMINATE = 0 (no spurious ZLP on 4096-byte aligned blocks)
	if (pipeID & 0x80) == 0 {
		zero := byte(0)
		procWinUsbSetPipePolicy.Call(
			d.winusbHandle,
			uintptr(pipeID),
			pipePolicyShortPacketTerminate,
			1,
			uintptr(unsafe.Pointer(&zero)),
		)
	}
}

func (d *WinUSBDevice) ResetBulkPipes() error {
	procWinUsbResetPipe.Call(d.winusbHandle, uintptr(d.bulkOutPipe))
	procWinUsbResetPipe.Call(d.winusbHandle, uintptr(d.bulkInPipe))
	return nil
}

// packSetupPacket encodes the 8-byte WINUSB_SETUP_PACKET by-value into a single x64 register.
func packSetupPacket(reqType, req byte, val, idx, length uint16) uintptr {
	v := uint64(reqType) |
		(uint64(req) << 8) |
		(uint64(val) << 16) |
		(uint64(idx) << 32) |
		(uint64(length) << 48)
	return uintptr(v)
}

func (d *WinUSBDevice) waitOverlapped(ov *windows.Overlapped, abortPipe byte, timeoutMs uint32) (uint32, error) {
	waitRes, err := windows.WaitForSingleObject(ov.HEvent, timeoutMs)
	if waitRes == uint32(windows.WAIT_TIMEOUT) {
		if abortPipe != 0 {
			procWinUsbAbortPipe.Call(d.winusbHandle, uintptr(abortPipe))
		}
		var dummy uint32
		procWinUsbGetOverlappedResult.Call(d.winusbHandle, uintptr(unsafe.Pointer(ov)), uintptr(unsafe.Pointer(&dummy)), 1)
		return 0, fmt.Errorf("USB transfer timeout setelah %d ms", timeoutMs)
	}
	if waitRes != windows.WAIT_OBJECT_0 {
		return 0, fmt.Errorf("WaitForSingleObject gagal (res=%d): %w", waitRes, err)
	}
	var transferred uint32
	ret, _, callErr := procWinUsbGetOverlappedResult.Call(
		d.winusbHandle,
		uintptr(unsafe.Pointer(ov)),
		uintptr(unsafe.Pointer(&transferred)),
		0,
	)
	if ret == 0 {
		errno, _ := callErr.(syscall.Errno)
		return transferred, fmt.Errorf("WinUSB error %d: %w", uint32(errno), callErr)
	}
	return transferred, nil
}

func (d *WinUSBDevice) ControlIn(reqType, req byte, val, idx uint16, length int) ([]byte, error) {
	buf := make([]byte, length)
	var bufPtr uintptr
	if length > 0 {
		bufPtr = uintptr(unsafe.Pointer(&buf[0]))
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	setup := packSetupPacket(reqType, req, val, idx, uint16(length))
	// Per Microsoft WinUSB spec: LengthTransferred MUST be NULL (0) when Overlapped != NULL.
	ret, _, callErr := procWinUsbControlTransfer.Call(
		d.winusbHandle,
		setup,
		bufPtr,
		uintptr(length),
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	if ret != 0 {
		var transferred uint32
		procWinUsbGetOverlappedResult.Call(d.winusbHandle, uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&transferred)), 0)
		return buf[:transferred], nil
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == windows.ERROR_IO_PENDING {
		transferred, err := d.waitOverlapped(&ov, 0, 5000)
		if err != nil {
			return nil, fmt.Errorf("WinUsb_ControlTransfer IN (0x%02x) gagal: %w", req, err)
		}
		return buf[:transferred], nil
	}
	errno, _ := callErr.(syscall.Errno)
	return nil, fmt.Errorf("WinUsb_ControlTransfer IN (0x%02x) gagal (code=%d): %w", req, uint32(errno), callErr)
}

func (d *WinUSBDevice) ControlOut(reqType, req byte, val, idx uint16, data []byte) error {
	var bufPtr uintptr
	if len(data) > 0 {
		bufPtr = uintptr(unsafe.Pointer(&data[0]))
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	setup := packSetupPacket(reqType, req, val, idx, uint16(len(data)))
	ret, _, callErr := procWinUsbControlTransfer.Call(
		d.winusbHandle,
		setup,
		bufPtr,
		uintptr(len(data)),
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	if ret != 0 {
		var transferred uint32
		procWinUsbGetOverlappedResult.Call(d.winusbHandle, uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&transferred)), 0)
		if int(transferred) != len(data) {
			return fmt.Errorf("WinUsb_ControlTransfer OUT (0x%02x) short write: %d/%d B", req, transferred, len(data))
		}
		return nil
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == windows.ERROR_IO_PENDING {
		transferred, err := d.waitOverlapped(&ov, 0, 5000)
		if err != nil {
			return fmt.Errorf("WinUsb_ControlTransfer OUT (0x%02x) gagal: %w", req, err)
		}
		if int(transferred) != len(data) {
			return fmt.Errorf("WinUsb_ControlTransfer OUT (0x%02x) short write: %d/%d B", req, transferred, len(data))
		}
		return nil
	}
	errno, _ := callErr.(syscall.Errno)
	return fmt.Errorf("WinUsb_ControlTransfer OUT (0x%02x) gagal (code=%d): %w", req, uint32(errno), callErr)
}

func (d *WinUSBDevice) BulkWrite(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	// Per Microsoft WinUSB spec: LengthTransferred MUST be NULL (0) when Overlapped != NULL.
	ret, _, callErr := procWinUsbWritePipe.Call(
		d.winusbHandle,
		uintptr(d.bulkOutPipe),
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	if ret != 0 {
		var written uint32
		procWinUsbGetOverlappedResult.Call(d.winusbHandle, uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&written)), 0)
		return int(written), nil
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == windows.ERROR_IO_PENDING {
		written, err := d.waitOverlapped(&ov, d.bulkOutPipe, 15000)
		if err != nil {
			return int(written), fmt.Errorf("WinUsb_WritePipe (0x%02x, %dB) gagal: %w", d.bulkOutPipe, len(data), err)
		}
		return int(written), nil
	}
	errno, _ := callErr.(syscall.Errno)
	return 0, fmt.Errorf("WinUsb_WritePipe (0x%02x, %dB) gagal (code=%d): %w", d.bulkOutPipe, len(data), uint32(errno), callErr)
}

func (d *WinUSBDevice) BulkRead(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	ret, _, callErr := procWinUsbReadPipe.Call(
		d.winusbHandle,
		uintptr(d.bulkInPipe),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	if ret != 0 {
		var readN uint32
		procWinUsbGetOverlappedResult.Call(d.winusbHandle, uintptr(unsafe.Pointer(&ov)), uintptr(unsafe.Pointer(&readN)), 0)
		return int(readN), nil
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == windows.ERROR_IO_PENDING {
		readN, err := d.waitOverlapped(&ov, d.bulkInPipe, 15000)
		if err != nil {
			return int(readN), fmt.Errorf("WinUsb_ReadPipe (0x%02x) gagal: %w", d.bulkInPipe, err)
		}
		return int(readN), nil
	}
	errno, _ := callErr.(syscall.Errno)
	return 0, fmt.Errorf("WinUsb_ReadPipe (0x%02x) gagal (code=%d): %w", d.bulkInPipe, uint32(errno), callErr)
}

func (d *WinUSBDevice) Close() error {
	if d.winusbHandle != 0 {
		procWinUsbFree.Call(d.winusbHandle)
		d.winusbHandle = 0
	}
	if d.fileHandle != 0 && d.fileHandle != windows.InvalidHandle {
		_ = windows.CloseHandle(d.fileHandle)
		d.fileHandle = 0
	}
	return nil
}

// LaunchDriverInstaller invokes bundled wdi-simple.exe (automated) or official zadig-2.9.exe
// to bind Microsoft WinUSB driver to Clova ON+ U-Boot (1B8E:C003).
func LaunchDriverInstaller(baseDir string, logFn func(string)) error {
	wdiPath := filepath.Join(baseDir, "drivers", "wdi-simple.exe")
	if _, err := os.Stat(wdiPath); err == nil {
		if logFn != nil {
			logFn("[DRIVER] Menjalankan instalasi otomatis WinUSB via wdi-simple.exe...")
		}
		cmd := exec.Command(wdiPath,
			"--vid", "0x1B8E",
			"--pid", "0xC003",
			"--type", "0",
			"--name", "Clova ON+ (U-Boot)",
			"--progressbar",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("wdi-simple gagal: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	zadigPath := filepath.Join(baseDir, "drivers", "zadig-2.9.exe")
	if _, err := os.Stat(zadigPath); err == nil {
		if logFn != nil {
			logFn("[DRIVER] Membuka Zadig 2.9 (resmi libwdi) untuk instalasi WinUSB 1B8E:C003...")
			logFn("[DRIVER] Panduan Zadig: Options -> List All Devices -> pilih 'GX-CHIP' / 'WorldCup Device' (1B8E:C003) -> pilih 'WinUSB' -> klik 'Install Driver' / 'Replace Driver'.")
		}
		cmd := exec.Command(zadigPath)
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("gagal membuka zadig-2.9.exe: %w", err)
		}
		return nil
	}

	return fmt.Errorf("file drivers\\zadig-2.9.exe tidak ditemukan di folder installer (%s)", filepath.Join(baseDir, "drivers"))
}
