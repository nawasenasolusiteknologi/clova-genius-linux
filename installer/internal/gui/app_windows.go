//go:build windows

package gui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"clova-xiaozhi-installer/internal/edition"
	"clova-xiaozhi-installer/internal/landiscover"
	"clova-xiaozhi-installer/internal/orchestrator"
	"clova-xiaozhi-installer/internal/sshflash"
	"clova-xiaozhi-installer/internal/usb"
)

var (
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modGdi32    = windows.NewLazySystemDLL("gdi32.dll")
	modComctl32 = windows.NewLazySystemDLL("comctl32.dll")
	modShell32  = windows.NewLazySystemDLL("shell32.dll")
	modComdlg32 = windows.NewLazySystemDLL("comdlg32.dll")
	modOle32    = windows.NewLazySystemDLL("ole32.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetModuleHandleW     = modKernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW     = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW      = modUser32.NewProc("CreateWindowExW")
	procShowWindow           = modUser32.NewProc("ShowWindow")
	procUpdateWindow         = modUser32.NewProc("UpdateWindow")
	procGetMessageW          = modUser32.NewProc("GetMessageW")
	procTranslateMessage     = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW     = modUser32.NewProc("DispatchMessageW")
	procDefWindowProcW       = modUser32.NewProc("DefWindowProcW")
	procPostQuitMessage      = modUser32.NewProc("PostQuitMessage")
	procSendMessageW         = modUser32.NewProc("SendMessageW")
	procPostMessageW         = modUser32.NewProc("PostMessageW")
	procSetWindowTextW       = modUser32.NewProc("SetWindowTextW")
	procGetWindowTextLengthW = modUser32.NewProc("GetWindowTextLengthW")
	procGetWindowTextW       = modUser32.NewProc("GetWindowTextW")
	procEnableWindow         = modUser32.NewProc("EnableWindow")
	procMessageBoxW          = modUser32.NewProc("MessageBoxW")
	procLoadCursorW          = modUser32.NewProc("LoadCursorW")
	procGetSystemMetrics     = modUser32.NewProc("GetSystemMetrics")
	procSetTimer             = modUser32.NewProc("SetTimer")
	procKillTimer            = modUser32.NewProc("KillTimer")
	procCreateFontW          = modGdi32.NewProc("CreateFontW")
	procSetBkMode            = modGdi32.NewProc("SetBkMode")
	procGetSysColorBrush     = modUser32.NewProc("GetSysColorBrush")
	procInitCommonControlsEx = modComctl32.NewProc("InitCommonControlsEx")
	procSHBrowseForFolderW   = modShell32.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDListW = modShell32.NewProc("SHGetPathFromIDListW")
	procCoTaskMemFree        = modOle32.NewProc("CoTaskMemFree")
	procGetOpenFileNameW     = modComdlg32.NewProc("GetOpenFileNameW")
	procShellExecuteW        = modShell32.NewProc("ShellExecuteW")
	procOpenClipboard        = modUser32.NewProc("OpenClipboard")
	procEmptyClipboard       = modUser32.NewProc("EmptyClipboard")
	procSetClipboardData     = modUser32.NewProc("SetClipboardData")
	procCloseClipboard       = modUser32.NewProc("CloseClipboard")
	procGlobalAlloc          = modKernel32.NewProc("GlobalAlloc")
	procGlobalLock           = modKernel32.NewProc("GlobalLock")
	procGlobalUnlock         = modKernel32.NewProc("GlobalUnlock")
	procRtlMoveMemory        = modKernel32.NewProc("RtlMoveMemory")
	procDestroyWindow        = modUser32.NewProc("DestroyWindow")
	procGetWindowRect        = modUser32.NewProc("GetWindowRect")
)

const (
	wsOverlapped  = 0x00000000
	wsPopup       = 0x80000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsMinimizeBox = 0x00020000
	wsVisible     = 0x10000000
	wsChild       = 0x40000000
	wsTabStop     = 0x00010000
	wsGroup       = 0x00020000
	wsVScroll     = 0x00200000
	wsBorder      = 0x00800000

	wsExClientEdge = 0x00000200

	bsPushButton      = 0x00000000
	bsDefPushButton   = 0x00000001
	bsAutoCheckBox    = 0x00000003
	bsGroupBox        = 0x00000007
	bsAutoRadioButton = 0x00000009

	cbsDropDownList = 0x00000003
	cbAddString     = 0x0143
	cbSetCurSel     = 0x014E
	cbGetCurSel     = 0x0147

	esAutoHScroll = 0x0080
	esPassword    = 0x0020
	esMultiline   = 0x0004
	esAutoVScroll = 0x0040
	esReadOnly    = 0x0800

	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmSetFont        = 0x0030
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmCtlColorStatic = 0x0138
	wmAppUIUpdate    = 0x8001

	bmGetCheck = 0x00F0
	bmSetCheck = 0x00F1
	bstChecked = 1

	emSetSel      = 0x00B1
	emReplaceSel  = 0x00C2
	emScrollCaret = 0x00B7

	pbmSetRange32 = 0x0406
	pbmSetPos     = 0x0402

	swShow           = 5
	swShowNoActivate = 4
	colorBtnFace     = 15
	transparentBk    = 1
	idcArrow         = 32512
	smCxScreen       = 0
	smCyScreen       = 1

	mbOK           = 0x00000000
	mbYesNo        = 0x00000004
	mbIconInfo     = 0x00000040
	mbIconWarn     = 0x00000030
	mbIconError    = 0x00000010
	mbIconQuestion = 0x00000020
	idYes          = 6

	timerUSB = 1

	cfUnicodeText  = 13
	gmemMoveable   = 0x0002
	swShowNormal   = 1
	xiaozhiSiteURL = "https://xiaozhi.me"
)

// Control IDs
const (
	idBtnDriver   = 1001
	idBtnBackup   = 1002
	idBtnGuide    = 1003
	idBtnTestRAM  = 1004
	idRadFresh    = 1010
	idRadUpdate   = 1011
	idRadConfig   = 1012
	idRadRest     = 1013
	idRadTestRAM  = 1014
	idRadSSH      = 1015
	idChkSSH      = 1020
	idBtnSSHKey   = 1021
	idBtnBakDir   = 1022
	idChkMandBk   = 1023
	idBtnStart    = 1030
	idBtnCancel   = 1031
	idBtnLANScan  = 1040
	idBtnLANKey   = 1041
	idBtnLANCheck = 1042
	idBtnCopyCode = 1043
	idBtnOpenSite = 1044
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct{ x, y int32 }

type rect struct{ left, top, right, bottom int32 }

type msgStruct struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type initCommonControlsEx struct {
	dwSize uint32
	dwICC  uint32
}

type browseInfoW struct {
	hwndOwner      uintptr
	pidlRoot       uintptr
	pszDisplayName *uint16
	lpszTitle      *uint16
	ulFlags        uint32
	lpfn           uintptr
	lParam         uintptr
	iImage         int32
}

type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

type uiEvent struct {
	logLine      string
	hasProg      bool
	progStage    string
	progPct      int
	progDetail   string
	phase        orchestrator.Phase
	setLANIP     string
	setActCode   string
	setActStat   string
	setProg      string
	infoTitle    string
	infoBody     string
	hasDone      bool
	quietDone    bool
	doneErr      error
	doneMode     orchestrator.OperationMode
	doneMAC      string
	doneIdentity string
	// doneFP is the device's SSH host key fingerprint, shown in the SSH Access
	// success dialog so the operator can compare it on first connection.
	doneFP string
}

type installerUI struct {
	report  *supportReport
	baseDir string
	hwnd    uintptr
	hInst   uintptr
	hFont   uintptr
	hBold   uintptr
	hMono   uintptr

	lblUSB       uintptr
	btnDriver    uintptr
	btnTestRAM   uintptr
	btnBackup    uintptr
	btnGuide     uintptr
	radFresh     uintptr
	radUpdate    uintptr
	radConfig    uintptr
	radRestore   uintptr
	radTestRAM   uintptr
	radSSH       uintptr
	edtSSID      uintptr
	edtPass      uintptr
	edtDevName   uintptr
	edtOTA       uintptr
	cboWake      uintptr
	edtPlaneWS   uintptr
	chkSSH       uintptr
	edtSSHKey    uintptr
	btnSSHKey    uintptr
	edtBakDir    uintptr
	btnBakDir    uintptr
	chkMandBak   uintptr
	edtLANIP     uintptr
	btnLANScan   uintptr
	edtLANKey    uintptr
	btnLANKey    uintptr
	btnLANCheck  uintptr
	lblActStatus uintptr
	edtActCode   uintptr
	btnCopyCode  uintptr
	btnOpenSite  uintptr
	btnStart     uintptr
	btnCancel    uintptr
	lblProgress  uintptr
	progBar      uintptr
	edtLog       uintptr

	mu      sync.Mutex
	running bool
	events  []uiEvent
	lastUSB string
	// ctxCancel aborts the running job. The USB capture phase waits up to 120 s
	// for a device that may never be plugged in, so the operator needs a way out
	// that does not mean closing the window. Cleared when the job ends.
	ctxCancel context.CancelFunc
	// capturePopup is the modeless USB instruction window, 0 when it is down.
	capturePopup uintptr
	// pendingDriverInstall defers a WinUSB driver install until the running job
	// has released the device. See installDriver.
	pendingDriverInstall bool
	usbTarget            SessionLANTarget
	knownLANHost         KnownLANHost
}

var activeUI *installerUI

func u16(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

func RunGUI(baseDir string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	icc := initCommonControlsEx{dwSize: uint32(unsafe.Sizeof(initCommonControlsEx{})), dwICC: 0x00004020}
	procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hCursor, _, _ := procLoadCursorW.Call(0, idcArrow)

	report := newReport()
	defer report.close()
	ui := &installerUI{
		report:  report,
		baseDir: baseDir,
		hInst:   hInst,
	}
	activeUI = ui

	className := u16("ClovaXiaozhiInstallerWnd")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInst,
		hCursor:       hCursor,
		hbrBackground: colorBtnFace + 1,
		lpszClassName: className,
	}
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassExW gagal: %w", err)
	}

	// The USB instruction popup gets its own class and its own message handler.
	// It must be modeless: the installer keeps polling SetupAPI underneath it,
	// so it cannot be a MessageBox, which would block the very thread that
	// catches the 3-second U-Boot window.
	popupClass := u16("ClovaUsbCapturePopupWnd")
	pc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(popupWndProc),
		hInstance:     hInst,
		hCursor:       hCursor,
		hbrBackground: colorBtnFace + 1,
		lpszClassName: popupClass,
	}
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&pc))); r == 0 {
		return fmt.Errorf("RegisterClassExW (popup) gagal: %w", err)
	}

	const winW, winH = 810, 908
	scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	x := int32(0)
	y := int32(0)
	if int(scrW) > winW {
		x = int32((int(scrW) - winW) / 2)
	}
	if int(scrH) > winH {
		y = int32((int(scrH) - winH) / 2)
	}

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(u16(edition.Name+" — Windows 64-bit Installer"))),
		wsOverlapped|wsCaption|wsSysMenu|wsMinimizeBox|wsVisible,
		uintptr(x), uintptr(y), winW, winH,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW gagal: %w", err)
	}
	ui.hwnd = hwnd
	ui.createControls()
	ui.refreshUSBStatus()
	procSetTimer.Call(hwnd, timerUSB, 1500, 0)

	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)

	var m msgStruct
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (ui *installerUI) makeFont(face string, height int32, weight int32) uintptr {
	h, _, _ := procCreateFontW.Call(
		uintptr(height), 0, 0, 0, uintptr(weight),
		0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(u16(face))),
	)
	return h
}

func (ui *installerUI) addCtrl(exStyle uint32, cls, text string, style uint32, x, y, w, h, id int, font uintptr) uintptr {
	ctrl, _, _ := procCreateWindowExW.Call(
		uintptr(exStyle),
		uintptr(unsafe.Pointer(u16(cls))),
		uintptr(unsafe.Pointer(u16(text))),
		uintptr(wsChild|wsVisible|style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		ui.hwnd, uintptr(id), ui.hInst, 0,
	)
	if font != 0 {
		procSendMessageW.Call(ctrl, wmSetFont, font, 1)
	}
	return ctrl
}

func (ui *installerUI) createControls() {
	ui.hFont = ui.makeFont("Segoe UI", -14, 400)
	ui.hBold = ui.makeFont("Segoe UI", -17, 700)
	ui.hMono = ui.makeFont("Consolas", -13, 400)

	// Header
	ui.addCtrl(0, "STATIC", edition.Name+" — Installer Windows 10/11 64-bit", 0, 16, 10, 750, 24, 0, ui.hBold)
	ui.addCtrl(0, "STATIC", "Default Xiaozhi/Tenclass (xiaozhi.me) • Bluetooth EQ Terkunci • Tanpa WSL/Linux • Bootloader mtd0/2/3 Dilindungi", 0, 16, 36, 750, 20, 0, ui.hFont)

	// Section 1: USB Status & Driver
	ui.addCtrl(0, "BUTTON", " 1. Deteksi Perangkat USB Clova ON+ ", bsGroupBox, 16, 62, 762, 84, 0, ui.hFont)
	ui.lblUSB = ui.addCtrl(0, "STATIC", "Memeriksa perangkat USB...", 0, 30, 86, 730, 22, 0, ui.hFont)
	ui.btnDriver = ui.addCtrl(0, "BUTTON", "Install Driver WinUSB", bsPushButton|wsTabStop, 30, 112, 162, 26, idBtnDriver, ui.hFont)
	ui.btnTestRAM = ui.addCtrl(0, "BUTTON", "Test RAM Boot Only", bsPushButton|wsTabStop, 200, 112, 155, 26, idBtnTestRAM, ui.hFont)
	ui.btnBackup = ui.addCtrl(0, "BUTTON", "Backup Original Saja", bsPushButton|wsTabStop, 363, 112, 160, 26, idBtnBackup, ui.hFont)
	ui.btnGuide = ui.addCtrl(0, "BUTTON", "Panduan Aktivasi xiaozhi.me && MCP", bsPushButton|wsTabStop, 531, 112, 232, 26, idBtnGuide, ui.hFont)

	// Section 2: Mode Operasi
	ui.addCtrl(0, "BUTTON", " 2. Pilih Mode Operasi ", bsGroupBox, 16, 154, 762, 158, 0, ui.hFont)
	ui.radTestRAM = ui.addCtrl(0, "BUTTON", "Test RAM Boot Only — Uji WinUSB + RNDIS + SSH + Hardware AXG (TANPA menulis NAND)", bsAutoRadioButton|wsGroup|wsTabStop, 30, 176, 735, 20, idRadTestRAM, ui.hFont)
	ui.radFresh = ui.addCtrl(0, "BUTTON", "Fresh Install (firmware pabrik saja, backup lengkap otomatis + validasi unit)", bsAutoRadioButton|wsTabStop, 30, 198, 735, 20, idRadFresh, ui.hFont)
	ui.radUpdate = ui.addCtrl(0, "BUTTON", "Update Firmware (Checkpoint Wajib Firmware && Config + Update mtd1, Pengaturan Utuh)", bsAutoRadioButton|wsTabStop, 30, 220, 735, 20, idRadUpdate, ui.hFont)
	ui.radConfig = ui.addCtrl(0, "BUTTON", "Konfigurasi Wi-Fi, Xiaozhi && Integrasi Opsional Saja (Tanpa reflash firmware)", bsAutoRadioButton|wsTabStop, 30, 242, 735, 20, idRadConfig, ui.hFont)
	ui.radSSH = ui.addCtrl(0, "BUTTON", "Configure SSH Access (tambah/ganti/cabut kunci SSH via USB RAM — tanpa reflash, tanpa mengubah Wi-Fi/Xiaozhi)", bsAutoRadioButton|wsTabStop, 30, 264, 735, 20, idRadSSH, ui.hFont)
	ui.radRestore = ui.addCtrl(0, "BUTTON", "Restore Original Firmware (Kembalikan mtd1 dari folder backup terverifikasi SHA256)", bsAutoRadioButton|wsTabStop, 30, 286, 735, 20, idRadRest, ui.hFont)

	procSendMessageW.Call(ui.radTestRAM, bmSetCheck, bstChecked, 0)

	// Section 3: Konfigurasi Pengguna
	ui.addCtrl(0, "BUTTON", " 3. Konfigurasi Wi-Fi, Xiaozhi, Integrasi Opsional && Backup ", bsGroupBox, 16, 320, 762, 224, 0, ui.hFont)

	// Row 1: Wi-Fi
	ui.addCtrl(0, "STATIC", "Wi-Fi SSID (2.4 GHz):", 0, 30, 346, 130, 20, 0, ui.hFont)
	ui.edtSSID = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|wsTabStop, 165, 342, 210, 24, 0, ui.hFont)
	ui.addCtrl(0, "STATIC", "Password Wi-Fi:", 0, 390, 346, 110, 20, 0, ui.hFont)
	ui.edtPass = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|esPassword|wsTabStop, 505, 342, 258, 24, 0, ui.hFont)

	// Row 2: Device Name & OTA URL
	ui.addCtrl(0, "STATIC", "Nama Perangkat:", 0, 30, 376, 130, 20, 0, ui.hFont)
	ui.edtDevName = ui.addCtrl(wsExClientEdge, "EDIT", "clova-on-plus", esAutoHScroll|wsTabStop, 165, 372, 210, 24, 0, ui.hFont)
	ui.addCtrl(0, "STATIC", "OTA URL:", 0, 390, 376, 110, 20, 0, ui.hFont)
	ui.edtOTA = ui.addCtrl(wsExClientEdge, "EDIT", sshflash.DefaultOTAURL, esAutoHScroll|wsTabStop, 505, 372, 258, 24, 0, ui.hFont)

	// Row 3: Optional Device Plane WS URL
	ui.addCtrl(0, "STATIC", "Device Plane WS (Opsional):", 0, 30, 406, 175, 20, 0, ui.hFont)
	ui.edtPlaneWS = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|wsTabStop, 210, 402, 553, 24, 0, ui.hFont)

	// Row 4: Wake word selection (only one model is active at a time)
	ui.addCtrl(0, "STATIC", "Kata Pemicu (Wake Word):", 0, 30, 436, 175, 20, 0, ui.hFont)
	ui.cboWake = ui.addCtrl(0, "COMBOBOX", "", cbsDropDownList|wsTabStop|wsVScroll, 210, 432, 180, 200, 0, ui.hFont)
	for _, option := range sshflash.WakeWordOptions {
		procSendMessageW.Call(ui.cboWake, cbAddString, 0, uintptr(unsafe.Pointer(u16(option.Label))))
	}
	procSendMessageW.Call(ui.cboWake, cbSetCurSel, 0, 0)
	ui.addCtrl(0, "STATIC", "Hanya satu model aktif, tanpa reflash. Panggil \"Alexa\" atau \"Hey Jarvis\" sesuai pilihan.", 0, 398, 436, 365, 20, 0, ui.hFont)

	// Row 5: Optional Maintenance SSH. The field is also the input for the
	// dedicated "Configure SSH Access" mode; refreshSSHEnable decides when it
	// is editable.
	ui.chkSSH = ui.addCtrl(0, "BUTTON", "SSH Maintenance (Ed25519 .pub)", bsAutoCheckBox|wsTabStop, 30, 464, 250, 22, idChkSSH, ui.hFont)
	ui.edtSSHKey = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|wsTabStop, 286, 462, 396, 24, 0, ui.hFont)
	ui.btnSSHKey = ui.addCtrl(0, "BUTTON", "Pilih .pub", bsPushButton|wsTabStop, 688, 462, 75, 24, idBtnSSHKey, ui.hFont)
	procEnableWindow.Call(ui.edtSSHKey, 0)
	procEnableWindow.Call(ui.btnSSHKey, 0)

	// Row 6: Backup / Restore Directory
	defaultBak := filepath.Join(ui.baseDir, "backups")
	ui.addCtrl(0, "STATIC", "Folder Backup / Restore:", 0, 30, 494, 160, 20, 0, ui.hFont)
	ui.edtBakDir = ui.addCtrl(wsExClientEdge, "EDIT", defaultBak, esAutoHScroll|wsTabStop, 195, 490, 487, 24, 0, ui.hFont)
	ui.btnBakDir = ui.addCtrl(0, "BUTTON", "Pilih...", bsPushButton|wsTabStop, 688, 490, 75, 24, idBtnBakDir, ui.hFont)

	// Row 7: Locked Backend-Enforced Mandatory Backup / Checkpoint Indicator (cannot be unchecked!)
	ui.chkMandBak = ui.addCtrl(0, "BUTTON", "Backup Original / Checkpoint WAJIB (Terkunci di Backend — SHA256 diverifikasi sebelum flash)", bsAutoCheckBox, 30, 518, 730, 20, idChkMandBk, ui.hFont)
	procSendMessageW.Call(ui.chkMandBak, bmSetCheck, bstChecked, 0)
	procEnableWindow.Call(ui.chkMandBak, 0)

	// Section 4: Deteksi LAN, Status Runtime & Kode Aktivasi Xiaozhi (Pasca Reboot)
	ui.addCtrl(0, "BUTTON", " 4. Deteksi Clova di LAN, Diagnostik SSH && Kode Aktivasi Xiaozhi ", bsGroupBox, 16, 550, 762, 92, 0, ui.hFont)
	ui.addCtrl(0, "STATIC", "IP Clova:", 0, 28, 574, 56, 20, 0, ui.hFont)
	ui.edtLANIP = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|wsTabStop, 86, 570, 114, 24, 0, ui.hFont)
	ui.btnLANScan = ui.addCtrl(0, "BUTTON", "Deteksi LAN", bsPushButton|wsTabStop, 206, 570, 86, 24, idBtnLANScan, ui.hFont)
	ui.addCtrl(0, "STATIC", "Key SSH:", 0, 300, 574, 56, 20, 0, ui.hFont)
	ui.edtLANKey = ui.addCtrl(wsExClientEdge, "EDIT", landiscover.DefaultSSHPrivateKeyPath(), esAutoHScroll|wsTabStop, 358, 570, 200, 24, 0, ui.hFont)
	ui.btnLANKey = ui.addCtrl(0, "BUTTON", "Pilih", bsPushButton|wsTabStop, 562, 570, 48, 24, idBtnLANKey, ui.hFont)
	ui.btnLANCheck = ui.addCtrl(0, "BUTTON", "Cek Status && Aktivasi", bsPushButton|wsTabStop, 616, 570, 148, 24, idBtnLANCheck, ui.hFont)

	// Row 2: activation code, copy and xiaozhi.me shortcut (no speaker needed)
	ui.addCtrl(0, "STATIC", "Status Aktivasi:", 0, 28, 604, 104, 20, 0, ui.hFont)
	ui.lblActStatus = ui.addCtrl(0, "STATIC", "belum diperiksa", 0, 134, 604, 300, 20, 0, ui.hFont)
	ui.addCtrl(0, "STATIC", "Kode:", 0, 440, 604, 40, 20, 0, ui.hFont)
	ui.edtActCode = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|esReadOnly, 484, 600, 86, 24, 0, ui.hFont)
	ui.btnCopyCode = ui.addCtrl(0, "BUTTON", "Salin Kode", bsPushButton|wsTabStop, 574, 600, 90, 24, idBtnCopyCode, ui.hFont)
	ui.btnOpenSite = ui.addCtrl(0, "BUTTON", "Buka xiaozhi.me", bsPushButton|wsTabStop, 668, 600, 94, 24, idBtnOpenSite, ui.hFont)

	// Section 5: Action + Progress
	ui.btnStart = ui.addCtrl(0, "BUTTON", "MULAI PROSES", bsDefPushButton|wsTabStop, 16, 648, 150, 34, idBtnStart, ui.hBold)
	ui.btnCancel = ui.addCtrl(0, "BUTTON", "BATAL", bsPushButton|wsTabStop, 172, 648, 110, 34, idBtnCancel, ui.hFont)
	procEnableWindow.Call(ui.btnCancel, 0)
	ui.lblProgress = ui.addCtrl(0, "STATIC", "Siap. Disarankan jalankan 'Test RAM Boot Only' terlebih dahulu (tanpa tulis NAND).", 0, 294, 646, 484, 18, 0, ui.hFont)
	ui.progBar = ui.addCtrl(0, "msctls_progress32", "", 0, 294, 666, 484, 18, 0, 0)
	procSendMessageW.Call(ui.progBar, pbmSetRange32, 0, 100)
	procSendMessageW.Call(ui.progBar, pbmSetPos, 0, 0)

	// Section 6: Live Log
	ui.addCtrl(0, "STATIC", "Log Instalasi && Diagnostik Real-Time:", 0, 16, 694, 280, 18, 0, ui.hFont)
	ui.edtLog = ui.addCtrl(wsExClientEdge, "EDIT", "", esMultiline|esAutoVScroll|esReadOnly|wsVScroll|wsBorder, 16, 714, 762, 170, 0, ui.hMono)

	ui.appendLogLocal("Selamat datang di " + edition.Name + " Windows 64-bit Installer.")
	ui.appendLogLocal(ui.report.hint())
	ui.appendLogLocal("Catatan Penting:")
	ui.appendLogLocal("  1) Gunakan kabel USB-A ke micro-USB/USB-C (hindari kabel USB C-to-C langsung).")
	ui.appendLogLocal("  2) Masuk mode U-Boot: cabut power Clova, colok kabel USB data langsung ke PC tanpa menekan tombol.")
	ui.appendLogLocal("  3) Jika driver WinUSB belum terpasang pada 1B8E:C003, klik 'Install Driver USB (WinUSB)'.")
	ui.appendLogLocal("  4) Bootloader & partisi mtd0/mtd2/mtd3 TIDAK PERNAH disentuh; hanya partisi mtd1 ('system').")
}

// selectedWakeWord maps the combo box selection onto a shipped wake word model.
func selectedWakeWord(hwnd uintptr) string {
	idx, _, _ := procSendMessageW.Call(hwnd, cbGetCurSel, 0, 0)
	if int32(idx) < 0 || int(idx) >= len(sshflash.WakeWordOptions) {
		return sshflash.DefaultWakeWord
	}
	return sshflash.WakeWordOptions[idx].Name
}

func getText(hwnd uintptr) string {
	n, _, _ := procGetWindowTextLengthW.Call(hwnd)
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n+1)
	procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), n+1)
	return syscall.UTF16ToString(buf)
}

func isChecked(hwnd uintptr) bool {
	r, _, _ := procSendMessageW.Call(hwnd, bmGetCheck, 0, 0)
	return r == bstChecked
}

// refreshSSHEnable decides whether the public key field is editable. It is the
// input for the SSH Maintenance checkbox *and* for the dedicated Configure SSH
// Access mode, so it must be live in either case. Leaving it disabled when the
// SSH-only mode is selected would make an empty field the only possible input,
// and an empty field means revoke.
func (ui *installerUI) refreshSSHEnable() {
	en := uintptr(0)
	if isChecked(ui.chkSSH) || isChecked(ui.radSSH) {
		en = 1
	}
	procEnableWindow.Call(ui.edtSSHKey, en)
	procEnableWindow.Call(ui.btnSSHKey, en)
}

func (ui *installerUI) appendLogLocal(line string) {
	ui.report.event(line)
	ts := time.Now().Format("15:04:05")
	msg := fmt.Sprintf("[%s] %s\r\n", ts, line)
	n, _, _ := procGetWindowTextLengthW.Call(ui.edtLog)
	procSendMessageW.Call(ui.edtLog, emSetSel, n, n)
	procSendMessageW.Call(ui.edtLog, emReplaceSel, 0, uintptr(unsafe.Pointer(u16(msg))))
	procSendMessageW.Call(ui.edtLog, emScrollCaret, 0, 0)
}

func (ui *installerUI) postEvent(ev uiEvent) {
	ui.mu.Lock()
	ui.events = append(ui.events, ev)
	ui.mu.Unlock()
	procPostMessageW.Call(ui.hwnd, wmAppUIUpdate, 0, 0)
}

func (ui *installerUI) flushEvents() {
	ui.mu.Lock()
	evs := ui.events
	ui.events = nil
	ui.mu.Unlock()

	// A driver install requested while a job was running waits until the job has
	// released the device; run it after this batch, never inside it.
	var driverPending bool

	for _, ev := range evs {
		if ev.logLine != "" {
			ui.appendLogLocal(ev.logLine)
		}
		if ev.phase != 0 {
			// The popup and the cancel button follow what the job is doing, not
			// how far along the progress bar happens to be.
			switch ev.phase {
			case orchestrator.PhaseWaitingUSB:
				ui.showCapturePopup()
			default:
				ui.hideCapturePopup()
			}
			// Only the point of no return disables cancel; everything before it
			// is abortable, including the wait itself.
			cancelEn := uintptr(1)
			if ev.phase == orchestrator.PhaseCritical {
				cancelEn = 0
			}
			procEnableWindow.Call(ui.btnCancel, cancelEn)
		}
		if ev.setLANIP != "" {
			procSetWindowTextW.Call(ui.edtLANIP, uintptr(unsafe.Pointer(u16(ev.setLANIP))))
		}
		if ev.setActCode != "" {
			procSetWindowTextW.Call(ui.edtActCode, uintptr(unsafe.Pointer(u16(ev.setActCode))))
		}
		if ev.setActStat != "" {
			procSetWindowTextW.Call(ui.lblActStatus, uintptr(unsafe.Pointer(u16(ev.setActStat))))
		}
		if ev.setProg != "" {
			procSetWindowTextW.Call(ui.lblProgress, uintptr(unsafe.Pointer(u16(ev.setProg))))
		}
		if ev.infoTitle != "" && ev.infoBody != "" {
			procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(u16(ev.infoBody))),
				uintptr(unsafe.Pointer(u16(ev.infoTitle))), mbOK|mbIconInfo)
		}
		if ev.hasProg {
			ui.report.progress(ev.progStage, ev.progPct)
			procSendMessageW.Call(ui.progBar, pbmSetPos, uintptr(ev.progPct), 0)
			txt := fmt.Sprintf("[%s] %d%% — %s", ev.progStage, ev.progPct, ev.progDetail)
			procSetWindowTextW.Call(ui.lblProgress, uintptr(unsafe.Pointer(u16(txt))))
		}
		if ev.hasDone {
			ui.report.done(ev.doneErr)
			ui.appendLogLocal(ui.report.hint())
			ui.setRunning(false)
			ui.hideCapturePopup()
			ui.mu.Lock()
			driverPending = driverPending || ui.pendingDriverInstall
			ui.pendingDriverInstall = false
			ui.mu.Unlock()
			if ev.doneMAC != "" {
				ui.mu.Lock()
				ui.usbTarget = SessionLANTarget{Active: true, MAC: ev.doneMAC, IdentityDigest: ev.doneIdentity}
				ui.mu.Unlock()
				var rerr error
				if ev.doneIdentity != "" {
					rerr = landiscover.RememberDeviceIdentity(ev.doneIdentity, ev.doneMAC, "")
				} else {
					rerr = landiscover.RememberDevice(ev.doneMAC, "")
				}
				if rerr != nil {
					ui.appendLogLocal("[LAN] Catatan perangkat target tidak dapat disimpan: " + rerr.Error())
				} else if ev.doneIdentity != "" {
					ui.appendLogLocal("[LAN] Identitas target USB tersimpan terikat mtd2 untuk pelacakan LAN: MAC " + ev.doneMAC)
				} else {
					ui.appendLogLocal("[LAN] Identitas target USB tersimpan untuk pelacakan LAN: MAC " + ev.doneMAC)
				}
			} else if ev.doneIdentity != "" {
				ui.mu.Lock()
				ui.usbTarget = SessionLANTarget{Active: true, MAC: "", IdentityDigest: ev.doneIdentity}
				ui.mu.Unlock()
			}
			var nandErr *sshflash.NANDAuditError
			switch {
			case errors.Is(ev.doneErr, context.Canceled):
				// The operator used BATAL, usually while waiting for a USB
				// device. That is a normal outcome, not a failure to report.
				ui.appendLogLocal("[BATAL] Dibatalkan oleh pengguna.")
				procSetWindowTextW.Call(ui.lblProgress, uintptr(unsafe.Pointer(u16("Dibatalkan oleh pengguna — periksa log untuk tahap terakhir."))))
			case ev.doneMode == orchestrator.ModeTestRAMBootOnly && errors.As(ev.doneErr, &nandErr):
				// RAM Linux, RNDIS and SSH are up; only the NAND audit has a
				// finding. Saying "gagal" here would misreport a healthy RAM
				// session, so report what actually works and what is blocked.
				ui.appendLogLocal("[NAND] " + nandErr.Error())
				procSendMessageW.Call(ui.progBar, pbmSetPos, 100, 0)
				procSetWindowTextW.Call(ui.lblProgress, uintptr(unsafe.Pointer(u16("RAM/USB siap — audit NAND belum lulus."))))
				message := "RAM Linux, USB RNDIS, dan SSH siap.\n\n" + nandErr.Error() +
					"\n\nTemuan ECC ini berasal dari isi NAND, bukan dari kegagalan RAM Boot." +
					"\nOperasi tulis hanya diizinkan bila pola ECC ini terbukti historis" +
					" pada folder backup yang dipilih; temuan baru tetap memblokir." +
					"\nSesi RAM tetap dapat dipakai untuk diagnosis read-only."
				procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(u16(message))),
					uintptr(unsafe.Pointer(u16("RAM siap — audit NAND perlu diperiksa"))), mbOK|mbIconWarn)
			case errors.As(ev.doneErr, &nandErr):
				// A write was refused by the ECC audit. The protection stays, so
				// the dialog must say which folder was searched and how to supply
				// a verified baseline instead of leaving the operator stuck.
				ui.appendLogLocal("[NAND] " + nandErr.Error())
				if nandErr.ProofReason != "" {
					ui.appendLogLocal("[NAND] " + nandErr.ProofReason)
				}
				procSetWindowTextW.Call(ui.lblProgress, uintptr(unsafe.Pointer(u16("Diblokir — audit NAND perlu backup historis."))))
				procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(u16(nandErr.Guidance()))),
					uintptr(unsafe.Pointer(u16("Operasi tulis diblokir oleh proteksi ECC NAND"))), mbOK|mbIconWarn)
			case ev.doneErr != nil:
				ui.appendLogLocal("ERROR: " + ev.doneErr.Error())
				procSetWindowTextW.Call(ui.lblProgress, uintptr(unsafe.Pointer(u16("Gagal — lihat detail pada log instalasi."))))
				procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(u16(ev.doneErr.Error()+"\n\n"+ui.report.hint()))),
					uintptr(unsafe.Pointer(u16("Proses Gagal"))), mbOK|mbIconError)
			case !ev.quietDone:
				ui.showSuccessDialog(ev)
				if rebootsDevice(ev.doneMode) {
					ui.rediscoverAfterReboot(ev.doneMAC)
				}
			}
		}
	}

	if driverPending {
		ui.runDriverInstall()
	}
}

func (ui *installerUI) setRunning(r bool) {
	ui.mu.Lock()
	ui.running = r
	if !r {
		ui.ctxCancel = nil
	}
	ui.mu.Unlock()
	en := uintptr(1)
	if r {
		en = 0
	}
	procEnableWindow.Call(ui.btnStart, en)
	procEnableWindow.Call(ui.btnTestRAM, en)
	procEnableWindow.Call(ui.btnBackup, en)
	// btnDriver stays enabled: the USB capture phase tells the operator to click
	// it when 1B8E:C003 shows up without WinUSB, so disabling it would leave the
	// advice impossible to follow until the 120 s window expires.
	// btnCancel is the reverse of the rest: only useful while a job runs.
	cancelEn := uintptr(0)
	if r {
		cancelEn = 1
	}
	procEnableWindow.Call(ui.btnCancel, cancelEn)
	procEnableWindow.Call(ui.btnLANScan, en)
	procEnableWindow.Call(ui.btnLANCheck, en)
	procEnableWindow.Call(ui.radTestRAM, en)
	procEnableWindow.Call(ui.radFresh, en)
	procEnableWindow.Call(ui.radUpdate, en)
	procEnableWindow.Call(ui.radConfig, en)
	procEnableWindow.Call(ui.radRestore, en)
}

// popupWndProc owns the modeless USB instruction window. It carries no
// controls that post commands, so it only has to survive DefWindowProc and
// release its handle when Windows closes it (Alt+F4, session end).
func popupWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if msg == wmClose {
		if ui := activeUI; ui != nil && ui.capturePopup == hwnd {
			ui.capturePopup = 0
		}
		procDestroyWindow.Call(hwnd)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

const (
	usbPopupW = 470
	usbPopupH = 210
)

// showCapturePopup puts the standing "plug the device in now" instruction on
// screen while the capture phase has nothing to talk to. It is modeless and
// idempotent, and it is deliberately not closable by hand: it comes down when
// U-Boot is captured or when the job ends, so a dismissed window can never
// leave the operator without the instructions mid-wait.
func (ui *installerUI) showCapturePopup() {
	if ui.capturePopup != 0 {
		return
	}
	body := "Installer sedang MENUNGGU perangkat Clova (U-Boot 1B8E:C003).\r\n\r\n" +
		"1. Cabut adaptor daya Clova.\r\n" +
		"2. Colokkan kabel USB data ke port USB-A PC, tanpa menekan tombol.\r\n" +
		"3. Lepaskan tombol setelah Clova terdeteksi.\r\n\r\n" +
		"Jendela ini menutup sendiri begitu U-Boot tertangkap.\r\n" +
		"Gunakan kabel USB-A ke micro-USB/USB-C — hindari kabel C-to-C.\r\n" +
		"Bila gagal: tekan BATAL, klik 'Install Driver WinUSB', lalu ulangi."

	// Centre on the installer window rather than the desktop, and let the
	// installer own the popup. GetWindowRect returns screen coordinates, so the
	// popup lands on whichever monitor the installer is on, and an owned window
	// is always drawn above its owner, travels with it, and is destroyed with
	// it — no orphaned instruction window if the installer closes mid-wait.
	var wr rect
	if r, _, _ := procGetWindowRect.Call(ui.hwnd, uintptr(unsafe.Pointer(&wr))); r == 0 {
		wr = rect{0, 0, usbPopupW, usbPopupH}
	}
	x := wr.left + ((wr.right-wr.left)-usbPopupW)/2
	y := wr.top + ((wr.bottom-wr.top)-usbPopupH)/2

	// No WS_SYSMENU: no close button, so the instruction cannot be dismissed
	// into a state the operator has to recover from.
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(u16("ClovaUsbCapturePopupWnd"))),
		uintptr(unsafe.Pointer(u16("Mode USB Boot Clova — COLOKKAN SEKARANG"))),
		uintptr(wsPopup|wsCaption|wsBorder),
		uintptr(x), uintptr(y), usbPopupW, usbPopupH,
		ui.hwnd, 0, ui.hInst, 0,
	)
	if hwnd == 0 {
		ui.appendLogLocal("ERROR: jendela instruksi USB tidak dapat dibuat.")
		return
	}
	procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(u16("STATIC"))),
		uintptr(unsafe.Pointer(u16(body))),
		uintptr(wsChild|wsVisible),
		14, 10, usbPopupW-28, usbPopupH-40,
		hwnd, 0, ui.hInst, 0,
	)
	// SW_SHOWNOACTIVATE: the main window keeps focus, so the operator's next
	// action (plugging the cable in) is never competing with a focus grab.
	procShowWindow.Call(hwnd, swShowNoActivate)
	ui.capturePopup = hwnd
}

func (ui *installerUI) hideCapturePopup() {
	if ui.capturePopup == 0 {
		return
	}
	procDestroyWindow.Call(ui.capturePopup)
	ui.capturePopup = 0
}

func (ui *installerUI) refreshUSBStatus() {
	det := usb.DetectClovaDevices()
	s := det.Summary()
	if s != ui.lastUSB {
		ui.lastUSB = s
		procSetWindowTextW.Call(ui.lblUSB, uintptr(unsafe.Pointer(u16("Status USB: "+s))))
		ui.appendLogLocal("[USB] " + s)
		if _, guidance := usb.DiagnoseBootMode(det, nil); guidance != "" && det.State != usb.StateDisconnected {
			ui.appendLogLocal("[USB] " + guidance)
		}
	}
}

func (ui *installerUI) selectedMode() orchestrator.OperationMode {
	if isChecked(ui.radTestRAM) {
		return orchestrator.ModeTestRAMBootOnly
	}
	if isChecked(ui.radUpdate) {
		return orchestrator.ModeUpdateKeepConfig
	}
	if isChecked(ui.radConfig) {
		return orchestrator.ModeConfigureOnly
	}
	if isChecked(ui.radSSH) {
		return orchestrator.ModeSSHAccess
	}
	if isChecked(ui.radRestore) {
		return orchestrator.ModeRestoreBackup
	}
	if isChecked(ui.radFresh) {
		return orchestrator.ModeFreshInstall
	}
	return orchestrator.ModeTestRAMBootOnly
}

func (ui *installerUI) startJob(mode orchestrator.OperationMode) {
	ui.mu.Lock()
	if ui.running {
		ui.mu.Unlock()
		return
	}
	ui.mu.Unlock()

	bakDir := strings.TrimSpace(getText(ui.edtBakDir))
	if bakDir == "" {
		bakDir = filepath.Join(ui.baseDir, "backups")
	}

	if mode == orchestrator.ModeFreshInstall && strings.TrimSpace(getText(ui.edtSSID)) == "" {
		procMessageBoxW.Call(ui.hwnd,
			uintptr(unsafe.Pointer(u16("Wi-Fi SSID (2.4 GHz) wajib diisi sebelum memulai Fresh Install.\n\nIsi nama jaringan Wi-Fi 2.4 GHz Anda pada kolom 'Wi-Fi SSID (2.4 GHz)' lalu klik MULAI PROSES kembali."))),
			uintptr(unsafe.Pointer(u16("Wi-Fi SSID Wajib Diisi"))), mbOK|mbIconWarn)
		return
	}

	var pubKey string
	if isChecked(ui.chkSSH) && mode != orchestrator.ModeSSHAccess {
		kp := strings.TrimSpace(getText(ui.edtSSHKey))
		if kp == "" {
			procMessageBoxW.Call(ui.hwnd,
				uintptr(unsafe.Pointer(u16("Anda mencentang SSH Maintenance, tetapi file public key (.pub) belum dipilih."))),
				uintptr(unsafe.Pointer(u16("SSH Public Key Diperlukan"))), mbOK|mbIconWarn)
			return
		}
		b, err := os.ReadFile(kp)
		if err != nil {
			procMessageBoxW.Call(ui.hwnd,
				uintptr(unsafe.Pointer(u16("Gagal membaca file SSH public key: "+err.Error()))),
				uintptr(unsafe.Pointer(u16("Error Public Key"))), mbOK|mbIconError)
			return
		}
		pubKey = strings.TrimSpace(string(b))
	}

	// SSH-only mode: the key field is the whole input. Filled means enroll or
	// replace, empty means revoke — and the confirmation below states which,
	// because an empty field is otherwise an easy mistake to make.
	if mode == orchestrator.ModeSSHAccess {
		if kp := strings.TrimSpace(getText(ui.edtSSHKey)); kp != "" {
			b, err := os.ReadFile(kp)
			if err != nil {
				procMessageBoxW.Call(ui.hwnd,
					uintptr(unsafe.Pointer(u16("Gagal membaca file SSH public key: "+err.Error()))),
					uintptr(unsafe.Pointer(u16("Error Public Key"))), mbOK|mbIconError)
				return
			}
			pubKey = strings.TrimSpace(string(b))
		}
		if err := sshflash.ValidateSSHAccess(pubKey); err != nil {
			procMessageBoxW.Call(ui.hwnd,
				uintptr(unsafe.Pointer(u16(err.Error()))),
				uintptr(unsafe.Pointer(u16("SSH Public Key Tidak Valid"))), mbOK|mbIconWarn)
			return
		}
		var msg string
		if pubKey == "" {
			msg = "Kolom public key kosong, jadi proses ini akan MENCABUT akses SSH:\n\n" +
				"• /root/.ssh/authorized_keys akan dihapus.\n" +
				"• Flag /etc/xiaozhi/enable_ssh akan dimatikan.\n" +
				"• Dropbear berhenti saat Clova menyala berikutnya.\n\n" +
				"Wi-Fi, aktivasi Xiaozhi, dan berkas lain TIDAK diubah.\n\nLanjutkan mencabut akses SSH?"
		} else {
			msg = "Proses ini akan MENAMBAH / MENGGANTI kunci SSH pada unit ini:\n\n" +
				"• Public key: " + sshflash.SSHPublicKeyFingerprint(pubKey) + "\n" +
				"• Ditulis ke /root/.ssh/authorized_keys (0600, folder 0700).\n" +
				"• Flag /etc/xiaozhi/enable_ssh dinyalakan.\n\n" +
				"Tanpa reflash firmware. Wi-Fi, aktivasi Xiaozhi, dan berkas lain TIDAK diubah.\n" +
				"Kunci lama (bila ada) akan diganti.\n\nLanjutkan?"
		}
		ans, _, _ := procMessageBoxW.Call(ui.hwnd,
			uintptr(unsafe.Pointer(u16(msg))),
			uintptr(unsafe.Pointer(u16("Konfirmasi Akses SSH"))),
			mbYesNo|mbIconQuestion)
		if ans != idYes {
			return
		}
	}

	// Confirm destructive/write operations clearly
	if mode == orchestrator.ModeFreshInstall || mode == orchestrator.ModeRestoreBackup {
		msg := "Lanjutkan proses penulisan partisi mtd1 ('system')?\n\n" +
			"• Bootloader & partisi mtd0/mtd2/mtd3 TIDAK disentuh.\n" +
			"• Jangan cabut kabel USB sampai proses mencapai 100% dan Clova reboot."
		ans, _, _ := procMessageBoxW.Call(ui.hwnd,
			uintptr(unsafe.Pointer(u16(msg))),
			uintptr(unsafe.Pointer(u16("Konfirmasi Penulisan Firmware"))),
			mbYesNo|mbIconQuestion)
		if ans != idYes {
			return
		}
	}

	opts := BuildJobOptions(FormInputs{
		Mode:             mode,
		BaseDir:          ui.baseDir,
		BackupDirInput:   bakDir,
		WiFiSSID:         getText(ui.edtSSID),
		WiFiPassword:     getText(ui.edtPass),
		OTAURL:           getText(ui.edtOTA),
		DeviceName:       getText(ui.edtDevName),
		WakeWord:         selectedWakeWord(ui.cboWake),
		DevicePlaneWSURL: getText(ui.edtPlaneWS),
		EnableSSH:        isChecked(ui.chkSSH),
		SSHPublicKey:     pubKey,
	})

	ui.mu.Lock()
	ui.usbTarget = SessionLANTarget{Active: true, MAC: ""}
	ui.knownLANHost = KnownLANHost{}
	ui.mu.Unlock()
	procSetWindowTextW.Call(ui.edtLANIP, uintptr(unsafe.Pointer(u16(""))))
	procSetWindowTextW.Call(ui.edtActCode, uintptr(unsafe.Pointer(u16(""))))
	procSetWindowTextW.Call(ui.lblActStatus, uintptr(unsafe.Pointer(u16("belum diperiksa"))))

	ui.setRunning(true)
	procSendMessageW.Call(ui.progBar, pbmSetPos, 0, 0)
	ui.appendLogLocal("========================================")
	ui.report.start(mode)
	ui.appendLogLocal("Memulai proses " + edition.Name + "...")
	ui.appendLogLocal("[USB] Target operasi NAND adalah perangkat USB RNDIS (192.168.77.1), terpisah dari deteksi LAN.")
	ui.appendLogLocal("[INIT] Folder Backup / Restore aktif: " + opts.BackupDir)

	ctx, cancel := context.WithCancel(context.Background())
	ui.mu.Lock()
	ui.ctxCancel = cancel
	ui.mu.Unlock()

	go func() {
		defer cancel()
		var deviceMAC string
		var deviceIdentity string
		var fingerprint string
		err := orchestrator.Run(ctx, opts, orchestrator.Callbacks{
			Log: func(msg string) {
				ui.postEvent(uiEvent{logLine: msg})
			},
			Progress: func(stage string, pct int, detail string) {
				ui.postEvent(uiEvent{hasProg: true, progStage: stage, progPct: pct, progDetail: detail})
			},
			Device: func(mac string) {
				deviceMAC = mac
			},
			DeviceIdentity: func(mtd2Digest string) {
				deviceIdentity = mtd2Digest
			},
			LookupMACByIdentity: landiscover.LookupDeviceMACByIdentity,
			SSHInfo: func(fp string) {
				fingerprint = fp
			},
			Phase: func(p orchestrator.Phase) {
				ui.postEvent(uiEvent{phase: p})
			},
		})
		ui.postEvent(uiEvent{hasDone: true, doneErr: err, doneMode: mode, doneMAC: deviceMAC, doneIdentity: deviceIdentity, doneFP: fingerprint})
	}()
}

// installDriver runs the elevated WinUSB installer. It must never overlap a
// running job: the capture loop enumerates and opens the same 1B8E:C003 device,
// and swapping its driver underneath a live handle makes PnP fail. So a click
// during a job stops the job first and installs once it has fully unwound.
func (ui *installerUI) installDriver() {
	ui.mu.Lock()
	cancel := ui.ctxCancel
	if cancel != nil {
		ui.pendingDriverInstall = true
	}
	ui.mu.Unlock()

	if cancel != nil {
		ui.appendLogLocal("[DRIVER] Menghentikan proses dulu agar pemasangan driver tidak bentrok dengan handshake USB...")
		cancel()
		return
	}
	ui.runDriverInstall()
}

func (ui *installerUI) runDriverInstall() {
	if err := usb.LaunchDriverInstaller(ui.baseDir, func(s string) { ui.appendLogLocal(s) }); err != nil {
		ui.appendLogLocal("ERROR: " + err.Error())
		procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(u16(err.Error()))),
			uintptr(unsafe.Pointer(u16("Installer Driver USB"))), mbOK|mbIconWarn)
	}
}

func (ui *installerUI) showGuideDialog() {
	txt := "PANDUAN AKTIVASI XIAOZHI & MCP ENDPOINT\n\n" +
		"1. Setelah pembaruan selesai, cabut USB dari PC lalu nyalakan Clova dengan adaptor USB-C 5V biasa.\n" +
		"2. Tunggu ~30 detik sampai terdengar bunyi siap (chime); Clova akan langsung MEMBACAKAN kode aktivasi 6-digit dengan suara Dewi.\n" +
		"3. Bila kode terlewat: tekan tombol O sekali — Clova membacakan ulang kode aktivasi 6-digit (tanpa reboot).\n" +
		"4. Buka https://xiaozhi.me -> login akun Xiaozhi Anda -> Add Device -> masukkan kode 6-digit.\n" +
		"   Kode juga bisa dibaca otomatis lewat USB/LAN: pakai tombol 'Cek Status & Aktivasi', lalu 'Salin Kode'.\n" +
		"5. Untuk MCP Endpoint (opsional): buka pengaturan Agent Clova Anda di xiaozhi.me -> MCP Endpoint -> hubungkan ke server MCP pilihan Anda.\n\n" +
		"Kontrol Tombol Fisik Clova ON+:\n" +
		"• O (tekan): Mulai bicara / barge-in   |   O (double-click): Stop media + dengar\n" +
		"• + / - : Volume naik / turun (sinkron AI, media & Bluetooth EQ)\n" +
		"• Mute  : Bisukan mikrofon (LED merah)\n" +
		"• BT    : Tahan 0.5 detik untuk aktif/nonaktif mode Bluetooth Speaker (EQ bass terkunci)"
	procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(u16(txt))),
		uintptr(unsafe.Pointer(u16("Panduan Aktivasi xiaozhi.me & MCP"))), mbOK|mbIconInfo)
}

func (ui *installerUI) showSuccessDialog(ev uiEvent) {
	var msg string
	switch ev.doneMode {
	case orchestrator.ModeFreshInstall:
		msg = "Fresh Install " + edition.Name + " BERHASIL!\n\n" +
			"Langkah selanjutnya:\n" +
			"1. Cabut Clova dari PC dan nyalakan dengan adaptor USB-C biasa.\n" +
			"2. Tunggu ~30 detik sampai LED hijau & bunyi siap; Clova langsung membacakan kode aktivasi 6-digit (suara Dewi).\n" +
			"3. Bila terlewat, tekan tombol O untuk mendengar kode aktivasi 6-digit lagi.\n" +
			"4. Aktivasi perangkat di https://xiaozhi.me dengan akun Anda sendiri."
	case orchestrator.ModeUpdateKeepConfig:
		msg = "Update Firmware BERHASIL!\n\nWi-Fi, aktivasi Xiaozhi, kunci SSH, dan pairing Bluetooth pengguna tetap utuh."
	case orchestrator.ModeConfigureOnly:
		msg = "Konfigurasi berhasil diperbarui! Clova sedang reboot dengan pengaturan baru."
	case orchestrator.ModeSSHAccess:
		msg = "Akses SSH berhasil diperbarui!\n\n" +
			"Tidak ada reboot otomatis. Langkah selanjutnya:\n" +
			"1. Cabut kabel USB dari PC.\n" +
			"2. Cabut lalu colokkan kembali adaptor daya Clova (USB-C 5V).\n" +
			"3. Tunggu ~30 detik sampai LED hijau (STANDBY).\n" +
			"4. Hubungkan dari PC/HP di jaringan yang sama:\n" +
			"   ssh -i <kunci-privat-Anda> root@<IP-Clova>\n\n"
		if ev.doneFP != "" {
			msg += "Sidik jari host key perangkat (SHA256):\n" + ev.doneFP + "\n\n" +
				"Saat koneksi pertama SSH menampilkan sidik jari ini — nilainya harus SAMA PERSIS.\n" +
				"Bila berbeda, JANGAN lanjutkan: bisa jadi itu bukan perangkat Anda."
		} else {
			msg += "Perangkat belum punya host key, jadi sidik jari baru bisa dicocokkan setelah Clova menyala\n" +
				"(Dropbear membuatnya saat boot pertama). Bila muncul peringatan kunci baru, cocokkan\n" +
				"MAC perangkat Anda terlebih dahulu sebelum menerima."
		}
	case orchestrator.ModeRestoreBackup:
		msg = "Restore Original Firmware BERHASIL!\n\nPartisi mtd1 dikembalikan ke backup original Anda dan bootloader mtd0/2/3 tetap utuh."
	case orchestrator.ModeBackupOnly:
		msg = "Verifikasi Hardware & Backup Original BERHASIL!\n\nSimpan folder backup beserta SHA256SUMS.txt di tempat yang aman."
	case orchestrator.ModeTestRAMBootOnly:
		msg = "Test RAM Boot Only BERHASIL 100%!\n\n• WinUSB Bulk Transfer: OK\n• USB RNDIS & SSH 192.168.77.1:22: OK\n• Hardware AXG & layout mtd0..3: TERVERIFIKASI\n• Audit O_RDONLY mtd0..3: OK (0 byte ditulis ke NAND)\n\nPilih Fresh Install untuk firmware pabrik atau Update Firmware untuk Xiaozhi."
	}
	procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(u16(msg))),
		uintptr(unsafe.Pointer(u16("Proses Selesai"))), mbOK|mbIconInfo)
}

func (ui *installerUI) startLANScan() {
	ui.mu.Lock()
	if ui.running {
		ui.mu.Unlock()
		return
	}
	ui.mu.Unlock()

	ui.setRunning(true)
	ui.appendLogLocal("========================================")
	ui.appendLogLocal("[LAN] Memulai deteksi Clova ON+ di jaringan LAN...")

	go func() {
		ui.mu.Lock()
		scanTarget := ui.usbTarget
		ui.mu.Unlock()
		remembered := landiscover.LastDeviceMAC()
		targetMAC := scanTarget.EffectiveTargetMAC(remembered)
		hosts, err := landiscover.ScanLANForTarget(context.Background(), targetMAC, func(s string) {
			ui.postEvent(uiEvent{logLine: s})
		})
		if err != nil {
			ui.postEvent(uiEvent{hasDone: true, doneErr: err})
			return
		}
		ui.mu.Lock()
		target := ui.usbTarget
		ui.mu.Unlock()
		out := BuildLANScanOutcome(hosts, target, remembered)
		if out.UpdatedKnownHost != nil {
			ui.mu.Lock()
			ui.knownLANHost = *out.UpdatedKnownHost
			ui.mu.Unlock()
		}
		for _, l := range out.Logs {
			ui.postEvent(uiEvent{logLine: l})
		}
		ui.postEvent(uiEvent{
			setLANIP:   out.SetLANIP,
			setProg:    out.SetProg,
			setActStat: out.SetActStat,
			infoTitle:  out.InfoTitle,
			infoBody:   out.InfoBody,
		})
		ui.postEvent(uiEvent{hasDone: true, quietDone: true})
	}()
}

// Clova needs roughly half a minute on Wi-Fi after the installer reboots it.
// Discovery is retried instead of run once, because the operator's next click
// used to land in that gap and find nothing.
const (
	rebootDiscoveryAttempts = 12
	rebootDiscoveryInterval = 5 * time.Second
)

// rebootsDevice reports whether a mode restarts Clova, taking it off the
// network for a while. SSH Access is deliberately absent: it changes two files
// and leaves the unit in RAM Linux, so the operator power-cycles it when they
// are ready instead of having the installer do it for them.
func rebootsDevice(mode orchestrator.OperationMode) bool {
	switch mode {
	case orchestrator.ModeFreshInstall, orchestrator.ModeUpdateKeepConfig,
		orchestrator.ModeConfigureOnly, orchestrator.ModeRestoreBackup:
		return true
	}
	return false
}

// rediscoverAfterReboot waits in the background for Clova to rejoin the LAN and
// re-fills the IP field, so the operator does not have to guess when to scan.
// It never points at a different unit: it only accepts a host whose MAC is the
// one this run recorded, and when no MAC was recorded it does not pick at all.
// Filling in "the first Clova that answered" is how a scan once landed on
// another unit on the same LAN, and an IP the operator has no reason to doubt is
// worse than no IP.
func (ui *installerUI) rediscoverAfterReboot(sessionMAC string) {
	go func() {
		mac := strings.ToLower(strings.TrimSpace(sessionMAC))
		if mac == "" {
			ui.postEvent(uiEvent{
				setProg: "Menunggu perangkat target online di Wi-Fi (MAC belum terbaca; tidak memilih Clova lain).",
				logLine: "[LAN] MAC Wi-Fi perangkat USB target belum dapat dipastikan. Installer tidak otomatis memilih Clova lain di LAN; klik 'Deteksi LAN' dan cocokkan MAC setelah LED hijau menyala.",
			})
			return
		}
		ui.postEvent(uiEvent{
			setProg: fmt.Sprintf("Menunggu perangkat target (MAC %s) online di Wi-Fi...", mac),
			logLine: fmt.Sprintf(
				"[LAN] Menunggu perangkat target USB (MAC %s) aktif di Wi-Fi (hingga %d detik) setelah reboot...",
				mac, int(rebootDiscoveryAttempts*rebootDiscoveryInterval/time.Second)),
		})
		for attempt := 1; attempt <= rebootDiscoveryAttempts; attempt++ {
			time.Sleep(rebootDiscoveryInterval)
			hosts, err := landiscover.ScanLANForTarget(context.Background(), mac, nil)
			if err != nil || len(hosts) == 0 {
				continue
			}
			host, why, verified := landiscover.SelectClovaForTarget(hosts, mac, true)
			if !verified || host.IP == "" || !strings.EqualFold(host.MAC, mac) {
				continue
			}
			ui.mu.Lock()
			ui.knownLANHost = KnownLANHost{Valid: true, Host: host, Reason: why}
			ui.mu.Unlock()
			rep := landiscover.SummarizeLANHost(host, why)
			actStat := ""
			actLog := rep.ActivationStatus
			if !rep.SSHAvailable {
				actStat = ActivationStatusSSHDisabled
				actLog = ActivationStatusSSHDisabled
			}
			ui.postEvent(uiEvent{
				setProg:    fmt.Sprintf("LAN ditemukan (%s, MAC %s) - SSH: %s.", host.IP, mac, rep.SSHStatus),
				logLine:    fmt.Sprintf("[LAN] Status LAN: %s | Status SSH: %s | Aktivasi: %s", rep.LANStatus, rep.SSHStatus, actLog),
				setLANIP:   host.IP,
				setActStat: actStat,
			})
			return
		}
		ui.postEvent(uiEvent{
			setProg: fmt.Sprintf("Menunggu perangkat target (MAC %s) online di Wi-Fi...", mac),
			logLine: fmt.Sprintf("[LAN] Menunggu perangkat target (MAC %s) aktif di Wi-Fi - perangkat target belum terlihat di LAN. Tidak otomatis memilih Clova lain; klik 'Deteksi LAN' setelah LED hijau menyala.", mac),
		})
	}()
}

func (ui *installerUI) startLANStatusCheck() {
	ui.mu.Lock()
	if ui.running {
		ui.mu.Unlock()
		return
	}
	target := ui.usbTarget
	known := ui.knownLANHost
	ui.mu.Unlock()

	ip := strings.TrimSpace(getText(ui.edtLANIP))
	keyPath := strings.TrimSpace(getText(ui.edtLANKey))

	ui.setRunning(true)
	ui.appendLogLocal("========================================")
	ui.appendLogLocal("[STATUS] Memeriksa status LAN, ketersediaan SSH, dan aktivasi Clova...")

	go func() {
		out := RunLANStatusCheck(context.Background(), LANStatusCheckInput{
			IP:        ip,
			KeyPath:   keyPath,
			Target:    target,
			KnownHost: known,
		}, defaultLANStatusCheckDeps())

		if out.UpdatedKnownHost != nil {
			ui.mu.Lock()
			ui.knownLANHost = *out.UpdatedKnownHost
			ui.mu.Unlock()
		}
		for _, l := range out.Logs {
			ui.postEvent(uiEvent{logLine: l})
		}
		if out.SetLANIP != "" || out.SetActCode != "" || out.SetActStat != "" || out.SetProg != "" || (out.InfoTitle != "" && out.InfoBody != "") {
			ui.postEvent(uiEvent{
				setLANIP:   out.SetLANIP,
				setActCode: out.SetActCode,
				setActStat: out.SetActStat,
				setProg:    out.SetProg,
				infoTitle:  out.InfoTitle,
				infoBody:   out.InfoBody,
			})
		}
		ui.postEvent(uiEvent{
			hasDone:   true,
			quietDone: out.QuietDone,
			doneErr:   out.DoneErr,
		})
	}()
}

func (ui *installerUI) pickPrivateKeyFile() string {
	var fileBuf [260]uint16
	filter := []uint16{'A', 'l', 'l', ' ', 'F', 'i', 'l', 'e', 's', 0, '*', '.', '*', 0, 0}
	ofn := openFileNameW{
		lStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		hwndOwner:   ui.hwnd,
		lpstrFilter: &filter[0],
		lpstrFile:   &fileBuf[0],
		nMaxFile:    uint32(len(fileBuf)),
		lpstrTitle:  u16("Pilih SSH Private Key (mis. id_ed25519)"),
		flags:       0x00001000 | 0x00000800,
	}
	r, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(fileBuf[:])
}

func (ui *installerUI) pickFolder(title string) string {
	var disp [260]uint16
	bi := browseInfoW{
		hwndOwner:      ui.hwnd,
		pszDisplayName: &disp[0],
		lpszTitle:      u16(title),
		ulFlags:        0x00000041, // BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE
	}
	pidl, _, _ := procSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	if pidl == 0 {
		return ""
	}
	defer procCoTaskMemFree.Call(pidl)
	var pathBuf [260]uint16
	r, _, _ := procSHGetPathFromIDListW.Call(pidl, uintptr(unsafe.Pointer(&pathBuf[0])))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(pathBuf[:])
}

func (ui *installerUI) pickPubKeyFile() string {
	var fileBuf [260]uint16
	filter := []uint16{'S', 'S', 'H', ' ', 'P', 'u', 'b', 'l', 'i', 'c', ' ', 'K', 'e', 'y', ' ', '(', '*', '.', 'p', 'u', 'b', ')', 0, '*', '.', 'p', 'u', 'b', 0, 'A', 'l', 'l', ' ', 'F', 'i', 'l', 'e', 's', 0, '*', '.', '*', 0, 0}
	ofn := openFileNameW{
		lStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		hwndOwner:   ui.hwnd,
		lpstrFilter: &filter[0],
		lpstrFile:   &fileBuf[0],
		nMaxFile:    uint32(len(fileBuf)),
		lpstrTitle:  u16("Pilih SSH Public Key (.pub)"),
		flags:       0x00001000 | 0x00000800, // OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST
	}
	r, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(fileBuf[:])
}

// copyToClipboard puts text on the Windows clipboard as CF_UNICODETEXT so the
// user can paste the activation code into xiaozhi.me.
func copyToClipboard(hwnd uintptr, text string) error {
	utf16, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	hMem, _, allocErr := procGlobalAlloc.Call(gmemMoveable, uintptr(len(utf16)*2))
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc gagal: %w", allocErr)
	}
	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return fmt.Errorf("GlobalLock gagal: %w", lockErr)
	}
	procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&utf16[0])), uintptr(len(utf16)*2))
	procGlobalUnlock.Call(hMem)

	if r, _, openErr := procOpenClipboard.Call(hwnd); r == 0 {
		return fmt.Errorf("OpenClipboard gagal: %w", openErr)
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	if r, _, setErr := procSetClipboardData.Call(cfUnicodeText, hMem); r == 0 {
		return fmt.Errorf("SetClipboardData gagal: %w", setErr)
	}
	return nil
}

// openURL opens a URL in the user's default browser.
func openURL(url string) error {
	r, _, callErr := procShellExecuteW.Call(0,
		uintptr(unsafe.Pointer(u16("open"))),
		uintptr(unsafe.Pointer(u16(url))),
		0, 0, swShowNormal)
	if r <= 32 {
		return fmt.Errorf("ShellExecuteW gagal (kode %d): %w", r, callErr)
	}
	return nil
}

func wndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	ui := activeUI
	switch msg {
	case wmCtlColorStatic:
		procSetBkMode.Call(wParam, transparentBk)
		brush, _, _ := procGetSysColorBrush.Call(colorBtnFace)
		return brush

	case wmTimer:
		if ui != nil && wParam == timerUSB {
			// Keep polling during a job too: the capture phase is exactly when
			// the operator needs to see the device appear and be claimed, and a
			// frozen "Status USB" label reads as a hang.
			ui.refreshUSBStatus()
		}
		return 0

	case wmAppUIUpdate:
		if ui != nil {
			ui.flushEvents()
		}
		return 0

	case wmCommand:
		if ui == nil {
			return 0
		}
		ctrlID := int(wParam & 0xFFFF)
		switch ctrlID {
		case idBtnDriver:
			ui.installDriver()
		case idBtnTestRAM:
			ui.startJob(orchestrator.ModeTestRAMBootOnly)
		case idBtnBackup:
			ui.startJob(orchestrator.ModeBackupOnly)
		case idBtnGuide:
			ui.showGuideDialog()
		case idChkSSH, idRadTestRAM, idRadFresh, idRadUpdate, idRadConfig, idRadSSH, idRadRest:
			// Any of these can change which mode is active, and the SSH key
			// field is shared between the checkbox and the SSH-only mode.
			ui.refreshSSHEnable()
		case idBtnSSHKey:
			if p := ui.pickPubKeyFile(); p != "" {
				procSetWindowTextW.Call(ui.edtSSHKey, uintptr(unsafe.Pointer(u16(p))))
			}
		case idBtnBakDir:
			if p := ui.pickFolder("Pilih Folder Backup / Restore Clova ON+"); p != "" {
				procSetWindowTextW.Call(ui.edtBakDir, uintptr(unsafe.Pointer(u16(p))))
			}
		case idBtnLANScan:
			ui.startLANScan()
		case idBtnLANKey:
			if p := ui.pickPrivateKeyFile(); p != "" {
				procSetWindowTextW.Call(ui.edtLANKey, uintptr(unsafe.Pointer(u16(p))))
			}
		case idBtnLANCheck:
			ui.startLANStatusCheck()
		case idBtnCopyCode:
			code := strings.TrimSpace(getText(ui.edtActCode))
			if code == "" {
				procMessageBoxW.Call(hwnd,
					uintptr(unsafe.Pointer(u16("Belum ada kode aktivasi. Klik 'Cek Status & Aktivasi' dulu."))),
					uintptr(unsafe.Pointer(u16("Salin Kode"))), mbOK|mbIconWarn)
				break
			}
			if err := copyToClipboard(hwnd, code); err != nil {
				ui.appendLogLocal("ERROR: gagal menyalin kode ke clipboard: " + err.Error())
				break
			}
			ui.appendLogLocal("[AKTIVASI] Kode " + code + " disalin ke clipboard.")
		case idBtnOpenSite:
			if err := openURL(xiaozhiSiteURL); err != nil {
				ui.appendLogLocal("ERROR: gagal membuka " + xiaozhiSiteURL + ": " + err.Error())
			}
		case idBtnStart:
			ui.startJob(ui.selectedMode())
		case idBtnCancel:
			ui.mu.Lock()
			cancel := ui.ctxCancel
			ui.mu.Unlock()
			if cancel != nil {
				ui.appendLogLocal("[BATAL] Menghentikan proses...")
				cancel()
			}
		}
		return 0

	case wmDestroy:
		procKillTimer.Call(hwnd, timerUSB)
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}
