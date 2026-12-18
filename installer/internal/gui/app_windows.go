//go:build windows

package gui

import (
	"context"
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
)

const (
	wsOverlapped  = 0x00000000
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

	esAutoHScroll = 0x0080
	esPassword    = 0x0020
	esMultiline   = 0x0004
	esAutoVScroll = 0x0040
	esReadOnly    = 0x0800

	wmDestroy        = 0x0002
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

	swShow        = 5
	colorBtnFace  = 15
	transparentBk = 1
	idcArrow      = 32512
	smCxScreen    = 0
	smCyScreen    = 1

	mbOK           = 0x00000000
	mbYesNo        = 0x00000004
	mbIconInfo     = 0x00000040
	mbIconWarn     = 0x00000030
	mbIconError    = 0x00000010
	mbIconQuestion = 0x00000020
	idYes          = 6

	timerUSB = 1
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
	idChkSSH      = 1020
	idBtnSSHKey   = 1021
	idBtnBakDir   = 1022
	idChkMandBk   = 1023
	idBtnStart    = 1030
	idBtnLANScan  = 1040
	idBtnLANKey   = 1041
	idBtnLANCheck = 1042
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
	logLine    string
	hasProg    bool
	progStage  string
	progPct    int
	progDetail string
	setLANIP   string
	infoTitle  string
	infoBody   string
	hasDone    bool
	quietDone  bool
	doneErr    error
	doneMode   orchestrator.OperationMode
}

type installerUI struct {
	baseDir string
	hwnd    uintptr
	hInst   uintptr
	hFont   uintptr
	hBold   uintptr
	hMono   uintptr

	lblUSB      uintptr
	btnDriver   uintptr
	btnTestRAM  uintptr
	btnBackup   uintptr
	btnGuide    uintptr
	radFresh    uintptr
	radUpdate   uintptr
	radConfig   uintptr
	radRestore  uintptr
	radTestRAM  uintptr
	edtSSID     uintptr
	edtPass     uintptr
	edtDevName  uintptr
	edtOTA      uintptr
	edtPlaneWS  uintptr
	chkSSH      uintptr
	edtSSHKey   uintptr
	btnSSHKey   uintptr
	edtBakDir   uintptr
	btnBakDir   uintptr
	chkMandBak  uintptr
	edtLANIP    uintptr
	btnLANScan  uintptr
	edtLANKey   uintptr
	btnLANKey   uintptr
	btnLANCheck uintptr
	btnStart    uintptr
	lblProgress uintptr
	progBar     uintptr
	edtLog      uintptr

	mu      sync.Mutex
	running bool
	events  []uiEvent
	lastUSB string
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

	ui := &installerUI{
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

	const winW, winH = 810, 836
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
		uintptr(unsafe.Pointer(u16("Clova Xiaozhi Edition v1.0 — Windows 64-bit Installer"))),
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
	ui.addCtrl(0, "STATIC", "Clova Xiaozhi Edition v1.0 — Installer Windows 10/11 64-bit", 0, 16, 10, 750, 24, 0, ui.hBold)
	ui.addCtrl(0, "STATIC", "Default Xiaozhi/Tenclass (xiaozhi.me) • Bluetooth EQ Terkunci • Tanpa WSL/Linux • Bootloader mtd0/2/3 Dilindungi", 0, 16, 36, 750, 20, 0, ui.hFont)

	// Section 1: USB Status & Driver
	ui.addCtrl(0, "BUTTON", " 1. Deteksi Perangkat USB Clova ON+ ", bsGroupBox, 16, 62, 762, 84, 0, ui.hFont)
	ui.lblUSB = ui.addCtrl(0, "STATIC", "Memeriksa perangkat USB...", 0, 30, 86, 730, 22, 0, ui.hFont)
	ui.btnDriver = ui.addCtrl(0, "BUTTON", "Install Driver WinUSB", bsPushButton|wsTabStop, 30, 112, 162, 26, idBtnDriver, ui.hFont)
	ui.btnTestRAM = ui.addCtrl(0, "BUTTON", "Test RAM Boot Only", bsPushButton|wsTabStop, 200, 112, 155, 26, idBtnTestRAM, ui.hFont)
	ui.btnBackup = ui.addCtrl(0, "BUTTON", "Backup Original Saja", bsPushButton|wsTabStop, 363, 112, 160, 26, idBtnBackup, ui.hFont)
	ui.btnGuide = ui.addCtrl(0, "BUTTON", "Panduan Aktivasi xiaozhi.me && MCP", bsPushButton|wsTabStop, 531, 112, 232, 26, idBtnGuide, ui.hFont)

	// Section 2: Mode Operasi
	ui.addCtrl(0, "BUTTON", " 2. Pilih Mode Operasi ", bsGroupBox, 16, 154, 762, 136, 0, ui.hFont)
	ui.radTestRAM = ui.addCtrl(0, "BUTTON", "Test RAM Boot Only — Uji WinUSB + RNDIS + SSH + Hardware AXG (TANPA menulis NAND)", bsAutoRadioButton|wsGroup|wsTabStop, 30, 176, 735, 20, idRadTestRAM, ui.hFont)
	ui.radFresh = ui.addCtrl(0, "BUTTON", "Fresh Install Clova Xiaozhi Edition v1.0 (Backup Wajib SHA256 + Flash mtd1 + Config Wi-Fi)", bsAutoRadioButton|wsTabStop, 30, 198, 735, 20, idRadFresh, ui.hFont)
	ui.radUpdate = ui.addCtrl(0, "BUTTON", "Update Firmware (Checkpoint Wajib Firmware && Config + Update mtd1, Pengaturan Utuh)", bsAutoRadioButton|wsTabStop, 30, 220, 735, 20, idRadUpdate, ui.hFont)
	ui.radConfig = ui.addCtrl(0, "BUTTON", "Konfigurasi Wi-Fi, Xiaozhi && Integrasi Opsional Saja (Tanpa reflash firmware)", bsAutoRadioButton|wsTabStop, 30, 242, 735, 20, idRadConfig, ui.hFont)
	ui.radRestore = ui.addCtrl(0, "BUTTON", "Restore Original Firmware (Kembalikan mtd1 dari folder backup terverifikasi SHA256)", bsAutoRadioButton|wsTabStop, 30, 264, 735, 20, idRadRest, ui.hFont)
	procSendMessageW.Call(ui.radFresh, bmSetCheck, bstChecked, 0)

	// Section 3: Konfigurasi Pengguna
	ui.addCtrl(0, "BUTTON", " 3. Konfigurasi Wi-Fi, Xiaozhi, Integrasi Opsional && Backup ", bsGroupBox, 16, 298, 762, 194, 0, ui.hFont)

	// Row 1: Wi-Fi
	ui.addCtrl(0, "STATIC", "Wi-Fi SSID (2.4 GHz):", 0, 30, 324, 130, 20, 0, ui.hFont)
	ui.edtSSID = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|wsTabStop, 165, 320, 210, 24, 0, ui.hFont)
	ui.addCtrl(0, "STATIC", "Password Wi-Fi:", 0, 390, 324, 110, 20, 0, ui.hFont)
	ui.edtPass = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|esPassword|wsTabStop, 505, 320, 258, 24, 0, ui.hFont)

	// Row 2: Device Name & OTA URL
	ui.addCtrl(0, "STATIC", "Nama Perangkat:", 0, 30, 354, 130, 20, 0, ui.hFont)
	ui.edtDevName = ui.addCtrl(wsExClientEdge, "EDIT", "clova-on-plus", esAutoHScroll|wsTabStop, 165, 350, 210, 24, 0, ui.hFont)
	ui.addCtrl(0, "STATIC", "OTA URL:", 0, 390, 354, 110, 20, 0, ui.hFont)
	ui.edtOTA = ui.addCtrl(wsExClientEdge, "EDIT", sshflash.DefaultOTAURL, esAutoHScroll|wsTabStop, 505, 350, 258, 24, 0, ui.hFont)

	// Row 3: Optional Device Plane WS URL
	ui.addCtrl(0, "STATIC", "Device Plane WS (Opsional):", 0, 30, 384, 175, 20, 0, ui.hFont)
	ui.edtPlaneWS = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|wsTabStop, 210, 380, 553, 24, 0, ui.hFont)

	// Row 4: Optional Maintenance SSH
	ui.chkSSH = ui.addCtrl(0, "BUTTON", "Aktifkan SSH Maintenance (Key-Only)", bsAutoCheckBox|wsTabStop, 30, 412, 250, 22, idChkSSH, ui.hFont)
	ui.edtSSHKey = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|wsTabStop, 286, 410, 396, 24, 0, ui.hFont)
	ui.btnSSHKey = ui.addCtrl(0, "BUTTON", "Pilih .pub", bsPushButton|wsTabStop, 688, 410, 75, 24, idBtnSSHKey, ui.hFont)
	procEnableWindow.Call(ui.edtSSHKey, 0)
	procEnableWindow.Call(ui.btnSSHKey, 0)

	// Row 5: Backup / Restore Directory
	defaultBak := filepath.Join(ui.baseDir, "backups")
	ui.addCtrl(0, "STATIC", "Folder Backup / Restore:", 0, 30, 442, 160, 20, 0, ui.hFont)
	ui.edtBakDir = ui.addCtrl(wsExClientEdge, "EDIT", defaultBak, esAutoHScroll|wsTabStop, 195, 438, 487, 24, 0, ui.hFont)
	ui.btnBakDir = ui.addCtrl(0, "BUTTON", "Pilih...", bsPushButton|wsTabStop, 688, 438, 75, 24, idBtnBakDir, ui.hFont)

	// Row 6: Locked Backend-Enforced Mandatory Backup / Checkpoint Indicator (cannot be unchecked!)
	ui.chkMandBak = ui.addCtrl(0, "BUTTON", "Backup Original / Checkpoint WAJIB (Terkunci di Backend — SHA256 diverifikasi sebelum flash)", bsAutoCheckBox, 30, 466, 730, 20, idChkMandBk, ui.hFont)
	procSendMessageW.Call(ui.chkMandBak, bmSetCheck, bstChecked, 0)
	procEnableWindow.Call(ui.chkMandBak, 0)

	// Section 4: Deteksi LAN, Status Runtime & Kode Aktivasi Xiaozhi (Pasca Reboot)
	ui.addCtrl(0, "BUTTON", " 4. Deteksi Clova di LAN, Diagnostik SSH && Kode Aktivasi Xiaozhi ", bsGroupBox, 16, 498, 762, 58, 0, ui.hFont)
	ui.addCtrl(0, "STATIC", "IP Clova:", 0, 28, 522, 56, 20, 0, ui.hFont)
	ui.edtLANIP = ui.addCtrl(wsExClientEdge, "EDIT", "", esAutoHScroll|wsTabStop, 86, 518, 114, 24, 0, ui.hFont)
	ui.btnLANScan = ui.addCtrl(0, "BUTTON", "Deteksi LAN", bsPushButton|wsTabStop, 206, 518, 86, 24, idBtnLANScan, ui.hFont)
	ui.addCtrl(0, "STATIC", "Key SSH:", 0, 300, 522, 56, 20, 0, ui.hFont)
	ui.edtLANKey = ui.addCtrl(wsExClientEdge, "EDIT", landiscover.DefaultSSHPrivateKeyPath(), esAutoHScroll|wsTabStop, 358, 518, 200, 24, 0, ui.hFont)
	ui.btnLANKey = ui.addCtrl(0, "BUTTON", "Pilih", bsPushButton|wsTabStop, 562, 518, 48, 24, idBtnLANKey, ui.hFont)
	ui.btnLANCheck = ui.addCtrl(0, "BUTTON", "Cek Status && Aktivasi", bsPushButton|wsTabStop, 616, 518, 148, 24, idBtnLANCheck, ui.hFont)

	// Section 5: Action + Progress
	ui.btnStart = ui.addCtrl(0, "BUTTON", "MULAI PROSES", bsDefPushButton|wsTabStop, 16, 564, 190, 34, idBtnStart, ui.hBold)
	ui.lblProgress = ui.addCtrl(0, "STATIC", "Siap. Disarankan jalankan 'Test RAM Boot Only' terlebih dahulu (tanpa tulis NAND).", 0, 218, 562, 560, 18, 0, ui.hFont)
	ui.progBar = ui.addCtrl(0, "msctls_progress32", "", 0, 218, 582, 560, 18, 0, 0)
	procSendMessageW.Call(ui.progBar, pbmSetRange32, 0, 100)
	procSendMessageW.Call(ui.progBar, pbmSetPos, 0, 0)

	// Section 6: Live Log
	ui.addCtrl(0, "STATIC", "Log Instalasi && Diagnostik Real-Time:", 0, 16, 608, 280, 18, 0, ui.hFont)
	ui.edtLog = ui.addCtrl(wsExClientEdge, "EDIT", "", esMultiline|esAutoVScroll|esReadOnly|wsVScroll|wsBorder, 16, 628, 762, 160, 0, ui.hMono)

	ui.appendLogLocal("Selamat datang di Clova Xiaozhi Edition v1.0 Windows 64-bit Installer.")
	ui.appendLogLocal("Catatan Penting:")
	ui.appendLogLocal("  1) Gunakan kabel USB-A ke micro-USB/USB-C (hindari kabel USB C-to-C langsung).")
	ui.appendLogLocal("  2) Masuk mode U-Boot: cabut power Clova, colok kabel USB data langsung ke PC tanpa menekan tombol.")
	ui.appendLogLocal("  3) Jika driver WinUSB belum terpasang pada 1B8E:C003, klik 'Install Driver USB (WinUSB)'.")
	ui.appendLogLocal("  4) Bootloader & partisi mtd0/mtd2/mtd3 TIDAK PERNAH disentuh; hanya partisi mtd1 ('system').")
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

func (ui *installerUI) appendLogLocal(line string) {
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

	for _, ev := range evs {
		if ev.logLine != "" {
			ui.appendLogLocal(ev.logLine)
		}
		if ev.setLANIP != "" {
			procSetWindowTextW.Call(ui.edtLANIP, uintptr(unsafe.Pointer(u16(ev.setLANIP))))
		}
		if ev.infoTitle != "" && ev.infoBody != "" {
			procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(u16(ev.infoBody))),
				uintptr(unsafe.Pointer(u16(ev.infoTitle))), mbOK|mbIconInfo)
		}
		if ev.hasProg {
			procSendMessageW.Call(ui.progBar, pbmSetPos, uintptr(ev.progPct), 0)
			txt := fmt.Sprintf("[%s] %d%% — %s", ev.progStage, ev.progPct, ev.progDetail)
			procSetWindowTextW.Call(ui.lblProgress, uintptr(unsafe.Pointer(u16(txt))))
		}
		if ev.hasDone {
			ui.setRunning(false)
			if ev.doneErr != nil {
				ui.appendLogLocal("ERROR: " + ev.doneErr.Error())
				procSetWindowTextW.Call(ui.lblProgress, uintptr(unsafe.Pointer(u16("Gagal — lihat detail pada log instalasi."))))
				procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(u16(ev.doneErr.Error()))),
					uintptr(unsafe.Pointer(u16("Proses Gagal"))), mbOK|mbIconError)
			} else if !ev.quietDone {
				ui.showSuccessDialog(ev.doneMode)
			}
		}
	}
}

func (ui *installerUI) setRunning(r bool) {
	ui.mu.Lock()
	ui.running = r
	ui.mu.Unlock()
	en := uintptr(1)
	if r {
		en = 0
	}
	procEnableWindow.Call(ui.btnStart, en)
	procEnableWindow.Call(ui.btnTestRAM, en)
	procEnableWindow.Call(ui.btnBackup, en)
	procEnableWindow.Call(ui.btnDriver, en)
	procEnableWindow.Call(ui.btnLANScan, en)
	procEnableWindow.Call(ui.btnLANCheck, en)
	procEnableWindow.Call(ui.radTestRAM, en)
	procEnableWindow.Call(ui.radFresh, en)
	procEnableWindow.Call(ui.radUpdate, en)
	procEnableWindow.Call(ui.radConfig, en)
	procEnableWindow.Call(ui.radRestore, en)
}

func (ui *installerUI) refreshUSBStatus() {
	det := usb.DetectClovaDevices()
	s := det.Summary()
	if s != ui.lastUSB {
		ui.lastUSB = s
		procSetWindowTextW.Call(ui.lblUSB, uintptr(unsafe.Pointer(u16("Status USB: "+s))))
		ui.appendLogLocal("[USB] " + s)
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
	if isChecked(ui.radRestore) {
		return orchestrator.ModeRestoreBackup
	}
	return orchestrator.ModeFreshInstall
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
	if isChecked(ui.chkSSH) {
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

	opts := orchestrator.JobOptions{
		Mode:             mode,
		BaseDir:          ui.baseDir,
		BackupDir:        bakDir,
		RestoreBackupDir: bakDir,
		UserCfg: sshflash.UserConfig{
			WiFiSSID:         strings.TrimSpace(getText(ui.edtSSID)),
			WiFiPassword:     getText(ui.edtPass),
			OTAURL:           strings.TrimSpace(getText(ui.edtOTA)),
			DeviceName:       strings.TrimSpace(getText(ui.edtDevName)),
			DevicePlaneWSURL: strings.TrimSpace(getText(ui.edtPlaneWS)),
			EnableSSH:        isChecked(ui.chkSSH),
			SSHPublicKey:     pubKey,
		},
	}

	ui.setRunning(true)
	procSendMessageW.Call(ui.progBar, pbmSetPos, 0, 0)
	ui.appendLogLocal("========================================")
	ui.appendLogLocal("Memulai proses Clova Xiaozhi Edition v1.0...")

	go func() {
		err := orchestrator.Run(context.Background(), opts, orchestrator.Callbacks{
			Log: func(msg string) {
				ui.postEvent(uiEvent{logLine: msg})
			},
			Progress: func(stage string, pct int, detail string) {
				ui.postEvent(uiEvent{hasProg: true, progStage: stage, progPct: pct, progDetail: detail})
			},
		})
		ui.postEvent(uiEvent{hasDone: true, doneErr: err, doneMode: mode})
	}()
}

func (ui *installerUI) showGuideDialog() {
	txt := "PANDUAN AKTIVASI XIAOZHI & MCP ENDPOINT\n\n" +
		"1. Setelah Fresh Install selesai, cabut USB dari PC lalu nyalakan Clova dengan adaptor USB-C 5V biasa.\n" +
		"2. Tunggu ~30 detik sampai terdengar bunyi siap (chime) dan LED berubah HIJAU.\n" +
		"3. Ucapkan 'Alexa' atau tekan tombol O sekali — Clova akan membacakan kode aktivasi 6-digit.\n" +
		"4. Buka https://xiaozhi.me -> login akun Xiaozhi Anda -> Add Device -> masukkan kode 6-digit.\n" +
		"5. Untuk MCP Endpoint (opsional): buka pengaturan Agent Clova Anda di xiaozhi.me -> MCP Endpoint -> hubungkan ke server MCP pilihan Anda.\n\n" +
		"Kontrol Tombol Fisik Clova ON+:\n" +
		"• O (tekan): Mulai bicara / barge-in   |   O (double-click): Stop media + dengar\n" +
		"• + / - : Volume naik / turun (sinkron AI, media & Bluetooth EQ)\n" +
		"• Mute  : Bisukan mikrofon (LED merah)\n" +
		"• BT    : Tahan 0.5 detik untuk aktif/nonaktif mode Bluetooth Speaker (EQ bass terkunci)"
	procMessageBoxW.Call(ui.hwnd, uintptr(unsafe.Pointer(u16(txt))),
		uintptr(unsafe.Pointer(u16("Panduan Aktivasi xiaozhi.me & MCP"))), mbOK|mbIconInfo)
}

func (ui *installerUI) showSuccessDialog(mode orchestrator.OperationMode) {
	var msg string
	switch mode {
	case orchestrator.ModeFreshInstall:
		msg = "Fresh Install Clova Xiaozhi Edition v1.0 BERHASIL!\n\n" +
			"Langkah selanjutnya:\n" +
			"1. Cabut Clova dari PC dan nyalakan dengan adaptor USB-C biasa.\n" +
			"2. Tunggu ~30 detik sampai LED hijau & bunyi siap.\n" +
			"3. Ucapkan 'Alexa' atau tekan tombol O untuk mendengar kode aktivasi 6-digit.\n" +
			"4. Aktivasi perangkat di https://xiaozhi.me dengan akun Anda sendiri."
	case orchestrator.ModeUpdateKeepConfig:
		msg = "Update Firmware BERHASIL!\n\nWi-Fi, aktivasi Xiaozhi, kunci SSH, dan pairing Bluetooth pengguna tetap utuh."
	case orchestrator.ModeConfigureOnly:
		msg = "Konfigurasi berhasil diperbarui! Clova sedang reboot dengan pengaturan baru."
	case orchestrator.ModeRestoreBackup:
		msg = "Restore Original Firmware BERHASIL!\n\nPartisi mtd1 dikembalikan ke backup original Anda dan bootloader mtd0/2/3 tetap utuh."
	case orchestrator.ModeBackupOnly:
		msg = "Verifikasi Hardware & Backup Original BERHASIL!\n\nSimpan folder backup beserta SHA256SUMS.txt di tempat yang aman."
	case orchestrator.ModeTestRAMBootOnly:
		msg = "Test RAM Boot Only BERHASIL 100%!\n\n• WinUSB Bulk Transfer: OK\n• USB RNDIS & SSH 192.168.77.1:22: OK\n• Hardware AXG & layout mtd0..3: TERVERIFIKASI\n• Audit O_RDONLY mtd0..3: OK (0 byte ditulis ke NAND)\n\nClova siap untuk Backup & Fresh Install."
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
		hosts, err := landiscover.ScanLANForClova(context.Background(), func(s string) {
			ui.postEvent(uiEvent{logLine: s})
		})
		if err != nil {
			ui.postEvent(uiEvent{hasDone: true, doneErr: err})
			return
		}
		if len(hosts) == 0 {
			ui.postEvent(uiEvent{logLine: "[LAN] Tidak ditemukan perangkat Clova ON+ di LAN."})
			ui.postEvent(uiEvent{logLine: "[LAN] Kemungkinan: Clova belum tersambung ke Wi-Fi 2.4 GHz, atau SSH Maintenance belum diaktifkan."})
			ui.postEvent(uiEvent{
				infoTitle: "Deteksi Clova di LAN",
				infoBody:  "Tidak ditemukan perangkat Clova ON+ di jaringan LAN saat ini.\n\nPastikan:\n1. Clova sudah dinyalakan dengan adaptor USB-C dan menunggu ~30 detik.\n2. SSID Wi-Fi adalah 2.4 GHz (bukan 5 GHz) dan password benar.\n3. Jika perlu cek/ubah Wi-Fi, gunakan mode 'Konfigurasi Wi-Fi' via USB.",
			})
			ui.postEvent(uiEvent{hasDone: true, quietDone: true})
			return
		}
		var chosen string
		var summary strings.Builder
		summary.WriteString(fmt.Sprintf("Ditemukan %d perangkat Clova ON+ di LAN:\n\n", len(hosts)))
		for _, h := range hosts {
			line := fmt.Sprintf("• %s  (MAC=%s, SSH=%v) — %s", h.IP, h.MAC, h.SSHOpen, h.Note)
			ui.postEvent(uiEvent{logLine: "[LAN] " + line})
			summary.WriteString(line + "\n")
			if chosen == "" || (h.SSHOpen && h.IP != "192.168.1.30") {
				chosen = h.IP
			}
		}
		summary.WriteString("\nIP " + chosen + " otomatis diisikan. Klik 'Cek Status & Aktivasi' untuk melihat SNTP, OTA, kode aktivasi, dan log runtime.")
		ui.postEvent(uiEvent{setLANIP: chosen, infoTitle: "Clova Ditemukan di LAN", infoBody: summary.String()})
		ui.postEvent(uiEvent{hasDone: true, quietDone: true})
	}()
}

func (ui *installerUI) startLANStatusCheck() {
	ui.mu.Lock()
	if ui.running {
		ui.mu.Unlock()
		return
	}
	ui.mu.Unlock()

	ip := strings.TrimSpace(getText(ui.edtLANIP))
	keyPath := strings.TrimSpace(getText(ui.edtLANKey))
	if keyPath == "" {
		procMessageBoxW.Call(ui.hwnd,
			uintptr(unsafe.Pointer(u16("Pilih file SSH private key Anda (mis. id_ed25519, bukan .pub) terlebih dahulu."))),
			uintptr(unsafe.Pointer(u16("SSH Private Key Diperlukan"))), mbOK|mbIconWarn)
		return
	}

	ui.setRunning(true)
	ui.appendLogLocal("========================================")
	ui.appendLogLocal("[STATUS] Memeriksa status runtime & kode aktivasi Clova via SSH LAN...")

	go func() {
		if ip == "" {
			hosts, err := landiscover.ScanLANForClova(context.Background(), func(s string) {
				ui.postEvent(uiEvent{logLine: s})
			})
			if err != nil {
				ui.postEvent(uiEvent{hasDone: true, doneErr: err})
				return
			}
			for _, h := range hosts {
				if h.SSHOpen {
					ip = h.IP
					if h.IP != "192.168.1.30" {
						break
					}
				}
			}
			if ip == "" {
				ui.postEvent(uiEvent{hasDone: true, doneErr: fmt.Errorf("tidak ditemukan Clova dengan SSH aktif di LAN; isi IP Clova secara manual atau periksa koneksi Wi-Fi Clova")})
				return
			}
			ui.postEvent(uiEvent{setLANIP: ip})
		}

		st, err := landiscover.InspectClovaOverSSH(ip, keyPath)
		if err != nil {
			ui.postEvent(uiEvent{hasDone: true, doneErr: err})
			return
		}

		ui.postEvent(uiEvent{logLine: fmt.Sprintf("[STATUS] IP Clova      : %s", st.IP)})
		ui.postEvent(uiEvent{logLine: fmt.Sprintf("[STATUS] LED           : %s", st.LEDColor)})
		ui.postEvent(uiEvent{logLine: fmt.Sprintf("[STATUS] Wi-Fi         : %s (%s)", st.WiFiState, st.WiFiIP)})
		ui.postEvent(uiEvent{logLine: fmt.Sprintf("[STATUS] Waktu / SNTP  : %s | %s", st.SystemDateUTC, st.SNTPStatus)})
		ui.postEvent(uiEvent{logLine: fmt.Sprintf("[STATUS] OTA           : %s", st.OTAStatus)})
		ui.postEvent(uiEvent{logLine: fmt.Sprintf("[STATUS] Device-Id     : %s", st.Activation.DeviceID)})
		ui.postEvent(uiEvent{logLine: fmt.Sprintf("[STATUS] Client-Id     : %s", st.Activation.ClientID)})
		if st.LiveOTACheck != "" {
			ui.postEvent(uiEvent{logLine: fmt.Sprintf("[STATUS] Cek OTA Live  : %s", st.LiveOTACheck)})
		}
		if st.Activation.Code != "" {
			ui.postEvent(uiEvent{logLine: fmt.Sprintf("[AKTIVASI] >>> KODE AKTIVASI XIAOZHI (6-DIGIT): %s <<<", st.Activation.Code)})
			ui.postEvent(uiEvent{logLine: "[AKTIVASI] Buka https://xiaozhi.me -> Add Device -> masukkan kode tersebut."})
		} else {
			ui.postEvent(uiEvent{logLine: "[AKTIVASI] Tidak ada kode aktivasi tertunda (sudah teraktivasi atau OTA belum selesai)."})
		}
		ui.postEvent(uiEvent{logLine: "[STATUS] Proses Aktif:\r\n" + st.Processes})
		ui.postEvent(uiEvent{logLine: "[STATUS] Log Runtime (/tmp/xiaozhi-live.log):\r\n" + st.RuntimeLogTail})

		var body strings.Builder
		body.WriteString(fmt.Sprintf("IP Clova      : %s\n", st.IP))
		body.WriteString(fmt.Sprintf("LED Saat Ini  : %s\n", st.LEDColor))
		body.WriteString(fmt.Sprintf("Wi-Fi         : %s\n", st.WiFiState))
		body.WriteString(fmt.Sprintf("Waktu / SNTP  : %s\n", st.SNTPStatus))
		body.WriteString(fmt.Sprintf("Status OTA    : %s\n", st.OTAStatus))
		if st.LiveOTACheck != "" {
			body.WriteString(fmt.Sprintf("Cek OTA Live  : %s\n", st.LiveOTACheck))
		}
		body.WriteString(fmt.Sprintf("Device-Id     : %s\n", st.Activation.DeviceID))
		body.WriteString(fmt.Sprintf("Client-Id     : %s\n\n", st.Activation.ClientID))
		if st.Activation.Code != "" {
			body.WriteString(fmt.Sprintf("KODE AKTIVASI XIAOZHI:  %s\n\nBuka https://xiaozhi.me -> Add Device -> masukkan kode %s (tidak perlu menunggu suara speaker).", st.Activation.Code, st.Activation.Code))
		} else {
			body.WriteString("Kode aktivasi belum tersedia di /tmp/xiaozhi-activation.json.\nLihat log runtime di bagian bawah jendela untuk detail diagnosis.")
		}
		ui.postEvent(uiEvent{infoTitle: "Status & Aktivasi Clova (" + st.IP + ")", infoBody: body.String()})
		ui.postEvent(uiEvent{hasDone: true, quietDone: true})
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

func wndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	ui := activeUI
	switch msg {
	case wmCtlColorStatic:
		procSetBkMode.Call(wParam, transparentBk)
		brush, _, _ := procGetSysColorBrush.Call(colorBtnFace)
		return brush

	case wmTimer:
		if ui != nil && wParam == timerUSB {
			ui.mu.Lock()
			busy := ui.running
			ui.mu.Unlock()
			if !busy {
				ui.refreshUSBStatus()
			}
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
			if err := usb.LaunchDriverInstaller(ui.baseDir, func(s string) { ui.appendLogLocal(s) }); err != nil {
				ui.appendLogLocal("ERROR: " + err.Error())
				procMessageBoxW.Call(hwnd, uintptr(unsafe.Pointer(u16(err.Error()))),
					uintptr(unsafe.Pointer(u16("Installer Driver USB"))), mbOK|mbIconWarn)
			}
		case idBtnTestRAM:
			ui.startJob(orchestrator.ModeTestRAMBootOnly)
		case idBtnBackup:
			ui.startJob(orchestrator.ModeBackupOnly)
		case idBtnGuide:
			ui.showGuideDialog()
		case idChkSSH:
			en := uintptr(0)
			if isChecked(ui.chkSSH) {
				en = 1
			}
			procEnableWindow.Call(ui.edtSSHKey, en)
			procEnableWindow.Call(ui.btnSSHKey, en)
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
		case idBtnStart:
			ui.startJob(ui.selectedMode())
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
