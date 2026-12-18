package ramboot

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"clova-xiaozhi-installer/internal/usb"
)

const (
	ReqWriteMem   byte = 0x01
	ReqReadMem    byte = 0x02
	ReqWrLargeMem byte = 0x11
	ReqIdentify   byte = 0x20
	ReqBulkCmd    byte = 0x34

	TrampAddr  uint32 = 0x01040400
	KernelAddr uint32 = 0x01200000
	DTBAddr    uint32 = 0x03800000
	InitrdAddr uint32 = 0x03900000

	// Match proven Debian Python ramboot_genius.py geometry:
	// block_len = 4096 B, Bulk OUT slice = exact 4096 B (1 block per WinUsb_WritePipe).
	BlockLen        = 4096
	LargeChunkBytes = 64 * BlockLen // 256 KiB per REQ_WR_LARGE_MEM window
	BulkSliceBytes  = BlockLen      // 4096 B per WinUsb_WritePipe call (matches Debian ramboot_genius.py!)
	MaxChunkRetries = 3
)

type ProgressFunc func(stage string, pct int, detail string)
type LogFunc func(msg string)

func formatHexSpaced(b []byte) string {
	if len(b) == 0 {
		return "(kosong)"
	}
	var sb strings.Builder
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02x", v)
	}
	return sb.String()
}

// Identify verifies the connected USB device is Amlogic AXG U-Boot USB Burn Mode.
func Identify(t usb.Transport) (string, error) {
	reply, err := t.ControlIn(0xC0, ReqIdentify, 0, 0, 8)
	if err != nil {
		return "", fmt.Errorf("Identify (0x20) gagal: %w", err)
	}
	hx := hex.EncodeToString(reply)
	if !strings.HasPrefix(hx, "00070010") {
		return hx, fmt.Errorf("respon Identify tidak cocok dengan Clova ON+ AXG U-Boot (got=%s, expected prefix=00070010)", hx)
	}
	return hx, nil
}

// IdentifyWithRetry retries EP0 Identify (0xC0, 0x20, 0, 0, 8) rapidly right after USB enumeration
// to tolerate transient WinUSB startup delays on freshly plugged Clova ON+ U-Boot devices.
func IdentifyWithRetry(t usb.Transport, maxAttempts int) (string, error) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		idHex, err := Identify(t)
		if err == nil {
			return idHex, nil
		}
		lastErr = err
		if attempt < maxAttempts {
			time.Sleep(80 * time.Millisecond)
		}
	}
	return "", lastErr
}

// ReadMem reads arbitrary U-Boot RAM via EP0 control transfers (64B chunks) for verification.
func ReadMem(t usb.Transport, addr uint32, length int) ([]byte, error) {
	out := make([]byte, 0, length)
	for off := 0; off < length; off += 64 {
		n := 64
		if length-off < n {
			n = length - off
		}
		a := addr + uint32(off)
		part, err := t.ControlIn(0xC0, ReqReadMem, uint16(a>>16), uint16(a&0xFFFF), n)
		if err != nil {
			return nil, fmt.Errorf("ReadMem @0x%08x gagal: %w", a, err)
		}
		if len(part) != n {
			return nil, fmt.Errorf("ReadMem @0x%08x short read: got %d want %d", a, len(part), n)
		}
		out = append(out, part...)
	}
	return out, nil
}

// WriteSmallMem writes <= 64 bytes via EP0 REQ_WRITE_MEM.
func WriteSmallMem(t usb.Transport, addr uint32, data []byte) error {
	return t.ControlOut(0x40, ReqWriteMem, uint16(addr>>16), uint16(addr&0xFFFF), data)
}

// WriteLargeMem uploads data to U-Boot RAM using 256 KiB windows, exact 4096-byte bulk slices
// (matching Debian ramboot_genius.py), retry on stall, and head+tail REQ_READ_MEM verification.
func WriteLargeMem(t usb.Transport, addr uint32, data []byte, label string, prog ProgressFunc) error {
	return WriteLargeMemLogged(t, addr, data, label, prog, nil)
}

// WriteLargeMemLogged uploads data to U-Boot RAM using 256 KiB windows, exact 4096-byte bulk slices
// (matching Debian ramboot_genius.py), retry on stall, and strict head+tail REQ_READ_MEM verification.
// If head verification detects a mismatch (such as a 512-byte USB 2.0 DATA0/DATA1 toggle drop on
// reused U-Boot sessions), automatically resets bulk pipes / resyncs 512B toggle parity and retries
// verification up to MaxChunkRetries times. Verification is NEVER bypassed.
func WriteLargeMemLogged(t usb.Transport, addr uint32, data []byte, label string, prog ProgressFunc, logFn LogFunc) error {
	if len(data) == 0 {
		return fmt.Errorf("%s kosong", label)
	}
	pad := (BlockLen - (len(data) % BlockLen)) % BlockLen
	buf := data
	if pad > 0 {
		buf = make([]byte, len(data)+pad)
		copy(buf, data)
	}

	maxVerifyAttempts := 1
	if label == "DTB" {
		maxVerifyAttempts = 3
	}

	var lastVerifyErr error
	for vAttempt := 1; vAttempt <= maxVerifyAttempts; vAttempt++ {
		if vAttempt > 1 && logFn != nil {
			logFn(fmt.Sprintf("[%s] Mengulang transfer & verifikasi (percobaan %d/%d)...", label, vAttempt, maxVerifyAttempts))
		}
		if err := uploadBufferedLargeMem(t, addr, len(data), buf, label, prog, logFn); err != nil {
			return err
		}

		// Spot-verify head (64B) & tail (64B) via EP0 REQ_READ_MEM immediately after segment upload
		headRead, shifted512, verifyErr := verifySegmentRAM(t, addr, data, label, logFn)
		if verifyErr == nil {
			return nil
		}
		lastVerifyErr = verifyErr

		if vAttempt >= maxVerifyAttempts {
			// Final diagnostic: EP0 WriteMem/ReadMem probe at TrampAddr before returning error
			if logFn != nil {
				probe := []byte{0xD0, 0x0D, 0xFE, 0xED, 0xCA, 0xFE, 0xBA, 0xBE}
				if werr := WriteSmallMem(t, TrampAddr, probe); werr != nil {
					logFn(fmt.Sprintf("[DIAG] EP0 REQ_WRITE_MEM probe @0x%08x gagal: %v", TrampAddr, werr))
				} else if rb, rerr := ReadMem(t, TrampAddr, len(probe)); rerr != nil {
					logFn(fmt.Sprintf("[DIAG] EP0 REQ_READ_MEM probe @0x%08x gagal: %v", TrampAddr, rerr))
				} else {
					logFn(fmt.Sprintf("[DIAG] EP0 WriteMem/ReadMem probe @0x%08x: expected=[%s] actual=[%s] match=%v",
						TrampAddr, formatHexSpaced(probe), formatHexSpaced(rb), bytes.Equal(probe, rb)))
				}
			}
			_ = headRead
			return lastVerifyErr
		}

		// Recovery before retry:
		// Attempt 1 -> 2: WinUsb_ResetPipe (CLEAR_FEATURE ENDPOINT_HALT resets host+device DATA0/DATA1 toggle)
		// Attempt 2 -> 3 (if still shifted by exact 512B USB packet): send 1x 512B odd-packet dummy write to
		// scratch TrampAddr to flip toggle parity cleanly before retrying DTB!
		if shifted512 && vAttempt == 2 {
			if logFn != nil {
				logFn(fmt.Sprintf("[%s] Terdeteksi pergeseran tepat 512 byte (USB DATA0/DATA1 toggle desync) -> sinkronisasi 1 paket 512B di scratch 0x%08x...", label, TrampAddr))
			}
			_ = resyncBulkToggle512(t)
		} else {
			if logFn != nil {
				if shifted512 {
					logFn(fmt.Sprintf("[%s] Terdeteksi pergeseran tepat 512 byte (USB DATA0/DATA1 toggle desync) -> ResetBulkPipes (CLEAR_FEATURE) sebelum retry...", label))
				} else {
					logFn(fmt.Sprintf("[%s] Verifikasi RAM tidak cocok -> ResetBulkPipes sebelum retry...", label))
				}
			}
			_ = t.ResetBulkPipes()
		}
		time.Sleep(100 * time.Millisecond)
	}
	return lastVerifyErr
}

func resyncBulkToggle512(t usb.Transport) error {
	var ctrl [16]byte
	binary.LittleEndian.PutUint32(ctrl[0:4], TrampAddr)
	binary.LittleEndian.PutUint32(ctrl[4:8], 512)
	if err := t.ControlOut(0x40, ReqWrLargeMem, 512, 1, ctrl[:]); err != nil {
		return err
	}
	dummy := make([]byte, 512)
	_, err := t.BulkWrite(dummy)
	return err
}

func verifySegmentRAM(t usb.Transport, addr uint32, data []byte, label string, logFn LogFunc) ([]byte, bool, error) {
	verifyN := 64
	if len(data) < verifyN {
		verifyN = len(data)
	}
	headRead, err := ReadMem(t, addr, verifyN)
	if err != nil {
		return nil, false, fmt.Errorf("verifikasi head %s gagal: %w", label, err)
	}
	showN := 16
	if verifyN < showN {
		showN = verifyN
	}
	expHex := formatHexSpaced(data[:showN])
	actHex := formatHexSpaced(headRead[:showN])
	if logFn != nil {
		logFn(fmt.Sprintf("[%s] Verifikasi head @0x%08x (%dB awal): expected=[%s] actual=[%s]",
			label, addr, showN, expHex, actHex))
	}
	if !bytes.Equal(headRead, data[:verifyN]) {
		shifted512 := len(data) >= 512+showN && bytes.Equal(headRead[:showN], data[512:512+showN])
		return headRead, shifted512, fmt.Errorf("verifikasi head %s tidak cocok di RAM 0x%08x (expected=%s | actual=%s)",
			label, addr, expHex, actHex)
	}
	if len(data) > 128 {
		tailOff := uint32(len(data) - verifyN)
		tailRead, err := ReadMem(t, addr+tailOff, verifyN)
		if err != nil {
			return headRead, false, fmt.Errorf("verifikasi tail %s gagal: %w", label, err)
		}
		if !bytes.Equal(tailRead, data[tailOff:tailOff+uint32(verifyN)]) {
			expTail := formatHexSpaced(data[tailOff : tailOff+uint32(showN)])
			actTail := formatHexSpaced(tailRead[:showN])
			return headRead, false, fmt.Errorf("verifikasi tail %s tidak cocok di RAM 0x%08x (expected=%s | actual=%s)",
				label, addr+tailOff, expTail, actTail)
		}
	}
	return headRead, false, nil
}

func uploadBufferedLargeMem(t usb.Transport, addr uint32, rawLen int, buf []byte, label string, prog ProgressFunc, logFn LogFunc) error {
	total := len(buf)
	pad := total - rawLen
	lastPct := -1
	tStart := time.Now()
	totalBulkCalls := 0
	totalBulkBytes := 0

	if logFn != nil {
		logFn(fmt.Sprintf("[%s] Mulai upload RAM @0x%08x: raw=%d B, padded=%d B (pad=%d B), blockLen=%d, slice=%d B",
			label, addr, rawLen, total, pad, BlockLen, BulkSliceBytes))
	}

	for off := 0; off < total; {
		end := off + LargeChunkBytes
		if end > total {
			end = total
		}
		chunk := buf[off:end]
		chunkAddr := addr + uint32(off)

		var lastErr error
		chunkOK := false
		var chunkCalls, chunkBytes int
		for attempt := 1; attempt <= MaxChunkRetries; attempt++ {
			tChunk := time.Now()
			calls, written, err := sendLargeChunk(t, chunkAddr, chunk)
			if err != nil {
				lastErr = err
				if logFn != nil {
					logFn(fmt.Sprintf("[%s] attempt %d gagal @0x%08x setelah %d ms (written=%d/%d B, calls=%d): %v",
						label, attempt, chunkAddr, time.Since(tChunk).Milliseconds(), written, len(chunk), calls, err))
				}
				_ = t.ResetBulkPipes()
				time.Sleep(time.Duration(attempt*150) * time.Millisecond)
				continue
			}
			chunkCalls = calls
			chunkBytes = written
			chunkOK = true
			if logFn != nil && (off == 0 || attempt > 1) {
				logFn(fmt.Sprintf("[%s] chunk @0x%08x OK: %d/%d B dalam %d ms (%d bulk writes @%dB, attempt=%d)",
					label, chunkAddr, written, len(chunk), time.Since(tChunk).Milliseconds(), calls, BulkSliceBytes, attempt))
			}
			break
		}
		if !chunkOK {
			return fmt.Errorf("upload %s gagal di offset 0x%x (@0x%08x) setelah %d percobaan: %w",
				label, off, chunkAddr, MaxChunkRetries, lastErr)
		}
		totalBulkCalls += chunkCalls
		totalBulkBytes += chunkBytes

		off = end
		pct := (off * 100) / total
		if prog != nil && pct != lastPct {
			lastPct = pct
			prog(label, pct, fmt.Sprintf("%.1f / %.1f MiB", float64(off)/1048576.0, float64(total)/1048576.0))
		}
	}

	if logFn != nil {
		logFn(fmt.Sprintf("[%s] Transfer selesai: %d/%d B dalam %d ms (%d bulk writes). Memverifikasi RAM...",
			label, totalBulkBytes, total, time.Since(tStart).Milliseconds(), totalBulkCalls))
	}
	return nil
}

func sendLargeChunk(t usb.Transport, chunkAddr uint32, chunk []byte) (int, int, error) {
	blocks := uint16(len(chunk) / BlockLen)
	var ctrl [16]byte
	binary.LittleEndian.PutUint32(ctrl[0:4], chunkAddr)
	binary.LittleEndian.PutUint32(ctrl[4:8], uint32(len(chunk)))
	if err := t.ControlOut(0x40, ReqWrLargeMem, BlockLen, blocks, ctrl[:]); err != nil {
		return 0, 0, fmt.Errorf("REQ_WR_LARGE_MEM @0x%08x: %w", chunkAddr, err)
	}

	pos := 0
	calls := 0
	for pos < len(chunk) {
		end := pos + BulkSliceBytes
		if end > len(chunk) {
			end = len(chunk)
		}
		n, err := t.BulkWrite(chunk[pos:end])
		calls++
		if err != nil {
			return calls, pos + n, fmt.Errorf("BulkWrite @0x%08x+%d: %w", chunkAddr, pos, err)
		}
		if n <= 0 {
			return calls, pos, fmt.Errorf("BulkWrite zero-length @0x%08x+%d", chunkAddr, pos)
		}
		pos += n
	}
	return calls, pos, nil
}

// BuildARM64Trampoline builds the 36-byte ARM64 U-Boot -> Linux 6.12 trampoline
// setting x0 = DTBAddr (0x03800000), x1..x3 = 0, x4 = KernelAddr (0x01200000), dsb/isb, br x4.
func BuildARM64Trampoline() []byte {
	movzLSL16 := func(rd, imm16 uint32) uint32 {
		return (1 << 31) | (2 << 29) | (0x25 << 23) | (1 << 21) | (imm16 << 5) | rd
	}
	insns := [9]uint32{
		0xD5034FDF,           // msr daifset, #0xf
		movzLSL16(0, 0x0380), // movz x0, #0x0380, lsl #16 (DTB 0x03800000)
		0xAA1F03E1,           // mov x1, xzr
		0xAA1F03E2,           // mov x2, xzr
		0xAA1F03E3,           // mov x3, xzr
		movzLSL16(4, 0x0120), // movz x4, #0x0120, lsl #16 (Kernel 0x01200000)
		0xD5033F9F,           // dsb sy
		0xD5033FDF,           // isb
		0xD61F0080,           // br x4
	}
	out := make([]byte, 36)
	for i, w := range insns {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], w)
	}
	return out
}

// PatchDTBInitrdEnd updates /chosen/linux,initrd-start and linux,initrd-end in a flattened
// device tree blob so Linux unpacks the exact initrd byte length without reading trailing RAM.
func PatchDTBInitrdEnd(dtb []byte, initrdStart, initrdSize uint32) ([]byte, error) {
	if len(dtb) < 40 || binary.BigEndian.Uint32(dtb[0:4]) != 0xD00DFEED {
		return nil, fmt.Errorf("file DTB tidak valid (magic bukan 0xD00DFEED)")
	}
	out := make([]byte, len(dtb))
	copy(out, dtb)

	offStruct := binary.BigEndian.Uint32(out[8:12])
	offStrings := binary.BigEndian.Uint32(out[12:16])
	sizeStruct := binary.BigEndian.Uint32(out[36:40])
	if int(offStruct+sizeStruct) > len(out) || int(offStrings) >= len(out) {
		return nil, fmt.Errorf("struktur header DTB korup")
	}

	getStr := func(nameOff uint32) string {
		s := int(offStrings + nameOff)
		if s >= len(out) {
			return ""
		}
		e := bytes.IndexByte(out[s:], 0)
		if e < 0 {
			return ""
		}
		return string(out[s : s+e])
	}

	pos := int(offStruct)
	limit := int(offStruct + sizeStruct)
	var stack []string
	patchedEnd := false

	for pos+4 <= limit {
		tok := binary.BigEndian.Uint32(out[pos : pos+4])
		pos += 4
		switch tok {
		case 1: // FDT_BEGIN_NODE
			end := bytes.IndexByte(out[pos:], 0)
			if end < 0 {
				return nil, fmt.Errorf("DTB node name tidak berakhir NUL")
			}
			stack = append(stack, string(out[pos:pos+end]))
			pos = (pos + end + 1 + 3) &^ 3
		case 2: // FDT_END_NODE
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case 3: // FDT_PROP
			if pos+8 > limit {
				return nil, fmt.Errorf("DTB prop truncated")
			}
			plen := int(binary.BigEndian.Uint32(out[pos : pos+4]))
			nameOff := binary.BigEndian.Uint32(out[pos+4 : pos+8])
			pos += 8
			valStart := pos
			pos = (pos + plen + 3) &^ 3
			if pos > limit {
				return nil, fmt.Errorf("DTB prop value out of bounds")
			}
			inChosen := len(stack) >= 2 && stack[len(stack)-1] == "chosen"
			if inChosen && plen == 4 {
				pname := getStr(nameOff)
				if pname == "linux,initrd-start" {
					binary.BigEndian.PutUint32(out[valStart:valStart+4], initrdStart)
				} else if pname == "linux,initrd-end" {
					binary.BigEndian.PutUint32(out[valStart:valStart+4], initrdStart+initrdSize)
					patchedEnd = true
				}
			}
		case 4: // FDT_NOP
		case 9: // FDT_END
			if !patchedEnd {
				return nil, fmt.Errorf("properti /chosen/linux,initrd-end tidak ditemukan di DTB")
			}
			return out, nil
		default:
			return nil, fmt.Errorf("token FDT tidak dikenal: 0x%x", tok)
		}
	}
	if !patchedEnd {
		return nil, fmt.Errorf("properti /chosen/linux,initrd-end tidak ditemukan di DTB")
	}
	return out, nil
}

// BootRAMLinux uploads DTB (with patched initrd-end), Kernel, Initrd, and ARM64 trampoline,
// verifies memory readback, and launches Linux 6.12 in RAM.
func BootRAMLinux(t usb.Transport, dtb, kernel, initrd []byte, prog ProgressFunc) error {
	idHex, err := IdentifyWithRetry(t, 4)
	if err != nil {
		return err
	}
	return BootRAMLinuxIdentified(t, idHex, dtb, kernel, initrd, prog)
}

// BootRAMLinuxIdentified uploads RAM Linux using an already-identified U-Boot handle
// (so zero extra EP0 Identify latency occurs after catching Clova's short U-Boot window).
func BootRAMLinuxIdentified(t usb.Transport, idHex string, dtb, kernel, initrd []byte, prog ProgressFunc) error {
	return BootRAMLinuxIdentifiedLogged(t, idHex, dtb, kernel, initrd, prog, nil)
}

func BootRAMLinuxIdentifiedLogged(t usb.Transport, idHex string, dtb, kernel, initrd []byte, prog ProgressFunc, logFn LogFunc) error {
	if prog != nil {
		prog("Identify", 100, fmt.Sprintf("U-Boot AXG terdeteksi (%s)", idHex))
	}

	patchedDTB, err := PatchDTBInitrdEnd(dtb, InitrdAddr, uint32(len(initrd)))
	if err != nil {
		return err
	}

	// Upload & immediately verify DTB (magic d0 0d fe ed) BEFORE Kernel and Initrd
	if err := WriteLargeMemLogged(t, DTBAddr, patchedDTB, "DTB", prog, logFn); err != nil {
		return err
	}
	if err := WriteLargeMemLogged(t, KernelAddr, kernel, "Kernel", prog, logFn); err != nil {
		return err
	}
	if err := WriteLargeMemLogged(t, InitrdAddr, initrd, "Initrd", prog, logFn); err != nil {
		return err
	}

	tramp := BuildARM64Trampoline()
	if err := WriteSmallMem(t, TrampAddr, tramp); err != nil {
		return fmt.Errorf("tulis trampoline gagal: %w", err)
	}
	rb, err := ReadMem(t, TrampAddr, len(tramp))
	if err != nil {
		return fmt.Errorf("baca balik trampoline gagal: %w", err)
	}
	if !bytes.Equal(rb, tramp) {
		return fmt.Errorf("verifikasi trampoline di RAM 0x%08x gagal", TrampAddr)
	}

	cmd := fmt.Sprintf("dcache off; icache off; go 0x%08x\x00", TrampAddr)
	// Device disconnects USB immediately upon jumping to Linux kernel; error on completion is expected.
	_ = t.ControlOut(0x40, ReqBulkCmd, 0, 2, []byte(cmd))
	if prog != nil {
		prog("Boot", 100, "RAM Linux diluncurkan, menunggu USB RNDIS...")
	}
	return nil
}
