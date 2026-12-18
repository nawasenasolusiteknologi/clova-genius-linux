package ramboot

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type mockTransport struct {
	ram              map[uint32][]byte
	curAddr          uint32
	curRemain        int
	failIdentifyN    int
	identifyCalls    int
	failBulkOnCall   int
	disconnectAfter  int
	dropFirst512Once bool
	bulkCallCount    int
	resetCount       int
	lastBulkCmd      string
	maxBulkSliceLen  int
}

func newMockTransport() *mockTransport {
	return &mockTransport{ram: make(map[uint32][]byte)}
}

func (m *mockTransport) ControlIn(reqType, req byte, val, idx uint16, length int) ([]byte, error) {
	switch req {
	case ReqIdentify:
		m.identifyCalls++
		if m.failIdentifyN > 0 && m.identifyCalls <= m.failIdentifyN {
			return nil, errors.New("WinUSB error 22: The device does not recognize the command")
		}
		return []byte{0x00, 0x07, 0x00, 0x10, 0x01, 0x02, 0x03, 0x04}, nil
	case ReqReadMem:
		addr := (uint32(val) << 16) | uint32(idx)
		out := make([]byte, length)
		for i := 0; i < length; i++ {
			out[i] = m.readByte(addr + uint32(i))
		}
		return out, nil
	default:
		return nil, errors.New("unsupported ControlIn")
	}
}

func (m *mockTransport) writeBytes(addr uint32, data []byte) {
	// Store by 4K page
	for i, b := range data {
		a := addr + uint32(i)
		page := a &^ 0xFFF
		p, ok := m.ram[page]
		if !ok {
			p = make([]byte, 4096)
			m.ram[page] = p
		}
		p[a&0xFFF] = b
	}
}

func (m *mockTransport) readByte(addr uint32) byte {
	page := addr &^ 0xFFF
	if p, ok := m.ram[page]; ok {
		return p[addr&0xFFF]
	}
	return 0
}

func (m *mockTransport) ControlOut(reqType, req byte, val, idx uint16, data []byte) error {
	switch req {
	case ReqWriteMem:
		addr := (uint32(val) << 16) | uint32(idx)
		m.writeBytes(addr, data)
		return nil
	case ReqWrLargeMem:
		if len(data) != 16 {
			return errors.New("bad ctrl payload")
		}
		m.curAddr = binary.LittleEndian.Uint32(data[0:4])
		m.curRemain = int(binary.LittleEndian.Uint32(data[4:8]))
		return nil
	case ReqBulkCmd:
		m.lastBulkCmd = string(bytes.TrimRight(data, "\x00"))
		return nil
	default:
		return errors.New("unsupported ControlOut")
	}
}

func (m *mockTransport) BulkWrite(data []byte) (int, error) {
	m.bulkCallCount++
	if len(data) > m.maxBulkSliceLen {
		m.maxBulkSliceLen = len(data)
	}
	if m.disconnectAfter > 0 && m.bulkCallCount >= m.disconnectAfter {
		return 0, errors.New("ERROR_DEVICE_NOT_CONNECTED: USB cable disconnected")
	}
	if m.failBulkOnCall > 0 && m.bulkCallCount == m.failBulkOnCall {
		return 0, errors.New("simulated WinUSB xHCI bulk stall")
	}
	if m.dropFirst512Once && len(data) >= 512 {
		m.dropFirst512Once = false
		// Simulate USB 2.0 DATA0/DATA1 mismatch: first 512B packet silently discarded by device!
		m.writeBytes(m.curAddr, data[512:])
		m.curAddr += uint32(len(data) - 512)
		m.curRemain -= len(data) - 512
		return len(data), nil
	}
	m.writeBytes(m.curAddr, data)
	m.curAddr += uint32(len(data))
	m.curRemain -= len(data)
	return len(data), nil
}

func (m *mockTransport) BulkRead(buf []byte) (int, error) { return 0, nil }
func (m *mockTransport) ResetBulkPipes() error {
	m.resetCount++
	return nil
}
func (m *mockTransport) Info() string { return "mock-transport" }
func (m *mockTransport) Close() error { return nil }

func TestWriteLargeMemAlignmentAndRetry(t *testing.T) {
	mt := newMockTransport()
	mt.failBulkOnCall = 5 // simulate transient bulk stall mid-upload

	payload := make([]byte, 300*1024+137) // intentionally non-4096 aligned (> 256 KiB)
	for i := range payload {
		payload[i] = byte((i*31 + 7) & 0xFF)
	}

	if err := WriteLargeMem(mt, 0x01200000, payload, "TestSeg", nil); err != nil {
		t.Fatalf("WriteLargeMem failed: %v", err)
	}
	if mt.resetCount != 1 {
		t.Fatalf("expected 1 pipe reset after simulated stall, got %d", mt.resetCount)
	}
	if mt.maxBulkSliceLen > BulkSliceBytes {
		t.Fatalf("bulk slice %d exceeded safe limit %d", mt.maxBulkSliceLen, BulkSliceBytes)
	}
	if BulkSliceBytes != 4096 {
		t.Fatalf("expected BulkSliceBytes=4096 matching Debian ramboot_genius.py, got %d", BulkSliceBytes)
	}
}

func TestPatchDTBInitrdEndRealDTB(t *testing.T) {
	dtbPath := realDTBPath(t)
	raw, err := os.ReadFile(dtbPath)
	if err != nil {
		t.Skip("real DTB not present in this environment")
	}
	patched, err := PatchDTBInitrdEnd(raw, InitrdAddr, 5451776)
	if err != nil {
		t.Fatalf("PatchDTBInitrdEnd failed: %v", err)
	}
	if bytes.Equal(raw, patched) {
		t.Fatalf("expected DTB linux,initrd-end to change")
	}
	// Verify patched end value appears in patched blob
	want := make([]byte, 4)
	binary.BigEndian.PutUint32(want, InitrdAddr+5451776)
	if !bytes.Contains(patched, want) {
		t.Fatalf("patched initrd-end 0x%08x not found in DTB", InitrdAddr+5451776)
	}
}

func TestBootRAMLinuxFullMock(t *testing.T) {
	dtbPath := realDTBPath(t)
	dtb, err := os.ReadFile(dtbPath)
	if err != nil {
		t.Skip("real DTB not present")
	}
	mt := newMockTransport()
	kernel := bytes.Repeat([]byte{0xAA, 0x55}, 4096)
	initrd := bytes.Repeat([]byte{0x1F, 0x8B}, 2048)

	if err := BootRAMLinux(mt, dtb, kernel, initrd, nil); err != nil {
		t.Fatalf("BootRAMLinux failed: %v", err)
	}
	wantCmd := "dcache off; icache off; go 0x01040400"
	if mt.lastBulkCmd != wantCmd {
		t.Fatalf("lastBulkCmd=%q want %q", mt.lastBulkCmd, wantCmd)
	}
}

func TestUSBDisconnectMidTransferAbortsCleanly(t *testing.T) {
	dtbPath := realDTBPath(t)
	dtb, err := os.ReadFile(dtbPath)
	if err != nil {
		t.Skip("real DTB not present")
	}
	mt := newMockTransport()
	mt.disconnectAfter = 3 // simulate USB cable unplugged mid-upload
	kernel := bytes.Repeat([]byte{0x5A, 0xA5}, 65536)
	initrd := bytes.Repeat([]byte{0x1F, 0x8B}, 2048)

	err = BootRAMLinux(mt, dtb, kernel, initrd, nil)
	if err == nil {
		t.Fatalf("expected BootRAMLinux to fail when USB disconnects mid-transfer")
	}
	if mt.resetCount < MaxChunkRetries {
		t.Fatalf("expected %d pipe reset retries on disconnect, got %d", MaxChunkRetries, mt.resetCount)
	}
	if mt.lastBulkCmd != "" {
		t.Fatalf("BootRAMLinux MUST NOT issue U-Boot 'go' jump after USB disconnect (got %q)", mt.lastBulkCmd)
	}
}

func TestIdentifyWithRetryRecoversTransientStall(t *testing.T) {
	mt := newMockTransport()
	mt.failIdentifyN = 2
	idHex, err := IdentifyWithRetry(mt, 4)
	if err != nil {
		t.Fatalf("expected IdentifyWithRetry to recover after 2 transient failures, got: %v", err)
	}
	if idHex != "0007001001020304" || mt.identifyCalls != 3 {
		t.Fatalf("unexpected identify result=%q calls=%d", idHex, mt.identifyCalls)
	}
}

func TestDTBRetryRecovers512ByteToggleShift(t *testing.T) {
	dtbPath := realDTBPath(t)
	dtb, err := os.ReadFile(dtbPath)
	if err != nil {
		t.Skip("real DTB not present")
	}
	mt := newMockTransport()
	mt.dropFirst512Once = true // simulates exact 512B DATA0/DATA1 drop observed on Windows!
	if err := WriteLargeMemLogged(mt, DTBAddr, dtb, "DTB", nil, nil); err != nil {
		t.Fatalf("expected DTB verify-retry to recover from 512B toggle drop, got: %v", err)
	}
	if mt.resetCount < 1 {
		t.Fatalf("expected ResetBulkPipes to be called on 512B toggle mismatch, got %d", mt.resetCount)
	}
}

// realDTBPath finds the shipped DTB in whichever release folder is present.
// Hardcoding a version made these tests quietly stop running when the release
// directory was renamed for the next version.
func realDTBPath(t *testing.T) string {
	t.Helper()
	home, _ := os.UserHomeDir()
	matches, _ := filepath.Glob(filepath.Join(home, "Clova-Genius", "release-staging", "Clova-Xiaozhi-*", "firmware", "clova-128m-final.dtb"))
	if len(matches) == 0 {
		return "/nonexistent/clova-128m-final.dtb"
	}
	return matches[0]
}
