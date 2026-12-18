package orchestrator

import (
	"os"
	"strings"
	"testing"
)

// The gui package is Windows-only, so the properties the operator depends on
// during a USB capture are asserted against its source rather than by calling
// it. Each of these has already been a real defect once.
func guiSource(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("../gui/app_windows.go")
	if err != nil {
		t.Fatalf("read gui source: %v", err)
	}
	return string(src)
}

func assertContains(t *testing.T, src, needle, why string) {
	t.Helper()
	if !strings.Contains(src, needle) {
		t.Errorf("gui is missing %q: %s", needle, why)
	}
}

func assertAbsent(t *testing.T, src, needle, why string) {
	t.Helper()
	if strings.Contains(src, needle) {
		t.Errorf("gui still contains %q: %s", needle, why)
	}
}

// The capture phase waits up to 120 s for a device the operator may never plug
// in, so the GUI must hand Run a context it can cancel and expose a way to do it.
func TestGUIRunsJobsWithACancellableContext(t *testing.T) {
	s := guiSource(t)
	assertAbsent(t, s, "orchestrator.Run(context.Background()",
		"a job must not run on a context nothing can cancel")
	assertContains(t, s, "context.WithCancel", "the running job needs a cancellable context")
	assertContains(t, s, "orchestrator.Run(ctx", "the cancellable context must reach orchestrator.Run")
	assertContains(t, s, "ui.ctxCancel", "the cancel func must be stored for the button to reach")
	assertContains(t, s, "case idBtnCancel:", "there must be a button that cancels the job")
}

// Cancel must follow what the job is doing, not how far along the bar is: the
// percentage is a cosmetic estimate, and gating a destructive control on it
// leaves the operator able to abort a NAND write that has already started.
func TestGUIGatesCancelOnTheJobPhaseNotTheProgressBar(t *testing.T) {
	s := guiSource(t)
	assertAbsent(t, s, "ev.progPct >= 65", "cancel must not be gated on a progress percentage")
	assertContains(t, s, "orchestrator.PhaseCritical", "cancel must be gated on the reported job phase")
	assertContains(t, s, "case orchestrator.PhaseWaitingUSB:", "the waiting phase must be handled explicitly")
}

// The U-Boot window is ~3 s and the installer waits for it, so the instruction
// has to be on screen the whole time: a MessageBox would block the thread doing
// the waiting, and a log line is not read by someone holding a cable.
func TestGUIShowsAModelessUSBCaptureInstruction(t *testing.T) {
	s := guiSource(t)
	assertContains(t, s, "func (ui *installerUI) showCapturePopup()",
		"the capture phase needs a standing instruction window")
	assertContains(t, s, "func (ui *installerUI) hideCapturePopup()",
		"the instruction must come down on its own")
	assertContains(t, s, "swShowNoActivate", "the instruction must not steal focus")
	assertContains(t, s, "ui.hideCapturePopup()", "the instruction must be cleared when the job ends")
	assertContains(t, s, "syscall.NewCallback(popupWndProc)",
		"the popup needs its own handler; the main one quits the app on WM_DESTROY")
	// It must sit over the installer, on the installer's monitor, and belong to
	// it — not float free somewhere on the desktop.
	assertContains(t, s, "procGetWindowRect.Call(ui.hwnd",
		"the popup must be positioned from the installer window, not the desktop")
	assertContains(t, s, "ui.hwnd, 0, ui.hInst, 0,",
		"the installer must own the popup so it follows and closes with its owner")
}

// The driver install and the capture loop both drive the same 1B8E:C003 device.
// Overlapping them makes PnP fail, so one has to wait for the other.
func TestGUIDoesNotInstallTheDriverWhileAJobHoldsTheDevice(t *testing.T) {
	s := guiSource(t)
	assertContains(t, s, "case idBtnDriver:\n\t\t\tui.installDriver()",
		"the driver button must go through the serialising path")
	assertContains(t, s, "ui.pendingDriverInstall", "a deferred install must be remembered")
	assertContains(t, s, "ui.runDriverInstall()", "the deferred install must actually run")
}

// The GUI status check must route through RunLANStatusCheck with cached
// KnownLANHost so a target discovered on LAN with SSH closed never triggers an
// SSH dial or "Proses Gagal" error popup.
func TestGUIStatusCheckUsesKnownLANHostAndPreSSHGuard(t *testing.T) {
	s := guiSource(t)
	assertContains(t, s, "knownLANHost         KnownLANHost",
		"GUI must cache discovered LAN host state (including SSHOpen)")
	assertContains(t, s, "BuildLANScanOutcome(",
		"startLANScan must produce and cache KnownLANHost via BuildLANScanOutcome")
	assertContains(t, s, "RunLANStatusCheck(",
		"startLANStatusCheck must execute the testable pre-SSH guarded flow")
	assertContains(t, s, "ui.knownLANHost = KnownLANHost{}",
		"starting a new USB job must clear stale LAN host cache")
}
