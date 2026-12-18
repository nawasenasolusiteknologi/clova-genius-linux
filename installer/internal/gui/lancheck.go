package gui

import (
	"context"
	"fmt"
	"strings"

	"clova-xiaozhi-installer/internal/landiscover"
)

// ActivationStatusSSHDisabled is the exact activation status label shown in the
// GUI when a target Clova is reachable on LAN but SSH port 22 is closed.
const ActivationStatusSSHDisabled = "tidak dapat diperiksa karena SSH nonaktif"

// KnownLANHost caches the latest verified LAN discovery state for the currently
// selected/discovered target IP so the GUI knows whether SSH is already closed
// before attempting an SSH dial.
type KnownLANHost struct {
	Valid  bool
	Host   landiscover.DiscoveredHost
	Reason string
}

// MatchesIP reports whether the cached LAN host refers to the given IP address.
func (k KnownLANHost) MatchesIP(ip string) bool {
	return k.Valid && strings.TrimSpace(k.Host.IP) != "" && strings.EqualFold(strings.TrimSpace(k.Host.IP), strings.TrimSpace(ip))
}

// LANStatusCheckDeps injects network/storage calls for the GUI status-check flow
// so the exact GUI workflow can be regression-tested without live hardware.
type LANStatusCheckDeps struct {
	ScanLAN        func(ctx context.Context, targetMAC string, logFn func(string)) ([]landiscover.DiscoveredHost, error)
	ProbeSSH       func(ctx context.Context, ip string) (bool, string)
	ResolveHostMAC func(ctx context.Context, ip string) (string, bool)
	InspectSSH     func(ip, keyPath string) (*landiscover.RuntimeStatus, error)
	RememberDevice func(mac, ip string) error
	LastDeviceMAC  func() string
}

func defaultLANStatusCheckDeps() LANStatusCheckDeps {
	return LANStatusCheckDeps{
		ScanLAN:        landiscover.ScanLANForTarget,
		ProbeSSH:       landiscover.ProbeSSHPort,
		ResolveHostMAC: landiscover.ResolveHostMAC,
		InspectSSH:     landiscover.InspectClovaOverSSH,
		RememberDevice: landiscover.RememberDevice,
		LastDeviceMAC:  landiscover.LastDeviceMAC,
	}
}

// LANStatusCheckInput captures the GUI fields and session state at the moment
// the operator clicks "Cek Status & Aktivasi".
type LANStatusCheckInput struct {
	IP        string
	KeyPath   string
	Target    SessionLANTarget
	KnownHost KnownLANHost
}

// LANStatusCheckOutcome describes every UI update produced by the GUI status
// check. When DoneErr is nil and QuietDone is true, the GUI presents InfoTitle/
// InfoBody as an informative dialog and never marks the overall process failed.
type LANStatusCheckOutcome struct {
	Logs             []string
	SetLANIP         string
	SetActCode       string
	SetActStat       string
	SetProg          string
	InfoTitle        string
	InfoBody         string
	UpdatedKnownHost *KnownLANHost
	DoneErr          error
	QuietDone        bool
	Status           *landiscover.RuntimeStatus
}

// LANScanOutcome captures the UI state produced when "Deteksi Clova di LAN"
// resolves hosts for the current USB/remembered target.
type LANScanOutcome struct {
	Logs             []string
	SetLANIP         string
	SetActStat       string
	SetProg          string
	InfoTitle        string
	InfoBody         string
	UpdatedKnownHost *KnownLANHost
}

// BuildLANScanOutcome translates discovered LAN hosts into the exact GUI state
// (including caching KnownLANHost so a subsequent "Cek Status & Aktivasi" click
// knows immediately when SSH is closed).
func BuildLANScanOutcome(hosts []landiscover.DiscoveredHost, target SessionLANTarget, rememberedMAC string) LANScanOutcome {
	out := LANScanOutcome{InfoTitle: "Clova Ditemukan di LAN"}
	if len(hosts) == 0 {
		out.Logs = append(out.Logs,
			"[LAN] Tidak ditemukan perangkat Clova ON+ di LAN.",
			"[LAN] Kemungkinan: Clova belum tersambung ke Wi-Fi 2.4 GHz, atau belum mendapat IP DHCP.",
		)
		out.InfoTitle = "Deteksi Clova di LAN"
		out.InfoBody = "Tidak ditemukan perangkat Clova ON+ di jaringan LAN saat ini.\n\nPastikan:\n1. Clova sudah dinyalakan dengan adaptor USB-C dan menunggu ~30 detik.\n2. SSID Wi-Fi adalah 2.4 GHz (bukan 5 GHz) dan password benar.\n3. Jika perlu cek/ubah Wi-Fi, gunakan mode 'Konfigurasi Wi-Fi' via USB."
		return out
	}

	var summary strings.Builder
	summary.WriteString(fmt.Sprintf("Ditemukan %d perangkat Clova ON+ di LAN:\n\n", len(hosts)))
	for _, h := range hosts {
		line := fmt.Sprintf("? %s  (MAC=%s, SSH=%v) - %s", h.IP, h.MAC, h.SSHOpen, h.Note)
		out.Logs = append(out.Logs, "[LAN] "+line)
		summary.WriteString(line + "\n")
	}
	host, why, verified := target.ResolveLANHost(hosts, rememberedMAC)
	summary.WriteString("\n")
	if verified {
		rep := landiscover.SummarizeLANHost(host, why)
		actText := rep.ActivationStatus
		if !rep.SSHAvailable {
			actText = ActivationStatusSSHDisabled
		}
		summary.WriteString("Status LAN       : " + rep.LANStatus + "\n")
		summary.WriteString("Status SSH       : " + rep.SSHStatus + "\n")
		summary.WriteString("Aktivasi Xiaozhi : " + actText + "\n")
		summary.WriteString("\nIP " + host.IP + " otomatis diisikan. Bila bukan perangkat yang Anda maksud, isi kolom 'IP Clova' manual lalu klik 'Cek Status & Aktivasi'.")
		out.Logs = append(out.Logs, fmt.Sprintf("[LAN] Status LAN: %s | Status SSH: %s | Aktivasi: %s", rep.LANStatus, rep.SSHStatus, actText))
		out.SetLANIP = host.IP
		out.UpdatedKnownHost = &KnownLANHost{Valid: true, Host: host, Reason: why}
		if rep.SSHAvailable {
			out.SetProg = fmt.Sprintf("LAN ditemukan (%s) - SSH tersedia.", host.IP)
		} else {
			out.SetProg = fmt.Sprintf("LAN ditemukan (%s) - SSH tertutup (bukan kegagalan deteksi LAN).", host.IP)
			out.SetActStat = ActivationStatusSSHDisabled
		}
	} else {
		summary.WriteString("Status LAN target: BELUM DIVERIFIKASI (" + why + ").")
		summary.WriteString("\nInstaller TIDAK otomatis memilih Clova lain. Tunggu perangkat target aktif di Wi-Fi, atau isi kolom 'IP Clova' manual bila memang ingin memeriksa unit lain.")
		out.Logs = append(out.Logs, "[LAN] Status LAN: BELUM DITEMUKAN ("+why+").")
	}
	out.InfoBody = summary.String()
	return out
}

func buildSSHClosedOutcome(host landiscover.DiscoveredHost, why string, becameClosed bool, logs []string) LANStatusCheckOutcome {
	host.SSHOpen = false
	rep := landiscover.SummarizeLANHost(host, why)
	sshLine := rep.SSHStatus
	progLine := fmt.Sprintf("LAN ditemukan (%s) - SSH tertutup (bukan kegagalan deteksi LAN).", host.IP)
	extraNote := "Deteksi LAN BERHASIL dan IP target dipertahankan. Port SSH 22 tertutup adalah kondisi normal bila SSH Maintenance tidak diaktifkan."
	if becameClosed {
		sshLine = "TERTUTUP / nonaktif (port 22 menjadi tertutup setelah pemeriksaan awal) - bukan kegagalan deteksi LAN"
		progLine = fmt.Sprintf("LAN ditemukan (%s) - SSH menjadi tertutup (bukan kegagalan deteksi LAN).", host.IP)
		extraNote = "Perangkat masih aktif di LAN dan IP target dipertahankan, tetapi port SSH 22 kini tertutup sehingga pemeriksaan via SSH dihentikan sebelum dial SSH."
	}

	var body strings.Builder
	body.WriteString("Status LAN       : " + rep.LANStatus + "\n")
	body.WriteString("Status SSH       : " + sshLine + "\n")
	body.WriteString("Aktivasi Xiaozhi : " + ActivationStatusSSHDisabled + "\n\n")
	body.WriteString(extraNote + "\n")
	body.WriteString("Untuk mendengar kode aktivasi tanpa SSH, tekan tombol O pada Clova. Untuk pemeriksaan runtime via PC, aktifkan 'Configure SSH Access' via USB.")

	logs = append(logs,
		fmt.Sprintf("[LAN] Status LAN: %s | Status SSH: %s | Aktivasi: %s", rep.LANStatus, sshLine, ActivationStatusSSHDisabled),
		"[STATUS] Alur SSH dihentikan sebelum dial SSH karena SSH port 22 tertutup (bukan kegagalan deteksi LAN).",
	)
	return LANStatusCheckOutcome{
		Logs:             logs,
		SetLANIP:         host.IP,
		SetActStat:       ActivationStatusSSHDisabled,
		SetProg:          progLine,
		InfoTitle:        fmt.Sprintf("Status LAN & SSH Clova (%s)", host.IP),
		InfoBody:         body.String(),
		UpdatedKnownHost: &KnownLANHost{Valid: true, Host: host, Reason: why},
		DoneErr:          nil,
		QuietDone:        true,
	}
}

// RunLANStatusCheck executes the actual GUI "Cek Status & Aktivasi" workflow.
//
// Guarantees:
//   - If LAN is found (either from cached KnownLANHost or fresh scan) and SSH is
//     closed, stops strictly BEFORE calling InspectSSH (SSH dial).
//   - If SSH was open at initial discovery (or IP was entered manually) and SSH
//     is now closed while the host is still reachable on LAN, stops BEFORE
//     calling InspectSSH (or catches mid-dial closure) and returns an informative
//     outcome instead of a failure popup.
//   - Preserves the target IP in SetLANIP and reports ActivationStatusSSHDisabled
//     without marking the overall process as failed (DoneErr == nil).
func RunLANStatusCheck(ctx context.Context, in LANStatusCheckInput, deps LANStatusCheckDeps) LANStatusCheckOutcome {
	ip := strings.TrimSpace(in.IP)
	keyPath := strings.TrimSpace(in.KeyPath)
	var logs []string
	appendLog := func(s string) {
		logs = append(logs, s)
	}

	known := in.KnownHost
	if ip == "" {
		remembered := ""
		if deps.LastDeviceMAC != nil {
			remembered = deps.LastDeviceMAC()
		}
		targetMAC := in.Target.EffectiveTargetMAC(remembered)
		hosts, err := deps.ScanLAN(ctx, targetMAC, appendLog)
		if err != nil {
			return LANStatusCheckOutcome{Logs: logs, DoneErr: err}
		}
		host, why, verified := in.Target.ResolveLANHost(hosts, remembered)
		if !verified || host.IP == "" {
			if len(hosts) == 0 {
				return LANStatusCheckOutcome{
					Logs:    logs,
					DoneErr: fmt.Errorf("Status LAN: BELUM DITEMUKAN.\n\nPastikan Clova sudah dinyalakan dengan adaptor USB-C, tersambung ke Wi-Fi 2.4 GHz yang sama dengan PC, lalu coba lagi."),
				}
			}
			logs = append(logs, "[LAN] Status LAN target: BELUM DIVERIFIKASI ("+why+").")
			return LANStatusCheckOutcome{
				Logs:    logs,
				SetProg: "Menunggu perangkat target online di Wi-Fi...",
				DoneErr: fmt.Errorf("Status LAN target belum terverifikasi: %s.\n\nInstaller tidak otomatis memilih Clova lain. Tunggu perangkat target aktif di Wi-Fi, atau isi kolom 'IP Clova' manual bila memang ingin memeriksa unit lain.", why),
			}
		}
		ip = host.IP
		known = KnownLANHost{Valid: true, Host: host, Reason: why}
		if !host.SSHOpen {
			return buildSSHClosedOutcome(host, why, false, logs)
		}
	} else if known.MatchesIP(ip) {
		// IP matches a host already discovered on LAN in this GUI session.
		if !known.Host.SSHOpen {
			// Already known that SSH is closed: stop immediately BEFORE any SSH dial.
			return buildSSHClosedOutcome(known.Host, known.Reason, false, logs)
		}
		// SSH was open during initial discovery: verify it has not closed before SSH dial.
		if deps.ProbeSSH != nil {
			sshOpen, banner := deps.ProbeSSH(ctx, ip)
			if !sshOpen {
				host := known.Host
				host.SSHOpen = false
				alive := true
				if deps.ResolveHostMAC != nil {
					if mac, ok := deps.ResolveHostMAC(ctx, ip); ok {
						if mac != "" {
							host.MAC = mac
						}
						alive = true
					} else {
						alive = false
					}
				}
				if alive {
					return buildSSHClosedOutcome(host, known.Reason, true, logs)
				}
				return LANStatusCheckOutcome{
					Logs:     append(logs, fmt.Sprintf("[LAN] Perangkat di %s tidak lagi merespons ARP maupun SSH port 22.", ip)),
					SetLANIP: ip,
					DoneErr:  fmt.Errorf("Perangkat di %s tidak lagi terjangkau di jaringan LAN (ARP & port SSH 22 tidak merespons).\n\nPastikan Clova menyala dan tersambung ke Wi-Fi 2.4 GHz yang sama, lalu klik 'Deteksi Clova di LAN'.", ip),
				}
			}
			if banner != "" {
				known.Host.SSHBanner = banner
			}
		}
	} else {
		// Manually entered IP (not from recent scan cache): preflight SSH & ARP before SSH dial.
		if deps.ProbeSSH != nil {
			sshOpen, banner := deps.ProbeSSH(ctx, ip)
			if !sshOpen {
				if deps.ResolveHostMAC != nil {
					if mac, alive := deps.ResolveHostMAC(ctx, ip); alive {
						host := landiscover.DiscoveredHost{
							IP:      ip,
							MAC:     mac,
							IsClova: true,
							SSHOpen: false,
						}
						return buildSSHClosedOutcome(host, "terdeteksi aktif di LAN via ARP", false, logs)
					}
				}
				return LANStatusCheckOutcome{
					Logs:     append(logs, fmt.Sprintf("[LAN] Perangkat di %s tidak merespons ARP maupun SSH port 22.", ip)),
					SetLANIP: ip,
					DoneErr:  fmt.Errorf("Perangkat di %s tidak terjangkau di jaringan LAN (port SSH 22 dan ARP tidak merespons).\n\nPeriksa IP Clova atau klik 'Deteksi Clova di LAN'.", ip),
				}
			}
			known = KnownLANHost{
				Valid: true,
				Host: landiscover.DiscoveredHost{
					IP:        ip,
					SSHBanner: banner,
					IsClova:   true,
					SSHOpen:   true,
				},
				Reason: "IP manual",
			}
		}
	}

	if keyPath == "" {
		return LANStatusCheckOutcome{
			Logs:             append(logs, fmt.Sprintf("[STATUS] LAN siap di %s (SSH port 22 terbuka), menunggu file SSH private key.", ip)),
			SetLANIP:         ip,
			SetProg:          fmt.Sprintf("LAN siap (%s) - pilih SSH private key untuk membaca status/aktivasi via SSH.", ip),
			InfoTitle:        "SSH Private Key Diperlukan",
			InfoBody:         fmt.Sprintf("Status LAN : DITEMUKAN di %s\nStatus SSH : TERSEDIA (port 22 terbuka)\n\nPilih file SSH private key Anda (mis. id_ed25519, bukan .pub) terlebih dahulu untuk membaca status & kode aktivasi via SSH.", ip),
			UpdatedKnownHost: &known,
			DoneErr:          nil,
			QuietDone:        true,
		}
	}

	st, err := deps.InspectSSH(ip, keyPath)
	if err != nil {
		// Handle race where SSH port 22 closed right after preflight while host stays on LAN.
		if deps.ProbeSSH != nil {
			if sshStillOpen, _ := deps.ProbeSSH(ctx, ip); !sshStillOpen {
				host := known.Host
				if host.IP == "" {
					host.IP = ip
				}
				host.SSHOpen = false
				alive := known.MatchesIP(ip)
				if deps.ResolveHostMAC != nil {
					if mac, ok := deps.ResolveHostMAC(ctx, ip); ok {
						if mac != "" {
							host.MAC = mac
						}
						alive = true
					} else {
						alive = false
					}
				}
				if alive {
					why := known.Reason
					if why == "" {
						why = "terdeteksi aktif di LAN via ARP"
					}
					return buildSSHClosedOutcome(host, why, true, logs)
				}
			}
		}
		return LANStatusCheckOutcome{
			Logs:             logs,
			SetLANIP:         ip,
			UpdatedKnownHost: &known,
			DoneErr:          fmt.Errorf("%w\n\nPeriksa: (1) file SSH private key benar (id_ed25519, bukan .pub, tanpa passphrase), (2) SSH Maintenance aktif di Clova, (3) Clova dan PC berada di jaringan 2.4 GHz yang sama", err),
		}
	}

	if deps.RememberDevice != nil {
		if rerr := deps.RememberDevice(st.Activation.DeviceID, st.IP); rerr != nil {
			logs = append(logs, "[LAN] Catatan perangkat terakhir tidak dapat disimpan: "+rerr.Error())
		} else if deps.LastDeviceMAC != nil && deps.LastDeviceMAC() != "" {
			logs = append(logs, "[LAN] Perangkat terakhir diingat: "+st.Activation.DeviceID)
		}
	}

	logs = append(logs,
		fmt.Sprintf("[STATUS] IP Clova      : %s", st.IP),
		fmt.Sprintf("[STATUS] LED           : %s", st.LEDColor),
		fmt.Sprintf("[STATUS] Wi-Fi         : %s (%s)", st.WiFiState, st.WiFiIP),
		fmt.Sprintf("[STATUS] Waktu / SNTP  : %s | %s", st.SystemDateUTC, st.SNTPStatus),
		fmt.Sprintf("[STATUS] OTA           : %s", st.OTAStatus),
		fmt.Sprintf("[STATUS] Device-Id     : %s", st.Activation.DeviceID),
		fmt.Sprintf("[STATUS] Client-Id     : %s", st.Activation.ClientID),
	)
	if st.LiveOTACheck != "" {
		logs = append(logs, fmt.Sprintf("[STATUS] Cek OTA Live  : %s", st.LiveOTACheck))
	}
	if st.Activation.Code != "" {
		logs = append(logs,
			fmt.Sprintf("[AKTIVASI] >>> KODE AKTIVASI XIAOZHI (6-DIGIT): %s <<<", st.Activation.Code),
			"[AKTIVASI] Klik 'Salin Kode', lalu 'Buka xiaozhi.me' -> Add Device -> tempel kode tersebut.",
		)
	} else {
		logs = append(logs, "[AKTIVASI] Tidak ada kode aktivasi tertunda ("+st.ActivationStatusText()+").")
	}
	logs = append(logs,
		"[STATUS] Proses Aktif:\r\n"+st.Processes,
		"[STATUS] Log Runtime (/tmp/xiaozhi-live.log):\r\n"+st.RuntimeLogTail,
	)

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
	body.WriteString(fmt.Sprintf("Client-Id     : %s\n", st.Activation.ClientID))
	body.WriteString(fmt.Sprintf("Status        : %s\n\n", st.ActivationStatusText()))
	if st.Activation.Code != "" {
		body.WriteString(fmt.Sprintf("KODE AKTIVASI XIAOZHI:  %s\n\nGunakan tombol 'Salin Kode' lalu 'Buka xiaozhi.me' -> Add Device -> tempel kode %s.\nAnda juga bisa mendengar kode ini dari speaker Clova (dibacakan otomatis saat menyala, dan bisa diulang dengan menekan tombol O).", st.Activation.Code, st.Activation.Code))
	} else if st.Activated {
		body.WriteString("Clova sudah teraktivasi. Tidak ada tindakan yang diperlukan.")
	} else {
		body.WriteString("Kode aktivasi belum bisa dipastikan.\n\nCoba lagi dalam beberapa detik (OTA mungkin belum selesai), atau periksa log runtime di bagian bawah jendela.")
	}

	known.Valid = true
	known.Host.IP = st.IP
	if mac := landiscover.NormalizeMAC(st.Activation.DeviceID); mac != "" {
		known.Host.MAC = mac
	}
	known.Host.IsClova = true
	known.Host.SSHOpen = true

	return LANStatusCheckOutcome{
		Logs:             logs,
		SetLANIP:         st.IP,
		SetActCode:       st.Activation.Code,
		SetActStat:       st.ActivationStatusText(),
		SetProg:          "Siap - status Clova terverifikasi.",
		InfoTitle:        "Status & Aktivasi Clova (" + st.IP + ")",
		InfoBody:         body.String(),
		UpdatedKnownHost: &known,
		DoneErr:          nil,
		QuietDone:        true,
		Status:           st,
	}
}
