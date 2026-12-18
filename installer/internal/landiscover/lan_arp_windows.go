//go:build windows

package landiscover

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIPHlpAPI = windows.NewLazySystemDLL("iphlpapi.dll")
	procSendARP = modIPHlpAPI.NewProc("SendARP")
)

// activeARPResolve performs active Layer-2 ARP resolution across every local /24
// prefix via Windows SendARP (iphlpapi.dll), without relying on SSH port 22,
// ICMP, Genius, or a pre-warmed OS ARP cache.
func activeARPResolve(ctx context.Context, prefixes []string) (map[string]string, error) {
	res := make(map[string]string)
	var mu sync.Mutex
	jobs := make(chan string, 256)

	var wg sync.WaitGroup
	workers := 256
	if total := len(prefixes) * 254; total > 0 && total < workers {
		workers = total
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ipStr := range jobs {
				if ctx.Err() != nil {
					return
				}
				ip := net.ParseIP(ipStr).To4()
				if ip == nil {
					continue
				}
				destIP := binary.LittleEndian.Uint32(ip)
				var macBuf [6]byte
				macLen := uint32(len(macBuf))
				ret, _, _ := procSendARP.Call(
					uintptr(destIP),
					0,
					uintptr(unsafe.Pointer(&macBuf[0])),
					uintptr(unsafe.Pointer(&macLen)),
				)
				if ret != 0 || macLen != 6 {
					continue
				}
				mac := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
					macBuf[0], macBuf[1], macBuf[2], macBuf[3], macBuf[4], macBuf[5])
				if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
					continue
				}
				mu.Lock()
				res[ipStr] = mac
				mu.Unlock()
			}
		}()
	}

	for _, pref := range prefixes {
		for i := 1; i <= 254; i++ {
			select {
			case <-ctx.Done():
				close(jobs)
				wg.Wait()
				return nil, ctx.Err()
			case jobs <- fmt.Sprintf("%s%d", pref, i):
			}
		}
	}
	close(jobs)
	wg.Wait()

	// Merge any existing OS ARP cache entries without overwriting fresh SendARP hits.
	for ip, mac := range readSystemARP() {
		if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
			continue
		}
		if _, exists := res[ip]; !exists {
			res[ip] = mac
		}
	}
	return res, nil
}

// resolveHostARP performs active single-IP Layer-2 ARP resolution via Windows
// SendARP without touching SSH port 22.
func resolveHostARP(ctx context.Context, ipStr string) (string, bool) {
	if ctx.Err() != nil {
		return "", false
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return "", false
	}
	destIP := binary.LittleEndian.Uint32(ip)
	var macBuf [6]byte
	macLen := uint32(len(macBuf))
	ret, _, _ := procSendARP.Call(
		uintptr(destIP),
		0,
		uintptr(unsafe.Pointer(&macBuf[0])),
		uintptr(unsafe.Pointer(&macLen)),
	)
	if ret == 0 && macLen == 6 {
		mac := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
			macBuf[0], macBuf[1], macBuf[2], macBuf[3], macBuf[4], macBuf[5])
		if mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff" {
			return mac, true
		}
	}
	if mac, ok := readSystemARP()[ip.String()]; ok && mac != "" && mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff" {
		return mac, true
	}
	return "", false
}
