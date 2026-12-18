//go:build !windows

package landiscover

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// activeARPResolve actively primes the local ARP table using lightweight
// non-SSH UDP probes (discard port 9) and reads /proc/net/arp + system arp.
func activeARPResolve(ctx context.Context, prefixes []string) (map[string]string, error) {
	jobs := make(chan string, 256)
	var wg sync.WaitGroup
	for w := 0; w < 64; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ipStr := range jobs {
				if ctx.Err() != nil {
					return
				}
				conn, err := net.DialTimeout("udp4", net.JoinHostPort(ipStr, "9"), 80*time.Millisecond)
				if err == nil {
					_, _ = conn.Write([]byte{0})
					_ = conn.Close()
				}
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

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(150 * time.Millisecond):
	}

	res := readProcNetARP()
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

func readProcNetARP() map[string]string {
	res := make(map[string]string)
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return res
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		mac := normalizeMAC(fields[3])
		if mac == "" || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
			continue
		}
		res[fields[0]] = mac
	}
	return res
}

// resolveHostARP performs a lightweight single-IP non-SSH ARP lookup on non-Windows.
func resolveHostARP(ctx context.Context, ipStr string) (string, bool) {
	if ctx.Err() != nil {
		return "", false
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return "", false
	}
	if conn, err := net.DialTimeout("udp4", net.JoinHostPort(ip.String(), "9"), 80*time.Millisecond); err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}
	select {
	case <-ctx.Done():
		return "", false
	case <-time.After(60 * time.Millisecond):
	}
	if mac, ok := readProcNetARP()[ip.String()]; ok && mac != "" {
		return mac, true
	}
	if mac, ok := readSystemARP()[ip.String()]; ok && mac != "" && mac != "00:00:00:00:00:00" && mac != "ff:ff:ff:ff:ff:ff" {
		return mac, true
	}
	return "", false
}
