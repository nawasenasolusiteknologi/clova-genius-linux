//go:build linux

package usb

import "testing"

// Guards the hand-computed usbdevfs ioctl numbers against typos.
// _IOC(dir, type, nr, size) = dir<<30 | size<<16 | type<<8 | nr,
// with _IOWR dir=3, _IOR dir=2, type='U'.
func TestUSBDevFSIoctlNumbers(t *testing.T) {
	ioc := func(dir, nr, size uintptr) uintptr {
		return dir<<30 | size<<16 | uintptr('U')<<8 | nr
	}
	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"CONTROL", usbdevfsControl, ioc(3, 0, 24)},
		{"BULK", usbdevfsBulk, ioc(3, 2, 24)},
		{"CLAIMINTERFACE", usbdevfsClaimInterface, ioc(2, 15, 4)},
		{"RELEASEINTERFACE", usbdevfsReleaseInterface, ioc(2, 16, 4)},
		{"CLEAR_HALT", usbdevfsClearHalt, ioc(2, 21, 4)},
		{"DISCONNECT_CLAIM", usbdevfsDisconnectClaim, ioc(2, 27, 264)},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s ioctl = %#x, want %#x", c.name, c.got, c.want)
		}
	}
}
