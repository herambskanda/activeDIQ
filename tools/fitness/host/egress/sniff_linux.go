//go:build linux

package egress

import (
	"fmt"
	"syscall"
	"unsafe"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Sniff reads every frame on the interface (AF_PACKET) and calls fn with those the host sent. It needs
// CAP_NET_RAW and returns only on a read error.
func Sniff(iface string, fn func(frame []byte)) error {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("packet socket: %w", err)
	}
	defer syscall.Close(fd)
	idx, err := ifIndex(fd, iface)
	if err != nil {
		return err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: idx}); err != nil {
		return fmt.Errorf("bind %s: %w", iface, err)
	}
	buf := make([]byte, 65536)
	for {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return fmt.Errorf("recvfrom: %w", err)
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			fn(buf[:n])
		}
	}
}

func ifIndex(fd int, name string) (int, error) {
	var req struct {
		name [syscall.IFNAMSIZ]byte
		idx  int32
		_    [20]byte
	}
	copy(req.name[:], name)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFINDEX, uintptr(unsafe.Pointer(&req))); e != 0 {
		return 0, fmt.Errorf("interface %s: %v", name, e)
	}
	return int(req.idx), nil
}
