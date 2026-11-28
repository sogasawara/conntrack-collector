//go:build unix

package main

import (
	"net"
	"runtime"
	"syscall"
)

// readBufferSize reports the receive buffer the kernel actually granted.
func readBufferSize(conn *net.UDPConn) (int, bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var size int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		size, sockErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	}); err != nil || sockErr != nil {
		return 0, false
	}
	// Linux reports twice the usable size to account for bookkeeping overhead.
	if runtime.GOOS == "linux" {
		size /= 2
	}
	return size, true
}
