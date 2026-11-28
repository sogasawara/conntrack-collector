//go:build !unix

package main

import "net"

// readBufferSize is not implemented on this platform.
func readBufferSize(conn *net.UDPConn) (int, bool) {
	return 0, false
}
