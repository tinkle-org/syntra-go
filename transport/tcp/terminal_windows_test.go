//go:build !syntra_windows_receipts || !(amd64 || arm64)

package tcp_test

import (
	"net"
	"testing"
)

func TestTerminalTCPWindowsRejectsBeforeMutation(t *testing.T) {
	// Keep the original *net.TCPConn, but bypass the success-fixture skip.
	assertTerminalTCPRefuses(t, func(conn net.Conn) net.Conn { return conn })
}
