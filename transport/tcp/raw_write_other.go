//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris) && !(windows && syntra_windows_receipts && (amd64 || arm64))

package tcp

import "net"

// No supported synchronous nonblocking send integrated with the Go poller.
// Rust reference: Exact receipt authority must gate nonblocking I/O polls; this Go fallback cannot provide that and does not opt in.
// https://github.com/tinkle-org/syntra-rs/blob/b6bde671818785e36518f3998791fe61853ce888/crates/syntra-runtime/src/host_terminal.rs#L562-L605
func socketWriter(net.Conn) rawWriter { return nil }
