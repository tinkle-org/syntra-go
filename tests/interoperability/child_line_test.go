//go:build syntra_interop

package interoperability_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestChildLine(t *testing.T) {
	for _, tc := range []struct {
		name, output string
		closeWriter  bool
		wantErr      error
	}{
		{"complete", "ARM\n", false, nil},
		{"oversize", strings.Repeat("x", 129), false, bufio.ErrBufferFull},
		{"truncated", "AR", true, io.EOF},
		{"stalled", "AR", false, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			defer write.Close()
			if _, err := write.WriteString(tc.output); err != nil {
				t.Fatal(err)
			}
			if tc.closeWriter {
				if err := write.Close(); err != nil {
					t.Fatal(err)
				}
			}
			budget := time.Second
			stalled := tc.wantErr == context.DeadlineExceeded
			if stalled {
				budget = 20 * time.Millisecond
			}
			// An ignored deadline must fail the test, not hang the test binary.
			watchdog := time.AfterFunc(5*time.Second, func() { _ = write.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			defer cancel()
			killed := false
			line, err := childLine(ctx, read, func() error {
				killed = true
				return write.Close()
			})
			if !watchdog.Stop() {
				t.Fatal("childLine did not finish before the watchdog")
			}
			if !errors.Is(err, tc.wantErr) || (err == nil && line != tc.output) || killed != stalled {
				t.Fatalf("childLine: got %q, %v, killed=%t; want err=%v, killed=%t", line, err, killed, tc.wantErr, stalled)
			}
		})
	}
}
