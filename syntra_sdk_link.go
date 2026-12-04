//go:build cgo && ((linux && (amd64 || arm64)) || (darwin && arm64))

package syntra

// Link an explicit archive so consumers cannot pick up a
// shared library from the host. Go vendoring copies files in this package dir.
// The Darwin archive is developer-only and lives under the ignored .tmp/ dir.

/*
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/libsyntra_go_linux_amd64.a
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/libsyntra_go_linux_arm64.a
#cgo linux LDFLAGS: -ldl -lpthread -lm -lrt -lutil
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/.tmp/sdk/libsyntra_go_darwin_arm64.a -framework Security -framework CoreFoundation -lresolv -liconv
*/
import "C"
