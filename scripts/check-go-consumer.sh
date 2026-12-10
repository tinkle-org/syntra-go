#!/usr/bin/env bash
# Exercise the source as a dependency, outside the SDK module and workspace.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
go_bin="$(go env GOROOT)/bin/go"
work=$(mktemp -d "${TMPDIR:-/tmp}/syntra-go-consumer.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
export CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOFLAGS=-modcacherw GOMODCACHE="$work/modules"
cd "$work"

"$go_bin" mod init example.com/syntra-consumer
"$go_bin" mod edit -go=1.23.0 "-require=github.com/tinkle-org/syntra-go@v0.0.0" "-replace=github.com/tinkle-org/syntra-go=$root"
cat > consumer_test.go <<'EOF'
package consumer_test

import (
	"testing"

	"github.com/tinkle-org/syntra-go"
	"github.com/tinkle-org/syntra-go/securechannel"
	"github.com/tinkle-org/syntra-go/transport/tcp"
)

func TestSDK(t *testing.T) {
	if tcp.Binding != "syntra.1.0" {
		t.Fatal("unexpected TCP binding")
	}
	if err := securechannel.NewClock().Check(); err != nil {
		t.Fatal(err)
	}
	client, err := syntra.OpenClient(syntra.ClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
}
EOF
"$go_bin" mod tidy
"$go_bin" mod vendor
# A named dependency-cache path that does not exist makes cache fallback visible.
GOPROXY=off GOSUMDB=off GOMODCACHE="$work/offline" "$go_bin" test -mod=vendor -count=1 -v .
