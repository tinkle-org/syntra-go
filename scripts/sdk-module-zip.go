//go:build ignore

// This helper runs in a temporary tooling module, not the SDK module.
package main

import (
	"log"
	"os"

	"golang.org/x/mod/module"
	"golang.org/x/mod/zip"
)

// main builds a Go module ZIP with the same validation as the Go toolchain.
func main() {
	if len(os.Args) != 5 {
		log.Fatal("usage: sdk-module-zip module version source-dir out.zip")
	}
	file, err := os.Create(os.Args[4])
	if err != nil {
		log.Fatal(err)
	}
	if err := zip.CreateFromDir(file, module.Version{Path: os.Args[1], Version: os.Args[2]}, os.Args[3]); err != nil {
		log.Fatal(err)
	}
	if err := file.Close(); err != nil {
		log.Fatal(err)
	}
}
