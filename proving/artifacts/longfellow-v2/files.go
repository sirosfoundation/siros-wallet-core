//go:build nymv2bundle

// Package archives reads the same pinned LFC3 archives shipped for the browser.
package archives

import "embed"

//go:embed *.lfa2.zst
var files embed.FS

// ReadFile returns a copy of a compressed circuit.
func ReadFile(name string) ([]byte, error) { return files.ReadFile(name) }
