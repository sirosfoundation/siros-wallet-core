// Package nymauth verifies experimental Longfellow v2 nym_auth 0.7
// presentations. It uses the same pins and Rust catalogue as the Wasm wallet.
package nymauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	prefix         = "urn:circuits:sha256:"
	Compact        = prefix + "b2cf49f1575fdee4abb06eb03434cd88cb8651f6ad867aaa6a1f815e5b0b9189"
	Item           = prefix + "f6a51c4645deec9a7bb732bd73ea5424557aaf9b6efd34cec5c0f1b61b7801ae"
	CompactAge     = prefix + "ef7ae2c57e7ef77de1ad0d40ce9187ccaf16dc350999bcfc256ed29a3aaf7968"
	ItemAge        = prefix + "17e4c05a89aa516a6979fc51ed55763499dce8ad35b99cb5083d201ca642e570"
	CompactBackend = "longfellow-libzk-v2-compact-experimental"
	ItemBackend    = "longfellow-libzk-v2-experimental"
)

// Circuit identifies the complete compressed archive containing both LFC3 entries.
type Circuit struct {
	System, Backend, File, SHA256 string
	Size                          int
	AgeOnly                       bool
}

// Lookup resolves a built-in identifier. External files can never add a system.
func Lookup(system string) (Circuit, bool) {
	c := Circuit{System: system}
	switch system {
	case Compact:
		c.Backend, c.File, c.Size = CompactBackend, "nym_auth_mdoc_v2_compact.lfa2.zst", 66796
	case Item:
		c.Backend, c.File, c.Size = ItemBackend, "nym_auth_mdoc_v2_item.lfa2.zst", 79801
	case CompactAge:
		c.Backend, c.File, c.Size, c.AgeOnly = CompactBackend, "nym_auth_mdoc_v2_compact_age.lfa2.zst", 64202, true
	case ItemAge:
		c.Backend, c.File, c.Size, c.AgeOnly = ItemBackend, "nym_auth_mdoc_v2_item_age.lfa2.zst", 74861, true
	default:
		return Circuit{}, false
	}
	c.SHA256 = system[len(prefix):]
	return c, true
}

// Loader is called with a local descriptor only. It never sees a presentation.
type Loader func(context.Context, Circuit) ([]byte, error)

// Directory reads sidecars with a strict size bound.
func Directory(path string) Loader {
	return func(_ context.Context, c Circuit) ([]byte, error) {
		file, err := os.Open(filepath.Join(path, c.File))
		if err != nil {
			return nil, err
		}
		defer file.Close()
		return io.ReadAll(io.LimitReader(file, int64(c.Size)+1))
	}
}

var (
	ErrUnavailable = errors.New("nymv2: requires CGO_ENABLED=1, -tags nymv2 and a supported CPU")
	ErrCircuit     = errors.New("nymv2: circuit unavailable or pin mismatch")
)

// Verifier checks one pinned system. It can be shared by concurrent requests.
type Verifier struct {
	circuit Circuit
	archive []byte
}

// Open loads a pinned system once, before advertising it. A nil loader selects
// the optional nymv2bundle build. Use Directory or a host loader for sidecars.
func Open(ctx context.Context, system string, load Loader) (*Verifier, error) {
	if !Available() {
		return nil, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, ok := Lookup(system)
	if !ok {
		return nil, ErrCircuit
	}
	if load == nil {
		load = bundled
	}
	if load == nil {
		return nil, fmt.Errorf("%w: pass a loader or build with nymv2bundle", ErrCircuit)
	}
	data, err := load(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCircuit, err)
	}
	if len(data) != c.Size {
		return nil, ErrCircuit
	}
	archive := append([]byte(nil), data...)
	sum := sha256.Sum256(archive)
	if hex.EncodeToString(sum[:]) != c.SHA256 {
		return nil, ErrCircuit
	}
	return &Verifier{circuit: c, archive: archive}, nil
}
