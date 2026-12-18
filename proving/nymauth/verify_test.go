//go:build nymv2 && cgo

package nymauth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Check runtime linkage, both packaging modes and rejection before trust.
func TestPinnedSystems(t *testing.T) {
	ctx := t.Context()
	for _, id := range []string{Compact, Item, CompactAge, ItemAge} {
		file := Directory("../artifacts/longfellow-v2")
		load := bundled
		if load == nil {
			load = file
		}
		v, err := Open(ctx, id, load)
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Verify(ctx, Request{
			Query: []byte("{}"), Transcript: []byte{0}, VerifierID: "x509_san_dns:example.org",
			Now: time.Now(), MaxAge: time.Minute,
			Trust: func(context.Context, []byte) error {
				t.Fatal("invalid transcript reached trust")
				return nil
			},
		}, []byte{0})
		if !errors.Is(err, ErrSession) {
			t.Fatalf("invalid session for %s: %v", id, err)
		}
		_, err = Open(ctx, id, func(ctx context.Context, c Circuit) ([]byte, error) {
			data, err := file(ctx, c)
			if err == nil {
				data[0] ^= 1
			}
			return data, err
		})
		if !errors.Is(err, ErrCircuit) {
			t.Fatalf("changed archive accepted for %s: %v", id, err)
		}
	}
}
