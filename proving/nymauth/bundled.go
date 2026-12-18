//go:build nymv2bundle

package nymauth

import (
	"context"

	"github.com/sirosfoundation/siros-wallet-core/proving/artifacts/longfellow-v2"
)

var bundled Loader = func(_ context.Context, c Circuit) ([]byte, error) {
	return archives.ReadFile(c.File)
}
