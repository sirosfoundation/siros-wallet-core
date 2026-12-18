# Go verifier bundle

The [Go proof verifier workflow](../../.github/workflows/zkp-go.yml) publishes
`siros-zkp-go-linux-amd64` and `siros-zkp-go-linux-arm64` as separate build artifacts.
Each contains the tested `target/go-cabi` directory for that architecture. Linux arm64
requires AES, PMULL and SHA2. The Go binding checks these before opening a verifier.

To package for the local host, [stage the runtime](../v2/README.md)
and run `bash proving/siros-zkp-go-ffi/package.sh` from the repository root.
Use Go 1.24 or newer, cgo, a C linker and GNU binutils on Linux. The consumer needs no Rust toolchain.
Keep the module, header, static library and circuit files from one revision.

Add the module directory to the application's Go workspace and build with
`-tags 'nymv2 nymv2bundle'`. For external archives use `-tags nymv2` and pass
`nymauth.Directory(dir)` or a custom loader to `Open`.

```go
import "github.com/sirosfoundation/siros-wallet-core/proving/nymauth"

// At startup, open one verifier per allowed system.
backend, err := nymauth.Open(ctx, nymauth.ItemAge, nil)
if err != nil { return err }

// After matching the response to the original offer and credential query.
result, err := backend.Verify(ctx, nymauth.Request{
    Query: queryJSON, Transcript: transcriptCBOR, VerifierID: clientID,
    Now: time.Now(), Skew: time.Minute, MaxAge: 5 * time.Minute,
    Trust: authorizeDocumentSigner,
}, presentationCBOR)
```

Derive the transcript from the authenticated wallet session. Authorize the exact
DER certificate for the requested document type in the trust callback. Use only
the returned result on success. Age-only proofs publish no pseudonym.
The v2 circuits are experimental and require independent validation.
