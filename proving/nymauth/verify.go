package nymauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
)

var (
	ErrRejected = errors.New("nymv2: presentation refused")
	ErrSession  = errors.New("nymv2: invalid verifier session")
)

// Request is built from the verifier's own offer and authenticated handover.
// Trust must authorize the exact signer certificate for the requested document.
// The callback's error remains available through errors.Is.
type Request struct {
	Query        json.RawMessage
	Transcript   []byte
	VerifierID   string
	Now          time.Time
	Skew, MaxAge time.Duration
	Trust        func(context.Context, []byte) error
}

// Result is returned only after both issuer authorization and proof verification.
// Age-only proofs have no pseudonym. Satisfied names verified assertions.
type Result struct {
	System     string
	ProofTime  time.Time
	Pseudonyms map[string][]byte
	Satisfied  []string
	// ReqSet identifies the approved alternative, including index zero.
	ReqSet *int
}

// Verify checks one CBOR presentation against the verifier's original query,
// session and pinned system. Only a successful second pass releases claims.
func (v *Verifier) Verify(ctx context.Context, r Request, presentation []byte) (Result, error) {
	if v == nil || len(v.archive) == 0 {
		return Result{}, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if len(presentation) == 0 || len(presentation) > 2<<20 {
		return Result{}, ErrRejected
	}
	if r.Trust == nil || r.Now.IsZero() || len(r.Transcript) == 0 || r.VerifierID == "" ||
		!validDuration(r.Skew) || !validDuration(r.MaxAge) || r.MaxAge == 0 {
		return Result{}, ErrSession
	}
	c := v.circuit
	metadata := map[string]any{"vp_formats_supported": map[string]any{"zkp_req": map[string][]string{
		"system_id_values": {c.System}, "proof_backend_values": {c.Backend},
	}}}
	req, err := json.Marshal(map[string]any{
		"query": r.Query, "metadata": metadata, "transcript": r.Transcript, "verifier": r.VerifierID,
		"now": r.Now.Unix(), "skew": r.Skew / time.Second, "max_age": r.MaxAge / time.Second,
	})
	if err != nil || len(req) > 2<<20 {
		return Result{}, ErrSession
	}
	var claim struct {
		System string
		Issuer []byte
	}
	if err := native(req, presentation, nil, nil, &claim); err != nil {
		return Result{}, err
	}
	if claim.System != c.System || len(claim.Issuer) == 0 {
		return Result{}, ErrRejected
	}
	if err := r.Trust(ctx, bytes.Clone(claim.Issuer)); err != nil {
		return Result{}, fmt.Errorf("nymv2: authorize signer: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	var verified struct {
		System     string
		Time       int64
		Age        bool
		ReqSet     *int
		Pseudonyms map[string][]byte
	}
	if err := native(req, presentation, claim.Issuer, v.archive, &verified); err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if verified.System != c.System {
		return Result{}, ErrRejected
	}
	result := Result{System: verified.System, ProofTime: time.Unix(verified.Time, 0).UTC(), Pseudonyms: verified.Pseudonyms, ReqSet: verified.ReqSet}
	if verified.Age {
		result.Satisfied = []string{"age_check"}
	}
	return result, nil
}

func validDuration(d time.Duration) bool {
	return d >= 0 && d%time.Second == 0 && d/time.Second <= math.MaxUint32
}
