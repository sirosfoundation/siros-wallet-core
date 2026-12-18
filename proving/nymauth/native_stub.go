//go:build !nymv2 || !cgo

package nymauth

// Available reports whether this build has a working Rust binding.
func Available() bool                                               { return false }
func native(req, token, approved, archive []byte, output any) error { return ErrUnavailable }
