//go:build nymv2 && cgo

package nymauth

/*
#cgo CFLAGS: -I${SRCDIR}/../siros-zkp-go-ffi/include
#cgo LDFLAGS: -L${SRCDIR}/../lib -lsiros_zkp_go_ffi -lm
#cgo linux LDFLAGS: -ldl -lpthread -Wl,-z,noexecstack
#cgo darwin LDFLAGS: -framework Security -framework CoreFoundation
#include "siros_zkp_go_ffi.h"
#if defined(__linux__) && defined(__aarch64__)
#include <sys/auxv.h>
#include <asm/hwcap.h>
#endif

static int siros_cpu_supported(void) {
#if defined(__linux__) && defined(__aarch64__)
    const unsigned long required = HWCAP_AES | HWCAP_PMULL | HWCAP_SHA2;
    return (getauxval(AT_HWCAP) & required) == required;
#else
    return 1;
#endif
}
*/
import "C"

import (
	"encoding/json"
	"errors"
	"unsafe"
)

// Available reports whether this build has a working Rust binding.
func Available() bool { return C.siros_cpu_supported() != 0 }

func data(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(b))) }

func native(req, token, approved, archive []byte, output any) error {
	// Caller-owned slices remain valid for one synchronous call. Rust retains no pointers.
	buffer := make([]byte, 128<<10)
	n := int(C.siros_nym_v2(data(req), C.size_t(len(req)), data(token), C.size_t(len(token)),
		data(approved), C.size_t(len(approved)), data(archive), C.size_t(len(archive)),
		data(buffer), C.size_t(len(buffer))))
	switch n {
	case C.SIROS_NYM_V2_REJECTED:
		return ErrRejected
	case C.SIROS_NYM_V2_SESSION:
		return ErrSession
	case C.SIROS_NYM_V2_CIRCUIT:
		return ErrCircuit
	}
	if n <= 0 || n > len(buffer) || json.Unmarshal(buffer[:n], output) != nil {
		return errors.New("nymv2: native verifier fault")
	}
	return nil
}
