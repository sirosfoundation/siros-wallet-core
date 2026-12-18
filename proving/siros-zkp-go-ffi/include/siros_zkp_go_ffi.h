#ifndef SIROS_ZKP_GO_FFI_H
#define SIROS_ZKP_GO_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    SIROS_NYM_V2_REJECTED = -1,
    SIROS_NYM_V2_SESSION = -2,
    SIROS_NYM_V2_CIRCUIT = -3,
    SIROS_NYM_V2_FAULT = -4
};

/*
 * request is the verifier's authenticated session JSON (query, metadata,
 * base64 transcript, verifier, now, skew, max_age). Times are in seconds.
 * presentation is one CBOR ZkpPresentation.
 *
 * First pass: leave approved_der and archive empty. The returned system and
 * base64 issuer certificate are unverified inputs to local policy.
 * Second pass: supply the same request and presentation, the full DER leaf
 * independently authorized for this query and time, and the compressed
 * circuit archive. Only this pass returns time, reqSet, age and pseudonyms.
 *
 * Each input is at most 2 MiB. Keep all nonempty inputs readable and
 * immutable and out separately writable for the call. No pointer is retained.
 * Returns a positive JSON byte count (no NUL terminator) or a negative code.
 * On failure out is unchanged.
 */
int32_t siros_nym_v2(
    const uint8_t *request, size_t request_len,
    const uint8_t *presentation, size_t presentation_len,
    const uint8_t *approved_der, size_t approved_der_len,
    const uint8_t *archive, size_t archive_len,
    uint8_t *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif
