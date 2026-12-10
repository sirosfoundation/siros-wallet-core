//! The DPoP proof verifier — the transport's per-request proof
//! (wmp-core §4.4.8), implemented for real (#274): the `x5c` leaf
//! certificate parsed for its public key and SAN URI, the signature
//! verified over the actual compact-JWS signing input under an
//! algorithm from the registry (wmp-core §5.4a), the request binding
//! (`htm`/`htu`, RFC 9449 §4.3 steps 8–9), the `iat` window (wmp-core
//! §8.5.1's 30-second default), a bounded `jti` replay cache, and the
//! RFC 9449 access-token form with its `ath` claim (#297, RFC 9449
//! §4.3 step 12).
//!
//! **What is real:** the ES256 and ES384 verifications — the registry's
//! JOSE-registered ECDSA identifiers (wmp-core §5.4a) over the P-256
//! and P-384 curves, the verification paths jose-rs carries. The leaf
//! certificate's own validity window (RFC 5280 §6.1.3 g) and its SAN
//! URIs (RFC 5280 §4.2.1.6) are read from the DER.
//!
//! **What fails closed, as unimplemented:** every other registry
//! identifier (§5.4a's families — ES256K, Ed25519/Ed448, RSA, ML-DSA)
//! is refused, never faked (§5.4a: "it MUST refuse what it does not
//! support"); so is the `kid`-only form (resolving a DID Document is a
//! resolver port this build does not carry) and the full PKI path
//! validation to a trust anchor — the anchor's scope is the open
//! spec question Q8b, and until it is answered the proof establishes
//! *possession of the leaf's key*, which is what DPoP is (RFC 9449
//! §4: "a valid DPoP proof demonstrates to the server that the client
//! holds the private key"), not the chain's trust.
//!
//! **The refusal rule** (wmp-core §4.4.8): a proof that fails any of
//! its own checks is the credential's failure — the route answers
//! `401`. A proof that VERIFIES, naming a session that does not exist
//! or is owned by another principal, is a session refusal, never a
//! credential refusal: the caller keeps #88's indistinguishability
//! (`-31000` for a POST, `404` for a GET). This module only judges the
//! proof; the session question belongs to the dispatch.

use rustc_hash::FxHashMap;

use wmp_core::principal::{Principal, PrincipalMode};
use wmp_core::proof::{ProofError, ProofPayload};

use crate::token::ValidatedToken;

/// The proof algorithms this build verifies: the algorithm registry's
/// JOSE-registered ECDSA identifiers (wmp-core §5.4a) whose curves the
/// jose-rs verification paths carry — `ES256` (P-256) and `ES384`
/// (P-384). Everything else — including the registry's other
/// families (ES256K, Ed25519/Ed448, RSA, ML-DSA) and any identifier
/// outside the registry — fails its own verification: §5.4a's
/// fail-closed rule ("an implementation supports the subset it
/// implements: it MUST refuse what it does not support"), which is
/// RFC 9449 §4.3 step 5's "supported by the application" with the
/// registry as the vocabulary.
pub const SUPPORTED_PROOF_ALGS: [&str; 2] = ["ES256", "ES384"];

/// The clock-skew tolerance the proof's `iat` is checked against
/// (wmp-core §8.5.1: "Default clock skew tolerance: 30 seconds" — the
/// same default that governs the self-asserted `timestamp`; RFC 9449
/// §4.3 step 11 requires "an acceptable window" and §11.1 bounds the
/// replay exposure by it).
pub const CLOCK_SKEW_SECS: i64 = 30;

/// How long a `jti` stays remembered — the acceptance window it was
/// verified under, both edges (wmp-core §4.4.8: "the `iat` window
/// bounds the cache").
const JTI_RETENTION_SECS: i64 = 2 * CLOCK_SKEW_SECS;

/// The replay cache's hard bound (RFC 9449 §11.1's defence is the time
/// window; the cache is the sharper single-use check on top): past
/// this many entries the expired are evicted first and, if nothing has
/// expired, the oldest remembered entry gives way — a cache an
/// attacker cannot grow without bound, and a steady honest load cannot
/// outlive: 4096 proofs inside a 60-second window is ~68 DPoP requests
/// per second sustained before eviction starts dropping the *expired*
/// end, which changes nothing.
const REPLAY_CACHE_CAP: usize = 4096;

/// The DPoP verifier: the shared `jti` replay cache plus the
/// stateless checks. One instance lives on the
/// [`EngineServer`](crate::EngineServer); every transport route that
/// accepts a proof goes through it.
pub struct DpopVerifier {
    /// The `jti` values this server has already accepted, with the
    /// unix time each was accepted. Bounded by [`REPLAY_CACHE_CAP`] and
    /// by age: an entry only outlives its proof's acceptance window.
    replay: parking_lot::Mutex<FxHashMap<String, i64>>,
}

impl Default for DpopVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl DpopVerifier {
    /// An empty verifier: no proof has been seen yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            replay: parking_lot::Mutex::new(FxHashMap::default()),
        }
    }

    /// Verifies a WMP per-request proof (wmp-core §4.4.8) — the
    /// `Authorization: DPoP <proof-jws>` form — and answers the
    /// principal it establishes: the leaf certificate's first SAN URI,
    /// stamped with the deployment's ownership `mode` (wmp-core §8.7.1
    /// binds the session to this principal, not to the proof string).
    ///
    /// The checks, in the spec's own order (§4.4.8's verification
    /// procedure, which is RFC 9449 §4.3's):
    ///
    /// 1. the JWS parses, its header names a registry algorithm this
    ///    build implements, and its `typ` is the WMP proof's
    ///    (`wmp-proof+jwt`; RFC 9449 §4.3 step 4 types the proof so a
    ///    proof minted for another JWT purpose cannot be replayed here);
    /// 2. the signature verifies over the compact signing input under
    ///    the certificate's public key — the actual bytes, not a shape
    ///    check (#274's stub accepted any 64-byte signature);
    /// 3. `htm` and `htu` match the request (RFC 9449 §4.3 steps 8–9);
    /// 4. `iat` is inside the clock-skew tolerance and the `jti` has
    ///    not been seen (steps 10–11 — the nonce demand of step 10 is
    ///    not implemented: this server issues no `DPoP-Nonce`, so
    ///    there is no server value a proof could be missing);
    /// 5. `sid` matches the session the request names (wmp-core
    ///    §4.4.8's own binding; the caller has already applied §4.5's
    ///    header/params agreement).
    ///
    /// # Errors
    ///
    /// The proof's own refusal reasons ([`ProofError`] — each maps to
    /// the `401` of wmp-core §4.4.8 / wmp-transport §4.3.1).
    pub fn verify_session_proof(
        &self,
        proof_jws: &str,
        request: &ProofRequest,
        mode: PrincipalMode,
    ) -> Result<Principal, ProofError> {
        let verified = self.verify_proof(proof_jws, "wmp-proof+jwt", request)?;
        // wmp-core §4.4.8: "`sid` … Binds the proof to one session …
        // Omitted for authentication on `session.create` messages,
        // mandatory otherwise" — ProofPayload::session_binding_matches
        // encodes exactly that rule (the sid check the #274 stub
        // dropped with the Wmp-Session-Id header it ignored).
        if !verified
            .payload
            .session_binding_matches(request.session_id, request.is_session_create)
        {
            return Err(ProofError::SessionMismatch);
        }
        // The identity: the leaf certificate's first SAN URI — the
        // ebcore/x509 identifier form the principal owns sessions
        // under (§4.4.8's step 5, "the leaf certificate's SAN … the
        // session's authenticated identity"). The leaf's window was
        // checked in verify_proof; the chain beyond the leaf is the
        // anchor question, deliberately not faked here. A proof that
        // established no subject — the RFC 9449 `jwk` form, which is
        // possession without identity — cannot own a WMP session in
        // this form: §4.4.8's key material is the certificate, and
        // the identity comes with it.
        let Some(subject) = verified.subject else {
            return Err(ProofError::IdentityMismatch);
        };
        Ok(Principal::new(subject, "").in_mode(mode))
    }

    /// Verifies a DPoP proof presented with an access token — RFC
    /// 9449 §7.1's form: `Authorization: DPoP <access_token>` with the
    /// proof in the `DPoP` header (#297). The checks are
    /// [`DpopVerifier::verify_session_proof`]'s (with RFC 9449's own `dpop+jwt`
    /// `typ`), plus §4.3 step 12:
    ///
    /// * the proof's `ath` claim equals the base64url SHA-256 of the
    ///   presented access token's ASCII — binding the proof to this
    ///   token value (RFC 9449 §7: "Binding the token value to the
    ///   proof in this way prevents a proof to be used with multiple
    ///   different access token values");
    /// * the public key the token is bound to (`cnf.jkt`, RFC 9449
    ///   §6.1) matches the proof's key's JWK thumbprint — and a token
    ///   with no `cnf.jkt` is refused outright: the DPoP scheme serves
    ///   DPoP-bound tokens (RFC 9449 §7.2's downgrade protection; the
    ///   WMP text agrees — the `dpop` auth type's token IS "DPoP-bound",
    ///   wmp-core §4.4.2).
    ///
    /// The principal this form establishes is the TOKEN's, not the
    /// proof's (RFC 9449 §4: "a valid DPoP proof JWT is not sufficient
    /// alone to make access control decisions") — the caller builds it
    /// from the validated token; this method only judges the proof.
    ///
    /// `sid` is never required on this form (RFC 9449's payload has no
    /// `sid`; WMP's session binding rides §8.7.1's principal check at
    /// the dispatch instead), but a proof that carries the extension
    /// member must carry the session the request names.
    ///
    /// # Errors
    ///
    /// [`ProofError`] — each maps to the `401` of wmp-core §4.4.8.
    pub fn verify_token_proof(
        &self,
        proof_jws: &str,
        token: &str,
        claims: &ValidatedToken,
        request: &ProofRequest,
    ) -> Result<(), ProofError> {
        let verified = self.verify_proof(proof_jws, "dpop+jwt", request)?;
        // The extension member, honoured when present (wmp-core §4.4.8's
        // `sid` in RFC 9449's "MAY contain other claims" extension
        // slot, §4.2's last paragraph).
        if let Some(sid) = &verified.payload.sid {
            if request.session_id.is_some_and(|named| named != sid) {
                return Err(ProofError::SessionMismatch);
            }
        }
        // RFC 9449 §4.3 step 12, first bullet: `ath` equals the hash of
        // the presented access token.
        let expected_ath = ath_of(token);
        if verified.payload.ath.as_deref() != Some(expected_ath.as_str()) {
            return Err(ProofError::AthMismatch);
        }
        // RFC 9449 §4.3 step 12, second bullet, with the refusal of
        // §7.2's downgrade first: no `cnf.jkt` is a token the AS did
        // not DPoP-bind.
        let Some(bound) = claims.cnf_jkt.as_deref() else {
            return Err(ProofError::TokenKeyMismatch);
        };
        let thumbprint =
            jose_rs::jwk::thumbprint::thumbprint_sha256(&verified.jwk).map_err(|_| {
                // The key verified the proof but does not thumbprint:
                // not a key this profile can bind a token to.
                ProofError::TokenKeyMismatch
            })?;
        if bound != thumbprint {
            return Err(ProofError::TokenKeyMismatch);
        }
        Ok(())
    }

    /// The shared §4.3 verification: parse, algorithm gate, key
    /// material, signature, `htm`/`htu`, `iat`, `jti`. Answers the
    /// verified proof's payload, its public key, and the subject the
    /// `x5c` leaf's SAN names.
    fn verify_proof(
        &self,
        proof_jws: &str,
        expected_typ: &str,
        request: &ProofRequest,
    ) -> Result<VerifiedProof, ProofError> {
        // RFC 9449 §4.3 step 2: "a single and well-formed JWT" — the
        // compact form's three segments (jose-rs enforces the rest of
        // the shape, including a b64/crit it does not understand).
        if proof_jws.split('.').count() != 3 {
            return Err(ProofError::MalformedJws);
        }
        let header = jose_rs::jws::compact::decode_header(proof_jws)
            .map_err(|_| ProofError::MalformedJws)?;
        // RFC 9449 §4.3 step 4: the `typ` pins the proof to its
        // purpose — the WMP proof carries `wmp-proof+jwt` (wmp-core
        // §4.4.8's header), the standard client's `dpop+jwt`.
        if header.typ.as_deref() != Some(expected_typ) {
            return Err(ProofError::MalformedJws);
        }
        // The registry gate (wmp-core §5.4a; RFC 9449 §4.3 step 5):
        // only the identifiers this build implements verify. An
        // unlisted or unimplemented identifier fails here — never
        // falls back, never guesses.
        if !SUPPORTED_PROOF_ALGS.contains(&header.alg.as_str()) {
            return Err(ProofError::UnsupportedAlgorithm);
        }
        // The key material: the x5c leaf (RFC 7515 §4.1.6, standard
        // base64 DER, leaf first — wmp-core §4.4.8's form) or the RFC
        // 9449 `jwk` header member (§4.2). A `kid` alone names a key
        // this build has no resolver for — refused, never faked.
        let (jwk, subject) = match (header.x5c.as_ref(), header.jwk.as_ref()) {
            (Some(_), _) => {
                let leaf = jose_rs::jws::x5::leaf_cert_der_from_x5c(&header)
                    .map_err(|_| ProofError::UntrustedChain)?;
                let jwk = jose_rs::jwk::cert::public_jwk_from_certificate_der(&leaf)
                    .map_err(|_| ProofError::UntrustedChain)?;
                let subject = leaf_san_uri(&leaf, request.now).ok_or(ProofError::UntrustedChain)?;
                (jwk, Some(subject))
            }
            (None, Some(jwk_value)) => {
                // RFC 9449 §4.3 step 7: the jwk member MUST NOT carry
                // private material — a "public" key that brings its
                // private half along is refused whole.
                let jwk = jose_rs::jwk::Jwk::from_json(&jwk_value.to_string())
                    .map_err(|_| ProofError::MalformedJws)?;
                if jwk.d.is_some()
                    || jwk.p.is_some()
                    || jwk.q.is_some()
                    || jwk.dp.is_some()
                    || jwk.dq.is_some()
                    || jwk.qi.is_some()
                    || jwk.k.is_some()
                    || jwk.priv_.is_some()
                {
                    return Err(ProofError::IdentityMismatch);
                }
                (jwk, None)
            }
            (None, None) => return Err(ProofError::UntrustedChain),
        };
        // RFC 9449 §4.3 step 6, for real: the signature over the
        // compact signing input `ASCII(header_b64) || '.' ||
        // payload_b64`, under the header's algorithm, against the key
        // the header names. jose-rs binds the algorithm to the key's
        // own curve (an `ES384` proof against a P-256 key does not
        // verify), and answers the authenticated payload bytes.
        let payload_bytes = jose_rs::jws::compact::verify_with_jwk(&jwk, proof_jws)
            .map_err(|_| ProofError::InvalidSignature)?;
        // RFC 9449 §4.3 step 3: all required claims present (the
        // payload type refuses a proof without htm/htu/iat/jti).
        let payload: ProofPayload =
            serde_json::from_slice(&payload_bytes).map_err(|_| ProofError::MalformedJws)?;
        // RFC 9449 §4.3 steps 8–9: the proof names this request. The
        // method is exact; the URI is compared after RFC 3986 §6.2.2/
        // §6.2.3 normalization and ignoring query and fragment parts.
        if payload.htm != request.method {
            return Err(ProofError::RequestMismatch);
        }
        if !request
            .uri_forms
            .iter()
            .any(|form| htu_matches(&payload.htu, form))
        {
            return Err(ProofError::RequestMismatch);
        }
        // wmp-core §8.5.1's tolerance and RFC 9449 §4.3 step 11: the
        // proof is fresh.
        if (request.now - payload.iat).abs() > CLOCK_SKEW_SECS {
            return Err(ProofError::TimestampInvalid);
        }
        // RFC 9449 §4.3's `jti` (§4.2: unique within the validity
        // window) — the replay cache remembers what has been spent.
        if !self.remember_jti(&payload.jti, request.now) {
            return Err(ProofError::Replay);
        }
        Ok(VerifiedProof {
            payload,
            jwk,
            subject,
        })
    }

    /// Records `jti` as spent at `now`, answering whether it was
    /// fresh. A `jti` seen inside the acceptance window is a replay
    /// (RFC 9449 §11.1); the cache is bounded by age and count, so a
    /// client cannot grow it without limit.
    fn remember_jti(&self, jti: &str, now: i64) -> bool {
        let mut replay = self.replay.lock();
        if replay.contains_key(jti) {
            return false;
        }
        if replay.len() >= REPLAY_CACHE_CAP {
            // Evict the expired first (wmp-core §4.4.8: "the `iat`
            // window bounds the cache"); if nothing expired, the
            // oldest remembered entry gives way — the window, not the
            // cache, is the replay defence.
            replay.retain(|_, seen| now - *seen <= JTI_RETENTION_SECS);
            if replay.len() >= REPLAY_CACHE_CAP {
                if let Some(oldest) = replay
                    .iter()
                    .min_by_key(|(_, seen)| **seen)
                    .map(|(key, _)| key.clone())
                {
                    replay.remove(&oldest);
                }
            }
        }
        replay.insert(jti.to_owned(), now);
        true
    }
}

/// A proof that passed every check of [`DpopVerifier::verify_proof`]:
/// its payload, the public key that verified it, and the subject the
/// `x5c` leaf's SAN names (the `jwk` form establishes no subject —
/// RFC 9449's proof is possession, and the access token beside it
/// carries the identity).
struct VerifiedProof {
    payload: ProofPayload,
    jwk: jose_rs::jwk::Jwk,
    subject: Option<String>,
}

/// What a route knows about the HTTP request the proof claims to bind
/// to — the `htm`/`htu` of RFC 9449 §4.3 steps 8–9 and the `sid` of
/// wmp-core §4.4.8.
pub struct ProofRequest<'a> {
    /// The request's HTTP method (`htm`).
    pub method: &'a str,
    /// The URI forms the proof's `htu` may name: the observed request
    /// URI, and — when the deployment sits behind a TLS-terminating
    /// proxy that also rewrites the path — the external form the
    /// configuration advertises (`public_url` + the route path). A
    /// proof names the URI as the CLIENT addressed it (RFC 9449 §4.3
    /// step 9); the engine reconstructs that form from the Host header
    /// it sees, or from its own advertised public URL when the proxy
    /// rewrote the path between the two.
    pub uri_forms: Vec<String>,
    /// The session the request names (the `Wmp-Session-Id` header and
    /// the `params.wmp.session_id`, already agreed per wmp-transport
    /// §4.5, or the events GET's `session_id` query parameter).
    pub session_id: Option<&'a str>,
    /// Whether this is a `wmp.session.create` — the one request whose
    /// WMP proof may omit `sid` (wmp-core §4.4.8, PR #46).
    pub is_session_create: bool,
    /// The server's now, unix seconds (the `iat` window's other edge).
    pub now: i64,
}

/// Whether the proof's `htu` names the request URI `form`, per RFC
/// 9449 §4.3 step 9: "matches the HTTP URI value for the HTTP request
/// in which the JWT was received, ignoring any query and fragment
/// parts", with the syntax- and scheme-based normalizations of RFC
/// 3986 §6.2.2 and §6.2.3 the RFC asks for.
///
/// The `http`/`https` scheme difference is tolerated deliberately:
/// the engine's own listener is plain HTTP behind the deployment's
/// TLS-terminating proxy (wmp-transport §2.1 puts TLS at the proxy;
/// the engine cannot observe which side of it the client addressed),
/// and §6.2.3's scheme-based normalization already treats scheme and
/// host as case-insensitive. Everything the engine CAN observe —
/// authority and path — must match exactly, so a proof minted for
/// another host or another route never passes here.
fn htu_matches(htu: &str, form: &str) -> bool {
    let Some(parsed_htu) = normalized_uri(htu) else {
        return false;
    };
    let Some(parsed_form) = normalized_uri(form) else {
        return false;
    };
    parsed_htu == parsed_form
}

/// An absolute URI reduced to the parts the `htu` comparison uses:
/// the lowercase scheme (tolerated across the TLS boundary: both
/// `http` and `https` normalize to the same marker), the authority
/// with its host lowercased and its default port elided (RFC 3986
/// §6.2.2/§6.2.3), and the exact path. Query and fragment are
/// dropped (RFC 9449 §4.3 step 9); a relative URI answers `None`.
fn normalized_uri(uri: &str) -> Option<(String, String)> {
    // Strip the query and fragment before anything else (RFC 9449
    // §4.3 step 9: "ignoring any query and fragment parts").
    let base = uri.split(['?', '#']).next().unwrap_or_default();
    let (scheme, rest) = base.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority, path) = rest.split_once('/')?;
    let authority = normalize_authority(authority, &scheme)?;
    // The path keeps its leading '/', exact (RFC 3986 §6.2.3's dot
    // segments are the client's bug, not a form this comparison owes
    // it).
    Some((authority, format!("/{path}")))
}

/// The authority with its host lowercased and its default port elided
/// (RFC 3986 §6.2.3: "the "http" scheme's default port 80 … MUST be
/// equal to ... with an empty port"). `None` for an empty authority.
fn normalize_authority(authority: &str, scheme: &str) -> Option<String> {
    let authority = authority.to_ascii_lowercase();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    let authority = authority.strip_suffix(default_port).unwrap_or(&authority);
    if authority.is_empty() {
        return None;
    }
    Some(authority.to_owned())
}

/// The `ath` claim's expected value (RFC 9449 §4.2: "the result of a
/// base64url encoding … the SHA-256 hash of the ASCII encoding of the
/// associated access token's value"). Public for the client side: a
/// wallet minting the access-token form computes the same value.
#[must_use]
pub fn ath_of(token: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(token.as_bytes());
    jose_rs::base64url::encode(&digest)
}

/// The leaf certificate's first SAN URI (RFC 5280 §4.2.1.6), the
/// identity the WMP proof's principal is (wmp-core §4.4.8 step 5: the
/// leaf's SAN matches the session's authenticated identity; the
/// ebcore/x509 identifier forms live there). `None` when the DER does
/// not parse, the certificate's own validity window does not cover
/// `now` (RFC 5280 §6.1.3 g — the leaf must be live at the moment of
/// the check), or the certificate names no URI.
fn leaf_san_uri(leaf_der: &[u8], now: i64) -> Option<String> {
    use x509_cert::der::Decode;
    let certificate = x509_cert::Certificate::from_der(leaf_der).ok()?;
    // RFC 5280 §6.1.3 g: the certificate validity period encloses the
    // moment of the check.
    let not_before = certificate
        .tbs_certificate
        .validity
        .not_before
        .to_system_time();
    let not_after = certificate
        .tbs_certificate
        .validity
        .not_after
        .to_system_time();
    let now_time = std::time::SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(u64::try_from(now).ok()?))?;
    if now_time < not_before || now_time > not_after {
        return None;
    }
    let san: Option<x509_cert::ext::pkix::SubjectAltName> = certificate
        .tbs_certificate
        .get::<x509_cert::ext::pkix::SubjectAltName>()
        .ok()?
        .map(|(_, san)| san);
    san.and_then(|san| {
        san.0
            .iter()
            .find_map(|name| match name {
                x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(uri) => {
                    Some(uri.to_string())
                }
                _ => None,
            })
            .map(|uri| uri.to_string())
    })
}
