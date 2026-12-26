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
//! resolver port this build does not carry). Certificate-backed identity
//! requires a configured trust anchor and real RFC 5280 path validation;
//! proof-of-possession without a validated certificate never establishes
//! session ownership.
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
/// this many entries the expired are evicted first. If every entry is
/// still live, insertion fails closed with [`ProofError::CacheUnavailable`]
/// (answered 503): evicting a live `jti` would make its proof replayable,
/// which RFC 9449 §11.1 forbids.
const REPLAY_CACHE_CAP: usize = 4096;

/// The `x5c` chain-length bound a receiver must at least accept
/// (wmp-core §4.4.8, chain length): chains of up to
/// [`DEFAULT_MAX_CHAIN_LEN`] certificates, leaf first — the receiver MAY
/// accept more by raising [`DpopVerifier::max_chain_len`].
pub const DEFAULT_MAX_CHAIN_LEN: usize = 4;

/// The DPoP verifier: the shared `jti` replay cache plus the
/// stateless checks. One instance lives on the
/// [`EngineServer`](crate::EngineServer); every transport route that
/// accepts a proof goes through it.
pub struct DpopVerifier {
    /// The `jti` replay cache — mandatory (wmp-core §4.4.8: a receiver
    /// MUST reject a `jti` it has already accepted): the verifier holds
    /// it behind the [`JtiCache`](wmp_core::proof::JtiCache) seam, so a
    /// multi-replica deployment shares one store and a replay to
    /// another instance is detected. The in-process
    /// [`MemoryJtiCache`] is the single-replica default; a cache whose
    /// consultation fails refuses the request
    /// ([`ProofError::CacheUnavailable`], answered `503`), never a
    /// proof accepted unchecked.
    cache: std::sync::Arc<dyn wmp_core::proof::JtiCache>,
    /// The trust anchors of `x5c` chains (wmp-core §8.2.2): when set,
    /// the anchor that vouches for a chain is the one whose root
    /// terminates it, each link's signature verified, and the leaf's
    /// identifiers must be inside that anchor's entries — an anchor
    /// with no entries vouches for nothing. Empty (the default) disables
    /// certificate-backed DPoP identity; it never falls back to accepting
    /// a self-signed certificate as its own identity authority.
    anchors: Vec<wmp_core::anchor::Anchor>,
    /// The `x5c` chain-length bound (wmp-core §4.4.8: the receiver MUST
    /// bound it). Zero means [`DEFAULT_MAX_CHAIN_LEN`]; a deployment
    /// MAY accept more by raising it.
    pub max_chain_len: usize,
}

impl Default for DpopVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl DpopVerifier {
    /// A verifier over the in-process replay cache: the single-replica
    /// form. A multi-replica deployment shares one cache through
    /// [`DpopVerifier::with_cache`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            cache: std::sync::Arc::new(MemoryJtiCache::default()),
            anchors: Vec::new(),
            max_chain_len: 0,
        }
    }

    /// The verifier over the deployment's shared `jti` cache
    /// (wmp-core §4.4.8): the store every replica of this session's
    /// server consults, so a replay to another instance is detected.
    #[must_use]
    pub fn with_cache(cache: std::sync::Arc<dyn wmp_core::proof::JtiCache>) -> Self {
        Self {
            cache,
            anchors: Vec::new(),
            max_chain_len: 0,
        }
    }

    /// Sets the trust anchors of `x5c` chains (wmp-core §8.2.2): each
    /// anchor roots chains and lists the identifiers it may vouch for
    /// — a literal prefix or, for the DNS-based scheme, a domain entry
    /// on a label boundary — and an anchor whose list is empty vouches
    /// for nothing. The leaf's identifiers must be inside the vouching
    /// anchor's entries. With no anchors, every `x5c` identity refuses.
    #[must_use]
    pub fn with_anchors(mut self, anchors: Vec<wmp_core::anchor::Anchor>) -> Self {
        self.anchors = anchors;
        self
    }

    /// Raises the `x5c` chain-length bound (wmp-core §4.4.8: the
    /// receiver MAY accept more than the default it must).
    #[must_use]
    pub fn with_max_chain_len(mut self, max_chain_len: usize) -> Self {
        self.max_chain_len = max_chain_len;
        self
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
        // session's authenticated identity"). The leaf's window and its
        // RFC 5280 path to a scoped trust anchor were checked in
        // verify_proof. A proof that established no subject — the RFC
        // 9449 `jwk` form, which is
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
            (Some(chain_entries), _) => {
                // wmp-core §4.4.8, chain length: the receiver bounds the
                // chain — up to the bound it must accept (4 by default),
                // MAY accept more by raising it, and a longer chain is
                // refused as any failed check.
                let bound = if self.max_chain_len == 0 {
                    DEFAULT_MAX_CHAIN_LEN
                } else {
                    self.max_chain_len
                };
                if chain_entries.len() > bound {
                    return Err(ProofError::UntrustedChain);
                }
                let chain = x5c_chain_der(&header).ok_or(ProofError::UntrustedChain)?;
                // §8.2.2: a certificate authenticates an identity only
                // through a configured trust anchor. Empty anchors disable
                // this authentication mode; proof-of-possession alone is
                // not an ownership identity.
                if self.anchors.is_empty() {
                    return Err(ProofError::UntrustedChain);
                }
                self.vouching_anchor(&chain, request.now)?;
                let leaf = chain.first().ok_or(ProofError::UntrustedChain)?.clone();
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
        let timestamp_delta = (i128::from(request.now) - i128::from(payload.iat)).abs();
        if timestamp_delta > i128::from(CLOCK_SKEW_SECS) {
            return Err(ProofError::TimestampInvalid);
        }
        // RFC 9449 §4.3's `jti` (§4.2: unique within the validity
        // window) — the replay cache remembers what has been spent.
        // The cache is mandatory (wmp-core §4.4.8): the verifier holds
        // one behind the shared seam, and a consultation that fails
        // refuses the request (503), never a proof accepted unchecked.
        // Last, so that only an otherwise valid proof consumes its jti.
        let expires_at = payload
            .iat
            .checked_add(JTI_RETENTION_SECS)
            .ok_or(ProofError::TimestampInvalid)?;
        match self.cache.seen(&payload.jti, expires_at) {
            Ok(false) => {}
            Ok(true) => return Err(ProofError::Replay),
            Err(_) => return Err(ProofError::CacheUnavailable),
        }
        Ok(VerifiedProof {
            payload,
            jwk,
            subject,
        })
    }
}

/// The in-process `jti` replay cache (wmp-core §4.4.8): the
/// single-replica form, bounded by age — an entry only outlives its
/// proof's acceptance window — and by count, so a client cannot grow
/// it without limit. A multi-replica deployment supplies its shared
/// store through the same
/// [`JtiCache`](wmp_core::proof::JtiCache) seam.
pub struct MemoryJtiCache {
    /// The `jti` values already accepted, with the unix time each was
    /// accepted.
    seen: parking_lot::Mutex<FxHashMap<String, i64>>,
}

impl Default for MemoryJtiCache {
    fn default() -> Self {
        Self {
            seen: parking_lot::Mutex::new(FxHashMap::default()),
        }
    }
}

impl wmp_core::proof::JtiCache for MemoryJtiCache {
    /// Records `jti` until `expires_at`, answering whether it was
    /// already recorded and has not expired. A `jti` seen inside the
    /// acceptance window is a replay (RFC 9449 §11.1); the cache is
    /// bounded by age and count.
    fn seen(&self, jti: &str, expires_at: i64) -> Result<bool, ProofError> {
        // The retention clock the eviction runs on: the acceptance
        // window's both edges (wmp-core §4.4.8: "the `iat` window
        // bounds the cache"), counted back from the expiry the caller
        // passed.
        let now = expires_at
            .checked_sub(JTI_RETENTION_SECS)
            .ok_or(ProofError::TimestampInvalid)?;
        let mut seen = self.seen.lock();
        // Expiry uses i128 so a crafted timestamp can never wrap the
        // acceptance-window subtraction (RFC 9449 §4.3 step 11).
        seen.retain(|_, accepted| {
            (i128::from(now) - i128::from(*accepted)).abs() <= i128::from(JTI_RETENTION_SECS)
        });
        if seen.contains_key(jti) {
            return Ok(true);
        }
        if seen.len() >= REPLAY_CACHE_CAP {
            // Every retained entry is live. Refuse this request rather than
            // evicting one and making its already-accepted proof replayable.
            return Err(ProofError::CacheUnavailable);
        }
        seen.insert(jti.to_owned(), now);
        Ok(false)
    }
}

/// Decodes the full `x5c` chain (RFC 7515 §4.1.6: standard-alphabet base64
/// DER, leaf first) — the verifier's chain for the §8.2.2 anchor rule.
fn x5c_chain_der(header: &jose_rs::header::JoseHeader) -> Option<Vec<Vec<u8>>> {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine as _;
    let chain = header.x5c.as_ref()?;
    chain
        .iter()
        .map(|entry| BASE64.decode(entry.as_bytes()).ok())
        .collect()
}

impl DpopVerifier {
    /// The §8.2.2 anchor rule over an RFC 5280 §6.1 validated path. webpki
    /// verifies signatures, issuer/subject chaining, validity windows,
    /// CA/basicConstraints, path length, name constraints and critical
    /// extensions. The additional key-usage checks enforce digitalSignature
    /// on the proof leaf and keyCertSign on every issuer (RFC 5280 §4.2.1.3).
    /// The pinned terminal root must cover every leaf identifier (WMP Core
    /// §8.2.2). The validated path must use the exact links supplied, in
    /// leaf-first order (RFC 7515 §4.1.6), under WMP Core §5.4a's pairings.
    fn vouching_anchor(&self, chain: &[Vec<u8>], now: i64) -> Result<(), ProofError> {
        use rustls_pki_types::{CertificateDer, UnixTime};
        use x509_cert::der::Decode;

        let parsed: Vec<x509_cert::Certificate> = chain
            .iter()
            .map(|der| {
                x509_cert::Certificate::from_der(der).map_err(|_| ProofError::UntrustedChain)
            })
            .collect::<Result<_, _>>()?;
        if !key_usage_permits_path(&parsed) {
            return Err(ProofError::UntrustedChain);
        }
        for pair in parsed.windows(2) {
            let [cert, issuer] = pair.first_chunk::<2>().ok_or(ProofError::UntrustedChain)?;
            check_link_algorithm(cert, issuer)?;
        }
        let terminal = chain.last().ok_or(ProofError::UntrustedChain)?;
        let leaf = parsed.first().ok_or(ProofError::UntrustedChain)?;
        let identifiers = identifiers_of(leaf).ok_or(ProofError::UntrustedChain)?;
        if !self.anchors.iter().any(|anchor| {
            anchor.roots.contains(terminal)
                && !anchor.identifiers.0.is_empty()
                && identifiers
                    .iter()
                    .all(|identifier| anchor.identifiers.vouches_for(identifier))
        }) {
            return Err(ProofError::UntrustedChain);
        }

        // webpki treats the pinned root as trust input. Check its window
        // separately so every supplied certificate must be live.
        let root = parsed.last().ok_or(ProofError::UntrustedChain)?;
        if window_encloses(root, now) != Some(true) {
            return Err(ProofError::UntrustedChain);
        }
        let time = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            u64::try_from(now).map_err(|_| ProofError::UntrustedChain)?,
        ));
        let root_der = CertificateDer::from(terminal.as_slice());
        let trust_anchors =
            [webpki::anchor_from_trusted_cert(&root_der)
                .map_err(|_| ProofError::UntrustedChain)?];
        let leaf_der =
            CertificateDer::from(chain.first().ok_or(ProofError::UntrustedChain)?.as_slice());
        let end_entity =
            webpki::EndEntityCert::try_from(&leaf_der).map_err(|_| ProofError::UntrustedChain)?;
        let intermediates: Vec<CertificateDer<'_>> = chain
            .iter()
            .skip(1)
            .take(chain.len().saturating_sub(2))
            .map(|der| CertificateDer::from(der.as_slice()))
            .collect();
        let algorithms = [
            webpki::ring::ECDSA_P256_SHA256,
            webpki::ring::ECDSA_P384_SHA384,
        ];
        let path = end_entity
            .verify_for_usage(
                &algorithms,
                &trust_anchors,
                &intermediates,
                time,
                webpki::KeyUsage::client_auth(),
                None,
                None,
            )
            .map_err(|_| ProofError::UntrustedChain)?;
        if !path
            .intermediate_certificates()
            .map(|cert| cert.der())
            .eq(intermediates.iter().cloned())
        {
            return Err(ProofError::UntrustedChain);
        }
        Ok(())
    }
}

/// RFC 5280 §4.2.1.3 key usage, where the extension is present. webpki's
/// TLS-path checker deliberately leaves end-entity key usage to the
/// application, and its CA basicConstraints check does not replace keyCertSign.
fn key_usage_permits_path(path: &[x509_cert::Certificate]) -> bool {
    path.iter().enumerate().all(|(index, certificate)| {
        let usage = certificate
            .tbs_certificate
            .get::<x509_cert::ext::pkix::KeyUsage>();
        match usage {
            Ok(Some((_, usage))) if index == 0 => usage.digital_signature(),
            Ok(Some((_, usage))) => usage.key_cert_sign(),
            Ok(None) => true,
            Err(_) => false,
        }
    })
}

/// Whether a certificate's validity window encloses `now` (RFC 5280
/// §6.1.3 g), unix seconds. `None` for a `now` before the epoch, which no
/// window is read against.
fn window_encloses(certificate: &x509_cert::Certificate, now: i64) -> Option<bool> {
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
    Some(now_time >= not_before && now_time <= not_after)
}

/// The WMP participant identifiers a certificate's subject alternative
/// names spell (wmp-core §8.2.2 with §7.4's forms): DNS names as
/// `x509:san:dns:<name>`, URIs as `x509:san:uri:<uri>`. The extension is
/// found by its OID (RFC 5280 §4.2.1.6), as [`leaf_san_uri`] finds it: an
/// IssuerAltName (§4.2.1.7) spells the same `GeneralNames`, and names the
/// issuer. `None` when the extensions do not decode.
fn identifiers_of(leaf: &x509_cert::Certificate) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let san: Option<x509_cert::ext::pkix::SubjectAltName> = leaf
        .tbs_certificate
        .get::<x509_cert::ext::pkix::SubjectAltName>()
        .ok()?
        .map(|(_, san)| san);
    if let Some(san) = san {
        for name in san.0.iter() {
            match name {
                x509_cert::ext::pkix::name::GeneralName::DnsName(dns) => {
                    out.push(format!("x509:san:dns:{dns}"));
                }
                x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(uri) => {
                    out.push(format!("x509:san:uri:{uri}"));
                }
                _ => {}
            }
        }
    }
    Some(out)
}

/// Check the declared algorithm on each link (RFC 5280 §§4.1.1.2,
/// 4.1.2.3). WMP Core §5.4a admits the ES256 and ES384 pairings of
/// RFC 7518 §3.4 here. webpki verifies the signatures on this same path.
fn check_link_algorithm(
    certificate: &x509_cert::Certificate,
    issuer: &x509_cert::Certificate,
) -> Result<(), ProofError> {
    use x509_cert::der::oid::db::rfc5912::{
        ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ID_EC_PUBLIC_KEY, SECP_256_R_1, SECP_384_R_1,
    };
    let algorithm = &certificate.signature_algorithm;
    let spki = &issuer.tbs_certificate.subject_public_key_info;
    if certificate.tbs_certificate.signature != *algorithm || spki.algorithm.oid != ID_EC_PUBLIC_KEY
    {
        return Err(ProofError::UntrustedChain);
    }
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or(ProofError::UntrustedChain)?
        .decode_as::<x509_cert::der::oid::ObjectIdentifier>()
        .map_err(|_| ProofError::UntrustedChain)?;
    match (curve, algorithm.oid) {
        (SECP_256_R_1, ECDSA_WITH_SHA_256) | (SECP_384_R_1, ECDSA_WITH_SHA_384) => Ok(()),
        (SECP_256_R_1, ECDSA_WITH_SHA_384) | (SECP_384_R_1, ECDSA_WITH_SHA_256) => {
            Err(ProofError::CrossPairedLink)
        }
        _ => Err(ProofError::UntrustedChain),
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
    if !window_encloses(&certificate, now)? {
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
