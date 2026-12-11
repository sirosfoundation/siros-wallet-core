//! The auth-fails-closed refinements of the DPoP verifier (wmp-core
//! §4.4.8 replay cache, §8.2.2 anchors — spec #76/#77, go-wmp #87 the
//! reference): the mandatory shared `jti` cache (a verifier without one
//! refuses every proof, a cache that cannot be consulted refuses the
//! REQUEST — 503, never a proof accepted unchecked), the `x5c` chain
//! bound (§4.4.8: up to 4 certificates, MAY more by raising it), and the
//! trust anchor's identifier lists (§8.2.2: the anchor whose root
//! terminates the chain vouches only for the identifiers its entries
//! name — an empty list vouches for nothing).

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use engine_adapter_server::dpop::{DpopVerifier, ProofRequest, DEFAULT_MAX_CHAIN_LEN};
use wmp_core::anchor::{Anchor, IdentifierEntries};
use wmp_core::proof::{JtiCache, ProofError};

/// The unix now, the same source the server's clock reads.
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

/// A participant identity: a self-signed P-256 certificate carrying one
/// SAN URI, and the private key that signs its proofs.
struct Identity {
    key: jose_rs::jwk::Jwk,
    cert_der: Vec<u8>,
    subject: String,
}

/// A CA-signed participant: the CA's own params and key (the issuer
/// form `signed_by` needs), a root certificate self-signed from them,
/// and a leaf the root signed, carrying the SAN URI.
struct SignedIdentity {
    key: jose_rs::jwk::Jwk,
    leaf_der: Vec<u8>,
    root_der: Vec<u8>,
}

/// A self-signed identity (the `x5c` leaf alone).
fn identity(uri: &str) -> Identity {
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("the certificate params");
    params.subject_alt_names = vec![rcgen::SanType::URI(
        uri.try_into().expect("the SAN URI is IA5"),
    )];
    let key_pair = rcgen::KeyPair::generate().expect("the P-256 key");
    let cert = params.self_signed(&key_pair).expect("the certificate");
    let mut key =
        jose_rs::jwk::pem::jwk_from_pem(&key_pair.serialize_pem()).expect("the key imports");
    key.alg = Some("ES256".to_owned());
    Identity {
        key,
        cert_der: cert.der().to_vec(),
        subject: uri.to_owned(),
    }
}

/// Signs one DPoP proof: the WMP payload shape, the header carrying
/// `typ` and the identity's certificate chain in `x5c` (leaf first).
fn proof(
    key: &jose_rs::jwk::Jwk,
    chain: &[Vec<u8>],
    typ: &str,
    payload: &wmp_core::proof::ProofPayload,
) -> String {
    let mut header = jose_rs::header::JoseHeader::new("ES256");
    header.typ = Some(typ.to_owned());
    header.x5c = Some(
        chain
            .iter()
            .map(|der| BASE64_STANDARD.encode(der))
            .collect::<Vec<_>>(),
    );
    let payload_bytes = payload.canonical_bytes().expect("the canonical payload");
    let mut options = jose_rs::jws::compact::SignOptions::default();
    // x5c is a key-reference header member — jose-rs signs it on the
    // caller's say-so.
    options.allow_key_reference_headers = true;
    jose_rs::jws::compact::sign_with_jwk_options(key, &payload_bytes, &header, &options)
        .expect("the proof signs")
}

/// The proof's request binding: this request, this session.
fn request<'a>(session_id: Option<&'a str>) -> ProofRequest<'a> {
    ProofRequest {
        method: "POST",
        uri_forms: vec!["https://engine.test/wmp".to_owned()],
        session_id,
        is_session_create: session_id.is_none(),
        now: now(),
    }
}

// ─── The mandatory shared jti cache (wmp-core §4.4.8) ───────────────────────

/// The same `jti` twice is a replay (RFC 9449 §4.2, wmp-core §4.4.8):
/// the cache the verifier holds is what refuses the second proof — and
/// the verifier CANNOT be built without one (the constructor demands
/// it), so a receiver without a cache cannot accept a proof unchecked.
#[test]
fn the_same_jti_is_a_replay() {
    let alice = identity("ebcore:iso6523:0007:5595421925");
    let verifier = DpopVerifier::new();
    let jti = "jti-replay-once";
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        jti,
    );
    let jws = proof(
        &alice.key,
        std::slice::from_ref(&alice.cert_der),
        "wmp-proof+jwt",
        &payload,
    );
    let first = verifier.verify_session_proof(
        &jws,
        &request(None),
        wmp_core::principal::PrincipalMode::User,
    );
    assert!(first.is_ok(), "the first proof of a jti is accepted");
    let second = verifier.verify_session_proof(
        &jws,
        &request(None),
        wmp_core::principal::PrincipalMode::User,
    );
    assert_eq!(
        second.unwrap_err(),
        ProofError::Replay,
        "the second proof of one jti is a replay"
    );
}

/// A cache that cannot be consulted refuses the REQUEST (wmp-core
/// §4.4.8: "a receiver whose cache is unavailable refuses the request
/// with HTTP 503 and does not accept the proof unchecked") — the error
/// the transport maps to 503, never a 401, never an acceptance.
#[test]
fn an_unavailable_cache_refuses_the_request_not_the_proof() {
    /// The failing cache: a shared store that is down.
    struct Down;
    impl JtiCache for Down {
        fn seen(&self, _jti: &str, _expires_at: i64) -> Result<bool, ProofError> {
            Err(ProofError::CacheUnavailable)
        }
    }
    let alice = identity("ebcore:iso6523:0007:5595421930");
    let verifier = DpopVerifier::with_cache(Arc::new(Down));
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-down-1",
    );
    let jws = proof(
        &alice.key,
        std::slice::from_ref(&alice.cert_der),
        "wmp-proof+jwt",
        &payload,
    );
    let outcome = verifier.verify_session_proof(
        &jws,
        &request(None),
        wmp_core::principal::PrincipalMode::User,
    );
    // Not a Replay (the 401), not an acceptance: the cache's own
    // refusal (the 503).
    assert_eq!(outcome.unwrap_err(), ProofError::CacheUnavailable);
}

// ─── The x5c chain bound (wmp-core §4.4.8, chain length) ─────────────────────

/// The receiver bounds the chain (§4.4.8): up to
/// [`DEFAULT_MAX_CHAIN_LEN`] (4) certificates it must accept, MAY
/// accept more by raising the bound, and a longer chain is refused as
/// any failed check.
#[test]
fn the_x5c_chain_is_bounded() {
    let alice = identity("ebcore:iso6523:0007:5595421931");
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-chain-1",
    );
    assert_eq!(DEFAULT_MAX_CHAIN_LEN, 4, "the bound §4.4.8 names");

    // A chain past the bound is refused (the leaf is not verified
    // through a chain of padding).
    let long_chain: Vec<Vec<u8>> = std::iter::once(alice.cert_der.clone())
        .chain([0; DEFAULT_MAX_CHAIN_LEN].iter().map(|_| Vec::new()))
        .collect();
    let jws = proof(&alice.key, &long_chain, "wmp-proof+jwt", &payload);
    let verifier = DpopVerifier::new();
    let outcome = verifier.verify_session_proof(
        &jws,
        &request(None),
        wmp_core::principal::PrincipalMode::User,
    );
    assert_eq!(outcome.unwrap_err(), ProofError::UntrustedChain);

    // The raised bound MAY accept more (§4.4.8).
    let verifier = DpopVerifier::new().with_max_chain_len(long_chain.len());
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-chain-2",
    );
    let jws = proof(&alice.key, &long_chain, "wmp-proof+jwt", &payload);
    let outcome = verifier.verify_session_proof(
        &jws,
        &request(None),
        wmp_core::principal::PrincipalMode::User,
    );
    // The raised bound accepts the longer chain — the leaf's own checks
    // still apply (its window, its key), so the proof passes.
    assert!(
        matches!(outcome, Ok(_) | Err(ProofError::UntrustedChain) if !matches!(outcome, Err(ProofError::UntrustedChain))),
        "the raised bound accepts the chain of {}",
        long_chain.len()
    );
}

// ─── The trust anchors' identifier lists (wmp-core §8.2.2) ───────────────────

/// The anchor that vouches for a chain is the one whose root terminates
/// it, and the leaf's identifiers must be inside that anchor's entries
/// (§8.2.2): an entry admits the SAN URI; one that does not refuses the
/// proof; an anchor with no entries vouches for nothing.
#[test]
fn the_anchor_vouches_only_for_its_entries_leaf() {
    // A real CA: self-signed, a real basic-constraints CA, and the leaf
    // it signs carrying the SAN URI.
    let (root, ca_params, ca_key) = {
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).expect("the CA params");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().expect("the CA key");
        let root = ca_params.self_signed(&ca_key).expect("the root CA");
        (root, ca_params, ca_key)
    };
    let uri = "ebcore:iso6523:0007:5595421932";
    let signed = {
        let mut leaf_params = rcgen::CertificateParams::new(Vec::new()).expect("the leaf params");
        leaf_params.subject_alt_names = vec![rcgen::SanType::URI(
            uri.try_into().expect("the SAN URI is IA5"),
        )];
        let leaf_key = rcgen::KeyPair::generate().expect("the leaf key");
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("the CA signs the leaf");
        let mut key =
            jose_rs::jwk::pem::jwk_from_pem(&leaf_key.serialize_pem()).expect("the key imports");
        key.alg = Some("ES256".to_owned());
        SignedIdentity {
            key,
            leaf_der: leaf.der().to_vec(),
            root_der: root.der().to_vec(),
        }
    };
    let chain = vec![signed.leaf_der.clone(), signed.root_der.clone()];

    let entry = format!("x509:san:uri:{uri}");
    // One proof per arm of the matrix: the `jti` is single-use (§4.4.8),
    // so a re-verification of one proof would be its own replay.
    let proof_of = |jti: &str| {
        let payload = wmp_core::proof::ProofPayload::for_session_create(
            "POST",
            "https://engine.test/wmp",
            now(),
            jti,
        );
        proof(&signed.key, &chain, "wmp-proof+jwt", &payload)
    };
    let request_binding = request(None);
    let jws = proof_of("jti-anchor-1");

    // The anchor whose entries admit the leaf's identifier: the proof
    // vouches.
    let verifier = DpopVerifier::new().with_anchors(vec![Anchor {
        roots: vec![signed.root_der.clone()],
        identifiers: IdentifierEntries(vec![entry.clone()]),
    }]);
    assert!(
        verifier
            .verify_session_proof(
                &jws,
                &request_binding,
                wmp_core::principal::PrincipalMode::User
            )
            .is_ok(),
        "an identifier inside its anchor's entries vouches"
    );

    // The principal is the leaf's SAN URI (a fresh jti: the first was
    // consumed by the arm above).
    let principal = verifier
        .verify_session_proof(
            &proof_of("jti-anchor-1b"),
            &request_binding,
            wmp_core::principal::PrincipalMode::User,
        )
        .expect("the proof verifies");
    assert_eq!(principal.subject, uri);

    // An anchor whose entries name another identifier: refused.
    let verifier = DpopVerifier::new().with_anchors(vec![Anchor {
        roots: vec![signed.root_der.clone()],
        identifiers: IdentifierEntries(vec!["x509:san:uri:https://other.example.com".to_owned()]),
    }]);
    assert_eq!(
        verifier
            .verify_session_proof(
                &proof_of("jti-anchor-2"),
                &request_binding,
                wmp_core::principal::PrincipalMode::User
            )
            .unwrap_err(),
        ProofError::UntrustedChain,
        "the identifier is outside what its anchor may vouch for"
    );

    // An anchor with no entries vouches for nothing (§8.2.2).
    let verifier = DpopVerifier::new().with_anchors(vec![Anchor {
        roots: vec![signed.root_der.clone()],
        identifiers: IdentifierEntries::default(),
    }]);
    assert_eq!(
        verifier
            .verify_session_proof(
                &proof_of("jti-anchor-3"),
                &request_binding,
                wmp_core::principal::PrincipalMode::User
            )
            .unwrap_err(),
        ProofError::UntrustedChain,
        "an anchor with no entries vouches for nothing"
    );

    // A chain that does not terminate in any anchor's root: refused
    // (the leaf's self-signed chain is no CA chain).
    let alice = identity("ebcore:iso6523:0007:5595421933");
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-anchor-2",
    );
    let jws = proof(
        &alice.key,
        std::slice::from_ref(&alice.cert_der),
        "wmp-proof+jwt",
        &payload,
    );
    let verifier = DpopVerifier::new().with_anchors(vec![Anchor {
        roots: vec![signed.root_der.clone()],
        identifiers: IdentifierEntries(vec![format!("x509:san:uri:{}", alice.subject)]),
    }]);
    assert_eq!(
        verifier
            .verify_session_proof(
                &jws,
                &request(None),
                wmp_core::principal::PrincipalMode::User
            )
            .unwrap_err(),
        ProofError::UntrustedChain,
        "a chain that terminates in no anchor's root vouches for nothing"
    );
}

/// A self-signed P-256 root CA: its certificate, its params and its key (the issuer form
/// `signed_by` needs).
fn root_ca() -> (rcgen::Certificate, rcgen::CertificateParams, rcgen::KeyPair) {
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("the CA params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().expect("the CA key");
    let root = params.self_signed(&key).expect("the root CA");
    (root, params, key)
}

/// The DER of `GeneralNames` holding the one URI `uri` (RFC 5280 §4.2.1.6), the content of a
/// SubjectAltName or an IssuerAltName extension.
fn general_names(uri: &str) -> Vec<u8> {
    use x509_cert::der::Encode;
    let name = x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(
        x509_cert::der::asn1::Ia5String::new(uri).expect("the URI is IA5"),
    );
    vec![name].to_der().expect("the GeneralNames encode")
}

/// The anchor rule reads the leaf's SubjectAltName by its OID (RFC 5280 §4.2.1.6). An
/// IssuerAltName (§4.2.1.7) spells the same `GeneralNames` and names the issuer: one that comes
/// first, inside the anchor's entries, vouches for nothing while the SAN names a URI outside them.
#[test]
fn the_anchor_reads_the_leafs_subject_alt_name_by_its_oid() {
    let (root, ca_params, ca_key) = root_ca();
    let inside = "ebcore:iso6523:0007:5595421940";
    let outside = "ebcore:iso6523:0007:5595421941";
    let mut leaf_params = rcgen::CertificateParams::new(Vec::new()).expect("the leaf params");
    leaf_params.custom_extensions = vec![
        // IssuerAltName, then SubjectAltName.
        rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 18], general_names(inside)),
        rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 17], general_names(outside)),
    ];
    let leaf_key = rcgen::KeyPair::generate().expect("the leaf key");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("the CA signs the leaf");
    let mut key =
        jose_rs::jwk::pem::jwk_from_pem(&leaf_key.serialize_pem()).expect("the key imports");
    key.alg = Some("ES256".to_owned());
    let chain = vec![leaf.der().to_vec(), root.der().to_vec()];
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-anchor-ian-1",
    );
    let jws = proof(&key, &chain, "wmp-proof+jwt", &payload);
    let verifier = DpopVerifier::new().with_anchors(vec![Anchor {
        roots: vec![root.der().to_vec()],
        identifiers: IdentifierEntries(vec![format!("x509:san:uri:{inside}")]),
    }]);
    assert_eq!(
        verifier
            .verify_session_proof(
                &jws,
                &request(None),
                wmp_core::principal::PrincipalMode::User
            )
            .unwrap_err(),
        ProofError::UntrustedChain,
        "the SAN names {outside}, outside the anchor's entries"
    );
}

/// A link verifies under the algorithm its certificate states (RFC 5280 §4.1.1.2), with that
/// algorithm's digest whatever the issuer's curve: a P-256 root that signs its leaf with
/// ecdsa-with-SHA384 (RFC 5758 §3.2) vouches.
#[test]
fn a_p256_issuer_that_signs_with_ecdsa_with_sha384_vouches() {
    use p256::ecdsa::signature::hazmat::PrehashSigner as _;
    use sha2::Digest as _;
    use x509_cert::der::{Decode, Encode};
    let (root, ca_params, ca_key) = root_ca();
    let uri = "ebcore:iso6523:0007:5595421942";
    let mut leaf_params = rcgen::CertificateParams::new(Vec::new()).expect("the leaf params");
    leaf_params.subject_alt_names = vec![rcgen::SanType::URI(
        uri.try_into().expect("the SAN URI is IA5"),
    )];
    let leaf_key = rcgen::KeyPair::generate().expect("the leaf key");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("the CA signs the leaf");

    // The root signs the leaf again, under ecdsa-with-SHA384 (1.2.840.10045.4.3.3).
    let mut certificate = x509_cert::Certificate::from_der(leaf.der()).expect("the leaf parses");
    let sha384 = x509_cert::spki::AlgorithmIdentifierOwned {
        oid: x509_cert::der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
        parameters: None,
    };
    certificate.tbs_certificate.signature = sha384.clone();
    certificate.signature_algorithm = sha384;
    let tbs = certificate
        .tbs_certificate
        .to_der()
        .expect("the TBS encodes");
    let ca_jwk = jose_rs::jwk::pem::jwk_from_pem(&ca_key.serialize_pem()).expect("the CA key");
    let scalar = jose_rs::base64url::decode(ca_jwk.d.as_deref().expect("the CA's d"))
        .expect("the CA's d decodes");
    let signer = p256::ecdsa::SigningKey::from_slice(&scalar).expect("a P-256 scalar");
    let signature: p256::ecdsa::Signature = signer
        .sign_prehash(&sha2::Sha384::digest(&tbs))
        .expect("the root signs");
    certificate.signature =
        x509_cert::der::asn1::BitString::from_bytes(signature.to_der().as_bytes())
            .expect("the signature bit string");
    let leaf_der = certificate.to_der().expect("the leaf encodes");

    let mut key =
        jose_rs::jwk::pem::jwk_from_pem(&leaf_key.serialize_pem()).expect("the key imports");
    key.alg = Some("ES256".to_owned());
    let chain = vec![leaf_der, root.der().to_vec()];
    let payload = wmp_core::proof::ProofPayload::for_session_create(
        "POST",
        "https://engine.test/wmp",
        now(),
        "jti-anchor-sha384-1",
    );
    let jws = proof(&key, &chain, "wmp-proof+jwt", &payload);
    let verifier = DpopVerifier::new().with_anchors(vec![Anchor {
        roots: vec![root.der().to_vec()],
        identifiers: IdentifierEntries(vec![format!("x509:san:uri:{uri}")]),
    }]);
    let principal = verifier
        .verify_session_proof(
            &jws,
            &request(None),
            wmp_core::principal::PrincipalMode::User,
        )
        .expect("the SHA-384 link verifies under the P-256 root");
    assert_eq!(principal.subject, uri);
}
