//! The DPoP per-request proof (wmp-core §4.4.8). A client sends it as
//! `Authorization: DPoP <proof>` when TLS cannot carry its certificate.
//! [`DpopVerifier::verify`] runs the checks of §4.4.8 and answers the
//! principal that the leaf certificate's SAN URI names.
//!
//! The anchors are the deployment's (`ENGINE_DPOP_TRUST_ANCHORS_PEM`).
//! wmp-core §7.4 anchors an `x509` identifier at an eIDAS trust list or a
//! national CA, and an `ebcore` identifier at the certificate its SMP
//! registers. The server reaches neither, so the deployment names the CAs
//! it accepts.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use rustc_hash::FxHashSet;
use siros_openid4vp::host::Timestamp;
use siros_trust::{Certificate, IssuerChain};
use wmp_core::principal::{Principal, PrincipalMode};
use wmp_core::proof::{ProofError, ProofHeader, ProofPayload, PROOF_TYPE};
use x509_cert::der::oid::db::rfc5280::{ANY_EXTENDED_KEY_USAGE, ID_KP_CLIENT_AUTH};
use x509_cert::der::Decode as _;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, KeyUsage, SubjectAltName};

use crate::config::Config;

/// The tolerance on `iat`, in seconds: the default clock skew of wmp-core
/// §8.5.1.
const CLOCK_SKEW_SECS: u64 = 30;

/// The most certificates an `x5c` chain may hold. The verifier checks one
/// signature per link before it reaches an anchor (RFC 5280 §6.1), so an
/// unanchored chain costs that many verifications. wmp-core §7.4 anchors
/// at a trust-list CA or a national CA. A leaf, one intermediate, the
/// issuing CA and its root fit.
const MAX_CHAIN: usize = 4;

/// The request a proof must bind.
pub(crate) struct ProvenRequest<'a> {
    /// The HTTP method, which `htm` must name (RFC 9449 §4.2).
    pub(crate) method: &'static str,
    /// The route below the public URL, which `htu` must name.
    pub(crate) path: &'static str,
    /// The session the request names (wmp-transport §4.5).
    pub(crate) session_id: Option<&'a str>,
    /// Whether the request is a `wmp.session.create`, whose proof omits
    /// `sid` (wmp-core §4.4.8).
    pub(crate) is_session_create: bool,
}

/// The verifier of DPoP proofs, and the `jti` values it accepted within
/// the skew window (RFC 9449 §11.1).
pub(crate) struct DpopVerifier {
    checks: Option<Checks>,
    seen: parking_lot::Mutex<SeenProofs>,
}

/// The `jti` values of accepted proofs that the skew window still admits.
/// Each lives in this process alone.
#[derive(Default)]
struct SeenProofs {
    /// The `jti` of each admitted proof.
    jtis: FxHashSet<String>,
    /// The same `jti` values, the earliest deadline first. A deadline is
    /// the last second at which the `iat` check admits the proof.
    deadlines: BinaryHeap<Reverse<(i64, String)>>,
}

impl SeenProofs {
    /// Records `jti`, whose proof the skew window admits until `deadline`.
    /// It first forgets each `jti` whose deadline lies before `now`.
    fn admit(&mut self, jti: String, deadline: i64, now: i64) -> Result<(), ProofError> {
        while let Some(Reverse((earliest, _))) = self.deadlines.peek() {
            if *earliest >= now {
                break;
            }
            if let Some(Reverse((_, expired))) = self.deadlines.pop() {
                self.jtis.remove(&expired);
            }
        }
        if !self.jtis.insert(jti.clone()) {
            return Err(ProofError::Replay);
        }
        self.deadlines.push(Reverse((deadline, jti)));
        Ok(())
    }
}

/// What the verifier checks a proof against.
struct Checks {
    /// The trust anchors: at least one.
    anchors: Vec<Certificate>,
    /// The engine's public base URL (`ENGINE_PUBLIC_URL`), below which
    /// each route's `htu` lies.
    public_url: String,
}

impl DpopVerifier {
    /// The verifier of the deployment `config`. A deployment without
    /// anchors or without a public URL refuses every proof as
    /// [`ProofError::Unconfigured`]; the log names why.
    pub(crate) fn from_config(config: &Config) -> Self {
        let checks = match Checks::from_config(config) {
            Ok(checks) => Some(checks),
            Err(reason) => {
                eprintln!("engine-server: every DPoP proof is refused: {reason}");
                None
            }
        };
        Self {
            checks,
            seen: parking_lot::Mutex::new(SeenProofs::default()),
        }
    }

    /// The principal that `proof` authenticates for `request` at `now`,
    /// in unix seconds. The signature check comes first, so no claim is
    /// read before it is authenticated.
    ///
    /// # Errors
    ///
    /// [`ProofError`]: the first check the proof fails.
    pub(crate) fn verify(
        &self,
        proof: &str,
        request: &ProvenRequest<'_>,
        mode: PrincipalMode,
        now: i64,
    ) -> Result<Principal, ProofError> {
        let checks = self.checks.as_ref().ok_or(ProofError::Unconfigured)?;
        let mut segments = proof.split('.');
        let (Some(header), Some(_), Some(_), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Err(ProofError::MalformedJws);
        };
        let header: ProofHeader = json_segment(header)?;
        if header.alg != "ES256" {
            return Err(ProofError::UnsupportedAlgorithm);
        }
        if header.typ != PROOF_TYPE {
            return Err(ProofError::ProofType);
        }
        // §4.4.8 step 1: the signature over the signing input, under the
        // leaf's key.
        let chain = certificate_chain(&header.x5c)?;
        let leaf = jose_rs::jwk::cert::public_jwk_from_certificate_der(chain.leaf().der())
            .map_err(|_| ProofError::MalformedChain)?;
        let payload = jose_rs::jws::compact::verify_with_jwk(&leaf, proof).map_err(refusal)?;
        let payload: ProofPayload =
            serde_json::from_slice(&payload).map_err(|_| ProofError::MalformedJws)?;
        // Step 5: the chain's path to an anchor, and the leaf's identity.
        let time = u64::try_from(now)
            .map(Timestamp)
            .map_err(|_| ProofError::UntrustedChain)?;
        if let Err(refusal) = chain.validate_path(&checks.anchors, time) {
            eprintln!("engine-server: DPoP chain refused: {}", refusal.code());
            return Err(ProofError::UntrustedChain);
        }
        let subject = client_identity(chain.leaf().der())?;
        // Step 3: the method and the URI (RFC 9449 §4.3, steps 8 and 9).
        if payload.htm != request.method || !checks.names_route(&payload.htu, request.path) {
            return Err(ProofError::RequestMismatch);
        }
        // Step 4: the time and the replay (RFC 9449 §4.3, steps 11 and 12).
        if now.abs_diff(payload.iat) > CLOCK_SKEW_SECS {
            return Err(ProofError::TimestampInvalid);
        }
        // Step 2: the session (wmp PR #46: `sid` only off the create).
        if !payload.session_binding_matches(request.session_id, request.is_session_create) {
            return Err(ProofError::SessionMismatch);
        }
        if payload.jti.is_empty() {
            return Err(ProofError::MalformedJws);
        }
        let deadline = payload
            .iat
            .checked_add_unsigned(CLOCK_SKEW_SECS)
            .ok_or(ProofError::TimestampInvalid)?;
        self.seen.lock().admit(payload.jti, deadline, now)?;
        Ok(Principal::new(subject, "").in_mode(mode))
    }
}

impl Checks {
    fn from_config(config: &Config) -> Result<Self, String> {
        if config.public_url.trim().is_empty() {
            return Err("ENGINE_PUBLIC_URL is empty, so no htu can match".to_owned());
        }
        if config.dpop_trust_anchors_pem.trim().is_empty() {
            return Err("ENGINE_DPOP_TRUST_ANCHORS_PEM is empty".to_owned());
        }
        let anchors = crate::well_known::certificate_chain_der(&config.dpop_trust_anchors_pem)
            .ok_or_else(|| "ENGINE_DPOP_TRUST_ANCHORS_PEM holds no certificate".to_owned())?
            .iter()
            .map(|der| Certificate::parse(der))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                format!(
                    "an ENGINE_DPOP_TRUST_ANCHORS_PEM certificate does not parse: {}",
                    error.code()
                )
            })?;
        Ok(Self {
            anchors,
            public_url: config.public_url.trim_end_matches('/').to_owned(),
        })
    }

    /// Whether `htu` names `path` below the public URL. Both sides are
    /// compared after RFC 3986 §6.2.2 and §6.2.3 normalization, as RFC
    /// 9449 §4.3 advises. The claim carries no query or fragment (RFC 9449
    /// §4.2).
    fn names_route(&self, htu: &str, path: &str) -> bool {
        let expected = url::Url::parse(&format!("{}{path}", self.public_url));
        match (url::Url::parse(htu), expected) {
            (Ok(claim), Ok(expected)) => {
                claim.query().is_none() && claim.fragment().is_none() && claim == expected
            }
            (Err(_), _) | (_, Err(_)) => false,
        }
    }
}

/// The JSON of a base64url JWS segment.
fn json_segment<T: serde::de::DeserializeOwned>(segment: &str) -> Result<T, ProofError> {
    let bytes =
        wmp_core::invitation::decode_base64url(segment).map_err(|_| ProofError::MalformedJws)?;
    serde_json::from_slice(&bytes).map_err(|_| ProofError::MalformedJws)
}

/// The chain of the `x5c` header: each entry the standard base64 (RFC 4648
/// §4) of a DER certificate, leaf first (RFC 7515 §4.1.6).
fn certificate_chain(x5c: &[String]) -> Result<IssuerChain, ProofError> {
    if x5c.len() > MAX_CHAIN {
        return Err(ProofError::ChainTooLong);
    }
    let mut certificates = x5c.iter().map(|entry| {
        BASE64_STANDARD
            .decode(entry)
            .map_err(|_| ProofError::MalformedChain)
    });
    let leaf = certificates
        .next()
        .ok_or(ProofError::NoCertificateChain)??;
    let issuers = certificates.collect::<Result<Vec<_>, _>>()?;
    IssuerChain::parse(&leaf, issuers.iter().map(Vec::as_slice)).map_err(|error| {
        eprintln!("engine-server: DPoP chain does not parse: {}", error.code());
        ProofError::MalformedChain
    })
}

/// The one SAN URI of the leaf `der` (RFC 5280 §4.2.1.6), once the leaf's
/// purpose admits a client's signature.
///
/// A present keyUsage must assert `digitalSignature` (RFC 5280 §4.2.1.3).
/// A present extKeyUsage must name `id-kp-clientAuth` or
/// `anyExtendedKeyUsage` (RFC 5280 §4.2.1.12).
fn client_identity(der: &[u8]) -> Result<String, ProofError> {
    let certificate =
        x509_cert::Certificate::from_der(der).map_err(|_| ProofError::MalformedChain)?;
    let tbs = certificate.tbs_certificate();
    let key_usage = tbs
        .get_extension::<KeyUsage>()
        .map_err(|_| ProofError::MalformedChain)?;
    if key_usage.is_some_and(|(_, usage)| !usage.digital_signature()) {
        return Err(ProofError::LeafPurpose);
    }
    let extended = tbs
        .get_extension::<ExtendedKeyUsage>()
        .map_err(|_| ProofError::MalformedChain)?;
    if extended.is_some_and(|(_, purposes)| {
        !purposes
            .0
            .iter()
            .any(|purpose| *purpose == ID_KP_CLIENT_AUTH || *purpose == ANY_EXTENDED_KEY_USAGE)
    }) {
        return Err(ProofError::LeafPurpose);
    }
    let names = tbs
        .get_extension::<SubjectAltName>()
        .map_err(|_| ProofError::MalformedChain)?;
    let mut uris = names
        .into_iter()
        .flat_map(|(_, names)| names.0)
        .filter_map(|name| match name {
            GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
            _ => None,
        });
    match (uris.next(), uris.next()) {
        (Some(uri), None) => Ok(uri),
        _ => Err(ProofError::NoSubject),
    }
}

/// The check that a jose-rs verification error reports.
fn refusal(error: jose_rs::JoseError) -> ProofError {
    if error.is_authentication_failure() {
        return ProofError::InvalidSignature;
    }
    match error.category() {
        jose_rs::ErrorCategory::UnsupportedCapability | jose_rs::ErrorCategory::KeyMaterial => {
            ProofError::UnsupportedAlgorithm
        }
        _ => ProofError::MalformedJws,
    }
}
