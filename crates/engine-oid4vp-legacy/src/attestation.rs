//! The Verifier Attestation JWT of the `verifier_attestation` prefix
//! (OpenID4VP 1.0 §5.9.3, §12): its header and claims as received, the
//! question of its issuer's trust, and its verification under the
//! issuer's key.

use engine_ports::{EvaluationRequest, EvaluationResponse};
use serde_json::{Map, Value};

/// §12: "A Verifier Attestation JWT MUST set the typ JOSE header to
/// verifier-attestation+jwt."
const TYP: &str = "verifier-attestation+jwt";

/// The clock skew the validity check allows. §12 rejects an expired
/// attestation "subject to allowable clock skew between systems", and
/// RFC 7519 §4.1.4 bounds the leeway to "usually no more than a few
/// minutes".
const SKEW_SECS: f64 = 60.0;

/// The action of the issuer's trust question: whether the PDP trusts the
/// issuer for Verifier Attestations (§5.9.3).
const ISSUER_ACTION: &str = "verifier-attestation";

/// Why a Verifier Attestation breaks a rule of OpenID4VP 1.0 §12 or of
/// the `verifier_attestation` prefix (§5.9.3).
#[derive(Debug, thiserror::Error)]
pub enum AttestationRefusal {
    /// The request carries no attestation. §5.9.3: "The Verifier
    /// attestation JWT MUST be added to the jwt JOSE Header of the
    /// request object".
    #[error("oid4vp: verifier_attestation: the request carries no attestation")]
    Absent,
    /// The attestation is no compact JWS whose header and claims are JSON
    /// objects (RFC 7515 §7.1).
    #[error("oid4vp: verifier_attestation: the attestation is no compact JWS of JSON objects")]
    Malformed,
    /// The attestation's `typ` is not `verifier-attestation+jwt` (§12).
    #[error("oid4vp: verifier_attestation: the attestation's typ {typ:?} is not {TYP}")]
    Typ {
        /// The `typ` as received.
        typ: Option<String>,
    },
    /// The attestation holds no string `iss` (§12: REQUIRED).
    #[error("oid4vp: verifier_attestation: the attestation holds no iss")]
    Iss,
    /// The attestation holds no `exp` (§12: REQUIRED).
    #[error("oid4vp: verifier_attestation: the attestation holds no exp")]
    Exp,
    /// `exp`, `iat` or `nbf` is no NumericDate. §12 states each as "A
    /// number representing the time ... using the syntax defined in
    /// \[RFC7519\]".
    #[error("oid4vp: verifier_attestation: the attestation's {claim} is no NumericDate")]
    NotNumericDate {
        /// The claim's name.
        claim: &'static str,
    },
    /// The attestation's `cnf` holds no `jwk` (§12: "It MUST contain a
    /// JSON Web Key").
    #[error("oid4vp: verifier_attestation: the attestation's cnf holds no jwk")]
    Cnf,
    /// The attestation's `redirect_uris` lists no entry equal to the
    /// request's response endpoint. §5.9.3: "the Wallet MUST ensure the
    /// redirect_uri request parameter value exactly matches one of the
    /// redirect_uris claim entries."
    #[error("oid4vp: verifier_attestation: the attestation's redirect_uris lists no {endpoint:?}")]
    Endpoint {
        /// The request's response endpoint.
        endpoint: String,
    },
    /// The attestation's `exp` has passed. §12: "The Wallet MUST reject
    /// any Verifier Attestation JWT with an expiration time that has
    /// passed".
    #[error("oid4vp: verifier_attestation: the attestation has expired")]
    Expired,
    /// The attestation's `nbf` is still ahead. §12: the time "before which
    /// the token MUST NOT be accepted for processing".
    #[error("oid4vp: verifier_attestation: the attestation is not yet valid")]
    NotYetValid,
    /// The PDP does not trust the issuer for Verifier Attestations.
    /// §5.9.3: "If the Wallet cannot establish trust, it MUST refuse the
    /// request."
    #[error("oid4vp: verifier_attestation: the issuer {iss} is not trusted: {reason}")]
    IssuerUntrusted {
        /// The attestation's `iss`.
        iss: String,
        /// The PDP's decision text.
        reason: String,
    },
    /// The attestation's `x5c` leaf holds no key (RFC 7515 §4.1.6).
    #[error("oid4vp: verifier_attestation: the attestation's x5c leaf holds no key")]
    Chain,
    /// The attestation holds no `x5c`, and the PDP's trusted answer on the
    /// issuer states no `jwk`.
    #[error("oid4vp: verifier_attestation: the PDP states no key for the issuer {iss}")]
    IssuerKeyAbsent {
        /// The attestation's `iss`.
        iss: String,
    },
    /// The attestation does not verify under its issuer's key. §5.9.3:
    /// "The Wallet MUST validate the signature on the Verifier attestation
    /// JWT."
    #[error(
        "oid4vp: verifier_attestation: the attestation does not verify under its issuer's key"
    )]
    Signature,
}

/// A Verifier Attestation JWT as received: its compact form, its header
/// and its claims, not yet verified.
pub(crate) struct Attestation<'a> {
    jwt: &'a str,
    header: Map<String, Value>,
    claims: Map<String, Value>,
}

impl<'a> Attestation<'a> {
    /// The attestation, when its `typ` is `verifier-attestation+jwt`, its
    /// `iss` a string, its `exp` a NumericDate, its `iat` and `nbf`
    /// NumericDates when present, and its `cnf` a `jwk` (§12).
    pub(crate) fn read(jwt: &'a str) -> Result<Self, AttestationRefusal> {
        let mut segments = jwt.split('.');
        let (Some(header), Some(claims), Some(_), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Err(AttestationRefusal::Malformed);
        };
        let header = object(header)?;
        let claims = object(claims)?;
        match header.get("typ").and_then(Value::as_str) {
            Some(TYP) => {}
            typ => {
                return Err(AttestationRefusal::Typ {
                    typ: typ.map(str::to_owned),
                });
            }
        }
        if !claims.get("iss").is_some_and(Value::is_string) {
            return Err(AttestationRefusal::Iss);
        }
        date(&claims, "exp")?.ok_or(AttestationRefusal::Exp)?;
        date(&claims, "iat")?;
        date(&claims, "nbf")?;
        if claims.get("cnf").and_then(|cnf| cnf.get("jwk")).is_none() {
            return Err(AttestationRefusal::Cnf);
        }
        Ok(Self {
            jwt,
            header,
            claims,
        })
    }

    /// Whether the attestation admits `endpoint`: it holds no
    /// `redirect_uris`, or one of its entries is `endpoint` exactly
    /// (§5.9.3).
    pub(crate) fn admits(&self, endpoint: &str) -> Result<(), AttestationRefusal> {
        let Some(uris) = self.claims.get("redirect_uris") else {
            return Ok(());
        };
        let listed = uris
            .as_array()
            .is_some_and(|uris| uris.iter().any(|uri| uri.as_str() == Some(endpoint)));
        if listed {
            Ok(())
        } else {
            Err(AttestationRefusal::Endpoint {
                endpoint: endpoint.to_owned(),
            })
        }
    }

    /// Whether the attestation is valid at `now_unix`, within the skew:
    /// its `exp` has not passed and its `nbf` is not ahead (§12).
    pub(crate) fn valid_at(&self, now_unix: i64) -> Result<(), AttestationRefusal> {
        // The cast is exact for every second since the epoch an i64 holds
        // below 2^53.
        let now = now_unix as f64;
        if date(&self.claims, "exp")?.is_some_and(|exp| now >= exp + SKEW_SECS) {
            return Err(AttestationRefusal::Expired);
        }
        if date(&self.claims, "nbf")?.is_some_and(|nbf| now + SKEW_SECS < nbf) {
            return Err(AttestationRefusal::NotYetValid);
        }
        Ok(())
    }

    /// The issuer's trust question: the `iss` as the subject, the action
    /// `verifier-attestation`, the attestation's `x5c` chain as the key
    /// material when it holds one. The context carries the attestation
    /// and its `kid`, so the PDP can state the issuer's key.
    pub(crate) fn question(&self) -> EvaluationRequest {
        let mut context = Map::new();
        context.insert(
            "attestation_jwt".to_owned(),
            Value::String(self.jwt.to_owned()),
        );
        if let Some(kid) = self.header.get("kid") {
            context.insert("kid".to_owned(), kid.clone());
        }
        EvaluationRequest {
            subject: self.iss().to_owned(),
            key_material: self
                .header
                .get("x5c")
                .map(|chain| chain.to_string().into_bytes())
                .unwrap_or_default(),
            mdoc_iacas: Vec::new(),
            resource_type: Some(ISSUER_ACTION.to_owned()),
            context: Value::Object(context),
        }
    }

    /// The attestation's `cnf.jwk`, once it verifies under its issuer's
    /// key: the leaf of its `x5c`, else the `jwk` the PDP's trusted answer
    /// states for the issuer.
    pub(crate) fn bind(&self, decision: &EvaluationResponse) -> Result<&Value, AttestationRefusal> {
        if !decision.trusted {
            return Err(AttestationRefusal::IssuerUntrusted {
                iss: self.iss().to_owned(),
                reason: decision.decision.clone().unwrap_or_default(),
            });
        }
        let key = match self.header.get("x5c") {
            Some(chain) => leaf_key(chain)?,
            None => decision
                .context
                .as_ref()
                .and_then(|context| context.get("jwk"))
                .and_then(|jwk| serde_json::from_value(jwk.clone()).ok())
                .ok_or_else(|| AttestationRefusal::IssuerKeyAbsent {
                    iss: self.iss().to_owned(),
                })?,
        };
        jose_rs::jws::compact::verify_with_jwk(&key, self.jwt)
            .map_err(|_| AttestationRefusal::Signature)?;
        self.claims
            .get("cnf")
            .and_then(|cnf| cnf.get("jwk"))
            .ok_or(AttestationRefusal::Cnf)
    }

    /// The `iss`, which [`Attestation::read`] found a string.
    fn iss(&self) -> &str {
        self.claims
            .get("iss")
            .and_then(Value::as_str)
            .unwrap_or_default()
    }
}

/// A JOSE segment's JSON object (RFC 7515 §7.1: unpadded base64url).
fn object(segment: &str) -> Result<Map<String, Value>, AttestationRefusal> {
    let bytes = jose_rs::base64url::decode(segment).map_err(|_| AttestationRefusal::Malformed)?;
    match serde_json::from_slice(&bytes) {
        Ok(Value::Object(object)) => Ok(object),
        _ => Err(AttestationRefusal::Malformed),
    }
}

/// The claim `name` as a NumericDate (RFC 7519 §2: a JSON number of
/// seconds), `None` when absent.
fn date(
    claims: &Map<String, Value>,
    name: &'static str,
) -> Result<Option<f64>, AttestationRefusal> {
    claims
        .get(name)
        .map(|value| {
            value
                .as_f64()
                .ok_or(AttestationRefusal::NotNumericDate { claim: name })
        })
        .transpose()
}

/// The key of an `x5c` chain's leaf: its first entry, standard base64 of
/// the DER certificate (RFC 7515 §4.1.6).
fn leaf_key(chain: &Value) -> Result<jose_rs::jwk::Jwk, AttestationRefusal> {
    let der = chain
        .as_array()
        .and_then(|chain| chain.first())
        .and_then(Value::as_str)
        .and_then(super::request::decode_base64)
        .ok_or(AttestationRefusal::Chain)?;
    jose_rs::jwk::cert::public_jwk_from_certificate_der(&der).map_err(|_| AttestationRefusal::Chain)
}
