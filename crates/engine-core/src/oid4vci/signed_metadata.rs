//! Signed Credential Issuer Metadata. The engine verifies the JWS (RFC 7515 §5.2) and the claims
//! OpenID4VCI requires before it reads a value of the payload. Two forms carry a signature:
//! - a document served under a media type of [`MEDIA_TYPES`] (OpenID4VCI 1.0 §12.2.2, §12.2.3);
//! - the `signed_metadata` member of a JSON document (OpenID4VCI draft 13 §11.2.3).
//!
//! 1.0 §12.2.3: "the Wallet MUST establish trust in the signer of the metadata. Otherwise, the
//! Wallet MUST reject the signed metadata." The key the signature verified under is the key
//! material of that trust decision.

use jose_rs::jws::{compact, x5};
use serde_json::{Map, Value};

/// The one algorithm the engine verifies a signed metadata with. HAIP 1.0 §7 names ES256 for
/// "signed Issuer metadata" as for "signed presentation requests". The engine's `Haip` module
/// verifies those requests with ES256 alone (engine-oid4vp `haip.rs`).
const ALGORITHM: &str = "ES256";

/// OpenID4VCI 1.0 §12.2.3: "typ: REQUIRED. MUST be openidvci-issuer-metadata+jwt".
const DOCUMENT_TYP: &str = "openidvci-issuer-metadata+jwt";

/// The media types of a document served signed, in the order the `Accept` header names them:
/// - `application/openidvci-issuer-metadata+jwt`, which OpenID4VCI 1.0 Appendix G.6.3 registers
///   for the signed metadata of §12.2.3;
/// - `application/jwt`, §12.2.2's signed form: "a signed JSON Web Token (JWT) containing the
///   Credential Issuer Metadata in its payload using the media type application/jwt";
/// - `application/openid-credential-issuer+jwt`, which 1.0 does not define. `main` asks for it
///   and reads it, so an issuer that serves it keeps its signed form.
///
/// A `Content-Type` names one when its type and subtype equal it, compared case-insensitively
/// (RFC 9110 §8.3.1).
pub const MEDIA_TYPES: [&str; 3] = [
    "application/openidvci-issuer-metadata+jwt",
    "application/jwt",
    "application/openid-credential-issuer+jwt",
];

/// The member that carries the signed form inside a JSON document (draft 13 §11.2.3).
pub(crate) const MEMBER: &str = "signed_metadata";

/// The clock skew allowed on `exp` and `nbf`. RFC 7519 §4.1.4 allows "some small leeway,
/// usually no more than a few minutes, to account for clock skew".
const SKEW_SECS: f64 = 60.0;

/// The form that carries the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignedForm {
    /// The whole document, served as a JWT (OpenID4VCI 1.0 §12.2.2).
    Document,
    /// The `signed_metadata` member of a JSON document (draft 13 §11.2.3).
    Member,
}

/// Why the engine refuses a signed metadata. Each refusal is terminal: the engine never falls
/// back to the unsigned values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignedMetadataRefusal {
    /// The `signed_metadata` member is no string (draft 13 §11.2.3: "String that is a signed
    /// JWT").
    #[error("the signed_metadata member is no string")]
    Member,
    /// The signed form is no compact JWS whose header and payload are JSON objects (RFC 7515
    /// §7.1).
    #[error("no compact JWS of JSON objects")]
    Malformed,
    /// The header's `alg` is not ES256. This refuses `none` too (OpenID4VCI 1.0 §12.2.3: "It
    /// MUST NOT be none").
    #[error("alg {alg:?} is not ES256")]
    Algorithm {
        /// The `alg` as received; empty when the header names none.
        alg: String,
    },
    /// The served document's `typ` is not `openidvci-issuer-metadata+jwt` (OpenID4VCI 1.0
    /// §12.2.3).
    #[error("typ {typ:?} is not {DOCUMENT_TYP}")]
    Typ {
        /// The `typ` as received.
        typ: Option<String>,
    },
    /// The header carries neither `x5c` nor `jwk`. The engine resolves the signer's key from
    /// these two alone (RFC 7515 §4.1.3, §4.1.6).
    #[error("the header carries no x5c and no jwk")]
    NoKey,
    /// The `x5c` leaf or the `jwk` holds no public key the engine reads.
    #[error("the header's x5c leaf or jwk holds no usable key")]
    Key,
    /// The signature does not verify under the header's key (RFC 7515 §5.2, step 8).
    #[error("the signature does not verify under the header's key")]
    Signature,
    /// `sub` does not equal the Credential Issuer Identifier. OpenID4VCI 1.0 §12.2.3: "sub:
    /// REQUIRED. String matching the Credential Issuer Identifier".
    #[error("sub {sub:?} is not the Credential Issuer Identifier")]
    Subject {
        /// The `sub` as received, when it is a string.
        sub: Option<String>,
    },
    /// `iat` is absent. OpenID4VCI 1.0 §12.2.3 and draft 13 §11.2.3 require it.
    #[error("iat is absent")]
    IssuedAt,
    /// `iss` is absent or no string. Draft 13 §11.2.3: the signed metadata "MUST contain ... an
    /// iss (Issuer) claim".
    #[error("iss is absent")]
    Issuer,
    /// `iat`, `exp` or `nbf` is no NumericDate (RFC 7519 §2: a JSON number of seconds).
    #[error("{claim} is no NumericDate")]
    NotNumericDate {
        /// The claim's name.
        claim: &'static str,
    },
    /// `exp` has passed. RFC 7519 §4.1.4: the JWT "MUST NOT be accepted for processing" on or
    /// after it.
    #[error("the signed metadata has expired")]
    Expired,
    /// `nbf` is ahead. RFC 7519 §4.1.5: the JWT "MUST NOT be accepted for processing" before
    /// it.
    #[error("the signed metadata is not yet valid")]
    NotYetValid,
    /// The member's JWT carries a `signed_metadata` claim. Draft 13 §11.2.3: "A signed_metadata
    /// metadata value MUST NOT appear as a claim in the JWT."
    #[error("the signed JWT carries a signed_metadata claim")]
    Nested,
}

/// The key a signed metadata verified under. Only the verification makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSigner(SignerKey);

/// The header member that gave the key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SignerKey {
    /// The `x5c` chain as received, leaf first (RFC 7515 §4.1.6).
    Chain(Vec<String>),
    /// The public form of the `jwk` (RFC 7515 §4.1.3).
    Jwk(Value),
}

impl MetadataSigner {
    /// The key material the PDP evaluates: the `x5c` chain as a JSON array of its entries, or
    /// the public JWK as a JSON object.
    #[must_use]
    pub fn key_material(&self) -> Vec<u8> {
        let value = match &self.0 {
            SignerKey::Chain(chain) => {
                Value::Array(chain.iter().cloned().map(Value::String).collect())
            }
            SignerKey::Jwk(jwk) => jwk.clone(),
        };
        value.to_string().into_bytes()
    }
}

/// A signed metadata that verified: its payload, the payload's members and its signer.
pub(crate) struct Verified {
    /// The payload as signed.
    pub(crate) payload: Vec<u8>,
    /// The payload's members.
    pub(crate) claims: Map<String, Value>,
    /// The key the signature verified under.
    pub(crate) signer: MetadataSigner,
}

/// Verifies a signed metadata of `form` for the Credential Issuer `credential_issuer` at
/// `now_unix`, in RFC 7515 §5.2's order:
/// 1. the header parses, and its `alg` is ES256;
/// 2. a served document's `typ` is `openidvci-issuer-metadata+jwt`;
/// 3. the key comes from the `x5c` leaf, else from the `jwk`;
/// 4. the signature verifies under that key;
/// 5. the payload's claims hold the form's rules.
pub(crate) fn verify(
    jws: &str,
    form: SignedForm,
    credential_issuer: &str,
    now_unix: i64,
) -> Result<Verified, SignedMetadataRefusal> {
    let header = compact::decode_header(jws).map_err(|_| SignedMetadataRefusal::Malformed)?;
    if header.alg != ALGORITHM {
        return Err(SignedMetadataRefusal::Algorithm { alg: header.alg });
    }
    if form == SignedForm::Document && !names_media_type(header.typ.as_deref(), DOCUMENT_TYP) {
        return Err(SignedMetadataRefusal::Typ { typ: header.typ });
    }
    let (key, signer) = match (&header.x5c, &header.jwk) {
        (Some(chain), _) => {
            let leaf =
                x5::leaf_cert_der_from_x5c(&header).map_err(|_| SignedMetadataRefusal::Key)?;
            let key = jose_rs::jwk::cert::public_jwk_from_certificate_der(&leaf)
                .map_err(|_| SignedMetadataRefusal::Key)?;
            (key, SignerKey::Chain(chain.clone()))
        }
        (None, Some(jwk)) => {
            let key: jose_rs::jwk::Jwk =
                serde_json::from_value(jwk.clone()).map_err(|_| SignedMetadataRefusal::Key)?;
            let public = serde_json::to_value(key.to_public_jwk())
                .map_err(|_| SignedMetadataRefusal::Key)?;
            (key, SignerKey::Jwk(public))
        }
        (None, None) => return Err(SignedMetadataRefusal::NoKey),
    };
    let payload =
        compact::verify_with_jwk(&key, jws).map_err(|_| SignedMetadataRefusal::Signature)?;
    let Ok(Value::Object(claims)) = serde_json::from_slice::<Value>(&payload) else {
        return Err(SignedMetadataRefusal::Malformed);
    };
    hold_claims(&claims, form, credential_issuer, now_unix)?;
    Ok(Verified {
        payload,
        claims,
        signer: MetadataSigner(signer),
    })
}

/// The claims' rules: `sub`, `iat`, the validity window, and the member form's `iss` and
/// nesting rule.
fn hold_claims(
    claims: &Map<String, Value>,
    form: SignedForm,
    credential_issuer: &str,
    now_unix: i64,
) -> Result<(), SignedMetadataRefusal> {
    match claims.get("sub").and_then(Value::as_str) {
        Some(sub) if sub == credential_issuer => {}
        sub => {
            return Err(SignedMetadataRefusal::Subject {
                sub: sub.map(str::to_owned),
            });
        }
    }
    date(claims, "iat")?.ok_or(SignedMetadataRefusal::IssuedAt)?;
    // The cast is exact for every second since the epoch below 2^53.
    let now = now_unix as f64;
    if date(claims, "exp")?.is_some_and(|exp| now >= exp + SKEW_SECS) {
        return Err(SignedMetadataRefusal::Expired);
    }
    if date(claims, "nbf")?.is_some_and(|nbf| now + SKEW_SECS < nbf) {
        return Err(SignedMetadataRefusal::NotYetValid);
    }
    if form == SignedForm::Member {
        if !claims.get("iss").is_some_and(Value::is_string) {
            return Err(SignedMetadataRefusal::Issuer);
        }
        if claims.contains_key(MEMBER) {
            return Err(SignedMetadataRefusal::Nested);
        }
    }
    Ok(())
}

/// The claim `name` as a NumericDate (RFC 7519 §2), `None` when absent.
fn date(
    claims: &Map<String, Value>,
    name: &'static str,
) -> Result<Option<f64>, SignedMetadataRefusal> {
    claims
        .get(name)
        .map(|value| {
            value
                .as_f64()
                .ok_or(SignedMetadataRefusal::NotNumericDate { claim: name })
        })
        .transpose()
}

/// Whether `typ` names the media type `application/<subtype>`. RFC 7515 §4.1.9: a recipient
/// "MUST treat it as if "application/" were prepended to any "typ" value not containing a '/'".
/// Media type names compare case-insensitively (RFC 2045 §5.1).
fn names_media_type(typ: Option<&str>, subtype: &str) -> bool {
    typ.is_some_and(|typ| {
        let bare = match typ.split_once('/') {
            None => Some(typ),
            Some((kind, rest)) => kind.eq_ignore_ascii_case("application").then_some(rest),
        };
        bare.is_some_and(|bare| bare.eq_ignore_ascii_case(subtype))
    })
}
