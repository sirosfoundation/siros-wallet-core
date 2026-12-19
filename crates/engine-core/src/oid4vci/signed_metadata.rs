//! Signed Credential Issuer Metadata. The engine verifies the JWS (RFC 7515 §5.2) and the claims
//! OpenID4VCI requires before it reads a value of the payload. Two forms carry a signature:
//! - a document served under a media type of [`MEDIA_TYPES`] (OpenID4VCI 1.0 §12.2.2, §12.2.3);
//! - the `signed_metadata` member of a JSON document (OpenID4VCI draft 13 §11.2.3).
//!
//! 1.0 §12.2.3: "the Wallet MUST establish trust in the signer of the metadata. Otherwise, the
//! Wallet MUST reject the signed metadata." The key the signature verified under is the key
//! material of that trust decision.
//!
//! §12.2.3 names the header members that convey the key: "using JOSE header parameters like x5c,
//! kid or trust_chain". The engine reads `x5c`, `jwk`, `kid` and `trust_chain`. It fetches no key
//! by URL: `x5u` (RFC 7515 §4.1.5) and `jku` (§4.1.2) are none of §12.2.3's examples, and HAIP 1.0
//! §4.1 requires `x5c` alone ("Key resolution to validate the signed Issuer Metadata MUST be
//! supported using the x5c JOSE header parameter"). A header that names its key by them alone
//! is refused as [`SignedMetadataRefusal::NoKey`].
//!
//! A `kid` resolves in one of two key sets. A `signed_metadata` member's `kid` without a
//! `trust_chain` resolves in its document's JWK Set when the document names one, as
//! go-wallet-backend resolves it (`pkg/issuermetadata/resolver.go:672-740`). Any other `kid`
//! resolves in the issuer's federation metadata that the trust decision states. Either key must
//! verify the signature, and the issuer's trust decision then judges that very key.

use engine_ports::{CertificateList, EvaluationEvidence, EvaluationRequest, HttpClient, Pdp};
use jose_rs::jws::{compact, x5};
use jose_rs::JoseHeader;
use serde_json::{Map, Value};
use siros_federation::{FederationMetadata, FederationRefusal, TrustChain};
use siros_openid4vp::jose::{NotPublicJwk, PublicJwk};
use siros_openid4vp::json::Node;

use super::issuer_keys::{JwkSet, KeySource, KeySourceRefusal};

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

/// The Entity Type of a Credential Issuer's federation metadata. OpenID Federation for Wallet
/// Architectures 1.0, draft 06, §6.3: "The OpenID Federation Entity Type Identifier for the
/// Credential Issuer is openid_credential_issuer."
const ISSUER_ENTITY_TYPE: &str = "openid_credential_issuer";

/// The action of the issuer's trust questions. The backend's proxy maps it to the AuthZEN action
/// name, one of its default rules' allowed set; a plain PDP ignores it.
pub(crate) const ISSUER_ACTION: &str = "credential-issuer";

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
    /// The header carries none of `x5c`, `jwk`, `kid` and `trust_chain`, the members the engine
    /// resolves the signer's key from (RFC 7515 §4.1.3, §4.1.4, §4.1.6; OpenID Federation §4.3).
    #[error("the header carries no x5c, jwk, kid or trust_chain")]
    NoKey,
    /// The header carries `trust_chain` without `kid`. OpenID4VCI 1.0 Appendix F.1 of a
    /// `trust_chain` header: "When used for signature verification, the header parameter kid MUST
    /// be present."
    #[error("the header carries trust_chain without kid")]
    TrustChainWithoutKid,
    /// The `kid` or the `trust_chain`, or the federation metadata the trust decision states,
    /// breaks the rule siros-federation's reader holds.
    #[error("{0}")]
    Federation(FederationRefusal),
    /// The key the federation metadata states, or the document's JWK Set names, is no public
    /// JWK (RFC 7517 §4; RFC 7518 §6).
    #[error("the named key: {0}")]
    NotPublicKey(NotPublicJwk),
    /// The JWK Set a member's document names by `jwks` or `jwks_uri` breaks its form, or its
    /// fetch fails.
    #[error("the document's JWK Set: {0}")]
    DocumentKeys(KeySourceRefusal),
    /// No single key of the document's JWK Set is for signing and has the header's `kid`.
    /// go-wallet-backend tries every key of the set then (`resolver.go:702-710`); the engine
    /// judges only the key the `kid` names.
    #[error("no single signing key of the document's JWK Set has kid {kid:?}")]
    DocumentKey {
        /// The header's `kid`.
        kid: String,
    },
    /// The PDP answered that it does not trust the issuer's federation.
    #[error("the PDP does not trust the signer's federation: {reason}")]
    SignerUntrusted {
        /// The PDP's reason, empty when it gave none.
        reason: String,
    },
    /// The PDP failed. The engine fails closed.
    #[error("the PDP failed on the signer's federation: {detail}")]
    TrustService {
        /// The port's error.
        detail: String,
    },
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
    Chain(CertificateList),
    /// The public form of the `jwk` (RFC 7515 §4.1.3).
    Jwk(Map<String, Value>),
    /// The key of the issuer's federation metadata that the `kid` names, and the `trust_chain`
    /// the header carried.
    Federation {
        /// The key, as the trust decision stated it.
        jwk: Map<String, Value>,
        /// The header's `trust_chain`, when it carried one.
        trust_chain: Option<Value>,
    },
}

impl MetadataSigner {
    /// The key material the PDP evaluates: the `x5c` chain as a JSON array of its entries, or
    /// the public JWK as a JSON object.
    #[must_use]
    pub fn key_material(&self) -> Vec<u8> {
        self.evidence().into_slots().0
    }

    pub(crate) fn evidence(&self) -> EvaluationEvidence {
        match &self.0 {
            SignerKey::Chain(chain) => EvaluationEvidence::X5c(chain.clone()),
            SignerKey::Jwk(jwk) | SignerKey::Federation { jwk, .. } => {
                EvaluationEvidence::Jwk(jwk.clone())
            }
        }
    }

    /// The context of the issuer's trust decision: the `trust_chain` a federation signer's
    /// header carried, so the PDP evaluates the key under the same chain. Empty otherwise.
    #[must_use]
    pub fn context(&self) -> Value {
        let mut context = Map::new();
        if let SignerKey::Federation {
            trust_chain: Some(chain),
            ..
        } = &self.0
        {
            context.insert("trust_chain".to_owned(), chain.clone());
        }
        Value::Object(context)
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

/// The ports a `kid` resolves through, and the plain document a member came in.
pub(crate) struct Lookup<'a> {
    /// The PDP of the federation question.
    pub(crate) pdp: &'a dyn Pdp,
    /// The HTTP port of a document's `jwks_uri`.
    pub(crate) http: &'a dyn HttpClient,
    /// Whether plain http is allowed for that fetch.
    pub(crate) allow_plaintext: bool,
    /// A member's plain document, without the member. `None` for a served document.
    pub(crate) document: Option<&'a Map<String, Value>>,
}

/// Verifies a signed metadata of `form` for the Credential Issuer `credential_issuer` at
/// `now_unix`, in RFC 7515 §5.2's order:
/// 1. the header parses, and its `alg` is ES256;
/// 2. a served document's `typ` is `openidvci-issuer-metadata+jwt`;
/// 3. the key comes from the `x5c` leaf, else from the `jwk`, else from the `kid`:
///    - a member's `kid` without `trust_chain`, whose document names a JWK Set, names a key of
///      that set ([`document_key`]);
///    - any other `kid` names a key of the federation metadata ([`federation_key`]);
/// 4. the signature verifies under that key;
/// 5. the payload's claims hold the form's rules.
pub(crate) async fn verify(
    jws: &str,
    form: SignedForm,
    credential_issuer: &str,
    now_unix: i64,
    lookup: &Lookup<'_>,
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
            (
                key,
                SignerKey::Chain(
                    CertificateList::new(chain.clone()).ok_or(SignedMetadataRefusal::Key)?,
                ),
            )
        }
        (None, Some(jwk)) => {
            let key: jose_rs::jwk::Jwk =
                serde_json::from_value(jwk.clone()).map_err(|_| SignedMetadataRefusal::Key)?;
            let Value::Object(public) = serde_json::to_value(key.to_public_jwk())
                .map_err(|_| SignedMetadataRefusal::Key)?
            else {
                return Err(SignedMetadataRefusal::Key);
            };
            (key, SignerKey::Jwk(public))
        }
        (None, None) => {
            let document_keys = lookup.document.filter(|document| {
                document.contains_key("jwks") || document.contains_key("jwks_uri")
            });
            match (
                &header.kid,
                header.extra.contains_key("trust_chain"),
                document_keys,
            ) {
                (Some(kid), false, Some(document)) => document_key(kid, document, lookup).await?,
                _ => federation_key(&header, credential_issuer, lookup.pdp).await?,
            }
        }
    };
    // RFC 7517 §4.4. A signer key pinned to another algorithm cannot
    // authenticate this document, regardless of where the key was found.
    if key.alg.as_deref().is_some_and(|alg| alg != header.alg) {
        return Err(SignedMetadataRefusal::Key);
    }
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

/// The key of the issuer's federation metadata that the header's `kid` names. The PDP verifies
/// the Trust Chain, as it does for siros-federation's `openid_federation` prefix; the engine holds
/// no chain verifier.
/// 1. `trust_chain`, when present, is a non-empty array of strings ([`TrustChain::read`]).
/// 2. `kid` is present and non-empty. Appendix F.1 requires it beside a `trust_chain`.
/// 3. The PDP receives the issuer's trust question: the issuer as the subject, the `kid` as the
///    key material, the action `credential-issuer`, and the `trust_chain` in the context. Without
///    a chain, the trust service resolves the issuer's own from its Entity Identifier.
/// 4. A trusted answer states the issuer's federation metadata ([`FederationMetadata::read`]).
///    OpenID Federation for Wallet Architectures draft 06 §6.3.1: when a trust framework requires
///    the issuer to sign its metadata, "the public key material used to verify that signature
///    SHOULD be provided in the jwks parameter" of that metadata.
/// 5. The `kid` names one signing key of its `jwks` ([`FederationMetadata::signing_key`]), and
///    the key is public ([`PublicJwk::parse`]).
///
/// The signature must still verify under the key before the metadata counts.
async fn federation_key(
    header: &JoseHeader,
    credential_issuer: &str,
    pdp: &dyn Pdp,
) -> Result<(jose_rs::jwk::Jwk, SignerKey), SignedMetadataRefusal> {
    let trust_chain = header
        .extra
        .get("trust_chain")
        .map(|chain| {
            TrustChain::read(&core_node(chain)?)
                .map(|_| chain.clone())
                .map_err(SignedMetadataRefusal::Federation)
        })
        .transpose()?;
    let kid = match header.kid.as_deref() {
        Some("") => return Err(SignedMetadataRefusal::Federation(FederationRefusal::Kid)),
        Some(kid) => kid,
        None if trust_chain.is_some() => return Err(SignedMetadataRefusal::TrustChainWithoutKid),
        None => return Err(SignedMetadataRefusal::NoKey),
    };
    let mut context = Map::new();
    if let Some(chain) = &trust_chain {
        context.insert("trust_chain".to_owned(), chain.clone());
    }
    let answer = pdp
        .evaluate(EvaluationRequest {
            subject: credential_issuer.to_owned(),
            evidence: EvaluationEvidence::Kid(kid.to_owned()),
            resource_type: Some(ISSUER_ACTION.to_owned()),
            context: Value::Object(context),
        })
        .await
        .map_err(|err| SignedMetadataRefusal::TrustService {
            detail: err.to_string(),
        })?;
    if !answer.trusted {
        return Err(SignedMetadataRefusal::SignerUntrusted {
            reason: answer.decision.unwrap_or_default(),
        });
    }
    // A context that is no object states no metadata.
    let decision = match &answer.context {
        Some(context @ Value::Object(_)) => Some(core_node(context)?),
        Some(_) | None => None,
    };
    let stated = FederationMetadata::read(
        decision.as_ref().and_then(Node::as_object),
        credential_issuer,
        ISSUER_ENTITY_TYPE,
    )
    .map_err(SignedMetadataRefusal::Federation)?;
    let node = stated
        .signing_key(Some(kid))
        .map_err(SignedMetadataRefusal::Federation)?;
    let (key, jwk) = public_key(node.clone())?;
    Ok((key, SignerKey::Federation { jwk, trust_chain }))
}

/// The key of a member's document's JWK Set that the header's `kid` names, as go-wallet-backend
/// resolves it (`pkg/issuermetadata/resolver.go:672-740`): the set is the document's `jwks`,
/// else its `jwks_uri`, fetched (`resolver.go:997-1018`).
/// - The set is a JWK Set ([`JwkSet::parse`]); a fetch holds the issuer metadata's rules.
/// - One key of the set has the `kid` and is for signing: its `use` is no `enc` (RFC 7517 §4.2).
/// - The key is public ([`PublicJwk::parse`]).
///
/// The signer names this key in its own document, which no trust decision established. The
/// signature must verify under it, and the issuer's trust decision then judges exactly this key
/// as the signer.
async fn document_key(
    kid: &str,
    document: &Map<String, Value>,
    lookup: &Lookup<'_>,
) -> Result<(jose_rs::jwk::Jwk, SignerKey), SignedMetadataRefusal> {
    let set = match (document.get("jwks"), document.get("jwks_uri")) {
        (Some(jwks), _) => JwkSet::parse(KeySource::Jwks, jwks),
        (None, Some(uri)) => JwkSet::fetch(lookup.http, uri, lookup.allow_plaintext).await,
        (None, None) => return Err(SignedMetadataRefusal::NoKey),
    }
    .map_err(SignedMetadataRefusal::DocumentKeys)?;
    let named: Vec<&Value> = set
        .keys()
        .iter()
        .filter(|key| {
            key.get("kid").and_then(Value::as_str) == Some(kid)
                && key.get("use").and_then(Value::as_str) != Some("enc")
        })
        .collect();
    let [named] = named.as_slice() else {
        return Err(SignedMetadataRefusal::DocumentKey {
            kid: kid.to_owned(),
        });
    };
    let (key, jwk) = public_key(core_node(named)?)?;
    Ok((key, SignerKey::Jwk(jwk)))
}

/// A named key, refused unless it is a public JWK, as jose-rs verifies with it and as JSON.
fn public_key(
    node: Node<'static>,
) -> Result<(jose_rs::jwk::Jwk, Map<String, Value>), SignedMetadataRefusal> {
    let public = PublicJwk::parse(node).map_err(SignedMetadataRefusal::NotPublicKey)?;
    let jwk: Map<String, Value> =
        serde_json::from_str(&Node::Object(public.object().clone()).written_compact())
            .map_err(|_| SignedMetadataRefusal::Key)?;
    let key: jose_rs::jwk::Jwk = serde_json::from_value(Value::Object(jwk.clone()))
        .map_err(|_| SignedMetadataRefusal::Key)?;
    Ok((key, jwk))
}

/// A JSON value as the core's reader reads it.
fn core_node(value: &Value) -> Result<Node<'static>, SignedMetadataRefusal> {
    Node::parse(&value.to_string())
        .map(Node::into_owned)
        .map_err(|_| SignedMetadataRefusal::Malformed)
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
