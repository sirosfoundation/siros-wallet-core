//! Proof Metadata §4 to §8: the signed credential metadata JWT, ported from `main`'s
//! `siros-transaction-data` sources (`signed.rs`, `paso.rs`, `held.rs`). The wallet holds the JWT
//! in its signed form and verifies it each time it loads it (§6). A JWT that fails a step of §7
//! or §8 is invalid, and the wallet excludes the credential (§7); it never reads the JWT's
//! metadata. A JWT that verifies gives the PaSO document a credential's registration holds under
//! [`DOCUMENT`](crate::document::DOCUMENT) ([`SignedDocument`]).
//!
//! An ad-hoc metadata JWT shares §7's steps 1 to 6 (§5.3); `steps` is their one implementation.

use std::borrow::Cow;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use siros_explain::Explain;
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::jose::{CompactJws, JwsError, PublicJwk, VerificationKey};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::known_object;
use siros_openid4vp::plugins::JsonText;
use siros_x509::X5c;

use crate::document::{ChainRoot, ChainSubject, Issuer};
use crate::modules::IssuerTrust;

/// The `typ` of a signed credential metadata JWT (§4).
pub const TYP: &str = "credential-metadata+jwt";

/// The key of the document a credential's registration holds for its signed metadata, as the
/// wallet keeps it (§6): `{"jwt": the JWT as served, "served_from": the URL that served it
/// (§8), "iss": the Credential Issuer Identifier, "keys"?: the issuer's key set, each public JWK
/// under its `kid`}`. A credential without `keys` binds the JWT to its own x5c chain.
pub const DOCUMENT: &str = "paso.jwt";

/// The held signed metadata of a credential's registration ([`DOCUMENT`]).
#[derive(Debug, Clone)]
pub struct Held<'h> {
    /// The JWT as served.
    pub jwt: &'h str,
    /// The URL that served it.
    pub served_from: &'h str,
    /// The Credential Issuer Identifier.
    pub iss: &'h str,
    /// The issuer's key set; `None` for an issuer whose keys the credential's chain certifies.
    pub keys: Option<&'h Object<'h>>,
}

/// A held document outside [`DOCUMENT`]'s form: the wallet's own data, which it cannot read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[error("the held signed metadata's {member} is absent or malformed")]
#[explain(id = "signed.held")]
pub struct HeldError {
    /// The member.
    member: &'static str,
}

impl<'h> Held<'h> {
    /// The held document's members, read from its JSON.
    ///
    /// # Errors
    ///
    /// [`HeldError`]: a member is absent or of another kind.
    pub fn read(node: &'h Node<'h>) -> Result<Self, HeldError> {
        let text = |member: &'static str| {
            node.get(member)
                .and_then(Node::as_str)
                .ok_or(HeldError { member })
        };
        let keys = match node.get("keys") {
            None => None,
            Some(keys) => Some(keys.as_object().ok_or(HeldError { member: "keys" })?),
        };
        Ok(Self {
            jwt: text("jwt")?,
            served_from: text("served_from")?,
            iss: text("iss")?,
            keys,
        })
    }
}

/// The device-signed namespace of Core §6.3, which no `sub` names (§7 step 6).
const SCA_NAMESPACE: &str = "urn:paso:sca:1";

/// The wallet's modules a metadata JWT verifies through: the metadata JWTs' signature check
/// ([`crate::modules::MetadataSignatures`]), the trust store of credential issuers, and the
/// clock.
#[derive(Clone, Copy)]
pub struct Modules<'m> {
    /// The signature verification (step 2).
    pub signatures: &'m dyn crate::modules::MetadataSignatures,
    /// The trust store of credential issuers (step 3).
    pub trust: &'m dyn IssuerTrust,
    /// The time `exp` is read at (step 5).
    pub now: Timestamp,
}

/// A step of §7's steps 1 to 6 a metadata JWT fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// Step 1: the `typ`, as written when present.
    Typ(Option<String>),
    /// Step 3, x5c-based keys: no `x5c` chain, or a chain without a path to the trust store.
    Untrusted,
    /// Step 3, key-set keys: no `kid` of the issuer's key set, or a chain (§4: "`x5c` SHALL NOT
    /// be used").
    UnknownKey,
    /// Step 2: the signature, or an `alg` the verifying module does not verify.
    Signature,
    /// Step 4: `iss`.
    Issuer,
    /// Step 5: `exp` passed, or no integer `exp` (§4, §5.2).
    Expired,
    /// Step 6: `sub` and `format`, or `sub` naming Core §6.3's namespace.
    Binding,
    /// Step 6, x5c-based keys: the chain's root or its leaf's Subject.
    ForeignChain,
    /// §4 and §5.2: no `iat`, which both JWTs hold, REQUIRED.
    Iat,
}

/// What a metadata JWT binds to (§7 step 6): the credential issuer's key material, the
/// credential's type and its format.
pub(crate) struct Bound<'b> {
    pub(crate) issuer: &'b Issuer<'b>,
    pub(crate) credential_type: &'b str,
    pub(crate) format: &'b str,
}

/// §7's steps 1 to 6 over a JWS of type `typ` and its payload, in order; step 3 finds the key
/// step 2 verifies under, so a key that fails step 3 is refused before the signature is checked.
/// Then the payload's `iat`, REQUIRED in the signed credential metadata JWT (§4) and in the
/// ad-hoc metadata JWT (§5.2): a NumericDate, which no step compares with the clock.
///
/// With x5c-based keys, a `kid` beside the chain names no key and stays unread: §4 forbids an
/// `x5c` beside a key set's `kid` alone.
pub(crate) fn steps(
    jws: &CompactJws<'_>,
    payload: &Node<'_>,
    typ: &str,
    bound: &Bound<'_>,
    modules: Modules<'_>,
) -> Result<(), Step> {
    let header = jws.header();
    if header.typ().map(|written| written.as_str()) != Some(typ) {
        return Err(Step::Typ(
            header.typ().map(|written| written.as_str().to_owned()),
        ));
    }
    let x5c = header.member("x5c").is_some();
    let kid = header.kid();
    let (key, foreign) = match bound.issuer {
        Issuer::Chain { root, subject, .. } => {
            if !x5c {
                return Err(Step::Untrusted);
            }
            let chain = X5c::of(header).map_err(|_| Step::Untrusted)?;
            let anchor = modules
                .trust
                .anchor(&chain, modules.now)
                .ok_or(Step::Untrusted)?;
            let key = chain.leaf().key().map_err(|_| Step::Untrusted)?;
            let leaf = chain.leaf().subject().map_err(|_| Step::Untrusted)?;
            (key, anchor.der() != root.bytes() || leaf != subject.bytes())
        }
        Issuer::KeySet { keys, .. } => {
            let jwk = kid
                .filter(|_| !x5c)
                .and_then(|kid| keys.get(kid.as_str()))
                .ok_or(Step::UnknownKey)?;
            let jwk = PublicJwk::parse(jwk.clone()).map_err(|_| Step::UnknownKey)?;
            (VerificationKey::of(jwk), false)
        }
    };
    let signed = jws.signed();
    if !modules.signatures.verifies().accepts(header.alg())
        || modules.signatures.verify(&key, &signed).is_err()
    {
        return Err(Step::Signature);
    }
    let text = |name: &str| payload.get(name).and_then(Node::as_str);
    if text("iss") != Some(bound.issuer.iss()) {
        return Err(Step::Issuer);
    }
    let live = match payload.get("exp") {
        Some(Node::Number(exp)) if exp.is_integer() => {
            exp.as_u64().is_some_and(|exp| modules.now.0 < exp)
        }
        _ => false,
    };
    if !live {
        return Err(Step::Expired);
    }
    if text("sub") == Some(SCA_NAMESPACE)
        || text("sub") != Some(bound.credential_type)
        || text("format") != Some(bound.format)
    {
        return Err(Step::Binding);
    }
    if foreign {
        return Err(Step::ForeignChain);
    }
    match payload.get("iat") {
        Some(Node::Number(iat)) if iat.to_double().is_some_and(f64::is_finite) => Ok(()),
        _ => Err(Step::Iat),
    }
}

/// Why a signed credential metadata JWT is invalid (§7, §8). The wallet excludes the credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum SignedFailure {
    /// No compact JWS (RFC 7515 §7.1).
    #[error(transparent)]
    Jws(#[from] JwsError),
    /// The payload is no JSON object with unique member names.
    #[error("the payload is not a JSON object")]
    #[explain(id = "signed.not_object")]
    NotObject,
    /// Step 1: the `typ`.
    #[error("typ {typ:?}")]
    #[explain(id = "signed.typ")]
    Typ {
        /// The `typ` as written, when present.
        typ: Option<String>,
    },
    /// Step 2: the signature, or an `alg` the verifying module does not verify.
    #[error("the signature does not verify")]
    #[explain(id = "signed.signature")]
    Signature,
    /// Step 3, x5c-based keys: no `x5c` chain, or a chain without a path to the wallet's trust
    /// store.
    #[error("no x5c chain to the wallet's trust store")]
    #[explain(id = "signed.untrusted")]
    Untrusted,
    /// Step 3, key-set keys: no `kid` of the credential issuer's key set, or a chain (§4).
    #[error("signed by no key of the credential issuer's key set")]
    #[explain(id = "signed.unknown_key")]
    UnknownKey,
    /// Step 6: the credential's own chain reads no root of the wallet's trust store, so it binds
    /// no JWT.
    #[error("the credential's own chain has no path to the wallet's trust store")]
    #[explain(id = "signed.credential_chain")]
    CredentialChain,
    /// Step 4: `iss`.
    #[error("iss is not the credential's issuer")]
    #[explain(id = "signed.issuer")]
    Issuer,
    /// Step 5: `exp` passed, or no integer `exp` (§4).
    #[error("expired, or no integer exp")]
    #[explain(id = "signed.expired")]
    Expired,
    /// Step 6: `sub` and `format` are not the credential's type and format, or `sub` names Core
    /// §6.3's namespace.
    #[error("sub and format are not the credential's type and format")]
    #[explain(id = "signed.binding")]
    Binding,
    /// Step 6, x5c-based keys: the chain's root or its leaf's Subject is not the credential's.
    #[error("the chain's root or leaf subject is not the credential's")]
    #[explain(id = "signed.foreign_chain")]
    ForeignChain,
    /// §8: `credential_metadata_uri` is not the URL that served the JWT.
    #[error("credential_metadata_uri is not the URL that served the JWT")]
    #[explain(id = "signed.uri")]
    Uri,
    /// §4 and §3: a REQUIRED member is absent or of another kind.
    #[error("{member} is absent or malformed")]
    #[explain(id = "signed.member")]
    Member {
        /// The member.
        member: &'static str,
    },
}

impl From<Step> for SignedFailure {
    fn from(step: Step) -> Self {
        match step {
            Step::Typ(typ) => Self::Typ { typ },
            Step::Untrusted => Self::Untrusted,
            Step::UnknownKey => Self::UnknownKey,
            Step::Signature => Self::Signature,
            Step::Issuer => Self::Issuer,
            Step::Expired => Self::Expired,
            Step::Binding => Self::Binding,
            Step::ForeignChain => Self::ForeignChain,
            Step::Iat => Self::Member { member: "iat" },
        }
    }
}

/// The credential issuer's keys a credential's metadata JWT verifies under (§4, §7 step 3).
#[derive(Debug, Clone, Copy)]
pub enum CredentialKeys<'c> {
    /// The credential's own x5c chain, each certificate DER, the leaf first: the JWT's chain
    /// ends at its root, and its leaf has the Subject of the credential's leaf.
    Chain(&'c [&'c [u8]]),
    /// The issuer's published key set, each public JWK under its `kid`: the set that verifies
    /// the credential.
    KeySet(&'c Object<'c>),
}

/// The credential a metadata JWT binds to (§7 steps 4 and 6).
#[derive(Debug, Clone, Copy)]
pub struct HeldCredential<'c> {
    /// The Credential Issuer Identifier.
    pub iss: &'c str,
    /// Its type: an SD-JWT VC's `vct`, an mdoc's `docType`.
    pub credential_type: &'c str,
    /// Its Credential Format Identifier.
    pub format: &'c str,
    /// Its issuer's keys.
    pub keys: CredentialKeys<'c>,
}

/// The PaSO document a verified JWT gives: `{"integrity", "type", "issuer",
/// "transaction_data_types", "risk_signals_encryption_keys"?}` ([`crate::document`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDocument(Vec<u8>);

impl SignedDocument {
    /// The document's bytes, which a registration holds under
    /// [`DOCUMENT`](crate::document::DOCUMENT).
    #[must_use]
    pub fn content(&self) -> &[u8] {
        &self.0
    }
}

/// The signed credential metadata JWT `jwt`, served from `served_from`, verified for the
/// credential: §7's steps in order, then §8's `credential_metadata_uri`; the PaSO document of its
/// metadata. `integrity` is the JWT's W3C SRI SHA-256 value (Core §6.1 `metadata_integrity`).
///
/// # Errors
///
/// [`SignedFailure`]: the first step the JWT fails.
pub fn verify(
    jwt: &str,
    served_from: &str,
    credential: &HeldCredential<'_>,
    modules: Modules<'_>,
) -> Result<SignedDocument, SignedFailure> {
    let jws = CompactJws::parse(jwt)?;
    let payload = Node::parse(jws.payload()).map_err(|_| SignedFailure::NotObject)?;
    if payload.as_object().is_none() {
        return Err(SignedFailure::NotObject);
    }
    let issuer = issuer(credential, modules)?;
    steps(
        &jws,
        &payload,
        TYP,
        &Bound {
            issuer: &issuer,
            credential_type: credential.credential_type,
            format: credential.format,
        },
        modules,
    )?;
    if payload
        .get("credential_metadata_uri")
        .and_then(Node::as_str)
        != Some(served_from)
    {
        return Err(SignedFailure::Uri);
    }
    let metadata = payload
        .get("credential_metadata")
        .filter(|metadata| metadata.as_object().is_some())
        .ok_or(SignedFailure::Member {
            member: "credential_metadata",
        })?;
    let types = metadata
        .get("transaction_data_types")
        .filter(|types| types.as_object().is_some())
        .ok_or(SignedFailure::Member {
            member: "credential_metadata.transaction_data_types",
        })?;
    let integrity = format!("sha256-{}", STANDARD.encode(Sha256::digest(jwt.as_bytes())));
    let issuer = match &issuer {
        Issuer::KeySet { iss, keys } => known_object! {
            "iss" => Some(text(iss)),
            "keys" => Some(Node::Object((*keys).clone())),
        },
        Issuer::Chain { iss, root, subject } => known_object! {
            "iss" => Some(text(iss)),
            "x5c" => Some(Node::Object(known_object! {
                "root" => Some(Node::String(Cow::Owned(STANDARD.encode(root.bytes())))),
                "subject" => Some(Node::String(Cow::Owned(STANDARD.encode(subject.bytes())))),
            })),
        },
    };
    let document = known_object! {
        "integrity" => Some(Node::String(Cow::Owned(integrity))),
        "type" => Some(text(credential.credential_type)),
        "issuer" => Some(Node::Object(issuer)),
        "transaction_data_types" => Some(types.clone()),
        "risk_signals_encryption_keys" => metadata.get("risk_signals_encryption_keys").cloned(),
    };
    Ok(SignedDocument(
        JsonText::from(&Node::Object(document))
            .as_str()
            .as_bytes()
            .to_vec(),
    ))
}

/// A string node.
fn text(value: &str) -> Node<'_> {
    Node::String(Cow::Borrowed(value))
}

/// The credential issuer's key material the steps bind to: the key set as published, or the
/// credential's own chain read as its root in the wallet's trust store and its leaf's Subject.
fn issuer<'c>(
    credential: &HeldCredential<'c>,
    modules: Modules<'_>,
) -> Result<Issuer<'c>, SignedFailure> {
    match credential.keys {
        CredentialKeys::KeySet(keys) => Ok(Issuer::KeySet {
            iss: credential.iss,
            keys,
        }),
        CredentialKeys::Chain(certificates) => {
            let chain = X5c::from_der(certificates.iter().copied())
                .map_err(|_| SignedFailure::CredentialChain)?;
            let root = modules
                .trust
                .anchor(&chain, modules.now)
                .ok_or(SignedFailure::CredentialChain)?;
            let subject = chain
                .leaf()
                .subject()
                .map_err(|_| SignedFailure::CredentialChain)?;
            Ok(Issuer::Chain {
                iss: credential.iss,
                root: ChainRoot(root.der().to_vec()),
                subject: ChainSubject(subject),
            })
        }
    }
}
