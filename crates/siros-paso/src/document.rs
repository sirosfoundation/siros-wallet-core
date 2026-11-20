//! The PaSO document a credential's registration holds under [`DOCUMENT`]: the issuer's signed
//! credential metadata (Proof Metadata §4) as the wallet verified it at issuance, with the JWT's
//! integrity value, the credential's type and its issuer's key material. Reading it parses each
//! transaction type's metadata once ([`Listed`]).
//!
//! `{"integrity": SRI, "type": the credential type, "issuer": {"iss", "keys": {kid: JWK}} or
//! {"iss", "x5c": {"root", "subject"}}, "transaction_data_types": {type: metadata},
//! "risk_signals_encryption_keys"?: {"keys": [JWK]}}`: the issuer's published key set, or the
//! credential's own `x5c` chain as the wallet verified it at issuance, its root certificate and
//! its leaf's Subject each a base64 DER (Proof Metadata §7 step 6).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use siros_explain::Explain;
use siros_openid4vp::json::{JsonError, Node, Object};
use siros_openid4vp::request::{AgreeableKey, Agreements, ContentEncryption};
use siros_openid4vp::sri::Integrity;

use crate::labels::LabelLimits;
use crate::outcome::Outcome;
use crate::render::Typed;
use crate::rulebook::PasoType;

/// The key of the PaSO document in a credential's registration.
pub const DOCUMENT: &str = "paso";

/// A PaSO document that is none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum DocumentError {
    /// The document is no UTF-8.
    #[error("the PaSO document is not UTF-8")]
    #[explain(id = "document.not_utf8")]
    NotUtf8,
    /// The document is no JSON with unique member names.
    #[error(transparent)]
    Json(#[from] JsonError),
    /// A member is absent or of another kind.
    #[error("the PaSO document's {member} is absent or malformed")]
    #[explain(id = "document.member")]
    Member {
        /// The member.
        member: &'static str,
    },
}

/// The bytes a document's `issuer.x5c.root` decodes to, which Proof Metadata §7 step 6 compares
/// byte for byte with the anchor's DER: bytes that are no DER equal no anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRoot(Vec<u8>);

impl ChainRoot {
    /// The bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The bytes a document's `issuer.x5c.subject` decodes to, which Proof Metadata §7 step 6
/// compares byte for byte with the leaf's Subject: bytes that are no DER equal no Subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSubject(Vec<u8>);

impl ChainSubject {
    /// The bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The credential issuer's key material, which an ad-hoc metadata JWT verifies under (Proof
/// Metadata §5.3 step 3) and binds to (§7 step 6).
#[derive(Debug, Clone)]
pub enum Issuer<'d> {
    /// Keys published in a key set, each a public JWK under its `kid`.
    KeySet {
        /// The Credential Issuer Identifier.
        iss: &'d str,
        /// The keys by `kid`.
        keys: &'d Object<'d>,
    },
    /// Keys certified by an x5c chain: the credential's own.
    Chain {
        /// The Credential Issuer Identifier.
        iss: &'d str,
        /// The chain's root certificate.
        root: ChainRoot,
        /// The leaf certificate's Subject.
        subject: ChainSubject,
    },
}

impl<'d> Issuer<'d> {
    /// The Credential Issuer Identifier.
    #[must_use]
    pub const fn iss(&self) -> &'d str {
        match self {
            Self::KeySet { iss, .. } | Self::Chain { iss, .. } => iss,
        }
    }
}

/// A transaction type the signed credential metadata lists, read with the document.
#[derive(Debug, Clone)]
pub struct Listed<'d> {
    /// The type.
    pub kind: PasoType<'d>,
    /// Its metadata as written, which its risk signals read (Risk Signals §4).
    pub given: &'d Node<'d>,
    /// Its metadata parsed under Proof Metadata §3.3's limits, or the rule it breaks, which
    /// keeps every entry of the type from rendering with it.
    pub typed: Result<Typed<'d>, Outcome>,
}

/// A credential's PaSO document, read.
#[derive(Debug, Clone)]
pub struct PasoDocument<'d> {
    /// The [W3C.SRI] integrity value of its signed credential metadata JWT (Core §6.1
    /// `metadata_integrity`).
    pub integrity: Integrity,
    /// The credential's type: its `vct` or its doctype.
    pub credential_type: &'d str,
    /// Its issuer's key material.
    pub issuer: Issuer<'d>,
    types: Vec<Listed<'d>>,
    keys: &'d [Node<'d>],
}

impl<'d> PasoDocument<'d> {
    /// The document's JSON from the registration's bytes.
    pub fn json(bytes: &'d [u8]) -> Result<Node<'d>, DocumentError> {
        let text = std::str::from_utf8(bytes).map_err(|_| DocumentError::NotUtf8)?;
        Ok(Node::parse(text)?)
    }

    /// Reads the document, each listed type's metadata parsed. A member of
    /// `transaction_data_types` outside `urn:paso:sca:` names no type an entry requests of the
    /// PaSO profile, which keeps none.
    pub fn read(node: &'d Node<'d>) -> Result<Self, DocumentError> {
        let text = |name: &'static str| {
            node.get(name)
                .and_then(Node::as_str)
                .ok_or(DocumentError::Member { member: name })
        };
        let issuer = node
            .get("issuer")
            .ok_or(DocumentError::Member { member: "issuer" })?;
        let iss = issuer
            .get("iss")
            .and_then(Node::as_str)
            .ok_or(DocumentError::Member {
                member: "issuer.iss",
            })?;
        let decoded = |chain: &Node<'_>, name: &'static str, member: &'static str| {
            chain
                .get(name)
                .and_then(Node::as_str)
                .and_then(|text| STANDARD.decode(text).ok())
                .ok_or(DocumentError::Member { member })
        };
        let issuer = match (issuer.get("x5c"), issuer.get("keys")) {
            (Some(chain), _) => Issuer::Chain {
                iss,
                root: ChainRoot(decoded(chain, "root", "issuer.x5c.root")?),
                subject: ChainSubject(decoded(chain, "subject", "issuer.x5c.subject")?),
            },
            (None, Some(Node::Object(keys))) => Issuer::KeySet { iss, keys },
            (None, _) => {
                return Err(DocumentError::Member {
                    member: "issuer.keys",
                });
            }
        };
        let keys = match node.get("risk_signals_encryption_keys") {
            None => &[][..],
            Some(published) => match published.get("keys") {
                None => &[][..],
                Some(keys) => keys.as_array().ok_or(DocumentError::Member {
                    member: "risk_signals_encryption_keys.keys",
                })?,
            },
        };
        Ok(Self {
            integrity: Integrity::parse(text("integrity")?).map_err(|_| DocumentError::Member {
                member: "integrity",
            })?,
            credential_type: text("type")?,
            issuer,
            types: listed(
                node.get("transaction_data_types")
                    .and_then(Node::as_object)
                    .ok_or(DocumentError::Member {
                        member: "transaction_data_types",
                    })?,
                LabelLimits::PASO,
                |name| PasoType::parse(name).ok(),
            ),
            keys,
        })
    }

    /// The type the signed credential metadata lists.
    #[must_use]
    pub fn metadata(&self, kind: &PasoType<'_>) -> Option<&Listed<'d>> {
        self.types
            .iter()
            .find(|listed| listed.kind.as_str() == kind.as_str())
    }

    /// Risk Signals §7.3: the first published key, `use` `enc` with a `kid` and an `alg`, that
    /// the wallet can agree a key with: an ECDH-ES agreement (RFC 7518 §4.6) on an `EC` curve
    /// of RFC 7518 §6.2.1.1 or an `OKP` curve of RFC 8037 §2, which `sealer`, when given, states
    /// with §7.6's A256GCM. `sealer` is the statement of the module that seals a JWE to it
    /// (`Haip::agreements`).
    #[must_use]
    pub fn encryption_key(&self, sealer: Option<&Agreements>) -> Option<AgreeableKey<'d>> {
        self.keys.iter().find_map(|key| {
            let usable =
                key.get("use") == Some(&Node::String("enc".into())) && key.get("alg").is_some();
            usable
                .then(|| AgreeableKey::of(key))
                .flatten()
                .filter(|agreeable| agrees(key, agreeable))
                .filter(|agreeable| {
                    sealer.is_none_or(|sealer| {
                        agreeable.alg().is_some_and(|alg| {
                            sealer.admits(agreeable.curve(), alg, ContentEncryption::A256GCM)
                        })
                    })
                })
        })
    }
}

/// The types of `transaction_data_types` that `kind` identifies, each metadata parsed under
/// `limits`.
pub(crate) fn listed<'d>(
    types: &'d Object<'d>,
    limits: LabelLimits,
    kind: impl Fn(&'d str) -> Option<PasoType<'d>>,
) -> Vec<Listed<'d>> {
    types
        .members()
        .iter()
        .filter_map(|member| {
            let kind = kind(&member.name)?;
            let typed = Typed::parse(&kind, &member.value, limits);
            Some(Listed {
                kind,
                given: &member.value,
                typed,
            })
        })
        .collect()
}

/// The ECDH-ES key agreements of RFC 7518 §4.6.
const AGREEMENTS: [&str; 4] = [
    "ECDH-ES",
    "ECDH-ES+A128KW",
    "ECDH-ES+A192KW",
    "ECDH-ES+A256KW",
];

/// The curves of RFC 7518 §6.2.1.1 (`EC`) and RFC 8037 §2's ECDH curves (`OKP`).
const CURVES: [(&str, &str); 5] = [
    ("EC", "P-256"),
    ("EC", "P-384"),
    ("EC", "P-521"),
    ("OKP", "X25519"),
    ("OKP", "X448"),
];

/// Whether the wallet agrees a key with the JWK: its `alg` an ECDH-ES agreement and its key type
/// and curve one of [`CURVES`].
fn agrees(jwk: &Node<'_>, key: &AgreeableKey<'_>) -> bool {
    let kty = jwk.get("kty").and_then(Node::as_str);
    key.alg()
        .is_some_and(|alg| AGREEMENTS.contains(&alg.as_str()))
        && CURVES
            .iter()
            .any(|(t, crv)| kty == Some(*t) && key.curve().as_str() == *crv)
}
