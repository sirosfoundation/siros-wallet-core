// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Wallet-local registrations. Keep the parsed credential across display changes and
//! the encoded forms across requests. Refresh issuer facts, validity and availability
//! for every use, including the check after authentication.

use engine_ports::StoredCredential;
use indexmap::IndexMap;
use rustc_hash::{FxBuildHasher, FxHashMap};
use sha2::{Digest, Sha256};
use siros_openid4vp::ids::{CredentialId, CredentialType, InvalidId};
use siros_openid4vp::json::JsonError;
use siros_openid4vp::rows::HttpsUrl;
use siros_openid4vp::wallet::Holder;
use siros_syntax::{Entry, Keyed};
use siros_ts12::document::FetchedDocument;

use super::{Forms, Parsed, Prepared, ProjectionError, Provisioned, Registrar, Resolved};

/// Host-fetched metadata for a registration pass. Type documents retain the original
/// bytes for integrity checks. TS12 accepts only its two display document kinds.
pub struct Documents {
    types: FxHashMap<String, Vec<u8>>,
    pub(super) transactions: Keyed<HttpsUrl, FetchedDocument>,
    revision: Revision,
}

impl Default for Documents {
    fn default() -> Self {
        Self {
            types: FxHashMap::default(),
            transactions: Keyed::empty(),
            revision: Revision::default(),
        }
    }
}

impl Documents {
    /// Construct a document set from host-fetched bytes, preserving their integrity.
    ///
    /// # Errors
    /// Unparseable or repeated type identifiers, URLs or invalid TS12 documents.
    pub fn from_bytes(
        types: impl IntoIterator<Item = (String, Vec<u8>)>,
        transactions: impl IntoIterator<Item = (String, Vec<u8>)>,
    ) -> Result<Self, &'static str> {
        let types = types
            .into_iter()
            .map(|(key, value)| {
                CredentialType::parse(key)
                    .map(|key| Entry::new(key, value))
                    .map_err(|_| "invalid credential type")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let transactions = transactions
            .into_iter()
            .map(|(key, value)| {
                HttpsUrl::parse(&key)
                    .map(|key| Entry::new(key, value))
                    .map_err(|_| "invalid metadata URL")
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(
            Keyed::new(types).map_err(|_| "duplicate credential type")?,
            Keyed::new(transactions).map_err(|_| "duplicate metadata URL")?,
        )
        .map_err(|_| "invalid transaction display document")
    }

    /// Supply original type documents by VCT and TS12 display documents by HTTPS URL.
    ///
    /// # Errors
    /// A fetched display document must be JSON with unique member names.
    pub fn new(
        types: Keyed<CredentialType<'static>, Vec<u8>>,
        transactions: Keyed<HttpsUrl, Vec<u8>>,
    ) -> Result<Self, JsonError> {
        if types.entries().is_empty() && transactions.entries().is_empty() {
            return Ok(Self::default());
        }
        let mut digest = Sha256::new();
        digest.update((types.entries().len() as u64).to_le_bytes());
        for entry in types.entries() {
            field(&mut digest, entry.key().as_str().as_bytes());
            field(&mut digest, entry.value());
        }
        for entry in transactions.entries() {
            field(&mut digest, entry.key().written().as_bytes());
            field(&mut digest, entry.value());
        }
        Ok(Self {
            types: types
                .into_entries()
                .into_iter()
                .map(|entry| (entry.key().as_str().to_owned(), entry.into_value()))
                .collect(),
            transactions: transactions.try_map(|bytes| FetchedDocument::parse(bytes))?,
            revision: Revision(digest.finalize().into()),
        })
    }

    pub(super) fn type_bytes(&self, vct: &str) -> Option<&[u8]> {
        self.types.get(vct).map(Vec::as_slice)
    }
}

/// A change to the stored input of one registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    /// New credential, or changed format or credential bytes.
    Credential,
    /// The same parsed credential with new key or metadata inputs.
    Metadata,
    /// Both the parse and its registration are current.
    Unchanged,
}

/// What a live instance needs from the wallet's key provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Binding<'a> {
    /// This credential carries no holder binding.
    Unbound,
    /// The provider must sign with the named key and algorithm.
    Signature {
        /// Wallet-local key handle.
        key_id: &'a str,
        /// The exact algorithm of the signing request.
        algorithm: &'a str,
    },
    /// The mdoc's key is for device MAC (ISO/IEC 18013-5 §9.1.3.5).
    DeviceMac {
        /// Wallet-local key handle.
        key_id: &'a str,
    },
}

/// A live status or key check prevented presentation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unavailable {
    /// The issuer suspended this instance.
    Suspended,
    /// The issuer revoked this instance.
    Revoked,
    /// A required status check could not be completed.
    StatusUnknown,
    /// The holder's signing key is absent or incompatible.
    KeyUnavailable,
}

/// Why this instance cannot be presented in the current request.
#[derive(Debug, thiserror::Error)]
pub enum Refusal<'a> {
    /// A credential or metadata rule failed during registration.
    #[error(transparent)]
    Registration(&'a ProjectionError),
    /// No format plug-in accepts this stored format.
    #[error("unsupported stored format")]
    Unsupported,
    /// A live check failed.
    #[error("credential unavailable: {0:?}")]
    Unavailable(Unavailable),
    /// Current time is outside the credential's validity interval.
    #[error("outside the validity interval")]
    OutsideValidity,
}

/// A registration cache owned by one unlocked wallet. Drop it on lock or account change.
/// A failed replacement supersedes the old credential just like a successful one.
#[derive(Default)]
pub struct Inventory {
    records: IndexMap<String, Item, FxBuildHasher>,
}

/// Why a snapshot cannot be addressed unambiguously.
#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    /// Wallet references must be nonempty.
    #[error(transparent)]
    InvalidId(#[from] InvalidId),
    /// A snapshot named the same instance twice.
    #[error("duplicate credential identifier")]
    Duplicate,
}

impl Inventory {
    /// Synchronize a complete store, retaining input order and removing withdrawn instances.
    /// Individual registration failures stay on their records.
    ///
    /// # Errors
    /// Ambiguous identifiers invalidate the snapshot and clear previous selections.
    pub fn replace(
        &mut self,
        store: &[StoredCredential],
        documents: &Documents,
    ) -> Result<(), InventoryError> {
        let mut old = std::mem::take(&mut self.records);
        let mut next = Self::default();
        for input in store {
            if next.records.contains_key(&input.id) {
                return Err(InventoryError::Duplicate);
            }
            if let Some((id, previous)) = old.swap_remove_entry(&input.id) {
                next.records.insert(id, previous);
            }
            next.update(input, documents)?;
        }
        *self = next;
        Ok(())
    }

    /// Insert or replace one instance, preserving its position in the store.
    ///
    /// # Errors
    /// The host supplied an empty identifier.
    pub fn update(
        &mut self,
        input: &StoredCredential,
        documents: &Documents,
    ) -> Result<Change, InventoryError> {
        CredentialId::parse(input.id.as_str())?;
        let body = Revision::body(input);
        let metadata = Revision::metadata(input, documents);
        if let Some(previous) = self.records.get_mut(&input.id).filter(|r| r.body == body) {
            if previous.metadata == metadata {
                return Ok(Change::Unchanged);
            }
            previous.metadata = metadata;
            previous.key_id.clone_from(&input.key_id);
            if let Cached::Parsed(body) = &mut previous.registration {
                body.prepared = prepare(&body.parsed, input, documents);
            }
            return Ok(Change::Metadata);
        }
        let registration = match Parsed::read(&input.id, &input.format, &input.data) {
            Ok(Some(parsed)) => Cached::Parsed(Box::new(Body {
                status: StatusCheck::read(&parsed),
                #[cfg(feature = "status-list")]
                signed: std::sync::OnceLock::new(),
                prepared: prepare(&parsed, input, documents),
                parsed,
            })),
            Ok(None) => Cached::Unsupported,
            Err(error) => Cached::Malformed(error),
        };
        self.records.insert(
            input.id.clone(),
            Item {
                body,
                metadata,
                key_id: input.key_id.clone(),
                registration,
            },
        );
        Ok(Change::Credential)
    }

    /// Withdraw this instance and all its presentation forms.
    pub fn remove(&mut self, id: &str) -> bool {
        self.records.shift_remove(id).is_some()
    }

    /// Look up the exact instance a selection names.
    pub fn get(&self, id: &str) -> Option<Record<'_>> {
        self.records
            .get_key_value(id)
            .map(|(id, item)| Record { id, item })
    }

    /// Instances in store order, including those refused during registration.
    pub fn records(&self) -> impl Iterator<Item = Record<'_>> {
        self.records.iter().map(|(id, item)| Record { id, item })
    }
}

/// The exact wallet instance seen at review. This stays in the wallet, independent
/// of the record identifier committed to the request and its display.
#[derive(Clone, Eq, PartialEq)]
pub struct RecordRevision {
    id: String,
    body: Revision,
    metadata: Revision,
}

impl RecordRevision {
    /// Compare a fresh store read, including the binding key and external documents.
    /// The caller still checks current eligibility before signing.
    #[must_use]
    pub fn matches(&self, input: &StoredCredential, documents: &Documents) -> bool {
        self.id == input.id
            && self.body == Revision::body(input)
            && self.metadata == Revision::metadata(input, documents)
    }
}

/// One wallet-local instance and its alternative presentation forms.
#[derive(Clone, Copy)]
pub struct Record<'a> {
    id: &'a str,
    item: &'a Item,
}

impl<'a> Record<'a> {
    /// The store's opaque reference.
    pub fn id(self) -> &'a str {
        self.id
    }

    /// Pin the current registration for a later comparison after review or authentication.
    #[must_use]
    pub fn revision(self) -> RecordRevision {
        RecordRevision {
            id: self.id.to_owned(),
            body: self.item.body,
            metadata: self.item.metadata,
        }
    }

    /// Whether this registration can be used at the given time, before the
    /// separate issuer-status, trust and key-provider checks.
    #[must_use]
    pub fn current(self, now: u64) -> bool {
        matches!(&self.item.registration, Cached::Parsed(body)
            if body.prepared.as_ref().is_ok_and(|parsed| super::current(parsed.validity, now)))
    }

    /// The status declaration for this revision, if any. Its result is never cached here.
    #[must_use]
    pub fn status_check(self) -> Option<&'a StatusCheck> {
        match &self.item.registration {
            Cached::Parsed(body) if body.prepared.is_ok() => body.status.as_ref(),
            _ => None,
        }
    }

    /// Prepare a status check for the issuer pinned by the wallet at issuance.
    /// A declaration alone never authorizes a request to its list endpoint.
    #[cfg(feature = "status-list")]
    #[must_use]
    pub fn status_query(
        self,
        expected_issuer: &str,
        now: u64,
    ) -> Option<super::status::StatusQuery> {
        let Cached::Parsed(body) = &self.item.registration else {
            return None;
        };
        let Parsed::SdJwt(jwt) = &body.parsed else {
            return None;
        };
        let StatusCheck::List { issuer, uri, idx } = body.status.as_ref()? else {
            return None;
        };
        let prepared = body.prepared.as_ref().ok()?;
        if expected_issuer != issuer || !super::current(prepared.validity, now) {
            return None;
        }
        let signed = body
            .signed
            .get_or_init(|| super::status::IssuerSignature::read(jwt))
            .as_ref()?;
        Some(super::status::StatusQuery::new(
            issuer,
            uri,
            *idx,
            signed,
            prepared.validity,
        ))
    }

    /// Recompute eligibility and authority facts for this request.
    ///
    /// # Errors
    /// A registration refusal, a missing binding key, or a failed live check.
    pub fn forms(
        self,
        registrar: &Registrar,
        check: impl FnOnce(Binding<'_>) -> Result<(), Unavailable>,
    ) -> Result<Forms, Refusal<'a>> {
        let prepared = match &self.item.registration {
            Cached::Unsupported => return Err(Refusal::Unsupported),
            Cached::Malformed(error) => return Err(Refusal::Registration(error)),
            Cached::Parsed(body) => body.prepared.as_ref().map_err(Refusal::Registration)?,
        };
        let binding = match prepared.holder {
            Holder::Unbound => Binding::Unbound,
            Holder::Bound => {
                let key_id = self
                    .item
                    .key_id
                    .as_deref()
                    .filter(|id| !id.is_empty())
                    .ok_or(Refusal::Unavailable(Unavailable::KeyUnavailable))?;
                match prepared.credential.algorithm.as_deref() {
                    Some(algorithm) => Binding::Signature { key_id, algorithm },
                    None => Binding::DeviceMac { key_id },
                }
            }
        };
        check(binding).map_err(Refusal::Unavailable)?;
        let forms = prepared.forms(
            self.id,
            Provisioned {
                trust: &registrar.trust,
                now: registrar.now,
            },
            true,
        );
        if !forms.credential.usable {
            return Err(Refusal::OutsideValidity);
        }
        Ok(forms)
    }
}

struct Item {
    body: Revision,
    metadata: Revision,
    key_id: Option<String>,
    registration: Cached,
}

enum Cached {
    Unsupported,
    Malformed(ProjectionError),
    Parsed(Box<Body>),
}

struct Body {
    parsed: Parsed,
    status: Option<StatusCheck>,
    #[cfg(feature = "status-list")]
    signed: std::sync::OnceLock<Option<super::status::IssuerSignature>>,
    prepared: Result<Prepared, ProjectionError>,
}

/// A credential's unverified status declaration. Hosts must authorize the issuer and
/// endpoint independently before fetching and verifying the current list.
#[derive(Debug, PartialEq, Eq)]
pub enum StatusCheck {
    /// An mdoc or DID requires its own authority resolution.
    External,
    /// A declaration without a supported, issuer-bound list reference.
    Unknown,
    /// One Token Status List entry.
    List {
        /// The credential's claimed issuer.
        issuer: String,
        /// The status list URI.
        uri: String,
        /// Zero-based index in the list.
        idx: u64,
    },
}

impl StatusCheck {
    fn read(credential: &Parsed) -> Option<Self> {
        match credential {
            Parsed::SdJwt(jwt) => {
                let claims = jwt.claims();
                let status = claims.get("status")?.value();
                Some(Self::list(status, claims).unwrap_or(Self::Unknown))
            }
            // The MSO names no issuer URL. An mdoc needs an independently bound issuer.
            Parsed::Mdoc(doc) => doc.mso().has_status().then_some(Self::External),
        }
    }

    fn list(status: &siros_sdjwt::ClaimValue, claims: &siros_sdjwt::Object) -> Option<Self> {
        use siros_sdjwt::ClaimValue::{Number, Object, String};
        let Object(methods) = status else { return None };
        if methods.members().len() != 1 {
            return None;
        }
        let Object(list) = methods.get("status_list")?.value() else {
            return None;
        };
        let String(uri) = list.get("uri")?.value() else {
            return None;
        };
        let Number(index) = list.get("idx")?.value() else {
            return None;
        };
        let String(issuer) = claims.get("iss")?.value() else {
            return None;
        };
        HttpsUrl::parse(uri).ok()?;
        let idx = index.as_u64()?;
        if issuer.starts_with("did:") {
            return Some(Self::External);
        }
        HttpsUrl::parse(issuer).ok()?;
        Some(Self::List {
            issuer: issuer.clone(),
            uri: uri.clone(),
            idx,
        })
    }
}

fn prepare(
    parsed: &Parsed,
    input: &StoredCredential,
    documents: &Documents,
) -> Result<Prepared, ProjectionError> {
    let parts = parsed.parts(
        &input.id,
        &input.data,
        &Resolved::from(input),
        Some(documents),
    )?;
    parts.prepare(&input.id)
}

// Length prefixes separate fields and distinguish an absent value from an empty one.
// Only fingerprints of raw display inputs survive the registration pass.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct Revision([u8; 32]);

fn field(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_le_bytes());
    digest.update(bytes);
}

impl Revision {
    fn body(input: &StoredCredential) -> Self {
        let mut digest = Sha256::new();
        field(&mut digest, input.format.as_bytes());
        digest.update(input.data.as_bytes());
        Self(digest.finalize().into())
    }

    fn metadata(input: &StoredCredential, documents: &Documents) -> Self {
        let mut digest = Sha256::new();
        digest.update(documents.revision.0);
        for value in [
            &input.key_id,
            &input.type_metadata,
            &input.issuer_display,
            &input.configuration,
            &input.response,
        ] {
            digest.update([u8::from(value.is_some())]);
            if let Some(text) = value {
                field(&mut digest, text.as_bytes());
            }
        }
        for kind in &input.extends {
            field(&mut digest, kind.as_bytes());
        }
        Self(digest.finalize().into())
    }
}
