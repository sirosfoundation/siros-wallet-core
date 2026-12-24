// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! A host's stored credentials as the presentation core's wallet: the credentials of the engine's
//! `request_wallet` answer (design §10.4), for the hosts that keep their credentials in a store or
//! in the private data container's wallet state (privatedata 3.1 §6).
//!
//! Each credential registers through its format's plug-in, as the core reads it:
//! - `dc+sd-jwt`, and `vc+sd-jwt` as wallet states name it: siros-sdjwt's registration, and the
//!   `ts12` document siros-ts12 writes for an SCA attestation from its Type Metadata (TS12 §3,
//!   §4.1);
//! - `mso_mdoc` of the nym_auth `docType`: the `zkp_req` plug-in's registration, under the
//!   format `zkp_req` alone (nym_auth rulebook, "Non-disclosure");
//! - an item-layout `mso_mdoc` of another `docType`, such as a PID that carries `bsc` and `psc`:
//!   siros-mdoc's registration and the `zkp_req` plug-in's, both under the store's id. The
//!   rulebook lets it present its other data elements in its own format, and siros-mdoc refuses
//!   a query for `bsc` or `psc`;
//! - any other `mso_mdoc`: siros-mdoc's registration.
//!
//! The core holds no plug-in for another format, so no such credential registers. A credential of
//! the formats above that its plug-in refuses is unusable ([`Registration::Unusable`]). The
//! registration reports it with its reason, and the other credentials register (design, decision
//! 22).
//!
//! A bound credential registers when the engine verifies a signature under its holder key
//! ([`signature`]): its presentation asks the host's signature, which the engine checks after the
//! End-User's consent. Another holder key makes the credential unusable
//! ([`ProjectionError::HolderKey`]). An item-layout credential's `zkp_req` form asks an ES256
//! signature of its device key. Another device key leaves that form out
//! ([`RefusedForm::ZkpReq`]), and the credential registers under `mso_mdoc`.
//!
//! Beside the view and the document, the registration records:
//! - whether the credential is bound: the store names a key for it, and the credential binds one
//!   (OpenID4VP §6.1);
//! - the Trusted Authorities values siros-trust resolves from its issuer chain against the
//!   provisioned trust store (OpenID4VP §6.1.1);
//! - whether it is usable now: inside its `nbf` and `exp`, or its MSO's `validFrom` and
//!   `validUntil`.
//!
//! The wallet-state path registers one instance per batch, the least used (C5). A host with resolved
//! documents uses [`Registrar::project`] for a batch or [`Registrar::register`] for one record.
//! For repeated requests keep an [`Inventory`] per unlocked wallet and supply [`Documents`].

#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

mod inventory;
pub mod signature;
#[cfg(feature = "status-list")]
pub mod status;

pub use inventory::{
    Binding, Change, Documents, Inventory, InventoryError, Record, RecordRevision, Refusal,
    StatusCheck, Unavailable,
};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use engine_ports::{
    CredentialRegistration, HeldAuthority, RegisteredCredential, RegisteredDocument,
    StoredCredential,
};
use siros_mdoc::stored::{Curve, StoredMdoc};
use siros_openid4vp::claims::kit::IssuedMetadata;
use siros_openid4vp::host::{HolderKey, Timestamp};
use siros_openid4vp::ids::AuthorityType;
use siros_openid4vp::jose::{PublicJwk, VerificationKey};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::wallet::{DerCertificate, Holder};
use siros_syntax::Keyed;
use siros_trust::{ChainError, IssuerChain, IssuerFacts, StoreType, TrustStore};
use siros_wallet_state::{CredentialEntry, Instance, WalletState};
use siros_zkp_catalogues::plugin as nym_auth;

/// The Credential Format Identifiers of OpenID4VP 1.0 B.3, B.2 and `zkp_req` §2.
const SD_JWT_VC: &str = "dc+sd-jwt";
const MSO_MDOC: &str = "mso_mdoc";
const ZKP_REQ: &str = "zkp_req";

/// A credential as the host's store holds it.
#[derive(Clone)]
pub struct StoreCredential {
    /// The store's identifier: the credential's id in the wallet the core reads.
    pub store_id: String,
    /// The Credential Format Identifier: `dc+sd-jwt` or `mso_mdoc`.
    pub format: String,
    /// The credential, in its format's stored form: the compact SD-JWT, or the base64url of an
    /// mdoc's IssuerSigned, Document or one-document DeviceResponse.
    pub data: String,
    /// The `kid` of the key the credential binds, when the host holds it.
    pub binding_kid: Option<String>,
}

/// What the registration reads beside the credentials.
#[derive(Debug, Clone, Copy)]
pub struct Provisioned<'a> {
    /// The host's trust store of credential issuers. An empty store admits no issuer.
    pub trust: &'a TrustStore,
    /// The time the registration resolves issuer chains and validity at.
    pub now: Timestamp,
}

/// What the host resolved beside a stored credential, each document as JSON text. Each member is
/// optional; the view's `metadata` merges those given (SD-JWT VC §8; OpenID4VCI 1.0 §12.2.4).
#[derive(Clone, Copy, Default)]
pub struct Resolved<'a> {
    /// An SD-JWT VC's type document or partial display metadata (SD-JWT VC §6).
    /// An SCA attestation's metadata holds its `transaction_data_types` (TS12 §4.1), each
    /// `claims_uri` and `ui_labels_uri` resolved into its member.
    pub type_metadata: Option<&'a str>,
    /// When supplied, must agree with the verified type chain, nearest ancestor first (§6.4).
    pub extends: &'a [String],
    /// The Credential Issuer Metadata's `display` (OpenID4VCI 1.0 §12.2.4), an array.
    pub issuer_display: Option<&'a str>,
    /// The `credential_metadata` of the credential's configuration (OpenID4VCI 1.0 §12.2.4), an
    /// object.
    pub configuration: Option<&'a str>,
    /// The Credential Response's `credential_metadata` (OpenID4VCI 1.0 §8.3), an object.
    pub response: Option<&'a str>,
}

impl<'a> From<&'a StoredCredential> for Resolved<'a> {
    fn from(record: &'a StoredCredential) -> Self {
        Self {
            type_metadata: record.type_metadata.as_deref(),
            extends: &record.extends,
            issuer_display: record.issuer_display.as_deref(),
            configuration: record.configuration.as_deref(),
            response: record.response.as_deref(),
        }
    }
}

/// A stored credential as the core reads it, under each format it registers under. Each form is
/// one member of the `credentials` of the host's `request_wallet` answer, all of the store's id.
#[derive(Debug)]
pub struct Forms {
    /// The credential under the format its plug-in reads it in: `dc+sd-jwt`, `mso_mdoc`, or
    /// `zkp_req` for a credential of the nym_auth `docType`.
    pub credential: RegisteredCredential,
    /// The same credential under `zkp_req`, beside its `mso_mdoc` form: an item-layout
    /// credential of another `docType` (the module documentation).
    pub zkp_req: Option<RegisteredCredential>,
    /// The forms the registration leaves out, each with its reason. The credential registers
    /// under the others.
    pub refused: Vec<RefusedForm>,
}

/// A form of a credential that the registration leaves out, with its reason.
#[derive(Debug, Clone, thiserror::Error)]
pub enum RefusedForm {
    /// siros-ts12 writes no `ts12` document from the SCA attestation's Type Metadata: its
    /// `transaction_data_types` break TS12 §3.3 or §4.1. The registration then holds siros-ts12's
    /// reserving `ts12` document, which lists no type: the credential stays reserved for TS12's
    /// entries and answers none (rb-sca-iban §9; TS12 §3.2 step 2).
    #[error("credential {credential}: {cause}")]
    Ts12 {
        /// The credential.
        credential: String,
        /// siros-ts12's refusal.
        #[source]
        cause: siros_ts12::ComposeError,
    },
    /// The engine verifies no ES256 signature under the device key of an item-layout credential
    /// of another `docType`, so its `zkp_req` form leaves. The nym_auth rulebook requires a P-256
    /// device key of the item layout ("Item layout"). The credential registers under `mso_mdoc`.
    #[error(
        "credential {credential}: its zkp_req form needs a P-256 device key (nym_auth rulebook, \"Item layout\"): {cause}"
    )]
    ZkpReq {
        /// The credential.
        credential: String,
        /// Why the engine verifies no ES256 signature under the device key.
        #[source]
        cause: signature::Unverifiable,
    },
}

impl RefusedForm {
    /// The form's name: the `ts12` document, or the `zkp_req` format.
    #[must_use]
    pub const fn form(&self) -> &'static str {
        match self {
            Self::Ts12 { .. } => siros_ts12::DOCUMENT,
            Self::ZkpReq { .. } => ZKP_REQ,
        }
    }
}

impl IntoIterator for Forms {
    type Item = RegisteredCredential;
    type IntoIter = std::iter::Chain<
        std::iter::Once<RegisteredCredential>,
        std::option::IntoIter<RegisteredCredential>,
    >;

    /// The forms, the credential's own first.
    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(self.credential).chain(self.zkp_req)
    }
}

/// What the registration makes of a stored credential of a format the core holds a plug-in for.
#[derive(Debug)]
pub enum Registration {
    /// The credential as the core reads it, under each format it registers under.
    Registered(Forms),
    /// The registration refuses the credential, so it is unusable. The refusal names the
    /// credential and gives the reason. The host leaves it out of its answer.
    Unusable(ProjectionError),
}

impl Registration {
    /// The registration of a credential that `registered` registered, refused, or left to no
    /// plug-in.
    fn of(registered: Result<Option<Forms>, ProjectionError>) -> Option<Self> {
        match registered {
            Ok(registered) => registered.map(Self::Registered),
            Err(refusal) => Some(Self::Unusable(refusal)),
        }
    }
}

/// A host's stored credentials as the registration reads them, each in the store's order.
#[derive(Debug, Default)]
pub struct Projection {
    /// The credentials that register, each under each format it registers under: the
    /// `credentials` of the host's `request_wallet` answer.
    pub credentials: Vec<RegisteredCredential>,
    /// The credentials the registration refuses, each with its reason.
    pub unusable: Vec<ProjectionError>,
    /// The forms left out of credentials that register, each with its reason
    /// ([`Forms::refused`]).
    pub refused: Vec<RefusedForm>,
}

impl FromIterator<Registration> for Projection {
    fn from_iter<I: IntoIterator<Item = Registration>>(registrations: I) -> Self {
        let mut projection = Self::default();
        for registration in registrations {
            match registration {
                Registration::Registered(mut forms) => {
                    projection.refused.append(&mut forms.refused);
                    projection.credentials.extend(forms);
                }
                Registration::Unusable(refusal) => projection.unusable.push(refusal),
            }
        }
        projection
    }
}

/// A credential the registration refuses, by its id in the wallet.
#[derive(Debug, thiserror::Error)]
pub enum ProjectionError {
    /// The store names `zkp_req` as the credential's format. `zkp_req` is a presentation format
    /// (`zkp_req` §2): an issuer delivers a nym_auth credential as `mso_mdoc`, and the
    /// registration finds its `zkp_req` form.
    #[error("credential {credential}: zkp_req is a presentation format; store it as mso_mdoc")]
    StoredAsZkpReq {
        /// The credential.
        credential: String,
    },
    /// The wallet state's entry names no format (privatedata 3.1 §6).
    #[error("credential {credential}: the wallet state names no format")]
    NoFormat {
        /// The credential.
        credential: String,
    },
    /// siros-sdjwt refuses the SD-JWT.
    #[error("credential {credential}: {cause}")]
    SdJwt {
        /// The credential.
        credential: String,
        /// siros-sdjwt's refusal.
        #[source]
        cause: siros_sdjwt::RegistrationError,
    },
    /// siros-mdoc refuses the mdoc.
    #[error("credential {credential}: {cause}")]
    Mdoc {
        /// The credential.
        credential: String,
        /// siros-mdoc's refusal.
        #[source]
        cause: siros_mdoc::registration::RegistrationError,
    },
    /// The `zkp_req` plug-in refuses the mdoc.
    #[error("credential {credential}: {cause}")]
    NymAuth {
        /// The credential.
        credential: String,
        /// The plug-in's refusal.
        #[source]
        cause: nym_auth::RegistrationError,
    },
    /// A certificate of the issuer chain does not parse (RFC 5280).
    #[error("credential {credential}: {cause}")]
    Chain {
        /// The credential.
        credential: String,
        /// siros-trust's refusal.
        #[source]
        cause: ChainError,
    },
    /// A resolved document is no JSON of its shape, or belongs to another format.
    #[error("credential {credential}: the resolved {member}: {cause}")]
    Resolved {
        /// The credential.
        credential: String,
        /// The member of [`Resolved`].
        member: &'static str,
        /// The reason.
        cause: String,
    },
    /// The metadata chain does not match the issuer's type or integrity references.
    #[error("credential {credential}: {cause}")]
    TypeMetadata {
        /// The credential.
        credential: String,
        /// The document to fetch, or the rule that failed.
        #[source]
        cause: siros_sdjwt::type_metadata::ResolveError,
    },
    /// The engine verifies no signature of the credential's holder key: its algorithm, or its
    /// key ([`signature::SignatureCheck::of`]). The host's signature would end its
    /// presentation after the End-User's consent.
    #[error("credential {credential}: its holder key: {cause}")]
    HolderKey {
        /// The credential.
        credential: String,
        /// The algorithm or the key the engine does not verify under.
        #[source]
        cause: signature::Unverifiable,
    },
    /// The view a plug-in wrote does not read.
    #[error("credential {credential}: its view: {cause}")]
    View {
        /// The credential.
        credential: String,
        /// The reason.
        cause: String,
    },
}

/// Systems that can use this mdoc's layout (nym_auth 0.7, Layouts).
/// This tests structural availability only. The wallet still checks the opening,
/// proof date and verifier policy on the selected credential.
#[must_use]
pub fn picker_systems(data: &str) -> Vec<String> {
    use siros_zkp_catalogues::{
        layout::{DecoyMdoc, ItemMdoc, Layout},
        mdoc::read_mdoc,
    };
    let Ok(mdoc) = StoredMdoc::parse(data) else {
        return Vec::new();
    };
    let Some(layout) = Layout::of(&mdoc) else {
        return Vec::new();
    };
    let item = match layout {
        Layout::Item => match ItemMdoc::read(&mdoc) {
            Ok(item) => Some(item),
            Err(_) => return Vec::new(),
        },
        Layout::DecoyDigest if DecoyMdoc::read(&mdoc).is_err() => return Vec::new(),
        Layout::V1Items if read_mdoc(&mdoc).is_err() => return Vec::new(),
        _ => None,
    };
    layout
        .systems()
        .iter()
        .filter(|s| item.as_ref().is_none_or(|m| m.supports(**s)))
        .map(|s| s.id().to_string())
        .collect()
}

/// A trust and time snapshot shared by all credentials of one registration pass (design §10.3).
/// Each credential carries its own resolved metadata.
pub struct Registrar {
    trust: TrustStore,
    now: Timestamp,
}

/// Why the host could not start a registration pass.
#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    /// The issuer trust store breaks a rule of TR1.
    #[error("the trust store: {0}")]
    TrustStore(#[from] siros_trust::StoreError),
    /// The supplied Unix timestamp predates the epoch.
    #[error("{0} lies before the Unix epoch")]
    BeforeEpoch(i64),
}

impl Registrar {
    /// Parse the host's trust store once. Without one no issuer chain reaches a Trusted List.
    ///
    /// # Errors
    ///
    /// [`ProvisionError`] for an invalid store or negative Unix timestamp.
    pub fn new(trust_store: Option<&str>, now: i64) -> Result<Self, ProvisionError> {
        Ok(Self {
            trust: TrustStore::parse(trust_store.unwrap_or("[]"))?,
            now: Timestamp(u64::try_from(now).map_err(|_| ProvisionError::BeforeEpoch(now))?),
        })
    }

    /// Register the store in order. Unsupported formats are skipped. A refusal affects only
    /// that credential or form (design, decision 22).
    pub fn project(&self, store: &[StoredCredential]) -> Projection {
        store.iter().filter_map(|record| self.one(record)).collect()
    }

    /// The registration returned by both host adapters, or `None` for an unsupported format.
    pub fn register(&self, record: &StoredCredential) -> Option<CredentialRegistration> {
        Some(match self.one(record)? {
            Registration::Registered(mut forms) => CredentialRegistration::Registered {
                refused: std::mem::take(&mut forms.refused)
                    .into_iter()
                    .map(|error| engine_ports::RefusedForm {
                        form: error.form().to_owned(),
                        reason: error.to_string(),
                    })
                    .collect(),
                registered: forms.into_iter().collect(),
            },
            Registration::Unusable(error) => CredentialRegistration::Unusable {
                unusable: error.to_string(),
            },
        })
    }

    fn one(&self, record: &StoredCredential) -> Option<Registration> {
        Registration::of(registered(
            &record.id,
            &record.format,
            &record.data,
            record.key_id.as_deref().is_some_and(|id| !id.is_empty()),
            &Resolved::from(record),
            Provisioned {
                trust: &self.trust,
                now: self.now,
            },
        ))
    }
}

/// The store's credentials as the core's wallet, each its own batch. A credential that does not
/// register is unusable, and the others register.
pub fn store_wallet(store: &[StoreCredential], provisioned: Provisioned<'_>) -> Projection {
    store
        .iter()
        .filter_map(|record| register(record, &Resolved::default(), provisioned))
        .collect()
}

/// Register each eligible instance before applying C5. An unusable instance
/// cannot hide another in its batch. Selections made later pin the exact instance.
pub fn state_wallet(state: &WalletState, provisioned: Provisioned<'_>) -> Projection {
    struct Candidate<'a>(&'a CredentialEntry, Forms);
    impl Instance for Candidate<'_> {
        fn entry(&self) -> &CredentialEntry {
            self.0
        }
    }

    let keys: rustc_hash::FxHashSet<_> = state.key_ids().iter().collect();
    let mut unusable = Vec::new();
    let candidates = state.credentials().iter().filter_map(|entry| {
        let id = entry.credential_id().to_string();
        let Some(format) = entry.format() else {
            unusable.push(ProjectionError::NoFormat { credential: id });
            return None;
        };
        let response = response_metadata(entry).map_err(|error| ProjectionError::Resolved {
            credential: id.clone(),
            member: "response",
            cause: error.to_string(),
        });
        let result = response.and_then(|response| {
            registered(
                &id,
                format.as_str(),
                entry.data().as_str(),
                entry.key_id().is_some_and(|kid| keys.contains(kid)),
                &Resolved {
                    response: response.as_deref(),
                    ..Resolved::default()
                },
                provisioned,
            )
        });
        match result {
            Ok(Some(forms)) if forms.credential.usable => Some(Candidate(entry, forms)),
            Err(error) => {
                unusable.push(error);
                None
            }
            _ => None,
        }
    });
    let mut projection: Projection = state
        .least_used(candidates)
        .into_iter()
        .map(|candidate| Registration::Registered(candidate.1))
        .collect();
    projection.unusable = unusable;
    projection
}

/// Privatedata §6 stores one credential_metadata member per entry. Read only the
/// fields used by the display and TS12 adapters. Secret entries stay in custody.
fn response_metadata(
    entry: &CredentialEntry,
) -> Result<Option<String>, siros_openid4vp::json::JsonError> {
    use siros_openid4vp::json::Member;
    let members = entry
        .metadata()
        .iter()
        .filter_map(|member| {
            let name = member.kind().as_str();
            matches!(
                name,
                "display" | "claims" | "category" | "transaction_data_types"
            )
            .then(|| {
                Node::parse(member.value().json()).map(|value| Member {
                    name: name.into(),
                    value,
                })
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if members.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        Node::Object(Object::new(members)?)
            .json_compact()
            .to_string(),
    ))
}

/// One format's registration of a credential: the format, the view, the documents, and the
/// signature its presentation asks of a bound credential's key.
struct Form {
    format: &'static str,
    view: Vec<u8>,
    documents: Vec<(&'static str, Vec<u8>)>,
    signs: Option<Signs>,
}

/// The signature a presentation asks of the holder key: its algorithm, and the key it verifies
/// under, as the format's `SignAsk` names them.
struct Signs {
    alg: String,
    key: HolderKey,
}

/// A registration's parts: its forms, and what its stored form states.
struct Parts {
    form: Form,
    zkp_req: Option<Form>,
    refused: Vec<RefusedForm>,
    holder: Holder,
    chain: Option<IssuerChain>,
    validity: (Option<f64>, Option<f64>),
}

/// The store's credential as its format's plug-in registers it, with what the host resolved
/// beside it: the registration of the module documentation. The credential is unusable when it,
/// or a resolved document, does not register. `None` for a format the core holds no plug-in for.
pub fn register(
    credential: &StoreCredential,
    resolved: &Resolved<'_>,
    provisioned: Provisioned<'_>,
) -> Option<Registration> {
    Registration::of(registered(
        &credential.store_id,
        &credential.format,
        &credential.data,
        credential
            .binding_kid
            .as_deref()
            .is_some_and(|id| !id.is_empty()),
        resolved,
        provisioned,
    ))
}

/// The credential `id` as its format's plug-in registers it, `None` for a format the core holds
/// no plug-in for. `key`: the host holds the key the credential binds.
fn registered(
    id: &str,
    format: &str,
    data: &str,
    key: bool,
    resolved: &Resolved<'_>,
    provisioned: Provisioned<'_>,
) -> Result<Option<Forms>, ProjectionError> {
    let Some(parsed) = Parsed::read(id, format, data)? else {
        return Ok(None);
    };
    let parts = parsed.parts(id, data, resolved, None)?;
    let prepared = parts.prepare(id)?;
    Ok(Some(prepared.forms(id, provisioned, key)))
}

/// The format parser runs once per stored revision. A metadata update only rebuilds the view.
enum Parsed {
    SdJwt(siros_sdjwt::SdJwt),
    Mdoc(Box<StoredMdoc>),
}

impl Parsed {
    fn read(id: &str, format: &str, data: &str) -> Result<Option<Self>, ProjectionError> {
        match format {
            SD_JWT_VC | "vc+sd-jwt" => siros_sdjwt::SdJwt::parse(data)
                .map(|parsed| Some(Self::SdJwt(parsed)))
                .map_err(|cause| ProjectionError::SdJwt {
                    credential: id.to_owned(),
                    cause: cause.into(),
                }),
            MSO_MDOC => StoredMdoc::parse(data)
                .map(|parsed| Some(Self::Mdoc(Box::new(parsed))))
                .map_err(|cause| ProjectionError::Mdoc {
                    credential: id.to_owned(),
                    cause: siros_mdoc::registration::RegistrationError::Stored(cause),
                }),
            ZKP_REQ => Err(ProjectionError::StoredAsZkpReq {
                credential: id.to_owned(),
            }),
            _ => Ok(None),
        }
    }

    fn parts(
        &self,
        id: &str,
        data: &str,
        resolved: &Resolved<'_>,
        documents: Option<&Documents>,
    ) -> Result<Parts, ProjectionError> {
        match self {
            Self::SdJwt(parsed) => sd_jwt(id, data, parsed, resolved, documents),
            Self::Mdoc(stored) => mdoc(id, stored, resolved),
        }
    }
}

/// A view and its documents are safe to reuse. Usability and authority matches expire.
struct EncodedForm {
    algorithm: Option<String>,
    format: &'static str,
    view: String,
    documents: Vec<RegisteredDocument>,
}

struct Prepared {
    credential: EncodedForm,
    zkp_req: Option<EncodedForm>,
    refused: Vec<RefusedForm>,
    holder: Holder,
    chain: Option<IssuerChain>,
    validity: (Option<f64>, Option<f64>),
}

impl Parts {
    fn prepare(self, id: &str) -> Result<Prepared, ProjectionError> {
        let holder = self.holder;
        // A bound credential's presentation asks the host's signature, which the engine verifies
        // under the holder key after the consent: a key it cannot verify under is refused here. The
        // credential's own form decides whether it registers. An item-layout credential's `zkp_req`
        // form leaves alone, and the credential registers under `mso_mdoc`.
        let mut refused = self.refused;
        let mut zkp_req = self.zkp_req;
        if holder == Holder::Bound {
            if let Some(signs) = self.form.signs.as_ref() {
                signature::SignatureCheck::of(&signs.alg, &signs.key).map_err(|cause| {
                    ProjectionError::HolderKey {
                        credential: id.to_owned(),
                        cause,
                    }
                })?;
            }
            let unverifiable = zkp_req
                .as_ref()
                .and_then(|form| form.signs.as_ref())
                .and_then(|signs| signature::SignatureCheck::of(&signs.alg, &signs.key).err());
            if let Some(cause) = unverifiable {
                zkp_req = None;
                refused.push(RefusedForm::ZkpReq {
                    credential: id.to_owned(),
                    cause,
                });
            }
        }
        let encode = |form: Form| -> Result<EncodedForm, ProjectionError> {
            let view = String::from_utf8(form.view).map_err(|e| ProjectionError::View {
                credential: id.to_owned(),
                cause: e.to_string(),
            })?;
            Ok(EncodedForm {
                algorithm: form.signs.map(|signature| signature.alg),
                format: form.format,
                view,
                documents: form
                    .documents
                    .into_iter()
                    .map(|(key, document)| RegisteredDocument {
                        key: key.to_owned(),
                        content: URL_SAFE_NO_PAD.encode(document),
                    })
                    .collect(),
            })
        };
        Ok(Prepared {
            credential: encode(self.form)?,
            zkp_req: zkp_req.map(encode).transpose()?,
            refused,
            holder,
            chain: self.chain,
            validity: self.validity,
        })
    }
}

fn current((not_before, not_after): (Option<f64>, Option<f64>), now: u64) -> bool {
    let now = now as f64;
    !not_before.is_some_and(|at| now < at) && !not_after.is_some_and(|at| now >= at)
}

impl Prepared {
    fn forms(&self, id: &str, provisioned: Provisioned<'_>, key: bool) -> Forms {
        let holder = if key { self.holder } else { Holder::Unbound };
        let facts =
            IssuerFacts::at(self.chain.as_ref(), provisioned.trust, provisioned.now).facts(holder);
        let kinds = std::iter::once("aki")
            .chain([StoreType::EtsiTl, StoreType::OpenidFederation].map(StoreType::as_str));
        let authorities: Vec<HeldAuthority> = kinds
            .filter_map(|kind| facts.authority(&AuthorityType::of(kind)))
            .map(|held| HeldAuthority {
                kind: held.kind.to_string(),
                values: held.values.iter().map(ToString::to_string).collect(),
            })
            .collect();
        let usable = holder == self.holder && current(self.validity, provisioned.now.0);
        let project = |form: &EncodedForm| RegisteredCredential {
            id: id.to_owned(),
            format: form.format.to_owned(),
            view: form.view.clone(),
            documents: form.documents.clone(),
            bound: holder == Holder::Bound,
            authorities: authorities.clone(),
            usable,
        };
        Forms {
            credential: project(&self.credential),
            zkp_req: self.zkp_req.as_ref().map(project),
            refused: self.refused.clone(),
        }
    }
}

/// The parsed document of a [`Resolved`] member.
fn resolved_node<'d>(
    id: &str,
    member: &'static str,
    text: Option<&'d str>,
) -> Result<Option<Node<'d>>, ProjectionError> {
    text.map(|text| {
        Node::parse(text).map_err(|e| ProjectionError::Resolved {
            credential: id.to_owned(),
            member,
            cause: e.to_string(),
        })
    })
    .transpose()
}

/// The object of a [`Resolved`] member.
fn resolved_object<'d>(
    id: &str,
    member: &'static str,
    text: Option<&'d str>,
) -> Result<Option<Object<'d>>, ProjectionError> {
    match resolved_node(id, member, text)? {
        None => Ok(None),
        Some(Node::Object(object)) => Ok(Some(object)),
        Some(_) => Err(ProjectionError::Resolved {
            credential: id.to_owned(),
            member,
            cause: "no JSON object".to_owned(),
        }),
    }
}

/// OpenID4VCI's display metadata of `resolved`, which both formats' views merge.
fn issued<'d>(id: &str, resolved: &Resolved<'d>) -> Result<IssuedMetadata<'d>, ProjectionError> {
    Ok(IssuedMetadata {
        issuer_display: resolved_node(id, "issuer_display", resolved.issuer_display)?,
        configuration: resolved_object(id, "configuration", resolved.configuration)?,
        response: resolved_object(id, "response", resolved.response)?,
    })
}

/// The SD-JWT VC registration, its `x5c` chain and the `validity` of its view.
fn sd_jwt(
    id: &str,
    data: &str,
    parsed: &siros_sdjwt::SdJwt,
    resolved: &Resolved<'_>,
    documents: Option<&Documents>,
) -> Result<Parts, ProjectionError> {
    let refused = |cause: siros_sdjwt::RegistrationError| ProjectionError::SdJwt {
        credential: id.to_owned(),
        cause,
    };
    let issued = issued(id, resolved)?;
    let effective =
        siros_sdjwt::type_metadata::for_registration(parsed, resolved.type_metadata, |kind| {
            documents.and_then(|docs| docs.type_bytes(kind))
        })
        .map_err(|cause| ProjectionError::TypeMetadata {
            credential: id.to_owned(),
            cause,
        })?;
    let (metadata, extends) = effective
        .map(|value| {
            let (metadata, extends) = value.into_parts();
            (Some(metadata), extends)
        })
        .unwrap_or_default();
    if !resolved.extends.is_empty()
        && extends
            .iter()
            .map(|kind| kind.as_str())
            .ne(resolved.extends.iter().map(String::as_str))
    {
        return Err(ProjectionError::Resolved {
            credential: id.to_owned(),
            member: "extends",
            cause: "does not match the credential's type metadata chain".to_owned(),
        });
    }
    let resolved = siros_sdjwt::Resolved {
        metadata,
        issued,
        extends,
        issuer_curve: None,
    };
    let registered = parsed.registration(&resolved).map_err(refused)?;
    let chain = match parsed.x5c() {
        Some(certificates) => chain(id, certificates)?,
        None => None,
    };

    let empty = Keyed::empty();
    let fetched = documents.map_or(&empty, |docs| &docs.transactions);
    let mut documents = vec![(siros_sdjwt::DOCUMENT, data.as_bytes().to_vec())];
    let mut refused = Vec::new();
    let sources = resolved.issued.sources(resolved.metadata.as_ref());
    if let Some(sca) = siros_ts12::document::register(sources, fetched) {
        documents.push((siros_ts12::DOCUMENT, sca.content().as_bytes().to_vec()));
        if let siros_ts12::document::Registration::Refused(cause) = sca {
            refused.push(RefusedForm::Ts12 {
                credential: id.to_owned(),
                cause,
            });
        }
    }
    let signs = registered
        .key
        .as_ref()
        .map(|key| {
            let jwk = PublicJwk::parse(key.jwk()).map_err(|e| ProjectionError::View {
                credential: id.to_owned(),
                cause: e.to_string(),
            })?;
            Ok::<_, ProjectionError>(Signs {
                alg: key.algorithm.to_owned(),
                key: HolderKey::Jwk(VerificationKey::of(jwk)),
            })
        })
        .transpose()?;
    Ok(Parts {
        form: Form {
            format: SD_JWT_VC,
            documents,
            view: registered.view.json_compact().to_string().into_bytes(),
            signs,
        },
        zkp_req: None,
        refused,
        holder: registered.holder(),
        chain,
        validity: (registered.not_before, registered.not_after),
    })
}

/// The mdoc registration (the module documentation): the `zkp_req` plug-in's for a nym_auth
/// attestation, siros-mdoc's for every mdoc that may present in its own format; the MSO's
/// validity and the `x5chain`. An mdoc binds its device key (ISO/IEC 18013-5 §9.1.2.4). SD-JWT
/// VC's Type Metadata and `extends` belong to no mdoc. The `zkp_req` view holds the docType
/// alone, so the display metadata registers with the `mso_mdoc` form, and a credential of the
/// nym_auth `docType` takes none.
fn mdoc(id: &str, stored: &StoredMdoc, resolved: &Resolved<'_>) -> Result<Parts, ProjectionError> {
    let misplaced = |member: &'static str| ProjectionError::Resolved {
        credential: id.to_owned(),
        member,
        cause: "an SD-JWT VC's, given for an mdoc".to_owned(),
    };
    if resolved.type_metadata.is_some() {
        return Err(misplaced("type_metadata"));
    }
    if !resolved.extends.is_empty() {
        return Err(misplaced("extends"));
    }
    let validity = stored.mso().validity();
    let validity = (
        Some(validity.valid_from().seconds() as f64),
        Some(validity.valid_until().seconds() as f64),
    );
    let chain = chain(id, stored.issuer_auth().x5chain().certificates())?;
    // A polymorphic COSE algorithm alone cannot establish the Document Signer's curve.
    let issuer_curve = chain.as_ref().and_then(|chain| {
        let signer = chain.leaf();
        match (signer.p256_key(), signer.p384_key()) {
            (Some(_), _) => Some(Curve::P256),
            (None, Some(_)) => Some(Curve::P384),
            (None, None) => None,
        }
    });
    let (form, zkp_req) = match nym_auth::Registered::from_parsed(stored) {
        Ok(nym) if nym.registers_in_own_format() => (
            own_mdoc(id, resolved, stored, issuer_curve)?,
            Some(nym_form(&nym, stored)),
        ),
        // A dedicated nym_auth mdoc keeps the proof catalogue's wording.
        // Ordinary OID4VCI display data cannot add a disclosable form.
        Ok(nym) => (nym_form(&nym, stored), None),
        Err(nym_auth::RegistrationError::NoLayout) => {
            (own_mdoc(id, resolved, stored, issuer_curve)?, None)
        }
        Err(cause) => {
            return Err(ProjectionError::NymAuth {
                credential: id.to_owned(),
                cause,
            })
        }
    };
    Ok(Parts {
        form,
        zkp_req,
        refused: Vec::new(),
        holder: Holder::Bound,
        chain,
        validity,
    })
}

/// siros-mdoc's registration of the mdoc, with the display metadata the host resolved.
fn own_mdoc(
    id: &str,
    resolved: &Resolved<'_>,
    stored: &StoredMdoc,
    issuer_curve: Option<Curve>,
) -> Result<Form, ProjectionError> {
    let resolved = siros_mdoc::registration::Resolved {
        issued: issued(id, resolved)?,
        issuer: None,
        issuer_curve,
    };
    let registered =
        siros_mdoc::registration::Registered::from_parsed(stored, &resolved).map_err(|cause| {
            ProjectionError::Mdoc {
                credential: id.to_owned(),
                cause,
            }
        })?;
    let device_key = stored.mso().device_key();
    Ok(Form {
        format: MSO_MDOC,
        view: registered.view().as_bytes().to_vec(),
        documents: vec![(
            siros_mdoc::issuer_signed::DOCUMENT,
            registered.document().as_bytes().to_vec(),
        )],
        // ISO/IEC 18013-5 §9.1.3.6: the device signature, under the algorithm the device key
        // signs with; a key that signs nothing authenticates by device MAC (§9.1.3.5).
        signs: device_key.algorithm().map(|alg| Signs {
            alg: alg.name().to_owned(),
            key: HolderKey::Cose(device_key.encoded().to_vec()),
        }),
    })
}

/// The `zkp_req` plug-in's registration of a nym_auth credential. Its presentation asks an ES256
/// signature of the MSO's device key (nym_auth rulebook, "Device binding").
fn nym_form(nym: &nym_auth::Registered, stored: &StoredMdoc) -> Form {
    Form {
        format: ZKP_REQ,
        view: nym.view().as_bytes().to_vec(),
        documents: vec![(nym_auth::DOCUMENT, nym.document().as_bytes().to_vec())],
        signs: Some(Signs {
            alg: "ES256".to_owned(),
            key: HolderKey::Cose(stored.mso().device_key().encoded().to_vec()),
        }),
    }
}

/// The issuer chain of `certificates`, the signer's first; `None` without one.
fn chain<'c>(
    id: &str,
    mut certificates: impl Iterator<Item = DerCertificate<'c>>,
) -> Result<Option<IssuerChain>, ProjectionError> {
    let Some(leaf) = certificates.next() else {
        return Ok(None);
    };
    IssuerChain::parse(leaf.as_bytes(), certificates.map(DerCertificate::as_bytes))
        .map(Some)
        .map_err(|cause| ProjectionError::Chain {
            credential: id.to_owned(),
            cause,
        })
}
