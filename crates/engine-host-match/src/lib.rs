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
//! The wallet-state path registers one instance per batch, the least used (C5). A host that
//! registers each credential itself calls [`register`], with what it resolved beside the
//! credential ([`Resolved`]): engine-adapter-sdk and engine-adapter-wasm export it to their apps.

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

pub mod signature;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use engine_ports::{HeldAuthority, RegisteredCredential, RegisteredDocument};
use siros_mdoc::stored::StoredMdoc;
use siros_openid4vp::claims::kit::IssuedMetadata;
use siros_openid4vp::host::{HolderKey, Timestamp};
use siros_openid4vp::ids::{AuthorityType, CredentialType};
use siros_openid4vp::jose::{PublicJwk, VerificationKey};
use siros_openid4vp::json::{JsonError, Node, Object};
use siros_openid4vp::wallet::{DerCertificate, Holder};
use siros_syntax::Keyed;
use siros_trust::{ChainError, IssuerChain, IssuerFacts, StoreType, TrustStore};
use siros_wallet_state::WalletState;
use siros_zkp_catalogues::plugin as zkp;

/// The Credential Format Identifiers of OpenID4VP 1.0 B.3, B.2 and `zkp_req` §2.
const SD_JWT_VC: &str = "dc+sd-jwt";
const MSO_MDOC: &str = "mso_mdoc";
const ZKP_REQ: &str = "zkp_req";

/// A credential as the host's store holds it.
#[derive(Debug, Clone)]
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
#[derive(Debug, Clone, Copy, Default)]
pub struct Resolved<'a> {
    /// An SD-JWT VC's effective Type Metadata (SD-JWT VC §6), an object, its `extends` resolved.
    /// An SCA attestation's metadata holds its `transaction_data_types` (TS12 §4.1), each
    /// `claims_uri` and `ui_labels_uri` resolved into its member.
    pub type_metadata: Option<&'a str>,
    /// Each type an SD-JWT VC's type extends, nearest first (SD-JWT VC §6.4).
    pub extends: &'a [String],
    /// The Credential Issuer Metadata's `display` (OpenID4VCI 1.0 §12.2.4), an array.
    pub issuer_display: Option<&'a str>,
    /// The `credential_metadata` of the credential's configuration (OpenID4VCI 1.0 §12.2.4), an
    /// object.
    pub configuration: Option<&'a str>,
    /// The Credential Response's `credential_metadata` (OpenID4VCI 1.0 §8.3), an object.
    pub response: Option<&'a str>,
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
#[derive(Debug, thiserror::Error)]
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
        cause: zkp::RegistrationError,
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

/// The store's credentials as the core's wallet, each its own batch. A credential that does not
/// register is unusable, and the others register.
pub fn store_wallet(store: &[StoreCredential], provisioned: Provisioned<'_>) -> Projection {
    store
        .iter()
        .filter_map(|record| register(record, &Resolved::default(), provisioned))
        .collect()
}

/// The wallet state's credentials as the core's wallet: of each batch the instance the fewest
/// presentation records name, the lowest `instanceId` on a tie (C5), each under its
/// `credentialId`. A credential that does not register is unusable, and the others register.
pub fn state_wallet(state: &WalletState, provisioned: Provisioned<'_>) -> Projection {
    state
        .least_used(state.credentials())
        .into_iter()
        .filter_map(|entry| {
            let id = entry.credential_id().value().to_string();
            let Some(format) = entry.format() else {
                return Some(Registration::Unusable(ProjectionError::NoFormat {
                    credential: id,
                }));
            };
            let format = format.as_str();
            let key = entry.key_id().is_some();
            Registration::of(registered(
                default_proof_view,
                &id,
                format,
                entry.data().as_str(),
                key,
                &Resolved::default(),
                provisioned,
            ))
        })
        .collect()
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
    register_with(credential, resolved, provisioned, default_proof_view)
}

/// Register a stored credential using the same installed catalogues as the
/// presentation handler. A conflicting registration leaves the credential unusable.
pub fn register_with_zkp<H>(
    credential: &StoreCredential,
    resolved: &Resolved<'_>,
    provisioned: Provisioned<'_>,
    catalogues: &zkp::ZkpReq<H>,
) -> Option<Registration> {
    register_with(credential, resolved, provisioned, |mdoc| {
        catalogues.register_mdoc(mdoc)
    })
}

type ProofView = Result<Option<zkp::Registered>, zkp::RegistrationError>;

fn default_proof_view(mdoc: &StoredMdoc) -> ProofView {
    Ok(zkp::Registered::from_mdoc(mdoc))
}

fn register_with(
    credential: &StoreCredential,
    resolved: &Resolved<'_>,
    provisioned: Provisioned<'_>,
    proof_view: impl FnOnce(&StoredMdoc) -> ProofView,
) -> Option<Registration> {
    Registration::of(registered(
        proof_view,
        &credential.store_id,
        &credential.format,
        &credential.data,
        credential.binding_kid.is_some(),
        resolved,
        provisioned,
    ))
}

/// The credential `id` as its format's plug-in registers it, `None` for a format the core holds
/// no plug-in for. `key`: the host holds the key the credential binds.
fn registered(
    proof_view: impl FnOnce(&StoredMdoc) -> ProofView,
    id: &str,
    format: &str,
    data: &str,
    key: bool,
    resolved: &Resolved<'_>,
    provisioned: Provisioned<'_>,
) -> Result<Option<Forms>, ProjectionError> {
    let registration = match format {
        SD_JWT_VC | "vc+sd-jwt" => sd_jwt(id, data, resolved)?,
        MSO_MDOC => mdoc(id, data, resolved, proof_view)?,
        ZKP_REQ => {
            return Err(ProjectionError::StoredAsZkpReq {
                credential: id.to_owned(),
            })
        }
        _ => return Ok(None),
    };
    let holder = match (key, registration.holder) {
        (true, Holder::Bound) => Holder::Bound,
        _ => Holder::Unbound,
    };
    // A bound credential's presentation asks the host's signature, which the engine verifies
    // under the holder key after the consent: a key it cannot verify under is refused here. The
    // credential's own form decides whether it registers. An item-layout credential's `zkp_req`
    // form leaves alone, and the credential registers under `mso_mdoc`.
    let mut refused = registration.refused;
    let mut zkp_req = registration.zkp_req;
    if holder == Holder::Bound {
        if let Some(signs) = registration.form.signs.as_ref() {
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
    let facts = IssuerFacts::at(
        registration.chain.as_ref(),
        provisioned.trust,
        provisioned.now,
    )
    .facts(holder);
    let kinds = std::iter::once("aki")
        .chain([StoreType::EtsiTl, StoreType::OpenidFederation].map(StoreType::as_str));
    let authorities: Vec<HeldAuthority> = kinds
        .filter_map(|kind| facts.authority(&AuthorityType::of(kind)))
        .map(|held| HeldAuthority {
            kind: held.kind.to_string(),
            values: held.values.iter().map(ToString::to_string).collect(),
        })
        .collect();
    let now = provisioned.now.0 as f64;
    let (not_before, not_after) = registration.validity;
    let usable = !not_before.is_some_and(|at| now < at) && !not_after.is_some_and(|at| now >= at);
    let credential = |form: Form| -> Result<RegisteredCredential, ProjectionError> {
        let view = String::from_utf8(form.view).map_err(|e| ProjectionError::View {
            credential: id.to_owned(),
            cause: e.to_string(),
        })?;
        Ok(RegisteredCredential {
            id: id.to_owned(),
            format: form.format.to_owned(),
            view,
            documents: form
                .documents
                .into_iter()
                .map(|(key, document)| RegisteredDocument {
                    key: key.to_owned(),
                    content: URL_SAFE_NO_PAD.encode(document),
                })
                .collect(),
            bound: holder == Holder::Bound,
            authorities: authorities.clone(),
            usable,
        })
    };
    Ok(Some(Forms {
        credential: credential(registration.form)?,
        zkp_req: zkp_req.map(credential).transpose()?,
        refused,
    }))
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
fn sd_jwt(id: &str, data: &str, resolved: &Resolved<'_>) -> Result<Parts, ProjectionError> {
    let refused = |cause: siros_sdjwt::RegistrationError| ProjectionError::SdJwt {
        credential: id.to_owned(),
        cause,
    };
    let extends = resolved
        .extends
        .iter()
        .map(|kind| {
            CredentialType::parse(kind.as_str()).map_err(|e| ProjectionError::Resolved {
                credential: id.to_owned(),
                member: "extends",
                cause: e.to_string(),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let resolved = siros_sdjwt::Resolved {
        metadata: resolved_object(id, "type_metadata", resolved.type_metadata)?,
        issued: issued(id, resolved)?,
        extends,
        issuer_curve: None,
    };
    let registered = siros_sdjwt::Registered::of(data, &resolved).map_err(refused)?;
    let parsed = siros_sdjwt::SdJwt::parse(data).map_err(|e| refused(e.into()))?;
    let chain = match parsed.x5c() {
        Some(certificates) => chain(id, certificates)?,
        None => None,
    };
    let view = registered.view().as_bytes().to_vec();
    let validity = view_validity(id, &view)?;
    let mut documents = vec![(
        siros_sdjwt::DOCUMENT,
        registered.document().as_bytes().to_vec(),
    )];
    // A `ts12` document siros-ts12 refuses to compose gives way to the reserving document, which
    // lists no type, and the refusal travels with the registration. The SCA attestation stays
    // reserved for TS12's entries and answers none (rb-sca-iban §9).
    let mut refused = Vec::new();
    if let Some(metadata) = &resolved.metadata {
        match ts12(id, &view, metadata)? {
            Ts12::Other => {}
            Ts12::Composed(composed) => documents.push((siros_ts12::DOCUMENT, composed)),
            Ts12::Uncomposed {
                reserving,
                refused: ts12_refused,
            } => {
                documents.push((siros_ts12::DOCUMENT, reserving));
                refused.push(ts12_refused);
            }
        }
    }
    let signs = match registered.holder() {
        Holder::Bound => Some(kb_signs(id, &view, &parsed)?),
        Holder::Unbound => None,
    };
    Ok(Parts {
        form: Form {
            format: SD_JWT_VC,
            documents,
            view,
            signs,
        },
        zkp_req: None,
        refused,
        holder: registered.holder(),
        chain,
        validity,
    })
}

/// The mdoc registration (the module documentation): the `zkp_req` plug-in's for a nym_auth
/// attestation, siros-mdoc's for every mdoc that may present in its own format; the MSO's
/// validity and the `x5chain`. An mdoc binds its device key (ISO/IEC 18013-5 §9.1.2.4). SD-JWT
/// VC's Type Metadata and `extends` belong to no mdoc. The `zkp_req` view holds the docType
/// alone, so the display metadata registers with the `mso_mdoc` form, and a credential of the
/// nym_auth `docType` takes none.
fn mdoc(
    id: &str,
    data: &str,
    resolved: &Resolved<'_>,
    proof_view: impl FnOnce(&StoredMdoc) -> ProofView,
) -> Result<Parts, ProjectionError> {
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
    let stored = StoredMdoc::parse(data).map_err(|cause| ProjectionError::Mdoc {
        credential: id.to_owned(),
        cause: siros_mdoc::registration::RegistrationError::Stored(cause),
    })?;
    let validity = stored.mso().validity();
    let validity = (
        Some(validity.valid_from().seconds() as f64),
        Some(validity.valid_until().seconds() as f64),
    );
    let chain = chain(id, stored.issuer_auth().x5chain().certificates())?;
    let (form, zkp_req) = match proof_view(&stored) {
        Ok(Some(proof)) if proof.registers_in_own_format() => (
            own_mdoc(id, data, resolved, &stored)?,
            Some(proof_form(&proof, &stored)),
        ),
        Ok(Some(proof)) => {
            let displayed = [
                ("issuer_display", resolved.issuer_display),
                ("configuration", resolved.configuration),
                ("response", resolved.response),
            ];
            if let Some((member, _)) = displayed.iter().find(|(_, text)| text.is_some()) {
                return Err(ProjectionError::Resolved {
                    credential: id.to_owned(),
                    member,
                    cause: "display metadata, given for a proof-only credential".to_owned(),
                });
            }
            (proof_form(&proof, &stored), None)
        }
        Ok(None) => (own_mdoc(id, data, resolved, &stored)?, None),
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

/// The `ts12` document of an SD-JWT VC, by what its Type Metadata makes of it (TS12 §3).
enum Ts12 {
    /// No SCA attestation.
    Other,
    /// An SCA attestation whose types compose: siros-ts12's document.
    Composed(Vec<u8>),
    /// An SCA attestation whose types do not compose: siros-ts12's reserving document, which
    /// lists no type, and siros-ts12's refusal.
    Uncomposed {
        reserving: Vec<u8>,
        refused: RefusedForm,
    },
}

/// The `ts12` document of an SD-JWT VC whose Type Metadata `metadata` makes it an SCA attestation
/// (TS12 §3): siros-ts12's composition over the types its view names, its `vct` and each type it
/// extends, or its reserving document when they do not compose. The host serves TS12 for every
/// SCA attestation (`Served::Every`), as `main`'s hosts did.
fn ts12(id: &str, view: &[u8], metadata: &Object<'_>) -> Result<Ts12, ProjectionError> {
    let unreadable = |cause: String| ProjectionError::View {
        credential: id.to_owned(),
        cause,
    };
    let text = std::str::from_utf8(view).map_err(|e| unreadable(e.to_string()))?;
    let node = Node::parse(text).map_err(|e: JsonError| unreadable(e.to_string()))?;
    let kind = node
        .get("type")
        .and_then(Node::as_str)
        .ok_or_else(|| unreadable("no type".to_owned()))?;
    let extends = match node.get("extends") {
        None => Vec::new(),
        Some(extends) => extends
            .as_array()
            .and_then(|types| types.iter().map(Node::as_str).collect::<Option<Vec<_>>>())
            .ok_or_else(|| unreadable("extends is no array of types".to_owned()))?,
    };
    let types: Vec<&str> = std::iter::once(kind).chain(extends).collect();
    let own = Node::Object(metadata.clone());
    let served = siros_ts12::Served::Every;
    match siros_ts12::compose(&own, &types, served, &Keyed::empty()) {
        Ok(None) => Ok(Ts12::Other),
        Ok(Some(document)) => Ok(Ts12::Composed(document.content().as_bytes().to_vec())),
        Err(cause) => {
            // siros-ts12 refuses the types of an SCA attestation the wallet serves alone.
            let reserving = siros_ts12::reserving(&own, &types, served).ok_or_else(|| {
                unreadable(format!(
                    "siros-ts12 refused the types of no SCA attestation: {cause}"
                ))
            })?;
            Ok(Ts12::Uncomposed {
                reserving: reserving.content().as_bytes().to_vec(),
                refused: RefusedForm::Ts12 {
                    credential: id.to_owned(),
                    cause,
                },
            })
        }
    }
}

/// siros-mdoc's registration of the mdoc, with the display metadata the host resolved.
fn own_mdoc(
    id: &str,
    data: &str,
    resolved: &Resolved<'_>,
    stored: &StoredMdoc,
) -> Result<Form, ProjectionError> {
    let resolved = siros_mdoc::registration::Resolved {
        issued: issued(id, resolved)?,
        ..siros_mdoc::registration::Resolved::default()
    };
    let registered =
        siros_mdoc::registration::Registered::of(data, &resolved).map_err(|cause| {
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

/// The catalogue selects the algorithm for the registered mdoc's device key.
fn proof_form(proof: &zkp::Registered, stored: &StoredMdoc) -> Form {
    Form {
        format: ZKP_REQ,
        view: proof.view().as_bytes().to_vec(),
        documents: vec![(zkp::DOCUMENT, proof.document().as_bytes().to_vec())],
        signs: Some(Signs {
            alg: proof.algorithm().to_owned(),
            key: HolderKey::Cose(stored.mso().device_key().encoded().to_vec()),
        }),
    }
}

/// The Key Binding JWT's signature of a bound SD-JWT VC (RFC 9901 §4.3): its algorithm, the
/// view's `key_alg`, and its key, `cnf.jwk` (RFC 7800 §3.2), as siros-sdjwt's presentation asks
/// it.
fn kb_signs(id: &str, view: &[u8], sd_jwt: &siros_sdjwt::SdJwt) -> Result<Signs, ProjectionError> {
    let unreadable = |cause: String| ProjectionError::View {
        credential: id.to_owned(),
        cause,
    };
    let text = std::str::from_utf8(view).map_err(|e| unreadable(e.to_string()))?;
    let node = Node::parse(text).map_err(|e: JsonError| unreadable(e.to_string()))?;
    let alg = node
        .get("key_alg")
        .and_then(Node::as_str)
        .ok_or_else(|| unreadable("a bound credential's view states no key_alg".to_owned()))?;
    let values = sd_jwt.values();
    let jwk = values
        .get("cnf")
        .and_then(|cnf| cnf.get("jwk"))
        .ok_or_else(|| unreadable("a bound credential holds no cnf.jwk".to_owned()))?;
    let jwk = PublicJwk::parse(jwk.clone()).map_err(|e| unreadable(e.to_string()))?;
    Ok(Signs {
        alg: alg.to_owned(),
        key: HolderKey::Jwk(VerificationKey::of(jwk)),
    })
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

/// The view's `validity`: `not_before` and `not_after`, each a NumericDate, when the view states
/// it.
fn view_validity(id: &str, view: &[u8]) -> Result<(Option<f64>, Option<f64>), ProjectionError> {
    let unreadable = |cause: String| ProjectionError::View {
        credential: id.to_owned(),
        cause,
    };
    let text = std::str::from_utf8(view).map_err(|e| unreadable(e.to_string()))?;
    let node = Node::parse(text).map_err(|e: JsonError| unreadable(e.to_string()))?;
    let date = |name: &str| -> Result<Option<f64>, ProjectionError> {
        match node.get("validity").and_then(|validity| validity.get(name)) {
            None => Ok(None),
            Some(Node::Number(number)) => number
                .to_double()
                .map(Some)
                .ok_or_else(|| unreadable(format!("validity.{name} is no finite number"))),
            Some(_) => Err(unreadable(format!("validity.{name} is no number"))),
        }
    };
    Ok((date("not_before")?, date("not_after")?))
}
