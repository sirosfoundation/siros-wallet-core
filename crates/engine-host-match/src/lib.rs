// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! A host's stored credentials as the presentation core's wallet: the credentials of the engine's
//! `request_wallet` answer (design §10.4), for the hosts that keep their credentials in a store or
//! in the private data container's wallet state (privatedata 3.1 §6).
//!
//! Each credential registers through its format's plug-in, as the core reads it:
//! - `dc+sd-jwt`, and `vc+sd-jwt` as wallet states name it: siros-sdjwt's registration;
//! - `mso_mdoc` holding a nym_auth attestation: the `zkp_req` plug-in's registration, under the
//!   format `zkp_req` alone (nym_auth rulebook, "Non-disclosure");
//! - any other `mso_mdoc`: siros-mdoc's registration.
//!
//! The core holds no plug-in for another format, so no such credential registers. A credential of
//! the formats above that does not register is an error.
//!
//! Beside the view and the document, the registration records:
//! - whether the credential is bound: the store names a key for it, and the credential binds one
//!   (OpenID4VP §6.1);
//! - the Trusted Authorities values siros-trust resolves from its issuer chain against the
//!   provisioned trust store (OpenID4VP §6.1.1);
//! - whether it is usable now: inside its `nbf` and `exp`, or its MSO's `validFrom` and
//!   `validUntil`.
//!
//! The wallet-state path registers one instance per batch, the least used (C5).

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

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use engine_ports::{HeldAuthority, RegisteredCredential, RegisteredDocument};
use siros_mdoc::stored::StoredMdoc;
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::ids::AuthorityType;
use siros_openid4vp::json::{JsonError, Node};
use siros_openid4vp::wallet::{DerCertificate, Holder};
use siros_trust::{ChainError, IssuerChain, IssuerFacts, StoreType, TrustStore};
use siros_wallet_state::WalletState;
use siros_zkp_catalogues::plugin as nym_auth;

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

/// A credential the registration refuses, by its id in the wallet.
#[derive(Debug, thiserror::Error)]
pub enum ProjectionError {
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
    /// The view a plug-in wrote does not read.
    #[error("credential {credential}: its view: {cause}")]
    View {
        /// The credential.
        credential: String,
        /// The reason.
        cause: String,
    },
}

/// The store's credentials as the core's wallet, each its own batch, in the store's order.
///
/// # Errors
///
/// [`ProjectionError`]: the first credential that does not register.
pub fn store_wallet(
    store: &[StoreCredential],
    provisioned: Provisioned<'_>,
) -> Result<Vec<RegisteredCredential>, ProjectionError> {
    store
        .iter()
        .filter_map(|record| {
            let key = record.binding_kid.is_some();
            register(
                &record.store_id,
                &record.format,
                &record.data,
                key,
                provisioned,
            )
            .transpose()
        })
        .collect()
}

/// The wallet state's credentials as the core's wallet: of each batch the instance the fewest
/// presentation records name, the lowest `instanceId` on a tie (C5), each under its
/// `credentialId`.
///
/// # Errors
///
/// [`ProjectionError`]: the first credential that does not register.
pub fn state_wallet(
    state: &WalletState,
    provisioned: Provisioned<'_>,
) -> Result<Vec<RegisteredCredential>, ProjectionError> {
    state
        .least_used(state.credentials())
        .into_iter()
        .filter_map(|entry| {
            let id = entry.credential_id().value().to_string();
            let format = entry.format()?.as_str();
            let key = entry.key_id().is_some();
            register(&id, format, entry.data().as_str(), key, provisioned).transpose()
        })
        .collect()
}

/// A registration's parts: its format, view and document, and what its stored form states.
struct Registration {
    format: &'static str,
    view: Vec<u8>,
    document: (&'static str, Vec<u8>),
    holder: Holder,
    chain: Option<IssuerChain>,
    validity: (Option<f64>, Option<f64>),
}

/// The credential `id` as its format's plug-in registers it, `None` for a format the core holds
/// no plug-in for. `key`: the host holds the key the credential binds.
fn register(
    id: &str,
    format: &str,
    data: &str,
    key: bool,
    provisioned: Provisioned<'_>,
) -> Result<Option<RegisteredCredential>, ProjectionError> {
    let registration = match format {
        SD_JWT_VC | "vc+sd-jwt" => sd_jwt(id, data)?,
        MSO_MDOC => mdoc(id, data)?,
        _ => return Ok(None),
    };
    let holder = match (key, registration.holder) {
        (true, Holder::Bound) => Holder::Bound,
        _ => Holder::Unbound,
    };
    let facts = IssuerFacts::at(
        registration.chain.as_ref(),
        provisioned.trust,
        provisioned.now,
    )
    .facts(holder);
    let kinds = std::iter::once("aki")
        .chain([StoreType::EtsiTl, StoreType::OpenidFederation].map(StoreType::as_str));
    let authorities = kinds
        .filter_map(|kind| facts.authority(&AuthorityType::of(kind)))
        .map(|held| HeldAuthority {
            kind: held.kind.to_string(),
            values: held.values.iter().map(ToString::to_string).collect(),
        })
        .collect();
    let now = provisioned.now.0 as f64;
    let (not_before, not_after) = registration.validity;
    let usable = !not_before.is_some_and(|at| now < at) && !not_after.is_some_and(|at| now >= at);
    let view = String::from_utf8(registration.view).map_err(|e| ProjectionError::View {
        credential: id.to_owned(),
        cause: e.to_string(),
    })?;
    let (key, document) = registration.document;
    Ok(Some(RegisteredCredential {
        id: id.to_owned(),
        format: registration.format.to_owned(),
        view,
        documents: vec![RegisteredDocument {
            key: key.to_owned(),
            content: URL_SAFE_NO_PAD.encode(document),
        }],
        bound: holder == Holder::Bound,
        authorities,
        usable,
    }))
}

/// The SD-JWT VC registration, its `x5c` chain and the `validity` of its view.
fn sd_jwt(id: &str, data: &str) -> Result<Registration, ProjectionError> {
    let refused = |cause: siros_sdjwt::RegistrationError| ProjectionError::SdJwt {
        credential: id.to_owned(),
        cause,
    };
    let registered =
        siros_sdjwt::Registered::of(data, &siros_sdjwt::Resolved::default()).map_err(refused)?;
    let parsed = siros_sdjwt::SdJwt::parse(data).map_err(|e| refused(e.into()))?;
    let chain = match parsed.x5c() {
        Some(certificates) => chain(id, certificates)?,
        None => None,
    };
    let view = registered.view().as_bytes().to_vec();
    let validity = view_validity(id, &view)?;
    Ok(Registration {
        format: SD_JWT_VC,
        document: (
            siros_sdjwt::DOCUMENT,
            registered.document().as_bytes().to_vec(),
        ),
        view,
        holder: registered.holder(),
        chain,
        validity,
    })
}

/// The mdoc registration: the `zkp_req` plug-in's for a nym_auth attestation, else siros-mdoc's;
/// the MSO's validity and the `x5chain`. An mdoc binds its device key (ISO/IEC 18013-5 §9.1.2.4).
fn mdoc(id: &str, data: &str) -> Result<Registration, ProjectionError> {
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
    let (format, view, document) =
        match nym_auth::Registered::of(data) {
            Ok(nym) => (
                ZKP_REQ,
                nym.view().as_bytes().to_vec(),
                (nym_auth::DOCUMENT, nym.document().as_bytes().to_vec()),
            ),
            Err(nym_auth::RegistrationError::NoLayout) => {
                let resolved = siros_mdoc::registration::Resolved::default();
                let registered = siros_mdoc::registration::Registered::of(data, &resolved)
                    .map_err(|cause| ProjectionError::Mdoc {
                        credential: id.to_owned(),
                        cause,
                    })?;
                let document = registered.document().as_bytes().to_vec();
                let key = siros_mdoc::issuer_signed::DOCUMENT;
                (
                    MSO_MDOC,
                    registered.view().as_bytes().to_vec(),
                    (key, document),
                )
            }
            Err(cause) => {
                return Err(ProjectionError::NymAuth {
                    credential: id.to_owned(),
                    cause,
                })
            }
        };
    Ok(Registration {
        format,
        view,
        document,
        holder: Holder::Bound,
        chain,
        validity,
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
