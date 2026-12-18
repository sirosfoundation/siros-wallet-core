//! Wallet-local candidate search. Only the presenter authenticates a request, obtains
//! consent and builds an answer. Search results cannot authorize disclosure.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use engine_host_match::{Binding, Inventory, ProvisionError, Refusal, Registrar, Unavailable};
use engine_ports::{PasoState, WalletResult, Wording};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use siros_openid4vp::{
    arrival::{DcApiProtocols, Received},
    envelope::Envelope,
    host::Timestamp,
    ids::Origin,
    matching::{Accepted, Consent, Match},
    plugins::{Format, NoHost, Registry},
    request::Request,
};

use crate::{wallet::WalletData, BuildError, WalletError};

/// Instances that reached their usage limit. Only a disclosure limit permits a further proof.
#[derive(Deserialize)]
#[serde(
    tag = "limit",
    content = "ids",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Exhausted {
    /// A single presentation of any kind exhausts an instance.
    All(FxHashSet<String>),
    /// A previous disclosure bars further disclosures of that instance.
    Disclosures(FxHashSet<String>),
}

impl Exhausted {
    fn excludes(&self, id: &str, proof: bool) -> bool {
        match self {
            Self::All(used) => used.contains(id),
            Self::Disclosures(disclosed) => !proof && disclosed.contains(id),
        }
    }
}

/// Current wallet policy and display resources. Supplied anew for every search or presentation.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// The wallet's locales and MessageFormat resources.
    pub wording: Wording,
    /// Available PaSO measurements, if supported.
    pub paso: Option<PasoState>,
    /// Signed PaSO metadata by credential instance, verified against the live trust store.
    pub payment_metadata: Vec<PaymentMetadata>,
    /// The same trust store used to register credentials and verify metadata.
    pub issuer_trust_store: Option<String>,
    /// Whether this deployment can answer proof requests.
    pub proofs: bool,
    /// When supplied, restrict matching to these provisioned circuit IDs.
    pub proof_systems: Option<Vec<String>>,
    /// When supplied, only these instances have a protected proof witness.
    /// This does not affect their ordinary disclosure forms.
    pub proof_credentials: Option<FxHashSet<String>>,
    /// Re-evaluated from the wallet's current presentation history.
    pub exhausted: Option<Exhausted>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            wording: Wording {
                locales: vec!["en".into()],
                sources: Vec::new(),
            },
            paso: None,
            payment_metadata: Vec::new(),
            issuer_trust_store: None,
            proofs: false,
            proof_systems: None,
            proof_credentials: None,
            exhausted: None,
        }
    }
}

/// A held PaSO credential metadata JWT and the facts required to verify it.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentMetadata {
    /// Local instance whose credential issuer supplied this document.
    #[serde(skip_serializing)]
    pub id: String,
    /// Original compact JWT.
    pub jwt: String,
    /// URL that served it.
    pub served_from: String,
    /// Credential issuer identifier.
    pub iss: String,
    /// Issuer public keys by key ID for issuers without an x5c chain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys: Option<Box<serde_json::value::RawValue>>,
}

/// Live status from the wallet. A usable key must agree with the registration.
/// Only local key handles cross this boundary.
#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Availability {
    /// A valid instance that requires no key.
    Unbound,
    /// The provider currently permits this signature.
    Signature {
        /// Handle of the available key.
        key_id: String,
        /// Provider's algorithm.
        algorithm: String,
    },
    /// The provider currently permits device MAC.
    DeviceMac {
        /// Handle of the available key.
        key_id: String,
    },
    /// Issuer suspended this instance.
    Suspended,
    /// Issuer revoked this instance.
    Revoked,
    /// Required key is not currently usable.
    KeyUnavailable,
}

impl Availability {
    fn check(&self, binding: Binding<'_>) -> Result<(), Unavailable> {
        match (self, binding) {
            (Self::Unbound, Binding::Unbound) => Ok(()),
            (
                Self::Signature { key_id, algorithm },
                Binding::Signature {
                    key_id: needed,
                    algorithm: alg,
                },
            ) if key_id == needed && algorithm == alg => Ok(()),
            (Self::DeviceMac { key_id }, Binding::DeviceMac { key_id: needed })
                if key_id == needed =>
            {
                Ok(())
            }
            (Self::Suspended, _) => Err(Unavailable::Suspended),
            (Self::Revoked, _) => Err(Unavailable::Revoked),
            _ => Err(Unavailable::KeyUnavailable),
        }
    }
}

/// A registration excluded before DCQL candidate search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Exclusion {
    /// Credential or document refused during registration.
    Registration,
    /// Unsupported stored format.
    Unsupported,
    /// Outside the credential's validity interval.
    OutsideValidity,
    /// Issuer has suspended this instance.
    Suspended,
    /// Issuer has revoked this instance.
    Revoked,
    /// Status could not be established.
    StatusUnknown,
    /// Required key or operation unavailable.
    KeyUnavailable,
    /// Invalid signed PaSO metadata.
    SignedMetadata,
    /// The remaining forms reached the wallet's usage limit.
    Consumed,
    /// This instance can only answer a proof request, but the wallet cannot prove.
    ProofUnavailable,
}

impl From<Refusal<'_>> for Exclusion {
    fn from(reason: Refusal<'_>) -> Self {
        match reason {
            Refusal::Registration(_) => Self::Registration,
            Refusal::Unsupported => Self::Unsupported,
            Refusal::OutsideValidity => Self::OutsideValidity,
            Refusal::Unavailable(Unavailable::Suspended) => Self::Suspended,
            Refusal::Unavailable(Unavailable::Revoked) => Self::Revoked,
            Refusal::Unavailable(Unavailable::StatusUnknown) => Self::StatusUnknown,
            Refusal::Unavailable(Unavailable::KeyUnavailable) => Self::KeyUnavailable,
        }
    }
}

/// Why an instance was omitted. The ID is local to this unlocked wallet.
#[derive(Debug, Serialize)]
pub struct Omitted {
    /// Local instance ID.
    pub id: String,
    /// Actionable reason for omission.
    pub reason: Exclusion,
}

/// All candidates for one DCQL query, before expanding combinations.
#[derive(Debug, Serialize)]
pub struct Candidates {
    /// DCQL query ID.
    pub query: String,
    /// Candidate instance IDs in wallet order.
    pub ids: Vec<String>,
}

/// A search result, including partial candidates for an unsatisfied request.
#[derive(Debug, Serialize)]
pub struct Matches {
    /// Whether a complete DCQL selection exists.
    pub satisfiable: bool,
    /// One list per query in request order, including empty lists.
    pub candidates: Vec<Candidates>,
    /// Instances ruled out before query-specific matching.
    pub omitted: Vec<Omitted>,
}

/// Failure to prepare a search. An unsatisfied query succeeds with `satisfiable = false`.
#[derive(Debug, thiserror::Error)]
pub enum MatchError {
    /// Ambiguous live status for one instance.
    #[error("duplicate status for a credential")]
    DuplicateStatus,
    /// Ambiguous signed metadata for an instance.
    #[error("duplicate signed payment metadata for a credential")]
    DuplicateMetadata,
    /// Invalid clock or issuer trust store.
    #[error(transparent)]
    Provision(#[from] ProvisionError),
    /// Malformed or unsupported request.
    #[error("invalid or unsupported presentation request")]
    Request,
    /// The wallet could not build its format and transaction registry.
    #[error(transparent)]
    Registry(#[from] BuildError),
    /// Inconsistent wallet resources or registrations.
    #[error(transparent)]
    Wallet(#[from] WalletError),
    /// A format or profile failed while computing candidates.
    #[error("credential matching failed")]
    Processing,
}

/// A provider can advertise a type without identifying any instance or claim.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum DocumentType {
    /// An ISO mdoc docType available for ordinary presentation.
    MobileDocument(String),
    /// An SD-JWT VC type, including types extended by the held credential.
    VerifiableCredential(String),
}

/// One live reading of an inventory. Consume it once, for search or a presenter wallet read.
pub struct Snapshot {
    answer: WalletResult,
    now: Timestamp,
    proofs: Option<siros_zkp_catalogues::plugin::ZkpReq>,
    omitted: Vec<Omitted>,
}

impl Snapshot {
    /// Read live status supplied in a batch by a foreign host. A missing entry cannot be used.
    ///
    /// # Errors
    /// Duplicate status, invalid time or invalid trust store.
    pub fn from_status(
        inventory: &Inventory,
        now: i64,
        settings: Settings,
        status: impl IntoIterator<Item = (String, Availability)>,
    ) -> Result<Self, MatchError> {
        let mut current = FxHashMap::default();
        for (id, value) in status {
            if current.insert(id, value).is_some() {
                return Err(MatchError::DuplicateStatus);
            }
        }
        Self::read(inventory, now, settings, |id, key| {
            current
                .get(id)
                .ok_or(Unavailable::StatusUnknown)?
                .check(key)
        })
    }

    /// Re-evaluate time, issuer trust, status and the exact holder binding for each instance.
    ///
    /// # Errors
    /// The time or issuer trust store is invalid.
    pub fn read(
        inventory: &Inventory,
        now: i64,
        settings: Settings,
        mut check: impl FnMut(&str, Binding<'_>) -> Result<(), Unavailable>,
    ) -> Result<Self, MatchError> {
        let Settings {
            wording,
            paso,
            issuer_trust_store,
            payment_metadata,
            proofs,
            proof_systems,
            proof_credentials,
            exhausted,
        } = settings;
        let proofs = crate::registry::proof_format(proofs, proof_systems.as_deref())?;
        let mut signed = FxHashMap::default();
        for metadata in payment_metadata {
            let bytes = serde_json::to_vec(&metadata).map_err(|_| MatchError::Processing)?;
            if signed
                .insert(metadata.id, URL_SAFE_NO_PAD.encode(bytes))
                .is_some()
            {
                return Err(MatchError::DuplicateMetadata);
            }
        }
        let registrar = Registrar::new(issuer_trust_store.as_deref(), now)?;
        let mut credentials = Vec::new();
        let mut omitted = Vec::new();
        for record in inventory.records() {
            let id = record.id();
            let reason = match record.forms(&registrar, |key| check(id, key)) {
                Err(refusal) => Exclusion::from(refusal),
                Ok(forms) => {
                    let before = credentials.len();
                    let mut reason = Exclusion::ProofUnavailable;
                    for mut form in forms {
                        let proof = form.format == "zkp_req";
                        if proof
                            && (proofs.is_none()
                                || proof_credentials
                                    .as_ref()
                                    .is_some_and(|ids| !ids.contains(id)))
                        {
                            continue;
                        }
                        if exhausted
                            .as_ref()
                            .is_some_and(|limit| limit.excludes(id, proof))
                        {
                            reason = Exclusion::Consumed;
                            continue;
                        }
                        if let Some(content) = signed.get(id) {
                            form.documents.push(engine_ports::RegisteredDocument {
                                key: siros_paso::signed::DOCUMENT.to_owned(),
                                content: content.clone(),
                            });
                        }
                        credentials.push(form);
                    }
                    if credentials.len() != before {
                        continue;
                    }
                    reason
                }
            };
            omitted.push(Omitted {
                id: id.to_owned(),
                reason,
            });
        }
        Ok(Self {
            answer: WalletResult {
                credentials,
                wording,
                paso,
                issuer_trust_store,
            },
            now: Timestamp(
                now.try_into()
                    .map_err(|_| ProvisionError::BeforeEpoch(now))?,
            ),
            proofs,
            omitted,
        })
    }

    /// The live registration set for the presenter's wallet callback.
    #[must_use]
    pub fn into_wallet(self) -> WalletResult {
        self.answer
    }

    /// Discover types before a request exists. A transaction-only type can be
    /// advertised, but only a real matching transaction can make it a candidate.
    ///
    /// # Errors
    /// Invalid wallet resources or a malformed registered format view.
    pub fn document_types(self, transactions: bool) -> Result<Vec<DocumentType>, MatchError> {
        let wallet = WalletData::of(self.answer, self.now)?;
        let offered = wallet.wallet(&[])?;
        let mdoc = siros_mdoc::Mdoc::new().map_err(BuildError::from)?;
        let sd_jwt = siros_sdjwt::SdJwtVc::new().map_err(BuildError::from)?;
        let mut types = Vec::new();
        for credential in offered.credentials() {
            if credential
                .document(siros_ts12::DOCUMENT)
                .is_some_and(|doc| !transactions || siros_ts12::document::is_reservation(doc))
            {
                continue;
            }
            let format: &dyn Format = if credential.format == mdoc.id() {
                &mdoc
            } else if credential.format == sd_jwt.id() {
                &sd_jwt
            } else {
                continue;
            };
            let view = format
                .additions(credential)
                .map_err(|_| MatchError::Processing)?;
            for kind in view.types() {
                let name = kind.as_str();
                if credential.format == sd_jwt.id() {
                    types.push(DocumentType::VerifiableCredential(name.to_owned()));
                } else if !siros_mdoc::NonDisclosure::hides(name) {
                    types.push(DocumentType::MobileDocument(name.to_owned()));
                }
            }
        }
        types.sort_unstable();
        types.dedup();
        Ok(types)
    }

    /// Search a bare DCQL query. Parse its exact JSON as a single value before placing
    /// it in a search-only envelope. No verifier identity, nonce or approval is exported.
    ///
    /// # Errors
    /// Malformed query, unsupported format or inconsistent wallet configuration.
    pub fn dcql(self, query: &str) -> Result<Matches, MatchError> {
        let query: &serde_json::value::RawValue =
            serde_json::from_str(query).map_err(|_| MatchError::Request)?;
        let envelope = format!(
            r#"{{"response_type":"vp_token","response_mode":"dc_api","nonce":"search","dcql_query":{query}}}"#
        );
        self.dc_api("openid4vp-v1-unsigned", &envelope, "https://search.invalid")
    }

    /// Search the original DC API data, including its metadata and transactions. Request
    /// authentication and approval are always repeated by the presenter.
    ///
    /// # Errors
    /// Malformed request or origin, unsupported format or inconsistent wallet configuration.
    pub fn dc_api(self, protocol: &str, data: &str, origin: &str) -> Result<Matches, MatchError> {
        let mut builder = Registry::<NoHost>::builder();
        builder.declared_prefix(siros_x509::X509Hash);
        builder.declared_prefix(siros_x509::X509SanDns);
        builder.declared_prefix(siros_x509::X509SanUri);
        builder.declared_prefix(siros_did::DecentralizedIdentifier);
        let registry =
            crate::registry::catalogue(builder, self.answer.paso.is_some(), self.proofs.clone())?;
        let origin = Origin::parse(origin).map_err(|_| MatchError::Request)?;
        let received = Received::dc_api(protocol, data, origin, &DcApiProtocols::ALL)
            .map_err(|_| MatchError::Request)?;
        let envelope = Envelope::parse(&received, &registry).map_err(|_| MatchError::Request)?;
        let request = Request::parse(&envelope).map_err(|_| MatchError::Request)?;
        let accepted = Accepted::new(&request, &registry).map_err(|_| MatchError::Request)?;
        let wallet = WalletData::of(self.answer, self.now)?;
        let context = wallet.context()?;
        let offered = wallet.wallet(&[])?;
        let matched = Match::run(&accepted, &offered, &wallet.env, &context)
            .map_err(|_| MatchError::Processing)?;
        let candidates = request
            .indexed_queries()
            .map(|(index, query)| Candidates {
                query: query.id().as_str().to_owned(),
                ids: matched
                    .candidates(index)
                    .iter()
                    .map(|candidate| candidate.credential.id.as_str().to_owned())
                    .collect(),
            })
            .collect();
        let mut omitted = self.omitted;
        omitted.extend(wallet.excluded.iter().map(|item| Omitted {
            id: item.credential.clone(),
            reason: Exclusion::SignedMetadata,
        }));
        Ok(Matches {
            satisfiable: Consent::of(&matched).is_some(),
            candidates,
            omitted,
        })
    }
}
