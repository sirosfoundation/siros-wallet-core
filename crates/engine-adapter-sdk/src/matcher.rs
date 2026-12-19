//! One registration cache per unlocked account. Each search and presenter read consumes
//! fresh eligibility and key-provider information.

use std::sync::Arc;

use engine_host_match::{status::CredentialStatus, Change, Documents, Inventory, StatusCheck};
use engine_oid4vp::matcher as core;
use engine_oid4vp::status::StatusBatch;
use engine_ports::{Clock, PasoState, SignalMeasurement, SignalReading, Wording};
use parking_lot::Mutex;

use crate::{ports::SystemClock, registration::StoredCredential, SdkError};

/// Types a platform provider may advertise before receiving a request.
#[derive(uniffi::Enum)]
pub enum DocumentType {
    /// ISO mdoc docType.
    MobileDocument(String),
    /// SD-JWT VC type, including inherited types.
    VerifiableCredential(String),
}

/// Original bytes from the host's metadata cache.
#[derive(uniffi::Record)]
pub struct FetchedMetadata {
    /// VCT or display-document URL, depending on the collection.
    pub key: String,
    /// Original bytes, before parsing or reserialization.
    pub bytes: Vec<u8>,
}

/// Issuer identity stored independently at issuance, indexed by wallet ID.
#[derive(uniffi::Record)]
pub struct RegisteredIssuer {
    /// Local ID of this copy.
    pub id: String,
    /// The recorded issuer, when known.
    pub issuer: Option<String>,
}

/// Eligibility before checking the holder key and local policies.
#[derive(uniffi::Enum)]
pub enum RegistrationStanding {
    /// Within the credential lifetime, with no status requirement or a valid list entry.
    Current,
    /// Revoked by the issuer.
    Revoked,
    /// Suspended by the issuer.
    Suspended,
    /// No authenticated status is available. Exclude this instance.
    Unknown,
    /// The host must resolve a separate DID or mdoc authority.
    External,
}

/// A status result for one unchanged registration.
#[derive(uniffi::Record)]
pub struct RegistrationStatus {
    /// Wallet-local copy ID.
    pub id: String,
    /// The current status of this copy.
    pub standing: RegistrationStanding,
}

/// Current status and available key operation for a single instance.
#[derive(uniffi::Enum, Clone)]
pub enum InstanceStatus {
    /// Usable without a key.
    Unbound,
    /// The provider will accept this signature operation.
    Signature {
        /// Local key handle.
        key_id: String,
        /// Available signing algorithm.
        algorithm: String,
    },
    /// mdoc device authentication by MAC.
    DeviceMac {
        /// Local key handle.
        key_id: String,
    },
    /// Issuer has suspended the credential.
    Suspended,
    /// Issuer has revoked the credential.
    Revoked,
    /// Required key is not available.
    KeyUnavailable,
}

impl From<InstanceStatus> for core::Availability {
    fn from(value: InstanceStatus) -> Self {
        match value {
            InstanceStatus::Unbound => Self::Unbound,
            InstanceStatus::Signature { key_id, algorithm } => {
                Self::Signature { key_id, algorithm }
            }
            InstanceStatus::DeviceMac { key_id } => Self::DeviceMac { key_id },
            InstanceStatus::Suspended => Self::Suspended,
            InstanceStatus::Revoked => Self::Revoked,
            InstanceStatus::KeyUnavailable => Self::KeyUnavailable,
        }
    }
}

/// Status keyed by the same local ID used for registration.
#[derive(uniffi::Record, Clone)]
pub struct LiveInstance {
    /// Local instance identifier.
    pub id: String,
    /// Current availability.
    pub status: InstanceStatus,
}

/// A risk signal supplied to PaSO.
#[derive(uniffi::Record, Clone)]
pub struct RiskSignal {
    /// Signal type URN.
    pub kind: String,
    /// Time of measurement in Unix seconds.
    pub collected_at: u64,
    /// The measured value or reason for omission.
    pub reading: RiskReading,
}

/// PaSO distinguishes denied permission from an unavailable measurement.
#[derive(uniffi::Enum, Clone)]
pub enum RiskReading {
    /// Value in the signal's JSON type.
    Value {
        /// Original serialized measurement.
        json: String,
    },
    /// No measurement.
    Unavailable,
    /// Permission denied.
    Denied,
}

impl TryFrom<RiskSignal> for SignalMeasurement {
    type Error = SdkError;
    fn try_from(value: RiskSignal) -> Result<Self, Self::Error> {
        Ok(Self {
            kind: value.kind,
            collected_at: value.collected_at,
            reading: match value.reading {
                RiskReading::Value { json } => SignalReading::Ok(
                    serde_json::from_str(&json)
                        .map_err(|_| SdkError::Cannot("invalid risk measurement".into()))?,
                ),
                RiskReading::Unavailable => SignalReading::Unavailable,
                RiskReading::Denied => SignalReading::Denied,
            },
        })
    }
}

/// Payment features enabled for this wallet.
#[derive(uniffi::Record, Clone)]
pub struct PaymentSettings {
    /// Wallet instance version.
    pub version: String,
    /// Latest measurements.
    #[uniffi(default = [])]
    pub signals: Vec<RiskSignal>,
}

/// Signed PaSO credential metadata obtained by the host.
#[derive(uniffi::Record, Clone)]
pub struct PaymentMetadata {
    /// Wallet instance ID.
    pub id: String,
    /// Original signed metadata.
    pub jwt: String,
    /// HTTPS URL serving the metadata.
    pub served_from: String,
    /// Credential issuer identifier.
    pub issuer: String,
    /// Public issuer keys by key ID as JSON when the credential lacks a certificate chain.
    #[uniffi(default = None)]
    pub keys: Option<String>,
}

impl TryFrom<PaymentMetadata> for core::PaymentMetadata {
    type Error = SdkError;
    fn try_from(value: PaymentMetadata) -> Result<Self, Self::Error> {
        Ok(Self {
            id: value.id,
            jwt: value.jwt,
            served_from: value.served_from,
            iss: value.issuer,
            keys: value
                .keys
                .map(serde_json::value::RawValue::from_string)
                .transpose()
                .map_err(cannot)?,
        })
    }
}

/// Wallet policy and the instance IDs whose permitted uses are exhausted.
#[derive(uniffi::Enum, Clone)]
pub enum Exhausted {
    /// No further presentations of these instances.
    All(Vec<String>),
    /// These instances may still participate in a proof.
    Disclosures(Vec<String>),
}

impl From<Exhausted> for core::Exhausted {
    fn from(value: Exhausted) -> Self {
        match value {
            Exhausted::All(ids) => Self::All(ids.into_iter().collect()),
            Exhausted::Disclosures(ids) => Self::Disclosures(ids.into_iter().collect()),
        }
    }
}

/// Inputs read fresh for each match and each presentation callback.
#[derive(uniffi::Record, Clone, Default)]
pub struct LiveWallet {
    /// Missing instances are ineligible.
    pub instances: Vec<LiveInstance>,
    /// Preferred languages, in order. Defaults to English.
    #[uniffi(default = [])]
    pub locales: Vec<String>,
    /// MessageFormat resources for this deployment.
    #[uniffi(default = [])]
    pub sources: Vec<String>,
    /// Issuer trust store supplied by the wallet.
    #[uniffi(default = None)]
    pub issuer_trust_store: Option<String>,
    /// Payment capabilities and measurements.
    #[uniffi(default = None)]
    pub payments: Option<PaymentSettings>,
    /// Signed metadata to verify on each read.
    #[uniffi(default = [])]
    pub payment_metadata: Vec<PaymentMetadata>,
    /// Whether this wallet can prove.
    #[uniffi(default = false)]
    pub proofs: bool,
    /// Explicit circuit identifiers, matching the engine configuration.
    #[uniffi(default = None)]
    pub proof_systems: Option<Vec<String>>,
    /// Current limits for this inventory. Omit for unrestricted reuse.
    #[uniffi(default = None)]
    pub exhausted: Option<Exhausted>,
    /// Local copies with a protected witness. An empty list disables only the
    /// proof forms. External proof hosts may omit this filter.
    #[uniffi(default = None)]
    pub proof_credentials: Option<Vec<String>>,
}

/// One query's local candidates, in inventory order.
#[derive(uniffi::Record)]
pub struct QueryCandidates {
    /// DCQL query ID.
    pub query: String,
    /// Candidate instance IDs.
    pub ids: Vec<String>,
}

/// The reason an instance was skipped before applying DCQL.
#[derive(uniffi::Enum)]
pub enum Omission {
    /// Invalid credential or metadata.
    Registration,
    /// Format unsupported.
    Unsupported,
    /// Outside validity interval.
    OutsideValidity,
    /// Issuer suspended the instance.
    Suspended,
    /// Issuer revoked the instance.
    Revoked,
    /// No current status.
    StatusUnknown,
    /// Holder key unavailable or incompatible.
    KeyUnavailable,
    /// Invalid signed PaSO metadata.
    SignedMetadata,
    /// Instance usage limit reached.
    Consumed,
    /// Required proof unsupported.
    ProofUnavailable,
}

/// An instance omitted from consideration.
#[derive(uniffi::Record)]
pub struct OmittedInstance {
    /// Local reference.
    pub id: String,
    /// Exclusion reason.
    pub reason: Omission,
}

/// Matching reports partial candidates even when no complete presentation is possible.
#[derive(uniffi::Record)]
pub struct WalletMatches {
    /// At least one complete selection exists.
    pub satisfiable: bool,
    /// All query results in request order.
    pub candidates: Vec<QueryCandidates>,
    /// Instances ruled out before matching.
    pub omitted: Vec<OmittedInstance>,
}

impl From<core::Matches> for WalletMatches {
    fn from(value: core::Matches) -> Self {
        use core::Exclusion;
        Self {
            satisfiable: value.satisfiable,
            candidates: value
                .candidates
                .into_iter()
                .map(|c| QueryCandidates {
                    query: c.query,
                    ids: c.ids,
                })
                .collect(),
            omitted: value
                .omitted
                .into_iter()
                .map(|o| OmittedInstance {
                    id: o.id,
                    reason: match o.reason {
                        Exclusion::Registration => Omission::Registration,
                        Exclusion::Unsupported => Omission::Unsupported,
                        Exclusion::OutsideValidity => Omission::OutsideValidity,
                        Exclusion::Suspended => Omission::Suspended,
                        Exclusion::Revoked => Omission::Revoked,
                        Exclusion::StatusUnknown => Omission::StatusUnknown,
                        Exclusion::KeyUnavailable => Omission::KeyUnavailable,
                        Exclusion::SignedMetadata => Omission::SignedMetadata,
                        Exclusion::Consumed => Omission::Consumed,
                        Exclusion::ProofUnavailable => Omission::ProofUnavailable,
                    },
                })
                .collect(),
        }
    }
}

/// Live presenter input. The adapter reads the matcher only after the callback returns.
#[derive(uniffi::Record)]
pub struct WalletReading {
    /// Registration cache for this unlocked account.
    pub matcher: Arc<WalletMatcher>,
    /// Current availability, wording and policy.
    pub current: LiveWallet,
}

impl WalletReading {
    pub(crate) fn into_wallet(self) -> Result<engine_ports::WalletResult, SdkError> {
        self.matcher
            .snapshot(self.current)
            .map(core::Snapshot::into_wallet)
    }
}

fn documents(
    types: Vec<FetchedMetadata>,
    transactions: Vec<FetchedMetadata>,
) -> Result<Documents, SdkError> {
    let pairs = |entries: Vec<FetchedMetadata>| entries.into_iter().map(|e| (e.key, e.bytes));
    Documents::from_bytes(pairs(types), pairs(transactions)).map_err(cannot)
}

/// The wallet's incremental registration cache. Drop on lock or account switch.
#[derive(uniffi::Object, Default)]
pub struct WalletMatcher(Mutex<Inventory>);

fn cannot(error: impl std::fmt::Display) -> SdkError {
    SdkError::Cannot(error.to_string())
}

impl WalletMatcher {
    fn snapshot(&self, current: LiveWallet) -> Result<core::Snapshot, SdkError> {
        let paso = current
            .payments
            .map(|p| {
                Ok::<_, SdkError>(PasoState {
                    version: p.version,
                    signals: p
                        .signals
                        .into_iter()
                        .map(SignalMeasurement::try_from)
                        .collect::<Result<_, _>>()?,
                })
            })
            .transpose()?;
        let locales = if current.locales.is_empty() {
            core::Settings::default().wording.locales
        } else {
            current.locales
        };
        let settings = core::Settings {
            wording: Wording {
                locales,
                sources: current.sources,
            },
            paso,
            payment_metadata: current
                .payment_metadata
                .into_iter()
                .map(core::PaymentMetadata::try_from)
                .collect::<Result<_, _>>()?,
            issuer_trust_store: current.issuer_trust_store,
            proofs: current.proofs,
            proof_systems: current.proof_systems,
            proof_credentials: current
                .proof_credentials
                .map(|ids| ids.into_iter().collect()),
            exhausted: current.exhausted.map(Into::into),
        };
        let status = current
            .instances
            .into_iter()
            .map(|entry| (entry.id, entry.status.into()));
        core::Snapshot::from_status(&self.0.lock(), SystemClock.now_unix(), settings, status)
            .map_err(cannot)
    }
}

#[uniffi::export]
impl WalletMatcher {
    /// Create an empty, account-local matcher.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Reconcile the entire inventory, preserving unchanged registrations.
    ///
    /// # Errors
    /// Invalid IDs, duplicates or invalid external metadata.
    #[uniffi::method(default(types = [], transactions = []))]
    pub fn register(
        &self,
        credentials: Vec<StoredCredential>,
        types: Vec<FetchedMetadata>,
        transactions: Vec<FetchedMetadata>,
    ) -> Result<(), SdkError> {
        let documents = documents(types, transactions)?;
        let records = credentials.into_iter().map(Into::into).collect::<Vec<_>>();
        self.0.lock().replace(&records, &documents).map_err(cannot)
    }

    /// Insert or replace one instance. Returns whether the registration changed.
    ///
    /// # Errors
    /// Invalid ID or invalid external metadata.
    #[uniffi::method(default(types = [], transactions = []))]
    pub fn update(
        &self,
        credential: StoredCredential,
        types: Vec<FetchedMetadata>,
        transactions: Vec<FetchedMetadata>,
    ) -> Result<bool, SdkError> {
        let documents = documents(types, transactions)?;
        self.0
            .lock()
            .update(&credential.into(), &documents)
            .map(|change| change != Change::Unchanged)
            .map_err(cannot)
    }

    /// Remove one instance.
    pub fn remove(&self, id: String) -> bool {
        self.0.lock().remove(&id)
    }

    /// Refresh the status lists for this wallet. No lock is held during host
    /// callbacks. A replaced or withdrawn copy receives no usable answer.
    pub async fn resolve_status(
        &self,
        mut issuers: Vec<RegisteredIssuer>,
        http: Box<dyn crate::HttpClient>,
        pdp: Option<Box<dyn crate::Pdp>>,
    ) -> Vec<RegistrationStatus> {
        use crate::ports::{HttpClientBridge, PdpBridge};
        use RegistrationStanding as State;

        // Multiple pins for the same local ID are ambiguous. Drop that ID
        // before any network call, regardless of the order supplied by the host.
        issuers.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        issuers.dedup_by(|next, kept| {
            if next.id != kept.id {
                return false;
            }
            kept.issuer = None;
            true
        });
        let (batch, copies) = {
            let registered = self.0.lock();
            let known = issuers
                .into_iter()
                .filter_map(|entry| entry.issuer.map(|issuer| (entry.id, issuer)))
                .collect();
            let batch = StatusBatch::prepare(&registered, known, SystemClock.now_unix());
            let copies = registered
                .records()
                .map(|r| (r.id().to_owned(), r.revision()))
                .collect::<Vec<_>>();
            (batch, copies)
        };
        let mut results = match pdp {
            Some(trust) => {
                batch
                    .resolve(
                        &HttpClientBridge(http),
                        &PdpBridge(Some(trust)),
                        &SystemClock,
                    )
                    .await
            }
            None => Vec::new(),
        };
        results.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        let Ok(now) = u64::try_from(SystemClock.now_unix()) else {
            return Vec::new();
        };
        let registered = self.0.lock();
        copies
            .into_iter()
            .filter_map(|(id, revision)| {
                let record = registered.get(&id)?;
                if record.revision() != revision || !record.current(now) {
                    return None;
                }
                let standing = match record.status_check() {
                    None => State::Current,
                    Some(StatusCheck::External) => State::External,
                    Some(StatusCheck::Unknown) => State::Unknown,
                    Some(StatusCheck::List { .. }) => {
                        let result = results
                            .binary_search_by(|row| row.id.cmp(&id))
                            .ok()
                            .and_then(|index| results.get(index))
                            .filter(|row| {
                                row.issued_at <= now && row.expires_at.is_none_or(|exp| exp > now)
                            });
                        match result.map(|row| row.status) {
                            Some(CredentialStatus::Valid) => State::Current,
                            Some(CredentialStatus::Revoked) => State::Revoked,
                            Some(CredentialStatus::Suspended) => State::Suspended,
                            None => State::Unknown,
                        }
                    }
                };
                Some(RegistrationStatus { id, standing })
            })
            .collect()
    }

    /// Return distinct types only. Discovery grants no permission to present.
    ///
    /// # Errors
    /// Invalid live wallet or registration data.
    pub fn document_types(
        &self,
        current: LiveWallet,
        transactions: bool,
    ) -> Result<Vec<DocumentType>, SdkError> {
        let types = self
            .snapshot(current)?
            .document_types(transactions)
            .map_err(cannot)?;
        Ok(types
            .into_iter()
            .map(|kind| match kind {
                core::DocumentType::MobileDocument(name) => DocumentType::MobileDocument(name),
                core::DocumentType::VerifiableCredential(name) => {
                    DocumentType::VerifiableCredential(name)
                }
            })
            .collect())
    }

    /// Search an original DCQL query.
    ///
    /// # Errors
    /// Invalid request or wallet state.
    pub fn match_dcql(
        &self,
        query: String,
        current: LiveWallet,
    ) -> Result<WalletMatches, SdkError> {
        self.snapshot(current)?
            .dcql(&query)
            .map(Into::into)
            .map_err(cannot)
    }

    /// Search a DC API request with its transaction data and verifier metadata.
    ///
    /// # Errors
    /// Invalid request, origin or wallet state.
    pub fn match_dc_api(
        &self,
        protocol: String,
        data: String,
        origin: String,
        current: LiveWallet,
    ) -> Result<WalletMatches, SdkError> {
        self.snapshot(current)?
            .dc_api(&protocol, &data, &origin)
            .map(Into::into)
            .map_err(cannot)
    }
}
