//! The wallet the host gave the core path (`Host::request_wallet`), read into the data the
//! core and its plug-ins read: the credentials as the wallet registered them, the wallet's
//! context and configuration, PaSO's state and the issuers' trust store.
//!
//! A credential's signed PaSO metadata is verified at each read (PaSO Proof Metadata §6, §7). One
//! that verifies gives the credential's PaSO document. One that does not leaves the credential
//! out of the wallet, with the step it fails ([`Excluded`]).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
#[cfg(feature = "present")]
use engine_ports::SignalReading;
use engine_ports::WalletResult;
use siros_i18n::Context;
use siros_i18n_formats::Numbers;
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::ids::{AuthorityType, AuthorityValue, CredentialId, DocumentKey, FormatId};
use siros_openid4vp::ids::{InvalidId, LocaleTag};
use siros_openid4vp::json::Node;
use siros_openid4vp::rows::{Choice, Env};
use siros_openid4vp::wallet::{Credential, Document, Facts, HeldAuthority, Holder, Wallet};
use siros_paso::document::DOCUMENT as PASO_DOCUMENT;
#[cfg(feature = "present")]
use siros_paso::signed::SignedFailure;
use siros_paso::signed::{self, CredentialKeys, Held, HeldCredential, Modules};
#[cfg(feature = "present")]
use siros_paso::{Measurement, Reading};
use siros_syntax::{Schemas, ISO};
use siros_trust::TrustStore;

use siros_openid4vp::host::SignatureInvalid;
use siros_openid4vp::jose::{JwsAlgorithm, JwsAlgorithms, Signed, VerificationKey};
use siros_paso::{IssuerTrust, RootCertificate};
use siros_trust::{Certificate, IssuerChain};
use siros_x509::X5c;

/// What the wallet gave of PaSO: `wallet_instance_version` and the risk signals' last
/// measurements, each with its type.
#[derive(Debug, Clone)]
#[cfg(feature = "present")]
pub(crate) struct PasoData {
    pub(crate) version: String,
    pub(crate) signals: Vec<(String, Measurement)>,
}

/// The wallet's trust store of credential issuers (siros-trust's `TrustStore::anchor`).
#[derive(Debug)]
pub(crate) struct EngineIssuerTrust(Option<TrustStore>);

impl EngineIssuerTrust {
    pub(crate) fn store(&self) -> Option<&TrustStore> {
        self.0.as_ref()
    }

    /// The module over the wallet's store; none anchors no chain.
    pub(crate) const fn of(store: Option<TrustStore>) -> Self {
        Self(store)
    }
}

impl IssuerTrust for EngineIssuerTrust {
    /// RFC 5280 §6.1's path from the chain, leaf first, to an entry of the store at `at`.
    fn anchor(&self, chain: &X5c, at: Timestamp) -> Option<RootCertificate> {
        let store = self.store()?;
        let mut certificates = chain
            .certificates()
            .map(|item| Certificate::parse(item.der()));
        let leaf = certificates.next()?.ok()?;
        let issuers = certificates.collect::<Result<Vec<_>, _>>().ok()?;
        let anchor = store.anchor(&IssuerChain::new(leaf, issuers), at).ok()?;
        RootCertificate::parse(anchor.der()).ok()
    }
}

/// The engine's check of PaSO's metadata JWTs (Proof Metadata §5.3 and §7 step 2): ES256 and
/// ES384 under an EC JWK, the algorithms `main`'s siros-transaction-data verified a metadata JWT
/// under (`sources/jws.rs`, a426d3fc). An issuer signs its metadata with its credentials' key, so
/// HAIP's ES256 alone, the Request Objects' rule, does not bound it.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct EngineMetadataSignatures;

/// The algorithms [`EngineMetadataSignatures`] verifies.
const METADATA_ALGORITHMS: [JwsAlgorithm; 2] = [
    JwsAlgorithm::ES256,
    siros_syntax::checked!(JwsAlgorithm, "ES384"),
];

impl siros_paso::MetadataSignatures for EngineMetadataSignatures {
    fn verifies(&self) -> JwsAlgorithms {
        JwsAlgorithms::new(&METADATA_ALGORITHMS)
    }

    fn verify(&self, key: &VerificationKey, signed: &Signed<'_>) -> Result<(), SignatureInvalid> {
        engine_host_match::signature::SignatureCheck::of_jwk(signed.header().alg().as_str(), key)
            .map_err(|_| SignatureInvalid)?
            .verify(signed.signing_input(), signed.signature().as_bytes())
            .map_err(|_| SignatureInvalid)
    }
}

/// A wallet answer the core path cannot read: the host broke the ask's contract.
#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    /// A document's content is no base64url without padding.
    #[error("credential {credential}: document {key} is no base64url")]
    Document {
        /// The credential.
        credential: String,
        /// The document's key.
        key: String,
    },
    /// An identifier breaks its rule.
    #[error("an identifier of the wallet: {0}")]
    Id(#[from] InvalidId),
    /// The registration's data cannot exist (a document key or a credential id twice).
    #[error(transparent)]
    Registration(#[from] siros_openid4vp::wallet::RegistrationError),
    /// The wording's schemas.
    #[error(transparent)]
    Schema(#[from] siros_syntax::SchemaError),
    /// A wording resource the context refuses.
    #[error(transparent)]
    Wording(#[from] siros_i18n::LoadError),
    /// A locale that is no BCP 47 tag.
    #[error(transparent)]
    Locale(#[from] siros_i18n::InvalidTag),
    /// The configuration: no locale.
    #[error(transparent)]
    Configuration(#[from] siros_openid4vp::rows::EnvError),
    /// A risk signal's value the core's JSON cannot hold.
    #[error("the risk signal {signal}'s value: {cause}")]
    Signal {
        /// The signal's type.
        signal: String,
        /// serde_json's reason.
        #[source]
        cause: serde_json::Error,
    },
    /// A risk signal the wallet measured after the time the engine read its answer at.
    #[error(
        "the risk signal {signal} was collected at {collected_at}, after the engine's time {now}"
    )]
    SignalAhead {
        /// The signal's type.
        signal: String,
        /// When the wallet says it measured the signal, in seconds since the Unix epoch.
        collected_at: u64,
        /// The engine's time, in seconds since the Unix epoch.
        now: u64,
    },
    /// The issuers' trust store.
    #[error(transparent)]
    TrustStore(#[from] siros_trust::StoreError),
    /// A credential's signed PaSO metadata the core path cannot read: a held document outside
    /// its form, a credential whose type and chain do not read, a format PaSO serves no
    /// credential of, or a PaSO document beside it.
    #[error("credential {credential}: its signed PaSO metadata: {reason}")]
    SignedMetadata {
        /// The credential.
        credential: String,
        /// The reason.
        reason: String,
    },
}

/// A credential the read left out: its signed PaSO metadata is invalid (Proof Metadata §7: "the
/// Wallet SHALL exclude the credential from further processing").
#[derive(Debug, Clone)]
pub(crate) struct Excluded {
    /// The credential.
    pub(crate) credential: String,
    /// The step the metadata fails.
    #[cfg(feature = "present")]
    pub(crate) failure: SignedFailure,
}

/// A single wallet registration. One credential may be offered under several formats.
#[derive(Debug)]
pub(crate) struct RegistrationKey {
    id: CredentialId<'static>,
    format: FormatId<'static>,
}

impl RegistrationKey {
    #[cfg(feature = "present")]
    pub(crate) fn of(credential: &Credential<'_>) -> Self {
        Self {
            id: credential.id.clone().into_owned(),
            format: credential.format.clone().into_owned(),
        }
    }

    pub(crate) fn matches(&self, id: &str, format: &str) -> bool {
        self.id.as_str() == id && self.format.as_str() == format
    }
}

/// A credential as the wallet registered it, its bytes owned.
#[derive(Clone)]
struct Registered {
    usable: bool,
    id: String,
    format: String,
    view: Vec<u8>,
    documents: Vec<(String, Vec<u8>)>,
    holder: Holder,
    authorities: Vec<(String, Vec<String>)>,
}

/// Keep the same diagnostic boundary as the host's registered credential (K1/R-G6).
impl std::fmt::Debug for Registered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registered")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

/// The wallet as the core path reads it.
#[derive(Debug)]
pub(crate) struct WalletData {
    credentials: Vec<Registered>,
    /// The wallet's wording: its MessageFormat 2 resources, which each step loads into its
    /// context ([`WalletData::context`]).
    sources: Vec<String>,
    /// The wallet's configuration: the End-User's languages.
    pub(crate) env: Env,
    /// PaSO's state, when the wallet gave it.
    #[cfg(feature = "present")]
    pub(crate) paso: Option<PasoData>,
    /// The issuers' trust store, when the wallet gave it.
    #[cfg(feature = "present")]
    pub(crate) issuers: Option<TrustStore>,
    /// The credentials left out for their signed PaSO metadata.
    pub(crate) excluded: Vec<Excluded>,
}

impl WalletData {
    /// The wallet the host answered, read at `now`.
    ///
    /// # Errors
    ///
    /// [`WalletError`]: the first rule the answer breaks.
    pub(crate) fn of(answer: WalletResult, now: Timestamp) -> Result<Self, WalletError> {
        let WalletResult {
            credentials,
            wording,
            paso,
            issuer_trust_store,
        } = answer;
        let credentials = credentials
            .into_iter()
            .map(|credential| {
                let documents = credential
                    .documents
                    .into_iter()
                    .map(|document| {
                        URL_SAFE_NO_PAD
                            .decode(&document.content)
                            .map(|bytes| (document.key.clone(), bytes))
                            .map_err(|_| WalletError::Document {
                                credential: credential.id.clone(),
                                key: document.key,
                            })
                    })
                    .collect::<Result<_, _>>()?;
                Ok(Registered {
                    usable: credential.usable,
                    id: credential.id,
                    format: credential.format,
                    view: credential.view.into_bytes(),
                    documents,
                    holder: if credential.bound {
                        Holder::Bound
                    } else {
                        Holder::Unbound
                    },
                    authorities: credential
                        .authorities
                        .into_iter()
                        .map(|held| (held.kind, held.values))
                        .collect(),
                })
            })
            .collect::<Result<Vec<_>, WalletError>>()?;
        let locales = wording
            .locales
            .iter()
            .map(|tag| LocaleTag::parse(tag))
            .collect::<Result<Vec<_>, _>>()?;
        let env = Env::new(locales, Vec::new(), Choice::First)?;
        if let Some(measured) = paso
            .iter()
            .flat_map(|state| &state.signals)
            .find(|m| m.collected_at > now.0)
        {
            return Err(WalletError::SignalAhead {
                signal: measured.kind.clone(),
                collected_at: measured.collected_at,
                now: now.0,
            });
        }
        #[cfg(feature = "present")]
        let paso = paso
            .map(|state| {
                let signals = state
                    .signals
                    .into_iter()
                    .map(|measured| {
                        let reading = match measured.reading {
                            SignalReading::Ok(value) => serde_json::value::to_raw_value(&value)
                                .map(Reading::Ok)
                                .map_err(|cause| WalletError::Signal {
                                    signal: measured.kind.clone(),
                                    cause,
                                })?,
                            SignalReading::Unavailable => Reading::Unavailable,
                            SignalReading::Denied => Reading::Denied,
                        };
                        Ok((
                            measured.kind,
                            Measurement {
                                collected_at: Timestamp(measured.collected_at),
                                reading,
                            },
                        ))
                    })
                    .collect::<Result<Vec<_>, WalletError>>()?;
                Ok::<_, WalletError>(PasoData {
                    version: state.version,
                    signals,
                })
            })
            .transpose()?;
        let issuers = issuer_trust_store
            .map(|record| TrustStore::parse(&record))
            .transpose()?;
        let (credentials, excluded) = verified(credentials, issuers.as_ref(), now)?;
        let data = Self {
            credentials,
            sources: wording.sources,
            env,
            #[cfg(feature = "present")]
            paso,
            #[cfg(feature = "present")]
            issuers,
            excluded,
        };
        drop(data.offered(|_| true)?);
        drop(data.context()?);
        Ok(data)
    }

    /// Wording and trust are part of what the user approved. Changes to
    /// unrelated stored credentials do not invalidate a selected record.
    #[cfg(feature = "present")]
    pub(crate) fn same_context(&self, other: &Self) -> bool {
        self.env == other.env
            && self.sources == other.sources
            && self.issuers == other.issuers
            && self.paso.as_ref().map(|state| &state.version)
                == other.paso.as_ref().map(|state| &state.version)
    }

    /// The wallet's context: siros-i18n-formats' numbers, the schemas of the ISO kinds and of
    /// PaSO's value types, and the wallet's resources loaded in order. A step loads its own: a
    /// context stays on the thread that loaded it.
    pub(crate) fn context(&self) -> Result<Context<'static>, WalletError> {
        Ok(Self::base_context()?
            .localized_modules(self.env.priority(), self.sources.iter().map(String::as_str))?)
    }

    /// The server binds a verifier name from the trust decision before it has
    /// any wallet locale. Render the name verbatim with the usual text rules.
    #[cfg(feature = "present")]
    pub(crate) fn wording() -> Result<Context<'static>, WalletError> {
        Ok(Self::base_context()?.module(include_str!("verifier.mf2"))?)
    }

    fn base_context() -> Result<Context<'static>, WalletError> {
        let schemas = Schemas::new()
            .source(ISO)?
            .source(siros_paso::value::SCHEMAS)?;
        Ok(Context::builder()
            .formatter(Numbers::new())
            .schemas(schemas)
            .build())
    }

    /// Offer only usable registrations. On a re-run, a phase-two finding
    /// leaves out the affected format of the credential.
    pub(crate) fn wallet(&self, left_out: &[RegistrationKey]) -> Result<Wallet<'_>, WalletError> {
        self.offered(|held| {
            held.usable
                && !left_out
                    .iter()
                    .any(|key| key.matches(&held.id, &held.format))
        })
    }

    /// The core's wallet of the credentials `offered` keeps.
    fn offered(&self, offered: impl Fn(&Registered) -> bool) -> Result<Wallet<'_>, WalletError> {
        let credentials = self
            .credentials
            .iter()
            .filter(|held| offered(held))
            .map(|held| {
                let documents = held
                    .documents
                    .iter()
                    .map(|(key, content)| {
                        Ok(Document {
                            key: DocumentKey::parse(key.as_str())?,
                            content: content.as_slice(),
                        })
                    })
                    .collect::<Result<Vec<_>, InvalidId>>()?;
                let authorities = held
                    .authorities
                    .iter()
                    .map(|(kind, values)| {
                        Ok(HeldAuthority {
                            kind: AuthorityType::parse(kind.as_str())?,
                            values: values
                                .iter()
                                .map(|value| AuthorityValue::parse(value.as_str()))
                                .collect::<Result<_, _>>()?,
                        })
                    })
                    .collect::<Result<Vec<_>, InvalidId>>()?;
                Ok(Credential::new(
                    CredentialId::parse(held.id.as_str())?,
                    FormatId::parse(held.format.as_str())?,
                    held.view.as_slice(),
                    documents,
                    Facts::new(held.holder, authorities)?,
                )?)
            })
            .collect::<Result<Vec<_>, WalletError>>()?;
        Ok(Wallet::new(credentials)?)
    }
}

/// Proof Metadata §6 and §7: each credential's held signed metadata ([`signed::DOCUMENT`])
/// verified at this read through the engine's modules. One that verifies takes the PaSO document
/// in its place. A credential whose metadata does not verify is left out, with the step it fails.
fn verified(
    credentials: Vec<Registered>,
    issuers: Option<&TrustStore>,
    now: Timestamp,
) -> Result<(Vec<Registered>, Vec<Excluded>), WalletError> {
    let trust = EngineIssuerTrust::of(issuers.cloned());
    let modules = Modules {
        signatures: &EngineMetadataSignatures,
        trust: &trust,
        now,
    };
    let mut kept = Vec::with_capacity(credentials.len());
    let mut excluded = Vec::new();
    for mut held in credentials {
        let (signed, documents): (Vec<_>, Vec<_>) = std::mem::take(&mut held.documents)
            .into_iter()
            .partition(|(key, _)| key == signed::DOCUMENT);
        held.documents = documents;
        let refused = |reason: String| WalletError::SignedMetadata {
            credential: held.id.clone(),
            reason,
        };
        let bytes = match <[(String, Vec<u8>); 1]>::try_from(signed) {
            Ok([(_, bytes)]) => bytes,
            Err(signed) if signed.is_empty() => {
                kept.push(held);
                continue;
            }
            Err(_) => {
                return Err(refused(format!(
                    "several documents under {}",
                    signed::DOCUMENT
                )))
            }
        };
        if held.documents.iter().any(|(key, _)| key == PASO_DOCUMENT) {
            return Err(refused(format!(
                "a {PASO_DOCUMENT} document stands beside it"
            )));
        }
        let text = std::str::from_utf8(&bytes).map_err(|e| refused(e.to_string()))?;
        let node = Node::parse(text).map_err(|e| refused(e.to_string()))?;
        let document = Held::read(&node).map_err(|e| refused(e.to_string()))?;
        let Issued {
            credential_type,
            chain,
        } = issued(&held).map_err(refused)?;
        let chain: Option<Vec<&[u8]>> = chain
            .as_ref()
            .map(|chain| chain.iter().map(Vec::as_slice).collect());
        let keys = match (document.keys, &chain) {
            (Some(keys), _) => CredentialKeys::KeySet(keys),
            (None, Some(chain)) => CredentialKeys::Chain(chain),
            (None, None) => {
                excluded.push(Excluded {
                    credential: held.id,
                    #[cfg(feature = "present")]
                    failure: SignedFailure::CredentialChain,
                });
                continue;
            }
        };
        let credential = HeldCredential {
            iss: document.iss,
            credential_type: &credential_type,
            format: &held.format,
            keys,
        };
        match signed::verify(document.jwt, document.served_from, &credential, modules) {
            Ok(verified) => {
                held.documents
                    .push((PASO_DOCUMENT.to_owned(), verified.content().to_vec()));
                kept.push(held);
            }
            Err(_failure) => excluded.push(Excluded {
                credential: held.id,
                #[cfg(feature = "present")]
                failure: _failure,
            }),
        }
    }
    Ok((kept, excluded))
}

/// What a credential's format holds of its issuance, which a metadata JWT binds to.
struct Issued {
    /// Its type: an SD-JWT VC's `vct`, an mdoc's `docType`.
    credential_type: String,
    /// Its issuer's x5c chain, each certificate DER, the leaf first: an SD-JWT VC's `x5c`, an
    /// mdoc's `x5chain`; `None` for a credential without one.
    chain: Option<Vec<Vec<u8>>>,
}

/// The credential's [`Issued`] as its format holds it.
fn issued(held: &Registered) -> Result<Issued, String> {
    let document = |key: &str| {
        held.documents
            .iter()
            .find(|(written, _)| written == key)
            .map(|(_, content)| content.as_slice())
            .ok_or_else(|| format!("no {key} document"))
    };
    match held.format.as_str() {
        "dc+sd-jwt" => {
            let text =
                std::str::from_utf8(document(siros_sdjwt::DOCUMENT)?).map_err(|e| e.to_string())?;
            let sd_jwt = siros_sdjwt::SdJwt::parse(text).map_err(|e| e.to_string())?;
            let values = sd_jwt.values();
            let vct = values
                .get("vct")
                .and_then(Node::as_str)
                .ok_or("an SD-JWT VC without vct")?
                .to_owned();
            let chain = sd_jwt
                .x5c()
                .map(|chain| chain.map(|der| der.as_bytes().to_vec()).collect());
            Ok(Issued {
                credential_type: vct,
                chain,
            })
        }
        "mso_mdoc" => {
            let stored = siros_mdoc::stored::StoredMdoc::parse(
                &URL_SAFE_NO_PAD.encode(document(siros_mdoc::issuer_signed::DOCUMENT)?),
            )
            .map_err(|e| e.to_string())?;
            let chain: Vec<Vec<u8>> = stored
                .issuer_auth()
                .x5chain()
                .certificates()
                .map(|der| der.as_bytes().to_vec())
                .collect();
            Ok(Issued {
                credential_type: stored.doc_type().as_str().to_owned(),
                chain: (!chain.is_empty()).then_some(chain),
            })
        }
        other => Err(format!("PaSO serves no credential of the format {other}")),
    }
}
