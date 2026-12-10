//! The wallet the host gave the core path (`Host::request_wallet`), read once into the data the
//! core and its plug-ins read: the credentials as the wallet registered them, the wallet's
//! context and configuration, PaSO's state and the issuers' trust store.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use engine_ports::{SignalReading, WalletResult};
use siros_i18n::Context;
use siros_i18n_formats::Numbers;
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::ids::{AuthorityType, AuthorityValue, CredentialId, DocumentKey, FormatId};
use siros_openid4vp::ids::{InvalidId, LocaleTag};
use siros_openid4vp::rows::{Choice, Env};
use siros_openid4vp::wallet::{Credential, Document, Facts, HeldAuthority, Holder, Wallet};
use siros_paso::{Measurement, Reading};
use siros_syntax::{Schemas, ISO};
use siros_trust::TrustStore;

use crate::host::PasoData;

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
    /// The issuers' trust store.
    #[error(transparent)]
    TrustStore(#[from] siros_trust::StoreError),
}

/// A credential as the wallet registered it, its bytes owned.
#[derive(Debug, Clone)]
struct Registered {
    id: String,
    format: String,
    view: Vec<u8>,
    documents: Vec<(String, Vec<u8>)>,
    holder: Holder,
    authorities: Vec<(String, Vec<String>)>,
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
    pub(crate) paso: Option<PasoData>,
    /// The issuers' trust store, when the wallet gave it.
    pub(crate) issuers: Option<TrustStore>,
    /// The credentials the wallet found usable now.
    pub(crate) usable: Vec<String>,
}

impl WalletData {
    /// The credentials of `chosen` that the wallet registered under the format `format`, each
    /// once, in the order of `chosen`.
    pub(crate) fn of_format(&self, chosen: &[String], format: &FormatId<'_>) -> Vec<String> {
        let mut named: Vec<String> = Vec::new();
        for credential in chosen {
            let of_format = self
                .credentials
                .iter()
                .any(|held| held.id == *credential && held.format == format.as_str());
            if of_format && !named.contains(credential) {
                named.push(credential.clone());
            }
        }
        named
    }

    /// The wallet the host answered.
    ///
    /// # Errors
    ///
    /// [`WalletError`]: the first rule the answer breaks.
    pub(crate) fn of(answer: WalletResult) -> Result<Self, WalletError> {
        let WalletResult {
            credentials,
            wording,
            paso,
            issuer_trust_store,
        } = answer;
        let usable = credentials
            .iter()
            .filter(|credential| credential.usable)
            .map(|credential| credential.id.clone())
            .collect();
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
        let data = Self {
            credentials,
            sources: wording.sources,
            env,
            paso,
            issuers,
            usable,
        };
        drop(data.offered(|_| true)?);
        drop(data.context()?);
        Ok(data)
    }

    /// The wallet's context: siros-i18n-formats' numbers, the schemas of the ISO kinds and of
    /// PaSO's value types, and the wallet's resources loaded in order. A step loads its own: a
    /// context stays on the thread that loaded it.
    pub(crate) fn context(&self) -> Result<Context<'static>, WalletError> {
        let schemas = Schemas::new()
            .source(ISO)?
            .source(siros_paso::value::SCHEMAS)?;
        let context = Context::builder()
            .formatter(Numbers::new())
            .schemas(schemas)
            .build();
        Ok(self
            .sources
            .iter()
            .try_fold(context, |context, source| context.module(source))?)
    }

    /// The core's wallet: the credentials the wallet found usable, those `left_out` names left
    /// out. Phase 1 offers no credential the wallet found unusable, as `main`'s matcher left it
    /// out before matching; phase 2's `Platform::usable` checks again. `left_out` names those
    /// phase 2 found it can no longer present, for the re-run of phase 1.
    pub(crate) fn wallet(&self, left_out: &[String]) -> Result<Wallet<'_>, WalletError> {
        self.offered(|held| self.usable.contains(&held.id) && !left_out.contains(&held.id))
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
