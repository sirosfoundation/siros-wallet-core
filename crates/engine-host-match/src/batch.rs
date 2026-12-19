//! SDK and browser registration. Resolved sources belong to one input, while
//! trust and time apply to the entire wallet snapshot (design §10.4).

use engine_ports::{CredentialRegistration, FormRefusal, StoredCredential};
use siros_openid4vp::host::Timestamp;
use siros_trust::TrustStore;

use crate::{register, Provisioned, Registration, Resolved, StoreCredential};

/// A failure common to every row. Credential-specific refusals remain local to the row.
#[derive(Debug, thiserror::Error)]
pub enum BatchError {
    /// The issuer trust store is unreadable.
    #[error("the trust store: {0}")]
    TrustStore(#[from] siros_trust::StoreError),
    /// The time precedes the Unix epoch.
    #[error("{0} lies before the Unix epoch")]
    BeforeEpoch(i64),
}

/// Register at one instant, preserving the order of the stored records and all
/// resolved metadata. A missing result means no plug-in reads this format.
/// OpenID4VP §6.1.1 uses issuer facts at registration time. Revocation status
/// and access to a signing key are still checked by the host at each wallet read.
///
/// # Errors
///
/// [`BatchError`] when the shared issuer trust store or time is invalid.
pub fn register_batch(
    credentials: impl IntoIterator<Item = StoredCredential>,
    trust_store: Option<&str>,
    now: i64,
) -> Result<Vec<Option<CredentialRegistration>>, BatchError> {
    let trust = TrustStore::parse(trust_store.unwrap_or("[]"))?;
    let now = Timestamp(u64::try_from(now).map_err(|_| BatchError::BeforeEpoch(now))?);
    let provisioned = Provisioned { trust: &trust, now };
    Ok(credentials
        .into_iter()
        .map(|input| {
            let store = StoreCredential {
                store_id: input.id,
                format: input.format,
                data: input.data,
                binding_kid: input.key_id,
            };
            let resolved = Resolved {
                type_metadata: input.type_metadata.as_deref(),
                extends: &input.extends,
                issuer_display: input.issuer_display.as_deref(),
                configuration: input.configuration.as_deref(),
                response: input.response.as_deref(),
            };
            register(&store, &resolved, provisioned).map(|row| match row {
                Registration::Registered(mut forms) => CredentialRegistration::Registered {
                    refused: std::mem::take(&mut forms.refused)
                        .into_iter()
                        .map(|error| FormRefusal {
                            form: error.form(),
                            reason: error.to_string(),
                        })
                        .collect(),
                    registered: forms.into_iter().collect(),
                },
                Registration::Unusable(error) => CredentialRegistration::Unusable {
                    unusable: error.to_string(),
                },
            })
        })
        .collect())
}
