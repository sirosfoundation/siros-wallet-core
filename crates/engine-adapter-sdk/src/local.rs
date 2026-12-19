//! Native wallet calls. All protocol decisions stay in [engine_oid4vp::local].

use std::future::{poll_fn, Future};
use std::pin::pin;
use std::sync::Arc;

use crate::engine::Executor;
use engine_oid4vp::{local as core, LocalPresentation, StartError};

/// A local wallet operation failed before an outcome could be returned.
#[derive(Debug, uniffi::Error)]
pub enum WalletError {
    /// A stable account reference is required.
    MissingAccount,
    /// Another operation is in progress.
    Busy,
    /// The OS could not supply randomness.
    RandomUnavailable,
    /// The wallet needs protected storage for the pending grant.
    StorageUnavailable,
    /// The SDK needs a protected receipt callback before it can issue.
    ReceiptUnavailable,
    /// The callback does not belong to this wallet's pending grant.
    InvalidRedirect,
    /// The authorization failed at the issuer.
    AuthorizationFailed,
    /// The offer or issuance failed.
    IssuanceFailed,
    /// The platform supplied an invalid origin.
    InvalidOrigin,
    /// A picker choice was empty or malformed.
    InvalidSelection,
    /// The platform supplied an unreadable request.
    InvalidRequest,
    /// The wallet could not complete the presentation.
    PresentationFailed,
    /// The engine returned no terminal result or authorization handoff.
    IncompleteOperation,
}

impl std::fmt::Display for WalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for WalletError {}

impl From<core::LocalError> for WalletError {
    fn from(error: core::LocalError) -> Self {
        match error {
            core::LocalError::Account => Self::MissingAccount,
            core::LocalError::Busy => Self::Busy,
            core::LocalError::Random => Self::RandomUnavailable,
            core::LocalError::Storage => Self::StorageUnavailable,
            core::LocalError::ReceiptUnavailable => Self::ReceiptUnavailable,
            core::LocalError::Redirect => Self::InvalidRedirect,
            core::LocalError::Authorization => Self::AuthorizationFailed,
            core::LocalError::Issuance => Self::IssuanceFailed,
            core::LocalError::Presentation => Self::PresentationFailed,
            core::LocalError::Incomplete => Self::IncompleteOperation,
        }
    }
}

/// A registered browser authorization callback and optional registered client.
#[derive(uniffi::Record)]
pub struct Authorization {
    /// The wallet's callback URI.
    pub redirect_uri: String,
    /// The wallet's client ID for this issuer.
    #[uniffi(default = None)]
    pub client_id: Option<String>,
}

/// A credential offer from a QR code or link.
#[derive(uniffi::Record)]
pub struct IssueOffer {
    /// Original credential offer URI.
    pub uri: String,
    /// How to return from a browser authorization, when required.
    #[uniffi(default = None)]
    pub authorization: Option<Authorization>,
    /// Already selected configurations. An empty list delegates selection to the wallet.
    #[uniffi(default = [])]
    pub configurations: Vec<String>,
}

impl From<IssueOffer> for core::IssueOffer {
    fn from(input: IssueOffer) -> Self {
        let mut offer = Self::new(input.uri);
        if let Some(auth) = input.authorization {
            offer = offer.with_authorization(auth.redirect_uri, auth.client_id);
        }
        input
            .configurations
            .into_iter()
            .fold(offer, Self::with_configuration)
    }
}

/// A configuration the issuer accepted. The protected store receives the instances.
#[derive(uniffi::Record)]
pub struct IssuedConfiguration {
    /// Selected issuer configuration.
    pub credential_configuration_id: String,
    /// Issued credential format.
    pub format: String,
    /// Whether delivery is deferred.
    pub deferred: bool,
}

/// An individual failure in a batch.
#[derive(uniffi::Record)]
pub struct IssuanceFailure {
    /// Selected issuer configuration.
    pub credential_configuration_id: String,
    /// Issuer error code, if supplied.
    pub code: Option<String>,
}

/// Issuance status, with secrets and credential bodies confined to the receipt callback.
#[derive(uniffi::Enum)]
pub enum IssuanceOutcome {
    /// The issuer accepted one or more configurations.
    Issued {
        /// The issuer the wallet evaluated.
        credential_issuer: String,
        /// Successful configurations in order.
        credentials: Vec<IssuedConfiguration>,
        /// Failures from the same offer.
        failures: Vec<IssuanceFailure>,
    },
    /// A browser authorization started. Pass its callback URI to [Wallet::resume].
    AuthorizationRequired,
    /// The operation or browser authorization was cancelled.
    Cancelled,
}

impl From<core::IssuanceOutcome> for IssuanceOutcome {
    fn from(value: core::IssuanceOutcome) -> Self {
        match value {
            core::IssuanceOutcome::Issued {
                credential_issuer,
                credentials,
                failures,
            } => Self::Issued {
                credential_issuer,
                credentials: credentials
                    .into_iter()
                    .map(|item| IssuedConfiguration {
                        credential_configuration_id: item.credential_configuration_id,
                        format: item.format,
                        deferred: item.deferred,
                    })
                    .collect(),
                failures: failures
                    .into_iter()
                    .map(|item| IssuanceFailure {
                        credential_configuration_id: item.credential_configuration_id,
                        code: item.code,
                    })
                    .collect(),
            },
            core::IssuanceOutcome::AuthorizationRequired => Self::AuthorizationRequired,
            core::IssuanceOutcome::Cancelled => Self::Cancelled,
        }
    }
}

/// One picker entry resolved against the live account by the platform adapter.
#[derive(uniffi::Record)]
pub struct PickerSlot {
    /// Zero-based index of the requested credential query.
    pub query_index: u32,
    /// Local ID found for the picker reference.
    pub credential_id: String,
}

/// A platform hint. The wallet always reviews the actual disclosure.
#[derive(uniffi::Enum)]
pub enum PickerSelection {
    /// The user opened the wallet without selecting a credential.
    Wallet,
    /// A selection in the order returned by the picker. Reject missing references.
    Entries {
        /// One or more entries in picker order.
        slots: Vec<PickerSlot>,
    },
}

/// A link or an OS-verified invocation supplied by the native adapter.
#[derive(uniffi::Enum)]
pub enum PresentationRequest {
    /// A QR code or link.
    Uri {
        /// Original authorization request URI.
        uri: String,
    },
    /// An invocation received through the platform's Digital Credentials API.
    DcApi {
        /// Original protocol identifier.
        protocol: String,
        /// Platform request data passed through unchanged.
        data: String,
        /// Origin verified by the platform independently of the request.
        verified_origin: String,
        /// The user's choice in the platform picker.
        selection: PickerSelection,
    },
}

impl TryFrom<PresentationRequest> for LocalPresentation {
    type Error = WalletError;

    fn try_from(request: PresentationRequest) -> Result<Self, WalletError> {
        match request {
            PresentationRequest::Uri { uri } => Ok(Self::uri(uri)),
            PresentationRequest::DcApi {
                protocol,
                data,
                verified_origin,
                selection,
            } => {
                let selection = match selection {
                    PickerSelection::Wallet => engine_oid4vp::PickerSelection::Wallet,
                    PickerSelection::Entries { slots } => engine_oid4vp::PickerSelection::Entries(
                        slots
                            .into_iter()
                            .map(|slot| (slot.query_index as usize, slot.credential_id))
                            .collect(),
                    ),
                };
                Self::dc_api(&protocol, data, &verified_origin, selection).map_err(|error| {
                    match error {
                        StartError::Origin => WalletError::InvalidOrigin,
                        StartError::Selection => WalletError::InvalidSelection,
                        _ => WalletError::InvalidRequest,
                    }
                })
            }
        }
    }
}

/// The delivery channel for a response or an approved error.
#[derive(uniffi::Enum)]
pub enum Delivery {
    /// Pass the response directly to the platform.
    DcApi {
        /// Opaque response to return unchanged.
        response: String,
    },
    /// The host has been asked to open the verifier's redirect.
    Redirect {
        /// Approved redirect target.
        uri: String,
        /// The verifier's response code, if any.
        response_code: Option<String>,
    },
    /// The verifier received a direct post.
    Posted,
    /// The verifier answered a submission with an invalid response.
    InvalidAnswer {
        /// The response validator's refusal.
        reason: String,
    },
    /// Nothing to relay.
    Unavailable,
}

impl From<core::Delivery> for Delivery {
    fn from(value: core::Delivery) -> Self {
        match value {
            core::Delivery::DcApi { response } => Self::DcApi {
                response: Box::<str>::from(response).into_string(),
            },
            core::Delivery::Redirect { uri, response_code } => {
                Self::Redirect { uri, response_code }
            }
            core::Delivery::Posted => Self::Posted,
            core::Delivery::InvalidAnswer { reason } => Self::InvalidAnswer { reason },
            core::Delivery::Unavailable => Self::Unavailable,
        }
    }
}

/// The wallet's decision and the delivery outcome.
#[derive(uniffi::Enum)]
pub enum PresentationOutcome {
    /// The user approved the presentation.
    Presented {
        /// Exact local credentials used.
        credential_ids: Vec<String>,
        /// How the wallet answered.
        delivery: Delivery,
    },
    /// The wallet could not fulfill the request.
    Refused {
        /// Protocol error or local refusal.
        reason: Option<String>,
        /// The rule responsible, if known.
        rule: Option<String>,
        /// How the wallet released an error, if approved.
        delivery: Delivery,
    },
    /// The user declined or the caller cancelled.
    Cancelled {
        /// How the wallet released an explicit decline, if approved.
        delivery: Delivery,
    },
}

impl From<core::PresentationOutcome> for PresentationOutcome {
    fn from(value: core::PresentationOutcome) -> Self {
        match value {
            core::PresentationOutcome::Presented {
                credential_ids,
                delivery,
            } => Self::Presented {
                credential_ids,
                delivery: delivery.into(),
            },
            core::PresentationOutcome::Refused {
                reason,
                rule,
                delivery,
            } => Self::Refused {
                reason,
                rule,
                delivery: delivery.into(),
            },
            core::PresentationOutcome::Cancelled { delivery } => Self::Cancelled {
                delivery: delivery.into(),
            },
        }
    }
}

/// An unlocked account using its engine's providers. Drop it on lock or logout.
#[derive(uniffi::Object)]
pub struct Wallet {
    inner: core::LocalWallet,
    executor: Arc<Executor>,
}

impl Wallet {
    pub(crate) fn open(
        ports: Arc<engine_core::Ports>,
        executor: Arc<Executor>,
        account: String,
    ) -> Result<Arc<Self>, WalletError> {
        Ok(Arc::new(Self {
            inner: core::LocalWallet::new(ports, account)?,
            executor,
        }))
    }

    // Enter the existing runtime only during a poll (e.g. for the system clock's timer).
    // No detached task can keep issuing or presenting after the native future is dropped.
    async fn run<T, U: From<T>>(
        &self,
        operation: impl Future<Output = Result<T, core::LocalError>>,
    ) -> Result<U, WalletError> {
        let mut operation = pin!(operation);
        poll_fn(|cx| {
            let _context = self.executor.handle.enter();
            operation.as_mut().poll(cx)
        })
        .await
        .map(U::from)
        .map_err(WalletError::from)
    }
}

#[uniffi::export]
impl Wallet {
    /// Review the original request and present the user's exact choices.
    ///
    /// # Errors
    /// Malformed input, a busy wallet or a failed presentation.
    pub async fn present(
        &self,
        request: PresentationRequest,
    ) -> Result<PresentationOutcome, WalletError> {
        self.run(self.inner.present(request.try_into()?)).await
    }

    /// Issue credentials and stage the protected receipt through the issuance host.
    ///
    /// # Errors
    /// Missing protected storage, a busy wallet or failed issuance.
    pub async fn issue(&self, offer: IssueOffer) -> Result<IssuanceOutcome, WalletError> {
        self.run(self.inner.issue(offer.into())).await
    }

    /// Resume the pending authorization using the complete browser callback URI.
    ///
    /// # Errors
    /// An invalid callback, missing storage, a busy wallet or failed issuance.
    pub async fn resume(&self, redirect: String) -> Result<IssuanceOutcome, WalletError> {
        self.run(self.inner.resume(&redirect)).await
    }

    /// Stop the active operation or clear a pending grant. Returns whether work was cancelled.
    ///
    /// # Errors
    /// Protected storage could not clear the pending grant.
    pub async fn cancel(&self) -> Result<bool, WalletError> {
        self.run(self.inner.cancel()).await
    }
}
