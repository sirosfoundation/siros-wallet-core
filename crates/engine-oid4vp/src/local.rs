//! One unlocked wallet. The host supplies its normal ports and an opaque account scope.
//! A WMP channel can orchestrate one invocation. It never supplies local wallet record IDs.

use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use engine_core::oid4vci::{IssuanceStart, Oid4vciFlow};
use engine_core::runtime::{FlowContext, FlowEvent, FlowEvents, FlowHandler};
use engine_core::Ports;
use futures_util::future::{AbortHandle, AbortRegistration, Abortable};
use futures_util::TryFutureExt;
use parking_lot::Mutex;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::value::{to_raw_value, RawValue};
use sha2::{Digest, Sha256};
use wmp_core::context::RequestContext;
use wmp_core::handler::HandlerError;
use wmp_core::methods::{FlowActionParams, FlowStartParams};
use wmp_core::session::Session;

use crate::{LocalPresentation, Oid4vpFlow, PdpTrust};

/// Local failures never carry credentials, raw errors from a host, or authorization codes.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LocalError {
    /// The wallet needs a stable account scope.
    #[error("missing wallet account")]
    Account,
    /// Another operation is already awaiting a wallet callback.
    #[error("wallet operation in progress")]
    Busy,
    /// Could not mint a fresh flow ID.
    #[error("wallet randomness unavailable")]
    Random,
    /// The protected store failed.
    #[error("authorization storage unavailable")]
    Storage,
    /// A redirect must belong to this wallet's pending grant.
    #[error("invalid or expired authorization redirect")]
    Redirect,
    /// The issuer refused the authorization.
    #[error("authorization failed")]
    Authorization,
    /// The host must accept every issued credential into protected storage.
    #[error("wallet issuance storage unavailable")]
    ReceiptUnavailable,
    /// The issuance flow could not complete.
    #[error("issuance failed")]
    Issuance,
    /// The presentation flow could not complete.
    #[error("presentation failed")]
    Presentation,
    /// The engine did not report a valid terminal outcome or handoff.
    #[error("incomplete operation")]
    Incomplete,
}

impl LocalError {
    /// Stable error code for platform bindings.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Account => "missing_account",
            Self::Busy => "busy",
            Self::Random => "random_unavailable",
            Self::Storage => "storage_unavailable",
            Self::Redirect => "invalid_redirect",
            Self::Authorization => "authorization_failed",
            Self::ReceiptUnavailable => "issuance_storage_unavailable",
            Self::Issuance => "issuance_failed",
            Self::Presentation => "presentation_failed",
            Self::Incomplete => "incomplete_operation",
        }
    }
}

/// A child prompt received on the authenticated WMP transport (OpenID4x §§3.2–3.3).
/// The transport supplies the session and *parent* flow that received the prompt.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Prompt {
    /// Authenticated WMP session.
    pub session_id: String,
    /// Parent OID4VP flow.
    pub flow_id: String,
    /// Child parameters, including parent_flow_id.
    pub params: serde_json::Value,
    /// The trust_evaluated event of this parent (OpenID4x §7.4).
    pub trust: serde_json::Value,
}

/// Result of the server's one delivery to the verifier (OpenID4x §3.2.4).
#[derive(Default, Deserialize)]
pub struct RemoteReceipt {
    /// Verifier's return link, if any.
    pub redirect_uri: Option<String>,
    /// Verifier's response code, if any.
    pub response_code: Option<String>,
}

/// One authenticated WMP session bound to one presentation. The adapter owns
/// correlation, cancellation on disconnect and deadlines. Never retry a submission.
#[async_trait::async_trait]
pub trait PresentationChannel: Send + Sync {
    /// Start the original link and wait for the match child.
    async fn start(&self, link: &str) -> Result<Prompt, LocalError>;
    /// Report a positive match and await the parent's consent step.
    async fn matched(&self) -> Result<(), LocalError>;
    /// Report an unsatisfied request without disclosing wallet information.
    async fn unmatched(&self) -> Result<(), LocalError>;
    /// Decline at review or signing. Return the optional, unverified redirect URI.
    async fn decline(&self) -> Result<Option<String>, LocalError>;
    /// Send only the disclosure decision and query IDs, then await the sign child.
    async fn select(&self, params: serde_json::Value) -> Result<Prompt, LocalError>;
    /// Complete the sign child and await the parent's terminal result.
    async fn submit(&self, result: serde_json::Value) -> Result<RemoteReceipt, LocalError>;
}

/// A verifier response returns through exactly one delivery channel.
#[derive(Serialize)]
#[serde(tag = "channel", rename_all = "snake_case")]
pub enum Delivery {
    /// Pass the response directly to the platform's Digital Credentials API.
    DcApi {
        /// The opaque platform response object, including a possible protocol error.
        response: Box<RawValue>,
    },
    /// The wallet already submitted the response and asked the host to open this URI.
    Redirect {
        /// Destination approved by the core.
        uri: String,
        /// The verifier's response code, when present.
        response_code: Option<String>,
    },
    /// The verifier received a direct post without a redirect.
    Posted,
    /// The verifier received a submission but its answer was invalid.
    InvalidAnswer {
        /// What the response validator rejected.
        reason: String,
    },
    /// No response to relay.
    Unavailable,
}

/// The wallet's decision and any data the calling platform needs to return.
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PresentationOutcome {
    /// An approved presentation.
    Presented {
        /// The exact credentials actually used.
        credential_ids: Vec<String>,
        /// The response route.
        delivery: Delivery,
    },
    /// A request the wallet could not fulfill.
    Refused {
        /// Protocol error or local refusal.
        reason: Option<String>,
        /// Rule responsible for the refusal, where applicable.
        rule: Option<String>,
        /// The response route, if the user released an error.
        delivery: Delivery,
    },
    /// The user declined or the caller cancelled.
    Cancelled {
        /// The response route for an explicit decline, if released.
        delivery: Delivery,
    },
}

/// A credential offer from a QR code or a link.
#[derive(Serialize)]
pub struct IssueOffer {
    credential_offer: String,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    selected_credential_configuration_ids: Vec<String>,
}

impl IssueOffer {
    /// An openid-credential-offer URI, by value or by reference.
    #[must_use]
    pub fn new(uri: String) -> Self {
        Self {
            credential_offer: uri,
            redirect_uri: None,
            client_id: None,
            selected_credential_configuration_ids: Vec::new(),
        }
    }

    /// The wallet's registered authorization callback and optional registered client ID.
    #[must_use]
    pub fn with_authorization(mut self, redirect_uri: String, client_id: Option<String>) -> Self {
        self.redirect_uri = Some(redirect_uri);
        self.client_id = client_id;
        self
    }

    /// Add one configuration the user already selected. Otherwise use the host's policy.
    #[must_use]
    pub fn with_configuration(mut self, id: String) -> Self {
        self.selected_credential_configuration_ids.push(id);
        self
    }
}

/// Public summary of an issued configuration. The protected store receives the actual instances.
#[derive(Deserialize, Serialize)]
pub struct Issued {
    /// The selected issuer configuration.
    pub credential_configuration_id: String,
    /// The issuer's credential format.
    pub format: String,
    /// Whether delivery is deferred.
    pub deferred: bool,
}

/// An individual configuration that could not be issued.
#[derive(Deserialize, Serialize)]
pub struct IssuanceFailure {
    /// The failing configuration.
    pub credential_configuration_id: String,
    /// The issuer's error code, where supplied.
    pub code: Option<String>,
}

/// The browser may still need to return an authorization response.
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IssuanceOutcome {
    /// Successful configurations and any failures from the same offer.
    Issued {
        /// The credential issuer that the wallet evaluated.
        credential_issuer: String,
        /// Successful configurations, in selection order.
        credentials: Vec<Issued>,
        /// Any configurations that failed in this batch.
        failures: Vec<IssuanceFailure>,
    },
    /// The host has opened the authorization URL. Pass the redirect to [LocalWallet::resume].
    AuthorizationRequired,
    /// The operation or browser authorization was cancelled.
    Cancelled,
}

#[derive(Deserialize)]
struct Receipt {
    credential_issuer: String,
    credentials: Vec<Issued>,
    #[serde(default)]
    failures: Vec<IssuanceFailure>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Answer {
    presented: bool,
    declined: bool,
    refused: bool,
    dismissed: bool,
    credential_ids: Vec<String>,
    reason: Option<String>,
    rule: Option<String>,
    dc_api_response: Option<Box<RawValue>>,
    redirect_uri: Option<String>,
    response_code: Option<String>,
    answer_error: Option<String>,
}

impl Answer {
    fn outcome(self) -> Result<PresentationOutcome, LocalError> {
        let delivery = match (self.dc_api_response, self.redirect_uri, self.answer_error) {
            (Some(response), None, None) => Delivery::DcApi { response },
            (None, Some(uri), None) => Delivery::Redirect {
                uri,
                response_code: self.response_code,
            },
            (None, None, Some(reason)) => Delivery::InvalidAnswer { reason },
            (None, None, None) if self.presented => Delivery::Posted,
            (None, None, None) => Delivery::Unavailable,
            _ => return Err(LocalError::Incomplete),
        };
        match (self.presented, self.declined, self.refused) {
            (true, false, false) => Ok(PresentationOutcome::Presented {
                credential_ids: self.credential_ids,
                delivery,
            }),
            (false, true, false) => Ok(PresentationOutcome::Cancelled { delivery }),
            (false, false, true) if self.dismissed => {
                Ok(PresentationOutcome::Cancelled { delivery })
            }
            (false, false, true) => Ok(PresentationOutcome::Refused {
                reason: self.reason,
                rule: self.rule,
                delivery,
            }),
            _ => Err(LocalError::Incomplete),
        }
    }
}

// FlowContext currently reports progress and completion to its peer. Bind a private,
// write-only receiver to this operation and retain just its typed result. Progress
// payloads can contain a PKCE verifier or credential data and must stay private.
enum Completion<T> {
    Waiting,
    Done(T),
}

struct Events<T> {
    result: Mutex<Option<Completion<T>>>,
}

impl<T: DeserializeOwned + Send> FlowEvents for Events<T> {
    fn deliver(&self, ctx: &FlowContext, event: FlowEvent<'_>) -> Result<(), HandlerError> {
        let failed = || {
            HandlerError::Rpc(wmp_core::error::RpcError::code(
                wmp_core::error::ERR_INTERNAL_ERROR,
            ))
        };
        let result = match event {
            FlowEvent::Progress(step, _) => {
                ctx.ports.host.progress(&ctx.flow_id, step, None);
                if step != "authorization_required" {
                    return Ok(());
                }
                Completion::Waiting
            }
            FlowEvent::Complete(value) => {
                Completion::Done(serde_json::from_str(value.get()).map_err(|_| failed())?)
            }
            FlowEvent::Error(_, _, _) => return Err(failed()),
        };
        let mut current = self.result.lock();
        if current.is_some() {
            return Err(failed());
        }
        *current = Some(result);
        Ok(())
    }
}

struct Operation<T> {
    ctx: FlowContext,
    events: Arc<Events<T>>,
}

impl<T> Operation<T> {
    fn start(&self, params: Option<Box<RawValue>>) -> FlowStartParams {
        FlowStartParams {
            wmp: self.ctx.metadata(),
            flow_id: self.ctx.flow_id.clone(),
            flow_type: self.ctx.flow_type.clone(),
            params,
            timeout: None,
        }
    }

    fn completion(&self) -> Result<Completion<T>, LocalError> {
        self.events
            .result
            .lock()
            .take()
            .ok_or(LocalError::Incomplete)
    }
}

/// A wallet scoped to one unlocked account. Use the same protected KeyValue store and
/// account scope after a browser redirect or process restart. Drop the wallet on logout.
pub struct LocalWallet {
    ports: Arc<Ports>,
    account: String,
    active: Mutex<Option<AbortHandle>>,
    pending: Mutex<Option<String>>,
}

// The host can drop an outstanding future, including during a callback.
struct Running<'a>(&'a Mutex<Option<AbortHandle>>);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        *self.0.lock() = None;
    }
}

impl LocalWallet {
    /// Bind an opaque wallet-local account reference and the host's existing ports.
    ///
    /// # Errors
    ///
    /// An empty account cannot own a pending authorization.
    pub fn new(ports: Arc<Ports>, account: String) -> Result<Self, LocalError> {
        if account.is_empty() {
            return Err(LocalError::Account);
        }
        Ok(Self {
            ports,
            account: format!(
                "local:{}",
                URL_SAFE_NO_PAD.encode(Sha256::digest(account.as_bytes()))
            ),
            active: Mutex::new(None),
            pending: Mutex::new(None),
        })
    }

    fn begin(&self) -> Result<(Running<'_>, AbortRegistration), LocalError> {
        let mut current = self.active.lock();
        if current.is_some() {
            return Err(LocalError::Busy);
        }
        let (handle, registration) = AbortHandle::new_pair();
        *current = Some(handle);
        Ok((Running(&self.active), registration))
    }

    fn id(&self) -> Result<String, LocalError> {
        let mut id = [0; 16];
        if !self.ports.rng.fill(&mut id) {
            return Err(LocalError::Random);
        }
        Ok(URL_SAFE_NO_PAD.encode(id))
    }

    fn operation<T: DeserializeOwned + Send + 'static>(
        &self,
        flow_type: &str,
        flow_id: String,
    ) -> Operation<T> {
        let events = Arc::new(Events {
            result: Mutex::new(None),
        });
        let session = Some(Session {
            id: self.account.clone(),
            owner: self.account.clone(),
            ..Session::default()
        });
        let ctx = FlowContext {
            flow_id,
            flow_type: flow_type.to_owned(),
            session: session.clone(),
            ports: self.ports.clone(),
            events: events.clone(),
            request_context: RequestContext {
                session,
                ..RequestContext::default()
            },
        };
        Operation { ctx, events }
    }

    /// Review and present through the same trust, wallet, signing and optional proof ports.
    ///
    /// # Errors
    ///
    /// A required wallet or protocol operation failed. User decisions are typed outcomes.
    pub async fn present(
        &self,
        request: LocalPresentation,
    ) -> Result<PresentationOutcome, LocalError> {
        self.presentation(request, None).await
    }

    /// Present a QR code or link through a WMP orchestrator. Local wallet ports
    /// retain review, authentication, holder keys, proof work and sealing.
    ///
    /// # Errors
    ///
    /// The channel failed, a prompt disagreed with the request or the wallet could not present.
    pub async fn present_remote(
        &self,
        link: String,
        channel: &dyn PresentationChannel,
    ) -> Result<PresentationOutcome, LocalError> {
        self.presentation(LocalPresentation::uri(link), Some(channel))
            .await
    }

    async fn presentation(
        &self,
        request: LocalPresentation,
        channel: Option<&dyn PresentationChannel>,
    ) -> Result<PresentationOutcome, LocalError> {
        let (_running, cancel) = self.begin()?;
        let op = self.operation::<Answer>("oid4vp", self.id()?);
        let handler = Oid4vpFlow::new(Some(Arc::new(PdpTrust)));
        let params = op.start(None);
        let run = handler.present_over(&op.ctx, &params, request, channel);
        match Abortable::new(run, cancel).await {
            Err(_) => Ok(PresentationOutcome::Cancelled {
                delivery: Delivery::Unavailable,
            }),
            Ok(Err(_)) => Err(LocalError::Presentation),
            Ok(Ok(_)) => match op.completion()? {
                Completion::Done(answer) => answer.outcome(),
                Completion::Waiting => Err(LocalError::Incomplete),
            },
        }
    }

    fn begin_issuance(&self) -> Result<(Running<'_>, AbortRegistration), LocalError> {
        if !self.ports.host.receives_issuance() {
            return Err(LocalError::ReceiptUnavailable);
        }
        self.begin()
    }

    /// Issue from an offer. The host opens any required browser authorization and receives
    /// the protected issuance receipt before this method reports issued configurations.
    ///
    /// # Errors
    ///
    /// Another issuance is pending, or the offer or a required operation failed.
    pub async fn issue(&self, offer: IssueOffer) -> Result<IssuanceOutcome, LocalError> {
        let (_running, cancel) = self.begin_issuance()?;
        if self.pending.lock().is_some() {
            return Err(LocalError::Busy);
        }
        if offer
            .selected_credential_configuration_ids
            .iter()
            .any(String::is_empty)
        {
            return Err(LocalError::Issuance);
        }
        let op = self.operation("oid4vci", self.id()?);
        let params = op.start(Some(
            to_raw_value(&offer).map_err(|_| LocalError::Issuance)?,
        ));
        self.issuance(&op, Oid4vciFlow.start_local(&op.ctx, &params), cancel)
            .await
    }

    /// Resume the account's original issuance from the complete authorization callback URI.
    ///
    /// # Errors
    ///
    /// The callback does not belong to this wallet, has expired, or could not be redeemed.
    pub async fn resume(&self, redirect: &str) -> Result<IssuanceOutcome, LocalError> {
        #[derive(Deserialize, Serialize)]
        struct Answer {
            state: String,
            code: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            iss: Option<String>,
            error: Option<String>,
        }
        let (_running, cancel) = self.begin_issuance()?;
        let (_, query) = redirect.split_once('?').ok_or(LocalError::Redirect)?;
        let answer: Answer = serde_urlencoded::from_str(query).map_err(|_| LocalError::Redirect)?;
        let id = Oid4vciFlow::local_redirect(
            self.ports.kv.as_ref(),
            &self.account,
            &answer.state,
            redirect,
        )
        .await
        .map_err(|_| LocalError::Storage)?
        .ok_or(LocalError::Redirect)?;
        if self
            .pending
            .lock()
            .as_ref()
            .is_some_and(|pending| pending != &id)
        {
            return Err(LocalError::Redirect);
        }
        match (&answer.code, &answer.error) {
            (Some(code), None) if !code.is_empty() => {}
            (None, Some(error)) => {
                self.discard(&id).await?;
                return if error == "access_denied" {
                    Ok(IssuanceOutcome::Cancelled)
                } else {
                    Err(LocalError::Authorization)
                };
            }
            _ => return Err(LocalError::Redirect),
        }
        let op = self.operation("oid4vci", id);
        let params = FlowActionParams {
            wmp: op.ctx.metadata(),
            flow_id: op.ctx.flow_id.clone(),
            action: "authorization_complete".to_owned(),
            params: Some(to_raw_value(&answer).map_err(|_| LocalError::Redirect)?),
        };
        self.issuance(
            &op,
            Oid4vciFlow
                .handle_action(&op.ctx, &params)
                .map_ok(|_| IssuanceStart::Started),
            cancel,
        )
        .await
    }

    async fn issuance(
        &self,
        op: &Operation<Receipt>,
        action: impl std::future::Future<
            Output = Result<IssuanceStart, wmp_core::handler::HandlerError>,
        >,
        cancel: AbortRegistration,
    ) -> Result<IssuanceOutcome, LocalError> {
        match Abortable::new(action, cancel).await {
            Err(_) => {
                self.discard(&op.ctx.flow_id).await?;
                Ok(IssuanceOutcome::Cancelled)
            }
            Ok(Err(_)) => {
                self.discard(&op.ctx.flow_id).await?;
                Err(LocalError::Issuance)
            }
            Ok(Ok(IssuanceStart::Cancelled)) => Ok(IssuanceOutcome::Cancelled),
            Ok(Ok(IssuanceStart::Started)) => match op.completion()? {
                Completion::Waiting => {
                    *self.pending.lock() = Some(op.ctx.flow_id.clone());
                    Ok(IssuanceOutcome::AuthorizationRequired)
                }
                Completion::Done(receipt) => {
                    *self.pending.lock() = None;
                    Ok(IssuanceOutcome::Issued {
                        credential_issuer: receipt.credential_issuer,
                        credentials: receipt.credentials,
                        failures: receipt.failures,
                    })
                }
            },
        }
    }

    async fn discard(&self, id: &str) -> Result<bool, LocalError> {
        let removed =
            Oid4vciFlow::cancel_local_authorization(self.ports.kv.as_ref(), &self.account, id)
                .await
                .map_err(|_| LocalError::Storage)?;
        *self.pending.lock() = None;
        Ok(removed)
    }

    /// Stop the active operation at its next suspension, or clear a pending browser grant.
    /// This cannot retract an answer already submitted to a verifier.
    ///
    /// # Errors
    ///
    /// The protected store could not clear the pending grant.
    pub async fn cancel(&self) -> Result<bool, LocalError> {
        let active = self.active.lock().clone();
        if let Some(active) = active {
            active.abort();
            return Ok(true);
        }
        let (_running, _) = self.begin()?;
        let pending = self.pending.lock().clone();
        match pending {
            Some(id) => self.discard(&id).await,
            None => Ok(false),
        }
    }
}
