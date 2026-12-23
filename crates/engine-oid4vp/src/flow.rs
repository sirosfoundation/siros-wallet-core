//! The core path: a flow's request through siros-openid4vp and its plug-ins, each effect
//! performed over the engine's ports between the core's synchronous steps (design §10.4).
//!
//! The steps, in order:
//! 1. the arrival: the Request Object's fetch by URI, or the DC API's `data`;
//! 2. the envelope, and its trust questions put to the trust service;
//! 3. the authentication under the decisions;
//! 4. phase 1: the request's rules, the match, and the consent the End-User gives;
//! 5. phase 2: authenticate at `Prepared::need`, recheck the selected registrations against
//!    the live wallet, fetch profile resources and chosen `zkp_req` seeds, then answer each
//!    presentation's signatures and proofs in order;
//! 6. the delivery, which the hold point releases.
//!
//! Each request is handled once. Protocol refusals follow the core's error route and hold
//! point. A missing host capability ends the local flow before it can disclose credentials.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use engine_core::runtime::FlowContext;
use engine_ports::{
    AuthenticationFactor, AuthenticationParams, AuthenticationResult, AuthenticationStrength,
    CoreConsentParams, DisclosureContext, FetchPurpose, HostError, HttpRequest, HttpResponse,
    ProofParams, RedirectPolicy, SeedParams, SignParams, WalletParams,
};
use serde_json::json;
use siros_consent_ui::{VerifierBlock, VerifierError, WalletConsents, WireError};
use siros_i18n::Context;
use siros_openid4vp::arrival::{DcApiProtocols, FailedStatus, FetchFailure, Received};
use siros_openid4vp::authenticate::{Authenticated, OriginPolicy, TrustConfig, Unauthenticated};
use siros_openid4vp::effects::{Decision, Evaluation, Fetch as Fetched, Resource, Verdict};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::host::{
    AttackDetection, Authentication, AuthenticationNeed, Factor, FalseAcceptRate, FormatAsk,
    Inherence, Isolation, Knowledge, Modality, Possession, Seconds, Sensor, SignAsk, SignFailed,
    Signature, Timestamp,
};
use siros_openid4vp::ids::{CredentialId, FormatId, Origin};
use siros_openid4vp::jose::Skew;
use siros_openid4vp::matching::{
    Accepted, ConsentPlans, Invocation, MatchDecision, RecordId, Selection, UnmetCode,
};
use siros_openid4vp::media::MediaType;
use siros_openid4vp::plugins::{Fault, Registry};
use siros_openid4vp::recourse::{DcApiErrors, Failure, Rejected, Reply};
use siros_openid4vp::refusal::{Refusal, Refused};
use siros_openid4vp::request::Request;
use siros_openid4vp::resolve::{
    Built, Delivery, Finding, Outcome, Prepared, Round, Route, Signing, SigningStep,
};
use siros_openid4vp::rows::HttpsUrl;
use siros_openid4vp::uri::ResponseUriAnswer;
use siros_openid4vp::uri::{FetchAnswer, NoFetch, RedirectTarget, RequestObjectFetch, UriArrival};
use siros_syntax::AllOf;
use siros_zkp_catalogues::attestation::SecretSeed;
use wmp_core::handler::HandlerError;
use wmp_core::methods::{FlowStartParams, FlowStartResult};

use crate::arrive::{LocalPresentation, Start};
use crate::decryption::{EngineRequestDecryption, Random};
use crate::fault::fault;
use crate::hold::{Acted, Held, Released};
use crate::host::{EngineHost, EngineSecrets, Shared};
use crate::local::PresentationChannel;
use crate::registry;
use crate::trust::TrustService;
use crate::wallet::{RegistrationKey, WalletData};
use engine_host_match::signature::SignatureCheck;

mod channel;
pub(crate) mod projection;
#[cfg(feature = "wmp")]
pub(crate) mod remote;

/// Where this flow performs credential operations. A remote flow has no wallet snapshot.
pub(crate) enum Wallet<'a> {
    Local(
        &'a mut WalletData,
        &'a LocalPresentation,
        Option<&'a dyn PresentationChannel>,
    ),
    #[cfg(feature = "wmp")]
    Remote(&'a dyn remote::RemoteWallet),
}

impl Wallet<'_> {
    fn local(&self) -> Option<&WalletData> {
        match self {
            Self::Local(data, ..) => Some(data),
            #[cfg(feature = "wmp")]
            Self::Remote(_) => None,
        }
    }

    async fn refusal(
        &self,
        ctx: &FlowContext,
        params: &FlowStartParams,
        held: Held,
        registry: &Registry<EngineHost>,
    ) -> Result<FlowStartResult, HandlerError> {
        // WMP has no act callback before selection. No verifier response leaves here.
        match self {
            Self::Local(_, _, None) => hold(ctx, params, held, registry).await,
            Self::Local(_, _, Some(_)) => {
                complete(
                    ctx,
                    params,
                    json!({
                        "refused": true, "reason": held.error(), "rule": held.rule()
                    }),
                )
                .await
            }
            #[cfg(feature = "wmp")]
            Self::Remote(_) => Err(flow_error("the verifier request was refused")),
        }
    }
}

/// The Request Object's size bound: design §4.3, 2 MiB at least.
const MAX_REQUEST_OBJECT: usize = 2 << 20;
/// The Response URI's answer's size bound.
const MAX_ANSWER: usize = 64 << 10;
/// An image's size bound, as PaSO View §3 inlines one of about 932 KB.
const MAX_IMAGE: usize = 2 << 20;
/// Each request's timeout.
const TIMEOUT_MS: u64 = 10_000;
/// The clock skew the authentication allows (HAIP's width).
const SKEW: Seconds = Seconds(60);
/// The media type of a Request Object (RFC 9101 §5.2.3, §10.2.1).
const REQUEST_OBJECT_TYPE: &str = "application/oauth-authz-req+jwt";

/// What the core path runs with.
pub(crate) struct Setup<'s> {
    /// The trust service.
    pub(crate) trust: &'s dyn TrustService,
    /// What the wallet does with an error over the DC API (§15.9.2).
    pub(crate) dc_api_errors: DcApiErrors,
}

/// A local flow error with its reason.
pub(crate) fn flow_error(reason: impl std::fmt::Display) -> HandlerError {
    HandlerError::Rpc(wmp_core::error::RpcError::new(
        wmp_core::error::ERR_FLOW_ERROR,
        Some(json!({ "reason": reason.to_string() })),
    ))
}

/// The flow's start result.
fn started(params: &FlowStartParams) -> FlowStartResult {
    FlowStartResult {
        wmp: wmp_core::types::Metadata::default(),
        flow_id: params.flow_id.clone(),
        flow_type: params.flow_type.clone(),
    }
}

/// The clock, read when a step begins.
pub(crate) fn now(ctx: &FlowContext) -> Result<Timestamp, HandlerError> {
    let seconds = ctx.clock().now_unix();
    u64::try_from(seconds)
        .map(Timestamp)
        .map_err(|_| flow_error(format!("the clock reads {seconds}, before the Unix epoch")))
}

/// Each call asks the host for live credential status, including after a
/// user prompt. The request URI and the verifier's trust decision stay in the flow.
pub(crate) async fn read_wallet(ctx: &FlowContext) -> Result<WalletData, HandlerError> {
    let answer = ctx
        .host()
        .request_wallet(WalletParams {
            flow_id: ctx.flow_id.clone(),
        })
        .await
        .map_err(|error| match error {
            HostError::Unsupported => flow_error("request_wallet unavailable"),
            other => flow_error(other),
        })?;
    WalletData::of(answer, now(ctx)?).map_err(flow_error)
}

/// The completion of a flow, and its start result.
async fn complete(
    ctx: &FlowContext,
    params: &FlowStartParams,
    completion: serde_json::Value,
) -> Result<FlowStartResult, HandlerError> {
    ctx.complete(&completion).await?;
    Ok(started(params))
}

/// A GET or POST of the Request Object (RFC 9101 §5.2.3, §5.10), with no redirect (§10.4.1).
fn request_object(fetch: RequestObjectFetch<'_>) -> HttpRequest {
    let accept = ("Accept".to_owned(), REQUEST_OBJECT_TYPE.to_owned());
    let (method, uri, headers, body) = match fetch {
        RequestObjectFetch::Get(uri) => ("GET", uri.as_str(), vec![accept], Vec::new()),
        RequestObjectFetch::Post { uri, body } => (
            "POST",
            uri.as_str(),
            vec![
                accept,
                (
                    "Content-Type".to_owned(),
                    "application/x-www-form-urlencoded".to_owned(),
                ),
            ],
            body.as_str().as_bytes().to_vec(),
        ),
    };
    HttpRequest {
        method: method.to_owned(),
        url: uri.to_owned(),
        headers,
        body,
        purpose: FetchPurpose::RequestObject,
        max_response_bytes: MAX_REQUEST_OBJECT,
        redirects: RedirectPolicy::None,
        allow_plaintext: false,
        timeout_ms: TIMEOUT_MS,
    }
}

/// A response header's value, its name compared without case (RFC 9110 §5.1).
fn header<'r>(response: &'r HttpResponse, name: &str) -> Option<&'r str> {
    response
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Whether a `Content-Type` names `media`, its parameters aside (RFC 9110 §8.3.1).
fn is_media(content_type: Option<&str>, media: &str) -> bool {
    content_type
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(media))
}

/// The core's reading of the fetch's response: the body of a 200 that names the Request
/// Object's media type; U9's failure otherwise (§5.10.2).
fn fetch_answer(response: &Result<HttpResponse, engine_ports::HttpError>) -> FetchAnswer<'_> {
    let Ok(response) = response else {
        return FetchAnswer::Failed(FetchFailure::Transport);
    };
    if response.status != 200 {
        return FetchAnswer::Failed(match FailedStatus::new(response.status) {
            Some(status) => FetchFailure::Status { status },
            None => FetchFailure::Transport,
        });
    }
    if !is_media(header(response, "Content-Type"), REQUEST_OBJECT_TYPE) {
        return FetchAnswer::Failed(FetchFailure::MediaType);
    }
    match std::str::from_utf8(&response.body) {
        Ok(body) => FetchAnswer::Body(body),
        // A body that is no UTF-8 is no JWS the wallet reads: no response.
        Err(_) => FetchAnswer::Failed(FetchFailure::Transport),
    }
}

/// The held reply of a request refused before its Verifier is authenticated: `reply`'s, or the
/// wallet's own refusal when the trust service's policy refused the Verifier (A6).
fn rejected_reply(
    rejected: &Rejected<'_>,
    policy: DcApiErrors,
    refused_by_policy: bool,
) -> Result<Held, HandlerError> {
    use siros_explain::Explain;
    if let Failure::Fault(fault) = rejected.failure() {
        return Err(flow_error(fault));
    }
    let target = rejected.route().map(|route| route.target());
    let rule = rejected.failure().id();
    let untrusted = matches!(
        rejected.failure(),
        Failure::Unauthenticated(Unauthenticated::Untrusted { .. })
    );
    if refused_by_policy && untrusted {
        return Ok(Held::of(
            rejected.refusal(policy).map_err(flow_error)?,
            "access_denied",
            rule,
            target,
        ));
    }
    let code = rejected
        .failure()
        .code()
        .map_or_else(String::new, |code| code.as_str().to_owned());
    Ok(Held::of(
        rejected.reply(policy).map_err(flow_error)?,
        &code,
        rule,
        target,
    ))
}

/// Translates a host authentication factor into the presentation core's typed factor.
/// Hosts can use the same mapping when checking a profile's authentication methods.
pub fn factor(factor: AuthenticationFactor) -> Factor {
    match factor {
        AuthenticationFactor::Knowledge { method, length } => Factor::Knowledge(match method {
            engine_ports::KnowledgeMethod::Pin => Knowledge::Pin(length),
            engine_ports::KnowledgeMethod::Passphrase => Knowledge::Passphrase(length),
            engine_ports::KnowledgeMethod::Pattern => Knowledge::Pattern,
            engine_ports::KnowledgeMethod::Unknown => Knowledge::Unknown,
        }),
        AuthenticationFactor::Possession { holder } => Factor::Possession(match holder {
            engine_ports::KeyHolder::RemoteWscd => Possession::RemoteWscd,
            engine_ports::KeyHolder::LocalExternalWscd => Possession::LocalExternalWscd,
            engine_ports::KeyHolder::LocalInternalWscd => Possession::LocalInternalWscd,
            engine_ports::KeyHolder::LocalNativeWscd => Possession::LocalNativeWscd,
            engine_ports::KeyHolder::Software => Possession::Software,
        }),
        AuthenticationFactor::Inherence {
            modality,
            external_sensor,
            isolation,
            false_accepts_one_in,
            attack_detection,
        } => Factor::Inherence(Inherence {
            modality: match modality {
                engine_ports::InherenceModality::Fingerprint => Modality::Fingerprint,
                engine_ports::InherenceModality::Face => Modality::Face,
                engine_ports::InherenceModality::Iris => Modality::Iris,
                engine_ports::InherenceModality::Unknown => Modality::Unknown,
            },
            sensor: if external_sensor {
                Sensor::External
            } else {
                Sensor::Device
            },
            isolation: match isolation {
                engine_ports::InherenceIsolation::Hardware => Isolation::Hardware,
                engine_ports::InherenceIsolation::None => Isolation::None,
                engine_ports::InherenceIsolation::Unreported => Isolation::Unreported,
            },
            false_accepts: false_accepts_one_in.map(FalseAcceptRate::one_in),
            attack_detection: match attack_detection {
                engine_ports::AttackDetectionReport::Present => AttackDetection::Present,
                engine_ports::AttackDetectionReport::Absent => AttackDetection::Absent,
                engine_ports::AttackDetectionReport::Unreported => AttackDetection::Unreported,
            },
        }),
    }
}

/// The core's authentication from the End-User's factors, as the host reports them.
fn authentication(answer: AuthenticationResult) -> Result<Authentication, HandlerError> {
    let factors = answer.factors.into_iter().map(factor).collect();
    let factors = AllOf::new(factors)
        .ok_or_else(|| flow_error("the host's authentication names no factor"))?;
    Ok(Authentication::new(Timestamp(answer.completed_at), factors))
}

/// What phase 1 gives: the consent screens to show, an image the screens show that the engine
/// fetches first, or the flow's end.
enum PhaseOne {
    Consents(serde_json::Value, ConsentPlans),
    Unfetched(HttpsUrl),
    End(PhaseEnd),
}

/// A refusal stays on the authenticated route. Without an error mode only the wallet
/// learns of it.
enum PhaseEnd {
    Reply(Box<Held>),
    Unroutable,
}

fn refused_end(
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    refused: &Refused,
    policy: DcApiErrors,
    host: &EngineHost,
) -> Result<PhaseEnd, HandlerError> {
    Ok(
        refusal_reply(authenticated, registry, refused, policy, host)
            .map_err(flow_error)?
            .map_or(PhaseEnd::Unroutable, |held| PhaseEnd::Reply(Box::new(held))),
    )
}

/// Phase 1's request rules over the authenticated request: C1 to C4 and C8, the routing's,
/// C6, the mode's, each format's and each profile's (`Accepted::new`). `None` when they accept
/// it, else phase 1's end for their refusal.
fn request_rules(
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    policy: DcApiErrors,
    host: &EngineHost,
) -> Result<Option<PhaseEnd>, HandlerError> {
    let refused = match Request::authenticated(authenticated) {
        Ok(request) => match Accepted::new(&request, registry) {
            Ok(_) => return Ok(None),
            Err(refused) => refused,
        },
        Err(refused) => refused,
    };
    refused_end(authenticated, registry, &refused, policy, host).map(Some)
}

/// The held reply of a refused request on the authenticated request's route; `None` when its
/// mode names no registered error mode (C5), and the End-User alone hears of it.
fn refusal_reply(
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    refused: &Refused,
    policy: DcApiErrors,
    host: &EngineHost,
) -> Result<Option<Held>, Fault> {
    let first = refused.refusals().first();
    let code = first.map_or_else(String::new, |first| first.code().as_str().to_owned());
    let rule = first.map_or("", |first| first.rule().id());
    match Route::new(authenticated, registry, host) {
        Ok(route) => Ok(Some(Held::of(
            route.refusal(refused, policy, host)?,
            &code,
            rule,
            Some(&route_target(authenticated)),
        ))),
        Err(Outcome::Unroutable(_)) => Ok(None),
        Err(Outcome::Fault(fault)) => Err(fault),
        Err(other) => Err(crate::fault::caused(
            siros_openid4vp::detail!("the route of an authenticated request"),
            other,
        )),
    }
}

/// The unmet request's held reply on its route (§15.4.1: `access_denied` or
/// `vp_formats_not_supported`, without a description).
fn unmet_reply(
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    code: siros_openid4vp::matching::UnmetCode,
    policy: DcApiErrors,
    host: &EngineHost,
) -> Result<Option<Held>, Fault> {
    match Route::new(authenticated, registry, host) {
        Ok(route) => Ok(Some(Held::of(
            route.unmet(code, policy, host)?,
            code.code().as_str(),
            "unmet",
            Some(&route_target(authenticated)),
        ))),
        Err(Outcome::Unroutable(_)) => Ok(None),
        Err(Outcome::Fault(fault)) => Err(fault),
        Err(other) => Err(crate::fault::caused(
            siros_openid4vp::detail!("the route of an authenticated request"),
            other,
        )),
    }
}

/// Where an authenticated request's errors go: the DC API, or the bound Response URI.
fn route_target(authenticated: &Authenticated<'_>) -> siros_openid4vp::recourse::ErrorTarget {
    use siros_openid4vp::authenticate::{BoundEndpoint, EndpointBasis};
    use siros_openid4vp::recourse::ErrorTarget;
    match authenticated.verifier().endpoint() {
        BoundEndpoint::DcApi => ErrorTarget::DcApi,
        BoundEndpoint::ResponseUri {
            uri,
            basis: EndpointBasis::Framework | EndpointBasis::Request,
        } => ErrorTarget::Listed(uri.clone()),
    }
}

enum Offer<'a> {
    Review(VerifierBlock<'a>, ConsentPlans),
    Refused(Refused),
    Unmet(UnmetCode),
}

/// Match without fetching resources, constructing a reply or asking for consent.
fn offer<'a>(
    invocation: Invocation<'_>,
    authenticated: &'a Authenticated<'_>,
    registry: &Registry<EngineHost>,
    wallet: &'a WalletData,
    left_out: &[RegistrationKey],
    context: &Context<'_>,
) -> Result<Offer<'a>, HandlerError> {
    let request = match Request::authenticated(authenticated) {
        Ok(request) => request,
        Err(refusal) => return Ok(Offer::Refused(refusal)),
    };
    let accepted = match Accepted::new(&request, registry) {
        Ok(accepted) => accepted,
        Err(refusal) => return Ok(Offer::Refused(refusal)),
    };
    // A malformed verifier display must have one refusal regardless of holdings.
    let verifier = match VerifierBlock::of(authenticated, &wallet.env, context) {
        Ok(verifier) => verifier,
        Err(VerifierError::Rule(rule)) => {
            return Ok(Offer::Refused(Refused::one(Refusal::new(rule))));
        }
        Err(VerifierError::Resolve(cause)) => return Err(flow_error(cause)),
    };
    let held_wallet = wallet.wallet(left_out).map_err(flow_error)?;
    match accepted
        .match_wallet(&held_wallet, &wallet.env, context, invocation)
        .map_err(flow_error)?
    {
        MatchDecision::Review(plans) => Ok(Offer::Review(verifier, plans)),
        MatchDecision::Refused(code) => Ok(Offer::Unmet(code)),
        MatchDecision::Ready(_) => Err(flow_error("interactive match skipped review")),
    }
}

/// Only IDs escape this scope. The prospective snapshot cannot become a review
/// or signing input, even if a refresh fails or yields no verified registrations.
fn status_ids(
    invocation: Invocation<'_>,
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    wallet: &WalletData,
    candidates: WalletData,
) -> Result<Vec<String>, HandlerError> {
    if !wallet.same_context(&candidates) {
        return Err(flow_error("wallet policy changed before status checks"));
    }
    let context = candidates.context().map_err(flow_error)?;
    let Offer::Review(_, plans) = offer(
        invocation,
        authenticated,
        registry,
        &candidates,
        &[],
        &context,
    )?
    else {
        return Ok(Vec::new());
    };
    let mut ids = plans
        .plans()
        .flat_map(|plan| plan.slots())
        .flat_map(|slot| slot.options())
        .map(|option| option.credential_id().as_str())
        .collect::<Vec<_>>();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids.into_iter().map(str::to_owned).collect())
}

/// Phase 1 over the wallet, `left_out` left out, with the images fetched so far: the consent
/// screens as siros-consent-ui writes them, or the reply of a request the wallet does not answer.
#[allow(
    clippy::too_many_arguments,
    reason = "the authenticated request and invocation, wallet, and inputs for rendering and routing"
)]
fn phase_one(
    invocation: Invocation<'_>,
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    wallet: &WalletData,
    left_out: &[RegistrationKey],
    images: &[(HttpsUrl, Vec<u8>)],
    policy: DcApiErrors,
    host: &EngineHost,
) -> Result<PhaseOne, HandlerError> {
    let context = wallet.context().map_err(flow_error)?;
    let (verifier, plans) = match offer(
        invocation,
        authenticated,
        registry,
        wallet,
        left_out,
        &context,
    )? {
        Offer::Review(verifier, plans) => (verifier, plans),
        Offer::Refused(refusal) => {
            return refused_end(authenticated, registry, &refusal, policy, host).map(PhaseOne::End)
        }
        Offer::Unmet(code) => {
            let held =
                unmet_reply(authenticated, registry, code, policy, host).map_err(flow_error)?;
            return Ok(PhaseOne::End(held.map_or(PhaseEnd::Unroutable, |reply| {
                PhaseEnd::Reply(Box::new(reply))
            })));
        }
    };
    let consents = WalletConsents::of(verifier, &plans, &context).map_err(flow_error)?;
    let lookup = |url: &HttpsUrl| {
        images
            .iter()
            .find(|(fetched, _)| fetched == url)
            .map(|(_, bytes)| bytes.as_slice())
    };
    match consents.to_json(&lookup) {
        Ok(text) => serde_json::from_str(&text)
            .map(|screens| PhaseOne::Consents(screens, plans))
            .map_err(flow_error),
        Err(WireError::Unfetched { url }) => HttpsUrl::parse(&url)
            .map(PhaseOne::Unfetched)
            .map_err(flow_error),
        Err(other) => Err(flow_error(other)),
    }
}

/// Project only the verifier whose trust decision the successful authentication
/// consumed. Keep each §8.4 transaction string byte-for-byte, in request order.
/// The request structure and entries have passed phase one's checks.
fn disclosure_context<'a>(
    authenticated: &'a Authenticated<'_>,
    evaluated: Option<&(String, Decision)>,
) -> Result<DisclosureContext<'a>, HandlerError> {
    use siros_openid4vp::json::Node;

    let verifier = authenticated.verifier().id();
    let (_, permit) = evaluated
        .filter(|(subject, decision)| {
            subject == verifier.as_str() && decision.verdict == Verdict::Permit
        })
        .ok_or_else(|| flow_error("missing verifier permit for local disclosure policy"))?;
    let trust_context = permit
        .context
        .as_ref()
        .map(|object| serde_json::from_str(&Node::Object(object.clone()).written_compact()))
        .transpose()
        .map_err(flow_error)?;
    let parameters = authenticated.envelope().parameters();
    let transaction_data = match parameters.json("transaction_data") {
        None => Vec::new(),
        Some(entries) => entries
            .as_array()
            .and_then(|entries| entries.iter().map(Node::as_str).collect::<Option<Vec<_>>>())
            .ok_or_else(|| flow_error("invalid policy transaction entries"))?,
    };
    Ok(DisclosureContext {
        client_id: verifier.as_str(),
        client_id_scheme: verifier.kind(),
        trust_context,
        purpose: parameters
            .json("scope")
            .and_then(Node::as_str)
            .unwrap_or_default(),
        transaction_data,
    })
}

/// The first answer still held for `ask` among the answers the engine collected, each with the
/// ask it answers, taken out: each answer serves one ask. `None` when none is held.
fn take<A: PartialEq, T>(answers: &mut [(A, Option<T>)], ask: &A) -> Option<T> {
    answers
        .iter_mut()
        .find(|(asked, answer)| asked == ask && answer.is_some())
        .and_then(|(_, answer)| answer.take())
}

/// Retain the checked records across the prompt. The thread-local wording
/// context is needed only to derive them.
fn prepare_step<'p>(
    authenticated: &'p Authenticated<'p>,
    selection: &Selection,
    registry: &'p Registry<EngineHost>,
    wallet: &'p WalletData,
    held_wallet: &'p siros_openid4vp::wallet::Wallet<'p>,
    host: &EngineHost,
) -> Result<Prepared<'p, EngineHost>, Outcome> {
    let context = wallet.context().map_err(|e| {
        Outcome::Fault(crate::fault::caused(
            siros_openid4vp::detail!("the wallet's context"),
            e,
        ))
    })?;
    let ids: Vec<_> = selection.records().iter().map(RecordId::as_str).collect();
    Prepared::prepare(
        authenticated,
        &ids,
        held_wallet,
        registry,
        &wallet.env,
        &context,
        host,
    )
}

/// What a fallback changes for the re-run: the credentials it leaves out, and the registry
/// informed of the profiles' findings (design §4.2, `Outcome::Fallback`).
fn fallback(
    findings: &AllOf<Finding>,
    selected: &[&siros_openid4vp::wallet::Credential<'_>],
    registry: &Registry<EngineHost>,
    left_out: &mut Vec<RegistrationKey>,
) -> Result<Registry<EngineHost>, HandlerError> {
    let mut informed = Vec::new();
    for finding in findings.items() {
        match finding {
            Finding::Unusable { record } | Finding::Format { record, .. } => {
                let credential = selected
                    .get(record.get())
                    .ok_or_else(|| flow_error("a finding names no record"))?;
                left_out.push(RegistrationKey::of(credential));
            }
            Finding::Revalidation { finding, .. } => informed.push(finding),
            Finding::Diverged { .. } | Finding::Rendered { .. } => {
                return Err(flow_error(
                    "phase 2 derived other records than phase 1 over one wallet and wording",
                ))
            }
        }
    }
    registry.informed(&informed).map_err(flow_error)
}

/// A resource a profile revalidates with, GET as the caller fetches it (design §4.2, Effects).
fn resource_request(resource: &Resource) -> HttpRequest {
    HttpRequest {
        method: "GET".to_owned(),
        url: resource.url().ascii().to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        purpose: FetchPurpose::Logo,
        max_response_bytes: MAX_IMAGE,
        redirects: RedirectPolicy::None,
        allow_plaintext: false,
        timeout_ms: TIMEOUT_MS,
    }
}

/// The core's reading of a resource's fetch: the content of a 200 with its media type.
fn resource_answer(response: Result<HttpResponse, engine_ports::HttpError>) -> Fetched {
    let Ok(response) = response else {
        return Fetched::Unfetched;
    };
    if response.status != 200 {
        return Fetched::Unfetched;
    }
    let media = header(&response, "Content-Type").and_then(|value| MediaType::parse(value).ok());
    match media {
        Some(media) => Fetched::Fetched {
            content: response.body,
            media,
        },
        None => Fetched::Unfetched,
    }
}

/// What a delivery gave the flow's completion.
#[derive(Default)]
struct Delivered {
    dc_api_response: Option<serde_json::Value>,
    redirect_uri: Option<String>,
    response_code: Option<String>,
    answer_error: Option<String>,
}

/// The released reply's delivery: the DC API's data back to the page, or the POST to the bound
/// Response URI and its answer's `redirect_uri` (§8.2), which the host opens (HAIP §5.1).
async fn deliver(
    ctx: &FlowContext,
    released: Released,
    registry: &Registry<EngineHost>,
) -> Result<Delivered, HandlerError> {
    submit(ctx, released.into_reply(), registry, Redirect::Open).await
}

/// A local wallet opens the user agent. WMP returns the validated target on the parent.
enum Redirect {
    Open,
    #[cfg(feature = "wmp")]
    Return,
}

/// Deliver on the bound route. The wallet path admits only released replies. The WMP
/// path also handles the protocol errors mandated by OpenID4x §§2.3, 3.2 and 3.3.
async fn submit(
    ctx: &FlowContext,
    reply: Reply,
    registry: &Registry<EngineHost>,
    action: Redirect,
) -> Result<Delivered, HandlerError> {
    let delivery = match reply {
        Reply::Cancel => return Ok(Delivered::default()),
        Reply::Deliver(delivery) => delivery,
    };
    match delivery {
        Delivery::DcApi(data) => Ok(Delivered {
            dc_api_response: Some(serde_json::from_str(data.as_str()).map_err(flow_error)?),
            ..Delivered::default()
        }),
        Delivery::Post {
            endpoint,
            body,
            redirects,
        } => {
            ctx.progress(
                "submitting_response",
                &json!({ "message": "submitting the presentation" }),
            )
            .await?;
            let response = ctx
                .http()
                .send(HttpRequest {
                    method: "POST".to_owned(),
                    url: endpoint.as_str().to_owned(),
                    headers: vec![("Content-Type".to_owned(), body.media_type().to_string())],
                    body: body.bytes().to_vec(),
                    purpose: FetchPurpose::DirectPost,
                    max_response_bytes: MAX_ANSWER,
                    redirects: RedirectPolicy::None,
                    allow_plaintext: false,
                    timeout_ms: TIMEOUT_MS,
                })
                .await
                .map_err(flow_error)?;
            if !(200..300).contains(&response.status) {
                return Err(flow_error(format!(
                    "the Response URI answered HTTP {}",
                    response.status
                )));
            }
            let text = std::str::from_utf8(&response.body).map_err(flow_error)?;
            if text.trim().is_empty() {
                return Ok(Delivered::default());
            }
            let answer = match ResponseUriAnswer::parse(text, registry, &redirects) {
                Ok(answer) => answer,
                Err(error) => {
                    return Ok(Delivered {
                        answer_error: Some(error.to_string()),
                        ..Delivered::default()
                    })
                }
            };
            let Some(redirect) = answer.redirect() else {
                return Ok(Delivered::default());
            };
            redirected(ctx, redirect, action).await
        }
    }
}

/// The `redirect_uri` the Response URI answered: the host opens it in the End-User's user agent
/// (§8.2; HAIP §5.1), and its `response_code` rides the completion (§13.3).
async fn redirected(
    ctx: &FlowContext,
    redirect: &RedirectTarget,
    action: Redirect,
) -> Result<Delivered, HandlerError> {
    let uri = redirect.as_str().to_owned();
    let response_code = redirect
        .response_code()
        .map_err(flow_error)?
        .map(|code| code.as_str().to_owned());
    if matches!(action, Redirect::Open) {
        match ctx.host().open_authorization(&ctx.flow_id, &uri).await {
            Ok(()) => {
                ctx.progress("redirect_opened", &json!({ "redirect_uri": uri }))
                    .await?;
            }
            Err(error) => {
                ctx.progress(
                    "redirect_unopened",
                    &json!({ "redirect_uri": uri, "reason": error.to_string() }),
                )
                .await?;
            }
        }
    }
    Ok(Delivered {
        redirect_uri: Some(uri),
        response_code,
        ..Delivered::default()
    })
}

/// The flow's end for a held error: the End-User's act on it, and its delivery once released.
async fn hold(
    ctx: &FlowContext,
    params: &FlowStartParams,
    held: Held,
    registry: &Registry<EngineHost>,
) -> Result<FlowStartResult, HandlerError> {
    let reason = held.error().to_owned();
    let rule = held.rule();
    let Some(recipient) = held.recipient().cloned() else {
        return complete(
            ctx,
            params,
            json!({ "refused": true, "reason": reason, "rule": rule }),
        )
        .await;
    };
    let answer = ctx
        .host()
        .request_act(engine_ports::ActParams {
            flow_id: params.flow_id.clone(),
            error: reason.clone(),
            recipient,
        })
        .await;
    let Some(acted) = Acted::act(answer).map_err(flow_error)? else {
        return complete(
            ctx,
            params,
            json!({ "refused": true, "reason": reason, "rule": rule, "dismissed": true }),
        )
        .await;
    };
    let delivered = deliver(ctx, held.release(&acted), registry).await?;
    complete(
        ctx,
        params,
        json!({
            "refused": true,
            "reason": reason,
            "rule": rule,
            "redirect_uri": delivered.redirect_uri,
            "dc_api_response": delivered.dc_api_response,
        }),
    )
    .await
}

/// The flow's end for an error after the End-User consented or declined: the act released it.
async fn after_consent(
    ctx: &FlowContext,
    params: &FlowStartParams,
    held: Held,
    acted: &Acted,
    registry: &Registry<EngineHost>,
    completion: serde_json::Value,
) -> Result<FlowStartResult, HandlerError> {
    let reason = held.error().to_owned();
    let rule = held.rule();
    let delivered = deliver(ctx, held.release(acted), registry).await?;
    let mut completion = completion;
    if let Some(object) = completion.as_object_mut() {
        drop(object.insert("reason".to_owned(), json!(reason)));
        drop(object.insert("rule".to_owned(), json!(rule)));
        drop(object.insert("redirect_uri".to_owned(), json!(delivered.redirect_uri)));
        drop(object.insert(
            "dc_api_response".to_owned(),
            json!(delivered.dc_api_response),
        ));
    }
    complete(ctx, params, completion).await
}

/// Each synchronous step yields its value or a held refusal. Only owned reply data
/// crosses the asynchronous boundary to the host.
enum Step<T> {
    Go(T),
    Hold(Box<Held>),
}

/// A request refused before its Verifier is authenticated follows the core's error route
/// (OpenID4VP §5.10.2, A.4). A wallet fault stays local.
fn rejection<T>(
    rejected: &Rejected<'_>,
    policy: DcApiErrors,
    refused_by_policy: bool,
) -> Result<Step<T>, HandlerError> {
    Ok(Step::Hold(Box::new(rejected_reply(
        rejected,
        policy,
        refused_by_policy,
    )?)))
}

/// The core path over the flow's start, `wallet` identifying the credential boundary.
#[allow(
    clippy::too_many_lines,
    reason = "the core path's steps in their order, each effect awaited between them"
)]
pub(crate) async fn run(
    ctx: &FlowContext,
    params: &FlowStartParams,
    setup: &Setup<'_>,
    boundary: Wallet<'_>,
) -> Result<FlowStartResult, HandlerError> {
    let policy = setup.dc_api_errors;
    let wallet = boundary.local();
    let (start, channel) = match boundary {
        Wallet::Local(_, request, channel) => (request.start(), channel),
        #[cfg(feature = "wmp")]
        Wallet::Remote(_) => (&remote::arrival(params)?, None),
    };
    ctx.progress(
        "parsing_request",
        &json!({ "message": "parsing the authorization request" }),
    )
    .await?;
    for left in wallet.iter().flat_map(|data| &data.excluded) {
        ctx.progress(
            "credential_excluded",
            &json!({ "credential": left.credential, "reason": left.failure.to_string() }),
        )
        .await?;
    }
    let mut seed = [0u8; 32];
    if !ctx.rng().fill(&mut seed) {
        return Err(flow_error("the Rng port gave no random bytes"));
    }
    let random = Arc::new(Random::seeded(seed));
    let shared = Shared {
        decryption: Arc::new(EngineRequestDecryption::new(Arc::clone(&random))),
        random,
    };
    let proofs = registry::proof_format(
        wallet.is_none() || ctx.host().proves(),
        ctx.host().proof_systems(),
    )
    .map_err(flow_error)?;
    let proves = proofs.is_some();
    let zkp_req = registry::zkp_req().map_err(flow_error)?;
    let purposes = registry::SignPurposes::new().map_err(flow_error)?;
    let paso = match &boundary {
        Wallet::Local(data, ..) => data.paso.is_some(),
        #[cfg(feature = "wmp")]
        Wallet::Remote(_) => projection::negotiated(ctx),
    };
    let registry = registry::build(paso, proofs).map_err(flow_error)?;
    let mut host = EngineHost::of(&shared, wallet, now(ctx)?);

    // 1. The arrival.
    let body: String;
    let mut pending = None;
    let received = match start {
        Start::Uri(uri) => {
            let arrival = UriArrival::of(uri, &registry, &host);
            if let (Some(peer), Ok(UriArrival::Received(_) | UriArrival::Fetch(_))) =
                (channel, &arrival)
            {
                pending = Some((peer, peer.start(uri).await.map_err(flow_error)?));
            }
            match arrival {
                Ok(UriArrival::Received(received)) => received,
                Ok(UriArrival::Refused(rejected)) => {
                    let held = rejected_reply(&rejected, policy, false)?;
                    return boundary.refusal(ctx, params, held, &registry).await;
                }
                Ok(UriArrival::Fetch(fetch)) => {
                    let text = if let Some((_, prompt)) = &pending {
                        channel::request_object(prompt)?
                    } else {
                        let request = request_object(fetch.request());
                        let response = ctx.http().send(request).await;
                        body = match fetch_answer(&response) {
                            FetchAnswer::Body(text) => text.to_owned(),
                            FetchAnswer::Failed(_) if wallet.is_none() => {
                                return Err(flow_error("request fetch failed"))
                            }
                            FetchAnswer::Failed(failure) => {
                                return complete(
                                    ctx,
                                    params,
                                    json!({ "refused": true, "reason": failure.to_string() }),
                                )
                                .await;
                            }
                        };
                        &body
                    };
                    let step = match fetch.resume(FetchAnswer::Body(text), &registry, &host) {
                        Ok(received) => Step::Go(received),
                        Err(rejected) => rejection(&rejected, policy, false)?,
                    };
                    match step {
                        Step::Go(received) => received,
                        Step::Hold(held) => {
                            return boundary.refusal(ctx, params, *held, &registry).await
                        }
                    }
                }
                Err(NoFetch::Unreadable(cause)) if wallet.is_some() => {
                    return complete(
                        ctx,
                        params,
                        json!({ "refused": true, "reason": cause.to_string() }),
                    )
                    .await;
                }
                Err(other) => return Err(flow_error(other)),
            }
        }
        Start::DcApi {
            protocol,
            data,
            origin,
        } => {
            let origin = Origin::parse(origin.as_str()).map_err(flow_error)?;
            let step = match Received::dc_api(protocol, data, origin, &DcApiProtocols::ALL) {
                Ok(received) => Step::Go(received),
                Err(cause) => rejection(&Rejected::dc_api(cause), policy, false)?,
            };
            match step {
                Step::Go(received) => received,
                Step::Hold(held) => return boundary.refusal(ctx, params, *held, &registry).await,
            }
        }
    };
    let step = match Envelope::parse(&received, &registry) {
        Ok(envelope) => Step::Go(envelope),
        Err(cause) => rejection(&Rejected::unreadable(&received, cause), policy, false)?,
    };
    let envelope = match step {
        Step::Go(envelope) => envelope,
        Step::Hold(held) => return boundary.refusal(ctx, params, *held, &registry).await,
    };
    ctx.progress(
        "request_parsed",
        &json!({
            "client_id": envelope.client_id().map(ToString::to_string),
            "channel": match envelope.channel().kind() {
                siros_openid4vp::routing::ChannelKind::DcApi => "dc_api",
                siros_openid4vp::routing::ChannelKind::Uri => "uri",
            },
        }),
    )
    .await?;

    // 2. The trust questions, through the trust service.
    let config = TrustConfig {
        skew: Skew::new(SKEW).map_err(flow_error)?,
        // `main`'s engine evaluates every flow's Verifier. An unsigned request's identity is a
        // trust question too: a DC API request's Origin, and a `redirect_uri` Client Identifier
        // (OpenID4VP 1.0 §5.9.3). So the deployment's registration policy reads every flow.
        origins: OriginPolicy::Evaluate,
    };
    let step = match envelope.questions(&registry, &config, &host) {
        Ok(pending) => Step::Go(pending.questions().cloned().collect::<Vec<Evaluation>>()),
        Err(rejected) => rejection(&rejected, policy, false)?,
    };
    let questions = match step {
        Step::Go(questions) => questions,
        Step::Hold(held) => return boundary.refusal(ctx, params, *held, &registry).await,
    };
    ctx.progress(
        if wallet.is_none() {
            "evaluating_trust"
        } else {
            "evaluating_verifier_trust"
        },
        &json!({ "message": "evaluating the verifier trust" }),
    )
    .await?;
    let mut decisions: Vec<(Evaluation, Option<Decision>)> = Vec::with_capacity(questions.len());
    let mut refused_by_policy = false;
    for question in questions {
        let answer = setup.trust.decide(&ctx.ports, &question).await;
        refused_by_policy |= answer.refused;
        decisions.push((question, Some(answer.decision)));
    }

    #[cfg(feature = "wmp")]
    let remote_ids = wallet.is_none().then(|| remote::verifier_ids(&decisions));

    // 3. The authentication under the decisions, each found by its question.
    let disclosure_policy = wallet.and_then(|_| ctx.host().disclosure_policy());
    let mut evaluated = None;
    let (step, unanswered) = {
        let context = wallet
            .map_or_else(WalletData::wording, WalletData::context)
            .map_err(flow_error)?;
        let mut unanswered = false;
        let decide = |question: &Evaluation| {
            let decision = take(&mut decisions, question).unwrap_or_else(|| {
                unanswered = true;
                Decision {
                    verdict: Verdict::Deny,
                    context: None,
                }
            });
            // OpenID4VP A.3.2.2: authentication stops at the first successful
            // signature. Only its last consumed verifier evaluation applies.
            // A resolution or another subject's evaluation confers no permit.
            if let Evaluation::Decide {
                action, subject, ..
            } = question
            {
                if disclosure_policy.is_some() && action.name.as_str() == "credential-verifier" {
                    evaluated = Some((subject.id.as_str().to_owned(), decision.clone()));
                }
            }
            decision
        };
        let step = match envelope
            .questions(&registry, &config, &host)
            .and_then(|pending| pending.authenticate(decide, &config, &context, &host))
        {
            Ok(authenticated) => Step::Go(authenticated),
            Err(rejected) => rejection(&rejected, policy, refused_by_policy)?,
        };
        (step, unanswered)
    };
    if unanswered {
        return Err(flow_error(
            "the core asked a trust question its first reading of the envelope did not ask",
        ));
    }
    let authenticated = match step {
        Step::Go(authenticated) => authenticated,
        Step::Hold(held) => return boundary.refusal(ctx, params, *held, &registry).await,
    };
    let mut report = serde_json::Map::from_iter([
        ("verifier_trust_evaluated".into(), json!(true)),
        (
            "verifier".into(),
            json!(verifier_id(authenticated.verifier().id())),
        ),
    ]);
    report.insert("trusted".into(), json!(true));
    #[cfg(feature = "wmp")]
    if wallet.is_none() && projection::negotiated(ctx) {
        report.insert("verifier_trust".into(), json!("permit"));
    }
    #[cfg(feature = "wmp")]
    if let Some(ids) = remote_ids.filter(|ids| !ids.is_empty()) {
        report.insert("context".into(), json!({"verifier_ids": ids}));
    }
    ctx.progress("trust_evaluated", &report).await?;

    let (wallet, invocation) = match boundary {
        Wallet::Local(data, request, _) => (data, request.invocation()),
        #[cfg(feature = "wmp")]
        Wallet::Remote(adapter) => {
            remote::present(ctx, adapter, &authenticated, &registry, &host, start).await?;
            return Ok(started(params));
        }
    };

    let exchange = pending
        .as_ref()
        .map(|(peer, prompt)| {
            channel::Exchange::bind(*peer, prompt, &authenticated, &registry, &host, start)
        })
        .transpose()?;

    // Check the nym_auth request policy even when proof generation is unavailable. Use a
    // validation-only registry so the wallet never advertises an unsupported prover.
    if !proves && asks_format(&authenticated, &zkp_req) {
        let checking = registry::build(
            wallet.paso.is_some(),
            registry::proof_format(true, None).map_err(flow_error)?,
        )
        .map_err(flow_error)?;
        return match request_rules(&authenticated, &checking, policy, &host)? {
            None => Err(flow_error("the host does not support request_proof")),
            Some(end) => phase_end(ctx, params, end, &registry, channel).await,
        };
    }

    if let Some(candidates) = ctx
        .host()
        .status_candidates(WalletParams {
            flow_id: ctx.flow_id.clone(),
        })
        .await
        .map_err(flow_error)?
    {
        let ids = status_ids(
            invocation,
            &authenticated,
            &registry,
            wallet,
            WalletData::of(candidates, now(ctx)?).map_err(flow_error)?,
        )?;
        if !ids.is_empty() {
            ctx.host().refresh_status(ids).await.map_err(flow_error)?;
        }
        let verified = read_wallet(ctx).await?;
        if !wallet.same_context(&verified) {
            return Err(flow_error("wallet policy changed during status checks"));
        }
        *wallet = verified;
        host = EngineHost::of(&shared, Some(wallet), now(ctx)?);
    }

    // 4 and 5. A phase 2 finding may require the same core to recompute the offer and
    // ask for fresh consent over the remaining credentials.
    let mut left_out = Vec::new();
    let mut informed: Option<Registry<EngineHost>> = None;
    'phases: loop {
        let current = informed.as_ref().unwrap_or(&registry);
        let mut images: Vec<(HttpsUrl, Vec<u8>)> = Vec::new();
        let (consents, plans) = loop {
            match phase_one(
                invocation,
                &authenticated,
                current,
                wallet,
                &left_out,
                &images,
                policy,
                &host,
            )? {
                PhaseOne::Unfetched(url) => {
                    let response = ctx
                        .http()
                        .send(resource_request_of(&url))
                        .await
                        .map_err(flow_error)?;
                    if response.status != 200 {
                        return Err(flow_error(format!(
                            "the image {} answered HTTP {}",
                            url.ascii(),
                            response.status
                        )));
                    }
                    images.push((url, response.body));
                }
                PhaseOne::Consents(consents, plans) => break (consents, plans),
                PhaseOne::End(end) => return phase_end(ctx, params, end, current, channel).await,
            }
        };
        if let Some(peer) = channel {
            peer.matched().await.map_err(flow_error)?;
        }
        let review = CoreConsentParams {
            flow_id: params.flow_id.clone(),
            consents,
        };
        let consent = match disclosure_policy {
            Some(policy) => {
                let context = disclosure_context(&authenticated, evaluated.as_ref())?;
                policy.review_disclosure(review, context).await
            }
            None => ctx.host().request_core_consent(review).await,
        };
        let acted = Acted::consent();
        let ids = match consent {
            Ok(answer) => answer.ids,
            Err(HostError::Declined) => {
                if let Some(peer) = channel {
                    return channel::declined(
                        ctx,
                        params,
                        peer,
                        &authenticated,
                        current,
                        json!({"declined": true}),
                    )
                    .await;
                }
                let held = unmet_reply(
                    &authenticated,
                    current,
                    siros_openid4vp::matching::UnmetCode::AccessDenied,
                    policy,
                    &host,
                )
                .map_err(flow_error)?;
                return match held {
                    Some(held) => {
                        after_consent(
                            ctx,
                            params,
                            held,
                            &acted,
                            current,
                            json!({ "declined": true }),
                        )
                        .await
                    }
                    None => complete(ctx, params, json!({ "declined": true })).await,
                };
            }
            Err(HostError::Unsupported) => {
                return Err(flow_error("the host does not support request_core_consent"))
            }
            Err(other) => return Err(flow_error(other)),
        };
        let reviewed = Reviewed {
            ctx,
            params,
            channel,
            authenticated: &authenticated,
            registry: current,
            acted: &acted,
            policy,
            host: &host,
            can_reoffer: channel.is_none() && !matches!(invocation, Invocation::Picker { .. }),
        };
        let Some(selection) = plans.selection(&ids.iter().map(String::as_str).collect::<Vec<_>>())
        else {
            return reviewed.denied().await;
        };
        drop(plans);
        ctx.progress("credential_selection", &json!({ "count": ids.len() }))
            .await?;
        let held_wallet = wallet.wallet(&left_out).map_err(flow_error)?;
        let prepared = prepare_step(
            &authenticated,
            &selection,
            current,
            wallet,
            &held_wallet,
            &host,
        );
        let prepared = match prepared {
            Ok(step) => step,
            Err(outcome) => match reviewed.ended(outcome).await? {
                Next::Ended(ended) => return Ok(*ended),
                Next::Fallback(findings) => {
                    informed = Some(fallback(&findings, &[], current, &mut left_out)?);
                    continue;
                }
            },
        };
        let submission = match &exchange {
            Some(exchange) => Some(exchange.select(&prepared).await?),
            None => None,
        };
        let answer = ctx
            .host()
            .request_authentication(AuthenticationParams {
                flow_id: params.flow_id.clone(),
                need: match prepared.need() {
                    AuthenticationNeed::Presence => AuthenticationStrength::Presence,
                    AuthenticationNeed::Strong => AuthenticationStrength::Strong,
                },
            })
            .await;
        let authentication = match answer {
            Ok(answer) => authentication(answer)?,
            // A failed or cancelled authentication ends the flow at the decline: nothing is
            // fetched, and no seed is asked (§8.5 `access_denied`).
            Err(HostError::Declined) => return reviewed.denied().await,
            Err(HostError::Unsupported) => {
                return Err(flow_error(
                    "the host answered the core consent and no request_authentication",
                ))
            }
            Err(other) => return Err(flow_error(other)),
        };
        // A credential can be revoked, replaced under the same id, or reworded
        // while the user is reviewing it. Before any key access, require the
        // exact selected registrations in the fresh, usable wallet.
        let refreshed = read_wallet(ctx).await?;
        if refreshed.paso.is_some() != wallet.paso.is_some() {
            return Err(flow_error(
                "the wallet changed its transaction capabilities during consent",
            ));
        }
        let approval = Approval {
            wallet,
            selected: prepared.selected().collect(),
        };
        if !approval.covers(&refreshed)? {
            if !reviewed.can_reoffer {
                return reviewed.denied().await;
            }
            *wallet = refreshed;
            host = EngineHost::of(&shared, Some(wallet), now(ctx)?);
            continue 'phases;
        }

        let mut fetches = Vec::with_capacity(prepared.questions().len());
        for resource in prepared.questions() {
            let fetched = resource_answer(ctx.http().send(resource_request(resource)).await);
            fetches.push((resource.clone(), Some(fetched)));
        }
        if !fetches.is_empty() && !approval.covers(&read_wallet(ctx).await?)? {
            return reviewed.denied().await;
        }
        let mut seeds: Vec<(CredentialId<'static>, SecretSeed)> = Vec::new();
        for held in &approval.selected {
            if held.format != zkp_req || seeds.iter().any(|(id, _)| *id == held.id) {
                continue;
            }
            match secret_seed(ctx, &held.id).await? {
                Some(seed) if approval.covers(&read_wallet(ctx).await?)? => {
                    seeds.push((held.id.clone().into_owned(), seed))
                }
                // A cancelled keystore prompt: `access_denied` after the consent, as a cancelled
                // signature (§15.4.1).
                Some(_) | None => return reviewed.denied().await,
            }
        }
        let phase_two = EngineHost::of(&shared, Some(&refreshed), now(ctx)?)
            .authenticated(authentication, &approval.selected, EngineSecrets::of(seeds))
            .with_wmp_response(submission.is_some());
        let (responded, overasked) = {
            let mut overasked = false;
            let responded = prepared.respond(
                |resource| {
                    take(&mut fetches, resource).unwrap_or_else(|| {
                        overasked = true;
                        Fetched::Unfetched
                    })
                },
                &phase_two,
            );
            (responded, overasked)
        };
        if overasked {
            return Err(flow_error(
                "phase 2 asked a resource its first step did not list",
            ));
        }
        let completed = match responded {
            Ok(signing) => perform(ctx, signing, &phase_two, &purposes, &zkp_req, &approval).await,
            Err(outcome) => Err(outcome),
        };
        let built = match completed {
            Ok(built) => built,
            Err(outcome) => match reviewed.ended(outcome).await? {
                Next::Ended(ended) => return Ok(*ended),
                Next::Fallback(findings) => {
                    informed = Some(fallback(
                        &findings,
                        &approval.selected,
                        current,
                        &mut left_out,
                    )?);
                    continue;
                }
            },
        };
        let used: Vec<String> = built.used().iter().map(ToString::to_string).collect();
        let delivery = built.delivery().clone();
        drop(built);
        let released = Released::answer(Reply::Deliver(delivery), &acted);
        let delivered = match submission {
            Some(submission) => submission.submit(ctx, released, current).await?,
            None => deliver(ctx, released, current).await?,
        };
        if delivered.dc_api_response.is_some() {
            ctx.progress("response_returned", &json!({ "channel": "dc_api" }))
                .await?;
        }
        return complete(
            ctx,
            params,
            json!({
                "presented": true,
                "credential_ids": used,
                "redirect_uri": delivered.redirect_uri,
                "response_code": delivered.response_code,
                "dc_api_response": delivered.dc_api_response,
                "answer_error": delivered.answer_error,
            }),
        )
        .await;
    }
}

/// Phase 1 ends with a held reply or a notice for the End-User alone.
async fn phase_end(
    ctx: &FlowContext,
    params: &FlowStartParams,
    end: PhaseEnd,
    registry: &Registry<EngineHost>,
    channel: Option<&dyn PresentationChannel>,
) -> Result<FlowStartResult, HandlerError> {
    if let Some(peer) = channel {
        peer.unmatched().await.map_err(flow_error)?;
        return complete(ctx, params, json!({"refused":true, "reason":"no_match"})).await;
    }
    match end {
        PhaseEnd::Reply(held) => {
            ctx.progress("no_matching_credential", &json!({ "reason": held.error() }))
                .await?;
            hold(ctx, params, *held, registry).await
        }
        PhaseEnd::Unroutable => {
            complete(ctx, params, json!({ "refused": true, "unroutable": true })).await
        }
    }
}

/// The Verifier's identifier as the core authenticated it: its Origin, or its Client Identifier.
fn verifier_id(id: &siros_openid4vp::authenticate::VerifierId<'_>) -> String {
    use siros_openid4vp::authenticate::VerifierId;
    match id {
        VerifierId::Origin(origin) => origin.to_string(),
        VerifierId::RedirectUri(client_id) | VerifierId::Client { client_id, .. } => {
            client_id.to_string()
        }
    }
}

/// A GET of an image the consent screens show (PaSO View §3).
fn resource_request_of(url: &HttpsUrl) -> HttpRequest {
    HttpRequest {
        method: "GET".to_owned(),
        url: url.ascii().to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        purpose: FetchPurpose::Logo,
        max_response_bytes: MAX_IMAGE,
        redirects: RedirectPolicy::None,
        allow_plaintext: false,
        timeout_ms: TIMEOUT_MS,
    }
}

/// The exact registrations and display context approved by the End-User. A
/// successful asynchronous effect is usable only while the approval still holds.
struct Approval<'a> {
    wallet: &'a WalletData,
    selected: Vec<&'a siros_openid4vp::wallet::Credential<'a>>,
}

impl Approval<'_> {
    fn covers(&self, current: &WalletData) -> Result<bool, HandlerError> {
        let fresh = current.wallet(&[]).map_err(flow_error)?;
        Ok(self.wallet.same_context(current)
            && self
                .selected
                .iter()
                .all(|credential| fresh.credentials().contains(credential)))
    }

    async fn recheck(&self, ctx: &FlowContext) -> Result<(), Outcome> {
        match read_wallet(ctx).await.and_then(|live| self.covers(&live)) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Outcome::UserUnauthenticated),
            Err(error) => Err(Outcome::Fault(fault(siros_openid4vp::detail!(
                "refreshing the approved wallet: {cause}",
                cause = error
            )))),
        }
    }
}

/// Perform one effect at a time, in the core's response order (decision D2).
/// Each pending step consumes its own answer. A cancellation or a failed presentation
/// ends the round before another prompt can reach the host (§8.5).
async fn perform<'p>(
    ctx: &FlowContext,
    signing: Signing<'p, EngineHost>,
    host: &EngineHost,
    purposes: &registry::SignPurposes,
    zkp_req: &FormatId<'_>,
    approval: &Approval<'_>,
) -> Result<Built<'p>, Outcome> {
    let mut step = signing.step(host)?;
    loop {
        step = match step {
            SigningStep::Sign(pending) => {
                let signature = sign(ctx, pending.ask(), purposes).await;
                let next = pending.answer(signature, host)?;
                approval.recheck(ctx).await?;
                next
            }
            SigningStep::Format(pending) => {
                let output = prove(ctx, pending.ask(), zkp_req).await;
                let next = pending.answer(output, host)?;
                approval.recheck(ctx).await?;
                next
            }
            SigningStep::Done(Round::Waiting(next)) => next.step(host)?,
            SigningStep::Done(Round::Built(built)) => return Ok(*built),
        };
    }
}

/// The host's signature for an ask: the credential's key over the input, as JOSE writes it
/// (RFC 7518 §3.4: R and S), verified under the ask's holder key; a decline is the End-User's
/// cancellation. The ask names the input's purpose by the format that asks it, and a format
/// whose signature `purposes` does not name is a fault.
async fn sign(
    ctx: &FlowContext,
    ask: &SignAsk,
    purposes: &registry::SignPurposes,
) -> Result<Signature, SignFailed> {
    let purpose = purposes.of(ask.format()).ok_or_else(|| {
        SignFailed::Fault(fault(siros_openid4vp::detail!(
            "the engine asks no signature of the format {format}",
            format = ask.format().clone()
        )))
    })?;
    match ctx
        .host()
        .request_sign(SignParams {
            flow_id: ctx.flow_id.clone(),
            purpose,
            to_sign: ask.input().to_vec(),
            credential_configuration_id: None,
            key_id: Some(ask.credential().to_string()),
            algorithm: ask.algorithm().as_str().to_owned(),
        })
        .await
    {
        Ok(result) => {
            // The registration refused a holder key the engine cannot verify under, so a check
            // that does not read is the wallet's fault, as a signature that does not verify is
            // the keystore's (`main`'s `Sign::verified`).
            SignatureCheck::of(ask.algorithm().as_str(), ask.key())
                .map_err(|e| e.to_string())
                .and_then(|check| {
                    check.verify(ask.input(), &result.signature).map_err(|_| {
                        "the host's signature does not verify under the holder key".to_owned()
                    })
                })
                .map_err(|cause| {
                    SignFailed::Fault(crate::fault::fault(siros_openid4vp::detail!(
                        "{credential}: {cause}",
                        credential = ask.credential().to_string(),
                        cause = cause
                    )))
                })?;
            Ok(Signature::new(result.signature))
        }
        Err(HostError::Declined) => Err(SignFailed::Cancelled),
        Err(other) => Err(SignFailed::Fault(crate::fault::caused(
            siros_openid4vp::detail!("the host's signature"),
            other,
        ))),
    }
}

/// Whether the authenticated request holds a Credential Query of the format `format`. A request
/// that does not read answers `false`: phase 1 refuses it.
fn asks_format(authenticated: &Authenticated<'_>, format: &FormatId<'_>) -> bool {
    Request::authenticated(authenticated).is_ok_and(|request| {
        request
            .indexed_queries()
            .any(|(_, query)| query.format() == format)
    })
}

/// The host's `secret_seed` of a credential of the `zkp_req` format; `None` when the End-User
/// cancelled the keystore prompt. A host that proves answers the ask (`Host::proves`), so
/// `Unsupported` breaks its contract.
async fn secret_seed(
    ctx: &FlowContext,
    credential: &CredentialId<'_>,
) -> Result<Option<SecretSeed>, HandlerError> {
    let answer = ctx
        .host()
        .request_seed(SeedParams {
            flow_id: ctx.flow_id.clone(),
            credential_id: credential.to_string(),
        })
        .await;
    match answer {
        Ok(answer) => {
            let bytes = zeroize::Zeroizing::new(
                URL_SAFE_NO_PAD
                    .decode(&answer.secret_seed)
                    .map_err(flow_error)?,
            );
            let seed = <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| {
                flow_error(format!(
                    "the seed of {credential} holds {} bytes, where a seed has 16",
                    bytes.len()
                ))
            })?;
            Ok(Some(SecretSeed::new(zeroize::Zeroizing::new(seed))))
        }
        Err(HostError::Declined) => Ok(None),
        Err(other) => Err(flow_error(other)),
    }
}

/// The host prover's answer to a format's ask of the `zkp_req` format, on siros-zkp-catalogues'
/// wire. A cancelled proof is the End-User's cancellation. The engine answers no other format's
/// ask.
async fn prove(
    ctx: &FlowContext,
    ask: &FormatAsk,
    zkp_req: &FormatId<'_>,
) -> Result<Vec<u8>, SignFailed> {
    if ask.format() != zkp_req {
        return Err(SignFailed::Fault(fault(siros_openid4vp::detail!(
            "the engine answers no ask of the format {format}",
            format = ask.format().clone()
        ))));
    }
    let answer = ctx
        .host()
        .request_proof(ProofParams {
            flow_id: ctx.flow_id.clone(),
            credential_id: ask.credential().to_string(),
            job: URL_SAFE_NO_PAD.encode(ask.input()),
        })
        .await;
    match answer {
        Ok(answer) => URL_SAFE_NO_PAD.decode(&answer.answer).map_err(|e| {
            SignFailed::Fault(crate::fault::caused(
                siros_openid4vp::detail!("the host prover's answer is no base64url"),
                e,
            ))
        }),
        Err(HostError::Declined) => Err(SignFailed::Cancelled),
        Err(other) => Err(SignFailed::Fault(crate::fault::caused(
            siros_openid4vp::detail!("the host's proof"),
            other,
        ))),
    }
}

/// What follows phase 2's outcome: the flow's end, or a fallback's re-run.
enum Next {
    Ended(Box<FlowStartResult>),
    Fallback(AllOf<Finding>),
}

/// Keep the user's act and the authenticated route together for every failure
/// after review. A WMP parent has a single selection (OpenID4x §3.2.3.1).
struct Reviewed<'a> {
    ctx: &'a FlowContext,
    params: &'a FlowStartParams,
    channel: Option<&'a dyn PresentationChannel>,
    authenticated: &'a Authenticated<'a>,
    registry: &'a Registry<EngineHost>,
    acted: &'a Acted,
    policy: DcApiErrors,
    host: &'a EngineHost,
    can_reoffer: bool,
}

impl Reviewed<'_> {
    async fn ended(&self, outcome: Outcome) -> Result<Next, HandlerError> {
        let held = match outcome {
            Outcome::Fallback(findings) if self.can_reoffer => return Ok(Next::Fallback(findings)),
            Outcome::Rejected(rejection) => return Err(flow_error(rejection)),
            Outcome::Fault(fault) => return Err(flow_error(fault)),
            Outcome::Refused(refused) if self.channel.is_none() => refusal_reply(
                self.authenticated,
                self.registry,
                &refused,
                self.policy,
                self.host,
            )
            .map_err(flow_error)?,
            Outcome::Unroutable(_) if self.channel.is_none() => None,
            Outcome::Refused(_)
            | Outcome::Unroutable(_)
            | Outcome::Fallback(_)
            | Outcome::UserUnauthenticated
            | Outcome::AuthenticationTooWeak { .. }
            | Outcome::NotPresented(_) => {
                return self.denied().await.map(Box::new).map(Next::Ended)
            }
        };
        released(self.ctx, self.params, held, self.acted, self.registry)
            .await
            .map(Box::new)
            .map(Next::Ended)
    }

    /// The consent released access_denied (§8.5). Only the orchestrator
    /// communicates with the verifier in a remote presentation.
    async fn denied(&self) -> Result<FlowStartResult, HandlerError> {
        if let Some(peer) = self.channel {
            return channel::declined(
                self.ctx,
                self.params,
                peer,
                self.authenticated,
                self.registry,
                json!({"refused": true, "reason": UnmetCode::AccessDenied.code().as_str(), "rule": "unmet"}),
            )
            .await;
        }
        let held = unmet_reply(
            self.authenticated,
            self.registry,
            UnmetCode::AccessDenied,
            self.policy,
            self.host,
        )
        .map_err(flow_error)?;
        released(self.ctx, self.params, held, self.acted, self.registry).await
    }
}

/// The delivery of a refusal the consent released; the End-User alone hears of an unroutable
/// one.
async fn released(
    ctx: &FlowContext,
    params: &FlowStartParams,
    held: Option<Held>,
    acted: &Acted,
    registry: &Registry<EngineHost>,
) -> Result<FlowStartResult, HandlerError> {
    let Some(held) = held else {
        return complete(ctx, params, json!({ "refused": true, "unroutable": true })).await;
    };
    after_consent(
        ctx,
        params,
        held,
        acted,
        registry,
        json!({ "refused": true }),
    )
    .await
}
