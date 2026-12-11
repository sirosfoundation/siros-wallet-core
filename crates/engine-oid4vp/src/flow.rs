//! The core path: a flow's request through siros-openid4vp and its plug-ins, each effect
//! performed over the engine's ports between the core's synchronous steps (design §10.4).
//!
//! The steps, in order:
//! 1. the arrival: the Request Object's fetch by URI, or the DC API's `data`;
//! 2. the envelope, and its trust questions put to the trust service;
//! 3. the authentication under the decisions;
//! 4. phase 1: the request's rules, the match, and the consent the End-User gives;
//! 5. phase 2: the End-User's authentication at `Prepared::need`, the resources the profiles
//!    revalidate with, the seeds of the chosen `zkp_req` credentials, the presentations, and the
//!    signatures and proofs they ask for, round by round;
//! 6. the delivery, which the hold point releases.
//!
//! A step's refusal under a width rule ends the core path with a restart on `main`'s path. So
//! does a `zkp_req` query on a host that does not prove (`Host::proves`), once phase 1's request
//! rules accept the request, and a start in `main`'s parameter form without a `request_uri` and a
//! `client_id`, outside the `redirect_uri` prefix.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use engine_core::runtime::FlowContext;
use engine_ports::{
    AuthenticationFactor, AuthenticationParams, AuthenticationResult, AuthenticationStrength,
    CoreConsentParams, FetchPurpose, HostError, HttpRequest, HttpResponse, ProofParams,
    RedirectPolicy, SeedParams, SignParams,
};
use serde_json::json;
use siros_consent_ui::{VerifierBlock, VerifierError, WalletConsents, WireError};
use siros_openid4vp::arrival::{DcApiProtocols, FailedStatus, FetchFailure, Received};
use siros_openid4vp::authenticate::{Authenticated, OriginPolicy, TrustConfig, Unauthenticated};
use siros_openid4vp::effects::{Decision, Evaluation, Fetch as Fetched, Resource, Verdict};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::host::{
    AttackDetection, Authentication, AuthenticationNeed, Factor, FalseAcceptRate, FormatAsk,
    Inherence, Isolation, Knowledge, Modality, Possession, Seconds, Sensor, SignAsk, SignFailed,
    Signature, Timestamp,
};
use siros_openid4vp::ids::{FormatId, Origin};
use siros_openid4vp::jose::Skew;
use siros_openid4vp::matching::{Accepted, Consent, ConsentPlans, Match, Unplanned, Views};
use siros_openid4vp::media::MediaType;
use siros_openid4vp::plugins::{Fault, Registry};
use siros_openid4vp::recourse::{DcApiErrors, Failure, Rejected, Reply};
use siros_openid4vp::refusal::{Refusal, Refused};
use siros_openid4vp::request::Request;
use siros_openid4vp::resolve::{Delivery, Finding, Outcome, Prepared, Round, Route};
use siros_openid4vp::rows::HttpsUrl;
use siros_openid4vp::uri::ResponseUriAnswer;
use siros_openid4vp::uri::{FetchAnswer, NoFetch, RedirectTarget, RequestObjectFetch, UriArrival};
use siros_syntax::AllOf;
use siros_zkp_catalogues::attestation::SecretSeed;
use wmp_core::handler::HandlerError;
use wmp_core::methods::{FlowStartParams, FlowStartResult};

use crate::arrive::{self, Read, Start};
use crate::decryption::{EngineRequestDecryption, Random};
use crate::fault::fault;
use crate::hold::{Acted, Held, Released};
use crate::host::{EngineHost, EngineSecrets, Shared};
use crate::registry;
use crate::replay::Fetched as Exchange;
use crate::trust::TrustService;
use crate::wallet::WalletData;
use crate::width::{self, WidthRule};
use engine_host_match::signature::SignatureCheck;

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

/// Why the core path hands a flow to `main`'s path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    /// A rule of the width list.
    Width(WidthRule),
    /// The host answers no ask of the core path before the consent: the dispatcher's first rule,
    /// read at the ask. A host that does not prove answers no `request_proof`, read once phase
    /// 1's request rules accept the request.
    HostPort(&'static str),
    /// The start is `main`'s parameter form without a `request_uri` and a `client_id`, outside the
    /// `redirect_uri` prefix: parameters or `request` by value, or a bare `request_uri`. `main`'s
    /// path reads it.
    Parameters,
}

/// How the core path ended a flow.
pub(crate) enum Ended {
    /// It finished the flow.
    Done(Box<FlowStartResult>),
    /// It hands the flow to `main`'s path before any reply left, with the Request Object
    /// fetches to replay.
    Restart {
        /// Why.
        why: Restart,
        /// The fetches it made.
        fetched: Vec<Exchange>,
    },
}

/// A flow error with its reason, as `main`'s flow reports one.
fn flow_error(reason: impl std::fmt::Display) -> HandlerError {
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

/// The completion of a flow, and its start result.
async fn complete(
    ctx: &FlowContext,
    params: &FlowStartParams,
    completion: serde_json::Value,
) -> Result<Ended, HandlerError> {
    ctx.complete(&completion).await?;
    Ok(Ended::Done(Box::new(started(params))))
}

/// A GET or POST of the Request Object (RFC 9101 §5.2.3, §5.10), with no redirect (§10.4.1).
fn request_object(fetch: RequestObjectFetch<'_>) -> HttpRequest {
    let accept = (
        "Accept".to_owned(),
        format!("{REQUEST_OBJECT_TYPE}, application/json"),
    );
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
) -> Result<Held, Fault> {
    use siros_explain::Explain;
    let target = rejected.route().map(|route| route.target());
    let rule = rejected.failure().id();
    let untrusted = matches!(
        rejected.failure(),
        Failure::Unauthenticated(Unauthenticated::Untrusted { .. })
    );
    if refused_by_policy && untrusted {
        return Ok(Held::of(
            rejected.refusal(policy)?,
            "access_denied",
            rule,
            target,
        ));
    }
    let code = rejected
        .failure()
        .code()
        .map_or_else(String::new, |code| code.as_str().to_owned());
    Ok(Held::of(rejected.reply(policy)?, &code, rule, target))
}

/// The core's authentication from the End-User's factors, as the host reports them.
fn authentication(answer: AuthenticationResult) -> Result<Authentication, HandlerError> {
    let factors = answer
        .factors
        .into_iter()
        .map(|factor| match factor {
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
        })
        .collect();
    let factors = AllOf::new(factors)
        .ok_or_else(|| flow_error("the host's authentication names no factor"))?;
    Ok(Authentication::new(Timestamp(answer.completed_at), factors))
}

/// What phase 1 gives: the consent screens to show, an image the screens show that the engine
/// fetches first, or the flow's end.
enum PhaseOne {
    Consents(serde_json::Value),
    Unfetched(HttpsUrl),
    End(PhaseEnd),
}

/// How phase 1 ends the flow: a held reply, a width rule, or a refusal no error mode can carry,
/// which the End-User alone hears of.
enum PhaseEnd {
    Reply(Box<Held>),
    Width(WidthRule),
    Unroutable,
}

/// Phase 1's end for a refusal of its request rules: a width rule, else the reply on the
/// request's route. `request` is the request the rules read, `None` when it did not read.
fn refused_end(
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    request: Option<&Request<'_>>,
    refused: &Refused,
    policy: DcApiErrors,
    host: &EngineHost,
) -> Result<PhaseEnd, HandlerError> {
    if let Some(rule) = width::of_refused(refused, request) {
        return Ok(PhaseEnd::Width(rule));
    }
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
    match Request::authenticated(authenticated) {
        Ok(request) => match Accepted::new(&request, registry) {
            Ok(_) => Ok(None),
            Err(refused) => refused_end(
                authenticated,
                registry,
                Some(&request),
                &refused,
                policy,
                host,
            )
            .map(Some),
        },
        Err(refused) => {
            refused_end(authenticated, registry, None, &refused, policy, host).map(Some)
        }
    }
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

/// Phase 1 over the wallet, `left_out` left out, with the images fetched so far: the consent
/// screens as siros-consent-ui writes them, or the reply of a request the wallet does not answer.
/// Before the End-User's first consent (`consented` false), a credential the scheme of
/// `owf_payment_initiation` excluded restarts the flow on `main`'s path (O8).
#[allow(
    clippy::too_many_arguments,
    reason = "phase 1 reads the request, the build, the wallet and the flow's state as given"
)]
fn phase_one(
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    wallet: &WalletData,
    left_out: &[String],
    images: &[(HttpsUrl, Vec<u8>)],
    consented: bool,
    policy: DcApiErrors,
    host: &EngineHost,
) -> Result<PhaseOne, HandlerError> {
    let held = |held: Option<Held>| {
        Ok(PhaseOne::End(held.map_or(PhaseEnd::Unroutable, |held| {
            PhaseEnd::Reply(Box::new(held))
        })))
    };
    let refused = |request: Option<&Request<'_>>, refused: &Refused| {
        refused_end(authenticated, registry, request, refused, policy, host).map(PhaseOne::End)
    };
    let held_wallet = wallet.wallet(left_out).map_err(flow_error)?;
    let context = wallet.context().map_err(flow_error)?;
    let request = match Request::authenticated(authenticated) {
        Ok(request) => request,
        Err(refusal) => return refused(None, &refusal),
    };
    let accepted = match Accepted::new(&request, registry) {
        Ok(accepted) => accepted,
        Err(refusal) => return refused(Some(&request), &refusal),
    };
    let matched = Match::run(&accepted, &held_wallet, &wallet.env, &context).map_err(flow_error)?;
    if !consented && crate::owf::excluded(&matched) {
        return Ok(PhaseOne::End(PhaseEnd::Width(WidthRule::Owf)));
    }
    let Some(consent) = Consent::of(&matched) else {
        return held(
            unmet_reply(authenticated, registry, matched.unmet(), policy, host)
                .map_err(flow_error)?,
        );
    };
    let views = Views::of(&matched, &wallet.env, &context).map_err(flow_error)?;
    let plans = match ConsentPlans::of(&matched, &views, &consent, &wallet.env) {
        Ok(plans) => plans,
        Err(Unplanned::TooMany(too_many)) => {
            return held(
                unmet_reply(authenticated, registry, too_many.unmet(), policy, host)
                    .map_err(flow_error)?,
            )
        }
        Err(Unplanned::Fault(fault)) => return Err(flow_error(fault)),
    };
    let verifier = match VerifierBlock::of(authenticated, &wallet.env, &context) {
        Ok(verifier) => verifier,
        Err(VerifierError::Rule(rule)) => {
            return refused(Some(&request), &Refused::one(Refusal::new(rule)));
        }
        Err(VerifierError::Resolve(cause)) => return Err(flow_error(cause)),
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
            .map(PhaseOne::Consents)
            .map_err(flow_error),
        Err(WireError::Unfetched { url }) => HttpsUrl::parse(&url)
            .map(PhaseOne::Unfetched)
            .map_err(flow_error),
        Err(other) => Err(flow_error(other)),
    }
}

/// The first answer still held for `ask` among the answers the engine collected, each with the
/// ask it answers, taken out: each answer serves one ask. `None` when none is held.
fn take<A: PartialEq, T>(answers: &mut [(A, Option<T>)], ask: &A) -> Option<T> {
    answers
        .iter_mut()
        .find(|(asked, answer)| asked == ask && answer.is_some())
        .and_then(|(_, answer)| answer.take())
}

/// The host's answer to the core's `ask` ([`take`]). An ask the round did not list is the fault
/// `unlisted` gives.
fn answered<A: PartialEq, T>(
    answers: &mut [(A, Option<Result<T, SignFailed>>)],
    ask: &A,
    unlisted: impl FnOnce() -> Fault,
) -> Result<T, SignFailed> {
    take(answers, ask).unwrap_or_else(|| Err(SignFailed::Fault(unlisted())))
}

/// What phase 2's first step gives: the authentication it needs and the resources it fetches,
/// or its outcome.
fn prepare_step(
    authenticated: &Authenticated<'_>,
    ids: &[&str],
    registry: &Registry<EngineHost>,
    wallet: &WalletData,
    held_wallet: &siros_openid4vp::wallet::Wallet<'_>,
    host: &EngineHost,
) -> Result<(AuthenticationNeed, Vec<Resource>), Outcome> {
    let context = wallet.context().map_err(|e| {
        Outcome::Fault(crate::fault::caused(
            siros_openid4vp::detail!("the wallet's context"),
            e,
        ))
    })?;
    let prepared = Prepared::prepare(
        authenticated,
        ids,
        held_wallet,
        registry,
        &wallet.env,
        &context,
        host,
    )?;
    Ok((prepared.need(), prepared.questions().to_vec()))
}

/// What a fallback changes for the re-run: the credentials it leaves out, and the registry
/// informed of the profiles' findings (design §4.2, `Outcome::Fallback`).
fn fallback(
    findings: &AllOf<Finding>,
    ids: &[String],
    registry: &Registry<EngineHost>,
    left_out: &mut Vec<String>,
) -> Result<Registry<EngineHost>, HandlerError> {
    let mut informed = Vec::new();
    for finding in findings.items() {
        match finding {
            Finding::Unusable { record } | Finding::Format { record, .. } => {
                let id = ids
                    .get(record.get())
                    .ok_or_else(|| flow_error("a finding names no record"))?;
                left_out.push(record_credential(id)?);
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

/// The credential a record id names: its second member (`[query, credential, ...]`).
fn record_credential(id: &str) -> Result<String, HandlerError> {
    record_member(id, 1).ok_or_else(|| flow_error("a record id names no credential"))
}

/// The text member at `position` of the record id `id`, a JSON array.
fn record_member(id: &str, position: usize) -> Option<String> {
    let record: serde_json::Value = serde_json::from_str(id).ok()?;
    record
        .get(position)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}

/// The credentials that the chosen records `ids` present under `format`, each once, in the
/// records' order. A record names its query (`[query, credential, ...]`), and the query its
/// format. One stored credential may register under several formats: the nym_auth rulebook,
/// "Non-disclosure", lets an item-layout credential of another `docType` present its other data
/// elements in its own format.
fn presented_under(
    authenticated: &Authenticated<'_>,
    ids: &[String],
    format: &FormatId<'_>,
) -> Result<Vec<String>, HandlerError> {
    let request = Request::authenticated(authenticated).map_err(flow_error)?;
    let mut named: Vec<String> = Vec::new();
    for id in ids {
        let query = record_member(id, 0).ok_or_else(|| flow_error("a record id names no query"))?;
        let credential = record_credential(id)?;
        let asked = request
            .queries()
            .iter()
            .find(|asked| asked.id().as_str() == query)
            .ok_or_else(|| flow_error("a record names no query of the request"))?;
        if asked.format() == format && !named.contains(&credential) {
            named.push(credential);
        }
    }
    Ok(named)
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
    let delivery = match released.into_reply() {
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
            redirected(ctx, redirect).await
        }
    }
}

/// The `redirect_uri` the Response URI answered: the host opens it in the End-User's user agent
/// (§8.2; HAIP §5.1), and its `response_code` rides the completion (§13.3).
async fn redirected(
    ctx: &FlowContext,
    redirect: &RedirectTarget,
) -> Result<Delivered, HandlerError> {
    let uri = redirect.as_str().to_owned();
    let response_code = redirect
        .response_code()
        .map_err(flow_error)?
        .map(|code| code.as_str().to_owned());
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
) -> Result<Ended, HandlerError> {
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
) -> Result<Ended, HandlerError> {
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

/// What a synchronous step of the arrival and the authentication gives: its value, a rule of
/// the width list, or a held error. It owns no state of the core, so the driver awaits its
/// effect after the step.
enum Step<T> {
    Go(T),
    Width(WidthRule),
    Hold(Box<Held>),
}

/// How a step ends the flow.
enum Ending {
    Width(WidthRule),
    Hold(Box<Held>),
    End(serde_json::Value),
}

impl<T> Step<T> {
    /// The ending of a step that gives no value.
    fn ended(self) -> Result<Ending, HandlerError> {
        match self {
            Self::Go(_) => Err(flow_error("a step that gave its value ended the flow")),
            Self::Width(rule) => Ok(Ending::Width(rule)),
            Self::Hold(held) => Ok(Ending::Hold(held)),
        }
    }
}

/// The step of a request refused before its Verifier is authenticated: a rule of the width
/// list (U18, U19, unsigned U10, A2, A7, A12), else its reply, held. `body` is the Request
/// Object's text when the core read one.
fn rejection<T>(
    rejected: &Rejected<'_>,
    body: Option<&str>,
    policy: DcApiErrors,
    refused_by_policy: bool,
) -> Result<Step<T>, HandlerError> {
    let rule = match rejected.failure() {
        Failure::Unreadable(cause) => width::of_arrival(cause, body),
        Failure::Unauthenticated(cause) => width::of_authentication(cause),
        Failure::Fault(fault) => return Err(flow_error(fault)),
    };
    if let Some(rule) = rule {
        return Ok(Step::Width(rule));
    }
    Ok(Step::Hold(Box::new(
        rejected_reply(rejected, policy, refused_by_policy).map_err(flow_error)?,
    )))
}

/// The flow's end a step gave: the restart on `main`'s path, the held error, or the completion.
async fn finish(
    ctx: &FlowContext,
    params: &FlowStartParams,
    ending: Ending,
    registry: &Registry<EngineHost>,
    fetched: Vec<Exchange>,
) -> Result<Ended, HandlerError> {
    match ending {
        Ending::Width(rule) => Ok(Ended::Restart {
            why: Restart::Width(rule),
            fetched,
        }),
        Ending::Hold(held) => hold(ctx, params, *held, registry).await,
        Ending::End(completion) => complete(ctx, params, completion).await,
    }
}

/// The core path over the flow's start, `wallet` the host's answer to `request_wallet`.
#[allow(
    clippy::too_many_lines,
    reason = "the core path's steps in their order, each effect awaited between them"
)]
pub(crate) async fn run(
    ctx: &FlowContext,
    params: &FlowStartParams,
    setup: &Setup<'_>,
    wallet: WalletData,
) -> Result<Ended, HandlerError> {
    let policy = setup.dc_api_errors;
    let start = match arrive::read(params).map_err(flow_error)? {
        Read::Core(start) => start,
        Read::Main => {
            return Ok(Ended::Restart {
                why: Restart::Parameters,
                fetched: Vec::new(),
            })
        }
    };
    ctx.progress(
        "parsing_request",
        &json!({ "message": "parsing the authorization request" }),
    )
    .await?;
    for left in &wallet.excluded {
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
        paso: wallet.paso.clone(),
        issuers: wallet.issuers.clone(),
        usable: wallet.usable.clone(),
    };
    let proves = ctx.host().proves();
    let zkp_req = registry::zkp_req().map_err(flow_error)?;
    let purposes = registry::SignPurposes::new().map_err(flow_error)?;
    let registry = registry::build(wallet.paso.is_some(), proves).map_err(flow_error)?;
    let host = EngineHost::of(&shared, now(ctx)?, None, EngineSecrets::default());
    let mut fetched: Vec<Exchange> = Vec::new();
    let restart = |why, fetched| Ok(Ended::Restart { why, fetched });

    // 1. The arrival.
    let body: String;
    let received = match &start {
        Start::Uri(uri) => match UriArrival::of(uri, &registry, &host) {
            Ok(UriArrival::Received(received)) => received,
            Ok(UriArrival::Refused(rejected)) => {
                let ending = rejection::<()>(&rejected, None, policy, false)?.ended()?;
                return finish(ctx, params, ending, &registry, fetched).await;
            }
            Ok(UriArrival::Fetch(fetch)) => {
                let request = request_object(fetch.request());
                let response = ctx.http().send(request.clone()).await;
                if let Ok(response) = &response {
                    fetched.push(Exchange::of(&request, response));
                    if response.status == 200
                        && std::str::from_utf8(&response.body).is_ok_and(width::json_object)
                    {
                        return restart(Restart::Width(WidthRule::Unsigned), fetched);
                    }
                }
                body = match fetch_answer(&response) {
                    FetchAnswer::Body(text) => text.to_owned(),
                    FetchAnswer::Failed(failure) => {
                        return complete(
                            ctx,
                            params,
                            json!({ "refused": true, "reason": failure.to_string() }),
                        )
                        .await;
                    }
                };
                let step = match fetch.resume(FetchAnswer::Body(&body), &registry, &host) {
                    Ok(received) => Step::Go(received),
                    Err(rejected) => rejection(&rejected, Some(&body), policy, false)?,
                };
                match step {
                    Step::Go(received) => received,
                    other => return finish(ctx, params, other.ended()?, &registry, fetched).await,
                }
            }
            Err(NoFetch::Unreadable(cause)) => {
                let ending = match width::of_arrival(&cause, None) {
                    Some(rule) => Ending::Width(rule),
                    None => Ending::End(json!({ "refused": true, "reason": cause.to_string() })),
                };
                return finish(ctx, params, ending, &registry, fetched).await;
            }
            Err(other) => return Err(flow_error(other)),
        },
        Start::DcApi {
            protocol,
            data,
            origin,
        } => {
            let origin = Origin::parse(origin.as_str()).map_err(flow_error)?;
            let step = match Received::dc_api(protocol, data, origin, &DcApiProtocols::ALL) {
                Ok(received) => Step::Go(received),
                Err(cause) => rejection(&Rejected::dc_api(cause), None, policy, false)?,
            };
            match step {
                Step::Go(received) => received,
                other => return finish(ctx, params, other.ended()?, &registry, fetched).await,
            }
        }
    };
    let step = match Envelope::parse(&received, &registry) {
        Ok(envelope) => Step::Go(envelope),
        Err(cause) => rejection(&Rejected::unreadable(&received, cause), None, policy, false)?,
    };
    let envelope = match step {
        Step::Go(envelope) => envelope,
        other => return finish(ctx, params, other.ended()?, &registry, fetched).await,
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
        Err(rejected) => rejection(&rejected, None, policy, false)?,
    };
    let questions = match step {
        Step::Go(questions) => questions,
        other => return finish(ctx, params, other.ended()?, &registry, fetched).await,
    };
    ctx.progress(
        "evaluating_verifier_trust",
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

    // 3. The authentication under the decisions, each found by its question.
    let (step, unanswered) = {
        let context = wallet.context().map_err(flow_error)?;
        let mut unanswered = false;
        let decide = |question: &Evaluation| {
            take(&mut decisions, question).unwrap_or_else(|| {
                unanswered = true;
                Decision {
                    verdict: Verdict::Deny,
                    context: None,
                }
            })
        };
        let step = match envelope
            .questions(&registry, &config, &host)
            .and_then(|pending| pending.authenticate(decide, &config, &context, &host))
        {
            Ok(authenticated) => Step::Go(authenticated),
            Err(rejected) => rejection(&rejected, None, policy, refused_by_policy)?,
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
        other => return finish(ctx, params, other.ended()?, &registry, fetched).await,
    };
    ctx.progress(
        "trust_evaluated",
        &json!({
            "verifier_trust_evaluated": true,
            "verifier": verifier_id(authenticated.verifier().id()),
            "trusted": true,
        }),
    )
    .await?;

    // A host that does not prove keeps `main`'s path for a request with a `zkp_req` query, where
    // the host presents it. Phase 1's request rules run first, so a request they refuse ends as
    // on a host that proves. The restart comes before any End-User ask.
    if !proves && asks_format(&authenticated, &zkp_req) {
        return match request_rules(&authenticated, &registry, policy, &host)? {
            None => restart(Restart::HostPort("request_proof"), fetched),
            Some(end) => phase_end(ctx, params, end, &registry, fetched).await,
        };
    }

    // 4. and 5. Phase 1, the consent, and phase 2; a fallback re-runs them.
    let mut left_out: Vec<String> = Vec::new();
    let mut informed: Option<Registry<EngineHost>> = None;
    'phases: loop {
        let current = informed.as_ref().unwrap_or(&registry);
        let mut images: Vec<(HttpsUrl, Vec<u8>)> = Vec::new();
        let consents = loop {
            match phase_one(
                &authenticated,
                current,
                &wallet,
                &left_out,
                &images,
                informed.is_some(),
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
                PhaseOne::Consents(consents) => break consents,
                PhaseOne::End(end) => return phase_end(ctx, params, end, current, fetched).await,
            }
        };
        let consent = ctx
            .host()
            .request_core_consent(CoreConsentParams {
                flow_id: params.flow_id.clone(),
                consents,
            })
            .await;
        let acted = Acted::consent();
        let ids = match consent {
            Ok(answer) => answer.ids,
            Err(HostError::Declined) => {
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
                return restart(Restart::HostPort("request_core_consent"), fetched)
            }
            Err(other) => return Err(flow_error(other)),
        };
        let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        ctx.progress("credential_selection", &json!({ "count": ids.len() }))
            .await?;
        let held_wallet = wallet.wallet(&left_out).map_err(flow_error)?;
        let prepared = prepare_step(
            &authenticated,
            &id_refs,
            current,
            &wallet,
            &held_wallet,
            &host,
        );
        let (need, resources) = match prepared {
            Ok(step) => step,
            Err(outcome) => {
                match ended(
                    ctx,
                    params,
                    outcome,
                    &authenticated,
                    current,
                    &acted,
                    policy,
                    &host,
                )
                .await?
                {
                    Next::Ended(ended) => return Ok(ended),
                    Next::Fallback(findings) => {
                        informed = Some(fallback(&findings, &ids, current, &mut left_out)?);
                        continue;
                    }
                }
            }
        };
        let answer = ctx
            .host()
            .request_authentication(AuthenticationParams {
                flow_id: params.flow_id.clone(),
                need: match need {
                    AuthenticationNeed::Presence => AuthenticationStrength::Presence,
                    AuthenticationNeed::Strong => AuthenticationStrength::Strong,
                },
            })
            .await;
        let authentication = match answer {
            Ok(answer) => authentication(answer)?,
            // A failed or cancelled authentication ends the flow at the decline: nothing is
            // fetched, and no seed is asked (§8.5 `access_denied`).
            Err(HostError::Declined) => {
                return denied(ctx, params, &authenticated, current, &acted, policy, &host).await
            }
            // The End-User consented: a restart would ask the consent again on `main`'s path.
            Err(HostError::Unsupported) => {
                return Err(flow_error(
                    "the host answered the core consent and no request_authentication",
                ))
            }
            Err(other) => return Err(flow_error(other)),
        };
        let mut fetches = Vec::with_capacity(resources.len());
        for resource in resources {
            let fetched = resource_answer(ctx.http().send(resource_request(&resource)).await);
            fetches.push((resource, Some(fetched)));
        }
        let mut seeds = Vec::new();
        for credential in presented_under(&authenticated, &ids, &zkp_req)? {
            match secret_seed(ctx, &credential).await? {
                Some(seed) => seeds.push((credential, seed)),
                // A cancelled keystore prompt: `access_denied` after the consent, as a cancelled
                // signature (§15.4.1).
                None => {
                    return denied(ctx, params, &authenticated, current, &acted, policy, &host)
                        .await
                }
            }
        }
        let phase_two = EngineHost::of(
            &shared,
            now(ctx)?,
            Some(authentication),
            EngineSecrets::of(seeds),
        );
        let (responded, overasked) = {
            let mut overasked = false;
            let context = wallet.context().map_err(flow_error)?;
            let responded = Prepared::prepare(
                &authenticated,
                &id_refs,
                &held_wallet,
                current,
                &wallet.env,
                &context,
                &phase_two,
            )
            .and_then(|prepared| {
                prepared.respond(
                    |resource| {
                        take(&mut fetches, resource).unwrap_or_else(|| {
                            overasked = true;
                            Fetched::Unfetched
                        })
                    },
                    &phase_two,
                )
            });
            (responded, overasked)
        };
        if overasked {
            return Err(flow_error(
                "phase 2 asked a resource its first step did not list",
            ));
        }
        let mut signing = match responded {
            Ok(signing) => signing,
            Err(outcome) => {
                match ended(
                    ctx,
                    params,
                    outcome,
                    &authenticated,
                    current,
                    &acted,
                    policy,
                    &host,
                )
                .await?
                {
                    Next::Ended(ended) => return Ok(ended),
                    Next::Fallback(findings) => {
                        informed = Some(fallback(&findings, &ids, current, &mut left_out)?);
                        continue;
                    }
                }
            }
        };
        // Each round's signatures, then its proofs, each asked of the host before the core's
        // step that reads its answer (design §10.4).
        let built = loop {
            let asks: Vec<SignAsk> = signing.asks().cloned().collect();
            let format_asks: Vec<FormatAsk> = signing.format_asks().cloned().collect();
            let mut signatures = Vec::with_capacity(asks.len());
            for ask in asks {
                let signed = sign(ctx, &ask, &purposes).await;
                signatures.push((ask, Some(signed)));
            }
            let mut outputs = Vec::with_capacity(format_asks.len());
            for ask in format_asks {
                let proved = prove(ctx, &ask, &zkp_req).await;
                outputs.push((ask, Some(proved)));
            }
            let round = signing.answer(
                |ask| {
                    answered(&mut signatures, ask, || {
                        fault(siros_openid4vp::detail!(
                            "phase 2 asked a signature it did not list"
                        ))
                    })
                },
                |ask| {
                    answered(&mut outputs, ask, || {
                        fault(siros_openid4vp::detail!(
                            "phase 2 asked a format ask it did not list"
                        ))
                    })
                },
                &phase_two,
            );
            // A round that answered asks every one it listed, each once (`Signing::answer`).
            let unasked = signatures.iter().any(|(_, answer)| answer.is_some())
                || outputs.iter().any(|(_, answer)| answer.is_some());
            if round.is_ok() && unasked {
                return Err(flow_error(
                    "phase 2 left a signature or a format ask it listed unasked",
                ));
            }
            match round {
                Ok(Round::Built(built)) => break *built,
                Ok(Round::Waiting(next)) => signing = *next,
                Err(outcome) => {
                    match ended(
                        ctx,
                        params,
                        outcome,
                        &authenticated,
                        current,
                        &acted,
                        policy,
                        &host,
                    )
                    .await?
                    {
                        Next::Ended(ended) => return Ok(ended),
                        Next::Fallback(findings) => {
                            informed = Some(fallback(&findings, &ids, current, &mut left_out)?);
                            continue 'phases;
                        }
                    }
                }
            }
        };
        let used: Vec<String> = built.used().iter().map(ToString::to_string).collect();
        let delivery = built.delivery().clone();
        drop(built);
        let delivered = deliver(
            ctx,
            Released::answer(Reply::Deliver(delivery), &acted),
            current,
        )
        .await?;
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

/// The flow's end phase 1 gave: the held reply, the restart on `main`'s path, or the End-User's
/// notice alone.
async fn phase_end(
    ctx: &FlowContext,
    params: &FlowStartParams,
    end: PhaseEnd,
    registry: &Registry<EngineHost>,
    fetched: Vec<Exchange>,
) -> Result<Ended, HandlerError> {
    match end {
        PhaseEnd::Reply(held) => {
            ctx.progress("no_matching_credential", &json!({ "reason": held.error() }))
                .await?;
            hold(ctx, params, *held, registry).await
        }
        PhaseEnd::Width(rule) => Ok(Ended::Restart {
            why: Restart::Width(rule),
            fetched,
        }),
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
    credential: &str,
) -> Result<Option<SecretSeed>, HandlerError> {
    let answer = ctx
        .host()
        .request_seed(SeedParams {
            flow_id: ctx.flow_id.clone(),
            credential_id: credential.to_owned(),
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
    Ended(Ended),
    Fallback(AllOf<Finding>),
}

/// Phase 2's outcome after the End-User consented: the reply the consent released, or a
/// fallback.
#[allow(
    clippy::too_many_arguments,
    reason = "the outcome, the flow, and what its route reads"
)]
async fn ended(
    ctx: &FlowContext,
    params: &FlowStartParams,
    outcome: Outcome,
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    acted: &Acted,
    policy: DcApiErrors,
    host: &EngineHost,
) -> Result<Next, HandlerError> {
    let held = match outcome {
        Outcome::Fallback(findings) => return Ok(Next::Fallback(findings)),
        Outcome::Refused(refused) => {
            refusal_reply(authenticated, registry, &refused, policy, host).map_err(flow_error)?
        }
        // §8.5 `access_denied`: the End-User unauthenticated, too weakly, or a cancelled
        // signature, which a Verifier cannot tell from a decline (§15.4.1, §15.9).
        Outcome::UserUnauthenticated
        | Outcome::AuthenticationTooWeak { .. }
        | Outcome::NotPresented(_) => {
            return denied(ctx, params, authenticated, registry, acted, policy, host)
                .await
                .map(Next::Ended)
        }
        Outcome::Unroutable(_) => None,
        Outcome::Rejected(rejection) => return Err(flow_error(rejection)),
        Outcome::Fault(fault) => return Err(flow_error(fault)),
    };
    released(ctx, params, held, acted, registry)
        .await
        .map(Next::Ended)
}

/// The flow's end after the End-User consented, when the End-User then declined the
/// authentication, the seed or a signature: `access_denied` on the request's route (§8.5), which
/// the consent released.
#[allow(
    clippy::too_many_arguments,
    reason = "the flow, and what its route reads"
)]
async fn denied(
    ctx: &FlowContext,
    params: &FlowStartParams,
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    acted: &Acted,
    policy: DcApiErrors,
    host: &EngineHost,
) -> Result<Ended, HandlerError> {
    let held = unmet_reply(
        authenticated,
        registry,
        siros_openid4vp::matching::UnmetCode::AccessDenied,
        policy,
        host,
    )
    .map_err(flow_error)?;
    released(ctx, params, held, acted, registry).await
}

/// The delivery of a refusal the consent released; the End-User alone hears of an unroutable
/// one.
async fn released(
    ctx: &FlowContext,
    params: &FlowStartParams,
    held: Option<Held>,
    acted: &Acted,
    registry: &Registry<EngineHost>,
) -> Result<Ended, HandlerError> {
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
