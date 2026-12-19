//! WMP OpenID4x §§3.2–3.3 and 7. The remote wallet owns its selection and
//! presentations. The orchestrator owns the authenticated request and return route.

use super::{flow_error, submit, EngineHost, Setup, Wallet};
use crate::arrive::{self, Start};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use engine_core::runtime::FlowContext;
use serde_json::{json, value::RawValue, Map, Value};
use siros_openid4vp::{
    authenticate::{Authenticated, BoundEndpoint},
    effects::{Decision, Evaluation, Verdict},
    jose::CompactJwe,
    json::Node,
    matching::{Accepted, UnmetCode},
    plugins::Registry,
    recourse::{DcApiErrors, Reply},
    request::{Multiplicity, QuerySet, Request},
    resolve::{AnswerRoute, PostBody, Route, RouteKey},
    uri::FormBody,
};
use wmp_core::{
    error::{ERR_CAPABILITY_NOT_SUPPORTED, ERR_FLOW_ERROR, ERR_INVALID_PARAMS},
    handler::HandlerError,
    methods::FlowStartParams,
};

/// The next permitted WMP operation. Only a successful match releases the
/// consent prompt and only an approved alternative releases the sign ask.
pub struct RemoteRequest<'a> {
    matching: Value,
    consent: RemoteConsent<'a>,
}

/// A wallet that can satisfy this request (OpenID4x §3.3.2).
pub struct RemoteConsent<'a> {
    request: &'a Request<'a>,
    route: &'a AnswerRoute<'a, EngineHost>,
    mode: Mode<'a>,
    signing: Value,
}

/// One nonempty, approved DCQL alternative, bound to the authenticated request.
pub struct RemoteApproval<'a> {
    consent: RemoteConsent<'a>,
    selected: QuerySet,
}

/// A checked wallet response and the authenticated route it belongs to.
pub struct RemotePost<'a> {
    route: &'a AnswerRoute<'a, EngineHost>,
    body: PostBody,
}

enum Mode<'a> {
    Clear,
    Sealed(RouteKey<'a>),
}

/// The terminal outcome of a WMP exchange.
pub enum RemoteAnswer<'a> {
    /// Explicit refusal of a child flow or of the selection.
    Declined,
    /// A closed match or selection object failed validation.
    Invalid,
    /// No presentation is available. This is not a user decision.
    Unmet,
    /// The wallet returned an unusable presentation (OpenID4x §3.2.6).
    Unusable,
    /// Only [`RemoteApproval::signed`] can produce an approved response.
    Signed(RemotePost<'a>),
}

impl<'a> RemoteRequest<'a> {
    /// The WMP match sub-flow parameters.
    #[must_use]
    pub fn match_params(&self) -> &Value {
        &self.matching
    }

    /// Parse the wallet's closed match result (OpenID4x §§3.3.2–3.3.3).
    ///
    /// # Errors
    /// Malformed results end the flow. A valid negative result stays local.
    pub fn matched(self, raw: &RawValue) -> Result<RemoteConsent<'a>, RemoteAnswer<'a>> {
        let reply = Node::from_raw(raw).map_err(|_| RemoteAnswer::Invalid)?;
        let fields = reply.as_object().ok_or(RemoteAnswer::Invalid)?;
        if fields
            .names()
            .any(|k| !matches!(k, "satisfiable" | "satisfiable_query_ids" | "code"))
        {
            return Err(RemoteAnswer::Invalid);
        }
        if let Some(ids) = fields.get("satisfiable_query_ids") {
            self.consent.queries(ids, Node::as_str)?;
        }
        match (fields.get("satisfiable"), fields.get("code")) {
            (Some(Node::Bool(true)), None) => Ok(self.consent),
            (Some(Node::Bool(false)), Some(Node::String(code)))
                if matches!(code.as_ref(), "no_match" | "insufficient" | "error") =>
            {
                Err(RemoteAnswer::Unmet)
            }
            _ => Err(RemoteAnswer::Invalid),
        }
    }
}

impl<'a> RemoteConsent<'a> {
    // Match summaries and approvals name only distinct ids from the authenticated request.
    fn queries<'v>(
        &self,
        items: &'v Node<'v>,
        id: impl Fn(&'v Node<'v>) -> Option<&'v str>,
    ) -> Result<QuerySet, RemoteAnswer<'a>> {
        let mut selected = QuerySet::empty();
        for item in items.as_array().ok_or(RemoteAnswer::Invalid)? {
            let name = id(item).ok_or(RemoteAnswer::Invalid)?;
            let query = self
                .request
                .queries()
                .iter()
                .find(|q| q.id().as_str() == name)
                .ok_or(RemoteAnswer::Invalid)?;
            if selected.contains(query.index()) {
                return Err(RemoteAnswer::Invalid);
            }
            selected = selected.with(query.index());
        }
        Ok(selected)
    }

    /// Consume the one parent action (OpenID4x §3.2.3.1).
    ///
    /// # Errors
    /// A decline acknowledges the action. An invalid action requires a correlated RPC error.
    pub fn decide(self, raw: Option<&RawValue>) -> Result<RemoteApproval<'a>, RemoteAnswer<'a>> {
        let action =
            Node::from_raw(raw.ok_or(RemoteAnswer::Invalid)?).map_err(|_| RemoteAnswer::Invalid)?;
        let fields = action.as_object().ok_or(RemoteAnswer::Invalid)?;
        if fields
            .names()
            .any(|k| !matches!(k, "consent" | "selections"))
        {
            return Err(RemoteAnswer::Invalid);
        }
        let selected = match fields.get("selections") {
            None => QuerySet::empty(),
            Some(items) => self.queries(items, |item| {
                let [member] = item.as_object()?.members() else {
                    return None;
                };
                let name = member.value.as_str()?;
                (member.name == "query_id" && name.len() <= 256).then_some(name)
            })?,
        };
        match fields.get("consent") {
            Some(Node::Bool(false)) if selected.is_empty() => Err(RemoteAnswer::Declined),
            Some(Node::Bool(true)) if !selected.is_empty() && self.request.allows(selected) => {
                Ok(RemoteApproval {
                    consent: self,
                    selected,
                })
            }
            _ => Err(RemoteAnswer::Invalid),
        }
    }
}

/// Transport of one session's match, parent action and sign sub-flows.
#[async_trait::async_trait]
pub trait RemoteWallet: Send + Sync {
    /// Perform the exchange or return a transport failure.
    async fn present<'a>(
        &self,
        ctx: &FlowContext,
        request: RemoteRequest<'a>,
    ) -> Result<RemoteAnswer<'a>, HandlerError>;
}

/// Authenticate once, ask a WMP wallet and relay its answer to the bound verifier.
///
/// # Errors
///
/// An unrouteable request or an unavailable service. The adapter terminates the
/// parent locally on these errors, without forwarding internal diagnostics.
pub async fn orchestrate(
    ctx: &FlowContext,
    params: &FlowStartParams,
    wallet: &dyn RemoteWallet,
) -> Result<(), HandlerError> {
    let setup = Setup {
        trust: &crate::PdpTrust,
        dc_api_errors: DcApiErrors::Respond,
    };
    super::run(ctx, params, &setup, Wallet::Remote(wallet))
        .await
        .map(|_| ())
}

/// WMP §3.2.1 calls the whole link request_uri and the HTTPS reference
/// request_uri_ref. Preserve the outer Client Identifier for the core's binding.
pub(super) fn arrival(params: &FlowStartParams) -> Result<Start, HandlerError> {
    let raw = params
        .params
        .as_deref()
        .ok_or_else(|| flow_error("missing request"))?;
    let mut value: Value = serde_json::from_str(raw.get()).map_err(flow_error)?;
    let fields = value
        .as_object_mut()
        .ok_or_else(|| flow_error("expected WMP parameters"))?;
    if let Some(link) = fields.remove("request_uri") {
        let link = link
            .as_str()
            .filter(|s| s.starts_with("openid4vp:"))
            .ok_or_else(|| flow_error("expected an authorization link"))?;
        if !fields.is_empty() {
            return Err(flow_error("ambiguous request sources"));
        }
        return Ok(Start::Uri(link.to_owned()));
    }
    if fields.contains_key("origin") || fields.contains_key("presentation_definition") {
        return Err(flow_error("this relay requires a DCQL authorization URI"));
    }
    if let Some(reference) = fields.remove("request_uri_ref") {
        if fields.contains_key("dcql_query") || fields.contains_key("request") {
            return Err(flow_error("ambiguous request sources"));
        }
        fields.insert("request_uri".into(), reference);
    }
    for name in ["dcql_query", "client_metadata", "transaction_data"] {
        if let Some(member) = fields.get_mut(name) {
            if member.is_object() || member.is_array() {
                *member = Value::String(member.to_string());
            }
        }
    }
    let mut normalized = params.clone();
    normalized.params = Some(serde_json::value::to_raw_value(&value).map_err(flow_error)?);
    arrive::read(&normalized).map_err(flow_error)
}

fn value(node: &Node<'_>) -> Result<Value, HandlerError> {
    serde_json::from_str(&node.json_compact().to_string()).map_err(flow_error)
}

/// WMP §7.4 permits only the verified identifiers. A resolution does not authorize
/// a verifier and unrecognized PDP fields stay local, including inside the array.
pub(super) fn verifier_ids(decisions: &[(Evaluation, Option<Decision>)]) -> Vec<Value> {
    let mut ids = Vec::new();
    for (question, answer) in decisions {
        let (
            Evaluation::Decide { .. },
            Some(Decision {
                verdict: Verdict::Permit,
                context: Some(context),
            }),
        ) = (question, answer)
        else {
            continue;
        };
        let Some(entries) = context.get("verifier_ids").and_then(Node::as_array) else {
            continue;
        };
        for entry in entries {
            let text = |name| {
                entry
                    .get(name)
                    .and_then(Node::as_str)
                    .filter(|s| !s.is_empty())
            };
            if let (Some(kind), Some(id)) = (text("verifier_id_type"), text("verifier_id")) {
                let mut record = Map::from_iter([
                    ("verifier_id_type".into(), json!(kind)),
                    ("verifier_id".into(), json!(id)),
                ]);
                if let Some(basis) = text("basis") {
                    record.insert("basis".into(), json!(basis));
                }
                ids.push(Value::Object(record));
            }
        }
    }
    ids
}

/// The deployed link profile's sessionId (WMP §7.3) is a session hint, separate
/// from the authenticated verifier identity and absent on ordinary presentations.
fn verifier_session(start: &Start) -> Result<Option<String>, HandlerError> {
    let Start::Uri(link) = start else {
        return Ok(None);
    };
    let Some((_, query)) = link.split_once('?') else {
        return Ok(None);
    };
    let fields: Vec<(String, String)> = serde_urlencoded::from_str(query).map_err(flow_error)?;
    let mut ids = fields
        .into_iter()
        .filter_map(|(name, value)| (name == "sessionId").then_some(value));
    let first = ids.next();
    if first.as_deref() == Some("") || ids.next().is_some() {
        return Err(flow_error("invalid verifier session identifier"));
    }
    Ok(first)
}

/// Project the validated request once. The raw transaction entry is the exact hash
/// input. The convenience fields are derived from that same entry (§3.2.5).
fn asks<'a>(
    parent: &str,
    request: &'a Request<'a>,
    endpoint: &str,
    route: &'a AnswerRoute<'a, EngineHost>,
    mode: Mode<'a>,
    start: &Start,
) -> Result<RemoteRequest<'a>, HandlerError> {
    let mode_name = match mode {
        Mode::Clear => "direct_post",
        Mode::Sealed(_) => "direct_post.jwt",
    };
    let client = request
        .client_id()
        .ok_or_else(|| flow_error("missing client id"))?;
    let parameters = request.envelope().parameters();
    let dcql = parameters
        .json("dcql_query")
        .ok_or_else(|| flow_error("missing DCQL"))?;
    let verified = request.request_object().is_some();
    let mut context = Map::from_iter([
        ("client_id".into(), json!(client.as_str())),
        ("response_mode".into(), json!(mode_name)),
        ("response_uri".into(), json!(endpoint)),
        ("signed".into(), json!(verified)),
        (
            "signature_verification".into(),
            json!(if verified { "verified" } else { "none" }),
        ),
    ]);
    if let Some((scheme, _)) = client.prefixed() {
        context.insert("client_id_scheme".into(), json!(scheme));
    }
    let mut common = Map::from_iter([("parent_flow_id".into(), json!(parent))]);
    if let Some(raw) = request.client_metadata() {
        let metadata: Value = serde_json::from_str(raw.get()).map_err(flow_error)?;
        common.insert("client_metadata".into(), metadata.clone());
        context.insert("client_metadata".into(), metadata);
    }
    common.insert("verified_request".into(), Value::Object(context));
    let mut matching = common.clone();
    matching.insert("dcql_query".into(), value(dcql)?);
    let mut signing = common;
    signing.insert("action".into(), json!("sign_presentation"));
    signing.insert("nonce".into(), json!(request.nonce().as_str()));
    signing.insert("audience".into(), json!(client.as_str()));
    signing.insert("response_mode".into(), json!(mode_name));
    if let Mode::Sealed(key) = mode {
        let thumbprint = siros_mdoc::Thumbprint::of(key.key()).map_err(flow_error)?;
        signing.insert(
            "verifier_jwk_thumbprint".into(),
            json!(URL_SAFE_NO_PAD.encode(thumbprint.as_bytes())),
        );
        signing.insert(
            "response_encryption".into(),
            json!({
                "jwk": value(key.key().jwk())?, "alg":"ECDH-ES", "enc": key.enc().as_str()
            }),
        );
        if let Some(state) = request.envelope().routing().state() {
            signing.insert("state".into(), json!(state.as_str()));
        }
    }
    if request
        .queries()
        .iter()
        .any(|q| q.format().as_str() == "zkp_req")
    {
        if let Some(id) = verifier_session(start)? {
            signing.insert("verifier_session_id".into(), json!(id));
        }
    }
    if !request.entries().is_empty() {
        let mut entries = Vec::new();
        for entry in request.entries() {
            let mut item = Map::from_iter([("raw".into(), json!(entry.raw()))]);
            for name in [
                "type",
                "credential_ids",
                "payload",
                "transaction_data_hashes_alg",
            ] {
                if let Some(field) = entry.members().get(name) {
                    let field = value(field)?;
                    item.insert(
                        name.into(),
                        if name == "transaction_data_hashes_alg" && field.is_string() {
                            json!([field])
                        } else {
                            field
                        },
                    );
                }
            }
            entries.push(Value::Object(item));
        }
        signing.insert("transaction_data".into(), Value::Array(entries));
    }
    Ok(RemoteRequest {
        matching: Value::Object(matching),
        consent: RemoteConsent {
            request,
            route,
            mode,
            signing: Value::Object(signing),
        },
    })
}

impl<'a> RemoteApproval<'a> {
    /// The wallet retrieves its selection by parent id. The sign ask carries no selection.
    #[must_use]
    pub fn sign_params(&self) -> &Value {
        &self.consent.signing
    }

    /// Parse a sign result against the approved alternative and its negotiated mode (§§3.2.5, 7.7).
    #[must_use]
    pub fn signed(self, raw: &RawValue) -> RemoteAnswer<'a> {
        let Some(form) = Node::from_raw(raw)
            .ok()
            .and_then(|result| self.form(&result))
        else {
            return RemoteAnswer::Unusable;
        };
        RemoteAnswer::Signed(RemotePost {
            route: self.consent.route,
            body: PostBody::form(form),
        })
    }

    fn form(&self, result: &Node<'_>) -> Option<FormBody> {
        if result.get("error").is_some() {
            return None;
        }
        match (
            &self.consent.mode,
            result.get("vp_token"),
            result.get("response_jwe"),
        ) {
            (Mode::Clear, Some(token), None) => self.clear(token),
            (Mode::Sealed(key), None, Some(text)) => sealed(text.as_str()?, key),
            _ => None,
        }
    }

    // OpenID4VP §§6.4.2, 8.2. Every selected query has precisely its permitted cardinality.
    fn clear(&self, token: &Node<'_>) -> Option<FormBody> {
        let object = token.as_object()?;
        if object.members().len() != self.selected.len() {
            return None;
        }
        for index in self.selected.iter() {
            let query = self.consent.request.query(index)?;
            let answers = object.get(query.id().as_str())?.as_array()?;
            if answers.is_empty()
                || (query.multiple() == Multiplicity::One && answers.len() != 1)
                || answers.iter().any(|v| v.as_str().is_none_or(str::is_empty))
            {
                return None;
            }
        }
        let token = token.json_compact().to_string();
        let mut fields = vec![("vp_token", token.as_str())];
        let state = self.consent.request.envelope().routing().state();
        if let Some(state) = &state {
            fields.push(("state", state.as_str()));
        }
        FormBody::of(&fields).ok()
    }
}

/// WMP §7.7. Bind the public JWE framing and header to the agreed recipient.
/// Only the verifier can authenticate the ciphertext.
fn sealed(text: &str, key: &RouteKey<'_>) -> Option<FormBody> {
    let jwe = CompactJwe::parse(text, &crate::decryption::DECRYPTS).ok()?;
    let header = jwe.header();
    let field = |name| header.get(name).and_then(Node::as_str);
    let point = header
        .get("epk")?
        .as_object()
        .filter(|jwk| jwk.get("d").is_none())
        .and_then(crate::haip::p256_point)?;
    p256::PublicKey::from_sec1_bytes(&point).ok()?;
    let mut parts = text.split('.').skip(1);
    if field("enc")? != key.enc().as_str()
        || field("kid")? != key.key().kid().as_str()
        || field("cty")? != "JWT"
        || !parts.next()?.is_empty()
        || parts.next()?.len() != 16
        || parts.next()?.is_empty()
        || parts.next()?.len() != 22
    {
        return None;
    }
    FormBody::of(&[("response", jwe.as_str())]).ok()
}

async fn refuse(
    ctx: &FlowContext,
    route: &Route<'_, EngineHost>,
    registry: &Registry<EngineHost>,
    host: &EngineHost,
    code: i32,
) -> Result<(), HandlerError> {
    let unsupported = code == ERR_CAPABILITY_NOT_SUPPORTED;
    let reply = if unsupported {
        route.invalid_transaction_data(host)
    } else {
        route.unmet(UnmetCode::AccessDenied, DcApiErrors::Respond, host)
    }
    .map_err(flow_error)?;
    // Even an unavailable verifier cannot change the mandatory terminal WMP error.
    let delivered = submit(ctx, reply, registry, super::Redirect::Return).await;
    let mut data = serde_json::Map::new();
    if unsupported {
        data.insert("unsupported".into(), json!("transaction_data"));
    }
    if let Ok(Some(uri)) = delivered.map(|d| d.redirect_uri) {
        data.insert("redirect_uri".into(), json!(uri));
    }
    let message = match code {
        ERR_INVALID_PARAMS => "Invalid params",
        ERR_CAPABILITY_NOT_SUPPORTED => "Capability not supported",
        _ => "User declined the request",
    };
    let data = (!data.is_empty())
        .then(|| serde_json::value::to_raw_value(&data))
        .transpose()
        .map_err(flow_error)?;
    ctx.error_with_data(code.into(), message, data)
}

pub(super) async fn present(
    ctx: &FlowContext,
    wallet: &dyn RemoteWallet,
    authenticated: &Authenticated<'_>,
    registry: &Registry<EngineHost>,
    host: &EngineHost,
    start: &Start,
) -> Result<(), HandlerError> {
    let BoundEndpoint::ResponseUri { uri, .. } = authenticated.verifier().endpoint() else {
        return Err(flow_error("the remote wallet requires a response URI"));
    };
    let envelope = authenticated.envelope();
    let mode = envelope
        .parameters()
        .text("response_mode")
        .flatten()
        .ok_or_else(|| flow_error("missing response mode"))?;
    if !matches!(mode.as_ref(), "direct_post" | "direct_post.jwt") {
        return Err(flow_error("unsupported WMP response mode"));
    }
    let route = Route::new(authenticated, registry, host).map_err(flow_error)?;
    if envelope.parameters().holds("transaction_data")
        && !ctx.session.as_ref().is_some_and(|session| {
            session
                .capabilities
                .offers_transaction_data(wmp_core::types::TRANSACTION_DATA_VERSION_1)
        })
    {
        return refuse(ctx, &route, registry, host, ERR_CAPABILITY_NOT_SUPPORTED).await;
    }
    let Some(answer) = route.answering() else {
        return refuse(ctx, &route, registry, host, ERR_FLOW_ERROR).await;
    };
    let request = Request::authenticated(authenticated).map_err(flow_error)?;
    Accepted::new(&request, registry).map_err(flow_error)?;
    let mode = match (mode.as_ref(), answer.session().encrypted_to()) {
        ("direct_post", None) => Mode::Clear,
        ("direct_post.jwt", Some(key)) => Mode::Sealed(*key),
        _ => return refuse(ctx, &route, registry, host, ERR_FLOW_ERROR).await,
    };
    let ask = asks(&ctx.flow_id, &request, uri.as_str(), &answer, mode, start)?;
    let post = match wallet.present(ctx, ask).await? {
        RemoteAnswer::Unmet => {
            return ctx
                .error(ERR_FLOW_ERROR.into(), "No presentation available")
                .await
        }
        RemoteAnswer::Declined | RemoteAnswer::Unusable => {
            return refuse(ctx, &route, registry, host, ERR_FLOW_ERROR).await
        }
        RemoteAnswer::Invalid => {
            return refuse(ctx, &route, registry, host, ERR_INVALID_PARAMS).await
        }
        RemoteAnswer::Signed(post) => post,
    };
    let reply = Reply::Deliver(post.route.relay(post.body).map_err(flow_error)?);
    let delivered = submit(ctx, reply, registry, super::Redirect::Return).await?;
    let mut completion = Map::new();
    if let Some(code) = delivered.response_code {
        completion.insert("response_code".into(), json!(code));
    }
    if let Some(uri) = delivered.redirect_uri {
        completion.insert("redirect_uri".into(), json!(uri));
    }
    ctx.complete(&completion).await
}
