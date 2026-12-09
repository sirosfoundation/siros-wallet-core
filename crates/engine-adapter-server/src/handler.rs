//! The engine's WMP handler: session management through the session
//! service, and the flow methods delegated to the engine core's
//! `FlowRuntime` — the wiring that makes the server serve what the runtime
//! has registered, so the flow families (S0–S3) plug in without further
//! adapter work.

use std::sync::Arc;

use wmp_core::context::RequestContext;
use wmp_core::error::{RpcError, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND};
use wmp_core::handler::Handler;
use wmp_core::handler::HandlerError;
use wmp_core::methods::*;
use wmp_core::resolve::new_vctm_resolve_result;
use wmp_core::sessionservice::{Clock, SessionHandler, SessionService, SessionServiceConfig};

use crate::config::Config;
use crate::outbox::{Outbox, OutboxReplayer};

/// The engine's handler: a `SessionHandler` for the session methods, and
/// the `FlowRuntime` for the flow methods. Every WMP method the engine
/// serves dispatches here; the session methods work today, and the flow
/// methods serve what the runtime's families have registered.
///
/// The flow families register on the runtime at startup
/// (the server calls `FlowRuntime::register` for each); a flow type nobody
/// registered answers `-31005` (capability not supported, core §10.3).
pub struct EngineHandler {
    session: Arc<SessionHandler>,
    runtime: Arc<engine_core::runtime::FlowRuntime>,
    /// The flow→session notes: each flow's start records the session it
    /// runs in, so the host bridge starts the flow's asks under it.
    flows: Arc<crate::host_bridge::FlowSessions>,
    /// The #319 lifecycle gate: the user's — or, in tenant mode, the
    /// tenant's (engine-parity.md §8 G2) — token cut-off, consulted at
    /// each flow start (an instance revoked mid-token must not start
    /// new flows). The standalone default answers nothing; the backend
    /// adapter implements it against its store.
    gate: Arc<dyn crate::token::TokenGate>,
    /// The invitation store + verifier (issue #77): a `wmp.session.create`
    /// carrying an `invitation_nonce` consumes it single-use here.
    invitations: Arc<dyn wmp_core::invitation::InvitationStore>,
    invitation_verifier: Option<Arc<dyn wmp_core::invitation::InvitationVerifier>>,
    /// The retention (#282): the per-session release paths — the mailbox
    /// the message methods read, the group registry the fan-out reads,
    /// and the expire hook the session service runs for each expired
    /// session.
    retention: Arc<crate::retention::Retention>,
    /// The session store (the join validation's lookup: a `join`
    /// invitation names a session the store must still hold).
    session_store: Arc<dyn wmp_core::session::SessionStore>,
    /// The deployment's principal mode (engine-parity.md §8): the
    /// invitation-bypass stamps its principal in this mode so the
    /// session's ownership matches the deployment's.
    principal_mode: wmp_core::principal::PrincipalMode,
    /// The outbound event log (issue #77's deliver pushes through it): the
    /// recipient session's SSE stream delivers the message live, the
    /// replay serves the reconnect.
    outbox: Arc<crate::outbox::Outbox>,
}

impl EngineHandler {
    /// Builds the handler from the config, the store, the runtime, and the
    /// outbound event log: the `wmp.session.resume` result's
    /// `missed_messages` counts from the same log the SSE route replays
    /// (go-wmp's replayer contract — one log, one truth).
    pub fn new(
        config: &Config,
        store: &Arc<dyn wmp_core::session::SessionStore>,
        runtime: Arc<engine_core::runtime::FlowRuntime>,
        outbox: Arc<Outbox>,
        flows: Arc<crate::host_bridge::FlowSessions>,
    ) -> Arc<Self> {
        // The retention (#282): the per-session release paths — the
        // mailbox, the outbox's session logs, the group registry — built
        // before the session service so the service can register it as
        // its expire hook: an expired session's state releases the
        // moment the sweep (or a resume attempt, core §4.5) removes the
        // record.
        let retention = Arc::new(crate::retention::Retention::new(
            store.clone(),
            Arc::new(crate::mailbox::Mailbox::new()),
            outbox.clone(),
            Arc::new(crate::groups::GroupRegistry::new()),
        ));
        let service = Arc::new(
            SessionService::new(SessionServiceConfig {
                store: Some(store.clone()),
                default_ttl_secs: config.default_session_ttl_secs,
                entropy: Some(os_entropy()),
                replay: Some(Arc::new(OutboxReplayer {
                    outbox: outbox.clone(),
                })),
                // #282: the expire hook — the ended session's mailbox
                // box, outbox log and group memberships release with
                // the record.
                expire_hooks: vec![retention.clone()
                    as std::sync::Arc<dyn wmp_core::sessionservice::SessionExpirer>],
                // The flows capability the engine's families gate on
                // (core §10.3): the session create advertises it, so a
                // client that did not offer it refuses at the session,
                // not at the first flow start. The wasm dispatcher
                // advertises the same shape.
                supported: supported_capabilities(config).unwrap_or_else(|err| {
                    eprintln!("engine-server: invalid capabilities: {err}");
                    std::process::exit(1);
                }),
                // The security modes the session create accepts: the
                // same list the well-known serves (security_modes()
                // below) — one truth, two readers. An advertisement the
                // session refuses is a lie, and a mode the build serves
                // but never advertises strands the wallets that read the
                // well-known before choosing their `security.mode`
                // (issue #110: the relay wallets send `mode: "mls"`).
                security_modes: security_modes(),
                ..SessionServiceConfig::default()
            })
            .unwrap_or_else(|err| {
                eprintln!("engine-server: invalid session service config: {err}");
                std::process::exit(1);
            }),
        );
        Arc::new(Self {
            session: Arc::new(SessionHandler::new(service, system_clock())),
            runtime,
            flows,
            gate: Arc::new(crate::token::NoTokenGate),
            // The without-invitations shape (issue #77): an empty store —
            // a create carrying a nonce answers -31002 (nobody issued it).
            invitations: Arc::new(wmp_core::invitation::MemoryInvitationStore::new()),
            invitation_verifier: None,
            retention,
            session_store: store.clone(),
            principal_mode: config.principal_mode,
            outbox,
        })
    }

    /// Builds the handler with the invitation service (issue #77): the
    /// store (the consume path's single-use source) and the verifier
    /// (the engine's own invitation key — the provider-delegate model).
    #[must_use]
    pub fn new_with_invitations(
        config: &Config,
        store: &Arc<dyn wmp_core::session::SessionStore>,
        outbox: &Arc<Outbox>,
        flows: &Arc<crate::host_bridge::FlowSessions>,
        runtime: &Arc<engine_core::runtime::FlowRuntime>,
        invitations: Arc<dyn wmp_core::invitation::InvitationStore>,
        invitation_key: Option<&Arc<crate::invitation::InvitationKey>>,
    ) -> Arc<Self> {
        let mut handler = Self::new(
            config,
            store,
            runtime.clone(),
            outbox.clone(),
            flows.clone(),
        );
        let invitation_verifier = invitation_key.map(|key| {
            Arc::new(crate::invitation::EngineInvitationVerifier::new(
                key.clone(),
            )) as Arc<dyn wmp_core::invitation::InvitationVerifier>
        });
        // A uniquely-held handler at construction: the swap cannot fail in
        // the build path that calls it (new() answers a refcount-1 Arc).
        let Some(mut_handler) = Arc::get_mut(&mut handler) else {
            eprintln!("engine-server: the handler invitation service cannot be set under shares");
            std::process::exit(1);
        };
        mut_handler.invitations = invitations;
        mut_handler.invitation_verifier = invitation_verifier;
        handler
    }

    /// The message mailbox (issue #77): `wmp.message.deliver` writes,
    /// `wmp.message.poll` reads. The builder's setter (the peer's
    /// constructor path keeps the default). The swap reaches the
    /// retention slot, so the expire-hook release and the reads address
    /// the new box (#282: a swapped-in mailbox that outlives its
    /// sessions would re-grow the leak the release exists to close).
    #[must_use]
    pub fn with_mailbox(mut self: Arc<Self>, mailbox: Arc<crate::mailbox::Mailbox>) -> Arc<Self> {
        let handler = Arc::get_mut(&mut self).unwrap_or_else(|| {
            eprintln!("engine-server: the mailbox cannot be set under shares");
            std::process::exit(1);
        });
        handler.retention.set_mailbox(mailbox);
        self
    }

    /// The session service the session methods run on (#283: the
    /// lifecycle sweep's target — `SessionService::sweep` removes the
    /// expired sessions and runs the expire hooks, the retention's
    /// release).
    pub fn session_service(&self) -> &Arc<SessionService> {
        self.session.service()
    }

    /// The retention (#282): the per-session release paths and the state
    /// they release — the mailbox, the outbox, the group registry.
    pub fn retention(&self) -> &Arc<crate::retention::Retention> {
        &self.retention
    }

    /// Overrides the #319 lifecycle gate (the backend adapter's
    /// store-backed gate; the tests' fixed cut-off).
    #[must_use]
    pub fn with_gate(mut self: Arc<Self>, gate: Arc<dyn crate::token::TokenGate>) -> Arc<Self> {
        let handler = Arc::get_mut(&mut self).unwrap_or_else(|| {
            // The handler is uniquely held at construction; this cannot
            // fail in the build path that calls it.
            eprintln!("engine-server: the handler gate cannot be swapped under shares");
            std::process::exit(1);
        });
        handler.gate = gate;
        self
    }
}

impl Handler for EngineHandler {
    // ── Session methods: the SessionHandler ──────────────────────────────

    fn session_create(
        &self,
        ctx: &RequestContext,
        params: &SessionCreateParams,
    ) -> Result<SessionCreateResult, HandlerError> {
        // The invitation bootstrap (wmp-invitation §5.2): "the nonce
        // validation replaces or supplements normal authentication."
        // When an invitation_nonce is present and the transport's
        // principal is unauthenticated (the wallet from a foreign
        // domain, no pre-existing trust), the handler stamps a
        // synthetic principal — the invitation IS the identity for
        // this join. Without a nonce, or when the caller IS
        // authenticated (a wallet that discovered our AS), the
        // transport's principal is the identity and the normal
        // auth check applies unchanged.
        let invitation_ctx;
        let ctx = if !params.invitation_nonce.is_empty()
            && !ctx.principal.as_ref().is_some_and(|p| p.is_authenticated())
        {
            invitation_ctx = RequestContext {
                principal: Some(
                    wmp_core::principal::Principal::new(
                        format!("inv:{}", params.invitation_nonce),
                        String::new(),
                    )
                    .in_mode(self.principal_mode),
                ),
                ..ctx.clone()
            };
            &invitation_ctx
        } else {
            ctx
        };
        // Issue #77: an `invitation_nonce` consumes single-use here — the
        // store's consume IS the single-use, the expiry and signature the
        // same validation (`validate_invitation_nonce`, the core's rule:
        // every failure is -31002).
        let mut joined_group = None;
        if !params.invitation_nonce.is_empty() {
            // The clock read is fallible (issue #237): unix time 0 would
            // validate every expired invitation, so a failed read refuses
            // the create with an internal error instead.
            let now = unix_now().map_err(|err| HandlerError::Internal(Box::new(err)))?;
            let invitation = wmp_core::invitation::validate_invitation_nonce(
                &*self.invitations,
                now,
                &params.invitation_nonce,
                self.invitation_verifier.as_deref(),
            )?;
            // The `join` purpose (issue #77's group shape): the invitation
            // names the group session the consume joins. Validated before
            // the create runs (a create that joins nothing must not mint a
            // session), registered after (the joiner's session id is the
            // create's answer).
            if invitation.purpose == wmp_core::invitation::INVITATION_PURPOSE_JOIN {
                let group = invitation.session_id.clone();
                if group.is_empty() {
                    return Err(RpcError::new(
                        wmp_core::error::ERR_NOT_AUTHORIZED,
                        Some(serde_json::json!({
                            "reason": "the join invitation names no session",
                        })),
                    )
                    .into());
                }
                if self.session_store.get(&group).is_none() {
                    return Err(RpcError::new(
                        wmp_core::error::ERR_NOT_AUTHORIZED,
                        Some(serde_json::json!({
                            "reason": "the join invitation names an unknown session",
                        })),
                    )
                    .into());
                }
                joined_group = Some(group);
            }
        }
        let result = self.session.session_create(ctx, params)?;
        if let Some(group) = joined_group {
            // The group registration after the create: a poison here does
            // not refuse the create (the session exists — a client retry
            // would mint a second one), so the dropped membership is
            // named in the log (issue #237) and the operator re-joins.
            if let Err(crate::PoisonedLock) =
                self.retention.groups().join(&group, &result.wmp.session_id)
            {
                eprintln!(
                    "engine-server: the group registry is poisoned; session {} was not \
                     registered into group {} — its group deliveries are lost until the \
                     registry recovers",
                    result.wmp.session_id, group
                );
            }
        }
        Ok(result)
    }

    fn session_resume(
        &self,
        ctx: &RequestContext,
        params: &SessionResumeParams,
    ) -> Result<SessionResumeResult, HandlerError> {
        self.session.session_resume(ctx, params)
    }

    /// `wmp.session.close` (core §4.3): the close runs first, the
    /// release only on its success (issue #278, #282). A notification has
    /// no response, so the session service's refusal — no principal, an
    /// unknown session, a caller that does not own the session — surfaces
    /// only as the session left standing in the store; the deletion is
    /// the close's one success report. The handler reads that report from
    /// the store it shares with the service (the peer's `forget_version`
    /// discipline): a refused close keeps every piece of session state
    /// (wmp-invitation §5.3's join is consumed once, never re-learned),
    /// and only a close that happened releases the closing member's
    /// mailbox box, outbox log, group memberships and any group it owned
    /// (#282 — the close is a session end; under every #269 option the
    /// state goes with it).
    fn session_close(&self, ctx: &RequestContext, params: &SessionCloseParams) {
        self.session.session_close(ctx, params);
        if self.session_store.get(&params.wmp.session_id).is_none() {
            // The session ended: its whole per-session state is released
            // (#282) — the box, the log, the memberships, the group entry.
            // A poison in any piece names the leftover in the log (issue
            // #237): the close itself is done, and a notification carries
            // no refusal.
            self.retention.release_session(&params.wmp.session_id);
        }
    }

    fn session_authenticate(
        &self,
        ctx: &RequestContext,
        params: &SessionAuthenticateParams,
    ) -> Result<SessionAuthenticateResult, HandlerError> {
        self.session.session_authenticate(ctx, params)
    }

    // ── Message passing (issue #77): deliver → the recipients' mailbox
    // + outbox; poll → the caller's mailbox; ack → the marks. ─────────

    /// `wmp.message.deliver` (notification): the message lands in each
    /// recipient session's mailbox AND on its outbox — the SSE stream
    /// delivers it live, the replay serves the reconnect, the poll pulls.
    ///
    /// The message id: the params' own `message_id` when carried, else
    /// derived — `msg-` + a UUID v4 (issue #232: the id was the
    /// millisecond clock, and two delivers in the same millisecond
    /// collided into one mailbox entry and one SSE push id; RFC 4122
    /// §4.4's 122 random bits cannot). The recipients: `to`'s session
    /// ids; empty is a refusal (`-32602`) — a delivery to nobody is
    /// not a delivery.
    fn message_deliver(&self, _ctx: &RequestContext, params: &MessageDeliverParams) {
        use wmp_core::methods::METHOD_MESSAGE_DELIVER;
        // The body (or the ciphertext) rides the envelope verbatim — an
        // absent body is legal (the ciphertext member may carry it).
        let message_id = if params.message_id.is_empty() {
            format!("msg-{}", uuid_v4())
        } else {
            params.message_id.clone()
        };
        // The envelope the recipients receive, verbatim around the
        // params (issue #237): a serialisation failure refuses the
        // delivery — a notification has no response to carry the
        // refusal, so the log names what was dropped. `params: null` or
        // an empty body would deliver a malformed message to every
        // recipient's mailbox and SSE stream.
        let envelope = match serde_json::to_value(params) {
            Ok(params) => serde_json::json!({
                "jsonrpc": "2.0",
                "method": METHOD_MESSAGE_DELIVER,
                "params": params,
                "wmp_message_id": message_id,
            }),
            Err(err) => {
                eprintln!(
                    "engine-server: the params of message {message_id} do not serialize ({err}); \
                     the delivery was refused"
                );
                return;
            }
        };
        let message = match serde_json::to_vec(&envelope) {
            Ok(message) => message,
            Err(err) => {
                eprintln!(
                    "engine-server: the envelope of message {message_id} does not serialize ({err}); \
                     the delivery was refused"
                );
                return;
            }
        };
        // The clock read is fallible (issue #237): an undated entry
        // (unix time 0) would live in the recipients' boxes as if it
        // were ordered. A notification has no response to carry the
        // refusal — the log names what was dropped, nothing is
        // delivered.
        let now = match unix_now() {
            Ok(now) => now,
            Err(err) => {
                eprintln!(
                    "engine-server: the system clock reads before the epoch ({err}); \
                     the delivery of message {message_id} was refused"
                );
                return;
            }
        };
        let entries = {
            // The in-group fan-out (issue #77's join): a `to` naming a group
            // session delivers to every joined member's box as well — the
            // group's own id kept first (the deliverer's own view), each
            // member in join order. The envelope the members receive is the
            // ORIGINAL params (the `to` the sender named), never the
            // expansion — only the delivery targets grow.
            //
            // A group whose membership cannot be read (a poisoned
            // registry, issue #237) keeps its named recipients: the
            // unreadable expansion is named in the log, never silently
            // read as "nobody joined".
            let mut to: Vec<String> = Vec::new();
            for recipient in &params.to {
                if recipient.is_empty() {
                    continue;
                }
                if !to.contains(recipient) {
                    to.push(recipient.clone());
                }
                let members = match self.retention.groups().members(recipient) {
                    Ok(members) => members,
                    Err(crate::PoisonedLock) => {
                        eprintln!(
                            "engine-server: the group registry is poisoned; the fan-out of \
                             message {message_id} to the members of {recipient} was skipped"
                        );
                        Vec::new()
                    }
                };
                for member in members {
                    if !to.contains(&member) {
                        to.push(member);
                    }
                }
            }
            let mut expanded = params.clone();
            expanded.to = to;
            match self
                .retention
                .mailbox()
                .deliver(&expanded, &message_id, &message, now)
            {
                Ok(entries) => entries,
                Err(crate::PoisonedLock) => {
                    // Nothing was written (the lock refused before the
                    // first box): the whole delivery is off, and the
                    // notification path can only name it (issue #237).
                    eprintln!(
                        "engine-server: the mailbox is poisoned; the delivery of message \
                         {message_id} to {} recipient(s) was refused",
                        expanded.to.len()
                    );
                    return;
                }
            }
        };
        // The outbox push per recipient: the SSE stream carries it live.
        // The push serialisation and the log write are both honest now
        // (issue #237): a failed serialisation skips the push (an empty
        // event never rides the stream) and a poisoned log names the
        // drop — a notification cannot answer, the log can.
        for (session, _entry) in &entries {
            let push = serde_json::json!({
                "jsonrpc": "2.0",
                "method": METHOD_MESSAGE_DELIVER,
                "params": {
                    "wmp": { "session_id": session, "version": params.wmp.version },
                    "to": [session],
                    "message_id": message_id,
                    "wmp_message_id": message_id,
                },
            });
            match serde_json::to_vec(&push) {
                Ok(bytes) => {
                    if let Err(crate::PoisonedLock) = self.outbox.write(&bytes) {
                        eprintln!(
                            "engine-server: the event log is poisoned; the live push of \
                             message {message_id} to session {session} was dropped"
                        );
                    }
                }
                Err(err) => eprintln!(
                    "engine-server: the live push of message {message_id} to session \
                     {session} does not serialize ({err}); the push was dropped"
                ),
            }
        }
    }

    /// `wmp.message.ack` (notification): mark the caller's entries. The
    /// first mark stamps the entry's acknowledgment time — #269's
    /// retention clock, which an acknowledged-entry release (once the
    /// spec's retention semantics land) reads.
    fn message_ack(&self, ctx: &RequestContext, params: &MessageAckParams) {
        let session = &params.wmp.session_id;
        if session.is_empty() {
            return;
        }
        let now = system_clock()();
        // A poisoned mailbox refuses the marks (issue #237): the drop is
        // named — a mark that silently did not happen leaves the
        // sender's message reading undelivered forever.
        if let Err(crate::PoisonedLock) =
            self.retention
                .mailbox()
                .ack(now, session, &params.message_ids, &params.status)
        {
            eprintln!(
                "engine-server: the mailbox is poisoned; the '{}' ack of {} message id(s) \
                 for session {session} was dropped",
                params.status,
                params.message_ids.len()
            );
        }
        let _ = ctx;
    }

    /// `wmp.message.status` (notification): the status report — the
    /// engine's mailbox is the source of truth for the ids it names, but
    /// the notification needs no answer.
    fn message_status(&self, _ctx: &RequestContext, _params: &MessageStatusParams) {}

    /// `wmp.message.poll`: the caller's entries after `since`, up to
    /// `limit`, oldest first.
    fn message_poll(
        &self,
        _ctx: &RequestContext,
        params: &MessagePollParams,
    ) -> Result<MessagePollResult, HandlerError> {
        let session = &params.wmp.session_id;
        if session.is_empty() {
            return Err(RpcError::code(ERR_INVALID_PARAMS).into());
        }
        // A poisoned mailbox answers -32603 (issue #237: as the session
        // service answers a poisoned store) — the half-written box is
        // never served as a consistent, even empty, one.
        let entries = self
            .retention
            .mailbox()
            .poll(session, &params.since, params.limit)
            .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))?;
        // The entries' envelopes are JSON the deliver serialized — and
        // the deliver now refuses an unserializable envelope, so one
        // that does not parse back signals a corrupt box. It is skipped
        // (never a panic, never a partial parse) and named in the log
        // (issue #237): the poll answers the messages that are whole.
        let messages = entries
            .iter()
            .filter_map(|entry| {
                serde_json::from_slice::<Box<serde_json::value::RawValue>>(&entry.message)
                    .map_err(|err| {
                        eprintln!(
                            "engine-server: mailbox entry {} of session {session} does not \
                             parse back ({err}); the entry is skipped",
                            entry.id
                        );
                        err
                    })
                    .ok()
            })
            .collect();
        Ok(MessagePollResult {
            wmp: params.wmp.clone(),
            messages,
        })
    }

    // ── Resolve: the vctm lookup (WMP Core 5.8) ─────────────────────────

    /// `wmp.resolve` (WMP Core 5.8): the `vctm` lookup. The uri names a
    /// fetchable type metadata document (the Go engine's direct-URL path
    /// — its registry is the backend's, which the standalone engine does
    /// not carry) — fetched through the engine's own `HttpClient` port,
    /// with the port's transport rules, and projected to the six members
    /// a vctm resolution carries (Core 5.8.1).
    ///
    /// An empty uri answers `-32602`; a lookup that cannot produce a
    /// document — the fetch refused, a non-200, a document that cannot be
    /// carried — answers `-32603` with `reason: metadata_fetch_error`,
    /// never the raw body. A resolution type the engine does not serve
    /// answers `-32601`.
    fn resolve(
        &self,
        _ctx: &RequestContext,
        params: &ResolveParams,
    ) -> Result<ResolveResult, HandlerError> {
        if params.r#type != RESOLVE_TYPE_VCTM {
            return Err(RpcError::code(ERR_METHOD_NOT_FOUND).into());
        }
        if params.uri.is_empty() {
            return Err(RpcError::code(ERR_INVALID_PARAMS).into());
        }
        let fetch_error = || {
            HandlerError::Rpc(RpcError::new(
                wmp_core::error::ERR_INTERNAL_ERROR,
                Some(serde_json::json!({
                    "reason": wmp_core::resolve::RESOLVE_REASON_METADATA_FETCH_ERROR,
                })),
            ))
        };
        // The vctm fetch: bounded, the port's transport rules
        // (allow_plaintext refused). A 410-style per-fetch SSE route does
        // not apply here: the document is the engine's own answer.
        let response = tokio::task::block_in_place(|| {
            let ports = self.runtime.ports();
            let uri = params.uri.clone();
            tokio::runtime::Handle::current().block_on(async move {
                engine_ports::HttpClient::send(
                    ports.http.as_ref(),
                    engine_ports::HttpRequest {
                        method: "GET".to_owned(),
                        url: uri,
                        headers: vec![("accept".to_owned(), "application/json".to_owned())],
                        body: Vec::new(),
                        purpose: engine_ports::FetchPurpose::IssuerMetadata,
                        max_response_bytes: 1 << 20,
                        redirects: engine_ports::RedirectPolicy::Max(5),
                        allow_plaintext: false,
                        timeout_ms: 10_000,
                    },
                )
                .await
            })
        })
        .map_err(|_| fetch_error())?;
        if response.status != 200 {
            return Err(fetch_error());
        }
        // The projection to the carried members (the vct, name,
        // description, display, claims, schema), else the fetch error.
        new_vctm_resolve_result(&params.wmp.session_id, &params.uri, &response.body)
    }

    // ── Flow methods: the FlowRuntime ───────────────────────────────────
    //
    // The wmp-core peer checks its registry for a profile-registered flow
    // handler first; when none is found (the families are engine-core
    // FlowHandlers, not wmp-core Profiles), the peer falls through to
    // these methods, which delegate to the runtime. A flow type nobody
    // registered answers -31005 from the runtime directly.

    fn flow_start(
        &self,
        ctx: &RequestContext,
        params: &FlowStartParams,
    ) -> Result<FlowStartResult, HandlerError> {
        // The #319 lifecycle gate, the flow-start half: a principal whose
        // token was cut off (the wallet instance revoked mid-token)
        // starts no new flows. The Go engine consults
        // `User.AuthInvalidBefore` at the WS handshake AND each flow
        // start; the transport covers the handshake half
        // (`bearer_principal`), this covers the flow-start half. The
        // anonymous principal (no token) is the engine's own decision:
        // the standalone deployment requires a token for engine flows,
        // so it refuses here rather than starting an unowned flow.
        let principal = ctx
            .principal
            .as_ref()
            .filter(|p| p.is_authenticated())
            .ok_or_else(|| {
                flow_not_authorized("an engine flow start requires an authenticated principal")
            })?;
        if crate::token::principal_token_is_stale(principal, self.gate.as_ref()) {
            return Err(flow_not_authorized(
                "the principal's token was cut off; resume with a fresh token",
            ));
        }
        // The TAC gate (the Go engine's requiredTACForProtocol): each
        // flow type's action semantically requires one permission —
        // OID4VP shares an existing credential (read), OID4VCI receives
        // a new one (insert. Enforced ONLY when the principal carries a
        // TAC: an empty one is the legacy-auth shape, which has no TAC
        // concept (not "no permissions"), exactly as the Go engine
        // treats the HMAC path.
        if !principal.tac.is_empty() {
            if let Some(required) = required_tac(&params.flow_type) {
                if !principal.tac_has_all(required) {
                    return Err(flow_not_authorized(&format!(
                        "insufficient permissions for flow type {}: the principal's TAC lacks {}",
                        params.flow_type, required
                    )));
                }
            }
        }

        // The flow's session: the host bridge starts this flow's asks
        // under it (the child flows' wmp envelopes name the same
        // session, so the client's answers route back). A poisoned note
        // map refuses the start BEFORE the runtime runs (issues #237
        // and #295): a flow whose asks cannot route never starts, and
        // the client learns it, not the first ask.
        self.flows
            .note(&params.flow_id, &params.wmp.session_id)
            .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))?;
        // The runtime's start_flow is async; the peer's dispatch is sync.
        // Bridge through the current runtime: block_in_place tells the
        // multi-threaded runtime this thread is going to block, so it can
        // schedule other workers. (The server always runs multi-threaded.)
        tokio::task::block_in_place(|| {
            let runtime = self.runtime.clone();
            let ctx = ctx.clone();
            let params = params.clone();
            tokio::runtime::Handle::current()
                .block_on(async move { runtime.start_flow(&ctx, &params).await })
        })
    }

    fn flow_action(
        &self,
        ctx: &RequestContext,
        params: &FlowActionParams,
    ) -> Result<FlowActionResult, HandlerError> {
        // The OpenID4x action translation (3.1.2/3.2.2): the client's
        // user-response actions arrive under their OpenID4x names; the
        // engine's flow families answer the engine names. Translated
        // here, at the adapter, so the flow families stay on one
        // vocabulary (the #163 bridge's wmp_translate.go shape).
        let mut params = params.clone();
        params.action = translate_action(&params.action);
        let params = &params;
        tokio::task::block_in_place(|| {
            let runtime = self.runtime.clone();
            let ctx = ctx.clone();
            tokio::runtime::Handle::current()
                .block_on(async move { runtime.handle_action(&ctx, params).await })
        })
    }

    fn flow_cancel(
        &self,
        ctx: &RequestContext,
        params: &FlowCancelParams,
    ) -> Result<FlowCancelResult, HandlerError> {
        // The flow is off: its session note goes with it — a poison
        // names the leftover note (issues #237 and #295: a leak, not a
        // broken flow) and the cancel still runs: the runtime's cancel
        // is the operation the client asked for, and refusing here
        // would leave the flow running over a missed note.
        if let Err(crate::PoisonedLock) = self.flows.forget(&params.flow_id) {
            eprintln!(
                "engine-server: the flow session notes are poisoned; flow {}'s note was \
                 not forgotten",
                params.flow_id
            );
        }
        tokio::task::block_in_place(|| {
            let runtime = self.runtime.clone();
            let ctx = ctx.clone();
            let params = params.clone();
            tokio::runtime::Handle::current()
                .block_on(async move { runtime.handle_cancel(&ctx, &params).await })
        })
    }

    // ── Everything else: the SessionHandler's defaults (which answer
    // -32601 for unimplemented methods, which the peer converts to -31005
    // for flow types) ────────────────────────────────────────────────────
}

/// The system clock, unix seconds — `pub(crate)` for the peer builder's
/// session-expiry check (#48).
///
/// The [`Clock`] type the session service takes is infallible, so a
/// failed read cannot refuse through it: the failure is named in the
/// log here (issue #237's rule — never a silent unix time 0, where
/// nothing expires) and the answer stays 0 for the service's own
/// expiry checks. Callers that CAN refuse a request use [`unix_now`]
/// instead.
pub(crate) fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_else(|err| {
                eprintln!(
                    "engine-server: the system clock reads before the epoch ({err}); \
                     the session service sees unix time 0 and nothing expires"
                );
                0
            })
    })
}

/// The system clock as unix seconds, or the read's failure — the
/// fallible form every caller that can refuse uses (issue #237: a
/// failed clock read never silently reads as unix time 0, where
/// invitations stay unexpired and mail is undated).
pub(crate) fn unix_now() -> Result<i64, std::time::SystemTimeError> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64)
}

/// The OS entropy source.
fn os_entropy() -> wmp_core::sessionservice::EntropyFn {
    Arc::new(|bytes: &mut [u8]| {
        use std::io::Read;
        match std::fs::File::open("/dev/urandom") {
            Ok(mut f) => f.read_exact(bytes).is_ok(),
            Err(_) => false,
        }
    })
}

/// A UUID v4, without a dependency for the one function (issue #232) —
/// the same helper the headless adapter's store mints its record ids
/// with. RFC 4122 §4.4: the version nibble is 4, the variant bits are
/// 10, the other 122 bits are random — two ids cannot collide where
/// the millisecond clock did.
fn uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    // The entropy read is named when it fails (issue #237's `let _ =`
    // family): the id would mint from zero bytes — constant, so every
    // failed read after the first collides. The caller still gets its
    // id (the message id is not a security boundary); the operator
    // sees the broken entropy source.
    let read = std::fs::File::open("/dev/urandom").and_then(|mut f| {
        use std::io::Read;
        f.read_exact(&mut bytes)
    });
    if let Err(err) = read {
        eprintln!(
            "engine-server: /dev/urandom does not answer ({err}); the minted message id \
             rides zero bytes"
        );
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    )
}

/// The flows capability the session create advertises (core §10.3): the
/// same shape the wasm dispatcher offers.
fn flows_capability(max_concurrent: i64) -> Result<wmp_core::types::Capabilities, String> {
    // The credential_notification capability (WMP OpenID4x 2.4): the
    // events the engine forwards and the TTL of the context it
    // retains. A wallet that wants to run the flow offers it; a
    // session that did not negotiate it refuses the flow (-31005,
    // core 10.3).
    serde_json::from_value(serde_json::json!({
        "flows": { "max_concurrent": max_concurrent },
        "credential_notification": {
            "events": ["credential_accepted", "credential_failure"],
            "context_ttl_seconds": 300,
        },
    }))
    .map_err(|err| format!("the flows capability does not serialize: {err}"))
}

/// The session security modes this build serves (wmp-core's
/// `security.mode` — the session-create negotiation, `SessionServiceConfig::
/// security_modes`: an empty requested mode selects the first entry, any
/// mode not listed is rejected with `-32602`): `tls` always — the HTTPS
/// transport itself is the session's security — and `mls` only when the
/// build carries the MLS handler (the `mls` feature, the `MlsProfile`
/// registration with the OpenMLS provider in lib.rs). Both the session
/// service and the well-known document read this one list: the wallet
/// that reads the advertisement and then offers the advertised mode must
/// never meet a refusal (issue #110 — the relay wallets send
/// `security: {mode: "mls"}` and met a `["tls"]`-only advertisement on a
/// build that serves MLS).
pub(crate) fn security_modes() -> Vec<String> {
    let mut modes = vec!["tls".to_owned()];
    if cfg!(feature = "mls") {
        modes.push("mls".to_owned());
    }
    modes
}

/// The engine's whole supported set (core §10.3): the flows capability, the
/// `mcp` capability (issue #76) when the engine answers tools, and the
/// `mcp` capability (issue #76) when the engine answers tools, and the
/// messaging + resolve capabilities the engine's mailbox and `wmp.resolve`
/// answer — the same set the well-known document advertises (CS-15 §7.2,
/// the Madrid interop discovery: the shape Cleverbase's QERDS serves, the
/// levelset of 2026-11-20). The negotiation takes the supported side's
/// params for every name both sides named, so `ENGINE_MCP_TOOLS=true` + a
/// client's `capabilities_offered.mcp` activates the tools surface for
/// that session alone.
pub(crate) fn supported_capabilities(
    config: &Config,
) -> Result<wmp_core::types::Capabilities, String> {
    let mut supported = flows_capability(config.max_concurrent_flows)?;
    if config.mcp_tools {
        let params = serde_json::to_value(crate::mcp_tools::McpToolProfile::new(true).capability())
            .map_err(|err| format!("the mcp capability does not serialize: {err}"))?;
        let mcp: wmp_core::types::Capabilities =
            serde_json::from_value(serde_json::json!({ "mcp": params }))
                .map_err(|err| format!("the mcp capability does not round-trip: {err}"))?;
        for (name, value) in mcp.0 {
            supported.0.insert(name, value);
        }
    }
    // The mailbox (issue #77's deliver/ack/poll) and wmp.resolve's
    // participant resolution: advertised so a peer's discovery picks the
    // endpoints the engine genuinely answers.
    let messaging = serde_json::json!({ "max_size": config.max_message_size });
    let resolve = serde_json::json!({ "supported_types": ["participant"] });
    let advertised: wmp_core::types::Capabilities = serde_json::from_value(serde_json::json!({
        "messaging": messaging,
        "resolve": resolve,
    }))
    .map_err(|err| format!("the messaging capability does not serialize: {err}"))?;
    for (name, value) in advertised.0 {
        supported.0.insert(name, value);
    }
    Ok(supported)
}

// ─── The gates and the translation ───────────────────────────────────────────

/// The TAC permission a flow type's action semantically requires (the Go
/// engine's `requiredTACForProtocol`): OID4VP shares an existing
/// credential (read `r`), OID4VCI receives a new one (insert `i`). Other
/// flow types require nothing.
fn required_tac(flow_type: &str) -> Option<&'static str> {
    match flow_type {
        "oid4vp" => Some("r"),
        "oid4vci" => Some("i"),
        _ => None,
    }
}

/// The `-31002` flow refusal: the principal may not start this flow.
fn flow_not_authorized(reason: &str) -> HandlerError {
    HandlerError::Rpc(RpcError::new(
        wmp_core::error::ERR_NOT_AUTHORIZED,
        Some(serde_json::json!({ "reason": reason })),
    ))
}

/// The OpenID4x action translation (3.1.2/3.2.2): the client's
/// user-response action names, mapped to the engine's flow-action names.
/// Unknown actions pass through untouched — the flow families decide
/// what they answer (a family that answers an OpenID4x name directly
/// keeps it; a family that answers the engine name gets the translation).
///
/// | OpenID4x (the client sends) | The engine's flow action |
/// | --- | --- |
/// | `authorize` | `authorization_complete` |
/// | `select_credentials` | `select_credential` |
/// | `provide_tx_code` | `provide_pin` |
/// | `accept_offer` | `consent` (the offer consented) |
/// | `cancel` | (passed through: the flow cancel is its own method) |
fn translate_action(action: &str) -> String {
    match action {
        "authorize" => "authorization_complete".to_owned(),
        "select_credentials" => "select_credential".to_owned(),
        "provide_tx_code" => "provide_pin".to_owned(),
        "accept_offer" => "consent".to_owned(),
        other => other.to_owned(),
    }
}
