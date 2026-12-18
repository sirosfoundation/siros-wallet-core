//! The engine's [`MlsHandler`](wmp_core::mls::MlsHandler) bridge: the `wmp.mls.*` handler methods
//! mapped onto the [`OpenMlsProvider`]. The engine registers
//! [`wmp_core::mls::MlsProfile`] over this handler (the same registration
//! shape as the MCP tool profile); the handler owns the session→group
//! records — the per-session epochs, keyed `(session, group)` so the
//! sessions' groups never cross-contaminate (#291) — and answers every
//! method either through the provider's REAL MLS processing or with a
//! refusal. No fake success.
//!
//! **The real-or-refused line (#291)**: the provider interface is
//! deliberately "bring your own MLS engine" — this handler wires the
//! engine's own member provider, and where a method's real processing is
//! not wired it FAILS CLOSED with the spec's error code:
//!
//! - `group.create` (wmp-mls §3.1): really mints the group under the
//!   caller-named id (RFC 9420 §11: the creator chooses the opaque
//!   GroupId; the wire form is its base64url, wmp-mls §9.1), refusing
//!   the shapes it cannot serve — welcomes (the add flow's shape), a
//!   caller-minted `group_info` (a group minted elsewhere, which this
//!   engine's own provider cannot adopt), an unnamed group, a duplicate
//!   (the create used to overwrite the entry with epoch 0).
//! - `group.join` (§3.2): the join NAMES its group (spec PR #55) and
//!   answers the provider's LIVE epoch for it — the Welcome was
//!   processed client-side through this handler's provider (the local
//!   drive path, [`EngineMlsHandler::provider`]) before the
//!   announcement. An unknown group answers `-31022`, never the
//!   greatest id in some map from any session (#291).
//! - `group.add` / `group.remove` (§3.3/§3.4): the commit is PROCESSED
//!   through the provider — the member's tree advances, the epoch
//!   answered is the commit's own — never acknowledged unread (#291:
//!   both answered success/epoch 0 without looking at the commit).
//! - `group.update` (§3.5): the notification's commit is processed the
//!   same way; a notification carries no reply channel (JSON-RPC 2.0
//!   §4.2), so a failed rotation cannot be answered where it happens —
//!   it surfaces at the next group operation, whose commit refuses on
//!   the desync.
//! - `message.fetch` (§5.4): the fetch's answer source is the relay's
//!   message queue — the engine's mailbox — and no queue is wired to
//!   this handler, so the fetch refuses (`-31005`); it never answers an
//!   empty page as if the queue were empty (#291).
//!
//! The session scoping (wmp-mls §9.4: "the relay that hosts the session
//! knows the mapping"): the add/remove/update params name no group —
//! the session scopes them — so the handler resolves the session's
//! records: one group answers, none answers `-31022`, several answer
//! `-31004` (the method cannot say which).

use wmp_core::context::{RequestContext, SessionAccess};
use wmp_core::error::RpcError;
use wmp_core::error::{
    ERR_CAPABILITY_NOT_SUPPORTED, ERR_GROUP_NOT_FOUND, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS,
    ERR_MLS_ERROR, ERR_SESSION_NOT_FOUND,
};
use wmp_core::handler::HandlerError;
use wmp_core::mls::MlsProvider as _;
use wmp_core::mls::{
    GroupAddParams, GroupAddResult, GroupCreateParams, GroupCreateResult, GroupJoinParams,
    GroupJoinResult, GroupRemoveParams, GroupRemoveResult, GroupUpdateParams, MessageFetchParams,
    MessageFetchResult, MlsHandler,
};

use crate::OpenMlsProvider;

/// The per-session epochs (#291's fix for the one GLOBAL map): the
/// `(session, group)` → epoch records — the session→group mapping
/// wmp-mls §9.4 names ("the relay that hosts the session knows the
/// mapping") with the group's epoch as this handler last saw it.
#[expect(
    clippy::disallowed_types,
    reason = "a session's groups list in group order"
)]
type Records = std::collections::BTreeMap<(String, String), i64>;

/// The engine's MLS handler: one provider per engine instance (the
/// engine's own member identity) and the session→group records — the
/// per-session epochs, keyed `(session, group)` (#291: one GLOBAL map
/// let one session's join answer another's group).
pub struct EngineMlsHandler {
    provider: OpenMlsProvider,
    /// The per-session epochs (the [`Records`] alias documents the
    /// shape): poisoned answers `-32603` (#296), never the state a
    /// panic left.
    records: std::sync::Mutex<Records>,
}

impl EngineMlsHandler {
    /// A handler over the provider (the engine's own member). The
    /// engine's local drive paths — the add staging, the Welcome
    /// processing — reach the SAME member through
    /// [`Self::provider`].
    #[must_use]
    pub fn new(provider: OpenMlsProvider) -> Self {
        Self {
            provider,
            records: std::sync::Mutex::new(Records::new()),
        }
    }

    /// The engine's own member provider: the local drive paths (the
    /// add staging — `add_member` — and the Welcome processing that
    /// precedes a join announcement) share the member the handler
    /// answers for.
    pub fn provider(&self) -> &OpenMlsProvider {
        &self.provider
    }

    /// The records under their lock; a poisoned lock answers `-32603`
    /// (#296), never the state a panic left.
    fn locked_records(&self) -> Result<std::sync::MutexGuard<'_, Records>, HandlerError> {
        let Ok(records) = self.records.lock() else {
            return Err(poisoned());
        };
        Ok(records)
    }

    /// The session's groups — the records' keys for one session (§9.4:
    /// the relay that hosts the session knows the mapping; a session
    /// carries many groups, spec PR #55).
    fn session_groups(&self, session: &str) -> Result<Vec<String>, HandlerError> {
        let records = self.locked_records()?;
        Ok(records
            .keys()
            .filter(|(s, _)| s == session)
            .map(|(_, g)| g.clone())
            .collect())
    }

    /// The group a commit-carrying method addresses: the session's
    /// exactly-one record (§3.3/§3.4 carry no group id — the session
    /// scopes them). No record answers `-31022` (the group the method
    /// addresses is unknown); several answer `-31004` — the method
    /// cannot say which, and guessing was the old defect (#291: the
    /// add answered the greatest id in the map).
    fn the_sessions_group(&self, session: &str) -> Result<String, HandlerError> {
        let groups = self.session_groups(session)?;
        match groups.as_slice() {
            // No record: the group the method addresses is unknown
            // (§3.8's -31022).
            [] => Err(RpcError::new(
                ERR_GROUP_NOT_FOUND,
                Some(serde_json::json!({
                    "reason": "the session holds no MLS group",
                    "session_id": session,
                })),
            )
            .into()),
            [group] => Ok(group.clone()),
            // Several: the method cannot say which — guessing was the
            // old defect (#291: the add answered the greatest id in the
            // map).
            several => Err(RpcError::new(
                ERR_MLS_ERROR,
                Some(serde_json::json!({
                    "reason": "the session holds several MLS groups and the method names none",
                    "session_id": session,
                    "groups": several.len(),
                })),
            )
            .into()),
        }
    }

    /// Processes a commit against the session's group and records the
    /// epoch it advanced to — the add/remove/update's shared REAL
    /// processing (the provider merges the commit; the epoch answered
    /// is the commit's own, #291: all three used to answer epoch 0
    /// without reading it).
    fn advance(&self, session: &str, group: &str, commit: &str) -> Result<i64, HandlerError> {
        if commit.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({
                    "reason": "the commit is required — the method processes it, never acknowledges it unread",
                })),
            )
            .into());
        }
        let epoch = self.provider.process_commit(group, commit)?;
        let mut records = self.locked_records()?;
        records.insert((session.to_owned(), group.to_owned()), epoch);
        Ok(epoch)
    }
}

impl MlsHandler for EngineMlsHandler {
    /// `wmp.mls.group.create` (wmp-mls §3.1): the provider really mints
    /// the group under the caller-named id — epoch 0, the canonical id
    /// answered.
    fn group_create(
        &self,
        ctx: &RequestContext,
        params: &GroupCreateParams,
    ) -> Result<GroupCreateResult, HandlerError> {
        // The create naming participants is the add flow's shape (their
        // packages ride the well-known publication, §2.3): the
        // engine-side create mints the group alone, members join by
        // the add.
        if !params.welcomes.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({
                    "reason": "the create mints the group alone; members join by the add flow",
                })),
            )
            .into());
        }
        // A caller-minted GroupInfo announces a group minted ELSEWHERE
        // (the registry form): this engine's own provider cannot adopt
        // foreign group state, and minting under the name beside it
        // would answer a group unrelated to the caller's — refuse
        // rather than register a lie (#291: the create used to ignore
        // the param and answer anyway).
        if !params.group_info.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({
                    "reason": "the create cannot adopt a caller-minted GroupInfo — the engine mints its own group",
                })),
            )
            .into());
        }
        // §3.1's create names its group (the noop handler's rule:
        // "group_id is required").
        if params.group_id.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({ "reason": "group_id is required" })),
            )
            .into());
        }
        let session = request_session_id(ctx, &params.wmp.session_id)?;
        {
            let records = self.locked_records()?;
            // The overwrite refusal (#291: a second create for a group
            // the session already holds reset its epoch to 0 silently).
            if records.contains_key(&(session.clone(), params.group_id.clone())) {
                return Err(RpcError::new(
                    ERR_MLS_ERROR,
                    Some(serde_json::json!({
                        "reason": "group already exists",
                        "session_id": session,
                        "group_id": params.group_id,
                    })),
                )
                .into());
            }
        }
        // The real mint: the provider mints the group UNDER the
        // caller-named id (RFC 9420 §11: the creator chooses the
        // opaque GroupId), answering its canonical base64url.
        let (group_id, _welcomes) = self.provider.create_group_with_policy(
            params.cipher_suite,
            &params.group_id,
            &[],
            &params.accepted_credential_types,
            &params.accepted_identity_schemes,
        )?;
        let epoch = 0;
        let mut records = self.locked_records()?;
        records.insert((session, group_id.clone()), epoch);
        Ok(GroupCreateResult {
            wmp: params.wmp.clone(),
            group_id,
            epoch,
        })
    }

    /// `wmp.mls.group.join` (wmp-mls §3.2): the join announces the
    /// group BY NAME (spec PR #55) and answers the provider's LIVE
    /// epoch for it — the Welcome was processed client-side through
    /// this handler's provider ([`Self::provider`]) before the
    /// announcement; a join for a group the member does not hold
    /// answers `-31022` (#291: the join answered the greatest id in
    /// the map, from any session).
    fn group_join(
        &self,
        ctx: &RequestContext,
        params: &GroupJoinParams,
    ) -> Result<GroupJoinResult, HandlerError> {
        if !params.welcome_processed {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({
                    "reason": "the join announces a processed Welcome",
                })),
            )
            .into());
        }
        if params.group_id.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({
                    "reason": "the join names its group (wmp-mls §3.2)",
                })),
            )
            .into());
        }
        // The live epoch of the named group — never a stored guess.
        let session = request_session_id(ctx, &params.wmp.session_id)?;
        let epoch = self.provider.group_epoch(&params.group_id)?;
        let mut records = self.locked_records()?;
        records.insert((session, params.group_id.clone()), epoch);
        Ok(GroupJoinResult {
            wmp: params.wmp.clone(),
            group_id: params.group_id.clone(),
            epoch,
        })
    }

    /// `wmp.mls.group.add` (wmp-mls §3.3): the caller (a group member)
    /// staged the add locally; the commit is PROCESSED through the
    /// provider — the member's tree grows, the epoch answered is the
    /// commit's own. The welcome is the added member's bootstrap:
    /// encrypted TO them, this engine cannot stage it (only their own
    /// provider can), so it rides the engine's message passing to
    /// them, not this handler.
    fn group_add(
        &self,
        ctx: &RequestContext,
        params: &GroupAddParams,
    ) -> Result<GroupAddResult, HandlerError> {
        let session = request_session_id(ctx, &params.wmp.session_id)?;
        let group = self.the_sessions_group(&session)?;
        if params.commit.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({ "reason": "the commit is required" })),
            )
            .into());
        }
        // OpenMLS validates and stages first; the provider then compares the
        // commit's actual added credential with this authorized participant
        // and the group's persisted §2.2 policy BEFORE merging it.
        let epoch =
            self.provider
                .process_add_commit(&group, &params.commit, &params.participant)?;
        self.locked_records()?.insert((session, group), epoch);
        Ok(GroupAddResult {
            wmp: params.wmp.clone(),
            epoch,
        })
    }

    /// `wmp.mls.group.remove` (wmp-mls §3.4): the staged removal's
    /// commit, processed — the member's tree drops the participant, the
    /// epoch answered is the commit's own (#291: the removal answered
    /// success/epoch 0 without reading it).
    fn group_remove(
        &self,
        ctx: &RequestContext,
        params: &GroupRemoveParams,
    ) -> Result<GroupRemoveResult, HandlerError> {
        let session = request_session_id(ctx, &params.wmp.session_id)?;
        let group = self.the_sessions_group(&session)?;
        let epoch = self.advance(&session, &group, &params.commit)?;
        Ok(GroupRemoveResult {
            wmp: params.wmp.clone(),
            epoch,
        })
    }

    /// `wmp.mls.group.update` (wmp-mls §3.5, a notification): the
    /// rotation's commit, processed for its real effect — the member's
    /// tree advances. A notification carries no reply channel
    /// (JSON-RPC 2.0 §4.2), so a failed rotation cannot be answered
    /// where it happens: the drop below is the envelope's own limit,
    /// deliberate; the desync surfaces at the next group operation,
    /// whose commit refuses on the stale epoch (#291: the update used
    /// to ignore the commit entirely).
    fn group_update(&self, ctx: &RequestContext, params: &GroupUpdateParams) {
        let Ok(session) = request_session_id(ctx, &params.wmp.session_id) else {
            return;
        };
        let Ok(group) = self.the_sessions_group(&session) else {
            return;
        };
        if params.commit.is_empty() {
            return;
        }
        // The deliberate drop: a notification has no reply channel, so
        // the failure has nowhere to go but the next operation's
        // refusal (see the method's doc).
        let _ = self.advance(&session, &group, &params.commit);
    }

    /// `wmp.message.fetch` (wmp-mls §5.4): the fetch's answer source is
    /// the relay's message queue — the engine's mailbox — and no queue
    /// is wired to this handler. The unwired fetch FAILS CLOSED
    /// (`-31005`): an empty page would claim the queue was empty
    /// (#291: it answered one for every fetch).
    fn message_fetch(
        &self,
        _ctx: &wmp_core::context::RequestContext,
        _params: &MessageFetchParams,
    ) -> Result<MessageFetchResult, HandlerError> {
        Err(RpcError::new(
            ERR_CAPABILITY_NOT_SUPPORTED,
            Some(serde_json::json!({
                "unsupported": "wmp.message.fetch",
                "reason": "the engine's message queue is not wired to this handler",
            })),
        )
        .into())
    }
}

impl wmp_core::mls::GroupDirectory for EngineMlsHandler {
    /// The group the session holds (wmp-core §3.8.0): its exactly-one
    /// record (§9.4); `""` when it holds none or several (the several
    /// case is the handler's own `-31004` to answer, never a guess).
    fn session_group(&self, session_id: &str) -> String {
        match self.session_groups(session_id) {
            Ok(groups) => match groups.as_slice() {
                [group] => group.clone(),
                _ => String::new(),
            },
            Err(_) => String::new(),
        }
    }

    /// Whether `participant` is a member of the group (wmp-core §3.8.0):
    /// the ratchet tree's own truth, read from the provider — a member is
    /// named by the identity its MLS credential carries (a basic
    /// credential's identity is the member's own string, the `identity`
    /// its provider was built with; an X.509 credential's is its DER
    /// certificate, and the participant-identifier mapping of an
    /// X.509-credentialed deployment is the deployment's to supply).
    fn group_member(&self, group_id: &str, participant: &str) -> bool {
        self.provider
            .group_members(group_id)
            .map(|members| members.iter().any(|member| member == participant))
            .unwrap_or(false)
    }
}

/// Uses the peer-resolved owned session for every externally reachable MLS
/// mutation. The envelope string is only a fallback for an explicitly trusted
/// in-process drive; it is never an authorization decision (wmp-core §8.7.1).
fn request_session_id(ctx: &RequestContext, envelope: &str) -> Result<String, HandlerError> {
    if ctx.session_access == SessionAccess::TrustedInProcess {
        return Ok(envelope.to_owned());
    }
    let session = ctx
        .session
        .as_ref()
        .ok_or_else(|| HandlerError::Rpc(RpcError::code(ERR_SESSION_NOT_FOUND)))?;
    if session.id != envelope {
        return Err(RpcError::code(ERR_SESSION_NOT_FOUND).into());
    }
    Ok(session.id.clone())
}

/// A poisoned lock answers `-32603` (wmp-core §3.8's internal error;
/// #296: the old reads took `into_inner` and ran on the state a panic
/// left — the deliberate recovery is the refusal).
fn poisoned() -> HandlerError {
    RpcError::new(
        ERR_INTERNAL_ERROR,
        Some(serde_json::json!({
            "reason": "the MLS records are poisoned by an earlier failure",
        })),
    )
    .into()
}
