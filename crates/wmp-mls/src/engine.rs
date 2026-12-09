//! The engine's [`MlsHandler`](wmp_core::mls::MlsHandler) bridge: the
//! `wmp.mls.*` handler methods mapped onto the [`OpenMlsProvider`]. The
//! engine registers [`wmp_core::mls::MlsProfile`] over this handler, as it
//! registers the MCP tool profile. The handler maps each WMP group id onto
//! the MLS GroupId that the provider mints.
//!
//! The join (spec §3.2): the Welcome arrives out of band, through the
//! invitation or the group's message passing. The client processes it
//! locally, then announces the join with `welcome_processed: true`. The add
//! (spec §3.3): a group member stages the add locally, then carries the
//! commit and the Welcome to the handler. The handler's provider processes
//! the commit.

use std::sync::{Mutex, MutexGuard};

use wmp_core::error::{RpcError, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_MLS_ERROR};
use wmp_core::handler::HandlerError;
use wmp_core::mls::MlsProvider as _;
use wmp_core::mls::{
    GroupAddParams, GroupAddResult, GroupCreateParams, GroupCreateResult, GroupJoinParams,
    GroupJoinResult, GroupRemoveParams, GroupRemoveResult, GroupUpdateParams, MlsHandler,
};

use crate::OpenMlsProvider;

/// One group the handler created.
struct Group {
    /// The session whose create made the group.
    session: String,
    /// The WMP group id the create named.
    group_id: String,
    /// The MLS GroupId the provider minted for it.
    provider_id: String,
    /// The group's latest epoch.
    epoch: i64,
}

/// The engine's MLS handler: one provider per engine instance (the
/// engine's own member identity), and the groups it created.
///
/// wmp-mls §3.1 makes a group for a session. The params of join, add,
/// remove and update name no group, so each acts on the newest group of
/// the session that its `wmp.session_id` names. A request in another
/// session never reaches the group. `wmp.message.fetch` answers the
/// trait's `-31005`: the engine queues no MLS messages by epoch.
pub struct EngineMlsHandler {
    provider: OpenMlsProvider,
    /// The created groups of every session, oldest first.
    groups: Mutex<Vec<Group>>,
}

impl EngineMlsHandler {
    /// A handler over the provider (the engine's own member).
    #[must_use]
    pub fn new(provider: OpenMlsProvider) -> Self {
        Self {
            provider,
            groups: Mutex::new(Vec::new()),
        }
    }

    /// The created groups. A holder of the lock that panicked leaves them
    /// in an unknown state, which answers `-32603`.
    fn groups(&self) -> Result<MutexGuard<'_, Vec<Group>>, HandlerError> {
        self.groups
            .lock()
            .map_err(|_| RpcError::code(ERR_INTERNAL_ERROR).into())
    }

    /// Processes `commit` in the newest group of `session`, and answers the
    /// group's new epoch. The provider refuses a commit that does not
    /// process.
    fn process_commit(&self, session: &str, commit: &str) -> Result<i64, HandlerError> {
        let mut groups = self.groups()?;
        let group = newest(&mut groups, session)?;
        group.epoch = self.provider.process_commit(&group.provider_id, commit)?;
        Ok(group.epoch)
    }
}

/// The newest group that `session` created.
fn newest<'g>(groups: &'g mut [Group], session: &str) -> Result<&'g mut Group, HandlerError> {
    groups
        .iter_mut()
        .rev()
        .find(|group| group.session == session)
        .ok_or_else(no_group)
}

/// The MLS error for a request in a session that created no group.
fn no_group() -> HandlerError {
    RpcError::new(
        ERR_MLS_ERROR,
        Some(serde_json::json!({ "reason": "no group to act on" })),
    )
    .into()
}

impl MlsHandler for EngineMlsHandler {
    /// `wmp.mls.group.create`: the provider mints the group, and the handler
    /// records it under the create's session and the WMP id it names. An
    /// empty id answers `-32602`. The MLS error answers a create that names
    /// no session, and an id that the session holds already.
    fn group_create(
        &self,
        _ctx: &wmp_core::context::RequestContext,
        params: &GroupCreateParams,
    ) -> Result<GroupCreateResult, HandlerError> {
        if !params.welcomes.is_empty() {
            // The create naming participants is the add flow's shape (their
            // packages ride the well-known publication, spec §2.3): the
            // engine-side create mints the group alone, members join by
            // the add.
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({
                    "reason": "the create mints the group alone; members join by the add flow",
                })),
            )
            .into());
        }
        if params.group_id.is_empty() {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                Some(serde_json::json!({ "reason": "group_id is required" })),
            )
            .into());
        }
        let session = &params.wmp.session_id;
        if session.is_empty() {
            return Err(RpcError::new(
                ERR_MLS_ERROR,
                Some(serde_json::json!({ "reason": "the create names no session" })),
            )
            .into());
        }
        let mut groups = self.groups()?;
        if groups
            .iter()
            .any(|group| group.session == *session && group.group_id == params.group_id)
        {
            return Err(RpcError::new(
                ERR_MLS_ERROR,
                Some(serde_json::json!({ "reason": "group already exists" })),
            )
            .into());
        }
        let (provider_id, _welcomes) = self.provider.create_group(params.cipher_suite, &[])?;
        groups.push(Group {
            session: session.clone(),
            group_id: params.group_id.clone(),
            provider_id,
            epoch: 0,
        });
        Ok(GroupCreateResult {
            wmp: params.wmp.clone(),
            group_id: params.group_id.clone(),
            epoch: 0,
        })
    }

    /// `wmp.mls.group.join`: the Welcome processed client-side. The join
    /// answers the newest group of its session and that group's epoch.
    fn group_join(
        &self,
        _ctx: &wmp_core::context::RequestContext,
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
        let mut groups = self.groups()?;
        let group = newest(&mut groups, &params.wmp.session_id)?;
        Ok(GroupJoinResult {
            wmp: params.wmp.clone(),
            group_id: group.group_id.clone(),
            epoch: group.epoch,
        })
    }

    /// `wmp.mls.group.add`: the session's newest group processes the
    /// caller's staged commit, and the add answers the new epoch. The
    /// Welcome reaches the joiner out of band (spec §3.2).
    fn group_add(
        &self,
        _ctx: &wmp_core::context::RequestContext,
        params: &GroupAddParams,
    ) -> Result<GroupAddResult, HandlerError> {
        Ok(GroupAddResult {
            wmp: params.wmp.clone(),
            epoch: self.process_commit(&params.wmp.session_id, &params.commit)?,
        })
    }

    /// `wmp.mls.group.remove`: the session's newest group processes the
    /// caller's staged commit, and the removal answers the new epoch.
    fn group_remove(
        &self,
        _ctx: &wmp_core::context::RequestContext,
        params: &GroupRemoveParams,
    ) -> Result<GroupRemoveResult, HandlerError> {
        Ok(GroupRemoveResult {
            wmp: params.wmp.clone(),
            epoch: self.process_commit(&params.wmp.session_id, &params.commit)?,
        })
    }

    /// `wmp.mls.group.update`: the session's newest group processes the
    /// caller's staged rotation.
    fn group_update(
        &self,
        _ctx: &wmp_core::context::RequestContext,
        params: &GroupUpdateParams,
    ) -> Result<(), HandlerError> {
        self.process_commit(&params.wmp.session_id, &params.commit)
            .map(|_epoch| ())
    }
}
