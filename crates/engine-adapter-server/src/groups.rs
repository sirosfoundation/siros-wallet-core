//! The group registry (issue #77 — the `join` invitation's other half):
//! which sessions joined which group sessions.
//!
//! A `join` invitation names the group session ([`wmp_core::invitation::
//! INVITATION_PURPOSE_JOIN`]); the invitation's consume (`wmp.session.create`
//! with the `invitation_nonce`) registers the joining session as a member
//! here. In-group message passing (the mailbox's `deliver`) fans a delivery
//! naming a group out to every member's box; the SSE outbox pushes per
//! member, so the live stream and the replay both see it.
//!
//! [`GroupRegistry::leave`] drops every membership a session holds —
//! `wmp.session.close` calls it, so a member that leaves the group stops
//! receiving its deliveries. The retention release
//! ([`crate::retention::Retention`]) widens both ends (#282): a member
//! that ends releases its memberships, and a group whose own session
//! ends releases its whole entry.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// The group memberships: group session id → the member session ids that
/// joined it (the group's own session is NOT a member of itself — the
/// fan-out unions it in).
pub struct GroupRegistry {
    groups: Mutex<BTreeMap<String, BTreeSet<String>>>,
}

impl GroupRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self {
            groups: Mutex::new(BTreeMap::new()),
        }
    }

    /// Registers `member` as a member of `group`. Idempotent: a session
    /// that joins twice (two invitations, two consumes) holds one
    /// membership. A poisoned lock refuses ([`crate::PoisonedLock`],
    /// issue #237) — a membership that silently did not happen leaves
    /// the member without the group's deliveries.
    pub fn join(&self, group: &str, member: &str) -> Result<(), crate::PoisonedLock> {
        if group.is_empty() || member.is_empty() {
            return Ok(());
        }
        self.groups
            .lock()
            .map_err(|_| crate::PoisonedLock)?
            .entry(group.to_owned())
            .or_default()
            .insert(member.to_owned());
        Ok(())
    }

    /// Drops every membership `session` holds (its `wmp.session.close`):
    /// the leaving member's group deliveries stop here. Answers how many
    /// memberships went. A poisoned lock refuses ([`crate::PoisonedLock`],
    /// issue #237) — the caller names the leftover memberships.
    pub fn leave(&self, session: &str) -> Result<usize, crate::PoisonedLock> {
        if session.is_empty() {
            return Ok(0);
        }
        let mut groups = self.groups.lock().map_err(|_| crate::PoisonedLock)?;
        let mut left = 0;
        for members in groups.values_mut() {
            if members.remove(session) {
                left += 1;
            }
        }
        groups.retain(|_, members| !members.is_empty());
        Ok(left)
    }

    /// Drops the group entry entirely — the group session ended (#282):
    /// the fan-out list goes with it, while each member keeps its other
    /// memberships. Answers how many members the entry held. A poisoned
    /// lock refuses ([`crate::PoisonedLock`], issue #237).
    pub fn drop_group(&self, group: &str) -> Result<usize, crate::PoisonedLock> {
        if group.is_empty() {
            return Ok(0);
        }
        let mut groups = self.groups.lock().map_err(|_| crate::PoisonedLock)?;
        Ok(groups.remove(group).map_or(0, |members| members.len()))
    }

    /// The session ids the registry holds state under (the retention
    /// sweep's candidate set, #282): every group id and every member id.
    /// A poisoned lock refuses ([`crate::PoisonedLock`], issue #237).
    pub fn session_ids(&self) -> Result<Vec<String>, crate::PoisonedLock> {
        let groups = self.groups.lock().map_err(|_| crate::PoisonedLock)?;
        let mut ids: BTreeSet<String> = BTreeSet::new();
        for (group, members) in groups.iter() {
            ids.insert(group.clone());
            ids.extend(members.iter().cloned());
        }
        Ok(ids.into_iter().collect())
    }

    /// The members of `group` (empty when nobody joined): the mailbox's
    /// fan-out source. A poisoned lock refuses ([`crate::PoisonedLock`],
    /// issue #237) — an unreadable membership list never silently reads
    /// as "nobody joined".
    pub fn members(&self, group: &str) -> Result<Vec<String>, crate::PoisonedLock> {
        Ok(self
            .groups
            .lock()
            .map_err(|_| crate::PoisonedLock)?
            .get(group)
            .map(|members| members.iter().cloned().collect())
            .unwrap_or_default())
    }
}

impl Default for GroupRegistry {
    fn default() -> Self {
        Self::new()
    }
}
