//! The session-end release paths (#282): the per-session state the
//! engine holds — the mailbox box (`wmp.message.deliver`'s target), the
//! outbound event log's session log (the SSE binding's replay window),
//! and the group registry's memberships — released when the session
//! ends.
//!
//! An unauthenticated `wmp.message.deliver` names any `to` string, and
//! each named id grows a mailbox box, an outbox log and (through the
//! group fan-out) registry entries that no session's end would otherwise
//! release: the review's finding (#282) is that the ownership gate stops
//! the unauthenticated path, and THIS is the release that must exist
//! beside it. Three composites, one per ended session:
//!
//! - **The expire hook** ([`SessionExpirer`]): the engine registers one
//!   [`Retention`] on the
//!   [`SessionService`](wmp_core::sessionservice::SessionService), so an
//!   expired session's state releases the moment
//!   the sweep (or a resume attempt, core §4.5) expires the record.
//! - **The close path**: `wmp.session.close` (core §4.3) releases
//!   through [`Retention::release_session`] once the deletion happened.
//! - **The retention sweep** ([`Retention::release_orphans`]): the
//!   periodic tick releases the state of every session the store no
//!   longer counts live — the state a store without expire hooks leaves
//!   behind, and the state a deliver minted for an id that never was a
//!   session.
//!
//! **#269's open question:** when may the engine drop an ACKNOWLEDGED
//! mailbox entry? wmp-core §5.3 defines the ack statuses and does not
//! say; under every option on the table the mailbox goes when its
//! session ends, which is the release wired here. The earlier,
//! per-entry drop is [`Retention::release_acknowledged`] — composed so
//! the sweep can call it once the retention semantics land (§5.3.1
//! names "server-default retention" as the decision; the engine's
//! current default keeps an acknowledged entry until the session ends).

use std::sync::{Arc, RwLock};

use rustc_hash::FxHashSet;
use wmp_core::session::{Session, SessionStore, StoreError};
use wmp_core::sessionservice::SessionExpirer;

use crate::groups::GroupRegistry;
use crate::mailbox::Mailbox;
use crate::outbox::Outbox;

/// What one release freed (#282): the per-session state an ended
/// session's release dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Release {
    /// Mailbox entries dropped.
    pub entries: usize,
    /// Outbox session logs dropped (0 or 1 per session).
    pub logs: usize,
    /// Group memberships dropped (the ended session's own memberships).
    pub memberships: usize,
    /// Group entries dropped entirely (a group the ended session owned).
    pub groups: usize,
}

impl Release {
    /// Whether the release freed nothing.
    pub fn is_empty(&self) -> bool {
        *self == Release::default()
    }
}

/// The engine's per-session retention (#282): the release paths for a
/// session's mailbox box, outbox log and group memberships, and the
/// [`SessionExpirer`] hook the session service runs for each expired
/// session.
///
/// One instance is shared by the engine handler (which reads the mailbox
/// and the registry through it) and the engine server (whose periodic
/// sweep runs [`Retention::release_orphans`]), so the release and the
/// reads address the same state.
pub struct Retention {
    /// The session store the orphan sweep reads the live set from.
    store: Arc<dyn SessionStore>,
    /// The outbound event log whose per-session logs release.
    outbox: Arc<Outbox>,
    /// The group registry whose memberships and group entries release.
    groups: Arc<GroupRegistry>,
    /// The message mailbox, swappable by the deployment
    /// ([`crate::handler::EngineHandler::with_mailbox`]); read through
    /// [`Retention::mailbox`] so a swap and the releases can never
    /// address different boxes.
    mailboxes: RwLock<Arc<Mailbox>>,
}

impl Retention {
    /// The retention over the engine's state: the store the sweep reads,
    /// the mailbox the releases empty, the outbox and the registry.
    pub fn new(
        store: Arc<dyn SessionStore>,
        mailbox: Arc<Mailbox>,
        outbox: Arc<Outbox>,
        groups: Arc<GroupRegistry>,
    ) -> Self {
        Self {
            store,
            outbox,
            groups,
            mailboxes: RwLock::new(mailbox),
        }
    }

    /// The mailbox the engine's message methods read — the one the
    /// releases empty.
    pub fn mailbox(&self) -> Arc<Mailbox> {
        self.mailboxes
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Swaps the mailbox ([`crate::handler::EngineHandler::with_mailbox`]):
    /// the swap is the one write the slot takes; every later release and
    /// read addresses the new box.
    pub fn set_mailbox(&self, mailbox: Arc<Mailbox>) {
        let mut slot = self.mailboxes.write().unwrap_or_else(|p| p.into_inner());
        *slot = mailbox;
    }

    /// The group registry the engine's fan-out reads.
    pub fn groups(&self) -> &Arc<GroupRegistry> {
        &self.groups
    }

    /// Releases every piece of per-session state `session` holds (#282):
    /// its mailbox box (acknowledged and not — under every #269 option
    /// the mailbox goes when its session ends), its outbox log, its group
    /// memberships, and the group entry when the session was itself a
    /// group. Idempotent: a second release frees nothing.
    pub fn release_session(&self, session: &str) -> Release {
        if session.is_empty() {
            return Release::default();
        }
        let entries = self.mailbox().release_session(session);
        let logs = usize::from(self.outbox.release_session(session));
        // A poison in either registry piece names the leftover in the
        // log (issue #237): the release is a notification-class path —
        // the rest of the session's state still goes, and the operator
        // clears the named leftover when the registry recovers.
        let memberships = match self.groups.leave(session) {
            Ok(left) => left,
            Err(crate::PoisonedLock) => {
                eprintln!(
                    "engine-server: the group registry is poisoned; session {session}'s \
                     memberships were not dropped — its group deliveries continue until \
                     the registry recovers"
                );
                0
            }
        };
        let groups = match self.groups.drop_group(session) {
            Ok(dropped) => dropped,
            Err(crate::PoisonedLock) => {
                eprintln!(
                    "engine-server: the group registry is poisoned; session {session}'s \
                     group entry was not dropped — its fan-out list continues until the \
                     registry recovers"
                );
                0
            }
        };
        Release {
            entries,
            logs,
            memberships,
            groups,
        }
    }

    /// Releases the state of every session the store no longer counts
    /// live (#282): the box and log a deliver minted for an id that
    /// never was a session, the state a store without expire hooks left
    /// behind, the registry entries of members whose sessions ended
    /// without a close. Answers how many session ids released.
    ///
    /// The live set is one `list` read, not a `get` per candidate — the
    /// readyz lesson (#229): `get`'s `Option` flattens "absent" and "the
    /// backend is dead" into the same `None`, and a store that cannot
    /// answer must read as "release nothing", not "every session ended".
    /// A `list` that errors aborts the pass ([`StoreError`]); the next
    /// tick retries.
    ///
    /// The candidates are collected BEFORE the live set is read, so a
    /// session created after the read cannot be harmed: its state does
    /// not exist in the candidate set yet, and an id that was a
    /// candidate (a box or log existed, no session held it) colliding
    /// with a freshly created session id would require guessing the
    /// unguessable (`ses-` plus 128 entropy bits, core §4.1's
    /// server-assigned identifiers).
    pub fn release_orphans(&self, now: i64) -> Result<usize, StoreError> {
        let mut candidates: FxHashSet<String> = FxHashSet::default();
        candidates.extend(self.mailbox().session_ids());
        candidates.extend(self.outbox.session_ids());
        // A poisoned registry read names its unreadable candidate set
        // (issue #237): the sweep proceeds with the mailbox and outbox
        // candidates — complete for their own state, and a release of a
        // shared id still tries the registry paths, which name their own
        // poisons. The group-held candidates wait for a recovered tick.
        match self.groups.session_ids() {
            Ok(ids) => candidates.extend(ids),
            Err(crate::PoisonedLock) => {
                eprintln!(
                    "engine-server: the group registry is poisoned; the sweep's group \
                     candidates were not read — group-held state outlives this pass"
                );
            }
        }
        // The empty key is the no-session log; it is never released.
        candidates.remove("");

        let live = self.store.list(now)?;
        let live: FxHashSet<&str> = live.iter().map(|s| s.id.as_str()).collect();
        let mut released = 0;
        for id in candidates {
            if !live.contains(id.as_str()) {
                self.release_session(&id);
                released += 1;
            }
        }
        Ok(released)
    }

    /// The acknowledged-entry release path (#269): drops the session's
    /// mailbox entries first acknowledged at or before `before`, answering
    /// how many. The engine's default calls it never — the spec's
    /// retention question (Q14) is open, and the current default keeps
    /// an acknowledged entry until its session ends (§5.3.1's
    /// "server-default retention"); it is composed here so the
    /// lifecycle sweep can call it once the retention semantics land.
    pub fn release_acknowledged(&self, session: &str, before: i64) -> usize {
        self.mailbox().release_acknowledged(session, before)
    }
}

/// The expire hook: the session service runs it for each expired session
/// it removes (the sweep, or a resume attempt — core §4.5), after the
/// record is gone, handing it the last copy of the session.
impl SessionExpirer for Retention {
    fn on_session_expire(&self, session: &Session) {
        self.release_session(&session.id);
    }
}
