//! The invitation gate: the responder-side lifecycle of an invited
//! `wmp.session.create` (wmp-invitation §4.2 Step 6, §5.2, §5.3, §5.4).
//!
//! The gate enforces the nonce lifecycle (the reserve/consume/release
//! settlement of §5.2, driven through
//! [`crate::invitation::start_invitation_create`]), the invitee's
//! credential (§5.4 — the nonce is never one), and the join-session
//! comparison (§5.3). Register its middleware on the serving peer:
//!
//! ```text
//! let gate = InvitationGate::new(InvitationGateConfig { .. });
//! let peer = PeerBuilder::new(handler)
//!     .session_store(sessions.clone())
//!     .middleware(gate.middleware())
//!     .build();
//! ```
//!
//! A `wmp.session.create` that carries no `invitation_nonce` passes
//! through untouched. The gate is the reference responder-side
//! lifecycle; the embedding application still owns the invitation's
//! business — issuing, signing, and for an MLS-active join the group
//! add and Welcome of §5.3, which the gate coordinates through
//! [`InvitationGateConfig::join_session`].

use std::sync::{Arc, Mutex};

use rustc_hash::FxHashMap;

use crate::context::RequestContext;
use crate::error::{RpcError, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_SESSION_NOT_FOUND};
use crate::handler::HandlerError;
use crate::invitation::{
    invitation_refusal, start_invitation_create, Invitation, InvitationStore, InvitationVerifier,
    NonceReservation, INVITATION_REASON_CREDENTIAL_INVALID, INVITATION_REASON_INVALID_NONCE,
};
use crate::methods::*;
use crate::profile::{ChainStep, DispatchResult, Middleware};
use crate::session::{Session, SessionStore};
use crate::sessionservice::{Clock, DEFAULT_SESSION_TTL_SECS, MAX_SESSION_TTL_SECS};
use crate::types::Metadata;
use crate::version::VERSION;

/// Completes the challenge-response authentication of an invited create
/// (wmp-invitation §5.4): the invitee signs the WMP Core §4.4.3 object —
/// challenge, session_id (the pending session), sender, timestamp — and
/// the verifier checks the signature against the sender's key material
/// (a did:key resolver, an x5c chain, whatever the deployment anchors).
/// The gate itself never resolves keys: no verifier configured means the
/// create is refused (fail closed, §5.4).
pub trait ChallengeVerifier: Send + Sync {
    /// Verifies `sender`'s challenge-response over the create's
    /// [`AuthObject`].
    fn verify_challenge(&self, sender: &str, auth: &AuthObject) -> Result<(), HandlerError>;
}

/// The MLS-active join hook of wmp-invitation §5.3 steps 2 and 4: the
/// gate has validated the nonce and the invitee and asks the hook to add
/// the participant to the session's group — `mls.group.add` — and to
/// return the Welcome the result carries. An empty Welcome skips the MLS
/// part; the participant-list change is still made.
///
/// An error refuses the join and settles by §5.2: an error that rests on
/// the responder (a store, a group not live) releases the nonce, any
/// other consumes it — the error's JSON-RPC code names the settlement
/// (see [`rests_on_responder`]).
pub type JoinSession = Arc<dyn Fn(&Session, &str) -> Result<String, HandlerError> + Send + Sync>;

/// Reports whether the authenticated principal is the identifier
/// `wmp.sender` names (§5.4: the invitee authenticates as its
/// `wmp.sender`).
pub type PrincipalMatches = Arc<dyn Fn(&crate::principal::Principal, &str) -> bool + Send + Sync>;

/// Generates the challenge string of a pending create (§2.4: at least
/// 128 bits of randomness).
pub type NewChallenge = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Names the pending session a challenge-response create answers with.
pub type NewSessionId = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Configures an [`InvitationGate`]. The clock, the entropy source and
/// the id mints are the core's ports (R-G2): the gate draws neither the
/// wall clock nor randomness itself.
pub struct InvitationGateConfig {
    /// Tracks the invitation nonces. Required.
    pub store: Arc<dyn InvitationStore>,
    /// Holds the sessions the gate creates for the challenge-response
    /// pending flow (§5.4), and the join session the invitation names
    /// (§5.3). Required for those flows; without one a create that needs
    /// either is refused, fail closed.
    pub sessions: Option<Arc<dyn SessionStore>>,
    /// The clock the gate reads, unix seconds.
    pub clock: Clock,
    /// When set, consulted by [`start_invitation_create`] on the stored
    /// invitation's signature (§2.3).
    pub verifier: Option<Arc<dyn InvitationVerifier>>,
    /// Completes the challenge-response of §5.4. Without one, a create
    /// whose credential rides a challenge (a `did:key` or `did:jwk`
    /// invitee, or an `x5c` or `signed_challenge` auth) is refused with
    /// `-31002` and its nonce spent: the gate never runs a create
    /// anonymously.
    pub challenge_verify: Option<Arc<dyn ChallengeVerifier>>,
    /// The MLS-active join hook of §5.3. Optional.
    pub join_session: Option<JoinSession>,
    /// Reports whether the authenticated principal is the identifier
    /// `wmp.sender` names. Default: the principal's subject equals the
    /// sender. An embedder whose transport authenticates by another
    /// subject shape supplies its own comparison.
    pub principal_matches: Option<PrincipalMatches>,
    /// Bounds a pending challenge's life (WMP Core §4.4.7), in seconds.
    /// Default: 300.
    pub challenge_ttl_secs: i64,
    /// Generates the challenge string of a pending create. Default: 128
    /// entropy bits, base64url (§2.4).
    pub new_challenge: Option<NewChallenge>,
    /// Names the pending session a challenge-response create answers
    /// with. Default: `ses-` plus the hex of 16 entropy bytes (the
    /// session-id shape of the metadata schema).
    pub new_session_id: Option<NewSessionId>,
    /// The entropy source the default challenge and session-id mints
    /// draw from. Without it — and without both mints replaced — a
    /// challenge-response create is refused: the core draws no
    /// randomness itself.
    pub entropy: Option<crate::sessionservice::EntropyFn>,
}

impl InvitationGateConfig {
    /// The fail-closed defaults: no sessions, no verifiers, a zero
    /// clock, the 300-second challenge TTL of core §4.4.7.
    pub fn new(store: Arc<dyn InvitationStore>) -> Self {
        Self {
            store,
            sessions: None,
            clock: Arc::new(|| 0),
            verifier: None,
            challenge_verify: None,
            join_session: None,
            principal_matches: None,
            challenge_ttl_secs: 300,
            new_challenge: None,
            new_session_id: None,
            entropy: None,
        }
    }
}

/// One challenge-response create in flight (§5.4): the pending session it
/// answered with, the reservation it holds, the sender and challenge the
/// invitee signs, the create params, and when the challenge expires. The
/// authenticate that completes it carries what a create result carries
/// (§5.4): for a join, the existing session's `session_id` (§5.3);
/// otherwise the pending session, activated and bound to the invitee.
struct PendingCreate {
    reservation: Option<NonceReservation>,
    sender: String,
    challenge: String,
    session_id: String,
    expires_at: i64,
    invitation: Invitation,
    params: SessionCreateParams,
}

/// The invitation gate. Build one with [`InvitationGate::new`] and
/// register [`InvitationGate::middleware`] on the serving peer.
pub struct InvitationGate {
    cfg: InvitationGateConfig,
    pending: Mutex<FxHashMap<String, PendingCreate>>,
}

impl InvitationGate {
    /// Builds the gate from `cfg`, over the fail-closed defaults of
    /// [`InvitationGateConfig::new`] where `cfg` leaves them unset.
    pub fn new(cfg: InvitationGateConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            pending: Mutex::new(FxHashMap::default()),
        })
    }

    /// The peer middleware that runs the gate.
    pub fn middleware(self: &Arc<Self>) -> Middleware {
        let gate = Arc::clone(self);
        Arc::new(move |ctx, method, params, next| gate.step(ctx, method, params, next))
    }

    fn step(
        &self,
        ctx: &RequestContext,
        method: &str,
        params: &serde_json::Value,
        next: &ChainStep,
    ) -> DispatchResult {
        match method {
            METHOD_SESSION_CREATE => {
                let Ok(ps) = serde_json::from_value::<SessionCreateParams>(params.clone()) else {
                    // Not decodable here: the dispatch's own `-32602` is
                    // the answer, and no nonce is named.
                    return next(ctx, method, params);
                };
                if ps.invitation_nonce.is_empty() {
                    return next(ctx, method, params);
                }
                self.create(ctx, ps, params, next)
            }
            METHOD_SESSION_AUTHENTICATE => {
                let Ok(ps) = serde_json::from_value::<SessionAuthenticateParams>(params.clone())
                else {
                    return next(ctx, method, params);
                };
                // The pending record is taken, not peeked: one
                // authenticate settles one pending create (§5.4), and a
                // second finds none and falls to the handler.
                match self.take_pending(&ps.wmp.session_id) {
                    Some(pending) => self.complete_pending(ps, pending),
                    None => next(ctx, method, params),
                }
            }
            _ => {
                // A pending session accepts only `wmp.session.authenticate`
                // (wmp-invitation §5.4, core §8.2.1).
                let session_id = params
                    .get("wmp")
                    .and_then(|wmp| wmp.get("session_id"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                if session_id.is_empty() || !self.has_pending(session_id) {
                    return next(ctx, method, params);
                }
                Err(RpcError::new(
                    crate::error::ERR_NOT_AUTHORIZED,
                    Some(serde_json::json!({ "reason": "session_pending" })),
                )
                .into())
            }
        }
    }

    /// Whether a pending create holds the session id.
    fn has_pending(&self, session_id: &str) -> bool {
        let Ok(pending) = self.pending.lock() else {
            return false;
        };
        pending.contains_key(session_id)
    }

    /// Takes the pending record of `session_id` — the one settle that
    /// owns its reservation.
    fn take_pending(&self, session_id: &str) -> Option<PendingCreate> {
        let Ok(mut pending) = self.pending.lock() else {
            return None;
        };
        pending.remove(session_id)
    }

    /// Runs the invited create of wmp-invitation §4.2 Step 6.
    fn create(
        &self,
        ctx: &RequestContext,
        ps: SessionCreateParams,
        raw: &serde_json::Value,
        next: &ChainStep,
    ) -> DispatchResult {
        // A `wmp.session.create` carries no session id of its own
        // (wmp-transport §4.3.1); a join names its session by
        // `join_session_id` only (§5.3). One smuggled in the `wmp`
        // object is invalid params, and the nonce is spent (§5.2 rule 2).
        if !ps.wmp.session_id.is_empty() {
            let (_, mut reservation) = self.start(&ps)?;
            return Err(settle_and_refuse(
                &mut reservation,
                RpcError::new(
                    ERR_INVALID_PARAMS,
                    Some(serde_json::json!({
                        "reason": "a session.create carries no session_id of its own (wmp-transport 4.3.1)",
                    })),
                ),
            ));
        }

        let (invitation, mut reservation) = self.start(&ps)?;

        // The join comparison (§5.3) runs while the nonce is reserved,
        // for both credential kinds: the responder uses the session
        // stored with the invitation, and a create that names another one
        // is refused with the nonce's own reason, spent.
        if !invitation.session_id.is_empty()
            && !ps.join_session_id.is_empty()
            && ps.join_session_id != invitation.session_id
        {
            return Err(refuse_invitee(
                &mut reservation,
                INVITATION_REASON_INVALID_NONCE,
            ));
        }

        // The invitee's credential (§5.4): the nonce is never one.
        if self.credential(ctx, &ps, &mut reservation)? == Credential::Pending {
            // Answered with the pending session; the reservation is held
            // until the authenticate settles it (§5.4).
            let result = self.answer_pending(ps, invitation, reservation)?;
            return Ok(Some(serde_json::to_value(result).map_err(internal)?));
        }

        // The join create (§5.3): the session the invitation names, the
        // participant added to it, and — through the join hook — the MLS
        // group add and Welcome. No session store configured: the join
        // session cannot be checked, and the create does not run on the
        // guess — the refusal rests on the responder's configuration, so
        // the nonce is released (§5.2 rule 3).
        if !invitation.session_id.is_empty() {
            let mut reservation = reservation;
            let result = self.apply_join(&ps, &invitation, Some(&mut reservation))?;
            return Ok(Some(serde_json::to_value(result).map_err(internal)?));
        }

        // An ordinary invited create: the nonce is spent when it
        // settles, by the rules of §5.2.
        let result = next(ctx, METHOD_SESSION_CREATE, raw);
        self.settle_create(reservation, result)
    }

    /// Validates the nonce and reserves it (§4.2 Step 6 items 1 to 3).
    fn start(
        &self,
        ps: &SessionCreateParams,
    ) -> Result<(Invitation, NonceReservation), HandlerError> {
        let now = (self.cfg.clock)();
        start_invitation_create(
            self.cfg.store.clone(),
            now,
            &ps.invitation_nonce,
            self.cfg.verifier.as_deref(),
        )
    }

    /// Enforces wmp-invitation §5.4: the invitee authenticates as its
    /// `wmp.sender`, by the mechanism of its identifier scheme (core
    /// §4.4.6) — the nonce is never one. Reports whether the create
    /// proceeds inline or rides the pending session.
    fn credential(
        &self,
        ctx: &RequestContext,
        ps: &SessionCreateParams,
        reservation: &mut NonceReservation,
    ) -> Result<Credential, HandlerError> {
        let sender = ps.wmp.sender.as_str();
        let auth_type = ps
            .auth
            .as_ref()
            .map_or_else(String::new, |auth| auth.r#type.clone());
        let principal = ctx.principal.as_ref().filter(|p| p.is_authenticated());
        let matches = |sender: &str| {
            principal.is_some_and(|p| match &self.cfg.principal_matches {
                Some(matches) => matches(p, sender),
                None => p.subject == sender,
            })
        };

        match auth_type.as_str() {
            AUTH_TYPE_BEARER | AUTH_TYPE_DPOP | AUTH_TYPE_MTLS => {
                // The whole credential is in the create (§5.4): an
                // authenticated principal that is the sender, or the
                // create is refused and never run anonymously.
                if !matches(sender) {
                    return Err(refuse_invitee(
                        reservation,
                        INVITATION_REASON_CREDENTIAL_INVALID,
                    ));
                }
                Ok(Credential::Inline)
            }
            AUTH_TYPE_X5C | AUTH_TYPE_SIGNED_CHALLENGE => {
                // x5c's signed challenge binds the server-assigned
                // session id, so it goes through a pending session
                // completed by `wmp.session.authenticate` (§5.4), like
                // any challenge-response. No verifier configured means
                // the responder cannot authenticate this sender's
                // scheme: refused, nonce spent, never anonymous.
                if self.cfg.challenge_verify.is_none() || self.cfg.sessions.is_none() {
                    return Err(refuse_invitee(
                        reservation,
                        INVITATION_REASON_CREDENTIAL_INVALID,
                    ));
                }
                Ok(Credential::Pending)
            }
            "" => {
                // No auth object: the transport's own authentication
                // decides. An authenticated principal that is the
                // sender is the mtls case of an x509 invitee (the auth
                // object would only name the type); a `did:key` or
                // `did:jwk` invitee rides challenge-response (§5.4); a
                // create that arrives with no credential at all is
                // refused, the nonce spent, never anonymous.
                if matches(sender) {
                    return Ok(Credential::Inline);
                }
                if !rides_challenge(sender) {
                    return Err(refuse_invitee(
                        reservation,
                        INVITATION_REASON_CREDENTIAL_INVALID,
                    ));
                }
                if self.cfg.challenge_verify.is_none() || self.cfg.sessions.is_none() {
                    return Err(refuse_invitee(
                        reservation,
                        INVITATION_REASON_CREDENTIAL_INVALID,
                    ));
                }
                Ok(Credential::Pending)
            }
            // A type the responder cannot authenticate (§5.4: it MUST
            // refuse).
            _ => Err(refuse_invitee(
                reservation,
                INVITATION_REASON_CREDENTIAL_INVALID,
            )),
        }
    }

    /// Builds the pending session and challenge of a challenge-response
    /// create (§5.4, core §4.4.3). The nonce is only reserved while the
    /// answer is out; it settles when `wmp.session.authenticate`
    /// completes, fails, or the challenge expires (core §4.4.7).
    fn answer_pending(
        &self,
        ps: SessionCreateParams,
        invitation: Invitation,
        mut reservation: NonceReservation,
    ) -> Result<SessionCreateResult, HandlerError> {
        let now = (self.cfg.clock)();
        let (challenge, session_id) = match self.mint_pending_material(now) {
            Ok(minted) => minted,
            Err(reason) => return Err(refuse_invitee(&mut reservation, reason)),
        };
        let Some(sessions) = &self.cfg.sessions else {
            // The config's shape was checked before the pending path; a
            // store gone now fails closed (§5.4).
            return Err(refuse_invitee(
                &mut reservation,
                INVITATION_REASON_CREDENTIAL_INVALID,
            ));
        };
        // The pending session (§5.4): tls mode, the challenge TTL's own
        // life, no capabilities — it activates only when the invitee
        // proves the challenge.
        let session = Session {
            id: session_id.clone(),
            security: serde_json::from_value(serde_json::json!({"mode": "tls"}))
                .map_err(|_| HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))?,
            created_at: now,
            expires_at: Some(now + self.cfg.challenge_ttl_secs),
            ..Session::default()
        };
        if sessions.create(session).is_err() {
            // The responder's store is unavailable (§5.2 rule 3):
            // release.
            reservation.release();
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        }
        // The reservation moves into the pending record: it settles when
        // the authenticate completes, fails, or the challenge expires
        // (§5.4).
        let record = PendingCreate {
            reservation: Some(reservation),
            sender: ps.wmp.sender.clone(),
            challenge,
            session_id: session_id.clone(),
            expires_at: now + self.cfg.challenge_ttl_secs,
            invitation,
            params: ps,
        };
        let answer = SessionCreateResult {
            wmp: Metadata {
                version: VERSION.to_string(),
                session_id,
                ..Metadata::default()
            },
            challenge: record.challenge.clone(),
            ..SessionCreateResult::default()
        };
        let Ok(mut pending) = self.pending.lock() else {
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        };
        pending.insert(record.session_id.clone(), record);
        Ok(answer)
    }

    /// The challenge and the pending session id of a pending answer,
    /// from the configured mints or the entropy source (§2.4). No source
    /// at all fails closed (§5.4).
    fn mint_pending_material(&self, _now: i64) -> Result<(String, String), &'static str> {
        let challenge = match &self.cfg.new_challenge {
            Some(mint) => mint().ok_or(INVITATION_REASON_CREDENTIAL_INVALID)?,
            None => {
                let Some(entropy) = &self.cfg.entropy else {
                    return Err(INVITATION_REASON_CREDENTIAL_INVALID);
                };
                let mut bytes = [0u8; 16]; // 128 bits, §2.4
                entropy(&mut bytes)
                    .then(|| crate::token::base64url_unpadded(&bytes))
                    .ok_or(INVITATION_REASON_CREDENTIAL_INVALID)?
            }
        };
        let session_id = match &self.cfg.new_session_id {
            Some(mint) => mint().ok_or(INVITATION_REASON_CREDENTIAL_INVALID)?,
            None => {
                let Some(entropy) = &self.cfg.entropy else {
                    return Err(INVITATION_REASON_CREDENTIAL_INVALID);
                };
                let mut bytes = [0u8; 16];
                entropy(&mut bytes)
                    .then(|| format!("ses-{}", crate::sessionservice::hex_lower(&bytes)))
                    .ok_or(INVITATION_REASON_CREDENTIAL_INVALID)?
            }
        };
        Ok((challenge, session_id))
    }

    /// Settles the challenge-response create at `wmp.session.authenticate`
    /// (§5.4): the reservation was held until this succeeds, fails, or the
    /// challenge expired (core §4.4.7). The activation result is the
    /// authenticate's own result (not a second create result): for a join
    /// it names the existing session (§5.3); otherwise the pending
    /// session, activated and bound to the invitee.
    fn complete_pending(
        &self,
        ps: SessionAuthenticateParams,
        mut pending: PendingCreate,
    ) -> DispatchResult {
        let now = (self.cfg.clock)();
        let Some(mut reservation) = pending.reservation.take() else {
            // The record carried no reservation (a hand-built one): the
            // create never held the nonce, and nothing activates.
            self.end_pending(&pending);
            return Err(invitation_refusal(INVITATION_REASON_CREDENTIAL_INVALID));
        };
        let verified =
            now <= pending.expires_at
                && ps.auth.challenge == pending.challenge
                && self.cfg.challenge_verify.as_ref().is_some_and(|verify| {
                    verify.verify_challenge(&pending.sender, &ps.auth).is_ok()
                });
        if !verified {
            self.end_pending(&pending);
            // An expired or unproven challenge settles by rule 2: the
            // nonce is consumed, and the create never ran anonymously.
            return Err(refuse_invitee(
                &mut reservation,
                INVITATION_REASON_CREDENTIAL_INVALID,
            ));
        }
        // The create settled: record the consume durably BEFORE the
        // result that activates the session (§5.2, store failure) —
        // everything the create does is provisional until the consume
        // is recorded.
        if reservation.consume().is_err() {
            // The consume may have been recorded: never valid again, and
            // the provisional session has not activated (§5.2).
            self.end_pending(&pending);
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        }
        if !pending.invitation.session_id.is_empty() {
            // A join completed by authenticate: the pending session ends,
            // the effects are the join's (§5.3), the session is the
            // invitation's — the nonce is already spent, so a failure
            // here answers `-32603` without a second settlement.
            self.drop_pending(&pending);
            if let Some(sessions) = &self.cfg.sessions {
                let _ = sessions.delete(&pending.session_id);
            }
            let result = self.apply_join(&pending.params, &pending.invitation, None)?;
            return Ok(Some(
                serde_json::to_value(SessionAuthenticateResult {
                    wmp: Metadata {
                        version: VERSION.to_string(),
                        session_id: result.wmp.session_id,
                        ..Metadata::default()
                    },
                    authenticated: true,
                    identity: pending.sender,
                })
                .map_err(internal)?,
            ));
        }
        // The pending session becomes the session: bound to the invitee
        // that authenticated as its `wmp.sender` (§5.4, core §8.7.1),
        // its participants and life as the create asked.
        let Some(sessions) = &self.cfg.sessions else {
            self.drop_pending(&pending);
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        };
        let mut session = match sessions.get(&pending.session_id) {
            Ok(Some(session)) => session,
            _ => {
                self.drop_pending(&pending);
                return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
            }
        };
        session.owner = crate::principal::Principal::new(&pending.sender, "").key();
        if !pending.params.participants.is_empty() {
            session.participants = pending.params.participants.clone();
        }
        // The create's own TTL when it named one, else the default;
        // never past the maximum (the service's own create bound).
        let ttl = pending
            .params
            .ttl
            .filter(|ttl| *ttl > 0)
            .unwrap_or(DEFAULT_SESSION_TTL_SECS);
        session.expires_at = Some(now + ttl.min(MAX_SESSION_TTL_SECS));
        if sessions.update(session).is_err() {
            self.drop_pending(&pending);
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        }
        self.drop_pending(&pending);
        Ok(Some(
            serde_json::to_value(SessionAuthenticateResult {
                wmp: Metadata {
                    version: VERSION.to_string(),
                    session_id: pending.session_id,
                    ..Metadata::default()
                },
                authenticated: true,
                identity: pending.sender,
            })
            .map_err(internal)?,
        ))
    }

    /// Ends a pending create that did not activate: the pending record
    /// and the pending session both go (the invitee's binding never
    /// moved, and the create failed or expired).
    fn end_pending(&self, pending: &PendingCreate) {
        self.drop_pending(pending);
        if let Some(sessions) = &self.cfg.sessions {
            let _ = sessions.delete(&pending.session_id);
        }
    }

    /// Drops the pending record alone.
    fn drop_pending(&self, pending: &PendingCreate) {
        if let Ok(mut records) = self.pending.lock() {
            records.remove(&pending.session_id);
        }
    }

    /// Performs the join's effects (§5.3): the session the invitation
    /// names, the participant added to its list, and the join hook's
    /// group add. `reservation` is the create's settle, absent when the
    /// nonce is already spent (a join completed by the authenticate); a
    /// refusal that rests on the responder releases it, every other
    /// outcome consumes it.
    fn apply_join(
        &self,
        ps: &SessionCreateParams,
        invitation: &Invitation,
        reservation: Option<&mut NonceReservation>,
    ) -> Result<SessionCreateResult, HandlerError> {
        let Some(sessions) = &self.cfg.sessions else {
            if let Some(reservation) = reservation {
                reservation.release();
            }
            return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
        };
        let mut session = match sessions.get(&invitation.session_id) {
            // The responder's store cannot answer: rule 3 releases, and
            // the store's own failure code is the answer (#228).
            Ok(Some(session)) => session,
            Ok(None) => {
                // The join session is not live (§5.2 rule 3): release.
                if let Some(reservation) = reservation {
                    reservation.release();
                }
                return Err(HandlerError::Rpc(RpcError::code(ERR_SESSION_NOT_FOUND)));
            }
            Err(_) => {
                if let Some(reservation) = reservation {
                    reservation.release();
                }
                return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
            }
        };
        let welcome = match &self.cfg.join_session {
            Some(join) => match join(&session, &ps.wmp.sender) {
                Ok(welcome) => welcome,
                Err(err) => {
                    // The group add refused: by who it rests on (§5.2).
                    settle_by_code(reservation, err.to_rpc().code);
                    return Err(err);
                }
            },
            None => String::new(),
        };
        // The participant-list change is provisional until the consume
        // is recorded (§5.2, store failure): record first, publish
        // second.
        if let Some(reservation) = reservation {
            if reservation.consume().is_err() {
                // The consume may have been recorded: never valid again;
                // undo what was not published (a join hook's group add
                // is the hook's to undo, or to recover forward by a
                // compensating remove, wmp-mls §3.4).
                return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
            }
        }
        if !session.participants.iter().any(|p| p == &ps.wmp.sender) {
            session.participants.push(ps.wmp.sender.clone());
            if sessions.update(session).is_err() {
                // Published effects cannot be half-made: the nonce is
                // spent and the responder answers its store failure.
                return Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)));
            }
        }
        let mut result = SessionCreateResult {
            wmp: Metadata {
                version: VERSION.to_string(),
                session_id: invitation.session_id.clone(),
                ..Metadata::default()
            },
            ..SessionCreateResult::default()
        };
        if !welcome.is_empty() {
            result.security.mode = "mls".to_owned();
            result.security.mls_group_info = welcome;
        }
        Ok(result)
    }

    /// Settles the ordinary invited create's reservation by its outcome
    /// (§5.2): a success consumes; a refusal that rests on the responder
    /// releases; every other refusal consumes. A consume the store could
    /// not confirm turns the answer into `-32603`, and the session the
    /// create made is undone first — when the gate knows the store it
    /// lives in (§5.2, store failure: everything the create did is
    /// provisional, and none of it has happened).
    fn settle_create(
        &self,
        mut reservation: NonceReservation,
        result: DispatchResult,
    ) -> DispatchResult {
        let consumed = match &result {
            Ok(_) => reservation.consume().is_ok(),
            Err(err) => {
                if rests_on_responder(err.to_rpc().code) {
                    reservation.release();
                    true
                } else {
                    reservation.consume().is_ok()
                }
            }
        };
        if consumed {
            return result;
        }
        if let Ok(Some(value)) = &result {
            if let Ok(created) = serde_json::from_value::<SessionCreateResult>(value.clone()) {
                if let Some(sessions) = &self.cfg.sessions {
                    if !created.wmp.session_id.is_empty() {
                        let _ = sessions.delete(&created.wmp.session_id);
                    }
                }
            }
        }
        Err(HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR)))
    }

    /// Settles the pending creates whose challenge expired while no
    /// authenticate arrived (§5.4, core §4.4.7): their nonces are
    /// consumed (rule 2) and their pending sessions end. The embedder
    /// calls it periodically, from the same ticker that sweeps its
    /// sessions and its invitation store.
    pub fn sweep(&self) {
        let now = (self.cfg.clock)();
        let expired: Vec<PendingCreate> = {
            let Ok(mut pending) = self.pending.lock() else {
                return;
            };
            let expired: Vec<String> = pending
                .iter()
                .filter(|(_, record)| now > record.expires_at)
                .map(|(id, _)| id.clone())
                .collect();
            expired
                .into_iter()
                .filter_map(|id| pending.remove(&id))
                .collect()
        };
        for record in expired {
            if let Some(mut reservation) = record.reservation {
                let _ = reservation.consume();
            }
            if let Some(sessions) = &self.cfg.sessions {
                let _ = sessions.delete(&record.session_id);
            }
        }
    }
}

/// Which way §5.4's credential check settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Credential {
    /// The whole credential arrived with the create: it proceeds.
    Inline,
    /// The credential rides a challenge: the create answers with the
    /// pending session.
    Pending,
}

/// Reports whether the sender scheme authenticates by challenge-response
/// (wmp-invitation §5.4: did:key, did:jwk).
fn rides_challenge(sender: &str) -> bool {
    sender.starts_with("did:key:") || sender.starts_with("did:jwk:")
}

/// Spends the nonce (§5.2 rule 2) and builds the refusal. A consume the
/// store could not confirm answers `-32603`: the nonce must never become
/// valid again (§5.2, store failure).
fn refuse_invitee(reservation: &mut NonceReservation, reason: &str) -> HandlerError {
    if reservation.consume().is_err() {
        return HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR));
    }
    invitation_refusal(reason)
}

/// Settles a reservation by a refusal code (§5.2): rule 3 for the codes
/// that rest on the responder, rule 2 for the rest.
fn settle_by_code(reservation: Option<&mut NonceReservation>, code: i32) {
    if let Some(reservation) = reservation {
        if rests_on_responder(code) {
            reservation.release();
        } else {
            let _ = reservation.consume();
        }
    }
}

/// Spends the nonce (rule 2) and wraps a `-32602`-shaped refusal whose
/// own code never rests on the responder — the smuggled session id of
/// §5.3.
fn settle_and_refuse(reservation: &mut NonceReservation, error: RpcError) -> HandlerError {
    if reservation.consume().is_err() {
        return HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR));
    }
    HandlerError::Rpc(error)
}

/// Reports whether an error code names a refusal that rests on the
/// responder and does not depend on the invitee (wmp-invitation §5.2
/// rule 3): the join session or group is not live (`-31000`, `-31001`),
/// the store or a dependency is unavailable (`-32603`), or the request
/// is rate limited (`-31007`). Everything else — invalid params
/// (`-32602`), a failed credential or negotiation, a refused join
/// match — rests on the request (rule 2), and the unknown default
/// consumes: a refusal that left the nonce usable would let a holder of
/// the nonce probe the responder without limit.
pub fn rests_on_responder(code: i32) -> bool {
    matches!(
        code,
        crate::error::ERR_SESSION_NOT_FOUND
            | crate::error::ERR_SESSION_EXPIRED
            | crate::error::ERR_INTERNAL_ERROR
            | crate::error::ERR_RATE_LIMITED
    )
}

/// The internal-error wrapper of a serialization failure.
fn internal(_: serde_json::Error) -> HandlerError {
    HandlerError::Rpc(RpcError::code(ERR_INTERNAL_ERROR))
}
