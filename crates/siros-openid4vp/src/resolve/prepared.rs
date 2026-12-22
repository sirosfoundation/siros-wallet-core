//! Phase 2's steps: the selection prepared with the resources its profiles want, then the
//! response built over the build's host once the caller has fetched them.

use std::ops::Range;

use siros_i18n::Context;
use siros_syntax::AllOf;

use super::route::Route;
use super::selection::{check, derived};
use super::{
    AuthorizationResponse, Built, Finding, Outcome, ParameterBreach, RecordIndex, Rejection,
    ResponseMember, UndeclaredMember, VpToken,
};
use crate::authenticate::{Authenticated, Verifier};
use crate::detail;
use crate::effects::{Fetch, Filled, Resource, Resources, Slots};
use crate::host::{
    AnsweredOption, AnsweredQuery, Authentication, AuthenticationNeed, Awaiting, Categories,
    CoreHost, FormatAsk, Host, Platform, PresentError, Presented, SignAsk, SignFailed, Signature,
    Unsigned, Usable,
};
use crate::ids::CredentialId;
use crate::matching::{Accepted, EntryView, Match, ReturnedRecord, TransactionBinding, Views};
use crate::plugins::registry::{DynProfile, Placed};
use crate::plugins::{
    Answered, Attested, BoundEntries, Fault, FetchedRecord, Member, Members, OptionIndex,
    ProfileHandle, Registry,
};
use crate::plugins::{caused, fault};
use crate::refusal::Refused;
use crate::request::{ClientMetadata, QueryIndex, Request};
use crate::routing::{AnsweredContext, Carries, EntryNaming, ModeName, QueryContext, Routing};
use crate::rows::Env;
use crate::session::{Audience, Session};
use crate::wallet::{Credential, Wallet};
use crate::wallet_metadata::Placement;

/// A selection read from an authenticated request, its records derived and checked, each
/// record's query read for phase 2, and one slot per distinct resource each record's profile
/// revalidates with. Only [`Prepared::prepare`] makes one; [`Prepared::respond`] consumes it.
#[must_use]
pub struct Prepared<'p, H: CoreHost> {
    authenticated: &'p Authenticated<'p>,
    registry: &'p Registry<H>,
    env: &'p Env,
    request: Request<'p>,
    records: Vec<Picked<'p, H>>,
    resources: Slots<Resource>,
    need: AuthenticationNeed,
}

/// A derived record: its query, its option, the wallet's credential, and the transaction it
/// authorizes.
struct Picked<'p, H> {
    query: QueryIndex,
    option: OptionIndex,
    credential: &'p Credential<'p>,
    transacted: Option<Transacted<'p, H>>,
}

/// A record phase 2 answers: its query as its format read it for phase 2 under the accepted
/// mode, its option, the wallet's credential, and the transaction it authorizes.
struct Chosen<'r, 'p, H: CoreHost> {
    answered: Box<dyn AnsweredQuery<H> + 'r>,
    picked: &'r Picked<'p, H>,
}

/// A record's transaction: its profile with the profile's handle, the entries and display facts
/// the profile bound, how the presentation's format places the profile's members, and the slots
/// of the resources the profile wanted.
struct Transacted<'p, H> {
    handle: ProfileHandle,
    profile: &'p dyn DynProfile<H>,
    entries: BoundEntries,
    attested: Attested,
    placement: Option<Placement>,
    slots: Range<usize>,
}

impl<H> Transacted<'_, H> {
    /// The record as its profile reads it.
    fn answered<'a>(
        &'a self,
        request: &'a Request<'a>,
        credential: &'a Credential<'a>,
        mode: ModeName,
    ) -> Answered<'a> {
        Answered::of(
            request,
            credential,
            &self.entries,
            &self.attested,
            self.placement,
            mode,
        )
    }
}

/// A record its credential can still present, with the option its format answers it with.
struct Presenting<'a, 'r, 'p, H: CoreHost> {
    record: &'a Chosen<'r, 'p, H>,
    option: Box<dyn AnsweredOption<H> + 'a>,
}

impl<'p, H: CoreHost> Prepared<'p, H> {
    /// Phase 2's first step, from the ids the End-User chose, none when the request's every
    /// credential set is optional (§6.4.2): the request read from the authenticated envelope
    /// with its routing and the Verifier's metadata (`Request::authenticated`), its rules run
    /// again; every record derived with the matcher's code and checked as a selection; each
    /// record's query read through its format's [`FormatHost::answer`] under the accepted
    /// response mode; each record's profile names the resources it revalidates with over the
    /// host's modules, one slot each, in record order. `registry` is the one the envelope was
    /// read with; `context` the wallet's wording, which resolves the texts each record commits
    /// to.
    ///
    /// # Errors
    ///
    /// The request refused, the ids no selection it allows, a record the wallet does not derive
    /// (Fallback), or a plug-in's fault.
    ///
    /// [`FormatHost::answer`]: crate::host::FormatHost::answer
    pub fn prepare(
        authenticated: &'p Authenticated<'p>,
        ids: &[&str],
        wallet: &'p Wallet<'p>,
        registry: &'p Registry<H>,
        env: &'p Env,
        context: &Context,
        host: &H,
    ) -> Result<Self, Outcome> {
        let request = Request::authenticated(authenticated)?;
        let mut questions = Vec::new();
        let (records, mode) = {
            let accepted = Accepted::new(&request, registry)?;
            let returned = ids
                .iter()
                .map(|id| ReturnedRecord::parse(id))
                .collect::<Result<Vec<_>, _>>()
                .map_err(Rejection::from)?;
            let matched = Match::run(&accepted, wallet, env, context)?;
            let views = Views::of(&matched, env, context)?;
            let views = derived(&views, &returned)?;
            check(&accepted, &views)?;
            let read = Read::of(
                &request,
                authenticated.verifier(),
                registry,
                accepted.mode().name(),
            )?;
            let mut records = Vec::new();
            for view in views {
                let picked = picked(
                    &accepted,
                    registry,
                    &matched,
                    wallet,
                    view,
                    &mut questions,
                    host,
                )?;
                drop(read.chosen(&picked)?);
                records.push(picked);
            }
            (records, accepted.mode().name())
        };
        let need = need(&request, &records, mode)?;
        Ok(Self {
            authenticated,
            registry,
            env,
            request,
            records,
            resources: Slots::of(questions),
            need,
        })
    }

    /// The credential of each checked record in selection order, including repeated
    /// uses of one credential. A caller can refresh the selected registrations, resolve
    /// a finding by its record index and request format-specific effects without
    /// interpreting an opaque option id. The query and disclosure stay in this preparation.
    pub fn selected(&self) -> impl ExactSizeIterator<Item = &'p Credential<'p>> + '_ {
        self.records.iter().map(|record| record.credential)
    }

    /// Each selected DCQL query once, in request order. This lets a wallet
    /// disclose its choice of alternative without releasing local record IDs.
    pub fn selected_queries(&self) -> impl Iterator<Item = &str> {
        let selected = crate::request::QuerySet::of(self.records.iter().map(|record| record.query));
        self.request
            .indexed_queries()
            .filter(move |(index, _)| selected.contains(*index))
            .map(|(_, query)| query.id().as_str())
    }

    /// The resources the caller fetches, one per slot, in order.
    #[must_use]
    pub fn questions(&self) -> &[Resource] {
        self.resources.questions()
    }

    /// The End-User authentication [`Prepared::respond`] asks `Platform::authenticate` for: the
    /// strongest need of the records' profiles (CS-12 §5 item 4; TS12 §3.6), `Presence` for a
    /// selection without a transaction. A host whose prompt cannot run inside `respond`, such as
    /// a browser's, prompts with it first (design §10.4).
    #[must_use]
    pub const fn need(&self) -> AuthenticationNeed {
        self.need
    }

    /// Phase 2's last step, in order: each record's query read again through its format's
    /// [`FormatHost::answer`]; `fetch` answers every resource of [`Prepared::questions`], once,
    /// in order; the route of the authenticated request ([`Route::new`]), whose answering mode's
    /// refusal (C7, or C6 for `client_metadata`) ends the step; under the route's session each
    /// credential checked usable, each record's profile revalidating with its own resources and
    /// each record's option with its format; the End-User authenticating at least as strongly as
    /// the strongest need of the records' profiles; the presentations bound to the session, the
    /// registered response parameters' members after `vp_token` and `state`, and the delivery
    /// through [`AnswerRoute::answer`](super::AnswerRoute::answer).
    ///
    /// The returned [`Signing`] waits for the caller's signatures and format-specific proofs.
    /// Each effect may ask for a further round before the response is ready.
    ///
    /// # Errors
    ///
    /// The answering mode's refusal (C7, or C6), a finding (Fallback), the End-User
    /// unauthenticated or authenticated too weakly, a presentation that failed, or a plug-in's
    /// fault.
    ///
    /// [`FormatHost::answer`]: crate::host::FormatHost::answer
    pub fn respond(
        self,
        fetch: impl FnMut(&Resource) -> Fetch,
        host: &H,
    ) -> Result<Signing<'p, H>, Outcome> {
        let Self {
            authenticated,
            registry,
            env,
            request,
            records,
            resources,
            need,
        } = self;
        let routing = authenticated.envelope().routing();
        let mode = routing
            .mode()
            .filter(|mode| mode.carries() == Carries::Answers)
            .ok_or_else(|| fault(detail!("an accepted request without its mode")))?
            .name();
        let read = Read::of(&request, authenticated.verifier(), registry, mode)?;
        let chosen = records
            .iter()
            .map(|picked| read.chosen(picked))
            .collect::<Result<Vec<_>, _>>()?;
        let filled = resources.fill(fetch);
        let (route, refusal) = Route::read(authenticated, registry, host)?;
        if let Some(refusal) = refusal {
            return Err(Outcome::Refused(Refused::one(refusal)));
        }
        let answering = route
            .answering()
            .ok_or_else(|| fault(detail!("the route of an accepted request answers nothing")))?;
        let session = answering.session();
        let audience = session.audience();
        let phase = Phase {
            request: &request,
            env,
            host,
            mode,
        };
        let presenting = phase.revalidate(&chosen, &filled, &session)?;
        let authentication = phase.authenticate(need)?;
        let mut written = Vec::new();
        for Presenting { record, option } in &presenting {
            let members = phase.members(record, &authentication)?;
            let presented = option
                .present(&members, &session, host)
                .map_err(not_presented)?;
            written.push((
                record.picked.query,
                asked_by_query(&request, record.picked.query, presented)?,
            ));
        }
        let members = parameters(registry, routing, &session, host)?;
        let mut used: Vec<CredentialId<'static>> = Vec::new();
        for Presenting { record, .. } in &presenting {
            let credential = record.picked.credential.id.clone().into_owned();
            if !used.contains(&credential) {
                used.push(credential);
            }
        }
        drop(presenting);
        drop(chosen);
        Ok(Signing {
            authenticated,
            route,
            request,
            written,
            members,
            used,
            audience,
        })
    }
}

/// Phase 2 once its presentations are written: the effects their proofs wait on (design decision
/// D2), then the response. Each effect is a signature ([`SignAsk`]) or a format's own ask
/// ([`FormatAsk`]). [`Prepared::respond`] starts the first round. Use [`Signing::step`]
/// for asynchronous prompts or [`Signing::answer`] to complete a round synchronously.
#[must_use]
pub struct Signing<'p, H: CoreHost> {
    authenticated: &'p Authenticated<'p>,
    route: Route<'p, H>,
    request: Request<'p>,
    written: Vec<(QueryIndex, Presented)>,
    members: Vec<ResponseMember>,
    used: Vec<CredentialId<'static>>,
    audience: Audience,
}

/// Phase 2 after one round of answers: the response, or the effects that the presentations wait
/// on next.
#[must_use]
pub enum Round<'p, H: CoreHost> {
    /// The response and its delivery.
    Built(Box<Built<'p>>),
    /// The presentations wait on further effects.
    Waiting(Box<Signing<'p, H>>),
}

/// One effect of a presentation, or the end of the current round (design decision D2).
/// Answering the pending effect consumes it. The next one is exposed only if the
/// format accepted its answer.
#[must_use]
pub enum SigningStep<'p, H: CoreHost> {
    /// The credential's key signs.
    Sign(Pending<'p, H, Unsigned>),
    /// The format's host module answers.
    Format(Pending<'p, H, Awaiting>),
    /// All presentations took their answers for this round.
    Done(Round<'p, H>),
}

/// A single outstanding effect, paired with the presentation that asked for it.
#[must_use]
pub struct Pending<'p, H: CoreHost, T> {
    progress: Box<Progress<'p, H>>,
    query: QueryIndex,
    waiting: T,
}

impl<'p, H: CoreHost> Pending<'p, H, Unsigned> {
    /// What the credential's key signs.
    #[must_use]
    pub const fn ask(&self) -> &SignAsk {
        self.waiting.ask()
    }

    /// Resume the round with the signature.
    ///
    /// # Errors
    ///
    /// Cancellation, a failed presentation or a fault, as in [`Signing::answer`].
    pub fn answer(
        self,
        signature: Result<Signature, SignFailed>,
        host: &H,
    ) -> Result<SigningStep<'p, H>, Outcome> {
        let presented = signature
            .map_err(PresentError::from)
            .and_then(|signature| self.waiting.finish(signature))
            .map_err(not_presented)?;
        self.progress.resume(self.query, presented, host)
    }
}

impl<'p, H: CoreHost> Pending<'p, H, Awaiting> {
    /// What the format asks its host module.
    #[must_use]
    pub const fn ask(&self) -> &FormatAsk {
        self.waiting.ask()
    }

    /// Resume the round with the format's answer.
    ///
    /// # Errors
    ///
    /// Cancellation, a failed presentation or a fault, as in [`Signing::answer`].
    pub fn answer(
        self,
        output: Result<Vec<u8>, SignFailed>,
        host: &H,
    ) -> Result<SigningStep<'p, H>, Outcome> {
        let presented = output
            .map_err(PresentError::from)
            .and_then(|output| self.waiting.resume(output))
            .map_err(not_presented)?;
        self.progress.resume(self.query, presented, host)
    }
}

/// One round in response order. Follow-up effects belong to the next round.
struct Progress<'p, H: CoreHost> {
    signing: Signing<'p, H>,
    remaining: std::vec::IntoIter<(QueryIndex, Presented)>,
}

impl<'p, H: CoreHost> Progress<'p, H> {
    fn resume(
        mut self: Box<Self>,
        query: QueryIndex,
        presented: Presented,
        host: &H,
    ) -> Result<SigningStep<'p, H>, Outcome> {
        let checked = asked_by_query(&self.signing.request, query, presented)?;
        self.signing.written.push((query, checked));
        self.advance(host)
    }

    fn advance(mut self: Box<Self>, host: &H) -> Result<SigningStep<'p, H>, Outcome> {
        for (query, presented) in self.remaining.by_ref() {
            match presented {
                ready @ Presented::Ready(_) => self.signing.written.push((query, ready)),
                Presented::Unsigned(waiting) => {
                    return Ok(SigningStep::Sign(Pending {
                        progress: self,
                        query,
                        waiting,
                    }));
                }
                Presented::Awaiting(waiting) => {
                    return Ok(SigningStep::Format(Pending {
                        progress: self,
                        query,
                        waiting,
                    }));
                }
            }
        }
        self.signing.finish(host).map(SigningStep::Done)
    }
}

impl<'p, H: CoreHost> Signing<'p, H> {
    /// The signatures the presentations wait on in this round, in the response's order: what the
    /// caller signs.
    pub fn asks(&self) -> impl Iterator<Item = &SignAsk> {
        self.written
            .iter()
            .filter_map(|(_, presented)| match presented {
                Presented::Unsigned(unsigned) => Some(unsigned.ask()),
                Presented::Ready(_) | Presented::Awaiting(_) => None,
            })
    }

    /// The formats' own asks the presentations wait on in this round, in the response's order:
    /// what the caller answers through each format's host module.
    pub fn format_asks(&self) -> impl Iterator<Item = &FormatAsk> {
        self.written
            .iter()
            .filter_map(|(_, presented)| match presented {
                Presented::Awaiting(awaiting) => Some(awaiting.ask()),
                Presented::Ready(_) | Presented::Unsigned(_) => None,
            })
    }

    /// Begin a round one effect at a time. A caller that waits on each prompt answers
    /// its [`Pending`] before opening the next one, so a decline ends all further asks.
    ///
    /// # Errors
    ///
    /// As [`Signing::answer`] for a round with nothing left to ask.
    pub fn step(mut self, host: &H) -> Result<SigningStep<'p, H>, Outcome> {
        let capacity = self.written.len();
        let remaining =
            std::mem::replace(&mut self.written, Vec::with_capacity(capacity)).into_iter();
        Box::new(Progress {
            signing: self,
            remaining,
        })
        .advance(host)
    }

    /// One round: `sign` answers every ask of [`Signing::asks`], and `format` every ask of
    /// [`Signing::format_asks`], each once, in order. Each waiting presentation takes its answer
    /// and writes the presentation or its next effect. Once every presentation is written, the
    /// registered response parameters' members follow `vp_token` and `state`, and
    /// [`AnswerRoute::answer`](super::AnswerRoute::answer) delivers the response.
    ///
    /// # Errors
    ///
    /// An ask the End-User cancelled, or a presentation that failed with its answer
    /// (`NotPresented`); a keystore's, a module's or a plug-in's fault, a signature or a format's
    /// ask under another format's name included.
    pub fn answer(
        self,
        mut sign: impl FnMut(&SignAsk) -> Result<Signature, SignFailed>,
        mut format: impl FnMut(&FormatAsk) -> Result<Vec<u8>, SignFailed>,
        host: &H,
    ) -> Result<Round<'p, H>, Outcome> {
        let mut step = self.step(host)?;
        loop {
            step = match step {
                SigningStep::Sign(pending) => {
                    let signature = sign(pending.ask());
                    pending.answer(signature, host)?
                }
                SigningStep::Format(pending) => {
                    let output = format(pending.ask());
                    pending.answer(output, host)?
                }
                SigningStep::Done(round) => return Ok(round),
            };
        }
    }

    fn finish(self, host: &H) -> Result<Round<'p, H>, Outcome> {
        if self
            .written
            .iter()
            .any(|(_, presented)| !matches!(presented, Presented::Ready(_)))
        {
            return Ok(Round::Waiting(Box::new(self)));
        }
        let Self {
            authenticated,
            route,
            request,
            written,
            members,
            used,
            audience,
        } = self;
        let mut vp_token = VpToken::default();
        for (query, presented) in written {
            let Presented::Ready(presentation) = presented else {
                return Err(Outcome::Fault(fault(detail!(
                    "a presentation waits after every one was written"
                ))));
            };
            let query = request
                .query(query)
                .ok_or_else(|| fault(detail!("a record names no query")))?;
            vp_token.push(query.id(), presentation);
        }
        let response = AuthorizationResponse::of(
            vp_token,
            authenticated.envelope().routing().state(),
            members,
        );
        let answering = route
            .answering()
            .ok_or_else(|| fault(detail!("the route of an accepted request answers nothing")))?;
        let delivery = answering.answer(&response, host)?;
        Ok(Round::Built(Box::new(Built::of(
            response, delivery, used, audience,
        ))))
    }

    /// Phase 2's response for a caller that answers every ask at once: rounds of
    /// [`Signing::answer`] until every presentation is written.
    ///
    /// # Errors
    ///
    /// As [`Signing::answer`].
    pub fn complete(
        self,
        mut sign: impl FnMut(&SignAsk) -> Result<Signature, SignFailed>,
        mut format: impl FnMut(&FormatAsk) -> Result<Vec<u8>, SignFailed>,
        host: &H,
    ) -> Result<Built<'p>, Outcome> {
        let mut signing = self;
        loop {
            match signing.answer(&mut sign, &mut format, host)? {
                Round::Built(built) => return Ok(*built),
                Round::Waiting(next) => signing = *next,
            }
        }
    }

    /// Phase 2's response for a build whose presentations wait on signatures alone: `sign`
    /// answers every ask of every round ([`Signing::complete`]).
    ///
    /// # Errors
    ///
    /// As [`Signing::answer`]; a format's ask is a fault, since `sign` answers none.
    pub fn sign(
        self,
        sign: impl FnMut(&SignAsk) -> Result<Signature, SignFailed>,
        host: &H,
    ) -> Result<Built<'p>, Outcome> {
        self.complete(
            sign,
            |ask| {
                Err(SignFailed::Fault(fault(detail!(
                    "the format {format} asks the caller, who answers signatures alone",
                    format = ask.format().clone()
                ))))
            },
            host,
        )
    }
}

/// `presented`, once the signature or the format's ask it waits on names the format of its query:
/// the core routes an ask by that name, and the caller names a signature's input by it.
fn asked_by_query(
    request: &Request<'_>,
    query: QueryIndex,
    presented: Presented,
) -> Result<Presented, Outcome> {
    let asked = match &presented {
        Presented::Ready(_) => return Ok(presented),
        Presented::Unsigned(unsigned) => unsigned.ask().format(),
        Presented::Awaiting(awaiting) => awaiting.ask().format(),
    };
    let format = request
        .query(query)
        .ok_or_else(|| fault(detail!("a record names no query")))?
        .format();
    if asked != format {
        return Err(Outcome::Fault(fault(detail!(
            "a presentation of a {format} query asks under the name {asked}",
            format = format.clone().into_owned(),
            asked = asked.clone()
        ))));
    }
    Ok(presented)
}

/// Phase 2's outcome for a presentation that failed: the format's fault, or `NotPresented` with
/// the step's reason.
fn not_presented(failed: PresentError) -> Outcome {
    match failed {
        PresentError::Fault(fault) => Outcome::Fault(fault),
        PresentError::Failed { reason } => Outcome::NotPresented(reason),
    }
}

/// The strongest need of the records' profiles, each reading its record under the accepted mode;
/// `Presence` without a transaction.
fn need<H>(
    request: &Request<'_>,
    records: &[Picked<'_, H>],
    mode: ModeName,
) -> Result<AuthenticationNeed, Fault> {
    records
        .iter()
        .filter_map(|picked| {
            picked
                .transacted
                .as_ref()
                .map(|transacted| (picked, transacted))
        })
        .map(|(picked, transacted)| {
            transacted
                .profile
                .authentication(transacted.answered(request, picked.credential, mode))
        })
        .try_fold(AuthenticationNeed::Presence, |strongest, need| {
            need.map(|need| strongest.max(need))
        })
}

/// The registered response parameters' members, in registration order, each of a name the
/// registry checked for its part, each name once.
fn parameters<H: CoreHost>(
    registry: &Registry<H>,
    routing: &Routing<'_>,
    session: &Session<'_>,
    host: &H,
) -> Result<Vec<ResponseMember>, Fault> {
    let response_type = routing
        .response_type()
        .ok_or_else(|| fault(detail!("an accepted request without its type")))?;
    let mut members: Vec<ResponseMember> = Vec::new();
    for registered in registry.response_parameters() {
        for member in registered.part().members(response_type, session, host)? {
            let name = member.name();
            let breach = if !registered.names().contains(&name) {
                Some(ParameterBreach::Undeclared)
            } else if members.iter().any(|written| written.name() == name) {
                Some(ParameterBreach::Twice)
            } else {
                None
            };
            if let Some(breach) = breach {
                return Err(caused(detail!("the response parameter {name}"), breach));
            }
            members.push(member);
        }
    }
    Ok(members)
}

/// What reading a record's query for phase 2 takes: the request, the Verifier the core
/// authenticated, its metadata, the registry and the accepted mode.
struct Read<'r, 'p, H: CoreHost> {
    request: &'r Request<'r>,
    verifier: &'r Verifier<'r>,
    metadata: &'r ClientMetadata<'r>,
    registry: &'p Registry<H>,
    mode: ModeName,
}

impl<'r, 'p: 'r, H: CoreHost> Read<'r, 'p, H> {
    fn of(
        request: &'r Request<'r>,
        verifier: &'r Verifier<'r>,
        registry: &'p Registry<H>,
        mode: ModeName,
    ) -> Result<Self, Fault> {
        let metadata = request
            .metadata()
            .map_err(|e| caused(detail!("an accepted request's metadata"), e.clone()))?
            .ok_or_else(|| fault(detail!("an authenticated request without metadata")))?;
        Ok(Self {
            request,
            verifier,
            metadata,
            registry,
            mode,
        })
    }

    /// The record with its query read through its format's phase 2 under the accepted mode.
    fn chosen<'a>(&self, picked: &'a Picked<'p, H>) -> Result<Chosen<'a, 'p, H>, Outcome>
    where
        'r: 'a,
    {
        let request = self.request;
        let query = request
            .query(picked.query)
            .ok_or_else(|| fault(detail!("a record names no query")))?;
        let Placed { format, .. } = self
            .registry
            .placed_host(query.format())
            .ok_or_else(|| fault(detail!("a record's query has no format")))?;
        let context = AnsweredContext::of(
            QueryContext::of(
                request,
                Some(self.mode),
                EntryNaming::of(request.entry_named(), picked.query),
                self.metadata.vp_formats(query.format()).cloned(),
            ),
            self.mode,
            self.verifier,
        );
        let answered = format
            .answer(query, context)
            .map_err(|refusals| Outcome::Refused(Refused::all(refusals)))?;
        Ok(Chosen { answered, picked })
    }
}

/// A derived record as phase 2 answers it: the wallet's credential, its query and option, and
/// for a transaction its profile's binding with the resources the profile wants over the host's
/// modules, one per distinct URL, appended to `questions`.
fn picked<'p, H: CoreHost>(
    accepted: &Accepted<'_>,
    registry: &'p Registry<H>,
    matched: &Match<'_>,
    wallet: &'p Wallet<'p>,
    view: &EntryView<'_>,
    questions: &mut Vec<Resource>,
    host: &H,
) -> Result<Picked<'p, H>, Outcome> {
    let request = accepted.request();
    let candidate = matched
        .candidate(view.pick.query, view.pick.candidate)
        .ok_or_else(|| fault(detail!("a record names no candidate")))?;
    let credential = wallet
        .credentials()
        .iter()
        .find(|credential| {
            credential.id == candidate.credential.id
                && credential.format == candidate.credential.format
        })
        .ok_or_else(|| fault(detail!("a candidate the wallet does not hold")))?;
    let query = request
        .query(view.pick.query)
        .ok_or_else(|| fault(detail!("a record names no query")))?;
    let Placed { placement, .. } = registry
        .placed_host(query.format())
        .ok_or_else(|| fault(detail!("a record's query has no format")))?;
    let transacted = match &candidate.bound {
        Some(TransactionBinding { transaction, bound }) => {
            let profile = registry
                .profile_host(transaction.profile)
                .ok_or_else(|| fault(detail!("a transaction has no profile")))?;
            let wanted = profile.wanted(
                Answered::of(
                    request,
                    credential,
                    &bound.entries,
                    &bound.attested,
                    placement,
                    accepted.mode().name(),
                ),
                host,
            )?;
            let start = questions.len();
            questions.extend(Resource::distinct(wanted));
            Some(Transacted {
                handle: transaction.profile,
                profile,
                entries: bound.entries.clone(),
                attested: bound.attested.clone(),
                placement,
                slots: start..questions.len(),
            })
        }
        None => None,
    };
    Ok(Picked {
        query: view.pick.query,
        option: view.pick.option,
        credential,
        transacted,
    })
}

/// What `respond`'s steps read: the request, the configuration, the host and the accepted mode.
struct Phase<'a, 'r, H> {
    request: &'r Request<'r>,
    env: &'a Env,
    host: &'a H,
    mode: ModeName,
}

impl<'a, 'r: 'a, H: CoreHost> Phase<'a, 'r, H> {
    /// What the matcher could not check, checked now: each credential can still be presented,
    /// each record's profile revalidates what it assumed with the resources it wanted, and each
    /// record's option what its format assumed. Fallback with every finding.
    fn revalidate<'p: 'a>(
        &self,
        records: &'a [Chosen<'r, 'p, H>],
        filled: &Filled<Resource>,
        session: &Session<'_>,
    ) -> Result<Vec<Presenting<'a, 'r, 'p, H>>, Outcome> {
        let mut findings = Vec::new();
        let mut presenting = Vec::new();
        for (position, record) in records.iter().enumerate() {
            let position = RecordIndex(position);
            let credential = record.picked.credential;
            let Some(credential) = self.host.get::<dyn Platform>().usable(credential) else {
                findings.push(Finding::Unusable { record: position });
                continue;
            };
            if let Some(finding) = self.profile_finding(record.picked, filled, position)? {
                findings.push(finding);
            }
            let option = self.option(record, credential)?;
            if let Some(finding) = option.revalidate(session, self.host)? {
                findings.push(Finding::Format {
                    record: position,
                    finding,
                });
            }
            presenting.push(Presenting { record, option });
        }
        AllOf::new(findings).map_or(Ok(presenting), |findings| Err(Outcome::Fallback(findings)))
    }

    /// The record's profile's finding with the resources it wanted; none without a transaction.
    fn profile_finding(
        &self,
        picked: &Picked<'_, H>,
        filled: &Filled<Resource>,
        position: RecordIndex,
    ) -> Result<Option<Finding>, Fault> {
        let Some(transacted) = &picked.transacted else {
            return Ok(None);
        };
        let own = filled
            .replies()
            .get(transacted.slots.clone())
            .ok_or_else(|| fault(detail!("a record's slots the step lacks")))?;
        let fetched = FetchedRecord::of(
            transacted.answered(self.request, picked.credential, self.mode),
            Resources::of(own),
        );
        Ok(transacted
            .profile
            .revalidate(transacted.handle, fetched, self.host)?
            .map(|finding| Finding::Revalidation {
                record: position,
                finding,
            }))
    }

    /// The record's option as its format answers it for the usable credential.
    fn option<'p>(
        &self,
        record: &'a Chosen<'r, 'p, H>,
        credential: Usable<'a>,
    ) -> Result<Box<dyn AnsweredOption<H> + 'a>, Fault> {
        let provided: Vec<Member> = match &record.picked.transacted {
            Some(transacted) => transacted
                .placement
                .and_then(|placement| transacted.profile.members(placement))
                .unwrap_or(&[])
                .to_vec(),
            None => Vec::new(),
        };
        record
            .answered
            .choose(credential, self.env, &provided)?
            .into_iter()
            .find(|option| option.option() == record.picked.option)
            .ok_or_else(|| fault(detail!("a record's option its format no longer answers")))
    }

    /// The End-User's authentication, at least as strong as `need`; refused when the platform's
    /// is weaker.
    fn authenticate(&self, need: AuthenticationNeed) -> Result<Authentication, Outcome> {
        let authentication = self
            .host
            .get::<dyn Platform>()
            .authenticate(need)
            .ok_or(Outcome::UserUnauthenticated)?;
        let covered = Categories::of(&authentication);
        if need.met_by(covered) {
            Ok(authentication)
        } else {
            Err(Outcome::AuthenticationTooWeak { need, covered })
        }
    }

    /// The response members the record's profile writes, each one the profile declares for the
    /// format; none without a transaction.
    fn members(
        &self,
        record: &Chosen<'r, '_, H>,
        authentication: &Authentication,
    ) -> Result<Members, Outcome> {
        let Some(transacted) = &record.picked.transacted else {
            return Ok(Members::none());
        };
        let profile = transacted.profile;
        let members = profile.respond(
            transacted.answered(self.request, record.picked.credential, self.mode),
            self.host,
            authentication,
        )?;
        let declared = transacted
            .placement
            .and_then(|placement| profile.members(placement))
            .unwrap_or(&[]);
        if let Some(extra) = members.names().find(|member| !declared.contains(member)) {
            return Err(caused(
                detail!(
                    "a profile wrote {extra}, which it does not declare",
                    extra = extra.clone()
                ),
                UndeclaredMember,
            )
            .into());
        }
        Ok(members)
    }
}
