// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The engine `Host` port's match half, shared by the adapter hosts — the
//! headless holder and the CLI wallet — over the presentation core's own
//! matching.
//!
//! # The contract
//!
//! `MatchParams` in → `siros-dcql` parse → `siros-presentation`'s
//! `Matching` over `MatchCredential`s projected from the wallet state →
//! `MatchResult` out. The `Sign` effects never cross: they stay behind
//! the WSCD/`Host` port, as both designs demand (the headless design §5,
//! the CLI wallet's M2 contract).
//!
//! The wallet side runs the real admission (TR3): the projected
//! credentials carry their issuer chains, and the host provisions ONE
//! global trust store (the architecture's "the host provisions one
//! global store" line) — the same store every wallet host provisions.
//! An unprovisioned store admits nothing; the glue never falls back to
//! a storage-time verdict, because the wallet, unlike the picker's
//! version-1 blob, holds the credential bytes and the clock.
//!
//! # What the host configures
//!
//! - **The trust store** — [`MatchConfig::trust`]: the provisioned
//!   global store; its admission is the offer's gate.
//! - **The proof date** — [`MatchConfig::date`]: the wallet's now; the
//!   `zkp_req` age bounds read it.
//! - **The nym systems** — [`MatchConfig::systems`]: the in-code systems
//!   the wallet can prove with.
//! - **The nym policy verdict** — [`MatchConfig::policy`]: the wallet's
//!   `zkp_req` policy check (`Ok(())` when the request passes it).
//! - **The proof choice** — [`MatchConfig::choose`]: the wallet's
//!   credential test (A2) naming the `zkp_req` option a credential
//!   answers; the headless hosts answer deterministically, the
//!   interactive ones ask.
//! - **The transaction-data source** — [`MatchConfig::source`]: the
//!   host's [`TransactionSource`], the typed inputs the consent shows.
//! - **The presentation history** — [`MatchConfig::records`]: the C5
//!   least-used rule's records; empty where the host keeps none.
//!
//! # What the host gets back
//!
//! [`Match::offers`] answers the combinations the user may present, and
//! [`Match::pick`] turns the host's [`Pick`]s into the engine's
//! [`MatchResult`] — one [`VpSelection`] per answered query, the
//! credential ids the `request_vp` ask then presents, the disclosed
//! claims as full DCQL claim paths (the same shape the engine gave the
//! match ask — the convention the presenter's disclosure selection
//! reads).

// Nothing panics outside the tests. scripts/check_panic_sites.py refuses an
// allow of these lints there and finds the panics they cannot see.
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

use engine_ports::{MatchParams, MatchResult, VerifierInfo, VpSelection};
use siros_codec::date::DateTime;
use siros_credential::{Credential, Instance, UsableCredential};
use siros_dcql::DcqlQuery;
use siros_oid4vp::{RequestSignature, TransactionDataItem};
use siros_presentation::{
    Answer, Asked, MatchRequest, Matching, Offer, Offers, Pick, ProofChoice, TransactionSource,
    Transactions, ZkpQuery,
};
use siros_transaction_data::{Channel, TransactionDataError};
use siros_trust::{ChainRefusal, TrustStore, Unadmitted};
use siros_wallet_state::{CredentialEntry, PresentationRecord};
use siros_zkp_catalogues::policy::RequestRefusal;
use siros_zkp_catalogues::system::NymAuthSystem;

/// Why the match refused: the request's shape, a transaction-data entry
/// that does not read, or no offer over the wallet state.
#[derive(Debug, thiserror::Error)]
pub enum MatchError {
    /// The request arrived as `scope`; the presentation core's matching
    /// reads DCQL (OpenID4VP 1.0, Section 6). The engine resolves scopes
    /// upstream of the host; one reaching the host is a protocol fault
    /// to refuse, not to guess around.
    #[error("the request carries a scope, not a DCQL query — refuse it")]
    Scope,
    /// No query at all.
    #[error("the request carries no query")]
    NoQuery,
    /// The query does not parse.
    #[error("the DCQL query does not parse: {0}")]
    Query(#[source] siros_dcql::QueryError),
    /// A transaction-data entry does not read.
    #[error("a transaction-data entry does not read: {0}")]
    TransactionData(#[source] TransactionDataError),
    /// No offer: nothing in the wallet state answers the query, or the
    /// query's authorities refuse every issuer the wallet holds.
    #[error("no offer over the wallet state: {0}")]
    NoOffer(#[source] NoOfferError),
}

/// The `NoOffer` the presentation core answers, its credential type
/// fixed to the wallet's.
pub type NoOfferError = siros_presentation::NoOffer<Unadmitted<ChainRefusal>, String>;

/// The request as the matching reads it: the engine's `MatchParams`
/// with its query parsed once, plus the signature and the channel the
/// host knows (the engine's match ask carries neither; the host that
/// saw the request intake does).
pub struct EngineMatchRequest {
    query: DcqlQuery,
    client_metadata: Option<serde_json::Value>,
    transaction_data: Vec<TransactionDataItem>,
    signature: RequestSignature,
    channel: Channel,
    verifier: VerifierInfo,
}

impl EngineMatchRequest {
    /// The request of `params`, which arrived `signature` over
    /// `channel`.
    ///
    /// # Errors
    ///
    /// [`MatchError::Scope`] when the engine handed a scope; the
    /// matching reads DCQL and the host refuses the ask rather than
    /// guessing a query. [`MatchError::Query`] when the query does not
    /// parse.
    pub fn of(
        params: &MatchParams,
        signature: RequestSignature,
        channel: Channel,
    ) -> Result<Self, MatchError> {
        if !params.scope.is_empty() {
            return Err(MatchError::Scope);
        }
        let raw = params.dcql_query.as_ref().ok_or(MatchError::NoQuery)?;
        let query = DcqlQuery::parse(raw).map_err(MatchError::Query)?;
        Ok(Self {
            query,
            client_metadata: params.client_metadata.clone(),
            transaction_data: params
                .transaction_data
                .iter()
                .map(|raw| TransactionDataItem::new(raw.clone()))
                .collect(),
            signature,
            channel,
            verifier: params.verifier.clone(),
        })
    }

    /// The verifier as the engine's ask carries it — the consent UI's
    /// display (the headless design's "verifier-info rendering" config
    /// surface).
    #[must_use]
    pub fn verifier(&self) -> &VerifierInfo {
        &self.verifier
    }

    /// The request's raw transaction-data strings, for the host's own
    /// summary rendering.
    #[must_use]
    pub fn transaction_data(&self) -> &[TransactionDataItem] {
        &self.transaction_data
    }
}

impl MatchRequest for EngineMatchRequest {
    fn dcql_query(&self) -> &DcqlQuery {
        &self.query
    }

    fn client_metadata(&self) -> Option<&serde_json::Value> {
        self.client_metadata.as_ref()
    }

    fn transaction_data(&self) -> &[TransactionDataItem] {
        &self.transaction_data
    }

    fn signature(&self) -> RequestSignature {
        self.signature
    }

    fn channel(&self) -> Channel {
        self.channel
    }
}

/// The wallet's credential test (A2): the `zkp_req` option a candidate
/// answers, or why it answers none.
pub type ProofChoiceFn<'a> =
    Box<dyn FnMut(&UsableCredential<'_>, &ZkpQuery) -> Result<ProofChoice, String> + 'a>;

/// The match's configuration: everything the host provisions that the
/// matching reads.
pub struct MatchConfig<'a, S> {
    /// The provisioned global trust store (TR3's gate).
    pub trust: &'a TrustStore,
    /// The wallet's now: the usability instant, and the proof date
    /// (its calendar date) of the `zkp_req` age bounds.
    pub now: DateTime,
    /// The in-code nym systems the wallet can prove with.
    pub systems: &'a [NymAuthSystem],
    /// The wallet's `zkp_req` policy verdict: `Ok(())` when the request
    /// passes the catalogues' policy, the refusal otherwise.
    pub policy: Result<(), RequestRefusal>,
    /// The wallet's credential test (A2): the `zkp_req` option a
    /// credential answers. The headless hosts answer deterministically
    /// from the credential's own capability; the interactive ones ask.
    pub choose: ProofChoiceFn<'a>,
    /// The transaction-data source: the typed inputs the consent shows.
    pub source: &'a S,
    /// The wallet's presentation history (C5's least-used rule); empty
    /// where the host keeps none.
    pub records: &'a [PresentationRecord],
}

/// Why the picks do not answer the match: a pick names an offer, a
/// query or a credential the match's own answers do not carry.
#[derive(Debug, thiserror::Error)]
pub enum PickError {
    /// The pick names an offer the match did not answer.
    #[error("the pick names an offer the match did not answer: {0}")]
    Offer(usize),
    /// The pick names a query the offer's members do not answer.
    #[error("the pick names a query the offer's members do not answer: {0}")]
    Query(String),
    /// The pick names a credential the offer's member does not carry.
    #[error("the pick names a credential the offer's member does not carry: {0}")]
    Credential(String),
}

/// One candidate an offer's member names, with what the presentation
/// discloses for it — the data the pick resolves into the engine's
/// answer.
struct CandidateData {
    /// The DCQL query's position among the request's queries.
    query_index: usize,
    /// The DCQL query's `id` (the `vp_token` object's key).
    query_id: String,
    /// The candidate's position among the query's candidates.
    candidate_index: usize,
    /// The wallet credential's id, as the store and the `request_vp`
    /// ask name it.
    credential_id: String,
    /// The claims the presentation discloses, each a full DCQL claim
    /// path as JSON — the convention the presenter's disclosure
    /// selection reads.
    disclosed_claims: Vec<String>,
}

/// The match: the offers over the wallet state, and the pick back into
/// the engine's answer.
pub struct Match {
    offers: Offers,
    candidates: Vec<CandidateData>,
}

impl Match {
    /// The combinations the user may present, in the request's order.
    #[must_use]
    pub fn offers(&self) -> &[Offer] {
        self.offers.offers()
    }

    /// The offer's members for rendering: for each member, the query it
    /// answers and the credential ids its candidates name — the
    /// decision model the host's UI renders (the same data both shells
    /// show).
    #[must_use]
    pub fn members(&self, offer: usize) -> Vec<(String, Vec<String>)> {
        let Some(offer) = self.offers.offers().get(offer) else {
            return Vec::new();
        };
        offer
            .members()
            .iter()
            .map(|member| {
                let query_id = self
                    .candidates
                    .iter()
                    .find(|data| data.query_index == member.query().value())
                    .map(|data| data.query_id.clone())
                    .unwrap_or_default();
                let credentials = member
                    .candidates()
                    .iter()
                    .filter_map(|index| {
                        self.candidates
                            .iter()
                            .find(|data| {
                                data.query_index == member.query().value()
                                    && data.candidate_index == index.value()
                            })
                            .map(|data| data.credential_id.clone())
                    })
                    .collect();
                (query_id, credentials)
            })
            .collect()
    }

    /// The picks turned into the engine's answer: one `VpSelection` per
    /// answered query — the query it answers, the wallet credential to
    /// present, and the claims the presentation discloses.
    ///
    /// # Errors
    ///
    /// [`PickError`] when a pick names an offer, a query or a
    /// credential the match's own answers do not carry.
    pub fn pick(&self, picks: &[Pick]) -> Result<MatchResult, PickError> {
        let mut selections: Vec<VpSelection> = Vec::new();
        for pick in picks {
            let offer = self
                .offers
                .offers()
                .get(pick.offer().value())
                .ok_or_else(|| PickError::Offer(pick.offer().value()))?;
            // The member that answers the picked query.
            let member = offer
                .members()
                .iter()
                .find(|member| {
                    self.candidates.iter().any(|data| {
                        data.query_index == member.query().value()
                            && data.query_id == pick.query().as_str()
                    })
                })
                .ok_or_else(|| PickError::Query(pick.query().as_str().to_owned()))?;
            // The candidate the pick names, among the member's.
            let candidate = member
                .candidates()
                .iter()
                .filter_map(|index| {
                    self.candidates.iter().find(|data| {
                        data.query_index == member.query().value()
                            && data.candidate_index == index.value()
                    })
                })
                .find(|data| data.credential_id == pick.credential().to_string())
                .ok_or_else(|| PickError::Credential(pick.credential().to_string()))?;
            // One selection per query: a repeated pick for the same
            // query replaces, never duplicates.
            selections.retain(|s| s.credential_query_id != candidate.query_id);
            selections.push(VpSelection {
                credential_query_id: candidate.query_id.clone(),
                credential_id: candidate.credential_id.clone(),
                disclosed_claims: candidate.disclosed_claims.clone(),
            });
        }
        Ok(MatchResult {
            selections,
            handle: None,
        })
    }
}

/// The glue's projection: the stored entries parsed into the
/// wallet-state credentials. An entry that does not parse cannot match
/// anything — skipped, the matching answers without it (a corrupt
/// record is a storage matter, not a match refusal).
#[must_use]
pub fn parse_entries(entries: &[CredentialEntry]) -> Vec<Credential> {
    entries
        .iter()
        .filter_map(|entry| Credential::parse(entry).ok())
        .collect()
}

/// The glue's entry: match the wallet state against the request.
///
/// `credentials` are the parsed entries ([`parse_entries`]), valid at the
/// proof date; the source serves their transaction data.
///
/// # Errors
///
/// [`MatchError`] when the request does not parse, a transaction-data
/// entry does not read, or nothing in the wallet state answers the
/// query.
pub fn match_request<'a, S>(
    request: &EngineMatchRequest,
    credentials: &'a [Credential],
    mut config: MatchConfig<'a, S>,
) -> Result<Match, MatchError>
where
    S: TransactionSource<UsableCredential<'a>>,
{
    // The wallet state, valid at the proof date: an expired or
    // not-yet-valid credential matches nothing.
    let usable: Vec<UsableCredential<'a>> = credentials
        .iter()
        .filter_map(|credential| UsableCredential::at(credential, config.now).ok())
        .collect();

    // The matching over the projected state (A1, A2, C5, TR3).
    let asked = Asked::of(request);
    let matching = Matching::new(
        asked,
        &usable,
        config.trust,
        config.records,
        config.systems,
        config.now.date(),
        config.policy,
    );
    // The wallet's proof choices (A2): the choose closure names the
    // `zkp_req` option each candidate answers, or why it answers none.
    let answered = matching.answer(|credential, _admission, zkp| (config.choose)(credential, zkp));

    // The transaction-data pipeline (PaSO Core §3, §7.4): the entries
    // read against the query, the candidates' first matches through the
    // host's source.
    let transactions = Transactions::read(request, &answered, config.source)
        .map_err(MatchError::TransactionData)?;
    let offers = transactions
        .offers(&answered)
        .map_err(MatchError::NoOffer)?;

    // The candidates' side table: what the pick resolves from, indexed
    // by the offers' own coordinates.
    let mut candidates = Vec::new();
    for (query_index, answers) in answered.indexed() {
        for (candidate_index, candidate) in answers.candidates().iter().enumerate() {
            let disclosed_claims = match candidate.answer() {
                Answer::Claims(claims) => claims
                    .pointers()
                    .iter()
                    .filter_map(|path| serde_json::to_string(path).ok())
                    .collect(),
                // A proof answer discloses no claims: the `zkp_req`
                // presentation is the proof, not a disclosure.
                Answer::Proof(_) => Vec::new(),
            };
            candidates.push(CandidateData {
                query_index: query_index.value(),
                query_id: answers.id().to_string(),
                candidate_index,
                credential_id: candidate.credential().entry().credential_id().to_string(),
                disclosed_claims,
            });
        }
    }

    Ok(Match { offers, candidates })
}
