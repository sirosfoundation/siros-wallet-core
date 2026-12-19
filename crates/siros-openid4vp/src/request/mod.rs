//! The request as OpenID4VP 1.0 defines it, read from its envelope: DCQL Credential Queries
//! and Credential Sets (§6), `transaction_data` entries (§5.1), the parameters a response binds,
//! the alternatives the sets allow (§6.4.2) and their factoring into independent choices.

mod dcql;
mod digest;
mod entry;
mod factor;
mod metadata;
mod rules;
mod sets;

use std::cmp::Reverse;
use std::fmt;

use rustc_hash::FxHashSet;
use serde_json::value::RawValue;

#[cfg(feature = "resolve")]
use crate::authenticate::Authenticated;
use crate::envelope::{Channel, Envelope, NonceError, Signatures};
use crate::ids::{ClientId, ExpectedOrigin, Nonce};
use crate::json;
use crate::plugins::MetadataSource;
use crate::refusal::{Refusal, Refused};

#[cfg(feature = "uri")]
pub(crate) use dcql::Dcql;
pub use dcql::{CredentialSet, HolderBinding, Multiplicity, Query, SetNeed, TrustedAuthority};
pub use digest::RequestDigest;
pub use entry::{Entry, Malformed};
pub use factor::{factor, project};
pub(crate) use metadata::jose_name;
pub use metadata::{
    AgreeableKey, Agreements, ClientMetadata, ContentEncryption, Curve, KeyAgreement, KeyType,
    MetadataError, Point,
};
pub use rules::{DcqlRule, ParameterRule, StructureRule, UndecodedEntry};
pub use sets::{Item, ItemSet, MAX_POSITIONS, Position, QueryIndex, QuerySet, Set, Slot};

/// The most alternatives (§6.4.2) a request's Credential Sets allow, counted per group: 1024.
/// OpenID4VP sets no bound; this is the wallet's.
///
/// - Sets that share a query, directly or through other sets, form a group.
/// - A group's count multiplies its sets' options, an optional set's "none" among them, before a
///   repeated alternative is dropped.
/// - The count sums the groups that allow two alternatives or more.
///
/// The sum stays within the product of the groups' counts. So every request whose product is
/// 1024 at most stays within the bound.
pub const MAX_ALTERNATIVES: usize = 1024;

/// The most heap bytes a request's reading asks for per byte of its text, from the text to its
/// [`Request`], on an allocator that never frees: 96. [`HEAP_BASE`] bytes come on top. The text
/// is an unsigned DC API request's parameters. A signed request's payload holds 3 parameter bytes
/// per 4 bytes of text. A vector that grows by doubling from four slots asks for at most four
/// slots per item.
///
/// - The reading of the parameters keeps a byte per open level: 4, as for the reader.
/// - An escaped string decodes at most twice, 5 bytes per byte each time. A query field, an
///   authority value, an origin or an entry copies the decoded text once more. A query's copy of
///   its object copies a string of the query again: 12.
/// - An array item of a query takes four slots of its vector and a slot of the query's copy. An
///   item and its separator take 2 bytes: 80.
///
/// Every other value asks for less per byte:
///
/// - A parameter takes four slots of the parameters' object and a slot of the sorted names. A
///   member and its separator take 5 bytes: 48.
/// - An array item outside a query asks for 64, as for the reader. A nested member asks for 48,
///   and for 60 in a query.
/// - `client_metadata`'s value is delimited once more, and C6 reads it: 68 for an array item.
/// - An authority value adds a slot of its list, which is allocated once: 62 per byte of `"",`.
/// - An origin adds four slots of its list: 75 per byte of `"",`.
/// - An option and its first id add four slots of the set's options and the first slot of its
///   id list: 60 per byte of `["q"],`.
/// - An entry decodes 4 bytes to 3. A decoded byte asks for at most 87: its reading's 4 and 5, 75
///   for an id of `credential_ids`, and 3 for the decoding buffer and the copies. With the entry's
///   slots, an entry asks for at most 78 per byte.
/// - A refusal quotes a refused routing value in Python's form and in JSON, in doubled buffers. A
///   2-byte item asks for its slot's 64 and its quoting's 6. A longer item asks for less per byte.
pub const HEAP_PER_BYTE: usize = 4 + 12 + QUERY_ITEM_PER_BYTE;

/// The heap an array item of a query asks for per byte: 80.
const QUERY_ITEM_PER_BYTE: usize = (5 * size_of::<json::Node<'static>>()).div_ceil(2);

const _: () =
    assert!(5 * size_of::<json::Member<'static>>() + size_of::<&str>() <= 5 * QUERY_ITEM_PER_BYTE);
const _: () = assert!(
    5 * size_of::<json::Node<'static>>() + size_of::<crate::ids::AuthorityValue<'static>>()
        <= 3 * QUERY_ITEM_PER_BYTE
);
const _: () = assert!(
    4 * (size_of::<json::Node<'static>>() + size_of::<ExpectedOrigin<'static>>())
        <= 3 * QUERY_ITEM_PER_BYTE
);

/// The heap bytes a request's reading asks for once, whatever its length:
///
/// - its queries, at most [`MAX_POSITIONS`], four slots each;
/// - the groups, at most [`MAX_POSITIONS`], their queries while the sets join them, and each
///   query's first appearance;
/// - the options of the sets of more than one choice, at most [`MAX_ALTERNATIVES`], each with its
///   slot and its listing of at most [`MAX_POSITIONS`] queries;
/// - the sets of more than one choice in a group, at most the binary logarithm of
///   [`MAX_ALTERNATIVES`];
/// - the listing of a group's sets of one choice, and the buffer of each alternative's listing;
/// - the alternatives: at most [`MAX_ALTERNATIVES`], and one more per group of one alternative.
///   Each has its slot and its place in the table of those seen;
/// - the envelope's shared state and its routing refusals.
pub const HEAP_BASE: usize = 4 * MAX_POSITIONS * size_of::<Query<'static>>()
    + 4 * MAX_POSITIONS
        * (size_of::<QuerySet>()
            + size_of::<Group>()
            + size_of::<Appearance>()
            + size_of::<QueryIndex>())
    + MAX_ALTERNATIVES * (3 * size_of::<Vec<Listed>>() + LISTING)
    + 4 * (1 + MAX_ALTERNATIVES.ilog2() as usize) * size_of::<Varying>()
    + LISTING
    + 4 * MAX_POSITIONS * (1 + MAX_ALTERNATIVES.ilog2() as usize) * size_of::<Listed>()
    + (MAX_ALTERNATIVES + MAX_POSITIONS) * 4 * (2 * size_of::<QuerySet>() + 1)
    + crate::envelope::HEAP_BASE;

/// A listing of at most [`MAX_POSITIONS`] queries, grown by doubling.
const LISTING: usize = 2 * MAX_POSITIONS * size_of::<Listed>();

const _: () = assert!(json::MAX_TEXT <= (isize::MAX as usize - HEAP_BASE) / HEAP_PER_BYTE);

/// A `transaction_data` entry by its position in the array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EntryIndex(usize);

impl EntryIndex {
    /// The position in `transaction_data`.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl fmt::Display for EntryIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A group of Credential Sets that share queries, directly or through other sets, and the
/// combinations of its queries that the group allows (§6.4.2). The groups hold disjoint queries.
/// An alternative of the request takes one combination of each group and joins them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    queries: QuerySet,
    alternatives: Vec<QuerySet>,
}

impl Group {
    /// The queries the group's sets name.
    #[must_use]
    pub const fn queries(&self) -> QuerySet {
        self.queries
    }

    /// The combinations, each once. A required set takes one option and an optional set takes
    /// one option or none. They come in the order of the sets' choices: sets in array order,
    /// the last set fastest, options in array order, and an optional set's "none" last.
    #[must_use]
    pub fn alternatives(&self) -> &[QuerySet] {
        &self.alternatives
    }
}

/// A request: its protocol parameters parsed from its envelope, its entries decoded (rule C0),
/// its alternatives computed. The rules that need the plug-ins run when the matcher accepts it.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    envelope: Envelope<'a>,
    authenticated: Option<Result<&'a ClientMetadata<'a>, &'a MetadataError>>,
    nonce: Nonce<'a>,
    client_metadata: Option<&'a RawValue>,
    expected_origins: Vec<ExpectedOrigin<'a>>,
    queries: Vec<Query<'a>>,
    sets: Option<Vec<CredentialSet>>,
    entries: Vec<Entry<'a>>,
    groups: Vec<Group>,
    query_order: Vec<QueryIndex>,
}

fn structure(rule: StructureRule) -> Refused {
    Refused::one(Refusal::new(rule))
}

impl<'a> Request<'a> {
    /// The request an envelope holds, which it keeps. Refused in this order: S3 a `scope` by URI
    /// that is no string or holds a value naming no registered scope query; S4 `dcql_query` beside a `scope` naming one (§5.1);
    /// DCQL's structure, `dcql_query` or a `scope` naming a query required (§5.1), a `scope`'s
    /// queries read as their union; Credential Sets allowing more than [`MAX_ALTERNATIVES`]
    /// alternatives, counted per group; `nonce` absent, or N1 not URL-safe ASCII;
    /// `expected_origins` and `transaction_data` breaking their structure; C0, the first entry
    /// that does not decode; P7, a URI request with a query waiving holder binding and no `state`.
    ///
    /// # Errors
    ///
    /// The rules the request breaks.
    pub fn parse(envelope: &Envelope<'a>) -> Result<Self, Refused> {
        let channel = envelope.channel();
        let parameters = envelope.parameters();
        let scoped = match (channel, parameters.json("scope")) {
            (Channel::Uri, Some(scope)) => {
                let json::Node::String(scope) = scope else {
                    return Err(Refused::one(Refusal::new(ParameterRule::Scope {
                        scope: scope.written_compact(),
                    })));
                };
                let entries = scope
                    .split(' ')
                    .map(|value| {
                        envelope.scopes().named(value).ok_or_else(|| {
                            Refused::one(Refusal::new(ParameterRule::Scope {
                                scope: value.to_owned(),
                            }))
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if parameters.holds("dcql_query") {
                    return Err(Refused::one(Refusal::new(ParameterRule::ScopeAndQuery)));
                }
                Some(entries)
            }
            _ => None,
        };
        let dcql = match scoped {
            Some(entries) => {
                let queries: usize = entries.iter().map(|entry| entry.credentials.len()).sum();
                if queries > MAX_POSITIONS {
                    return Err(Refused::one(Refusal::new(DcqlRule::TooMany)));
                }
                let credentials = entries
                    .iter()
                    .flat_map(|entry| &entry.credentials)
                    .collect();
                let sets: Vec<_> = entries.iter().flat_map(|entry| &entry.sets).collect();
                dcql::Dcql::of(credentials, (!sets.is_empty()).then_some(sets))
            }
            None => match parameters.json("dcql_query") {
                Some(tree) => dcql::Dcql::parse(tree),
                None => return Err(structure(StructureRule::DcqlAbsent)),
            },
        }
        .map_err(Refused::one)?;
        let (groups, query_order) =
            alternatives(&dcql.queries, dcql.sets.as_deref()).map_err(Refused::one)?;
        let nonce = match envelope.nonce() {
            Ok(nonce) => nonce.clone(),
            Err(NonceError::Unsafe) => {
                return Err(Refused::one(Refusal::new(ParameterRule::Nonce)));
            }
            Err(NonceError::Absent) => return Err(structure(StructureRule::Nonce)),
        };
        // Annex A: an unsigned request's expected_origins are ignored, and A.2 lists them over the
        // DC API alone.
        let signed_dc_api = matches!(channel, Channel::DcApi(_))
            && !matches!(envelope.signatures(), Signatures::Unsigned);
        let expected_origins = match parameters
            .json("expected_origins")
            .filter(|_| signed_dc_api)
        {
            None => Vec::new(),
            Some(origins) => origins
                .as_array()
                .and_then(|origins| {
                    origins
                        .iter()
                        .map(|origin| ExpectedOrigin::parse(origin.string()?).ok())
                        .collect()
                })
                .ok_or_else(|| structure(StructureRule::ExpectedOrigins))?,
        };
        let entries = match parameters.json("transaction_data") {
            None => Vec::new(),
            Some(entries) => entries
                .as_array()
                .filter(|entries| {
                    !entries.is_empty()
                        && entries
                            .iter()
                            .all(|entry| matches!(entry, json::Node::String(_)))
                })
                .ok_or_else(|| structure(StructureRule::TransactionData))
                .and_then(decode_entries)?,
        };
        if matches!(channel, Channel::Uri)
            && !parameters.holds("state")
            && dcql
                .queries
                .iter()
                .any(|query| query.holder_binding() == HolderBinding::Waived)
        {
            return Err(Refused::one(Refusal::new(ParameterRule::StateRequired)));
        }
        Ok(Self {
            envelope: envelope.clone(),
            authenticated: None,
            nonce,
            client_metadata: parameters.client_metadata(),
            expected_origins,
            queries: dcql.queries,
            sets: dcql.sets,
            entries,
            groups,
            query_order,
        })
    }

    /// The request an authenticated envelope holds, as [`Request::parse`] reads it, with the
    /// authenticated Verifier's metadata ([`Verifier::metadata`]): the framework's replaces
    /// `client_metadata` (§5.9.3 `openid_federation`).
    ///
    /// # Errors
    ///
    /// The rules the request breaks.
    ///
    /// [`Verifier::metadata`]: crate::authenticate::Verifier::metadata
    #[cfg(feature = "resolve")]
    pub fn authenticated(authenticated: &'a Authenticated<'a>) -> Result<Self, Refused> {
        Self::parse(authenticated.envelope()).map(|request| Self {
            authenticated: Some(authenticated.verifier().metadata()),
            ..request
        })
    }

    /// The envelope the request was read from: its channel, its signatures, its routing.
    #[must_use]
    pub const fn envelope(&self) -> &Envelope<'a> {
        &self.envelope
    }

    /// The Verifier's metadata: the authenticated Verifier's for a request read by
    /// `Request::authenticated` (`resolve`). Before authentication, `None` under a prefix whose
    /// trust framework supplies the metadata (`MetadataSource::Framework`), else the envelope's
    /// `client_metadata`.
    ///
    /// # Errors
    ///
    /// The request's `client_metadata` breaks C6.
    pub fn metadata(&self) -> Result<Option<&ClientMetadata<'a>>, &MetadataError> {
        match (self.authenticated, self.envelope.metadata_source()) {
            (Some(metadata), _) => metadata.map(Some),
            (None, MetadataSource::Framework) => Ok(None),
            (None, MetadataSource::Request) => self.envelope.client_metadata().map(Some),
        }
    }

    /// The JWS text of a signed request, compact or JSON.
    #[must_use]
    pub fn request_object(&self) -> Option<&'a str> {
        match self.envelope.signatures() {
            Signatures::Unsigned | Signatures::Unsecured { .. } => None,
            Signatures::One { jws, .. } => Some(jws.text()),
            Signatures::Many(signers) => Some(signers.jws().text()),
        }
    }

    /// The `client_id` of a Request Object, or of an unsigned request by URI under the
    /// `redirect_uri` prefix; `None` for an unsigned and a multisigned DC API request.
    #[must_use]
    pub fn client_id(&self) -> Option<&ClientId<'a>> {
        self.envelope.client_id()
    }

    /// The `nonce`.
    #[must_use]
    pub fn nonce(&self) -> &Nonce<'a> {
        &self.nonce
    }

    /// The `client_metadata` as received.
    #[must_use]
    pub fn client_metadata(&self) -> Option<&'a RawValue> {
        self.client_metadata
    }

    /// A signed DC API request's `expected_origins` as received; empty for another request.
    #[must_use]
    pub fn expected_origins(&self) -> &[ExpectedOrigin<'a>] {
        &self.expected_origins
    }

    /// The Credential Queries.
    #[must_use]
    pub fn queries(&self) -> &[Query<'a>] {
        &self.queries
    }

    /// The query at a position.
    #[must_use]
    pub fn query(&self, index: QueryIndex) -> Option<&Query<'a>> {
        self.queries.get(index.get())
    }

    /// The queries with their positions.
    pub fn indexed_queries(&self) -> impl Iterator<Item = (QueryIndex, &Query<'a>)> {
        self.queries.iter().map(|query| (query.index(), query))
    }

    /// The Credential Sets, when present.
    #[must_use]
    pub fn sets(&self) -> Option<&[CredentialSet]> {
        self.sets.as_deref()
    }

    /// The `transaction_data` entries.
    #[must_use]
    pub fn entries(&self) -> &[Entry<'a>] {
        &self.entries
    }

    /// The entries with their positions.
    pub fn indexed_entries(&self) -> impl Iterator<Item = (EntryIndex, &Entry<'a>)> {
        self.entries
            .iter()
            .enumerate()
            .map(|(k, entry)| (EntryIndex(k), entry))
    }

    /// The entry at a position.
    #[must_use]
    pub fn entry(&self, index: EntryIndex) -> Option<&Entry<'a>> {
        self.entries.get(index.0)
    }

    /// The entries whose `credential_ids` name the query, in array order.
    #[must_use]
    pub fn entries_naming(&self, query: QueryIndex) -> Vec<EntryIndex> {
        self.naming(query).map(|(index, _)| index).collect()
    }

    /// The entries whose `credential_ids` name the query, with their positions, in array order.
    pub(crate) fn naming(
        &self,
        query: QueryIndex,
    ) -> impl Iterator<Item = (EntryIndex, &Entry<'a>)> {
        let id = self.query(query).map(|query| query.id().as_str());
        self.indexed_entries().filter(move |(_, entry)| {
            id.is_some_and(|id| entry.credential_ids().iter().any(|named| *named == *id))
        })
    }

    /// The queries some entry names.
    #[must_use]
    pub fn entry_named(&self) -> QuerySet {
        self.indexed_queries()
            .filter(|(index, _)| !self.entries_naming(*index).is_empty())
            .map(|(index, _)| index)
            .collect()
    }

    /// The groups of the Credential Sets, in the order of their first set. The request's
    /// alternatives (§6.4.2) are the product of the groups' alternatives. Without Credential
    /// Sets, one group allows the one alternative of every query.
    #[must_use]
    pub fn groups(&self) -> &[Group] {
        &self.groups
    }

    /// Whether `presented` is an alternative (§6.4.2): each group's share of it is one of the
    /// group's alternatives, and every query of it belongs to a group.
    #[must_use]
    pub fn allows(&self, presented: QuerySet) -> bool {
        let grouped = self
            .groups
            .iter()
            .fold(QuerySet::empty(), |all, group| all.union(group.queries));
        presented.difference(grouped).is_empty()
            && self.groups.iter().all(|group| {
                group
                    .alternatives
                    .contains(&presented.intersection(group.queries))
            })
    }

    /// The queries in the order they first appear across the alternatives. The alternatives
    /// come in the order of the sets' choices: sets in array order, the last set fastest,
    /// options in array order, and an optional set's "none" last. Each alternative lists its
    /// queries in set order, then in option order.
    #[must_use]
    pub fn query_order(&self) -> &[QueryIndex] {
        &self.query_order
    }

    /// The digest of the request as received.
    #[must_use]
    pub fn digest(&self) -> &'a RequestDigest {
        self.envelope.received().digest()
    }
}

/// Rule C0: every entry decodes; the first that does not is refused. Each entry is one of the
/// strings the parameters' tree holds.
fn decode_entries<'a>(entries: &[json::Node<'a>]) -> Result<Vec<Entry<'a>>, Refused> {
    entries
        .iter()
        .enumerate()
        .map(|(k, entry)| {
            let text = entry
                .string()
                .ok_or_else(|| structure(StructureRule::TransactionData))?;
            Entry::decode(text).map_err(|malformed| {
                Refused::one(Refusal::new(UndecodedEntry {
                    entry: EntryIndex(k),
                    malformed,
                }))
            })
        })
        .collect()
}

/// A group's count of alternatives before a repeated one is dropped: the product of its sets'
/// options, an optional set's "none" among them. `None` past `usize`.
fn count<'s>(sets: impl IntoIterator<Item = &'s CredentialSet>) -> Option<usize> {
    sets.into_iter().try_fold(1_usize, |count, set| {
        let none = usize::from(set.need() == SetNeed::Optional);
        count.checked_mul(set.options().len().checked_add(none)?)
    })
}

/// The queries the set's options name.
fn named(set: &CredentialSet) -> QuerySet {
    QuerySet::of(set.options().iter().flatten().copied())
}

/// The queries of each group of sets that share queries, in the order of each group's first
/// set. Each set merges the groups its queries meet into the first of them.
fn grouped(sets: &[CredentialSet]) -> Vec<QuerySet> {
    let mut groups: Vec<QuerySet> = Vec::new();
    for set in sets {
        let queries = named(set);
        let meets = |group: &QuerySet| !group.intersection(queries).is_empty();
        let joined = groups
            .iter()
            .filter(|group| meets(group))
            .fold(queries, |all, group| all.union(*group));
        let mut placed = false;
        for group in &mut groups {
            if meets(group) {
                *group = if placed { QuerySet::empty() } else { joined };
                placed = true;
            }
        }
        if placed {
            groups.retain(|group| !group.is_empty());
        } else {
            groups.push(joined);
        }
    }
    groups
}

/// The groups with their alternatives (§6.4.2), and the queries in the order they first appear
/// across the request's alternatives. The groups are counted before one alternative is built:
/// the sum of the counts of the groups of two alternatives or more stays within
/// [`MAX_ALTERNATIVES`].
fn alternatives(
    queries: &[Query<'_>],
    sets: Option<&[CredentialSet]>,
) -> Result<(Vec<Group>, Vec<QueryIndex>), Refusal> {
    let Some(sets) = sets else {
        let all: Vec<QueryIndex> = queries.iter().map(Query::index).collect();
        let every = QuerySet::of(all.iter().copied());
        let group = Group {
            queries: every,
            alternatives: vec![every],
        };
        return Ok((vec![group], all));
    };
    let groups = grouped(sets);
    let of = |group: QuerySet| {
        sets.iter()
            .enumerate()
            .filter(move |(_, set)| !named(set).intersection(group).is_empty())
    };
    let mut total = 0_usize;
    for group in &groups {
        total = match count(of(*group).map(|(_, set)| set)) {
            Some(1) => Some(total),
            Some(alternatives) => total.checked_add(alternatives),
            None => None,
        }
        .filter(|total| *total <= MAX_ALTERNATIVES)
        .ok_or_else(|| Refusal::new(DcqlRule::Alternatives))?;
    }
    let mut enumeration = Enumeration::new();
    let mut out = Vec::with_capacity(groups.len());
    for queries in groups {
        out.push(Group {
            queries,
            alternatives: enumeration.run(of(queries)),
        });
    }
    Ok((out, enumeration.order()))
}

/// A query where the Credential Sets first list it: the set's position, then the query's
/// position in the option. An alternative lists its queries in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Listed {
    set: usize,
    offset: usize,
    query: QueryIndex,
}

impl Listed {
    /// The queries of the option of the set at `position`, each at its place in the option.
    fn of(position: usize, option: &[QueryIndex]) -> impl Iterator<Item = Self> {
        option.iter().enumerate().map(move |(offset, query)| Self {
            set: position,
            offset,
            query: *query,
        })
    }
}

/// Queries each listed once, at the first place they came.
struct Firsts {
    seen: QuerySet,
    listed: Vec<Listed>,
}

impl Firsts {
    const fn new() -> Self {
        Self {
            seen: QuerySet::empty(),
            listed: Vec::new(),
        }
    }

    /// Lists each query not listed yet.
    fn add(&mut self, listed: impl IntoIterator<Item = Listed>) {
        for listed in listed {
            if !self.seen.contains(listed.query) {
                self.seen = self.seen.with(listed.query);
                self.listed.push(listed);
            }
        }
    }

    /// Lists no query, and keeps the buffer.
    fn clear(&mut self) {
        self.seen = QuerySet::empty();
        self.listed.clear();
    }
}

/// A set of two choices or more: its position, each choice's listing, and the choice that the
/// current combination takes.
struct Varying {
    position: usize,
    choices: Vec<Vec<Listed>>,
    chosen: usize,
}

/// Where a query first appears across the request's alternatives. The request's alternatives
/// run over the sets of two choices or more, the last set fastest. A query's first alternative
/// takes the query's group at its first combination that names the query, and every other group
/// at its first combination. The fields sort as that enumeration does:
///
/// - `lead`: the position of the first set whose choice is not its first one; `None` in the
///   group's first combination. A later lead comes earlier in the enumeration.
/// - `combination`: the combination's rank in its group. One lead belongs to one group.
/// - `listed`: the query's place in the alternative.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Appearance {
    lead: Option<Reverse<usize>>,
    combination: usize,
    listed: Listed,
}

/// The enumeration of each group's combinations, with buffers that every group reuses.
struct Enumeration {
    fixed: Firsts,
    varying: Vec<Varying>,
    listed: Vec<Listed>,
    seen: FxHashSet<QuerySet>,
    placed: QuerySet,
    appearances: Vec<Appearance>,
}

impl Enumeration {
    fn new() -> Self {
        Self {
            fixed: Firsts::new(),
            varying: Vec::new(),
            listed: Vec::new(),
            seen: FxHashSet::default(),
            placed: QuerySet::empty(),
            appearances: Vec::new(),
        }
    }

    /// The group's alternatives, each once, from its sets with their positions. A set of one
    /// choice adds the same queries to every combination, so the combinations run over the
    /// other sets alone. Each of them has two choices or more, so the sum of their choices stays
    /// within the group's count.
    fn run<'s>(&mut self, sets: impl Iterator<Item = (usize, &'s CredentialSet)>) -> Vec<QuerySet> {
        self.fixed.clear();
        self.varying.clear();
        self.seen.clear();
        for (position, set) in sets {
            match (set.options(), set.need()) {
                ([only], SetNeed::Required) => self.fixed.add(Listed::of(position, only)),
                (options, need) => {
                    let mut choices: Vec<Vec<Listed>> = options
                        .iter()
                        .map(|option| {
                            let mut firsts = Firsts::new();
                            firsts.add(Listed::of(position, option));
                            firsts.listed
                        })
                        .collect();
                    if need == SetNeed::Optional {
                        choices.push(Vec::new());
                    }
                    self.varying.push(Varying {
                        position,
                        choices,
                        chosen: 0,
                    });
                }
            }
        }
        let mut alternatives = Vec::new();
        let mut combination = 0_usize;
        loop {
            alternatives.extend(self.visit(combination));
            if !self.advance() {
                return alternatives;
            }
            combination += 1;
        }
    }

    /// The current combination's alternative when it is new. Records each query's first
    /// appearance.
    fn visit(&mut self, combination: usize) -> Option<QuerySet> {
        self.listed.clear();
        self.listed.extend(self.fixed.listed.iter().copied());
        for set in &self.varying {
            if let Some(choice) = set.choices.get(set.chosen) {
                self.listed.extend(choice.iter().copied());
            }
        }
        self.listed.sort_unstable();
        let lead = self
            .varying
            .iter()
            .find(|set| set.chosen != 0)
            .map(|set| Reverse(set.position));
        let mut alternative = QuerySet::empty();
        for listed in &self.listed {
            if !alternative.contains(listed.query) {
                alternative = alternative.with(listed.query);
                if !self.placed.contains(listed.query) {
                    self.placed = self.placed.with(listed.query);
                    self.appearances.push(Appearance {
                        lead,
                        combination,
                        listed: *listed,
                    });
                }
            }
        }
        self.seen.insert(alternative).then_some(alternative)
    }

    /// Moves to the next combination, the last set fastest. False after the last one.
    fn advance(&mut self) -> bool {
        for set in self.varying.iter_mut().rev() {
            set.chosen += 1;
            if set.chosen < set.choices.len() {
                return true;
            }
            set.chosen = 0;
        }
        false
    }

    /// The queries in the order they first appear across the request's alternatives.
    fn order(mut self) -> Vec<QueryIndex> {
        self.appearances.sort_unstable();
        self.appearances
            .iter()
            .map(|appearance| appearance.listed.query)
            .collect()
    }
}
