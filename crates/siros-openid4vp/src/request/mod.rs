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

use std::fmt;

use rustc_hash::FxHashSet;
use serde_json::value::RawValue;

use crate::envelope::{Channel, Envelope, NonceError, Signatures};
use crate::ids::{ClientId, ExpectedOrigin, Nonce};
use crate::json;
use crate::refusal::{Refusal, Refused};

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

/// The most alternatives (§6.4.2) a request's Credential Sets allow, before a repeated one is
/// dropped: 1024. OpenID4VP sets no bound; this is the wallet's. Each set's options, and an
/// optional set's "none", multiply the count.
pub const MAX_ALTERNATIVES: usize = 1024;

/// The most heap bytes a request's reading asks for per byte of its text, from the text to its
/// [`Request`], on an allocator that never frees: 99. [`HEAP_BASE`] bytes come on top. The text
/// is an unsigned DC API request's parameters. A signed request's payload holds 3 parameter bytes
/// per 4 bytes of text. A vector that grows by doubling from four slots asks for at most four
/// slots per item.
///
/// - The reading of the parameters keeps a byte per open level: 4, as for the reader.
/// - An escaped string decodes at most twice, 5 bytes per byte each time. A query field, an
///   authority value, an origin or an entry copies the decoded text once more: 11.
/// - A parameter takes four slots of the parameters' `RawObject` and four of their tree's object.
///   It takes a slot of each sorted name list. A member and its separator take 5 bytes: 84.
///
/// Every other value asks for less per byte:
///
/// - An array item asks for 64 and a nested member for 48, as for the reader.
/// - An authority value or an origin adds four slots of its list: 75 per byte of `"",`.
/// - An option and its first id add four slots of the set's options and the first slot of its
///   id list: 60 per byte of `["q"],`.
/// - An entry decodes 4 bytes to 3. A decoded byte asks for at most 87: its reading's 4 and 5, 75
///   for an id of `credential_ids`, and 3 for the decoding buffer and the copies. With the entry's
///   slots, an entry asks for at most 78 per byte.
/// - A refusal quotes a refused routing value in Python's form and in JSON, in doubled buffers. A
///   2-byte item asks for its slot's 64 and its quoting's 6. A longer item asks for less per byte.
pub const HEAP_PER_BYTE: usize = 4 + 11 + PARAMETER_PER_BYTE;

/// The heap a parameter asks for per byte: 84.
const PARAMETER_PER_BYTE: usize = (4 * size_of::<(std::borrow::Cow<'static, str>, &RawValue)>()
    + 4 * size_of::<json::Member<'static>>()
    + 2 * size_of::<&str>())
.div_ceil(5);

const _: () = assert!(4 * size_of::<json::Node<'static>>() <= 2 * PARAMETER_PER_BYTE);
const _: () = assert!(
    4 * (size_of::<json::Node<'static>>() + size_of::<crate::ids::AuthorityValue<'static>>())
        <= 3 * PARAMETER_PER_BYTE
);
const _: () = assert!(
    4 * (size_of::<json::Node<'static>>() + size_of::<ExpectedOrigin<'static>>())
        <= 3 * PARAMETER_PER_BYTE
);

/// The heap bytes a request's reading asks for once, whatever its length:
///
/// - its queries, at most [`MAX_POSITIONS`], and their texts, four slots each;
/// - the scratch of the two readings of `dcql_query`, each at most twice [`json::MAX_DEPTH`];
/// - the options of the sets of more than one choice, at most [`MAX_ALTERNATIVES`], each with its
///   slot and its listing of at most [`MAX_POSITIONS`] queries;
/// - the listing of the sets of one choice, and the buffer of each alternative's listing;
/// - the alternatives, at most [`MAX_ALTERNATIVES`], each with its slot, its queries and its
///   place in the table of those seen;
/// - the envelope's shared state and its routing refusals.
pub const HEAP_BASE: usize =
    4 * MAX_POSITIONS * (size_of::<Query<'static>>() + size_of::<&RawValue>())
        + 2 * 2 * json::MAX_DEPTH
        + MAX_ALTERNATIVES * (3 * size_of::<Vec<Listed>>() + LISTING)
        + LISTING
        + 4 * MAX_POSITIONS * (1 + MAX_ALTERNATIVES.ilog2() as usize) * size_of::<Listed>()
        + MAX_ALTERNATIVES
            * (4 * size_of::<Alternative>() + 2 * MAX_POSITIONS + 4 * (size_of::<QuerySet>() + 1))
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

/// One combination of Credential Queries the Credential Sets allow (§6.4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alternative {
    queries: Vec<QueryIndex>,
    set: QuerySet,
}

impl Alternative {
    fn of(queries: Vec<QueryIndex>) -> Self {
        Self {
            set: QuerySet::of(queries.iter().copied()),
            queries,
        }
    }

    /// The queries in set order then option order, each once.
    #[must_use]
    pub fn queries(&self) -> &[QueryIndex] {
        &self.queries
    }

    /// The same queries as a set.
    #[must_use]
    pub const fn set(&self) -> QuerySet {
        self.set
    }
}

/// A request: its protocol parameters parsed from its envelope, its entries decoded (rule C0),
/// its alternatives computed. The rules that need the plug-ins run when the matcher accepts it.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    envelope: Envelope<'a>,
    nonce: Nonce<'a>,
    client_metadata: Option<&'a RawValue>,
    expected_origins: Vec<ExpectedOrigin<'a>>,
    queries: Vec<Query<'a>>,
    sets: Option<Vec<CredentialSet>>,
    entries: Vec<Entry<'a>>,
    alternatives: Vec<Alternative>,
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
    /// alternatives; `nonce` absent, or N1 not URL-safe ASCII;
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
                    .flat_map(|entry| entry.credentials.iter().map(|(raw, tree)| (*raw, tree)))
                    .collect();
                let sets: Vec<_> = entries.iter().flat_map(|entry| &entry.sets).collect();
                dcql::Dcql::of(credentials, (!sets.is_empty()).then_some(sets))
            }
            None => match (parameters.raw("dcql_query"), parameters.json("dcql_query")) {
                (Some(raw), Some(tree)) => dcql::Dcql::parse(raw, tree),
                _ => return Err(structure(StructureRule::DcqlAbsent)),
            },
        }
        .map_err(Refused::one)?;
        let alternatives =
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
        let mut query_order = Vec::new();
        for query in alternatives.iter().flat_map(Alternative::queries) {
            if !query_order.contains(query) {
                query_order.push(*query);
            }
        }
        Ok(Self {
            envelope: envelope.clone(),
            nonce,
            client_metadata: parameters.raw("client_metadata"),
            expected_origins,
            queries: dcql.queries,
            sets: dcql.sets,
            entries,
            alternatives,
            query_order,
        })
    }

    /// The envelope the request was read from: its channel, its signatures, its routing.
    #[must_use]
    pub const fn envelope(&self) -> &Envelope<'a> {
        &self.envelope
    }

    /// The JWS text of a signed request, compact or JSON.
    #[must_use]
    pub fn request_object(&self) -> Option<&'a str> {
        match self.envelope.signatures() {
            Signatures::Unsigned => None,
            Signatures::One { jws, .. } => Some(jws.text()),
            Signatures::Many(signers) => Some(signers.jws().text()),
        }
    }

    /// The `client_id` of a Request Object; `None` for an unsigned and a multisigned DC API
    /// request.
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

    /// The alternatives (§6.4.2): every required set satisfied by one option, every optional set
    /// by one option or none; ordered by sets in array order, options in array order, an
    /// optional set's "none" last. Without Credential Sets, the one alternative of every query.
    #[must_use]
    pub fn alternatives(&self) -> &[Alternative] {
        &self.alternatives
    }

    /// The alternatives as sets.
    #[must_use]
    pub fn alternative_sets(&self) -> Vec<QuerySet> {
        self.alternatives.iter().map(Alternative::set).collect()
    }

    /// The queries in the order they first appear across the alternatives.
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

/// The number of alternatives the sets allow before a repeated one is dropped: the product of
/// each set's options, an optional set's "none" among them. `None` past `usize`.
fn combinations(sets: &[CredentialSet]) -> Option<usize> {
    sets.iter().try_fold(1_usize, |count, set| {
        let none = usize::from(set.need() == SetNeed::Optional);
        count.checked_mul(set.options().len().checked_add(none)?)
    })
}

/// The alternatives (§6.4.2), counted before they are built. A set of one choice adds the same
/// queries to every alternative, so the enumeration runs over the other sets alone. Each of them
/// has at least two choices, so the sum of their choices stays within their product,
/// [`MAX_ALTERNATIVES`]. One buffer holds each alternative's listing in turn.
fn alternatives(
    queries: &[Query<'_>],
    sets: Option<&[CredentialSet]>,
) -> Result<Vec<Alternative>, Refusal> {
    let all = || queries.iter().map(Query::index).collect::<Vec<_>>();
    let Some(sets) = sets else {
        return Ok(vec![Alternative::of(all())]);
    };
    if combinations(sets).is_none_or(|count| count > MAX_ALTERNATIVES) {
        return Err(Refusal::new(DcqlRule::Alternatives));
    }
    let mut fixed = Firsts::new();
    let mut varying: Vec<Vec<Vec<Listed>>> = Vec::new();
    for (position, set) in sets.iter().enumerate() {
        match (set.options(), set.need()) {
            ([only], SetNeed::Required) => fixed.add(Listed::of(position, only)),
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
                varying.push(choices);
            }
        }
    }
    let mut seen: FxHashSet<QuerySet> = FxHashSet::default();
    let mut out: Vec<Alternative> = Vec::new();
    let mut listed: Vec<Listed> = Vec::new();
    each_combination(&varying, &mut Vec::new(), &mut |chosen| {
        listed.clear();
        listed.extend(
            fixed
                .listed
                .iter()
                .chain(chosen.iter().copied().flatten())
                .copied(),
        );
        listed.sort_unstable();
        let alternative = Alternative::of(Firsts::queries(&listed));
        if seen.insert(alternative.set) {
            out.push(alternative);
        }
    });
    Ok(out)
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

    /// The queries of a listing in its order, each at its first place.
    fn queries(listed: &[Listed]) -> Vec<QueryIndex> {
        let mut seen = QuerySet::empty();
        listed
            .iter()
            .filter_map(|listed| {
                let first = !seen.contains(listed.query);
                seen = seen.with(listed.query);
                first.then_some(listed.query)
            })
            .collect()
    }
}

/// Calls `visit` with one choice of each set in `varying`, in odometer order: the last set
/// changes fastest. Each set holds two choices or more, so the recursion is as deep as the
/// count's binary logarithm at most.
fn each_combination<'c>(
    varying: &'c [Vec<Vec<Listed>>],
    chosen: &mut Vec<&'c [Listed]>,
    visit: &mut impl FnMut(&[&'c [Listed]]),
) {
    match varying.split_first() {
        None => visit(chosen),
        Some((choices, rest)) => {
            let depth = chosen.len();
            for choice in choices {
                chosen.truncate(depth);
                chosen.push(choice);
                each_combination(rest, chosen, visit);
            }
            chosen.truncate(depth);
        }
    }
}
