//! A PaSO `transaction_data` entry (Core §7.1, Proof Metadata §5.1, OpenID4VP §5.1) and the
//! rules PaSO sets on a request carrying its entries (Core §3, §7.1, §7.4.1).

use siros_explain::Explain;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::refusal::Refusal;

use siros_openid4vp::jose::JwsError;

use crate::adhoc::AdhocFailure;
use crate::outcome::NotCompatible;
use crate::rulebook::PasoType;
use crate::rules::{EntryPosition, PasoRule};
use siros_openid4vp::request::{Entry, EntryIndex, QueryIndex, QuerySet, Request, factor, project};

/// The members a PaSO entry may hold: OpenID4VP's `type` and `credential_ids`, Core §7.1's
/// `payload`, Proof Metadata §5.1's `metadata`.
const MEMBERS: [&str; 4] = ["type", "credential_ids", "payload", "metadata"];

/// A PaSO entry's `payload`: a JSON object.
#[derive(Debug, Clone, Copy)]
pub struct Payload<'e> {
    node: &'e Node<'static>,
    object: &'e Object<'static>,
}

impl<'e> Payload<'e> {
    /// The payload of a value that is an object.
    #[must_use]
    pub fn of(node: &'e Node<'static>) -> Option<Self> {
        match node {
            Node::Object(object) => Some(Self { node, object }),
            _ => None,
        }
    }

    /// The payload as a JSON value.
    #[must_use]
    pub const fn node(self) -> &'e Node<'static> {
        self.node
    }

    /// The payload's members.
    #[must_use]
    pub const fn object(self) -> &'e Object<'static> {
        self.object
    }
}

/// A member of a PaSO entry that breaks Core §7.1, Proof Metadata §5.1 or OpenID4VP §5.1.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum EntryRule {
    /// A member none of the three specifications defines.
    #[error("unknown member {member} (OpenID4VP §5.1)")]
    #[explain(id = "entry.unknown_member")]
    UnknownMember {
        /// The member as written.
        member: String,
    },
    /// `payload` is absent or no object.
    #[error("payload is not a JSON object (Core §7.1)")]
    #[explain(id = "entry.payload_not_object")]
    PayloadNotObject,
    /// `metadata` is no string.
    #[error("metadata is not a string (Proof Metadata §5.1)")]
    #[explain(id = "entry.metadata_not_string")]
    MetadataNotString,
}

/// A PaSO entry: its type, its payload, and the ad-hoc metadata JWT it may carry.
#[derive(Debug, Clone)]
pub(crate) struct PasoEntry<'e> {
    /// The type identifier.
    pub(crate) kind: PasoType<'e>,
    /// The payload.
    pub(crate) payload: Payload<'e>,
    /// The ad-hoc metadata JWT (Proof Metadata §5.1), as received.
    pub(crate) metadata: Option<&'e str>,
}

impl<'e> PasoEntry<'e> {
    /// The entry as its rendering reads it: the payload an object (Core §7.1), the ad-hoc
    /// metadata, when present, a string (Proof Metadata §5.1); a member it does not read takes
    /// no part. A payload that is no object makes the entry not compatible; ad-hoc metadata that
    /// is no string is no compact JWS (§5.3).
    pub(crate) fn read(entry: &'e Entry<'e>, kind: PasoType<'e>) -> Result<Self, NotCompatible> {
        let members = entry.members();
        let payload = members
            .get("payload")
            .and_then(Payload::of)
            .ok_or(NotCompatible::PayloadNotObject)?;
        let metadata = match members.get("metadata") {
            None => None,
            Some(Node::String(jwt)) => Some(jwt.as_ref()),
            Some(_) => return Err(AdhocFailure::Jws(JwsError::Structure).into()),
        };
        Ok(Self {
            kind,
            payload,
            metadata,
        })
    }
}

/// The member rules an entry breaks, in order: each member outside `known` in member order, then
/// the payload's rule, then the metadata's.
fn broken(entry: &Entry<'_>, known: &[&str]) -> Vec<EntryRule> {
    let members = entry.members();
    let unknown = members
        .names()
        .filter(|name| !known.contains(name))
        .map(|name| EntryRule::UnknownMember {
            member: name.to_owned(),
        });
    let payload = members
        .get("payload")
        .and_then(Payload::of)
        .is_none()
        .then_some(EntryRule::PayloadNotObject);
    let metadata = members
        .get("metadata")
        .filter(|metadata| known.contains(&"metadata") && metadata.as_str().is_none())
        .map(|_| EntryRule::MetadataNotString);
    unknown.chain(payload).chain(metadata).collect()
}

/// The rules PaSO sets on a request over its own entries, in order: the request is signed
/// (Core §3); each entry's members (Core §7.1, Proof Metadata §5.1, OpenID4VP §5.1); the
/// alternatives involving its entries' queries are transposable, and those queries sit in one
/// credential set (Core §7.4.1).
#[must_use]
pub fn refusals(request: &Request<'_>, entries: &[EntryIndex]) -> Vec<Refusal> {
    refusals_of(request, entries, &MEMBERS)
}

/// [`refusals`] over entries whose members are `known`.
pub(crate) fn refusals_of(
    request: &Request<'_>,
    entries: &[EntryIndex],
    known: &[&str],
) -> Vec<Refusal> {
    let mut out = Vec::new();
    if request.request_object().is_none() {
        out.push(Refusal::new(PasoRule::Unsigned));
    }
    let own: Vec<(EntryIndex, &Entry<'_>)> = request
        .indexed_entries()
        .filter(|(index, _)| entries.contains(index))
        .collect();
    for (index, entry) in &own {
        out.extend(broken(entry, known).into_iter().map(|rule| {
            Refusal::new(PasoRule::Entry {
                entry: EntryPosition::of(*index),
                rule,
            })
        }));
    }
    let named: QuerySet = request
        .indexed_queries()
        .filter(|(_, query)| {
            own.iter().any(|(_, entry)| {
                entry
                    .credential_ids()
                    .iter()
                    .any(|id| query.id().as_str() == id.as_str())
            })
        })
        .map(|(index, _)| index)
        .collect();
    if coupled(request, named) {
        out.push(Refusal::new(PasoRule::Coupled));
    }
    let holding = request.sets().map_or(0, |sets| {
        sets.iter()
            .filter(|set| {
                set.options()
                    .iter()
                    .flatten()
                    .any(|query| named.contains(*query))
            })
            .count()
    });
    if holding > 1 {
        out.push(Refusal::new(PasoRule::Sets));
    }
    out
}

/// Whether some block of the family's finest factoring has an option of two queries or more.
fn joins(family: &[QuerySet], order: &[QueryIndex]) -> bool {
    factor(family, order)
        .into_iter()
        .any(|block| project(family, block).iter().any(|option| option.len() > 1))
}

/// Whether the alternatives involving the `named` queries are not transposable (Core §7.4.1):
/// a block of their finest factoring has an option of two queries or more. An alternative joins
/// one alternative of each group, and it involves a named query when one of those does.
///
/// - No group's alternative involves one: no alternative does.
/// - One group's alternatives involve one: the alternatives are that group's involving ones
///   times every other group's. The finest factoring of a product over disjoint queries joins
///   the finest factorings of its terms.
/// - Several groups' alternatives involve one, and every alternative of one of those groups
///   does: every alternative involves one.
/// - Otherwise two groups each hold an alternative that involves one and an alternative that
///   involves none. Then some block has an option of two queries or more. Else the product of
///   the blocks would join parts of two involving alternatives into one that involves none.
fn coupled(request: &Request<'_>, named: QuerySet) -> bool {
    let order = request.query_order();
    let groups = request.groups();
    let involved: Vec<(usize, Vec<QuerySet>)> = groups
        .iter()
        .map(|group| {
            group
                .alternatives()
                .iter()
                .copied()
                .filter(|alternative| !alternative.intersection(named).is_empty())
                .collect::<Vec<_>>()
        })
        .enumerate()
        .filter(|(_, involving)| !involving.is_empty())
        .collect();
    let any_group = |except: Option<usize>| {
        groups
            .iter()
            .enumerate()
            .any(|(k, group)| Some(k) != except && joins(group.alternatives(), order))
    };
    match involved.as_slice() {
        [] => false,
        [(only, involving)] => joins(involving, order) || any_group(Some(*only)),
        several
            if several.iter().any(|(k, involving)| {
                groups
                    .get(*k)
                    .is_some_and(|group| group.alternatives().len() == involving.len())
            }) =>
        {
            any_group(None)
        }
        _ => true,
    }
}
