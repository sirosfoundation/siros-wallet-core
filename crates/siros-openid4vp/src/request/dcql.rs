//! DCQL (OpenID4VP 1.0 §6): the Credential Queries and Credential Sets of `dcql_query`. The
//! protocol reads `id`, `format`, `multiple`, `require_cryptographic_holder_binding` and
//! `trusted_authorities`; the whole query object goes to its format. Each is read where the
//! request's tree holds it, and each query's text where the request's text holds it.

use serde_json::value::RawValue;

use super::rules::DcqlRule;
use super::sets::{MAX_POSITIONS, QueryIndex};
use crate::ids::{AuthorityType, AuthorityValue, FormatId, QueryId};
use crate::json::{self, Node};
use crate::refusal::Refusal;

/// How many credentials a query takes (§6.1 `multiple`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Multiplicity {
    /// One credential.
    One,
    /// One or more distinct credentials.
    Many,
}

/// Whether the query requires cryptographic holder binding (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HolderBinding {
    /// Required, the default.
    Required,
    /// Waived by the Verifier.
    Waived,
}

/// A Trusted Authorities Query (§6.1.1): a type and the values one of which a credential's
/// issuer must match. Only its parse makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedAuthority<'a> {
    kind: AuthorityType<'a>,
    values: Vec<AuthorityValue<'a>>,
}

/// Whether a selection must satisfy a Credential Set (§6.2 `required`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetNeed {
    /// It must, the default.
    Required,
    /// It need not.
    Optional,
}

/// A Credential Query. [`Request::parse`](super::Request::parse) makes one, its object parsed as
/// JSON with unique member names; [`Query::read_all`] makes those of a `dcql_query` alone.
#[derive(Debug, Clone)]
pub struct Query<'a> {
    index: QueryIndex,
    id: QueryId<'a>,
    format: FormatId<'a>,
    multiple: Multiplicity,
    holder_binding: HolderBinding,
    trusted_authorities: Vec<TrustedAuthority<'a>>,
    object: &'a RawValue,
}

/// A Credential Set Query (§6.2): options of queries, one of which a selection presents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSet {
    options: Vec<Vec<QueryIndex>>,
    need: SetNeed,
}

/// `dcql_query`: the queries, and the Credential Sets when present.
pub(crate) struct Dcql<'a> {
    pub(crate) queries: Vec<Query<'a>>,
    pub(crate) sets: Option<Vec<CredentialSet>>,
}

fn refuse(rule: DcqlRule) -> Refusal {
    Refusal::new(rule)
}

impl<'a> Dcql<'a> {
    /// The query of a `dcql_query`: its text, and its value in the request's tree. More queries
    /// than [`MAX_POSITIONS`] are refused before a query is read.
    pub(crate) fn parse(raw: &'a RawValue, tree: &Node<'a>) -> Result<Self, Refusal> {
        let object = tree
            .as_object()
            .ok_or_else(|| refuse(DcqlRule::NotObject(tree.not_object())))?;
        let credentials = object
            .get("credentials")
            .and_then(Node::as_array)
            .filter(|credentials| !credentials.is_empty())
            .ok_or_else(|| refuse(DcqlRule::Credentials))?;
        if credentials.len() > MAX_POSITIONS {
            return Err(refuse(DcqlRule::TooMany));
        }
        let texts = json::member(raw, "credentials")
            .ok()
            .flatten()
            .and_then(|texts| json::items(texts).ok())
            .filter(|texts| texts.len() == credentials.len())
            .ok_or_else(|| refuse(DcqlRule::Credentials))?;
        let sets = object
            .get("credential_sets")
            .map(|sets| {
                sets.as_array()
                    .filter(|sets| !sets.is_empty())
                    .ok_or_else(|| refuse(DcqlRule::Sets))
            })
            .transpose()?;
        Self::of(
            texts.into_iter().zip(credentials).collect(),
            sets.map(|sets| sets.iter().collect()),
        )
    }

    /// The query of its Credential Queries, each its text and its tree, and its Credential Sets:
    /// one query of a `dcql_query`, or the union of the queries registered scope values stand
    /// for.
    pub(crate) fn of(
        credentials: Vec<(&'a RawValue, &Node<'a>)>,
        sets: Option<Vec<&Node<'a>>>,
    ) -> Result<Self, Refusal> {
        let queries = credentials
            .into_iter()
            .enumerate()
            .map(|(k, (raw, tree))| {
                let index = QueryIndex::new(k).ok_or_else(|| refuse(DcqlRule::TooMany))?;
                Query::parse(index, raw, tree)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(twice) = queries
            .iter()
            .enumerate()
            .find_map(|(k, q)| queries.iter().take(k).find(|earlier| earlier.id == q.id))
        {
            return Err(refuse(DcqlRule::IdTwice {
                id: twice.id.to_string(),
            }));
        }
        let sets = sets
            .map(|sets| {
                sets.into_iter()
                    .map(|set| CredentialSet::parse(set, &queries))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        Ok(Self { queries, sets })
    }
}

impl<'a> Query<'a> {
    /// The identifier.
    #[must_use]
    pub const fn id(&self) -> &QueryId<'a> {
        &self.id
    }

    /// The format, which selects the format plug-in.
    #[must_use]
    pub const fn format(&self) -> &FormatId<'a> {
        &self.format
    }

    /// How many credentials it takes.
    #[must_use]
    pub const fn multiple(&self) -> Multiplicity {
        self.multiple
    }

    /// Whether it requires holder binding.
    #[must_use]
    pub const fn holder_binding(&self) -> HolderBinding {
        self.holder_binding
    }

    /// The Trusted Authorities Queries; empty when absent.
    #[must_use]
    pub fn trusted_authorities(&self) -> &[TrustedAuthority<'a>] {
        &self.trusted_authorities
    }

    /// The query's position in `credentials`.
    #[must_use]
    pub const fn index(&self) -> QueryIndex {
        self.index
    }

    /// The whole query object, for its format.
    #[must_use]
    pub const fn object(&self) -> &'a RawValue {
        self.object
    }

    /// The Credential Queries of `dcql_query` as [`Request::parse`](super::Request::parse) reads
    /// them (§6.1, §6.2), for a Verifier that checks its own query under the wallet's rules.
    ///
    /// # Errors
    ///
    /// The first [`DcqlRule`] the query breaks.
    pub fn read_all(dcql_query: &'a RawValue) -> Result<Vec<Self>, Refusal> {
        let tree = Node::from_raw(dcql_query).map_err(|e| refuse(DcqlRule::NotObject(e)))?;
        Dcql::parse(dcql_query, &tree).map(|dcql| dcql.queries)
    }

    /// The query at `index`: its text, for its format, and its tree.
    fn parse(index: QueryIndex, raw: &'a RawValue, tree: &Node<'a>) -> Result<Self, Refusal> {
        let object = tree
            .as_object()
            .ok_or_else(|| refuse(DcqlRule::QueryNotObject(tree.not_object())))?;
        let text = |name: &str| object.get(name).and_then(Node::string);
        let id = text("id")
            .and_then(|id| QueryId::parse(id).ok())
            .ok_or_else(|| refuse(DcqlRule::QueryId))?;
        let format = text("format")
            .and_then(|format| FormatId::parse(format).ok())
            .ok_or_else(|| {
                refuse(DcqlRule::Format {
                    query: id.to_string(),
                })
            })?;
        let flag = |name: &'static str, absent: bool| match object.get(name) {
            None => Ok(absent),
            Some(Node::Bool(value)) => Ok(*value),
            Some(_) => Err(refuse(DcqlRule::Flag {
                query: id.to_string(),
                name,
            })),
        };
        let multiple = if flag("multiple", false)? {
            Multiplicity::Many
        } else {
            Multiplicity::One
        };
        let holder_binding = if flag("require_cryptographic_holder_binding", true)? {
            HolderBinding::Required
        } else {
            HolderBinding::Waived
        };
        let trusted_authorities = match object.get("trusted_authorities") {
            None => Vec::new(),
            Some(value) => TrustedAuthority::parse_all(value).ok_or_else(|| {
                refuse(DcqlRule::TrustedAuthorities {
                    query: id.to_string(),
                })
            })?,
        };
        Ok(Self {
            index,
            id,
            format,
            multiple,
            holder_binding,
            trusted_authorities,
            object: raw,
        })
    }
}

impl<'a> TrustedAuthority<'a> {
    /// The type.
    #[must_use]
    pub const fn kind(&self) -> &AuthorityType<'a> {
        &self.kind
    }

    /// The values, at least one.
    #[must_use]
    pub fn values(&self) -> &[AuthorityValue<'a>] {
        &self.values
    }

    /// The query, owning its texts.
    #[must_use]
    pub fn into_owned(self) -> TrustedAuthority<'static> {
        TrustedAuthority {
            kind: self.kind.into_owned(),
            values: self
                .values
                .into_iter()
                .map(AuthorityValue::into_owned)
                .collect(),
        }
    }

    fn parse_all(tree: &Node<'a>) -> Option<Vec<Self>> {
        let items = tree.as_array().filter(|items| !items.is_empty())?;
        items.iter().map(Self::parse).collect()
    }

    fn parse(tree: &Node<'a>) -> Option<Self> {
        let kind = AuthorityType::parse(tree.get("type")?.string()?).ok()?;
        let values = tree
            .get("values")?
            .as_array()
            .filter(|values| !values.is_empty())?
            .iter()
            .map(|value| AuthorityValue::parse(value.string()?).ok())
            .collect::<Option<Vec<_>>>()?;
        Some(Self { kind, values })
    }
}

impl CredentialSet {
    /// The set its tree holds; refused at its first fault, reading left to right.
    fn parse(tree: &Node<'_>, queries: &[Query<'_>]) -> Result<Self, Refusal> {
        let malformed = || refuse(DcqlRule::Set);
        let object = tree.as_object().ok_or_else(malformed)?;
        let options = object
            .get("options")
            .and_then(Node::as_array)
            .filter(|options| !options.is_empty())
            .ok_or_else(malformed)?
            .iter()
            .map(|option| {
                option
                    .as_array()
                    .filter(|option| !option.is_empty())
                    .ok_or_else(malformed)?
                    .iter()
                    .map(|id| {
                        let id = id.as_str().ok_or_else(malformed)?;
                        queries
                            .iter()
                            .position(|q| q.id == *id)
                            .and_then(QueryIndex::new)
                            .ok_or_else(|| refuse(DcqlRule::SetQuery { id: id.to_owned() }))
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let need = match object.get("required") {
            None | Some(Node::Bool(true)) => SetNeed::Required,
            Some(Node::Bool(false)) => SetNeed::Optional,
            Some(_) => return Err(malformed()),
        };
        Ok(Self { options, need })
    }

    /// The options, at least one, each at least one query in the Verifier's order.
    #[must_use]
    pub fn options(&self) -> &[Vec<QueryIndex>] {
        &self.options
    }

    /// Whether a selection must satisfy the set.
    #[must_use]
    pub const fn need(&self) -> SetNeed {
        self.need
    }
}
