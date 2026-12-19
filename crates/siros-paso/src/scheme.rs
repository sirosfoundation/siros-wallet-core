//! A transaction data scheme rendered by PaSO's engine: the types it serves, each declared as
//! PaSO metadata the way a PaSO credential declares its `transaction_data_types` (Proof Metadata
//! §3), and rendered by View's generic renderer (View §2-4). [`SchemeProfile`] is its profile.
//! The [`Scheme`] a wallet registers it with states what the scheme sets beyond PaSO's own rules:
//! the types it serves, where their metadata comes from, its label limits, its response members,
//! its request rules ([`Rule`]) and the payload requirements PaSO's metadata cannot state
//! ([`Requirement`]).
//!
//! The metadata document, `{"transaction_data_types": {type: metadata}}`, each metadata in PaSO's
//! form, comes from one of two places ([`Source`]):
//! - the credential's registration, which the wallet writes for each credential that supports the
//!   scheme, and the matcher reads as written;
//! - the deployment, which states it for every credential an entry names.
//!
//! A type's metadata may hold a `payment` parameter (Proof Metadata §3: "Additional parameters MAY
//! be defined"), `{"counterparty": path, "amount": path, "required": [path]}`: the type then
//! presents as PaSO's Payment rulebook presents one, with these claims.
//!
//! PaSO's request rules over its entries hold for the scheme's (Core §3, §7.1, §7.4.1), its
//! entries' members being OpenID4VP's `type`, `credential_ids` and `transaction_data_hashes_alg`
//! and `payload`. PaSO's ad-hoc metadata, its risk signals and its response claims are PaSO's
//! alone.

use siros_explain::Explain;
use siros_i18n::Context;
use siros_openid4vp::claims::Concrete;
use siros_openid4vp::detail;
use siros_openid4vp::hash::{self, HashesAlgRule};
#[cfg(feature = "resolve")]
use siros_openid4vp::host::{Authentication, AuthenticationNeed, ProfileHost};
use siros_openid4vp::ids::{InvalidId, QueryId, TransactionType, TypePrefix};
use siros_openid4vp::json::{Node, Object};
#[cfg(feature = "resolve")]
use siros_openid4vp::plugins::{Answered, FetchedRecord, Members};
use siros_openid4vp::plugins::{
    Attested, Binding, Bound, Build, Carriage, Exclude, Fault, HostedProfile, Member, NoCandidate,
    Profile, ProfileHandle, RegistryBuilder, ViewAdditions,
};
use siros_openid4vp::refusal::{ErrorCode, Refusal, RequestRule};
use siros_openid4vp::request::{Entry, EntryIndex, Multiplicity, Request};
use siros_openid4vp::rows::{Env, HttpsUrl};
use siros_openid4vp::wallet::Credential;
use siros_openid4vp::wallet_metadata::Placement;

use crate::document::{DocumentError, PasoDocument};
use crate::entry::{self, Payload};
#[cfg(feature = "resolve")]
use crate::fault;
use crate::labels::LabelLimits;
use crate::outcome::{NotCompatible, Outcome, Unsupported};
use crate::path::{at, concrete_text};
use crate::render::{ItemBound, TransactionView, Typed};
use crate::rulebook::{Family, PasoType};
use crate::rules::{BindExcluded, EntryPosition};
use crate::{Fetch, KnownResources, PasoFinding, caused, every_match, view};

/// The members a scheme's entry may hold: OpenID4VP's `type`, `credential_ids` and
/// `transaction_data_hashes_alg` (§5.1, B.3.3.1), and `payload` (Core §7.1).
const MEMBERS: [&str; 4] = [
    "type",
    "credential_ids",
    "transaction_data_hashes_alg",
    "payload",
];

/// A rule a scheme sets beyond PaSO's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// Each entry holds `transaction_data_hashes_alg`.
    Hashes,
    /// Accept a single hash name on exactly these transaction types.
    SingletonHashNames(&'static [&'static str]),
    /// A request holds at most one entry of the scheme.
    OneEntry,
    /// Each entry's `credential_ids` holds one id.
    OneCredential,
    /// The queries an entry names take one presentation: their `multiple` is not `true`.
    OnePresentation,
    /// A credential that holds the scheme's metadata answers only a query an entry of the scheme
    /// names: one whose registration holds the document, or every credential for a deployment's
    /// document.
    Reserves,
}

/// The type identifiers a scheme serves, which the registry routes to its profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Types {
    /// Every identifier under the prefix.
    Prefix(&'static str),
    /// The one identifier.
    Exact(&'static str),
}

impl Types {
    /// Whether the scheme serves the type identifier.
    #[must_use]
    pub fn serves(self, kind: &str) -> bool {
        match self {
            Self::Prefix(prefix) => kind.starts_with(prefix),
            Self::Exact(exact) => kind == exact,
        }
    }

    /// Registers a profile of the scheme under its prefix, or for its one type identifier.
    ///
    /// # Errors
    ///
    /// [`InvalidId`]: the prefix or the identifier is none.
    pub fn register<H, P>(
        self,
        builder: &mut RegistryBuilder<H>,
        profile: P,
    ) -> Result<ProfileHandle, InvalidId>
    where
        H: Build,
        P: HostedProfile<H>,
    {
        match self {
            Self::Prefix(prefix) => {
                let prefix = TypePrefix::parse(prefix)?;
                let handle = builder.profile(profile);
                builder.prefix(prefix, handle);
                Ok(handle)
            }
            Self::Exact(kind) => {
                let kind = TransactionType::parse(kind)?;
                let handle = builder.profile(profile);
                builder.exact(kind, handle);
                Ok(handle)
            }
        }
    }
}

/// Where a scheme's metadata document comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The credential's registration holds it under this key; a credential without it supports
    /// none of the scheme's types.
    Registration(&'static str),
    /// The deployment states it, as JSON text, for every credential an entry names.
    Deployment(&'static str),
}

/// What a scheme sets beyond PaSO's own rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheme {
    /// The type identifiers it serves.
    pub types: Types,
    /// Where its metadata document comes from.
    pub source: Source,
    /// The maximum lengths of the labels its metadata writes.
    pub limits: LabelLimits,
    /// The response members of a proof placing members as Key Binding JWT claims; `None` when the
    /// scheme defines none, and no such presentation answers its entries.
    pub claims: Option<&'static [Member]>,
    /// The response members of a proof placing members as elements of a name space; `None` when
    /// the scheme defines none.
    pub elements: Option<&'static [Member]>,
    /// The rules beyond PaSO's.
    pub rules: &'static [Rule],
    /// The payload requirements its metadata cannot state.
    pub requirements: &'static [Requirement],
}

/// A requirement over a type's payload that PaSO's metadata cannot state: its `mandatory` holds
/// unconditionally (Proof Metadata §3.1), and this claim is required only while another claim is
/// present, or absent. A payload that breaks it leaves its entry not compatible (Core §7.4.2
/// step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requirement {
    /// The type identifier.
    pub kind: &'static str,
    /// The claim required, by its member names.
    pub claim: &'static [&'static str],
    /// When the claim is required.
    pub when: Condition,
    /// The clause that states it.
    pub cited: &'static str,
}

/// When a [`Requirement`] holds: while the claim at these member names is present, or absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Condition {
    /// While the claim is present.
    Present(&'static [&'static str]),
    /// While the claim is absent.
    Absent(&'static [&'static str]),
}

/// The concrete path of member names.
fn concrete(keys: &'static [&'static str]) -> Vec<Concrete<'static>> {
    keys.iter()
        .map(|key| Concrete::Key((*key).into()))
        .collect()
}

impl Requirement {
    /// The requirement checked over a payload.
    ///
    /// # Errors
    ///
    /// [`NotCompatible::Required`] for a claim absent while the condition holds;
    /// [`NotCompatible::Mismatch`] for a path that reads a member in a non-object.
    fn check(&self, payload: &Node<'_>) -> Result<(), NotCompatible> {
        let (keys, present) = match self.when {
            Condition::Present(keys) => (keys, true),
            Condition::Absent(keys) => (keys, false),
        };
        let condition = concrete(keys);
        if at(payload, &condition)?.is_some() != present {
            return Ok(());
        }
        let claim = concrete(self.claim);
        if at(payload, &claim)?.is_some() {
            return Ok(());
        }
        Err(NotCompatible::Required {
            claim: concrete_text(&claim),
            condition: concrete_text(&condition),
            present,
            cited: self.cited,
        })
    }
}

impl Scheme {
    /// Whether the scheme sets a rule.
    fn sets(&self, rule: Rule) -> bool {
        self.rules.contains(&rule)
    }

    /// One interpretation of the allowed hash names for request validation,
    /// binding and response construction. The wire entry is always hashed as received.
    #[must_use]
    pub fn hashes<'r>(&self, request: &'r Request<'_>) -> hash::Hashes<'r> {
        let hashes = request.envelope().hashes();
        for rule in self.rules {
            if let Rule::SingletonHashNames(types) = rule {
                return hashes.with_singleton_names(types);
            }
        }
        hashes
    }

    /// The type identifier with the rulebook that renders it: View, or Payment for a type whose
    /// metadata holds a `payment` parameter ([`Typed::scheme`]).
    fn rendered<'k>(kind: &'k str) -> PasoType<'k> {
        PasoType::rendered_by(kind, Family::View)
    }

    /// The scheme's rules a request breaks over its entries, in entry order: for each entry its
    /// position past the first, its `transaction_data_hashes_alg`, its `credential_ids`, then each
    /// query it names that takes several presentations.
    fn refusals(&self, request: &Request<'_>, entries: &[EntryIndex]) -> Vec<Refusal> {
        let hashes = self.hashes(request);
        let own = request
            .indexed_entries()
            .filter(|(index, _)| entries.contains(index));
        let mut out = Vec::new();
        for (position, (at, entry)) in own.enumerate() {
            let at = EntryPosition::of(at);
            if position > 0 && self.sets(Rule::OneEntry) {
                out.push(Refusal::new(SchemeRule::Second { entry: at }));
            }
            if self.sets(Rule::Hashes)
                && entry.members().get("transaction_data_hashes_alg").is_none()
            {
                out.push(Refusal::new(SchemeRule::NoHashes { entry: at }));
            }
            out.extend(
                hash::rule(entry, hashes)
                    .map(|rule| Refusal::new(SchemeRule::Hashes { entry: at, rule })),
            );
            if entry.credential_ids().len() > 1 && self.sets(Rule::OneCredential) {
                out.push(Refusal::new(SchemeRule::CredentialIds { entry: at }));
            }
            if self.sets(Rule::OnePresentation) {
                out.extend(several(request, entry).map(|query| {
                    Refusal::new(SchemeRule::Multiple {
                        query: query.clone().into_owned(),
                    })
                }));
            }
        }
        out
    }
}

/// The ids of the queries the entry names whose `multiple` is `true`.
fn several<'r>(
    request: &'r Request<'_>,
    entry: &'r Entry<'_>,
) -> impl Iterator<Item = &'r QueryId<'r>> {
    request
        .queries()
        .iter()
        .filter(move |query| {
            query.multiple() == Multiplicity::Many
                && entry
                    .credential_ids()
                    .iter()
                    .any(|id| id.as_str() == query.id().as_str())
        })
        .map(|query| query.id())
}

/// A rule of [`Rule`] a request breaks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum SchemeRule {
    /// [`Rule::OneEntry`]: a second entry of the scheme.
    #[error("entry {entry}: a second entry of the scheme")]
    #[explain(id = "scheme.second")]
    Second {
        /// The entry.
        entry: EntryPosition,
    },
    /// [`Rule::Hashes`]: an entry without `transaction_data_hashes_alg`.
    #[error("entry {entry}: no transaction_data_hashes_alg")]
    #[explain(id = "scheme.no_hashes")]
    NoHashes {
        /// The entry.
        entry: EntryPosition,
    },
    /// OpenID4VP B.3.3.1's rule over an entry's `transaction_data_hashes_alg`.
    #[error("entry {entry}: {rule}")]
    #[explain(id = "scheme.hashes")]
    Hashes {
        /// The entry.
        entry: EntryPosition,
        /// The rule.
        #[source]
        rule: HashesAlgRule,
    },
    /// [`Rule::OneCredential`]: `credential_ids` holding more than one id.
    #[error("entry {entry}: credential_ids holds more than one id")]
    #[explain(id = "scheme.credential_ids")]
    CredentialIds {
        /// The entry.
        entry: EntryPosition,
    },
    /// [`Rule::OnePresentation`]: `multiple` true on a query an entry names.
    #[error("query {query}: multiple is true on a query an entry of the scheme names")]
    #[explain(id = "scheme.multiple")]
    Multiple {
        /// The query's id.
        query: QueryId<'static>,
    },
}

impl RequestRule for SchemeRule {
    fn code(&self) -> ErrorCode {
        match self {
            Self::Second { .. } | Self::NoHashes { .. } | Self::CredentialIds { .. } => {
                ErrorCode::INVALID_TRANSACTION_DATA
            }
            Self::Hashes { rule, .. } => rule.code(),
            Self::Multiple { .. } => ErrorCode::INVALID_REQUEST,
        }
    }
}

/// The profile of a [`Scheme`], with the wallet data its registration carries: the https
/// resources the wallet fetched and its View §2 item bound.
#[derive(Debug, Clone)]
pub struct SchemeProfile {
    scheme: Scheme,
    resources: KnownResources,
    bound: ItemBound,
}

impl SchemeProfile {
    /// The profile of the scheme: no resource fetched, the bound 200.
    #[must_use]
    pub const fn new(scheme: Scheme) -> Self {
        Self {
            scheme,
            resources: KnownResources::NONE,
            bound: ItemBound::LEAST,
        }
    }

    /// The profile with what the wallet knows of a resource; the first said of a URL holds.
    #[must_use]
    pub fn with_resource(mut self, url: HttpsUrl, fetch: Fetch) -> Self {
        self.resources.push(url.ascii().to_owned(), fetch);
        self
    }

    /// The profile with another item bound.
    #[must_use]
    pub const fn with_bound(mut self, bound: ItemBound) -> Self {
        self.bound = bound;
        self
    }

    /// The scheme.
    #[must_use]
    pub const fn scheme(&self) -> &Scheme {
        &self.scheme
    }

    /// Registers the profile under the scheme's prefix, or for its one type identifier.
    ///
    /// # Errors
    ///
    /// [`InvalidId`]: the prefix or the identifier is none.
    pub fn register<H>(self, builder: &mut RegistryBuilder<H>) -> Result<ProfileHandle, InvalidId>
    where
        H: Build,
        Self: HostedProfile<H>,
    {
        self.scheme.types.register(builder, self)
    }

    /// The metadata document for the credential: its registration's, or the deployment's; `None`
    /// for a credential whose registration holds none.
    fn document<'c>(&self, credential: &'c Credential<'_>) -> Result<Option<Node<'c>>, Fault> {
        let bytes = match self.scheme.source {
            Source::Registration(key) => credential.document(key),
            Source::Deployment(text) => Some(text.as_bytes()),
        };
        bytes
            .map(|bytes| {
                PasoDocument::json(bytes).map_err(|e| caused(detail!("a scheme's document"), e))
            })
            .transpose()
    }

    /// The document's `transaction_data_types`.
    fn types<'d>(node: &'d Node<'d>) -> Result<&'d Object<'d>, Fault> {
        node.get("transaction_data_types")
            .and_then(Node::as_object)
            .ok_or_else(|| {
                caused(
                    detail!("a scheme's document"),
                    DocumentError::Member {
                        member: "transaction_data_types",
                    },
                )
            })
    }

    /// The metadata `types` lists for a type under the scheme's prefix, parsed under the scheme's
    /// limits; `None` for a type it does not list.
    fn typed<'d>(
        &self,
        types: &'d Object<'d>,
        kind: &'d str,
    ) -> Option<Result<Typed<'d>, Outcome>> {
        let given = types.get(kind).filter(|_| self.scheme.types.serves(kind))?;
        Some(Typed::scheme(
            &Scheme::rendered(kind),
            given,
            self.scheme.limits,
        ))
    }

    /// One entry rendered for a credential with the metadata the scheme's document lists for its
    /// type, the scheme's requirements checked first: the view, or the outcome that keeps the
    /// entry from rendering. The outer error is the wallet's own failure: a document it cannot
    /// read, a text its context does not word.
    ///
    /// # Errors
    ///
    /// A [`Fault`]: the document does not read.
    pub fn rendered(
        &self,
        entry: &Entry<'_>,
        credential: &Credential<'_>,
        env: &Env,
        context: &Context,
    ) -> Result<Result<TransactionView, Outcome>, Fault> {
        let node = self.document(credential)?;
        let types = node.as_ref().map(Self::types).transpose()?;
        self.render(entry, types, env, context)
    }

    /// One entry rendered with the metadata its credential's document lists for its type.
    fn render(
        &self,
        entry: &Entry<'_>,
        types: Option<&Object<'_>>,
        env: &Env,
        context: &Context,
    ) -> Result<Result<TransactionView, Outcome>, Fault> {
        let Some(types) = types else {
            return Ok(Err(Unsupported::NoPasoMetadata.into()));
        };
        let Some(payload) = entry.members().get("payload").and_then(Payload::of) else {
            return Ok(Err(crate::outcome::NotCompatible::PayloadNotObject.into()));
        };
        let kind = entry.kind().as_str();
        let typed = match self.typed(types, kind) {
            Some(Ok(typed)) => typed,
            Some(Err(outcome)) => return Ok(Err(outcome)),
            None => {
                return Ok(Err(Unsupported::NotListed {
                    kind: Scheme::rendered(kind).to_owned_type(),
                }
                .into()));
            }
        };
        for requirement in self
            .scheme
            .requirements
            .iter()
            .filter(|requirement| requirement.kind == kind)
        {
            if let Err(broken) = requirement.check(payload.node()) {
                return Ok(Err(broken.into()));
            }
        }
        view(&typed, payload, env, context, self.bound, &|url: &str| {
            self.resources.resolution(url)
        })
    }
}

impl Profile for SchemeProfile {
    type Finding = PasoFinding;

    /// PaSO's rules over the scheme's entries (Core §3, §7.1, §7.4.1), then the scheme's.
    fn refusals(&self, request: &Request<'_>, entries: &[EntryIndex]) -> Vec<Refusal> {
        let mut out = entry::refusals_of(request, entries, &MEMBERS);
        out.extend(self.scheme.refusals(request, entries));
        out
    }

    fn members(&self, placement: Placement) -> Option<&[Member]> {
        match placement {
            Placement::Claims => self.scheme.claims,
            Placement::NameSpaces => self.scheme.elements,
        }
    }

    /// OpenID4VP §8.4: every entry naming the credential's query binds (`every_match`); a
    /// scheme's types are no PaSO-targeted entries, whose first match is Core §7.4.2's. A
    /// presentation that cannot carry the scheme's response members supports none of its types
    /// (OpenID4VP B.2).
    fn bind(
        &self,
        binding: Binding<'_>,
        env: &Env,
        context: &Context,
    ) -> Result<Bound, NoCandidate> {
        if binding.carriage == Carriage::Uncarried {
            return Err(Exclude::new(BindExcluded::Carriage).into());
        }
        let node = self.document(binding.credential)?;
        let types = node.as_ref().map(Self::types).transpose()?;
        every_match(
            &binding,
            self.scheme.hashes(binding.request),
            &mut |entry| {
                Ok(self
                    .render(entry, types, env, context)?
                    .map(|view| (view, Attested::default())))
            },
        )
    }

    /// [`Rule::Reserves`]: a credential that holds the scheme's metadata.
    fn reserves(
        &self,
        credential: &Credential<'_>,
        _additions: &dyn ViewAdditions,
    ) -> Result<bool, Fault> {
        let holds = match self.scheme.source {
            Source::Registration(key) => credential.document(key).is_some(),
            Source::Deployment(_) => true,
        };
        Ok(self.scheme.sets(Rule::Reserves) && holds)
    }
}

#[cfg(feature = "resolve")]
impl SchemeProfile {
    /// `then` over each of the record's entries with the metadata that rendered it, in entry
    /// order, its answers joined.
    fn each<T>(
        &self,
        record: &Answered<'_>,
        mut then: impl FnMut(&Typed<'_>, &Node<'_>) -> Result<Vec<T>, Fault>,
    ) -> Result<Vec<T>, Fault> {
        let node = self
            .document(record.credential())?
            .ok_or_else(|| fault(detail!("a bound credential without its document")))?;
        let types = Self::types(&node)?;
        let mut out = Vec::new();
        for index in record.entries().entries() {
            let entry = record
                .request()
                .entry(*index)
                .ok_or_else(|| fault(detail!("a record's entry the request lacks")))?;
            let payload = entry
                .members()
                .get("payload")
                .ok_or_else(|| fault(detail!("a bound entry without its payload")))?;
            let typed = self
                .typed(types, entry.kind().as_str())
                .ok_or_else(|| fault(detail!("a bound entry's metadata is gone")))?
                .map_err(|e| caused(detail!("a bound entry's metadata"), e))?;
            out.extend(then(&typed, payload)?);
        }
        Ok(out)
    }

    /// View §3: the https images the record's payloads display that the matcher had not fetched,
    /// in entry order, then in the metadata's claim order.
    ///
    /// # Errors
    ///
    /// The profile cannot read the record's entries or document.
    pub fn wanted(&self, record: &Answered<'_>) -> Result<Vec<HttpsUrl>, Fault> {
        self.each(record, |typed, payload| {
            Ok(crate::phase2::pending(&self.resources, typed, payload)?
                .into_iter()
                .map(|image| image.url)
                .collect())
        })
    }

    /// View §3: each https image the record's payloads display that the matcher had not fetched,
    /// with what the caller fetched; the finding names those whose fetch or verification failed.
    ///
    /// # Errors
    ///
    /// The profile cannot read the record's entries or document, or the caller left a wanted image
    /// unanswered.
    pub fn revalidate(&self, record: &FetchedRecord<'_>) -> Result<Option<PasoFinding>, Fault> {
        let failed = self.each(&record.record(), |typed, payload| {
            let pending = crate::phase2::pending(&self.resources, typed, payload)?;
            crate::phase2::failed(pending, record.resources())
        })?;
        Ok(PasoFinding::of(None, None, None, failed))
    }

    /// The profile knowing the images the findings name as failed fetches: first match then
    /// moves past the entries they rendered.
    #[must_use]
    pub fn informed(&self, findings: &[&PasoFinding]) -> Self {
        let mut informed = self.clone();
        informed.resources.failed(findings);
        informed
    }
}

/// The phase 2 of a scheme whose entries bind OpenID4VP's hashes alone (B.3.3.1); a scheme with
/// its own response members wraps the profile with its own phase 2, as siros-ts12 does. Its
/// metadata's https images are revalidated as PaSO's are (View §3).
#[cfg(feature = "resolve")]
impl<H> ProfileHost<H> for SchemeProfile {
    fn wanted(&self, record: Answered<'_>, _host: &H) -> Result<Vec<HttpsUrl>, Fault> {
        SchemeProfile::wanted(self, &record)
    }

    fn informed(&self, findings: &[&PasoFinding]) -> Self {
        SchemeProfile::informed(self, findings)
    }

    /// The hashes alone ask the End-User's presence.
    fn authentication(&self, _record: Answered<'_>) -> Result<AuthenticationNeed, Fault> {
        Ok(AuthenticationNeed::Presence)
    }

    fn revalidate(
        &self,
        record: FetchedRecord<'_>,
        _host: &H,
    ) -> Result<Option<PasoFinding>, Fault> {
        SchemeProfile::revalidate(self, &record)
    }

    /// `transaction_data_hashes` over the bound entries as received, and
    /// `transaction_data_hashes_alg` when an entry lists algorithms (B.3.3.1).
    fn respond(
        &self,
        record: Answered<'_>,
        _host: &H,
        _authentication: &Authentication,
    ) -> Result<Members, Fault> {
        let request = record.request();
        let entries = record
            .entries()
            .entries()
            .iter()
            .map(|index| {
                request
                    .entry(*index)
                    .ok_or_else(|| fault(detail!("a bound entry the request lacks")))
            })
            .collect::<Result<Vec<_>, Fault>>()?;
        hash::members(&entries, self.scheme.hashes(request))
            .map_err(|e| caused(detail!("B.3.3.1 hashes"), e))
    }
}
