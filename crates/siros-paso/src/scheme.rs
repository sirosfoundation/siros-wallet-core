//! A transaction data scheme rendered by PaSO's engine: the types under the scheme's own prefix,
//! each declared by a credential's registration document as PaSO metadata, the way a PaSO
//! credential declares its `transaction_data_types` (Proof Metadata §3), and rendered by View's
//! generic renderer (View §2-4). [`SchemeProfile`] is its profile. The [`Scheme`] a wallet registers
//! it with states what the scheme sets beyond PaSO's own rules: its prefix, its document key, its
//! label limits, its response members, its request rules ([`Rule`]) and the types it presents as
//! payments ([`SchemePayment`]).
//!
//! The document a credential's registration holds under [`Scheme::document`]:
//! `{"transaction_data_types": {type: metadata}}`, each metadata in PaSO's form. The wallet writes
//! it for each credential that supports the scheme; the matcher reads it as written.
//!
//! PaSO's request rules over its entries hold for the scheme's (Core §3, §7.1, §7.4.1), its
//! entries' members being OpenID4VP's `type`, `credential_ids` and `transaction_data_hashes_alg`
//! and `payload`. PaSO's ad-hoc metadata, its risk signals and its response claims are PaSO's
//! alone.

use siros_explain::Explain;
use siros_i18n::Context;
use siros_openid4vp::detail;
use siros_openid4vp::hash::{self, HashesAlgRule};
use siros_openid4vp::ids::{InvalidId, QueryId, TypePrefix};
use siros_openid4vp::json::{Node, Object};
#[cfg(feature = "resolve")]
use siros_openid4vp::plugins::{Answered, FetchedRecord};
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
use crate::outcome::{Outcome, Unsupported};
use crate::render::{ItemBound, TransactionView, Typed};
use crate::rulebook::{Family, PasoType, PaymentClaims};
use crate::rules::{BindExcluded, EntryPosition};
use crate::{Fetch, KnownResources, PasoFinding, caused, first_match, view};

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
    /// A request holds at most one entry of the scheme.
    OneEntry,
    /// Each entry's `credential_ids` holds one id.
    OneCredential,
    /// The queries an entry names take one presentation: their `multiple` is not `true`.
    OnePresentation,
    /// A credential whose registration holds the scheme's document answers only a query an
    /// entry of the scheme names.
    Reserves,
}

/// What a scheme sets beyond PaSO's own rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheme {
    /// The prefix of the scheme's type identifiers, under which the registry routes its entries.
    pub prefix: &'static str,
    /// The key of the document a credential's registration holds for the scheme.
    pub document: &'static str,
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
    /// The types that present as a payment, rendered by PaSO's Payment rulebook; every other type
    /// by View's generic renderer.
    pub payments: &'static [SchemePayment],
}

/// A scheme's type that presents as a payment, with its claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemePayment {
    /// The type identifier.
    pub kind: &'static str,
    /// Its counterparty, its amount, and the claims its payload holds.
    pub claims: PaymentClaims,
}

impl Scheme {
    /// Whether the scheme sets a rule.
    fn sets(&self, rule: Rule) -> bool {
        self.rules.contains(&rule)
    }

    /// The type identifier with the rulebook that renders it: Payment for a type of
    /// [`Scheme::payments`], else View.
    fn rendered<'k>(&self, kind: &'k str) -> PasoType<'k> {
        let family = self
            .payments
            .iter()
            .find(|payment| payment.kind == kind)
            .map_or(Family::View, |payment| Family::Payment(payment.claims));
        PasoType::rendered_by(kind, family)
    }

    /// The scheme's rules a request breaks over its entries, in entry order: for each entry its
    /// position past the first, its `transaction_data_hashes_alg`, its `credential_ids`, then each
    /// query it names that takes several presentations.
    fn refusals(&self, request: &Request<'_>, entries: &[EntryIndex]) -> Vec<Refusal> {
        let hashes = request.envelope().hashes();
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

    /// Registers the profile under the scheme's prefix.
    ///
    /// # Errors
    ///
    /// [`InvalidId`]: the prefix is none.
    pub fn register<H>(self, builder: &mut RegistryBuilder<H>) -> Result<ProfileHandle, InvalidId>
    where
        H: Build,
        Self: HostedProfile<H>,
    {
        let prefix = TypePrefix::parse(self.scheme.prefix)?;
        let handle = builder.profile(self);
        builder.prefix(prefix, handle);
        Ok(handle)
    }

    /// The credential's document, `None` for a credential without one.
    fn document<'c>(&self, credential: &'c Credential<'_>) -> Result<Option<Node<'c>>, Fault> {
        credential
            .document(self.scheme.document)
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
        let given = types
            .get(kind)
            .filter(|_| kind.starts_with(self.scheme.prefix))?;
        Some(Typed::scheme(
            &self.scheme.rendered(kind),
            given,
            self.scheme.limits,
        ))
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
        match self.typed(types, kind) {
            Some(Ok(typed)) => view(&typed, payload, env, context, self.bound, &|url: &str| {
                self.resources.resolution(url)
            }),
            Some(Err(outcome)) => Ok(Err(outcome)),
            None => Ok(Err(Unsupported::NotListed {
                kind: self.scheme.rendered(kind).to_owned_type(),
            }
            .into())),
        }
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

    /// Core §7.4.2 steps 2-3: the first entry in array order that renders for the credential; a
    /// locale failure excludes the credential (View §4). A presentation that cannot carry the
    /// scheme's response members supports none of its types (OpenID4VP B.2).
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
        first_match(&binding, &mut |entry| {
            Ok(self
                .render(entry, types, env, context)?
                .map(|view| (view, Attested::default())))
        })
    }

    /// [`Rule::Reserves`]: a credential whose registration holds the scheme's document.
    fn reserves(
        &self,
        credential: &Credential<'_>,
        _additions: &dyn ViewAdditions,
    ) -> Result<bool, Fault> {
        Ok(self.scheme.sets(Rule::Reserves) && credential.document(self.scheme.document).is_some())
    }
}

#[cfg(feature = "resolve")]
impl SchemeProfile {
    /// The record's one entry with the metadata that rendered it, passed on.
    fn read<T>(
        &self,
        record: &Answered<'_>,
        then: impl FnOnce(&Typed<'_>, &Node<'_>) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        let [index] = record.entries().entries() else {
            return Err(fault(detail!("a scheme's record authorizes one entry")));
        };
        let entry = record
            .request()
            .entry(*index)
            .ok_or_else(|| fault(detail!("a record's entry the request lacks")))?;
        let payload = entry
            .members()
            .get("payload")
            .ok_or_else(|| fault(detail!("a bound entry without its payload")))?;
        let node = self
            .document(record.credential())?
            .ok_or_else(|| fault(detail!("a bound credential without its document")))?;
        let typed = self
            .typed(Self::types(&node)?, entry.kind().as_str())
            .ok_or_else(|| fault(detail!("a bound entry's metadata is gone")))?
            .map_err(|e| caused(detail!("a bound entry's metadata"), e))?;
        then(&typed, payload)
    }

    /// View §3: the https images the record's payload displays that the matcher had not fetched,
    /// in the metadata's claim order.
    ///
    /// # Errors
    ///
    /// The profile cannot read the record's entry or document.
    pub fn wanted(&self, record: &Answered<'_>) -> Result<Vec<HttpsUrl>, Fault> {
        self.read(record, |typed, payload| {
            Ok(crate::phase2::pending(&self.resources, typed, payload)?
                .into_iter()
                .map(|image| image.url)
                .collect())
        })
    }

    /// View §3: each https image the record's payload displays that the matcher had not fetched,
    /// with what the caller fetched; the finding names those whose fetch or verification failed.
    ///
    /// # Errors
    ///
    /// The profile cannot read the record's entry or document, or the caller left a wanted image
    /// unanswered.
    pub fn revalidate(&self, record: &FetchedRecord<'_>) -> Result<Option<PasoFinding>, Fault> {
        self.read(&record.record(), |typed, payload| {
            let pending = crate::phase2::pending(&self.resources, typed, payload)?;
            let failed = crate::phase2::failed(pending, record.resources())?;
            Ok(PasoFinding::of(None, None, None, failed))
        })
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
