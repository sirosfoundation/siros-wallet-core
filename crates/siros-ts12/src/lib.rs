//! The TS12 transaction data profile for the SIROS wallet core: `urn:eudi:sca:payment:1` and
//! `urn:eudi:sca:login_risk_transaction:1`, as a [`Profile`] the core's registry holds under
//! `urn:eudi:sca:`. It reads TS12's wire, writes TS12's Key Binding JWT claims and renders through
//! siros-paso's engine. A clause TS12 defines exactly keeps TS12's behaviour, one it leaves loose
//! takes PaSO's rule, and a mechanism it does not define is unsupported: an issuer's JSON Schema,
//! bracket-path integrity claims, `extends` of transaction data types.
//!
//! - TS12 §4.1: the registration document, composed at issuance ([`document`]).
//! - TS12 §4.3: the typed payloads ([`payload`]).
//! - TS12 §3.3: the display rules, translated into PaSO's metadata ([`translate`]), which
//!   siros-paso's renderer shows.
#![cfg_attr(
    feature = "resolve",
    doc = "- TS12 §3.6: the `amr` claim ([`mod@amr`])."
)]
#![cfg_attr(
    not(feature = "resolve"),
    doc = "- TS12 §3.6: the `amr` claim (`amr`, with the feature `resolve`)."
)]
//!
//! The profile registered in a build with `resolve`, whose host holds a platform and siros-paso's
//! `RandomIds`:
//!
//! ```
//! # #[cfg(feature = "resolve")] {
//! use siros_syntax::{AllOf, checked};
//! use siros_openid4vp::hash::Sha2;
//! use siros_openid4vp::host::Platform;
//! use siros_openid4vp::plugins::Registry;
//! use siros_paso::{RandomIds, TestRandomIds};
//! use siros_testkit::TestPlatform;
//! use siros_ts12::{AttestationType, Ts12Profile};
//!
//! siros_testkit::test_host! {
//!     #[derive(Debug, Clone, Default)]
//!     struct Host {
//!         handles { platform: TestPlatform => Platform, random_ids: TestRandomIds => RandomIds }
//!         zero_sized {}
//!         optional {}
//!         lacks {}
//!     }
//! }
//!
//! const IBAN: AttestationType = checked!(AttestationType, "https://example.com/sca-iban");
//! let mut builder = Registry::<Host>::builder();
//! builder.hash(Sha2::Sha256);
//! Ts12Profile::new(AllOf::one(IBAN)).register(&mut builder);
//! assert!(builder.build().is_ok());
//! # }
//! ```
//!
//! # Features
//!
//! - `resolve` (default): phase 2: the https logo's revalidation, the authentication need and the
//!   Key Binding JWT's claims.
//! - `styled` (default): siros-paso's `styled`, a `mini_markdown` label's emphasis, strong and
//!   underline spans. A matcher build leaves it out.

#![forbid(unsafe_code)]
#![deny(missing_docs, unused_must_use, unused_results)]
#![deny(
    clippy::let_underscore_must_use,
    clippy::let_underscore_untyped,
    clippy::disallowed_types
)]
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

#[cfg(feature = "resolve")]
pub mod amr;
pub mod document;
pub mod field;
pub mod payload;
#[cfg(feature = "resolve")]
mod phase2;
mod rules;
pub mod translate;

use std::error::Error;

use siros_explain::Explain;
use siros_i18n::{CatalogError, Context};
use siros_openid4vp::detail;
use siros_openid4vp::ids::TypePrefix;
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::{
    Attested, Binding, Bound, BoundEntries, Build, Carriage, Detail, Exclude, Exclusion, Fault,
    HostedProfile, Member, NoCandidate, Profile, ProfileHandle, RegistryBuilder, ViewAdditions,
};
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::{Entry, EntryIndex, Request};
use siros_openid4vp::rows::{Env, HttpsUrl};
use siros_openid4vp::wallet::Credential;
use siros_openid4vp::wallet_metadata::Placement;
use siros_paso::Fetch;
use siros_paso::entry::Payload;
use siros_paso::image::{ImageFailure, Resolution};
use siros_paso::label_limit;
use siros_paso::labels::LabelLimits;
use siros_paso::outcome::Outcome;
use siros_paso::render::{self, ItemBound, Typed};
use siros_paso::value::Kinds;
use siros_syntax::{AllOf, Keyed};

#[cfg(feature = "resolve")]
pub use amr::{AmrCategory, AmrMethod, amr};
pub use document::{
    BuiltInEntry, Category, ComposeError, ComposedDocument, DOCUMENT, FetchedDocument,
    Ts12Document, Ts12Type, TwinnedMember, TypeEntry,
};
pub use field::FieldPath;
pub use payload::{
    DataUrl, DateForm, Expected, Integrity, Logo, MaxChars, PayloadRefusal, Ts12Payload,
};
pub use rules::{Ts12Excluded, Ts12Rule};
pub use translate::{Ts12Unsupported, paso_metadata};

use crate::translate::labels_for;

siros_explain::scope!("ts12");

/// The profile's fault: the wallet's data it cannot read, or a module that broke its contract.
#[derive(Debug, thiserror::Error, Explain)]
#[error("{detail}")]
#[explain(id = "fault")]
struct Ts12Fault {
    /// What failed, for the log.
    #[explain(skip)]
    detail: Detail,
    /// The error that caused it.
    #[source]
    cause: Option<Box<dyn Error + Send + Sync>>,
}

/// The profile's fault, its log line written by `detail`.
pub(crate) fn fault(detail: Detail) -> Fault {
    Fault::new(Ts12Fault {
        detail,
        cause: None,
    })
}

/// The profile's fault caused by an error, its log line written by `detail`.
pub(crate) fn caused(detail: Detail, cause: impl Error + Send + Sync + 'static) -> Fault {
    Fault::new(Ts12Fault {
        detail,
        cause: Some(Box::new(cause)),
    })
}

/// The prefix the profile registers under.
const PREFIX: TypePrefix<'static> = siros_syntax::checked!(TypePrefix, "urn:eudi:sca:");

/// TS12 §3.3.3's limits; claim labels under PaSO's (Proof Metadata §3.3).
pub const LIMITS: LabelLimits = LabelLimits {
    claim_name: label_limit!(60),
    title: label_limit!(50),
    affirmative: label_limit!(30),
    denial: label_limit!(30),
    hint: label_limit!(250),
};

/// `jti`, `response_mode`, `amr`, `transaction_data_hashes` and `transaction_data_hashes_alg` as
/// Key Binding JWT claims (TS12 §3.6, §1.2).
pub(crate) static KEY_BINDING: [Member; 5] = [
    Member::claim("jti"),
    Member::claim("response_mode"),
    Member::claim("amr"),
    Member::claim("transaction_data_hashes"),
    Member::claim("transaction_data_hashes_alg"),
];

/// An attestation type a credential's `types` may name (a `vct` value): non-empty, fixed by the
/// build with `siros_syntax::checked!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttestationType(&'static str);

impl AttestationType {
    /// The type; `None` for an empty text.
    #[must_use]
    pub const fn new(vct: &'static str) -> Option<Self> {
        if vct.is_empty() {
            None
        } else {
            Some(Self(vct))
        }
    }

    /// The `vct` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// The profile: the attestation types a credential's `types` must name one of, View §2's item
/// bound, and the https logos the wallet holds.
#[derive(Debug, Clone)]
pub struct Ts12Profile {
    attestation_types: AllOf<AttestationType>,
    bound: ItemBound,
    pub(crate) resources: Keyed<HttpsUrl, Fetch>,
}

/// What phase 2 finds: a displayed https logo whose fetch or verification failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ts12Finding {
    /// The logo's URL.
    pub url: HttpsUrl,
    /// What failed.
    pub failure: ImageFailure,
}

/// A TS12 entry's translation for a credential.
pub(crate) struct Translated {
    pub(crate) kind: Ts12Type,
    #[cfg(feature = "resolve")]
    pub(crate) typed: Ts12Payload,
    pub(crate) metadata: Node<'static>,
    pub(crate) payload: Node<'static>,
    /// Whether a claim displays `payee.logo`.
    #[cfg(feature = "resolve")]
    pub(crate) logo_displayed: bool,
}

impl Ts12Profile {
    /// The profile, for credentials whose `types` name one of the attestation types (CS-12 §7.1
    /// item 2: the three base types).
    #[must_use]
    pub const fn new(attestation_types: AllOf<AttestationType>) -> Self {
        Self {
            attestation_types,
            bound: ItemBound::LEAST,
            resources: Keyed::empty(),
        }
    }

    /// The profile under another item bound.
    #[must_use]
    pub const fn with_bound(mut self, bound: ItemBound) -> Self {
        self.bound = bound;
        self
    }

    /// The profile knowing what the wallet fetched for each https logo.
    #[must_use]
    pub fn with_resources(mut self, resources: Keyed<HttpsUrl, Fetch>) -> Self {
        self.resources = resources;
        self
    }

    /// Registers the profile under `urn:eudi:sca:`.
    pub fn register<H>(self, builder: &mut RegistryBuilder<H>) -> ProfileHandle
    where
        H: Build,
        Self: HostedProfile<H>,
    {
        let handle = builder.profile(self);
        builder.prefix(PREFIX, handle);
        handle
    }

    /// What the wallet knows of an https logo: the first resource of its URL in ASCII.
    pub(crate) fn resolution(&self, url: &str) -> Resolution<'_> {
        match self
            .resources
            .entries()
            .iter()
            .find(|resource| resource.key().ascii() == url)
            .map(siros_syntax::Entry::value)
        {
            None => Resolution::Unknown,
            Some(Fetch::Fetched { content, media }) => Resolution::Fetched { content, media },
            Some(Fetch::Failed(reason)) => Resolution::Failed(reason),
        }
    }

    /// Phase 1's steps 2 to 7 for the entry and a credential.
    fn bound(
        &self,
        binding: &Binding<'_>,
        index: EntryIndex,
        entry: &Entry<'_>,
        env: &Env,
        context: &Context,
    ) -> Result<Bound, NoCandidate> {
        let node = read_document(binding.credential)?
            .ok_or_else(|| Excluding::from(Ts12Unsupported::NoDocument))?;
        let document = read_registered(&node)?;
        self.supported(&document, binding.additions)
            .map_err(Excluding::from)?;
        let kinds = Kinds::of(context.schemas())
            .map_err(|e| caused(detail!("the context's PaSO schemas"), e))?;
        let translated = translate(&document, entry, kinds)
            .map_err(|e| caused(detail!("the context's PaSO schemas"), e))?
            .map_err(Excluding::Rule)?;
        let payload = Payload::of(&translated.payload)
            .ok_or_else(|| fault(detail!("a payload that is no object")))?;
        let typed = Typed::parse(&translated.kind.paso_type(), &translated.metadata, LIMITS)
            .map_err(Excluding::from)?;
        let view = render::Request {
            typed: &typed,
            payload,
            env,
            context,
            kinds,
            bound: self.bound,
            resolve: &|url: &str| self.resolution(url),
        }
        .render()?
        .map_err(Excluding::from)?;
        let attested =
            Attested::new(Vec::new()).map_err(|e| caused(detail!("the attested display"), e))?;
        let entries = BoundEntries::select(binding.entries, vec![index])
            .map_err(|e| caused(detail!("the bound entry"), e))?;
        Ok(siros_paso::bound(view, attested, entries)?)
    }

    /// Phase 1's step 2: the document's category and the credential's types.
    fn supported(
        &self,
        document: &Ts12Document<'_>,
        additions: &dyn ViewAdditions,
    ) -> Result<(), Ts12Unsupported> {
        if document.category() != Category::Sca {
            return Err(Ts12Unsupported::Category);
        }
        if !self.configured(additions) {
            return Err(Ts12Unsupported::AttestationType);
        }
        Ok(())
    }

    /// A configured attestation type is among the credential's types (reading 26).
    fn configured(&self, additions: &dyn ViewAdditions) -> bool {
        additions.types().iter().any(|kind| {
            self.attestation_types
                .items()
                .iter()
                .any(|configured| configured.as_str() == kind.as_str())
        })
    }
}

/// The document a credential's registration holds; `None` when it holds none.
pub(crate) fn read_document<'c>(credential: &Credential<'c>) -> Result<Option<Node<'c>>, Fault> {
    credential
        .document(DOCUMENT.as_str())
        .map(|bytes| {
            let text =
                std::str::from_utf8(bytes).map_err(|e| caused(detail!("the TS12 document"), e))?;
            Node::parse(text).map_err(|e| caused(detail!("the TS12 document"), e))
        })
        .transpose()
}

/// The document as [`Ts12Document::compose`] wrote it, whose shape a registration holds.
pub(crate) fn read_registered<'d>(node: &'d Node<'d>) -> Result<Ts12Document<'d>, Fault> {
    Ts12Document::read(node).map_err(|e| caused(detail!("the TS12 document"), e))
}

/// Phase 1's steps 3 to 6: the entry's type under the document's rules, its typed payload and its
/// translation into PaSO's model; the inner [`Ts12Excluded`] for a rule the entry breaks, and the
/// outer [`CatalogError`] for a read of the PaSO schemas that fails.
pub(crate) fn translate(
    document: &Ts12Document<'_>,
    entry: &Entry<'_>,
    kinds: Kinds<'_>,
) -> Result<Result<Translated, Ts12Excluded>, CatalogError> {
    let kind = entry.kind();
    let listed = || {
        let listed = document
            .entry(kind)
            .ok_or_else(|| Ts12Unsupported::NotListed { kind: kind.clone() })?;
        let built_in = listed.built_in()?;
        let members = entry.members();
        let payload = members.get("payload").ok_or(PayloadRefusal::Required {
            path: field::PAYLOAD,
        })?;
        Ok::<_, Ts12Excluded>((built_in, payload))
    };
    let (built_in, payload) = match listed() {
        Ok(listed) => listed,
        Err(rule) => return Ok(Err(rule)),
    };
    let typed = match Ts12Payload::parse(built_in.kind(), payload, kinds)? {
        Ok(typed) => typed,
        Err(rule) => return Ok(Err(rule.into())),
    };
    if let Err(rule) = labels_for(&built_in, payload) {
        return Ok(Err(rule.into()));
    }
    let metadata = Node::Object(paso_metadata(&built_in));
    Ok(Ok(Translated {
        kind: built_in.kind(),
        payload: Node::Object(typed.paso_payload()),
        #[cfg(feature = "resolve")]
        typed,
        metadata,
        #[cfg(feature = "resolve")]
        logo_displayed: built_in.metadata().displays(field::PAYEE_LOGO),
    }))
}

/// What keeps a credential from a TS12 entry: the rule the matcher reports, or View §4's.
pub(crate) enum Excluding {
    /// Phase 1's rules.
    Rule(Ts12Excluded),
    /// View §4: no locale of the wallet's list.
    Locale(siros_paso::outcome::Excluded),
}

impl From<Ts12Unsupported> for Excluding {
    fn from(unsupported: Ts12Unsupported) -> Self {
        Self::Rule(Ts12Excluded::Unsupported(unsupported))
    }
}

impl From<Outcome> for Excluding {
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Excluded(excluded) => Self::Locale(excluded),
            other => Self::Rule(Ts12Excluded::Rendering(other)),
        }
    }
}

impl From<Excluding> for NoCandidate {
    fn from(excluding: Excluding) -> Self {
        match excluding {
            Excluding::Rule(rule) => exclude(rule),
            Excluding::Locale(excluded) => exclude(excluded),
        }
    }
}

fn exclude(rule: impl Exclusion + 'static) -> NoCandidate {
    Exclude::new(rule).into()
}

impl Profile for Ts12Profile {
    type Finding = Ts12Finding;

    fn refusals(&self, request: &Request<'_>, entries: &[EntryIndex]) -> Vec<Refusal> {
        rules::refusals(request, entries)
    }

    /// TS12 defines its binding as Key Binding JWT claims (TS12 §1.2, §3.6) and none for a name
    /// space.
    fn members(&self, placement: Placement) -> Option<&[Member]> {
        match placement {
            Placement::Claims => Some(&KEY_BINDING),
            Placement::NameSpaces => None,
        }
    }

    /// Phase 1 (TS12 §3.2): the request's one TS12 entry for the credential. T2 leaves one.
    fn bind(
        &self,
        binding: Binding<'_>,
        env: &Env,
        context: &Context,
    ) -> Result<Bound, NoCandidate> {
        if binding.carriage == Carriage::Uncarried {
            return Err(exclude(Ts12Excluded::Carriage));
        }
        let [index] = binding.entries else {
            return Err(fault(detail!("offered entries other than one")).into());
        };
        let entry = binding
            .request
            .entry(*index)
            .ok_or_else(|| fault(detail!("an offered entry the request lacks")))?;
        self.bound(&binding, *index, entry, env, context)
    }

    /// One SCA attestation per request (CS-12 §7.3 item 7; rb-sca-iban §9): the credentials whose
    /// `ts12` document's category is SCA's with a configured type among their types.
    fn reserves(
        &self,
        credential: &Credential<'_>,
        additions: &dyn ViewAdditions,
    ) -> Result<bool, Fault> {
        let Some(node) = read_document(credential)? else {
            return Ok(false);
        };
        let document = read_registered(&node)?;
        Ok(self.supported(&document, additions).is_ok())
    }
}
