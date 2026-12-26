//! The PaSO transaction data profile (draft 2) for the SIROS wallet core: every `urn:paso:sca:`
//! type, as a [`Profile`] the core's registry holds under that prefix.
//!
//! - Core §3, §7.1 and §7.4.1: the request rules over PaSO's entries ([`entry`]).
//! - Core §7.4.2: first match, the first entry in array order that renders for a credential.
//! - Proof Metadata §3: a type's metadata, its labels held to §3.3 and to a visible character
//!   ([`metadata`], [`labels`]); §5: ad-hoc metadata JWTs ([`adhoc`]).
//! - View §2-4: the generic renderer, value types, templates and locale selection
//!   ([`render`]), the Payment, Generic and Mandate rulebooks ([`rulebook`], [`mandate`]),
//!   images ([`image`]); what keeps an entry from rendering ([`outcome`]).
//! - Risk Signals §3-7 ([`risk`]) and Core §6, the response members each format carries
#![cfg_attr(
    feature = "resolve",
    doc = "  ([`respond`], with the feature `resolve`), with what phase 2 revalidates."
)]
#![cfg_attr(
    not(feature = "resolve"),
    doc = "  (`respond`, with the feature `resolve`), with what phase 2 revalidates."
)]
//!
//! A credential's registration holds its PaSO document under [`document::DOCUMENT`]: the
//! signed credential metadata the wallet verified (Proof Metadata §7). The wallet holds the JWT
//! and verifies it at each load, which writes the document (`signed`, with the feature
//! `resolve`). The renderer reads each label from
//! the metadata, registered or ad-hoc, and words each value through the context's statements
//! ([`render`]). The wallet renders through its own context and the matcher through its
//! registration's catalog, by one code path.
//!
//! # Features
//!
//! - `resolve` (default): phase 2's revalidation, its findings and the SCA response members.
//! - `styled` (default): a `mini_markdown` label's emphasis, strong and underline spans, as
//!   siros-i18n's `styled` texts carry them. Without it a label shows its text with its markup
//!   left out, as Credential Manager draws plain fields (View §3 lets mini_markdown render as
//!   plain text). A matcher build leaves it out.
//! - `sealed-signals`: Risk Signals §7.6's `COSE_Encrypt` sealing of an mdoc's signals.
//! - `scheme`: another prefix's transaction data rendered by PaSO's engine, its types declared by
//!   a registration document as PaSO metadata, under the scheme's label limits, response members,
//!   request rules and payment types (`scheme::SchemeProfile`). A build serving PaSO's types
//!   alone leaves it out.
//! - `test-util`: the host module doubles for the tests of crates that register siros-paso.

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

pub mod adhoc;
#[cfg(feature = "resolve")]
pub mod amr;
mod conform;
#[cfg(all(feature = "resolve", feature = "sealed-signals"))]
mod cose;
pub mod document;
pub mod entry;
pub mod frequency;
pub mod image;
pub mod labels;
pub mod locale;
pub mod mandate;
pub mod markdown;
#[cfg(feature = "resolve")]
pub mod measure;
pub mod metadata;
#[cfg(feature = "resolve")]
pub mod modules;
pub mod outcome;
mod path;
pub mod render;
#[cfg(feature = "resolve")]
pub mod respond;

#[cfg(all(feature = "test-util", feature = "sealed-signals"))]
pub use cose::TestCoseEncrypt;
#[cfg(all(feature = "resolve", feature = "sealed-signals"))]
pub use cose::{NotSealedCose, SealedCose};
#[cfg(feature = "test-util")]
pub use measure::{Measured, Signal, TestPaso};
#[cfg(feature = "resolve")]
pub use measure::{Measurement, Paso, Reading, WalletVersion};
#[cfg(feature = "resolve")]
pub use modules::{
    CoseEnc, CoseEncrypt, IssuerTrust, MetadataSignatures, NotRandomId, NotRootCertificate,
    RandomId, RandomIds, RootCertificate,
};
#[cfg(feature = "test-util")]
pub use modules::{TestIssuerTrust, TestMetadataSignatures, TestRandomIds};
pub mod risk;
pub mod rulebook;
pub mod rules;
pub mod sca;
#[cfg(feature = "scheme")]
pub mod scheme;
#[cfg(feature = "resolve")]
pub mod signed;
pub mod template;
pub mod value;

pub use conform::{ClaimIndex, Placement};

use std::error::Error;

use siros_explain::Explain;
use siros_i18n::Context;
use siros_openid4vp::consent::TransactionBlock;
use siros_openid4vp::detail;
#[cfg(all(feature = "resolve", feature = "sealed-signals"))]
use siros_openid4vp::host::Slot;
use siros_openid4vp::ids::{InvalidId, LocaleTag, TypePrefix};
use siros_openid4vp::json::Node;
use siros_openid4vp::media::MediaType;
use siros_openid4vp::plugins::{
    Attested, AttestedName, AttestedText, Binding, Bound, BoundEntries, Build, Carriage, Detail,
    Exclude, Fault, HostedProfile, Member, NoCandidate, Profile, ProfileHandle, RegistryBuilder,
};
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::{Agreements, Entry, EntryIndex, Request};
use siros_openid4vp::routing::ChannelKind;
use siros_openid4vp::rows::{Env, HttpsUrl};
use siros_openid4vp::sri::Integrity;
use siros_openid4vp::wallet::Credential;
#[cfg(feature = "resolve")]
use siros_openid4vp::{
    host::{Authentication, AuthenticationNeed, Haip, Has, MayHave, Platform, ProfileHost},
    plugins::{Answered, FetchedRecord, Members},
};

use crate::adhoc::{AdhocFailure, AdhocRefusal, Relied};
use crate::document::{DOCUMENT, PasoDocument};
use crate::entry::{PasoEntry, Payload};
use crate::image::Resolution;
use crate::labels::LabelLimits;
use crate::outcome::{NotCompatible, Outcome, Unsupported};
use crate::render::{ItemBound, TransactionView, Typed, laid_out};
use crate::risk::{Catalogue, Effective, Sealing};
use crate::rulebook::{PASO, PasoType};
use crate::rules::{BindExcluded, Outcomes};
use crate::value::Kinds;
use siros_openid4vp::wallet_metadata;

siros_explain::scope!("paso");

/// The profile's fault: the wallet's data it cannot read, or a module that broke its contract.
#[derive(Debug, thiserror::Error, Explain)]
#[error("{detail}")]
#[explain(id = "fault")]
struct PasoFault {
    /// What failed, for the log.
    #[explain(skip)]
    detail: Detail,
    /// The error that caused it.
    #[source]
    cause: Option<Box<dyn Error + Send + Sync>>,
}

/// The profile's fault, its log line written by `detail`.
pub(crate) fn fault(detail: Detail) -> Fault {
    Fault::new(PasoFault {
        detail,
        cause: None,
    })
}

/// The profile's fault caused by an error, its log line written by `detail`.
pub(crate) fn caused(detail: Detail, cause: impl Error + Send + Sync + 'static) -> Fault {
    Fault::new(PasoFault {
        detail,
        cause: Some(Box::new(cause)),
    })
}

mod phase2;
pub use phase2::{FailedImage, OptionalModule, PasoFinding};

/// What the wallet knows of an https resource it fetched at registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetch {
    /// Its content and media type.
    Fetched {
        /// The content.
        content: Vec<u8>,
        /// The media type.
        media: MediaType,
    },
    /// Its fetch failed, for this reason.
    Failed(String),
}

/// What the wallet knows of the https resources it fetched, by URL in ASCII.
#[derive(Debug, Clone)]
pub(crate) struct KnownResources(Vec<(String, Fetch)>);

impl KnownResources {
    /// No resource fetched.
    pub(crate) const NONE: Self = Self(Vec::new());

    /// What the wallet knows of a resource; the first said of a URL holds.
    pub(crate) fn push(&mut self, url: String, fetch: Fetch) {
        self.0.push((url, fetch));
    }

    /// What the wallet knows of an https image: the first resource of its URL in ASCII.
    pub(crate) fn resolution(&self, url: &str) -> Resolution<'_> {
        match self.0.iter().find(|(known, _)| known == url) {
            None => Resolution::Unknown,
            Some((_, Fetch::Fetched { content, media })) => Resolution::Fetched { content, media },
            Some((_, Fetch::Failed(reason))) => Resolution::Failed(reason),
        }
    }

    /// The images the findings name, as failed fetches.
    #[cfg(feature = "resolve")]
    pub(crate) fn failed(&mut self, findings: &[&PasoFinding]) {
        self.0.extend(findings.iter().flat_map(|finding| {
            finding.failed().iter().map(|failed| {
                (
                    failed.url.clone(),
                    Fetch::Failed(failed.failure.to_string()),
                )
            })
        }));
    }
}

/// The metadata that rendered an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The signed credential metadata the wallet stores, by its JWT's integrity value.
    Stored {
        /// The integrity value.
        integrity: Integrity,
    },
    /// The entry's ad-hoc metadata JWT (Proof Metadata §5).
    Adhoc,
}

/// An entry rendered for a credential, with the metadata that rendered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// The rendering.
    pub view: TransactionView,
    /// The metadata.
    pub source: Source,
}

/// The PaSO profile, with the wallet data its registration carries: the https resources the
/// wallet fetched, its View §2 item bound, the risk signal profiles it transcribed, the ad-hoc
/// metadata JWTs the wallet does not rely on for a credential (Proof Metadata §5.3), the modules
/// phase 2 found the build lacks, and the statement of the module that seals a JWE when phase 2
/// found it admits none of an issuer's keys.
#[derive(Debug, Clone)]
pub struct PasoProfile {
    resources: KnownResources,
    bound: ItemBound,
    catalogue: Catalogue,
    refusals: Vec<AdhocRefusal>,
    relied: Vec<Relied>,
    lacking: Vec<OptionalModule>,
    sealer: Option<Agreements>,
}

impl Default for PasoProfile {
    /// No resource fetched, the bound 200, PaSO's Default profile, no ad-hoc metadata JWT
    /// refused, every optional module held but those the build compiles without (`COSE_Encrypt`
    /// without the feature `sealed-signals`).
    fn default() -> Self {
        Self {
            resources: KnownResources::NONE,
            bound: ItemBound::LEAST,
            catalogue: Catalogue::paso(),
            refusals: Vec::new(),
            relied: Vec::new(),
            lacking: OptionalModule::UNCOMPILED.to_vec(),
            sealer: None,
        }
    }
}

impl PasoProfile {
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

    /// The profile with other risk signal profiles.
    #[must_use]
    pub fn with_catalogue(mut self, catalogue: Catalogue) -> Self {
        self.catalogue = catalogue;
        self
    }

    /// The profile knowing the ad-hoc metadata JWTs the wallet does not rely on, each for a
    /// credential (Proof Metadata §5.3), as phase 2 refuses them. First match moves past their
    /// entries for those credentials.
    #[must_use]
    pub fn with_refusals(mut self, refusals: &[AdhocRefusal]) -> Self {
        self.refusals.extend_from_slice(refusals);
        self
    }

    /// The profile knowing the wallet's verification of a request's ad-hoc metadata JWTs
    /// (Proof Metadata §5.3): first match relies in the URI flow on a JWT for the credentials it
    /// verified for alone, and moves past its entries for the others.
    #[cfg(feature = "resolve")]
    #[must_use]
    pub fn with_verified(mut self, verified: &adhoc::Verified) -> Self {
        self.refusals.extend_from_slice(verified.refusals());
        self.relied.extend_from_slice(&verified.relied);
        self
    }

    /// Registers the profile for every type under `urn:paso:sca:`, in a registry whose host
    /// holds the modules the profile needs:
    ///
    /// ```
    /// use siros_openid4vp::host::{Haip, Platform};
    /// use siros_openid4vp::plugins::Registry;
    /// use siros_paso::{CoseEncrypt, IssuerTrust, MetadataSignatures, Paso, PasoProfile, RandomIds};
    /// use siros_paso::{
    ///     TestCoseEncrypt, TestIssuerTrust, TestMetadataSignatures, TestPaso, TestRandomIds,
    /// };
    /// use siros_testkit::{TestHaip, TestPlatform};
    ///
    /// siros_testkit::test_host! {
    ///     /// The PaSO build's host.
    ///     #[derive(Default)]
    ///     struct Wallet {
    ///         handles {
    ///             platform: TestPlatform => Platform,
    ///             paso: TestPaso => Paso,
    ///             random_ids: TestRandomIds => RandomIds,
    ///             issuer_trust: TestIssuerTrust => IssuerTrust
    ///         }
    ///         zero_sized { TestHaip => Haip, TestMetadataSignatures => MetadataSignatures }
    ///         optional { TestCoseEncrypt => CoseEncrypt }
    ///         lacks {}
    ///     }
    /// }
    ///
    /// let mut builder = Registry::<Wallet>::builder();
    /// PasoProfile::default().register(&mut builder).expect("registers");
    /// ```
    pub fn register<H>(self, builder: &mut RegistryBuilder<H>) -> Result<ProfileHandle, InvalidId>
    where
        H: Build,
        Self: HostedProfile<H>,
    {
        let prefix = TypePrefix::parse(PASO)?;
        let handle = builder.profile(self);
        builder.prefix(prefix, handle);
        Ok(handle)
    }

    /// One entry of a request arriving on `channel` rendered for one credential whose proof
    /// places members by `placement`: its metadata, View's rendering, then whether the wallet can
    /// send its risk signals (Risk Signals §7.3, and §7.6 in a build phase 2 found without a
    /// module they need). The metadata is the ad-hoc metadata JWT's unless the profile knows the
    /// wallet refused it for the credential: over the DC API read as a signed request is read, in
    /// the URI flow once the wallet verified it for the credential (Proof Metadata §5.3,
    #[cfg_attr(
        feature = "resolve",
        doc = "[`PasoProfile::with_verified`]); else the credential's stored metadata for the type."
    )]
    #[cfg_attr(
        not(feature = "resolve"),
        doc = "`PasoProfile::with_verified`, with the feature `resolve`); else the credential's stored \
               metadata for the type."
    )]
    /// Every text resolves through `context`, which words each label the metadata writes and each
    /// value the payload holds. The outer error is the wallet's own failure: a document or an entry it cannot read, a text its context
    /// does not word.
    pub fn render(
        &self,
        entry: &Entry<'_>,
        channel: ChannelKind,
        credential: &Credential<'_>,
        placement: Option<wallet_metadata::Placement>,
        env: &Env,
        context: &Context,
    ) -> Result<Result<Rendered, Outcome>, Fault> {
        let node = document_json(credential)?;
        let document = node.as_ref().map(read_document).transpose()?;
        let held = Held {
            credential,
            document: document.as_ref(),
            placement,
        };
        self.render_for(entry, channel, &held, env, context)
    }

    /// [`PasoProfile::render`] for a credential whose document is read.
    fn render_for(
        &self,
        entry: &Entry<'_>,
        channel: ChannelKind,
        held: &Held<'_, '_>,
        env: &Env,
        context: &Context,
    ) -> Result<Result<Rendered, Outcome>, Fault> {
        let kind = paso_type(entry)?;
        let Some(document) = held.document else {
            return Ok(Err(Unsupported::NoPasoMetadata.into()));
        };
        let paso = match PasoEntry::read(entry, kind) {
            Ok(paso) => paso,
            Err(refused) => return Ok(Err(refused.into())),
        };
        let adhoc = match paso
            .metadata
            .map(|jwt| self.relied_on(jwt, channel, held.credential))
            .transpose()
        {
            Ok(adhoc) => adhoc,
            Err(refused) => return Ok(Err(refused)),
        };
        self.rendered(
            &paso,
            adhoc.as_ref(),
            document,
            held.placement,
            env,
            context,
        )
    }

    /// The ad-hoc metadata JWT the profile relies on for the credential: refused when the profile
    /// knows the wallet refused it for the credential, or in the URI flow unless the wallet
    /// verified it for the credential; read as a signed request is read.
    fn relied_on<'j>(
        &self,
        jwt: &'j str,
        channel: ChannelKind,
        credential: &Credential<'_>,
    ) -> Result<adhoc::Read<'j>, Outcome> {
        let id = credential.id.as_str();
        if let Some(refused) = self
            .refusals
            .iter()
            .find(|refused| refused.jwt.as_str() == jwt && refused.credential.as_str() == id)
        {
            return Err(NotCompatible::Adhoc {
                failure: refused.failure.clone(),
            }
            .into());
        }
        if channel == ChannelKind::Uri
            && !self
                .relied
                .iter()
                .any(|relied| relied.jwt.as_str() == jwt && relied.credential.as_str() == id)
        {
            return Err(NotCompatible::Adhoc {
                failure: AdhocFailure::Unverified,
            }
            .into());
        }
        Ok(adhoc::Read::parse(jwt).map_err(NotCompatible::from)?)
    }

    /// The entry rendered with its metadata: View's rendering, then whether the wallet can send
    /// the type's risk signals.
    fn rendered(
        &self,
        paso: &PasoEntry<'_>,
        adhoc: Option<&adhoc::Read<'_>>,
        document: &PasoDocument<'_>,
        placement: Option<wallet_metadata::Placement>,
        env: &Env,
        context: &Context,
    ) -> Result<Result<Rendered, Outcome>, Fault> {
        let kind = &paso.kind;
        let parsed;
        let (typed, given, source) = match adhoc {
            Some(read) => {
                parsed = match Typed::parse(kind, read.metadata(), LabelLimits::PASO) {
                    Ok(typed) => typed,
                    Err(outcome) => return Ok(Err(outcome)),
                };
                (&parsed, read.metadata(), Source::Adhoc)
            }
            None => match document.metadata(kind) {
                Some(listed) => match &listed.typed {
                    Ok(typed) => (
                        typed,
                        listed.given,
                        Source::Stored {
                            integrity: document.integrity.clone(),
                        },
                    ),
                    Err(outcome) => return Ok(Err(outcome.clone())),
                },
                None => {
                    return Ok(Err(Unsupported::NotListed {
                        kind: kind.to_owned_type(),
                    }
                    .into()));
                }
            },
        };
        let view = match view(
            typed,
            paso.payload,
            env,
            context,
            self.bound,
            &|url: &str| self.resources.resolution(url),
        )? {
            Ok(view) => view,
            Err(outcome) => return Ok(Err(outcome)),
        };
        if let Err(outcome) = self.signals(given, document, placement) {
            return Ok(Err(outcome));
        }
        Ok(Ok(Rendered { view, source }))
    }

    /// Whether the wallet can send the type's risk signals: Risk Signals §7.3, and §7.6 in a
    /// build phase 2 found without a module they need.
    fn signals(
        &self,
        given: &Node<'_>,
        document: &PasoDocument<'_>,
        placement: Option<wallet_metadata::Placement>,
    ) -> Result<(), Outcome> {
        let signals = Effective::resolve(given, &self.catalogue)?;
        let sealer = self
            .sealer
            .as_ref()
            .filter(|_| placement == Some(wallet_metadata::Placement::Claims));
        if signals.sealing == Sealing::Encrypted && document.encryption_key(sealer).is_none() {
            return Err(NotCompatible::NoEncryptionKey.into());
        }
        if let Some(module) = OptionalModule::needed(&signals, placement)
            && self.lacking.contains(&module)
        {
            return Err(NotCompatible::Lacks { module }.into());
        }
        Ok(())
    }
}

/// The entry rendered with its type's metadata: View's rendering through `context`, its images
/// as `resolve` knows them.
pub(crate) fn view<'r>(
    typed: &'r Typed<'r>,
    payload: Payload<'r>,
    env: &'r Env,
    context: &'r Context<'r>,
    bound: ItemBound,
    resolve: &'r dyn Fn(&str) -> Resolution<'r>,
) -> Result<Result<TransactionView, Outcome>, Fault> {
    let kinds = Kinds::of(context.schemas())
        .map_err(|e| caused(detail!("the context's PaSO schemas"), e))?;
    render::Request {
        typed,
        payload,
        env,
        context,
        kinds,
        bound,
        resolve,
    }
    .render()
}

/// An entry's rendering with what the response attests of it, or the outcome that keeps it from
/// rendering; the error is the wallet's own failure.
type Rendering = Result<Result<(TransactionView, Attested), Outcome>, Fault>;

/// Core §7.4.2 steps 2-3 over a binding's entries: the first in array order that `render` renders,
/// bound with what it attests; a locale failure excludes the credential (View §4). When none
/// renders, the exclusion carries each entry's outcome.
pub(crate) fn first_match(
    binding: &Binding<'_>,
    render: &mut dyn FnMut(&Entry<'_>) -> Rendering,
) -> Result<Bound, NoCandidate> {
    let mut outcomes = Vec::with_capacity(binding.entries.len());
    for index in binding.entries {
        let entry = binding
            .request
            .entry(*index)
            .ok_or_else(|| fault(detail!("an offered entry the request lacks")))?;
        match render(entry)? {
            Ok((view, attested)) => {
                let entries = BoundEntries::select(binding.entries, vec![*index])
                    .map_err(|e| caused(detail!("the bound entry"), e))?;
                return Ok(bound(entry.kind().as_str(), view, attested, entries)?);
            }
            Err(Outcome::Excluded(excluded)) => {
                return Err(Exclude::new(excluded).into());
            }
            Err(outcome @ (Outcome::Unsupported(_) | Outcome::NotCompatible(_))) => {
                outcomes.push(outcome);
            }
        }
    }
    Err(Exclude::new(BindExcluded::NoEntry {
        outcomes: unrendered(outcomes)?,
    })
    .into())
}

/// The outcomes of the entries that do not render; a binding of no entry is a fault.
fn unrendered(outcomes: Vec<Outcome>) -> Result<Outcomes, Fault> {
    Outcomes::new(outcomes).ok_or_else(|| fault(detail!("a binding offered no entry")))
}

/// OpenID4VP 1.0 §8.4 over a scheme's entries: "The Wallet that received the transaction_data
/// parameter in the request MUST include a representation or reference to the data in the
/// respective Credential presentation." Every entry naming the credential's query binds, each
/// rendered, and B.3.3.1's `transaction_data_hashes` hashes each one. A scheme's types are no
/// PaSO-targeted entries (Core §5.2), so Core §7.4.2's first match does not apply to them.
///
/// An entry that does not render excludes the credential, which could not represent it:
/// [`BindExcluded::NoEntry`] when none renders, [`BindExcluded::UnboundEntry`] when another does;
/// each carries the outcomes of the entries that do not render. The entries allow a hash
/// algorithm in common, which B.3.3.1's one `transaction_data_hashes_alg` names
/// ([`BindExcluded::NoCommonAlgorithm`]). The consent shows one transaction per credential:
/// several entries bind when at most one of them displays a row or a payment header, and the
/// bound transaction is that entry's, else the first's. A locale failure excludes the credential
/// (View §4).
#[cfg(feature = "scheme")]
pub(crate) fn every_match(
    binding: &Binding<'_>,
    hashes: siros_openid4vp::hash::Hashes<'_>,
    render: &mut dyn FnMut(&Entry<'_>) -> Rendering,
) -> Result<Bound, NoCandidate> {
    let mut rendered = Vec::with_capacity(binding.entries.len());
    let mut unbound = Vec::new();
    let mut entries = Vec::with_capacity(binding.entries.len());
    for index in binding.entries {
        let entry = binding
            .request
            .entry(*index)
            .ok_or_else(|| fault(detail!("an offered entry the request lacks")))?;
        entries.push(entry);
        match render(entry)? {
            Ok((view, attested)) => rendered.push((entry.kind().as_str(), view, attested)),
            Err(Outcome::Excluded(excluded)) => return Err(Exclude::new(excluded).into()),
            Err(outcome @ (Outcome::Unsupported(_) | Outcome::NotCompatible(_))) => {
                unbound.push(outcome);
            }
        }
    }
    match (rendered.is_empty(), unbound.is_empty()) {
        (true, _) => {
            let outcomes = unrendered(unbound)?;
            return Err(Exclude::new(BindExcluded::NoEntry { outcomes }).into());
        }
        (false, false) => {
            let outcomes = unrendered(unbound)?;
            return Err(Exclude::new(BindExcluded::UnboundEntry { outcomes }).into());
        }
        (false, true) => {}
    }
    // Phase 1's hash rule refuses an entry whose list breaks its form, so a refusal here is the
    // wallet's fault.
    if siros_openid4vp::hash::algorithm(&entries, hashes)
        .map_err(|rule| caused(detail!("a bound entry's transaction_data_hashes_alg"), rule))?
        .is_none()
    {
        return Err(Exclude::new(BindExcluded::NoCommonAlgorithm).into());
    }
    let displays = |view: &TransactionView| !view.rows.is_empty() || view.payment.is_some();
    let mut displaying = rendered.iter().filter(|(_, view, _)| displays(view));
    let shown = match (displaying.next(), displaying.next()) {
        (_, Some(_)) => return Err(Exclude::new(BindExcluded::SeveralDisplayed).into()),
        (Some(shown), None) => shown,
        (None, None) => rendered
            .first()
            .ok_or_else(|| fault(detail!("a binding offered no entry")))?,
    };
    let (kind, view, attested) = shown.clone();
    let entries = BoundEntries::select(binding.entries, binding.entries.to_vec())
        .map_err(|e| caused(detail!("the bound entries"), e))?;
    Ok(bound(kind, view, attested, entries)?)
}

/// A credential an entry renders for: the credential, its PaSO document read, and where its proof
/// places members.
struct Held<'h, 'd> {
    credential: &'h Credential<'h>,
    document: Option<&'h PasoDocument<'d>>,
    placement: Option<wallet_metadata::Placement>,
}

/// The JSON of a credential's PaSO document, `None` for a credential without one.
fn document_json<'c>(credential: &'c Credential<'_>) -> Result<Option<Node<'c>>, Fault> {
    credential
        .document(DOCUMENT)
        .map(|bytes| PasoDocument::json(bytes).map_err(|e| caused(detail!("the PaSO document"), e)))
        .transpose()
}

/// A PaSO document read, each listed type's metadata parsed.
fn read_document<'d>(node: &'d Node<'d>) -> Result<PasoDocument<'d>, Fault> {
    PasoDocument::read(node).map_err(|e| caused(detail!("the PaSO document"), e))
}

/// An entry's type identifier, which the profile's registration keeps under `urn:paso:sca:`.
pub(crate) fn paso_type<'e>(entry: &'e Entry<'e>) -> Result<PasoType<'e>, Fault> {
    let kind = entry.kind().as_str();
    PasoType::parse(kind).map_err(|_| {
        fault(detail!(
            "{kind} is no PaSO type identifier",
            kind = kind.to_owned()
        ))
    })
}

/// What the response attests of a rendering: the locale shown (Core §7.2) and the stored
/// metadata's integrity (Core §6.1).
fn attested(locale: &LocaleTag, source: Source) -> Result<Attested, Fault> {
    let mut attested = vec![(
        AttestedName::new("display_locale"),
        AttestedText::new(locale.to_string()),
    )];
    if let Source::Stored { integrity } = source {
        attested.push((
            AttestedName::new("metadata_integrity"),
            AttestedText::new(integrity.as_str().to_owned()),
        ));
    }
    Attested::new(attested).map_err(|e| caused(detail!("the attested display"), e))
}

/// What a rendering gives the core: `entries`, which it authorizes, `attested`, and the
/// transaction. The transaction holds the UI labels, and the rows as [`laid_out`] lays them out.
///
/// # Errors
///
/// A payment row the rendering lacks, or one that shows no text.
fn bound(
    kind: &str,
    view: TransactionView,
    attested: Attested,
    entries: BoundEntries,
) -> Result<Bound, Fault> {
    let TransactionView {
        ui_labels,
        rows,
        payment,
        ..
    } = view;
    let (items, payment) = laid_out(rows, payment)?;
    Ok(Bound {
        entries,
        attested,
        transaction: TransactionBlock {
            r#type: kind.to_owned(),
            ui_labels,
            items,
            payment,
        },
    })
}

impl Profile for PasoProfile {
    type Finding = PasoFinding;

    fn refusals(&self, request: &Request<'_>, entries: &[EntryIndex]) -> Vec<Refusal> {
        entry::refusals(request, entries)
    }

    /// Core §6.2-6.3: the SCA response claims as Key Binding JWT claims, or as device-signed
    /// elements of `urn:paso:sca:1`.
    fn members(&self, placement: wallet_metadata::Placement) -> Option<&[Member]> {
        Some(sca::members(placement))
    }

    /// Core §7.4.2 steps 2-3: the first entry in array order that renders for the credential;
    /// a locale failure excludes the credential (View §4). A presentation that cannot carry the
    /// SCA response claims supports no PaSO type (OpenID4VP B.2).
    /// Every text resolves through `context`.
    fn bind(
        &self,
        binding: Binding<'_>,
        env: &Env,
        context: &Context,
    ) -> Result<Bound, NoCandidate> {
        if binding.carriage == Carriage::Uncarried {
            return Err(Exclude::new(BindExcluded::Carriage).into());
        }
        let node = document_json(binding.credential)?;
        let document = node.as_ref().map(read_document).transpose()?;
        let held = Held {
            credential: binding.credential,
            document: document.as_ref(),
            placement: binding.placement,
        };
        let channel = binding.request.envelope().channel().kind();
        first_match(&binding, &mut |entry| match self
            .render_for(entry, channel, &held, env, context)?
        {
            Ok(Rendered { view, source }) => {
                let attested = attested(&view.locale, source)?;
                Ok(Ok((view, attested)))
            }
            Err(outcome) => Ok(Err(outcome)),
        })
    }
}

#[cfg(feature = "resolve")]
/// Requires the PaSO module, the platform, HAIP's JWE, the trust store of credential issuers and
/// the metadata JWTs' signature check; seals an mdoc's risk signals with the `COSE_Encrypt` module when
/// the build holds it.
impl<H> ProfileHost<H> for PasoProfile
where
    H: Has<dyn Platform>
        + Has<dyn Haip>
        + Has<dyn Paso>
        + Has<dyn RandomIds>
        + Has<dyn IssuerTrust>
        + Has<dyn MetadataSignatures>
        + MayHave<dyn CoseEncrypt>,
{
    /// View §3: the https images the payload displays that the matcher had not fetched, read
    /// from metadata the wallet relies on: none from an ad-hoc metadata JWT that fails a step of
    /// Proof Metadata §5.3.
    fn wanted(&self, record: Answered<'_>, host: &H) -> Result<Vec<HttpsUrl>, Fault> {
        phase2::wanted(self, &record, adhoc::Modules::of(host))
    }

    /// The profile knowing the failed images as failed fetches, the refused ad-hoc metadata JWTs
    /// as refused and the modules the build lacks as lacking: first match then moves past the
    /// entries they rendered.
    fn informed(&self, findings: &[&PasoFinding]) -> Self {
        let mut informed = self.clone();
        informed.resources.failed(findings);
        for finding in findings {
            informed.refusals.extend(finding.refused().cloned());
            informed.lacking.extend(finding.lacks());
            if let Some(sealer) = finding.unsealable() {
                informed.sealer = Some(sealer);
            }
        }
        informed
    }

    /// Strong when the type's effective risk signals require `amr` (Risk Signal Registry
    /// §2.8), else presence.
    fn authentication(&self, record: Answered<'_>) -> Result<AuthenticationNeed, Fault> {
        phase2::authentication(self, &record)
    }

    /// Risk Signals §7.6, Proof Metadata §5.3 and View §3: the `COSE_Encrypt` module an mdoc's
    /// sealed risk signals need, read from the host's type; the ad-hoc metadata JWT, verified;
    /// the https images the matcher had not fetched, as the caller fetched them.
    fn revalidate(
        &self,
        record: FetchedRecord<'_>,
        host: &H,
    ) -> Result<Option<PasoFinding>, Fault> {
        #[cfg(feature = "sealed-signals")]
        let cose_held = MayHave::<dyn CoseEncrypt>::slot(host)
            .filled()
            .is_some_and(|cose| cose.encryptions().contains(&CoseEnc::A256GCM));
        #[cfg(not(feature = "sealed-signals"))]
        let cose_held = false;
        phase2::revalidate(
            self,
            &record,
            adhoc::Modules::of(host),
            Has::<dyn Haip>::module(host).agreements(),
            cose_held,
        )
    }

    /// Core §6.1: the SCA response claims, the `amr` signal the End-User's authentication
    /// (Risk Signal Registry §2.8).
    fn respond(
        &self,
        record: Answered<'_>,
        host: &H,
        authentication: &Authentication,
    ) -> Result<Members, Fault> {
        phase2::respond(
            self,
            &record,
            respond::Modules::of(host),
            adhoc::Modules::of(host),
            authentication,
        )
    }
}
