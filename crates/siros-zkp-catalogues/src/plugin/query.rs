//! A `zkp_req` Credential Query as the plug-in reads it: in phase 1, and in phase 2 with the
//! authenticated Verifier.

use std::borrow::Cow;

use siros_i18n::{Context, Message, Text};
use siros_mdoc::stored::StoredMdoc;
use siros_openid4vp::claims::{ArrayIndex, Concrete};
use siros_openid4vp::consent::{CardVisual, DrawnCard};
use siros_openid4vp::detail;
use siros_openid4vp::host::{AnsweredContext, AnsweredOption, AnsweredQuery, Usable};
use siros_openid4vp::modes::{DcApiJwt, DirectPostJwt};
use siros_openid4vp::plugins::{
    Carriage, Exclude, Fault, FormatQuery, Member, NoCandidate, OptionIndex, OptionItems, Options,
    Shown,
};
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::{AgreeableKey, Item, Query};
use siros_openid4vp::routing::{ChannelKind, Mode, QueryContext};
use siros_openid4vp::rows::{CardImage, DisplayItem, DisplayValue, Env};
use siros_openid4vp::wallet::Credential;
use siros_syntax::AllOf;
use siros_zkp_req::cwt::DirectPostCwt;
use siros_zkp_req::{read_request, ZkpFormats, ZkpReqQuery};

use super::option::NymOption;
use super::registration::DOCUMENT;
use super::text::{CardText, QueryRule, Unpaired};
use super::{caused, fault, NymHost};
use crate::age::Interval;
use crate::catalogue::{self, AgeCheck, Catalogued, NymAuthQuery};
use crate::date::Date;
use crate::layout::{Layout, Selection};
use crate::pair::NymAuthOption;
use crate::policy::{admitted, signed_and_encrypted, Seals, Verified};
use crate::system::NymAuthSystem;
use crate::verifier_id::{VerifierId, VerifierIdForm};

/// The modes that seal every answer: the core's JWE modes (OpenID4VP 1.0, Section 8.3),
/// `dc_api.jwt` over the DC API and `direct_post.jwt` by URI, and `direct_post.cwt` by URI
/// (`zkp_req`, Section 6.2), which seals itself. A format reads its query without the registry,
/// so nym_auth's mode rule reads these.
struct SealedModes;

impl Seals for SealedModes {
    fn seals(&self, channel: ChannelKind, name: &str) -> bool {
        [
            (DcApiJwt.channel(), DcApiJwt.name()),
            (DirectPostJwt.channel(), DirectPostJwt.name()),
            (DirectPostCwt.channel(), DirectPostCwt.name()),
        ]
        .iter()
        .any(|(sealed, mode)| *sealed == channel && mode.as_str() == name)
    }
}

/// A `zkp_req` query, read.
pub(super) enum Read<'q> {
    /// A query for a nym_auth attestation.
    NymAuth(Box<NymQuery<'q>>),
    /// A query for another credential type.
    OtherType(OtherQuery),
}

impl<'q> Read<'q> {
    /// The query read by `zkp_req`'s rules (Sections 1.1 to 2.1) under `context`, then by the
    /// function catalogue's. A nym_auth query then meets nym_auth's policy over the request's
    /// envelope (nym_auth rulebook, "Binding", "Response confidentiality"):
    /// - the request is signed;
    /// - its Response Mode is a sealed one of its channel;
    /// - its `verifier_info` is well formed.
    ///
    /// Each rule broken refuses the query (`zkp_req`, Section 5: `invalid_request`).
    pub(super) fn of(
        query: &'q Query<'q>,
        context: &QueryContext<'q>,
        planning_date: Option<Date>,
        systems: &[NymAuthSystem],
    ) -> Result<Self, AllOf<Refusal>> {
        let (parsed, formats) = read_request(query, context.supported())
            .map_err(|rule| refused(QueryRule::ZkpReq(rule)))?;
        let formats =
            formats.restrict_systems(|id| systems.iter().any(|system| system.id() == *id));
        let options = options(&parsed).ok_or_else(|| refused(QueryRule::Items))?;
        let nym = match NymAuthQuery::from_query(parsed)
            .map_err(|rule| refused(QueryRule::Catalogue(rule)))?
        {
            Catalogued::NymAuth(nym) => nym,
            Catalogued::OtherType(_) => return Ok(Self::OtherType(OtherQuery { options })),
        };
        signed_and_encrypted(context.request().envelope(), &SealedModes)
            .map_err(|refusal| refused(QueryRule::Policy(refusal)))?;
        Ok(Self::NymAuth(Box::new(NymQuery {
            query,
            nym,
            formats,
            options,
            planning_date,
        })))
    }
}

/// The refusal of one rule.
fn refused(rule: QueryRule) -> AllOf<Refusal> {
    AllOf::one(Refusal::new(rule))
}

/// The options of `_req_sets`, each holding its `_req` indexes as the core's items; `None` for an
/// index the core does not number.
fn options(query: &ZkpReqQuery) -> Option<Options> {
    query
        .options()
        .iter()
        .map(|option| {
            option
                .items()
                .iter()
                .map(|index| Item::new(index.value()))
                .collect::<Option<Vec<_>>>()
                .map(OptionItems::new)
        })
        .collect::<Option<Vec<_>>>()
        .map(Options::new)
}

/// The credential's stored mdoc: its IssuerSigned, which the registration holds under
/// [`DOCUMENT`].
pub(super) fn stored(credential: &Credential<'_>) -> Result<StoredMdoc, Fault> {
    let id = || credential.id.to_string();
    let document = credential.document(DOCUMENT).ok_or_else(|| {
        fault(detail!(
            "{id}: no {DOCUMENT} document holds its IssuerSigned",
            id = id()
        ))
    })?;
    let text = std::str::from_utf8(document).map_err(|e| {
        caused(
            detail!("{id}: the {DOCUMENT} document is no text", id = id()),
            e,
        )
    })?;
    StoredMdoc::parse(text)
        .map_err(|e| caused(detail!("{id}: the {DOCUMENT} document", id = id()), e))
}

/// A nym_auth query, its options and the Verifier's systems. The core's options are the nym_auth
/// query's own, which [`Read::of`] reads.
pub(super) struct NymQuery<'q> {
    query: &'q Query<'q>,
    nym: NymAuthQuery,
    formats: ZkpFormats,
    options: Options,
    planning_date: Option<Date>,
}

impl<'q> NymQuery<'q> {
    /// Each option with its index and the nym_auth option it is: [`Read::of`] reads the
    /// core's options from the nym_auth query's, one for one, in order.
    fn paired(&self) -> impl Iterator<Item = (OptionIndex, NymAuthOption<'_>)> {
        self.options
            .indexed()
            .map(|(index, _)| index)
            .zip(self.nym.options())
    }

    /// The query in phase 2, with nym_auth's `verifier_id` of the authenticated Verifier in the
    /// form `form`. It comes from the trust decision's facts when the request carries a
    /// registration certificate or the form is `semantic` (nym_auth rulebook, "Verifier
    /// identity"). The query is invalid when no authenticated source gives it.
    pub(super) fn answering(
        self,
        context: &AnsweredContext<'q>,
        form: VerifierIdForm,
    ) -> Result<Answering<'q>, AllOf<Refusal>> {
        let verifier_id = admitted(&Verified::of(context), form, &SealedModes)
            .map_err(|refusal| refused(QueryRule::Policy(refusal)))?;
        Ok(Answering {
            read: self,
            verifier_id,
        })
    }

    /// The Credential Query.
    pub(super) fn query(&self) -> &'q Query<'q> {
        self.query
    }

    /// The nym_auth query.
    pub(super) fn nym(&self) -> &NymAuthQuery {
        &self.nym
    }

    /// The Verifier's systems and proof backends.
    pub(super) fn formats(&self) -> &ZkpFormats {
        &self.formats
    }

    /// Every answerable option and its first usable circuit in the verifier's order.
    /// The holder's chosen option determines which of the nym and age-only circuits runs.
    fn candidates(&self, mdoc: &StoredMdoc) -> Result<Vec<(OptionIndex, NymAuthSystem)>, Unpaired> {
        let layout = Layout::of(mdoc).ok_or(Unpaired::NoLayout)?;
        layout
            .select(&self.formats)
            .map_err(|Selection::NotListed| Unpaired::NotListed)?;
        let pairs = self
            .paired()
            .filter_map(|(index, option)| {
                let system = layout
                    .for_option(mdoc, &self.formats, option, self.planning_date)
                    .ok()?;
                Some((index, system))
            })
            .collect::<Vec<_>>();
        if pairs.is_empty() {
            return Err(Unpaired::NoUsablePair);
        }
        Ok(pairs)
    }

    pub(super) fn system(
        &self,
        mdoc: &StoredMdoc,
        option: OptionIndex,
    ) -> Result<NymAuthSystem, Unpaired> {
        self.candidates(mdoc)?
            .into_iter()
            .find_map(|(index, system)| (index == option).then_some(system))
            .ok_or(Unpaired::NoUsablePair)
    }

    fn paired_options(&self, mdoc: &StoredMdoc) -> Result<Vec<OptionIndex>, Unpaired> {
        Ok(self
            .candidates(mdoc)?
            .into_iter()
            .map(|(index, _)| index)
            .collect())
    }

    /// The selected circuit's ID is part of the card digest. Resolve it from
    /// exactly the items shown for the holder's selected option.
    fn admitted_system(
        &self,
        credential: &Credential<'_>,
        shown: Shown<'_>,
    ) -> Result<NymAuthSystem, Fault> {
        let mdoc = stored(credential)?;
        let selected = self.paired().find(|(_, option)| {
            let items = option.option().items();
            items.len() == shown.everyone.len() + shown.chosen.len()
                && shown
                    .everyone
                    .iter()
                    .chain(shown.chosen)
                    .all(|item| items.iter().any(|index| index.value() == item.get()))
        });
        selected
            .ok_or(Unpaired::NoUsablePair)
            .and_then(|(index, _)| self.system(&mdoc, index))
            .map_err(|unpaired| {
                caused(
                    detail!(
                        "{id}: no system pairs with a credential the query admits",
                        id = credential.id.to_string()
                    ),
                    unpaired,
                )
            })
    }
}

impl FormatQuery for NymQuery<'_> {
    fn options(&self) -> &Options {
        &self.options
    }

    /// The credential's layout selects a system the Verifier lists, and that system pairs with an
    /// option ([`NymQuery::paired_options`]). The proof binds the session, and reads no Verifier
    /// key.
    fn admits(
        &self,
        credential: &Credential<'_>,
        _keys: &[AgreeableKey<'_>],
    ) -> Result<(), NoCandidate> {
        match self.paired_options(&stored(credential)?) {
            Ok(_) => Ok(()),
            Err(unpaired) => Err(Exclude::new(unpaired).into()),
        }
    }

    /// The options the credential's system pairs with at planning time (`zkp_req`, Section
    /// 1.3). Phase 2 checks E and C, the credential's tests and the assertions at the platform's
    /// clock. The `_req` items carry no transaction member, which `carries` reads.
    fn answerable(
        &self,
        credential: &Credential<'_>,
        _env: &Env,
        _provided: &[Member],
    ) -> Result<Vec<OptionIndex>, Fault> {
        self.paired_options(&stored(credential)?)
            .map_err(|unpaired| {
                caused(
                    detail!(
                        "{id}: no option pairs with a credential the query admits",
                        id = credential.id.to_string()
                    ),
                    unpaired,
                )
            })
    }

    /// A `ZkpPresentation` carries no transaction member (`zkp_req`, Section 4).
    fn carries(&self, _credential: &Credential<'_>, members: &[Member]) -> Result<Carriage, Fault> {
        Ok(if members.is_empty() {
            Carriage::Carried
        } else {
            Carriage::Uncarried
        })
    }

    /// The card shows what the Verifier asks and no data of the credential.
    fn displayable(
        &self,
        _credential: &Credential<'_>,
        _options: &[OptionIndex],
        _env: &Env,
    ) -> Result<(), NoCandidate> {
        Ok(())
    }

    /// The card: its title and one row per `_req` item shown, its type the system's identifier.
    fn draw(
        &self,
        credential: &Credential<'_>,
        shown: Shown<'_>,
        env: &Env,
        context: &Context,
    ) -> Result<DrawnCard, Fault> {
        let system = self.admitted_system(credential, shown)?;
        let items = shown
            .everyone
            .iter()
            .chain(shown.chosen)
            .map(|item| row(&self.nym, *item, context))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(DrawnCard {
            credential_type: system.id().as_str().to_owned(),
            card: CardVisual {
                title: resolve(context, &CardText::Title)?,
                subtitle: None,
                description: None,
                icon: CardImage::new(env.icon(None).clone()),
                background_color: None,
                text_color: None,
                background_image: None,
            },
            items,
        })
    }
}

/// The row of the `_req` item `item`: its function's label and what it asks.
fn row(nym: &NymAuthQuery, item: Item, context: &Context) -> Result<DisplayItem, Fault> {
    let typed = nym.items().get(item.get()).ok_or_else(|| {
        fault(detail!(
            "the card shows _req item {item}, which the query does not hold",
            item = item.get()
        ))
    })?;
    let (label, value) = match typed {
        catalogue::Item::Pseudonym { .. } => (CardText::Pseudonym, CardText::PseudonymValue),
        catalogue::Item::AgeCheck { check, .. } => (CardText::Age, asked(check)),
    };
    Ok(DisplayItem::leaf(
        vec![
            Concrete::Key(Cow::Borrowed("_req")),
            Concrete::Index(ArrayIndex::new(item.get())),
        ],
        resolve(context, &label)?,
        DisplayValue::Text(resolve(context, &value)?),
    ))
}

/// What an `age_check` asks, in its form (nym_auth rulebook, `age_check`).
fn asked(check: &AgeCheck) -> CardText {
    match check {
        AgeCheck::Range(Interval::Between(ages)) => CardText::AgeBetween {
            min: ages.lower().clone(),
            max: ages.upper().clone(),
        },
        AgeCheck::Range(Interval::AtLeast(min)) => CardText::AgeAtLeast { min: min.clone() },
        AgeCheck::Range(Interval::AtMost(max)) => CardText::AgeAtMost { max: max.clone() },
        AgeCheck::Bounds(Interval::Between(dates)) => CardText::BornBetween {
            earliest: *dates.lower(),
            cutoff: *dates.upper(),
        },
        AgeCheck::Bounds(Interval::AtLeast(date)) => CardText::BornFrom { earliest: *date },
        AgeCheck::Bounds(Interval::AtMost(date)) => CardText::BornUntil { cutoff: *date },
    }
}

/// The text `context` words for `message`.
fn resolve(context: &Context, message: &dyn Message) -> Result<Text, Fault> {
    context
        .resolve(message)
        .map_err(|e| caused(detail!("{id}: no text", id = message.id().to_owned()), e))
}

/// A nym_auth query in phase 2, with the authenticated Verifier's `verifier_id`.
pub(super) struct Answering<'q> {
    read: NymQuery<'q>,
    verifier_id: VerifierId,
}

impl<'q> Answering<'q> {
    /// The query.
    pub(super) fn read(&self) -> &NymQuery<'q> {
        &self.read
    }

    /// The authenticated Verifier's `verifier_id`.
    pub(super) fn verifier_id(&self) -> &VerifierId {
        &self.verifier_id
    }
}

/// Phase 1's methods, as [`NymQuery`] answers them.
impl FormatQuery for Answering<'_> {
    fn options(&self) -> &Options {
        self.read.options()
    }

    fn admits(
        &self,
        credential: &Credential<'_>,
        keys: &[AgreeableKey<'_>],
    ) -> Result<(), NoCandidate> {
        self.read.admits(credential, keys)
    }

    fn answerable(
        &self,
        credential: &Credential<'_>,
        env: &Env,
        provided: &[Member],
    ) -> Result<Vec<OptionIndex>, Fault> {
        self.read.answerable(credential, env, provided)
    }

    fn carries(&self, credential: &Credential<'_>, members: &[Member]) -> Result<Carriage, Fault> {
        self.read.carries(credential, members)
    }

    fn displayable(
        &self,
        credential: &Credential<'_>,
        options: &[OptionIndex],
        env: &Env,
    ) -> Result<(), NoCandidate> {
        self.read.displayable(credential, options, env)
    }

    fn draw(
        &self,
        credential: &Credential<'_>,
        shown: Shown<'_>,
        env: &Env,
        context: &Context,
    ) -> Result<DrawnCard, Fault> {
        self.read.draw(credential, shown, env, context)
    }
}

impl<H: NymHost> AnsweredQuery<H> for Answering<'_> {
    fn choose<'a>(
        &'a self,
        credential: Usable<'a>,
        env: &Env,
        provided: &[Member],
    ) -> Result<Vec<Box<dyn AnsweredOption<H> + 'a>>, Fault> {
        Ok(self
            .read
            .answerable(credential.credential(), env, provided)?
            .into_iter()
            .map(|option| {
                Box::new(NymOption::new(self, credential, option))
                    as Box<dyn AnsweredOption<H> + 'a>
            })
            .collect())
    }
}

/// A `zkp_req` query for another credential type than nym_auth's. No system of this crate pairs
/// with it (`zkp_req`, Section 1.3), so every credential is excluded. The Verifier receives
/// `vp_formats_not_supported` when no alternative of the request remains (Section 5).
pub(super) struct OtherQuery {
    options: Options,
}

impl OtherQuery {
    /// The fault of a step the core takes only for a candidate, which this query has none of.
    fn no_candidate(credential: &Credential<'_>) -> Fault {
        fault(detail!(
            "{id}: a candidate of a query for another credential type",
            id = credential.id.to_string()
        ))
    }
}

impl FormatQuery for OtherQuery {
    fn options(&self) -> &Options {
        &self.options
    }

    fn admits(
        &self,
        _credential: &Credential<'_>,
        _keys: &[AgreeableKey<'_>],
    ) -> Result<(), NoCandidate> {
        Err(Exclude::new(Unpaired::OtherType).into())
    }

    fn answerable(
        &self,
        credential: &Credential<'_>,
        _env: &Env,
        _provided: &[Member],
    ) -> Result<Vec<OptionIndex>, Fault> {
        Err(Self::no_candidate(credential))
    }

    fn carries(&self, credential: &Credential<'_>, _members: &[Member]) -> Result<Carriage, Fault> {
        Err(Self::no_candidate(credential))
    }

    fn displayable(
        &self,
        credential: &Credential<'_>,
        _options: &[OptionIndex],
        _env: &Env,
    ) -> Result<(), NoCandidate> {
        Err(Self::no_candidate(credential).into())
    }

    fn draw(
        &self,
        credential: &Credential<'_>,
        _shown: Shown<'_>,
        _env: &Env,
        _context: &Context,
    ) -> Result<DrawnCard, Fault> {
        Err(Self::no_candidate(credential))
    }
}

impl<H> AnsweredQuery<H> for OtherQuery {
    fn choose<'a>(
        &'a self,
        credential: Usable<'a>,
        _env: &Env,
        _provided: &[Member],
    ) -> Result<Vec<Box<dyn AnsweredOption<H> + 'a>>, Fault> {
        Err(Self::no_candidate(credential.credential()))
    }
}
