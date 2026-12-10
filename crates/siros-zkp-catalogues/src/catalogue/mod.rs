//! The nym_auth function catalogue: the `pseudonym` and `age_check` items, and the rules a
//! nym_auth Credential Query follows (nym_auth rulebook, "Presentation" and "Function
//! catalogue").

use crate::date::Date;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::request::HolderBinding;
use siros_zkp_req::DocType;
use siros_zkp_req::{
    CredentialType, FnId, ItemIndex, QueryOption, ReqItem, ReturnHandle, ZkpReqQuery,
};

use crate::age::{AgeRange, Bound, Bounds, RangeError};

mod rule;

pub use rule::{CatalogueRule, ContextFault, ParamFault};

/// The `docType` and namespace of the ISO/IEC 18013-5 form.
pub const MDOC_DOCTYPE: &str = "eu.europa.ec.eudi.nym_auth.1";
/// [`MDOC_DOCTYPE`], typed.
#[must_use]
pub fn nym_auth_doc_type() -> DocType {
    DocType::new(MDOC_DOCTYPE)
}

/// The schema identifier of the `bbs_cd` form.
pub const BBS_SCHEMA_ID: &str = "eu.europa.ec.eudi.nym_auth.bbs.1";

/// The types of the nym_auth attestations: the `docType` of the ISO/IEC 18013-5 form and the
/// schema identifier of the `bbs_cd` form. No query but `zkp_req` discloses their attributes.
pub const ATTESTATION_TYPES: [&str; 2] = [MDOC_DOCTYPE, BBS_SCHEMA_ID];

/// The attributes of a nym_auth attestation that nothing discloses: the commitments, the seed
/// and the birth date.
pub const UNDISCLOSABLE: [&str; 4] = ["ssc", "psc", "secret_seed", "birth_date"];

/// The form of the attestation a query asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Form {
    /// `mso_mdoc`, `doctype_value` [`MDOC_DOCTYPE`] or any `docType` in the item layout.
    Mdoc,
    /// `bbs_cd`, `schema_id_value` [`BBS_SCHEMA_ID`].
    BbsCd,
}

/// `verifier_context` of `account-recovery-ssc`: 1 to 64 bytes of UTF-8.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerifierContext(String);

/// Why a text is no `verifier_context`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum VerifierContextError {
    /// The text is empty.
    #[error("the text is empty")]
    Empty,
    /// The text has this many bytes, more than 64.
    #[error("the text has {0} bytes, more than 64")]
    TooLong(usize),
}

impl VerifierContext {
    /// The context `text`.
    ///
    /// # Errors
    ///
    /// [`VerifierContextError`]: an empty text, or one of more than 64 bytes.
    pub fn parse(text: &str) -> Result<Self, VerifierContextError> {
        match text.len() {
            0 => Err(VerifierContextError::Empty),
            1..=64 => Ok(Self(text.to_owned())),
            length => Err(VerifierContextError::TooLong(length)),
        }
    }

    /// The context.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A `pseudonym` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Config {
    /// `known-offender-matching-ssc`.
    KnownOffenderMatchingSsc,
    /// `known-offender-matching-psc`.
    KnownOffenderMatchingPsc,
    /// `account-recovery-ssc`, with its `verifier_context`.
    AccountRecoverySsc {
        /// `verifier_context`, as sent.
        verifier_context: VerifierContext,
    },
    /// `user-managed-pseudonym-xsite-ssc`.
    UserManagedPseudonymXsiteSsc,
}

impl Config {
    /// The configuration's identifier.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KnownOffenderMatchingSsc => "known-offender-matching-ssc",
            Self::KnownOffenderMatchingPsc => "known-offender-matching-psc",
            Self::AccountRecoverySsc { .. } => "account-recovery-ssc",
            Self::UserManagedPseudonymXsiteSsc => "user-managed-pseudonym-xsite-ssc",
        }
    }
}

/// The pseudorandom function of a `pseudonym`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Prf {
    /// `sha-256`.
    Sha256,
    /// `aes-128` (nym_auth 0.7, "PRF `aes-128`").
    Aes128,
    /// `hashdh-bls12381g1`.
    HashdhBls12381G1,
}

impl Prf {
    /// The PRF named `text`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "sha-256" => Some(Self::Sha256),
            "aes-128" => Some(Self::Aes128),
            "hashdh-bls12381g1" => Some(Self::HashdhBls12381G1),
            _ => None,
        }
    }

    /// Whether the catalogue defines this PRF for `form` and `config` (nym_auth 0.7, `pseudonym`,
    /// "Parameters"): `sha-256` for `mso_mdoc` and every configuration; `aes-128` for `mso_mdoc`
    /// and the configurations whose `prover_input` is public; `hashdh-bls12381g1` for `bbs_cd`
    /// and `known-offender-matching-ssc`.
    #[must_use]
    pub fn defined_for(self, form: Form, config: &Config) -> bool {
        match (self, form) {
            (Self::Sha256, Form::Mdoc) => true,
            (Self::Aes128, Form::Mdoc) => !matches!(config, Config::UserManagedPseudonymXsiteSsc),
            (Self::HashdhBls12381G1, Form::BbsCd) => *config == Config::KnownOffenderMatchingSsc,
            (Self::Sha256 | Self::Aes128, Form::BbsCd) | (Self::HashdhBls12381G1, Form::Mdoc) => {
                false
            }
        }
    }
}

/// The parameters of a `pseudonym` item: a configuration and a PRF the catalogue defines for
/// it and the query's form. Its `ver` is 1, the only version.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pseudonym {
    config: Config,
    prf: Prf,
}

impl Pseudonym {
    /// `config`, with `verifier_context` where the configuration takes one.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// `prf`.
    #[must_use]
    pub fn prf(&self) -> Prf {
        self.prf
    }
}

/// The parameters of an `age_check` item.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AgeCheck {
    /// The `range` form (the rulebook's grammar): ages at the proof date.
    Range(AgeRange),
    /// The bound form (`ge`/`le`): full dates, inclusive — the grammar
    /// the deployed verifier chains emit (the realeyes demo's
    /// `nym_auth_pseudonym_age` preset: `{"le": "2008-11-20"}`) and the
    /// native wallet's `PredicateFunctions.AGE_CHECK` accepts. Either
    /// bound alone is an open end.
    Bounds {
        /// E, the `ge` bound: the earliest birth date.
        earliest: Option<Date>,
        /// C, the `le` bound: the latest birth date.
        cutoff: Option<Date>,
    },
}

impl AgeCheck {
    /// E and C at the proof date `d` — both forms answer the same
    /// `Bounds` the systems encode: the `range` form converts its ages
    /// at `d`, the bound form names its dates directly.
    #[must_use]
    pub fn bounds_at(&self, d: Date) -> Bounds {
        match self {
            Self::Range(range) => range.bounds(d),
            // The bound form's dates ARE the bounds — not ages to
            // convert at the proof date. The `Unencodable` class stays
            // unreachable here: a parsed full date within `0000..=9999`
            // is exactly what the systems encode, and a bound outside
            // the system's window refuses at the pair.
            Self::Bounds { earliest, cutoff } => Bounds {
                earliest: earliest.map(Bound::Date),
                cutoff: cutoff.map(Bound::Date),
            },
        }
    }
}

/// The `fn_id` of `pseudonym`.
const PSEUDONYM: &str = "pseudonym";
/// The `fn_id` of `age_check`.
const AGE_CHECK: &str = "age_check";

/// Whether the function `fn_id` has a result (`zkp_req`, Section 3): `pseudonym` has a `bstr`,
/// `age_check` none.
#[must_use]
pub fn has_result(fn_id: &FnId) -> bool {
    fn_id.as_str() == PSEUDONYM
}

/// One `_req` item, typed: its function, the function's parameters and its `return`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Item {
    /// `pseudonym`, whose `bstr` result `results` carries under `ret`.
    Pseudonym {
        /// The parameters.
        pseudonym: Pseudonym,
        /// `return`.
        ret: ReturnHandle,
    },
    /// `age_check`, an assertion: `results` carries `true` under its `return`, when it has one.
    AgeCheck {
        /// The parameters.
        check: AgeCheck,
        /// `return`.
        ret: Option<ReturnHandle>,
    },
}

impl Item {
    /// `return`.
    #[must_use]
    pub fn ret(&self) -> Option<&ReturnHandle> {
        match self {
            Self::Pseudonym { ret, .. } => Some(ret),
            Self::AgeCheck { ret, .. } => ret.as_ref(),
        }
    }

    /// The parameters of a `pseudonym`.
    #[must_use]
    pub fn pseudonym(&self) -> Option<&Pseudonym> {
        match self {
            Self::Pseudonym { pseudonym, .. } => Some(pseudonym),
            Self::AgeCheck { .. } => None,
        }
    }

    /// The parameters of an `age_check`.
    #[must_use]
    pub fn age_check(&self) -> Option<&AgeCheck> {
        match self {
            Self::AgeCheck { check, .. } => Some(check),
            Self::Pseudonym { .. } => None,
        }
    }
}

/// The `pseudonym` item of an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PseudonymItem<'q> {
    /// Its `_req` index.
    pub index: ItemIndex,
    /// Its parameters.
    pub pseudonym: &'q Pseudonym,
    /// Its `return`.
    pub ret: &'q ReturnHandle,
}

/// A nym_auth Credential Query: a `zkp_req` query that follows the catalogue's rules.
#[derive(Debug, Clone, PartialEq)]
pub struct NymAuthQuery {
    query: ZkpReqQuery,
    form: Form,
    items: Vec<Item>,
}

/// A `zkp_req` query sorted by the catalogue.
#[derive(Debug, Clone, PartialEq)]
pub enum Catalogued {
    /// A query for a nym_auth attestation.
    NymAuth(NymAuthQuery),
    /// A query for another credential type. The catalogue does not apply to it.
    OtherType(ZkpReqQuery),
}

impl Catalogued {
    /// The query as `zkp_req` reads it.
    #[must_use]
    pub fn into_query(self) -> ZkpReqQuery {
        match self {
            Self::NymAuth(query) => query.query,
            Self::OtherType(query) => query,
        }
    }

    /// The nym_auth query; `None` for a query for another credential type.
    #[must_use]
    pub fn nym_auth(self) -> Option<NymAuthQuery> {
        match self {
            Self::NymAuth(query) => Some(query),
            Self::OtherType(_) => None,
        }
    }
}

impl NymAuthQuery {
    /// The query's `doctype_value` (OpenID4VP 1.0, B.2.3): the `docType` the device signature
    /// binds in `DeviceAuthentication` (nym_auth 0.7, "Binding"). `None` for the `bbs_cd`
    /// form.
    #[must_use]
    pub fn doc_type(&self) -> Option<DocType> {
        match self.query().credential_type() {
            CredentialType::MsoMdoc { doctype } => Some(doctype.clone()),
            _ => None,
        }
    }

    /// Reads `query` against the catalogue. A query for another credential type comes back as
    /// [`Catalogued::OtherType`].
    ///
    /// # Errors
    ///
    /// [`CatalogueRule`]: the first rule the query breaks.
    pub fn from_query(query: ZkpReqQuery) -> Result<Catalogued, CatalogueRule> {
        let Some(form) = form_of(query.credential_type())? else {
            return Ok(Catalogued::OtherType(query));
        };
        if query.holder_binding() == HolderBinding::Waived {
            return Err(CatalogueRule::HolderBindingWaived);
        }
        let items = query
            .items()
            .iter()
            .enumerate()
            .map(|(index, item)| read_item(ItemIndex::new(index), item, form))
            .collect::<Result<Vec<_>, _>>()?;
        query
            .options()
            .iter()
            .try_for_each(|option| check_option(option, &items))?;
        Ok(Catalogued::NymAuth(Self { query, form, items }))
    }

    /// The query as `zkp_req` reads it.
    #[must_use]
    pub fn query(&self) -> &ZkpReqQuery {
        &self.query
    }

    /// The attestation form it asks for.
    #[must_use]
    pub fn form(&self) -> Form {
        self.form
    }

    /// `_req`, typed, in order.
    #[must_use]
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// The typed items of `option`, with their `_req` indexes.
    pub fn option_items<'a>(
        &'a self,
        option: &'a QueryOption,
    ) -> impl Iterator<Item = (ItemIndex, &'a Item)> + 'a {
        option
            .items()
            .iter()
            .filter_map(move |&index| self.items.get(index.value()).map(|item| (index, item)))
    }

    /// The bounds of `option` at the date `d`: those of its `age_check`, or the widest.
    #[must_use]
    pub fn option_bounds(&self, option: &QueryOption, d: Date) -> Bounds {
        self.option_items(option)
            .find_map(|(_, item)| item.age_check())
            .map_or(Bounds::WIDEST, |check| check.bounds_at(d))
    }

    /// The `pseudonym` item of `option`.
    pub fn option_pseudonym<'a>(&'a self, option: &'a QueryOption) -> Option<PseudonymItem<'a>> {
        self.option_items(option)
            .find_map(|(index, item)| match item {
                Item::Pseudonym { pseudonym, ret } => Some(PseudonymItem {
                    index,
                    pseudonym,
                    ret,
                }),
                Item::AgeCheck { .. } => None,
            })
    }
}

/// The form a query asks for. nym_auth 0.7, "Credential Query": for `mso_mdoc`,
/// `doctype_value` is `"eu.europa.ec.eudi.nym_auth.1"`, or any `docType` in the item layout.
fn form_of(credential_type: &CredentialType) -> Result<Option<Form>, CatalogueRule> {
    match credential_type {
        CredentialType::MsoMdoc { .. } => Ok(Some(Form::Mdoc)),
        CredentialType::Profiled {
            source_format,
            meta,
        } if source_format.as_str() == "bbs_cd" => match meta.get("schema_id_value") {
            Some(Node::String(schema)) => Ok((schema == BBS_SCHEMA_ID).then_some(Form::BbsCd)),
            None => Err(CatalogueRule::SchemaIdInvalid(ParamFault::Absent)),
            Some(_) => Err(CatalogueRule::SchemaIdInvalid(ParamFault::WrongType)),
        },
        CredentialType::SdJwt { .. }
        | CredentialType::W3c { .. }
        | CredentialType::Profiled { .. } => Ok(None),
    }
}

fn check_option(option: &QueryOption, items: &[Item]) -> Result<(), CatalogueRule> {
    let functions = option
        .items()
        .iter()
        .filter_map(|index| items.get(index.value()));
    let (pseudonyms, ages) = functions.fold((0_usize, 0_usize), |(p, a), item| match item {
        Item::Pseudonym { .. } => (p + 1, a),
        Item::AgeCheck { .. } => (p, a + 1),
    });
    if pseudonyms > 1 {
        return Err(CatalogueRule::PseudonymRepeated {
            option: option.req_set(),
        });
    }
    if ages > 1 {
        return Err(CatalogueRule::AgeCheckRepeated {
            option: option.req_set(),
        });
    }
    Ok(())
}

fn read_item(index: ItemIndex, item: &ReqItem, form: Form) -> Result<Item, CatalogueRule> {
    match item.fn_id().as_str() {
        PSEUDONYM => {
            let ret = item
                .ret()
                .cloned()
                .ok_or(CatalogueRule::PseudonymReturnMissing { item: index })?;
            let pseudonym = read_pseudonym(index, item.params(), form)?;
            Ok(Item::Pseudonym { pseudonym, ret })
        }
        AGE_CHECK => Ok(Item::AgeCheck {
            check: read_age_check(index, item.params())?,
            ret: item.ret().cloned(),
        }),
        _ => Err(CatalogueRule::FunctionUnknown { item: index }),
    }
}

fn only_params(index: ItemIndex, params: &Object<'_>, known: &[&str]) -> Result<(), CatalogueRule> {
    if params.names().any(|k| !known.contains(&k)) {
        return Err(CatalogueRule::ParamUnknown { item: index });
    }
    Ok(())
}

/// The string parameter `name`.
fn text_param<'p>(params: &'p Object<'_>, name: &str) -> Result<&'p str, ParamFault> {
    params
        .get(name)
        .ok_or(ParamFault::Absent)?
        .as_str()
        .ok_or(ParamFault::WrongType)
}

fn read_pseudonym(
    index: ItemIndex,
    params: &Object<'_>,
    form: Form,
) -> Result<Pseudonym, CatalogueRule> {
    only_params(index, params, &["config", "ver", "prf", "verifier_context"])?;
    let config_invalid = |fault| CatalogueRule::ConfigInvalid { item: index, fault };
    let name = text_param(params, "config").map_err(config_invalid)?;
    let config =
        read_config(name, params.get("verifier_context")).map_err(|fault| match fault {
            ConfigFault::Name => config_invalid(ParamFault::Value),
            ConfigFault::Context(fault) => {
                CatalogueRule::VerifierContextInvalid { item: index, fault }
            }
        })?;
    // nym_auth catalogue, "Parameters": `ver` is an integer, and any integer other than 1,
    // whatever its size, makes the query invalid.
    match params.get("ver") {
        Some(Node::Number(ver)) if ver.as_u64() == Some(1) => {}
        Some(Node::Number(ver)) if ver.is_integer() => {
            return Err(ver_invalid(index, ParamFault::Value))
        }
        Some(_) => return Err(ver_invalid(index, ParamFault::WrongType)),
        None => return Err(ver_invalid(index, ParamFault::Absent)),
    }
    let prf_invalid = |fault| CatalogueRule::PrfInvalid { item: index, fault };
    let prf = Prf::parse(text_param(params, "prf").map_err(prf_invalid)?)
        .ok_or(prf_invalid(ParamFault::Value))?;
    if !prf.defined_for(form, &config) {
        return Err(CatalogueRule::PrfUndefined { item: index, prf });
    }
    Ok(Pseudonym { config, prf })
}

fn ver_invalid(item: ItemIndex, fault: ParamFault) -> CatalogueRule {
    CatalogueRule::VerInvalid { item, fault }
}

/// Why `config` and `verifier_context` name no configuration.
#[derive(Debug, thiserror::Error)]
enum ConfigFault {
    /// `config` names none.
    #[error("`config` names none")]
    Name,
    /// `verifier_context` breaks its rule for the configuration.
    #[error("`verifier_context` breaks its rule for the configuration")]
    Context(#[from] ContextFault),
}

/// The configuration named `name`. `verifier_context` is required for account recovery and
/// forbidden elsewhere.
fn read_config(name: &str, context: Option<&Node<'_>>) -> Result<Config, ConfigFault> {
    let config = match name {
        "known-offender-matching-ssc" => Config::KnownOffenderMatchingSsc,
        "known-offender-matching-psc" => Config::KnownOffenderMatchingPsc,
        "user-managed-pseudonym-xsite-ssc" => Config::UserManagedPseudonymXsiteSsc,
        "account-recovery-ssc" => {
            let text = context
                .ok_or(ContextFault::Absent)?
                .as_str()
                .ok_or(ContextFault::WrongType)?;
            let verifier_context = VerifierContext::parse(text).map_err(ContextFault::Invalid)?;
            return Ok(Config::AccountRecoverySsc { verifier_context });
        }
        _ => return Err(ConfigFault::Name),
    };
    match context {
        None => Ok(config),
        Some(_) => Err(ConfigFault::Context(ContextFault::Forbidden)),
    }
}

fn read_age_check(index: ItemIndex, params: &Object<'_>) -> Result<AgeCheck, CatalogueRule> {
    // Two grammars, one item — the verifier chains speak both (the
    // catalogue aligns with the deployed code, the rulebook's v0.5
    // `range`-only direction notwithstanding): the rulebook's `range`
    // form (`"18+"` — ages at the proof date) and the BOUND form
    // `ge`/`le` (full dates `YYYY-MM-DD`, inclusive — the realeyes
    // demo's `nym_auth_pseudonym_age` preset emits `le`, which the
    // catalogue refused as `param_unknown` and the web wallet could
    // not answer: issue #149; the native wallet's
    // `PredicateFunctions.AGE_CHECK` accepts it). ONE form per item,
    // never mixed; at least one bound in the bound form.
    if params.get("range").is_some() {
        // The `range` form: the rulebook's grammar, unchanged. A bound
        // parameter beside it is a parameter the form does not define.
        only_params(index, params, &["range"])?;
        let syntax = |fault| CatalogueRule::RangeSyntax { item: index, fault };
        let range =
            AgeRange::parse(text_param(params, "range").map_err(syntax)?).map_err(|e| match e {
                RangeError::Syntax => syntax(ParamFault::Value),
                RangeError::Inverted => CatalogueRule::RangeInverted { item: index },
            })?;
        return Ok(AgeCheck::Range(range));
    }
    // The bound form: `ge` and/or `le` as full dates, inclusive.
    only_params(index, params, &["ge", "le"])?;
    let bound = |name: &'static str| -> Result<Option<Date>, CatalogueRule> {
        match params.get(name) {
            None => Ok(None),
            Some(value) => {
                let text = value.as_str().ok_or_else(|| bound_syntax(index, name))?;
                // The circuits compare ten ASCII characters: only a
                // four-digit canonical `full-date` parses (the
                // native reader's rule; the round-trip check
                // refuses every other ISO spelling).
                let date = Date::parse(text).ok_or_else(|| bound_syntax(index, name))?;
                if date.to_string() != text {
                    return Err(bound_syntax(index, name));
                }
                Ok(Some(date))
            }
        }
    };
    let earliest = bound("ge")?;
    let cutoff = bound("le")?;
    if earliest.is_none() && cutoff.is_none() {
        // No `range`, no bound: the item says nothing. The `range`
        // form's absent arm (`err_range_bare_age` pins it); this is the
        // bound form's.
        return Err(CatalogueRule::RangeSyntax {
            item: index,
            fault: ParamFault::Absent,
        });
    }
    if let (Some(e), Some(c)) = (earliest, cutoff) {
        if e > c {
            // `ge` after `le`: the inverted window — the `range` form's
            // inversion rule in the bound grammar.
            return Err(CatalogueRule::RangeInverted { item: index });
        }
    }
    Ok(AgeCheck::Bounds { earliest, cutoff })
}

/// The bound form's syntax fault (a `ge`/`le` parameter that is not a
/// full date).
fn bound_syntax(index: ItemIndex, name: &'static str) -> CatalogueRule {
    CatalogueRule::RangeSyntax {
        item: index,
        fault: ParamFault::Bound(name),
    }
}
