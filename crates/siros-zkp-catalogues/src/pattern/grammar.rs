//! The claims grammar flow: a `zkp_req` query read against the rulebook's functions
//! (`pseudonym`, `age_check`) and their parameter rules — the first phase of the standard
//! pattern (claims → seed → derivation → witness → proof → verify).
//!
//! The pattern owns the reading mechanics: the form detection dispatch, the holder-binding
//! rule, the per-item reading, the parameter typing, the `ver` rule and the per-option
//! multiplicity. The rulebook owns the vocabulary: the function identifiers, the named
//! `pseudonym` configurations with their `verifier_context` rules, the PRFs it defines and
//! for which forms, and the mapping of the pattern's [`GrammarFault`]s to its own rules —
//! for nym_auth, the very [`CatalogueRule`](crate::catalogue::CatalogueRule)s the hand-written reference produces (the
//! byte-equivalence bar of #198).

use crate::date::Date;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::request::HolderBinding;
use siros_zkp_req::{ItemIndex, QueryOption, ReqItem, ReturnHandle, ZkpReqQuery};

use crate::age::Bounds;
use crate::catalogue::{AgeCheck, Config, ContextFault, ParamFault, Prf};

use super::features::Feature;
use super::Rulebook;

/// The parameters of a `pseudonym` item: a named configuration and a PRF. Its `ver` is 1,
/// the only version of the standard grammar.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pseudonym {
    /// The named configuration.
    pub config: Config,
    /// The pseudorandom function.
    pub prf: Prf,
}

/// One `_req` item, typed: the function, its parameters, its `return`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Item {
    /// `pseudonym`, whose result `results` carries under `return`.
    Pseudonym {
        /// The parameters.
        pseudonym: Pseudonym,
        /// `return`.
        ret: ReturnHandle,
    },
    /// `age_check`, an assertion: `results` carries `true` under `return`, when it has one.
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

/// A query the rulebook's catalogue applies to: the query, the attestation form it asks for,
/// and its typed items.
pub struct Query<R: Rulebook + ?Sized> {
    query: ZkpReqQuery,
    form: R::Form,
    items: Vec<Item>,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Query<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Query")
            .field("query", &self.query)
            .field("form", &self.form)
            .field("items", &self.items)
            .finish()
    }
}

/// A `zkp_req` query sorted by the rulebook's catalogue.
pub enum Read<R: Rulebook + ?Sized> {
    /// A query for the rulebook's attestation.
    Query(Box<Query<R>>),
    /// A query for another credential type: the rulebook does not apply to it.
    OtherType,
}

impl<R: Rulebook + ?Sized> core::fmt::Debug for Read<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Query(query) => f.debug_tuple("Query").field(query).finish(),
            Self::OtherType => f.debug_tuple("OtherType").finish(),
        }
    }
}

/// Why `config` and `verifier_context` name no configuration of the rulebook's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigFault {
    /// `config` names none.
    #[error("`config` names none")]
    Name,
    /// `verifier_context` breaks its rule for the configuration.
    #[error("`verifier_context` breaks its rule for the configuration")]
    Context(#[from] ContextFault),
}

/// Rulebooks map the shared catalogue grammar to their own errors with
/// [`Rulebook::rule_of`].
pub use crate::catalogue::CatalogueRule as GrammarFault;

impl<R: Rulebook + ?Sized> Query<R> {
    /// Reads `query` against the rulebook's catalogue. A query for another credential type
    /// comes back as [`Read::OtherType`].
    ///
    /// # Errors
    ///
    /// [`Rulebook::Rule`]: the first rule the query breaks — for nym_auth, the first
    /// [`CatalogueRule`](crate::catalogue::CatalogueRule).
    pub fn read(query: ZkpReqQuery) -> Result<Read<R>, R::Rule> {
        let Some(form) = R::form_of(query.credential_type())? else {
            return Ok(Read::OtherType);
        };
        if query.holder_binding() == HolderBinding::Waived {
            return Err(R::rule_of(GrammarFault::HolderBindingWaived));
        }
        let mut items = Vec::with_capacity(query.items().len());
        for (index, item) in query.items().iter().enumerate() {
            let index = ItemIndex::new(index);
            items.push(read_item::<R>(index, item, form)?);
        }
        for option in query.options() {
            check_option::<R>(option, &items)?;
        }
        Ok(Read::Query(Box::new(Self { query, form, items })))
    }

    /// The query as `zkp_req` reads it.
    #[must_use]
    pub fn query(&self) -> &ZkpReqQuery {
        &self.query
    }

    /// The attestation form it asks for.
    #[must_use]
    pub fn form(&self) -> R::Form {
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
    #[must_use]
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

/// One `_req` item, read by the function it names: the rulebook's
/// [`FEATURES`](crate::pattern::Rulebook::FEATURES) entry the `fn_id` resolves to.
fn read_item<R: Rulebook + ?Sized>(
    index: ItemIndex,
    item: &ReqItem,
    form: R::Form,
) -> Result<Item, R::Rule> {
    match Feature::of(R::FEATURES, item.fn_id().as_str()) {
        Some(Feature::Pseudonym { .. }) => {
            let ret = item
                .ret()
                .cloned()
                .ok_or_else(|| R::rule_of(GrammarFault::PseudonymReturnMissing { item: index }))?;
            let pseudonym = read_pseudonym::<R>(index, item.params(), form)?;
            Ok(Item::Pseudonym { pseudonym, ret })
        }
        Some(Feature::AgeCheck { .. }) => {
            let check =
                crate::catalogue::read_age_check(index, item.params()).map_err(R::rule_of)?;
            Ok(Item::AgeCheck {
                check,
                ret: item.ret().cloned(),
            })
        }
        None => Err(R::rule_of(GrammarFault::FunctionUnknown { item: index })),
    }
}

/// An option holds at most one `pseudonym` and one `age_check`.
fn check_option<R: Rulebook + ?Sized>(option: &QueryOption, items: &[Item]) -> Result<(), R::Rule> {
    let (pseudonyms, ages) = option
        .items()
        .iter()
        .filter_map(|index| items.get(index.value()))
        .fold((0_usize, 0_usize), |(p, a), item| match item {
            Item::Pseudonym { .. } => (p + 1, a),
            Item::AgeCheck { .. } => (p, a + 1),
        });
    if pseudonyms > 1 {
        return Err(R::rule_of(GrammarFault::PseudonymRepeated {
            option: option.req_set(),
        }));
    }
    if ages > 1 {
        return Err(R::rule_of(GrammarFault::AgeCheckRepeated {
            option: option.req_set(),
        }));
    }
    Ok(())
}

/// The parameters of the standard `pseudonym` function: `config`, `ver`, `prf` and, for the
/// configuration that takes one, `verifier_context`.
fn read_pseudonym<R: Rulebook + ?Sized>(
    index: ItemIndex,
    params: &Object<'_>,
    form: R::Form,
) -> Result<Pseudonym, R::Rule> {
    const KNOWN: &[&str] = &["config", "ver", "prf", "verifier_context"];
    only_params::<R>(index, params, KNOWN)?;
    let config_invalid = |fault: ParamFault| GrammarFault::ConfigInvalid { item: index, fault };
    let name = text_param(params, "config").map_err(|fault| R::rule_of(config_invalid(fault)))?;
    let config =
        R::read_config(name, params.get("verifier_context")).map_err(|fault| match fault {
            ConfigFault::Name => R::rule_of(config_invalid(ParamFault::Value)),
            ConfigFault::Context(fault) => {
                R::rule_of(GrammarFault::VerifierContextInvalid { item: index, fault })
            }
        })?;
    // nym_auth catalogue, "Parameters": `ver` is an integer, and any integer other than 1,
    // whatever its size, makes the query invalid.
    match params.get("ver") {
        Some(Node::Number(ver)) if ver.as_u64() == Some(1) => {}
        Some(Node::Number(ver)) if ver.is_integer() => {
            return Err(R::rule_of(GrammarFault::VerInvalid {
                item: index,
                fault: ParamFault::Value,
            }));
        }
        Some(_) => {
            return Err(R::rule_of(GrammarFault::VerInvalid {
                item: index,
                fault: ParamFault::WrongType,
            }));
        }
        None => {
            return Err(R::rule_of(GrammarFault::VerInvalid {
                item: index,
                fault: ParamFault::Absent,
            }));
        }
    }
    let prf_invalid = |fault: ParamFault| GrammarFault::PrfInvalid { item: index, fault };
    let prf = R::prf_of(text_param(params, "prf").map_err(|fault| R::rule_of(prf_invalid(fault)))?)
        .ok_or_else(|| R::rule_of(prf_invalid(ParamFault::Value)))?;
    if !R::prf_defined_for(prf, form, &config) {
        return Err(R::rule_of(GrammarFault::PrfUndefined { item: index, prf }));
    }
    Ok(Pseudonym { config, prf })
}

/// A parameter the function does not define.
fn only_params<R: Rulebook + ?Sized>(
    index: ItemIndex,
    params: &Object<'_>,
    known: &[&str],
) -> Result<(), R::Rule> {
    if params.names().any(|k| !known.contains(&k)) {
        return Err(R::rule_of(GrammarFault::ParamUnknown { item: index }));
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
