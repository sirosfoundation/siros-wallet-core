//! A transaction data profile that binds by first match over the types a credential supports,
//! or every such entry.
//!
//! A credential's `test` document: `{"supports": [types], "nonconforming": [entries], "stale"?:
//! [entries phase 2 finds no longer hold]}`.

use std::borrow::Cow;

use siros_i18n::Context;
use siros_openid4vp::claims::Concrete;
use siros_openid4vp::consent::{HeaderItem, PaymentHeader, TransactionBlock, UiLabels};
use siros_openid4vp::detail;
use siros_openid4vp::hash;
use siros_openid4vp::host::{Authentication, AuthenticationNeed, ProfileHost};
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::{
    Answered, Attested, AttestedName, AttestedText, Binding, Bound, BoundEntries, Carriage,
    Exclude, Fault, FetchedRecord, Member, MemberValue, Members, NoCandidate, Profile,
};
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::{Entry, EntryIndex, Request};
use siros_openid4vp::rows::{
    DisplayItem, DisplayValue, Env, HttpsUrl, Image, ImageRef, WalletText,
};
use siros_openid4vp::wallet::Credential;

use crate::format::{DoubleText, resolve};
use crate::rules::{EntryRule, Excluded};
use crate::{caused, fault};

/// Which compatible entries the profile binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binds {
    /// The first, answered with the entries the record attests (`binding`).
    First,
    /// Every one, answered with OpenID4VP B.3.3.1's hashes.
    Every,
}

/// The entries phase 2 found no longer hold: (credential id, entry) pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stale(pub Vec<(String, usize)>);

static BINDING: [Member; 1] = [Member::claim("binding")];

/// The section's logo: a PNG of one transparent pixel.
const LOGO: [u8; 67] = [
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

/// The test profile.
#[derive(Debug, Clone)]
pub struct TestProfile {
    binds: Binds,
    stale: Vec<(String, usize)>,
}

impl TestProfile {
    /// A profile that knows of no stale entry.
    #[must_use]
    pub const fn new(binds: Binds) -> Self {
        Self {
            binds,
            stale: Vec::new(),
        }
    }

    /// Which entries it binds.
    #[must_use]
    pub const fn binds(&self) -> Binds {
        self.binds
    }
}

/// The credential's `test` document.
fn document<'c>(credential: &'c Credential<'_>) -> Result<Node<'c>, Fault> {
    let bytes = credential.document("test").ok_or_else(|| {
        fault(detail!(
            "{id}: no test document",
            id = credential.id.to_string()
        ))
    })?;
    let what = || detail!("{id}: test document", id = credential.id.to_string());
    let text = std::str::from_utf8(bytes).map_err(|e| caused(what(), e))?;
    Node::parse(text).map_err(|e| caused(what(), e))
}

/// The array member of the document, which a test document holds.
fn array<'d>(
    document: &'d Node<'d>,
    member: &str,
    credential: &Credential<'_>,
) -> Result<&'d [Node<'d>], Fault> {
    document
        .get(member)
        .and_then(Node::as_array)
        .ok_or_else(|| {
            fault(detail!(
                "{id}: test document without {member}",
                id = credential.id.to_string(),
                member = member.to_owned()
            ))
        })
}

/// Whether an array lists the entry's index.
fn lists(items: &[Node<'_>], entry: EntryIndex) -> bool {
    items
        .iter()
        .any(|item| matches!(item, Node::Number(n) if n.as_u64() == Some(entry.get() as u64)))
}

impl Profile for TestProfile {
    type Finding = Stale;

    fn refusals(&self, request: &Request<'_>, entries: &[EntryIndex]) -> Vec<Refusal> {
        request
            .indexed_entries()
            .filter(|(index, _)| entries.contains(index))
            .flat_map(|(index, entry)| {
                hash::rule(entry, request.envelope().hashes()).map(|rule| {
                    Refusal::new(EntryRule {
                        entry: index.get(),
                        rule,
                    })
                })
            })
            .collect()
    }

    fn members(
        &self,
        _placement: siros_openid4vp::wallet_metadata::Placement,
    ) -> Option<&[Member]> {
        Some(match self.binds {
            Binds::Every => &hash::MEMBERS,
            Binds::First => &BINDING,
        })
    }

    /// The entries' indexes as the reference: a row of it and a logo row in a section, a
    /// transaction header when the first entry is of type `t2`, and a hint.
    fn bind(
        &self,
        binding: Binding<'_>,
        _env: &Env,
        context: &Context,
    ) -> Result<Bound, NoCandidate> {
        let document = document(binding.credential)?;
        let supported = array(&document, "supports", binding.credential)?;
        let nonconforming = array(&document, "nonconforming", binding.credential)?;
        let fit: Vec<(EntryIndex, &Entry<'_>)> = binding
            .request
            .indexed_entries()
            .filter(|(index, entry)| {
                binding.entries.contains(index)
                    && supported
                        .iter()
                        .any(|kind| kind.as_str() == Some(entry.kind().as_str()))
                    && !lists(nonconforming, *index)
                    && !self.stale.iter().any(|(credential, e)| {
                        *credential == binding.credential.id.as_str() && *e == index.get()
                    })
            })
            .collect();
        let (Some((_, head)), Carriage::Carried) = (fit.first(), binding.carriage) else {
            return Err(Exclude::new(Excluded::NoEntry).into());
        };
        let head_kind = head.kind().as_str().to_owned();
        let t2 = head_kind == "t2";
        let chosen = match self.binds {
            Binds::Every => fit,
            Binds::First => fit.into_iter().take(1).collect(),
        };
        if self.binds == Binds::Every {
            let entries: Vec<_> = chosen.iter().map(|(_, entry)| *entry).collect();
            let algorithm = hash::algorithm(&entries, binding.request.envelope().hashes())
                .map_err(|rule| caused(detail!("a bound entry"), rule))?;
            if algorithm.is_none() {
                return Err(Exclude::new(Excluded::NoAlgorithm).into());
            }
        }
        let reference: Vec<String> = chosen
            .iter()
            .map(|(index, _)| index.get().to_string())
            .collect();
        let reference = reference.join(",");
        let chosen = chosen.into_iter().map(|(index, _)| index).collect();
        let entries = BoundEntries::select(binding.entries, chosen)
            .map_err(|e| caused(detail!("bound entries"), e))?;
        let section = resolve(context, &DoubleText::Section)?;
        let section_children = vec![
            DisplayItem::leaf(
                vec![key("section"), key("reference")],
                resolve(context, &DoubleText::Reference)?,
                DisplayValue::Text(resolve(context, &DoubleText::written(reference.as_str()))?),
            ),
            DisplayItem::leaf(
                vec![key("section"), key("logo")],
                resolve(context, &DoubleText::Logo)?,
                DisplayValue::Image(Image::Embedded(ImageRef::new(
                    siros_openid4vp::rows::ImageSource::Data(Box::new(LOGO)),
                    siros_openid4vp::rows::ImageMedia::PNG,
                    siros_openid4vp::rows::ImageWidth::new(1),
                    siros_openid4vp::rows::ImageHeight::new(1),
                ))),
            )
            .with_type("image"),
        ];
        let items = vec![DisplayItem::group(
            vec![key("section")],
            section,
            section_children,
        )];
        let payment = if t2 {
            Some(PaymentHeader {
                counterparty: HeaderItem {
                    id: vec![key("payee"), key("name")],
                    label: resolve(context, &DoubleText::Merchant)?,
                    value: resolve(context, &DoubleText::Merchant)?,
                    value_type: None,
                    raw: None,
                },
                amount: HeaderItem {
                    id: vec![key("amount")],
                    label: resolve(context, &DoubleText::written("amount"))?,
                    value: resolve(context, &DoubleText::written("1.00 EUR"))?,
                    value_type: Some("iso_currency_amount"),
                    raw: None,
                },
            })
        } else {
            None
        };
        let mut ui_labels = UiLabels::of(
            resolve(
                context,
                &DoubleText::Entries {
                    reference: reference.clone(),
                },
            )?,
            resolve(context, &DoubleText::Confirm)?,
            resolve(context, &WalletText::Deny)?,
        );
        ui_labels.insert(
            UiLabels::SECURITY_HINT,
            resolve(
                context,
                &DoubleText::Hint {
                    reference: reference.clone(),
                },
            )?,
        );
        Ok(Bound {
            entries,
            attested: Attested::new(vec![(
                AttestedName::new("entries"),
                AttestedText::new(reference),
            )])
            .map_err(|e| caused(detail!("attested"), e))?,
            transaction: TransactionBlock {
                r#type: head_kind,
                ui_labels,
                items,
                payment,
            },
        })
    }
}

/// Needs no module.
impl<H> ProfileHost<H> for TestProfile {
    /// No resource.
    fn wanted(&self, _record: Answered<'_>, _host: &H) -> Result<Vec<HttpsUrl>, Fault> {
        Ok(Vec::new())
    }

    fn informed(&self, findings: &[&Stale]) -> Self {
        let mut stale = self.stale.clone();
        for Stale(pairs) in findings {
            for pair in pairs {
                if !stale.contains(pair) {
                    stale.push(pair.clone());
                }
            }
        }
        Self {
            binds: self.binds,
            stale,
        }
    }

    /// Presence.
    fn authentication(&self, _record: Answered<'_>) -> Result<AuthenticationNeed, Fault> {
        Ok(AuthenticationNeed::Presence)
    }

    fn revalidate(&self, record: FetchedRecord<'_>, _host: &H) -> Result<Option<Stale>, Fault> {
        let record = record.record();
        let document = document(record.credential())?;
        let listed = match document.get("stale") {
            None => &[][..],
            Some(_) => array(&document, "stale", record.credential())?,
        };
        let stale: Vec<(String, usize)> = record
            .entries()
            .entries()
            .iter()
            .filter(|index| lists(listed, **index))
            .map(|index| (record.credential().id.to_string(), index.get()))
            .collect();
        Ok((!stale.is_empty()).then_some(Stale(stale)))
    }

    fn respond(
        &self,
        record: Answered<'_>,
        _host: &H,
        _authentication: &Authentication,
    ) -> Result<Members, Fault> {
        match self.binds {
            Binds::Every => {
                let entries = record
                    .entries()
                    .entries()
                    .iter()
                    .map(|index| {
                        record
                            .request()
                            .entry(*index)
                            .ok_or_else(|| fault(detail!("a bound entry the request lacks")))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                hash::members(&entries, record.request().envelope().hashes())
                    .map_err(|e| caused(detail!("B.3.3.1 hashes"), e))
            }
            Binds::First => {
                let entries = record
                    .attested()
                    .get("entries")
                    .ok_or_else(|| fault(detail!("the record attests no entries")))?;
                let [binding] = BINDING.clone();
                Members::new(vec![(
                    binding,
                    MemberValue::Text(entries.as_str().to_owned()),
                )])
                .map_err(|e| caused(detail!("binding"), e))
            }
        }
    }
}

/// The id step of a member name.
const fn key(name: &'static str) -> Concrete<'static> {
    Concrete::Key(Cow::Borrowed(name))
}
