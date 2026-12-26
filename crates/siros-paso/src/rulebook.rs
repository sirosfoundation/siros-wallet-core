//! The rulebooks of PaSO's types: Payment, Generic and Mandate, and PaSO View's generic renderer
//! for every other `urn:paso:sca:` type. Each decides the metadata a type renders with, its
//! payload rules, its claim order and sections, and the wallet's own strings it falls back on.

use std::borrow::Cow;
use std::fmt;

use siros_explain::Explain;
use siros_i18n::Message;
use siros_openid4vp::claims::Concrete;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::refusal::ReprItem;

use crate::entry::Payload;
use crate::outcome::{NotCompatible, Outcome, Unsupported};
use crate::path::{at, concrete_text};

/// The exact type identifier of the Payment rulebook.
pub const PAYMENT: &str = "urn:paso:sca:global:payment:1";
const GENERIC: &str = "urn:paso:sca:global:generic";
const MANDATE: &str = "urn:paso:sca:global:mandate";
/// The prefix of every PaSO type identifier.
pub const PASO: &str = "urn:paso:sca:";

// Keep borrowed paths covariant over the metadata lifetime. Cow<[&str]>
// is invariant and cannot serve both static and per-request metadata.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Paths<'p, T> {
    Fixed(&'p [T]),
    #[cfg(feature = "scheme")]
    Read(Vec<T>),
}

impl<T> AsRef<[T]> for Paths<'_, T> {
    fn as_ref(&self) -> &[T] {
        match self {
            Self::Fixed(paths) => paths,
            #[cfg(feature = "scheme")]
            Self::Read(paths) => paths,
        }
    }
}

/// A non-empty path of member names in a payment payload.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClaimKeys<'p>(Paths<'p, &'p str>);

impl<'p> ClaimKeys<'p> {
    /// The member names in path order.
    #[must_use]
    pub fn keys(&self) -> &[&'p str] {
        self.0.as_ref()
    }

    /// A scheme's non-empty path of member names (Proof Metadata §3).
    #[cfg(feature = "scheme")]
    #[must_use]
    pub fn read(node: &'p Node<'p>) -> Option<Self> {
        let path = node.as_array().filter(|keys| !keys.is_empty())?;
        let keys = path.iter().map(Node::as_str).collect::<Option<Vec<_>>>()?;
        Some(Self(Paths::Read(keys)))
    }
}

/// The claims a payment's payload must hold.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RequiredClaims<'p>(Paths<'p, ClaimKeys<'p>>);

impl<'p> RequiredClaims<'p> {
    /// Each required path in declaration order.
    pub fn paths(&self) -> impl Iterator<Item = &[&'p str]> {
        self.0.as_ref().iter().map(ClaimKeys::keys)
    }
}

/// A payment header and its required payload paths (Payment §1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PaymentClaims<'p> {
    /// The header's counterparty.
    pub counterparty: ClaimKeys<'p>,
    /// The header's amount.
    pub amount: ClaimKeys<'p>,
    /// The required payload claims.
    pub required: RequiredClaims<'p>,
}

const PAYEE: ClaimKeys<'static> = ClaimKeys(Paths::Fixed(&["payee", "name"]));
const AMOUNT: ClaimKeys<'static> = ClaimKeys(Paths::Fixed(&["amount"]));
const PAYEE_ID: ClaimKeys<'static> = ClaimKeys(Paths::Fixed(&["payee", "id"]));

/// PaSO's Payment §1 header and required claims.
pub const PAYMENT_CLAIMS: PaymentClaims<'static> = PaymentClaims {
    counterparty: PAYEE,
    amount: AMOUNT,
    required: RequiredClaims(Paths::Fixed(&[AMOUNT, PAYEE, PAYEE_ID])),
};

impl<'p> PaymentClaims<'p> {
    /// Read a scheme's `payment` parameter (Proof Metadata §3).
    ///
    /// # Errors
    ///
    /// [`Unsupported::Payment`] for a missing or malformed path or `required` array.
    #[cfg(feature = "scheme")]
    pub fn read(node: &'p Node<'p>) -> Result<Self, Unsupported> {
        let path = |key| {
            node.get(key)
                .and_then(ClaimKeys::read)
                .ok_or(Unsupported::Payment)
        };
        let required = node
            .get("required")
            .and_then(Node::as_array)
            .ok_or(Unsupported::Payment)?
            .iter()
            .map(ClaimKeys::read)
            .collect::<Option<Vec<_>>>()
            .ok_or(Unsupported::Payment)?;
        Ok(Self {
            counterparty: path("counterparty")?,
            amount: path("amount")?,
            required: RequiredClaims(Paths::Read(required)),
        })
    }
}

/// Which rulebook renders a type: the exact identifier first, then the longest prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// PaSO View §2-4: the generic renderer.
    View,
    /// The Payment rulebook with its claims ([`PAYMENT_CLAIMS`]): View's rendering; the type
    /// presents as a payment.
    Payment,
    /// The Generic rulebook: payload member order, `payment_payload` as a delimited section.
    Generic,
    /// The Mandate rulebook: its own claims, labels and order.
    Mandate,
}

impl Family {
    /// The rulebook of a type identifier; `None` outside `urn:paso:sca:`.
    fn of(kind: &str) -> Option<Self> {
        if kind == PAYMENT {
            return Some(Self::Payment);
        }
        let generic = kind
            .strip_prefix(GENERIC)
            .is_some_and(|rest| rest.starts_with(':'));
        let mandate = kind
            .strip_prefix(MANDATE)
            .is_some_and(|rest| rest.starts_with(':'));
        match (generic, mandate, kind.starts_with(PASO)) {
            (true, _, _) => Some(Self::Generic),
            (_, true, _) => Some(Self::Mandate),
            (_, _, true) => Some(Self::View),
            _ => None,
        }
    }
}

/// A type identifier with the rulebook that renders it: one under `urn:paso:sca:`
/// ([`PasoType::parse`]), or one another profile keeps ([`PasoType::rendered_by`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasoType<'t> {
    text: Cow<'t, str>,
    family: Family,
}

/// A type identifier outside `urn:paso:sca:`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[error("{type} is no urn:paso:sca: type")]
#[explain(id = "type.not_paso_type")]
pub struct NotPasoType {
    /// The type as written.
    r#type: String,
}

impl<'t> PasoType<'t> {
    /// The type a text identifies.
    ///
    /// # Errors
    ///
    /// The text is outside `urn:paso:sca:`.
    pub fn parse(text: &'t str) -> Result<Self, NotPasoType> {
        Family::of(text)
            .map(|family| Self::rendered_by(text, family))
            .ok_or_else(|| NotPasoType {
                r#type: text.to_owned(),
            })
    }

    /// A type under a profile's own identifier, rendered by a family's rulebook.
    #[must_use]
    pub const fn rendered_by(text: &'t str, family: Family) -> Self {
        Self {
            text: Cow::Borrowed(text),
            family,
        }
    }

    /// The type identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The rulebook that renders it.
    #[must_use]
    pub const fn family(&self) -> Family {
        self.family
    }

    /// The type, owning its text.
    #[must_use]
    pub fn to_owned_type(&self) -> PasoType<'static> {
        PasoType {
            text: Cow::Owned(self.text.clone().into_owned()),
            family: self.family,
        }
    }
}

impl fmt::Display for PasoType<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// The subtype of `<base>:1` or `<base>:<subtype>:1`, `Some("")` for none; `None` for an
/// identifier of another form or a subtype outside `[a-z0-9-]+`.
fn subtype<'t>(kind: &'t str, base: &str) -> Option<&'t str> {
    let middle = kind.strip_prefix(base)?.strip_suffix(":1")?;
    if middle.is_empty() {
        return Some(middle);
    }
    middle.strip_prefix(':').filter(|name| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// A Generic type identifier's subtype (Generic §1), as the wallet's wording tells subtypes apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenericSubtype {
    /// `urn:paso:sca:global:generic:1`.
    None,
    /// `urn:paso:sca:global:generic:aisp:1`.
    Aisp,
    /// Any other `urn:paso:sca:global:generic:<subtype>:1`.
    Other,
}

impl GenericSubtype {
    /// The subtype of a Generic type identifier.
    pub(crate) fn of(kind: &PasoType<'_>) -> Result<Self, Unsupported> {
        match subtype(kind.as_str(), GENERIC) {
            Some("") => Ok(Self::None),
            Some("aisp") => Ok(Self::Aisp),
            Some(_) => Ok(Self::Other),
            None => Err(Unsupported::NotGeneric {
                kind: kind.to_owned_type(),
            }),
        }
    }
}

/// A Mandate type identifier's subtype (Mandate §1), as the wallet's wording tells subtypes apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MandateSubtype {
    /// `urn:paso:sca:global:mandate:1`.
    None,
    /// `urn:paso:sca:global:mandate:emandate:1`.
    Emandate,
    /// `urn:paso:sca:global:mandate:agentic:1`.
    Agentic,
    /// Any other `urn:paso:sca:global:mandate:<subtype>:1`.
    Other,
}

impl MandateSubtype {
    /// The subtype of a Mandate type identifier.
    pub(crate) fn of(kind: &PasoType<'_>) -> Result<Self, Unsupported> {
        match subtype(kind.as_str(), MANDATE) {
            Some("") => Ok(Self::None),
            Some("emandate") => Ok(Self::Emandate),
            Some("agentic") => Ok(Self::Agentic),
            Some(_) => Ok(Self::Other),
            None => Err(Unsupported::NotMandate {
                kind: kind.to_owned_type(),
            }),
        }
    }
}

/// The rulebook of a type with its subtype: what renders it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Rulebook<'p> {
    /// PaSO View's generic renderer.
    View,
    /// The Payment rulebook with its claims: PaSO's own, or those a scheme's metadata names.
    Payment(PaymentClaims<'p>),
    /// The Generic rulebook and the type's subtype.
    Generic(GenericSubtype),
    /// The Mandate rulebook and the type's subtype.
    Mandate(MandateSubtype),
}

impl Rulebook<'_> {
    /// The wallet's transaction title when the metadata gives none (Proof Metadata §3.2).
    #[must_use]
    pub fn title(&self) -> Title {
        match self {
            Self::View => Title::Transaction,
            Self::Payment(_) => Title::Payment,
            Self::Generic(GenericSubtype::Aisp) => Title::DataSharing,
            Self::Generic(GenericSubtype::None | GenericSubtype::Other) => Title::GenericPayment,
            Self::Mandate(MandateSubtype::None) => Title::AccountDelegate,
            Self::Mandate(MandateSubtype::Emandate) => Title::RecurringPayment,
            Self::Mandate(MandateSubtype::Agentic) => Title::AgentPurchase,
            Self::Mandate(MandateSubtype::Other) => Title::Mandate,
        }
    }

    /// The wallet's confirm action when the metadata gives none.
    #[must_use]
    pub fn confirm(&self) -> Confirm {
        match self {
            Self::View => Confirm::Confirm,
            Self::Generic(GenericSubtype::Aisp) => Confirm::AllowSharing,
            Self::Payment(_) | Self::Generic(GenericSubtype::None | GenericSubtype::Other) => {
                Confirm::Pay
            }
            Self::Mandate(MandateSubtype::None) => Confirm::Delegate,
            Self::Mandate(MandateSubtype::Emandate) => Confirm::Mandate,
            Self::Mandate(MandateSubtype::Agentic) => Confirm::Agent,
            Self::Mandate(MandateSubtype::Other) => Confirm::Authorize,
        }
    }

    /// The title of the section the embedded `payment_payload` renders in (Generic §3.2,
    /// Mandate §2.2); `None` for a rulebook without sections.
    #[must_use]
    pub fn section(&self) -> Option<Section> {
        match self {
            Self::View | Self::Payment(_) => None,
            Self::Generic(_) => Some(Section::PaymentDetails),
            Self::Mandate(MandateSubtype::Emandate) => Some(Section::FirstCollection),
            Self::Mandate(
                MandateSubtype::None | MandateSubtype::Agentic | MandateSubtype::Other,
            ) => Some(Section::Payment),
        }
    }

    /// Whether a claim instance shows its label alone though not `label_only`: a `null` custom
    /// claim of the Generic rulebook (Generic §3.1 rule 4).
    #[must_use]
    pub fn label_alone(&self, path: &[Concrete<'_>], value: &Node<'_>) -> bool {
        matches!(self, Self::Generic(_))
            && *value == Node::Null
            && matches!(path, [Concrete::Key(key)] if key != "transaction_id" && key != "payment_payload")
    }

    /// The rulebook's payload rules beyond conformance.
    pub(crate) fn check_payload(&self, payload: Payload<'_>) -> Result<(), Outcome> {
        let object = payload.object();
        match self {
            Self::View => Ok(()),
            Self::Payment(claims) => required(payload.node(), claims.required.paths(), |member| {
                NotCompatible::PaymentRequired { member }
            }),
            Self::Generic(_) => {
                if object.members().len() > 11 {
                    return Err(NotCompatible::GenericProperties.into());
                }
                if !object
                    .get("transaction_id")
                    .and_then(Node::as_str)
                    .is_some_and(|id| !id.is_empty())
                {
                    return Err(NotCompatible::GenericTransactionId.into());
                }
                // At most 11 properties with `transaction_id` among them leave at most 10
                // custom claims (Generic §3).
                if let Some(custom) = object.members().iter().find(|member| {
                    !matches!(member.name.as_ref(), "transaction_id" | "payment_payload")
                        && !matches!(member.value, Node::Null | Node::String(_))
                }) {
                    return Err(NotCompatible::GenericCustom {
                        claim: custom.name.to_string(),
                    }
                    .into());
                }
                embedded(object, |member| NotCompatible::GenericPayment { member })
            }
            Self::Mandate(_) => embedded(object, |member| NotCompatible::MandatePayment { member }),
        }
    }
}

/// Each claim of `paths` present in a payment payload: a claim of a non-object is absent.
fn required<'k>(
    payment: &Node<'_>,
    paths: impl Iterator<Item = &'k [&'k str]>,
    absent: fn(ReprItem) -> NotCompatible,
) -> Result<(), Outcome> {
    for path in paths {
        let concrete: Vec<Concrete<'_>> = path
            .iter()
            .map(|key| Concrete::Key(Cow::Borrowed(key)))
            .collect();
        let found = match payment {
            Node::Object(_) => at(payment, &concrete).map_err(NotCompatible::from)?,
            _ => None,
        };
        if found.is_none() {
            return Err(absent(concrete_text(&concrete)).into());
        }
    }
    Ok(())
}

/// An embedded `payment_payload`, when present, holds the fields the Payment rulebook requires
/// (Generic §3.2, Mandate §2.2).
fn embedded(payload: &Object<'_>, absent: fn(ReprItem) -> NotCompatible) -> Result<(), Outcome> {
    payload.get("payment_payload").map_or(Ok(()), |embedded| {
        required(embedded, PAYMENT_CLAIMS.required.paths(), absent)
    })
}

/// A transaction title of the wallet's own, by rulebook: a message of the crate's module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Message)]
pub enum Title {
    /// PaSO View's generic renderer.
    #[message(id = "title.transaction")]
    Transaction,
    /// The Payment rulebook.
    #[message(id = "title.payment")]
    Payment,
    /// The Generic rulebook's `aisp` subtype.
    #[message(id = "title.data_sharing")]
    DataSharing,
    /// The Generic rulebook's other subtypes.
    #[message(id = "title.generic_payment")]
    GenericPayment,
    /// The Mandate rulebook without a subtype.
    #[message(id = "title.account_delegate")]
    AccountDelegate,
    /// The Mandate rulebook's `emandate` subtype.
    #[message(id = "title.recurring_payment")]
    RecurringPayment,
    /// The Mandate rulebook's `agentic` subtype.
    #[message(id = "title.agent_purchase")]
    AgentPurchase,
    /// The Mandate rulebook's other subtypes.
    #[message(id = "title.mandate")]
    Mandate,
}

/// A confirm action of the wallet's own, by rulebook: a message of the crate's module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Message)]
pub enum Confirm {
    /// PaSO View's generic renderer.
    #[message(id = "confirm.confirm")]
    Confirm,
    /// The Generic rulebook's `aisp` subtype.
    #[message(id = "confirm.allow_sharing")]
    AllowSharing,
    /// The Payment rulebook and the Generic rulebook's other subtypes.
    #[message(id = "confirm.pay")]
    Pay,
    /// The Mandate rulebook without a subtype.
    #[message(id = "confirm.delegate")]
    Delegate,
    /// The Mandate rulebook's `emandate` subtype.
    #[message(id = "confirm.mandate")]
    Mandate,
    /// The Mandate rulebook's `agentic` subtype.
    #[message(id = "confirm.agent")]
    Agent,
    /// The Mandate rulebook's other subtypes.
    #[message(id = "confirm.authorize")]
    Authorize,
}

/// The title of the section an embedded `payment_payload` renders in: a message of the crate's
/// module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Message)]
pub enum Section {
    /// The Generic rulebook's.
    #[message(id = "section.payment_details")]
    PaymentDetails,
    /// The Mandate rulebook's `emandate` subtype's.
    #[message(id = "section.first_collection")]
    FirstCollection,
    /// The Mandate rulebook's other subtypes'.
    #[message(id = "section.payment")]
    Payment,
}
