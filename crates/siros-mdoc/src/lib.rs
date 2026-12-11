//! The mdoc format plug-in (OpenID4VP 1.0 B.2, Credential Format Identifier `mso_mdoc`):
//! `meta.doctype_value` (B.2.3), the card and rows from OpenID4VCI `credential_metadata`
//! display, the Verifier's COSE algorithms (B.2.4), `DeviceSigned` data elements as transaction
//! response members as the MSO's KeyAuthorizations admit them (B.2.1, ISO/IEC 18013-5
//! §9.1.2.4), and the presentation: a DeviceResponse authenticated by a device signature or a
//! device MAC (ISO/IEC 18013-5 §9.1.3), in ISO/IEC 18013-5's CBOR and COSE. The registration
//! holds the credential's IssuerSigned as its `mso_mdoc` document, which phase 2 alone reads.
//!
//! A credential's view is the claims kit's (`type`, `metadata`, `values`, `issuer`) with
//! `issuer_alg` and `issuer_curve`, IssuerAuth's COSE algorithm and key curve; `device_alg` and
//! `device_curve`, the device key's, without `device_curve` for an AKP key (RFC 9964 §8.1); and
//! `key_authorizations`, `{"namespaces": [...],
//! "elements": {namespace: [...]}}`; and `validity`, `not_before` and `not_after` from the MSO's
//! `validityInfo`. Its `values` hold the issuer-signed data elements by name space; its
//! `byte_strings` and `dates` state which of their strings hold a byte string or a date.
#![cfg_attr(
    feature = "resolve",
    doc = "[`registration::Registered`] builds it from a stored mdoc."
)]
#![cfg_attr(
    not(feature = "resolve"),
    doc = "`registration::Registered`, with the feature `resolve`, builds it from a stored mdoc."
)]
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

mod cose;
mod doc_type;
mod view;

#[cfg(feature = "resolve")]
mod device_authentication;
#[cfg(feature = "resolve")]
mod device_mac;
#[cfg(feature = "resolve")]
pub mod issuer_signed;
#[cfg(feature = "resolve")]
mod presentation;
#[cfg(feature = "resolve")]
pub mod registration;
#[cfg(feature = "resolve")]
pub mod stored;
#[cfg(feature = "resolve")]
mod transcript;

#[cfg(feature = "test-util")]
pub use device_mac::TestDeviceMac;
#[cfg(feature = "resolve")]
pub use device_mac::{DeviceMac, Mac};
pub use doc_type::DocType;
#[cfg(feature = "resolve")]
pub use presentation::DeviceAuthRefused;
#[cfg(feature = "resolve")]
pub use transcript::{
    Handover, HandoverUri, SessionTranscript, SessionTranscriptBytes, Thumbprint, ThumbprintFault,
    TranscriptError,
};

use std::error::Error;

use siros_explain::Explain;
use siros_openid4vp::claims::kit::{
    self, ClaimsFormat, ClaimsPlugin, ClaimsView, Constraint, VpFormatsMember,
};
use siros_openid4vp::claims::{Claim, ClaimPath, Claims, Step};
use siros_openid4vp::ids::{CredentialType, FormatId, FormatName, InvalidId, QueryId};
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::{
    Carriage, Clause, Detail, Fault, Format, FormatQuery, Member, ViewAdditions,
};
use siros_openid4vp::refusal::{ErrorCode, Refusal, RequestRule};
use siros_openid4vp::request::{AgreeableKey, Query};
use siros_openid4vp::routing::EntryNaming;
use siros_openid4vp::wallet::Credential;
use siros_openid4vp::wallet_metadata::Placement;
use siros_syntax::AllOf;

use cose::DeviceKeyView;
use view::MdocMembers;

siros_explain::scope!("mdoc");

/// The Credential Format Identifier.
const NAME: FormatName = siros_syntax::checked!(FormatName, "mso_mdoc");
const ID: &str = NAME.as_str();
/// The claim display member holding the label (OpenID4VCI Appendix B.2).
const LABEL: &str = "name";

/// The name space of nym_auth's `bsc` and `psc` (nym_auth rulebook, "Document type and
/// namespace": "The namespace of bsc and psc MUST be eu.nym_auth.v1 in both layouts").
const NYM_AUTH_NAMESPACE: &str = "eu.nym_auth.v1";

/// The data elements of [`NYM_AUTH_NAMESPACE`] no presentation discloses. The nym_auth rulebook,
/// "Non-disclosure": "A Wallet Unit MUST NOT disclose bsc or psc in a presentation. A query that
/// asks for either is invalid." An item-layout credential, such as a PID, carries them beside
/// its other data elements.
const UNDISCLOSABLE: [&str; 2] = ["bsc", "psc"];

/// The `docType` of a nym_auth attestation that no `mso_mdoc` query matches. The nym_auth
/// rulebook, "Non-disclosure": "A Wallet Unit MUST NOT present a credential of docType
/// eu.europa.ec.eudi.nym_auth.1 other than in zkp_req. A Credential Query of another format, with
/// or without claims, matches no such credential." In the decoy-digest layout its MSO's digests
/// are `bsc` and `psc`, so any presentation discloses them.
const NYM_AUTH_DOCTYPE: &str = "eu.europa.ec.eudi.nym_auth.1";

/// nym_auth's non-disclosure rule (nym_auth rulebook, "Non-disclosure") over the names a query
/// and a credential carry. The plug-in's request rule and its matching read it, and so does a
/// flow that reads no core `Query`, such as the engine's `main` path.
#[derive(Debug, Clone, Copy, Default)]
pub struct NonDisclosure;

impl NonDisclosure {
    /// The data element no presentation discloses that a claims path of `namespace` and
    /// `element` names: `bsc` or `psc` of `eu.nym_auth.v1`. "A Wallet Unit MUST NOT disclose bsc
    /// or psc in a presentation. A query that asks for either is invalid."
    #[must_use]
    pub fn undisclosable(namespace: &str, element: &str) -> Option<&'static str> {
        UNDISCLOSABLE
            .into_iter()
            .find(|undisclosable| namespace == NYM_AUTH_NAMESPACE && element == *undisclosable)
    }

    /// Whether no `mso_mdoc` query matches a credential of `doctype`: "A Credential Query of
    /// another format, with or without claims, matches no such credential."
    #[must_use]
    pub fn hides(doctype: &str) -> bool {
        doctype == NYM_AUTH_DOCTYPE
    }
}

/// The plug-in's fault error: the log line, and the error that caused the fault.
#[derive(Debug, thiserror::Error, Explain)]
#[error("{detail}")]
#[explain(id = "fault")]
struct MdocFault {
    #[explain(skip)]
    detail: Detail,
    #[source]
    cause: Option<Box<dyn Error + Send + Sync>>,
}

/// The plug-in's fault, its log line written by `detail`.
pub(crate) fn fault(detail: Detail) -> Fault {
    Fault::new(MdocFault {
        detail,
        cause: None,
    })
}

/// The plug-in's fault caused by an error, its log line written by `detail`.
pub(crate) fn caused(detail: Detail, cause: impl Error + Send + Sync + 'static) -> Fault {
    Fault::new(MdocFault {
        detail,
        cause: Some(Box::new(cause)),
    })
}

/// The rules of an `mso_mdoc` query the kit reports under the query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum MdocRule {
    /// B.2.3: `meta.doctype_value` is no string.
    #[error("meta.doctype_value is not a string (B.2.3)")]
    #[explain(id = "rules.doctype")]
    Doctype,
    /// §7.2: a claims path pointer is no name space and data element identifier.
    #[error("is not [name space, data element identifier] (OpenID4VP §7.2)")]
    #[explain(id = "rules.pointer")]
    Pointer,
}

/// A claim asks for `bsc` or `psc` of `eu.nym_auth.v1`, which no presentation discloses. The
/// nym_auth rulebook makes such a query invalid, which its "Outcomes" answer with
/// `invalid_request`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[explain(id = "rules.undisclosable")]
#[error(
    "mso_mdoc {query}: claims[{claim}] asks for {element} of eu.nym_auth.v1, which no presentation \
     discloses (nym_auth rulebook, Non-disclosure)"
)]
pub struct Undisclosable {
    /// The query's id.
    pub query: QueryId<'static>,
    /// The claim's position.
    pub claim: usize,
    /// The data element.
    pub element: &'static str,
}

impl RequestRule for Undisclosable {
    fn code(&self) -> ErrorCode {
        ErrorCode::INVALID_REQUEST
    }
}

/// The mdoc format plug-in. A transaction's response members are data elements of the
/// `DeviceSigned` name spaces; its proof writes none itself.
#[derive(Debug, Clone)]
pub struct Mdoc {
    id: FormatId<'static>,
}

impl Mdoc {
    /// The plug-in.
    pub fn new() -> Result<Self, InvalidId> {
        Ok(Self {
            id: FormatId::parse(ID)?,
        })
    }
}

impl Format for Mdoc {
    fn id(&self) -> FormatId<'_> {
        self.id.borrowed()
    }

    /// None: `DeviceNameSpaces` holds the transactions' data elements alone.
    fn reserved(&self) -> &[Member] {
        &[]
    }

    /// ES256 (-7) for IssuerAuth and the device signature (B.2.4; HAIP §7).
    fn wallet_formats(&self) -> Result<Node<'static>, Fault> {
        Node::parse(r#"{"issuerauth_alg_values":[-7],"deviceauth_alg_values":[-7]}"#)
            .map_err(|e| caused(siros_openid4vp::detail!("the formats member"), e))
    }

    /// `DeviceSigned` carries a profile's members as elements of its name spaces (ISO/IEC 18013-5
    /// §8.3.2.1.2.2).
    fn placement(&self) -> Option<Placement> {
        Some(Placement::NameSpaces)
    }

    /// The credential's doctype: ISO/IEC 18013-5 defines no inheritance.
    fn additions<'c>(
        &self,
        credential: &'c Credential<'c>,
    ) -> Result<Box<dyn ViewAdditions + 'c>, Fault> {
        kit::additions(self, credential)
    }

    fn query<'q>(
        &'q self,
        query: &'q Query<'q>,
        context: siros_openid4vp::routing::QueryContext<'q>,
    ) -> Result<Box<dyn FormatQuery + 'q>, AllOf<Refusal>> {
        kit::query(self, query, &context)
    }
}

impl ClaimsFormat for Mdoc {
    fn id(&self) -> FormatName {
        NAME
    }

    /// OpenID4VCI B.2: a claim's display entry holds its `name`.
    fn label_key(&self) -> &'static str {
        LABEL
    }

    fn vp_formats_clause(&self) -> Clause {
        Clause::cited("OpenID4VP B.2 vp_formats_supported")
    }

    /// B.2.4: a COSE algorithm identifier is an integer.
    fn is_algorithm(&self, value: &Node<'_>) -> bool {
        matches!(value, Node::Number(number) if !number.text().contains(['.', 'e', 'E']))
    }

    /// B.2.3: `meta.doctype_value` is a string.
    fn read_meta<'n, 'm>(
        &self,
        meta: Option<&'n Node<'m>>,
    ) -> Result<&'n Node<'m>, Box<dyn Explain>> {
        meta.filter(|meta| meta.get("doctype_value").and_then(Node::as_str).is_some())
            .ok_or_else(|| Box::new(MdocRule::Doctype) as Box<dyn Explain>)
    }

    /// B.2.3: the credential's docType is `doctype_value`.
    /// The view's `type`, the doctype.
    fn types<'n>(&self, view: &'n Node<'n>) -> Result<Vec<CredentialType<'n>>, Fault> {
        view.get("type")
            .and_then(Node::as_str)
            .and_then(|doctype| CredentialType::parse(doctype).ok())
            .map(|doctype| vec![doctype])
            .ok_or_else(|| fault(siros_openid4vp::detail!("a view without a doctype")))
    }

    /// B.2.3: `doctype_value` is the credential's doctype. A credential of `docType`
    /// `eu.europa.ec.eudi.nym_auth.1` matches no query (nym_auth rulebook, "Non-disclosure").
    fn meta_matches(&self, meta: &Node<'_>, types: &[CredentialType<'_>]) -> bool {
        meta.get("doctype_value")
            .and_then(Node::as_str)
            .is_some_and(|doctype| {
                !NonDisclosure::hides(doctype) && matches!(types, [kind] if *kind == *doctype)
            })
    }

    /// A `DeviceSigned` data element the transaction writes answers a claim naming it, unless the
    /// claim asks for values: the element's value is made at presentation.
    fn written(&self, claim: &Claim<'_>, provided: &[Member]) -> bool {
        let [Step::Key(namespace), Step::Key(element)] = claim.path().steps() else {
            return false;
        };
        claim.values().is_none()
            && provided.iter().any(|member| {
                matches!(member, Member::Element { namespace: n, element: e } if n == namespace && e == element)
            })
    }

    /// §7.2: a claims path pointer into an mdoc is a name space and a data element identifier.
    fn pointer_refusal(&self, path: &ClaimPath<'_>) -> Option<Box<dyn Explain>> {
        (!matches!(path.steps(), [Step::Key(_), Step::Key(_)]))
            .then(|| Box::new(MdocRule::Pointer) as Box<dyn Explain>)
    }
}

impl ClaimsPlugin for Mdoc {
    /// A claim that asks for a data element no presentation discloses makes the query invalid
    /// ([`Undisclosable`]). A claim set or `values` changes nothing: every claim of the query
    /// counts. The kit refuses claims that break DCQL's structure, so no claim is read then.
    fn rules(&self, query: &Query<'_>, _naming: EntryNaming) -> Vec<Refusal> {
        let Ok(claims) = Claims::parse(query.object()) else {
            return Vec::new();
        };
        claims
            .claims()
            .iter()
            .enumerate()
            .filter_map(|(claim, asked)| {
                let [Step::Key(namespace), Step::Key(element)] = asked.path().steps() else {
                    return None;
                };
                let element = NonDisclosure::undisclosable(namespace, element)?;
                Some(Refusal::new(Undisclosable {
                    query: query.id().clone().into_owned(),
                    claim,
                    element,
                }))
            })
            .collect()
    }

    /// B.2.4: IssuerAuth's algorithm under `issuerauth_alg_values`; the device key's signature
    /// algorithm under `deviceauth_alg_values`, with the device MAC's identifiers (B.2.2's rules 1
    /// and 3) when a Verifier key on the device key's curve lets the wallet agree the MAC key.
    fn algorithms<'v>(
        &self,
        view: &ClaimsView<'v>,
        keys: &[AgreeableKey<'_>],
    ) -> Result<Vec<Constraint<'v>>, Fault> {
        let members = MdocMembers::of(view);
        let device = members.device_key()?;
        let mac = reader_key(device, keys)
            .and_then(|_| device.curve())
            .and_then(cose::mac_row);
        let identifiers =
            |ids: Vec<i64>| ids.into_iter().map(|id| Node::integer(id.into())).collect();
        Ok(vec![
            Constraint {
                member: VpFormatsMember::new("issuerauth_alg_values"),
                matched: identifiers(members.issuer_auth()?.identifiers()),
                also: Vec::new(),
            },
            Constraint {
                member: VpFormatsMember::new("deviceauth_alg_values"),
                matched: identifiers(
                    device
                        .signature_identifiers()
                        .into_iter()
                        .chain(mac)
                        .collect(),
                ),
                also: identifiers(mac.map(|_| cose::HMAC_256_256).into_iter().collect()),
            },
        ])
    }

    /// B.2.1: each member is a data element the MSO's KeyAuthorizations authorize, by its name
    /// space or as an element; an unauthorized one is an unsupported transaction data type.
    fn carries(
        &self,
        _query: &Query<'_>,
        view: &ClaimsView<'_>,
        members: &[Member],
    ) -> Result<Carriage, Fault> {
        let authorizations = MdocMembers::of(view).key_authorizations()?;
        Ok(
            if members
                .iter()
                .all(|member| authorizations.authorizes(member))
            {
                Carriage::Carried
            } else {
                Carriage::Uncarried
            },
        )
    }
}

#[cfg(feature = "resolve")]
/// Asks for the device key's signature, or MACs with the device MAC module when the build holds
/// it.
impl<H> siros_openid4vp::host::FormatHost<H> for Mdoc
where
    H: siros_openid4vp::host::MayHave<dyn DeviceMac>,
{
    fn answer<'q>(
        &'q self,
        query: &'q Query<'q>,
        context: siros_openid4vp::host::AnsweredContext<'q>,
    ) -> Result<Box<dyn siros_openid4vp::host::AnsweredQuery<H> + 'q>, AllOf<Refusal>> {
        kit::answer(self, query, context)
    }
}

#[cfg(feature = "resolve")]
impl<H> kit::ClaimsPresent<H> for Mdoc
where
    H: siros_openid4vp::host::MayHave<dyn DeviceMac>,
{
    /// ISO/IEC 18013-5 §9.1.3 and OpenID4VP B.2.4: a device authentication the Verifier
    /// accepts, with the device MAC module when the host's type holds it.
    fn revalidate(
        &self,
        revalidating: kit::Revalidating<'_>,
        _host: &H,
    ) -> Result<Option<Box<dyn siros_openid4vp::plugins::FindingData>>, Fault> {
        presentation::revalidate::<H>(&revalidating)
    }

    fn present(
        &self,
        presenting: kit::Presenting<'_>,
        host: &H,
    ) -> Result<siros_openid4vp::host::Presented, siros_openid4vp::host::PresentError> {
        presentation::present(presenting, &self.id, host)
    }
}

/// The first Verifier key on the device key's curve: OpenID4VP §5.1 `jwks` holds the keys the
/// wallet needs to make a presentation, here to agree the device MAC key (ISO/IEC 18013-5
/// §9.1.3.5). An AKP device key has no curve, so it agrees no key.
fn reader_key<'k>(
    device: DeviceKeyView,
    keys: impl IntoIterator<Item = &'k AgreeableKey<'k>>,
) -> Option<&'k AgreeableKey<'k>> {
    keys.into_iter().find(|key| {
        device
            .curve()
            .is_some_and(|curve| key.curve().as_str() == curve.name())
    })
}

/// The claims kit's statements of the credential's card.
#[cfg(feature = "register")]
impl siros_openid4vp::plugins::Statements for Mdoc {
    fn statements(
        &self,
        credential: &Credential<'_>,
        env: &siros_openid4vp::rows::Env,
        schemas: siros_i18n::Schemas<'_>,
    ) -> Result<Vec<Box<dyn siros_i18n::Message>>, Fault> {
        kit::statements(self, credential, env, schemas)
    }
}
