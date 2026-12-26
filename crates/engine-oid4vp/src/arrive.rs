//! How a flow's start carries its request (design §10.4, gap G1):
//! - the Authorization Request URI a link or a QR code holds, as a JSON string;
//! - a DC API request as an object, its `data` beside the `origin` the platform reports (W3C
//!   Digital Credentials API §5.1);
//! - an object without `origin`: the parameter form, the members of the link's query.

use siros_openid4vp::arrival::{DcApiProtocols, Received, Unreadable};
use siros_openid4vp::ids::{ClientId, CredentialId, Origin};
use siros_openid4vp::matching::Invocation;
use siros_openid4vp::request::{QueryIndex, RequestDigest};
use siros_openid4vp::uri::{FormBody, NotForm, RedirectUri};
use siros_syntax::AllOf;
use wmp_core::methods::FlowStartParams;

/// The request a flow's start carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Start {
    /// By URI: the URI as received, or the one written from the parameter form's members.
    Uri(String),
    /// Over the DC API: A.1's protocol, `data` as text and the Origin.
    DcApi {
        /// The protocol identifier: as the start names it, else read from `data`'s shape.
        protocol: String,
        /// `data`, as JSON text.
        data: String,
        /// The Origin the platform reports.
        origin: String,
    },
}

/// The platform's selection, resolved against the current account by the trusted adapter.
pub enum PickerSelection {
    /// The user opened the wallet. Offer the full chooser.
    Wallet,
    /// Zero-based DCQL query indices and local credential IDs in picker slot order.
    /// A lost reference must abort the invocation, never become a wallet-only launch.
    Entries(Vec<(usize, String)>),
}

struct Picker {
    digest: RequestDigest,
    slots: AllOf<(QueryIndex, CredentialId<'static>)>,
}

/// An original local request and, for a picker launch, the choices bound to it.
/// Only the trusted local adapter supplies a selection. Every answer needs wallet review.
pub struct LocalPresentation {
    start: Start,
    picker: Option<Picker>,
}

impl LocalPresentation {
    /// The original Authorization Request URI from a link or QR code.
    #[must_use]
    pub fn uri(uri: String) -> Self {
        Self {
            start: Start::Uri(uri),
            picker: None,
        }
    }

    /// Bind the picker selection to the protocol, exact request data and verified platform
    /// origin. The adapter must obtain the origin from the OS, independently of the request.
    ///
    /// # Errors
    ///
    /// The input is unreadable or an explicit selection is empty or malformed.
    pub fn dc_api(
        protocol: &str,
        data: String,
        verified_origin: &str,
        selection: PickerSelection,
    ) -> Result<Self, StartError> {
        let origin = Origin::parse(verified_origin).map_err(|_| StartError::Origin)?;
        let received = Received::dc_api(protocol, &data, origin, &DcApiProtocols::ALL)
            .map_err(StartError::DcApi)?;
        let picker = match selection {
            PickerSelection::Wallet => None,
            PickerSelection::Entries(entries) => {
                let slots = entries
                    .into_iter()
                    .map(|(index, id)| {
                        Some((QueryIndex::new(index)?, CredentialId::parse(id).ok()?))
                    })
                    .collect::<Option<Vec<_>>>()
                    .and_then(AllOf::new)
                    .ok_or(StartError::Selection)?;
                Some(Picker {
                    digest: received.digest().clone(),
                    slots,
                })
            }
        };
        Ok(Self {
            start: Start::DcApi {
                protocol: protocol.to_owned(),
                data,
                origin: verified_origin.to_owned(),
            },
            picker,
        })
    }

    pub(crate) fn standard(params: &FlowStartParams) -> Result<Self, StartError> {
        Ok(Self {
            start: read(params)?,
            picker: None,
        })
    }

    pub(crate) fn start(&self) -> &Start {
        &self.start
    }

    pub(crate) fn invocation(&self) -> Invocation<'_> {
        match &self.picker {
            Some(picker) => Invocation::Picker {
                request: &picker.digest,
                slots: picker.slots.items(),
            },
            None => Invocation::Interactive,
        }
    }
}

/// Why a flow's start carries no request the core path reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    /// The start carries no params.
    #[error("the flow start carries no request")]
    Absent,
    /// The params are no JSON.
    #[error("the flow start's request is no JSON")]
    Json,
    /// The params are neither a URI string nor an object.
    #[error("the flow start's request is neither a URI nor a DC API object")]
    Shape,
    /// The platform supplied an unreadable DC API request.
    #[error("unreadable DC API request: {0}")]
    DcApi(#[source] Unreadable),
    /// An explicit picker selection must have at least one well-formed slot.
    #[error("invalid picker selection")]
    Selection,
    /// A DC API object whose origin is not a non-empty string.
    #[error("the DC API request's origin is no string")]
    Origin,
    /// RFC 9101 §5.2 requires the client and Request Object URI. OpenID4VP §5.9.3
    /// also permits a request by value with the `redirect_uri` prefix.
    #[error("the flow start's parameters require string values and a client_id with request_uri or the redirect_uri prefix")]
    Parameters,
    /// The parameter form's members make no query.
    #[error("the flow start's parameters make no query: {0}")]
    Form(#[source] NotForm),
}

/// A.1's protocol identifiers.
const UNSIGNED: &str = "openid4vp-v1-unsigned";
const SIGNED: &str = "openid4vp-v1-signed";
const MULTISIGNED: &str = "openid4vp-v1-multisigned";

/// The request a flow's start carries. An object with `origin` is a DC API request: `protocol`
/// and `data` when it holds both, else its members less `origin` as `data`, the protocol read
/// from that shape (A.3): `request` a signed request, `signatures` a multisigned one, else
/// unsigned. An object without `origin` is the parameter form ([`parameters`]).
///
/// # Errors
///
/// [`StartError`]: the start carries no supported request.
pub(crate) fn read(params: &FlowStartParams) -> Result<Start, StartError> {
    let raw = params.params.as_deref().ok_or(StartError::Absent)?;
    let value: serde_json::Value = serde_json::from_str(raw.get()).map_err(|_| StartError::Json)?;
    match value {
        serde_json::Value::String(uri) => Ok(Start::Uri(uri)),
        serde_json::Value::Object(mut object) => {
            let origin = match object.remove("origin") {
                Some(serde_json::Value::String(origin)) => origin,
                Some(_) => return Err(StartError::Origin),
                None => return parameters(&object),
            };
            if let (Some(serde_json::Value::String(protocol)), Some(data)) =
                (object.get("protocol"), object.get("data"))
            {
                let data = match data {
                    serde_json::Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                return Ok(Start::DcApi {
                    protocol: protocol.clone(),
                    data,
                    origin,
                });
            }
            let protocol = match object.get("request") {
                _ if object.contains_key("signatures") => MULTISIGNED,
                Some(serde_json::Value::Object(_)) => MULTISIGNED,
                Some(_) => SIGNED,
                None => UNSIGNED,
            };
            Ok(Start::DcApi {
                protocol: protocol.to_owned(),
                data: serde_json::Value::Object(object).to_string(),
                origin,
            })
        }
        _ => Err(StartError::Shape),
    }
}

/// The parameter form: the members of an Authorization Request URI's query, decoded. With
/// every member a string, it is the start by URI when `request_uri` and `client_id` are not empty
/// (RFC 9101 §5.2), or when `client_id` names the `redirect_uri` prefix: §5.9.3's request by
/// value, or a `request`, which the core refuses finally when it is signed (A15). The start is
/// `openid4vp://` with the members as its query, in RFC 6749 Appendix B's form, and the core path
/// reads it as it reads the link. Any other form is refused. An empty value counts as
/// omitted (RFC 6749 §3.1), as the core's query reader counts it.
///
/// # Errors
///
/// [`StartError::Parameters`] for an unsupported form, or [`StartError::Form`] when encoding fails.
fn parameters(object: &serde_json::Map<String, serde_json::Value>) -> Result<Start, StartError> {
    let mut members: Vec<(&str, &str)> = Vec::with_capacity(object.len());
    for (name, value) in object {
        let serde_json::Value::String(value) = value else {
            return Err(StartError::Parameters);
        };
        members.push((name.as_str(), value.as_str()));
    }
    let named = |name: &str| {
        members
            .iter()
            .any(|(member, value)| *member == name && !value.is_empty())
    };
    let redirect_uri = members.iter().any(|(member, value)| {
        *member == "client_id" && ClientId::parse(*value).is_ok_and(|id| RedirectUri::names(&id))
    });
    let by_reference = named("request_uri") && named("client_id");
    if !(by_reference || redirect_uri) {
        return Err(StartError::Parameters);
    }
    let query = FormBody::of(&members).map_err(StartError::Form)?;
    Ok(Start::Uri(format!("openid4vp://?{}", query.as_str())))
}
