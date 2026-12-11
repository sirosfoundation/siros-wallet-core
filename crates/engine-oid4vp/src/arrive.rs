//! How a flow's start carries its request (design §10.4, gap G1):
//! - the Authorization Request URI a link or a QR code holds, as a JSON string;
//! - a DC API request as an object, its `data` beside the `origin` the platform reports (W3C
//!   Digital Credentials API §5.1);
//! - an object without `origin`: `main`'s parameter form, the members of the link's query.

use siros_openid4vp::ids::ClientId;
use siros_openid4vp::uri::{FormBody, NotForm, RedirectUri};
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

/// What a flow's start holds for the two paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Read {
    /// A request the core path reads.
    Core(Start),
    /// `main`'s parameter form without a `request_uri` and a `client_id`, or with a member that
    /// is no string: parameters or `request` by value outside the `redirect_uri` prefix, or a bare
    /// `request_uri`. The core path reads no Authorization Request URI from it, and `main`'s path
    /// reads each.
    Main,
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
    /// A DC API object whose `origin` is no string.
    #[error("the DC API request's origin is no string")]
    Origin,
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
/// unsigned. An object without `origin` is `main`'s parameter form ([`parameters`]).
///
/// # Errors
///
/// [`StartError`]: the start carries nothing either path reads.
pub(crate) fn read(params: &FlowStartParams) -> Result<Read, StartError> {
    let raw = params.params.as_deref().ok_or(StartError::Absent)?;
    let value: serde_json::Value = serde_json::from_str(raw.get()).map_err(|_| StartError::Json)?;
    match value {
        serde_json::Value::String(uri) => Ok(Read::Core(Start::Uri(uri))),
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
                return Ok(Read::Core(Start::DcApi {
                    protocol: protocol.clone(),
                    data,
                    origin,
                }));
            }
            let protocol = match object.get("request") {
                _ if object.contains_key("signatures") => MULTISIGNED,
                Some(serde_json::Value::Object(_)) => MULTISIGNED,
                Some(_) => SIGNED,
                None => UNSIGNED,
            };
            Ok(Read::Core(Start::DcApi {
                protocol: protocol.to_owned(),
                data: serde_json::Value::Object(object).to_string(),
                origin,
            }))
        }
        _ => Err(StartError::Shape),
    }
}

/// `main`'s parameter form: the members of an Authorization Request URI's query, decoded. With
/// every member a string, it is the start by URI when `request_uri` and `client_id` are not empty
/// (RFC 9101 §5.2), or when `client_id` names the `redirect_uri` prefix: §5.9.3's request by
/// value, or a `request`, which the core refuses finally when it is signed (A15). The start is
/// `openid4vp://` with the members as its query, in RFC 6749 Appendix B's form, and the core path
/// reads it as it reads the link. Any other form is [`Read::Main`]. An empty value counts as
/// omitted (RFC 6749 §3.1), as the core's query reader counts it.
///
/// # Errors
///
/// [`StartError::Form`]: the members make no query.
fn parameters(object: &serde_json::Map<String, serde_json::Value>) -> Result<Read, StartError> {
    let mut members: Vec<(&str, &str)> = Vec::with_capacity(object.len());
    for (name, value) in object {
        let serde_json::Value::String(value) = value else {
            return Ok(Read::Main);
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
        return Ok(Read::Main);
    }
    let query = FormBody::of(&members).map_err(StartError::Form)?;
    Ok(Read::Core(Start::Uri(format!(
        "openid4vp://?{}",
        query.as_str()
    ))))
}
