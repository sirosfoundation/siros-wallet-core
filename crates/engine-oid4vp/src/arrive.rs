//! How a flow's start carries its request (design §10.4, gap G1): the Authorization Request URI a
//! link or a QR code holds, as a JSON string; or a DC API request as an object, its `data` beside
//! the `origin` the platform reports (W3C Digital Credentials API §5.1).

use wmp_core::methods::FlowStartParams;

/// The request a flow's start carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Start {
    /// By URI: the URI as received.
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
    /// A DC API object without the Origin.
    #[error("the DC API request names no origin")]
    Origin,
}

/// A.1's protocol identifiers.
const UNSIGNED: &str = "openid4vp-v1-unsigned";
const SIGNED: &str = "openid4vp-v1-signed";
const MULTISIGNED: &str = "openid4vp-v1-multisigned";

/// The request a flow's start carries. An object is a DC API request: `protocol` and `data`
/// when it holds both, else its members less `origin` as `data`, the protocol read from that
/// shape (A.3): `request` a signed request, `signatures` a multisigned one, else unsigned.
///
/// # Errors
///
/// [`StartError`]: the start carries nothing the core path reads.
pub(crate) fn read(params: &FlowStartParams) -> Result<Start, StartError> {
    let raw = params.params.as_deref().ok_or(StartError::Absent)?;
    let value: serde_json::Value = serde_json::from_str(raw.get()).map_err(|_| StartError::Json)?;
    match value {
        serde_json::Value::String(uri) => Ok(Start::Uri(uri)),
        serde_json::Value::Object(mut object) => {
            let origin = match object.remove("origin") {
                Some(serde_json::Value::String(origin)) => origin,
                _ => return Err(StartError::Origin),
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
