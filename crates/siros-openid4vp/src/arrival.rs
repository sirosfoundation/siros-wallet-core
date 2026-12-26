//! The request as it reached the wallet: over the DC API with its Origin (Annex A), by a URI with
//! the Request Object fetched from its `request_uri` (§5, RFC 9101), or by a URI unsigned under
//! the `redirect_uri` prefix (§5.9.3). Each form holds its
#![cfg_attr(
    feature = "dc-api",
    doc = "case in every build; [`Received::dc_api`] compiles under the feature `dc-api`, and the URI"
)]
#![cfg_attr(
    not(feature = "dc-api"),
    doc = "case in every build; `Received::dc_api` compiles under the feature `dc-api`, and the URI"
)]
//! forms' constructors, `UriArrival::of` and `Fetch::resume`, under `uri`. Records commit to its
//! digest.

use std::borrow::Cow;
use std::fmt;

use siros_explain::Explain;

use crate::envelope::{ClientIdPlacement, NestedParameter, Parameters};
use crate::ids::{ClientId, Origin};
use crate::jose::{CompactJws, JsonJws, JweError, JwsError};
use crate::json::JsonError;
#[cfg(feature = "dc-api")]
use crate::json::{self, Object};
use crate::request::RequestDigest;
use crate::uri::AuthorizationUri;

/// A DC API exchange protocol (A.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DcApiProtocol {
    /// `openid4vp-v1-unsigned` (A.3.1).
    Unsigned,
    /// `openid4vp-v1-signed` (A.3.2.1).
    Signed,
    /// `openid4vp-v1-multisigned` (A.3.2.2).
    Multisigned,
}

impl DcApiProtocol {
    const ALL: [Self; 3] = [Self::Unsigned, Self::Signed, Self::Multisigned];

    /// The protocol a DC API request names (U1).
    ///
    /// # Errors
    ///
    /// The text names none of A.1's protocols.
    pub fn parse(text: &str) -> Result<Self, Unreadable> {
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.as_str() == text)
            .ok_or_else(|| Unreadable::Protocol {
                protocol: text.to_owned(),
            })
    }

    /// The protocol's identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "openid4vp-v1-unsigned",
            Self::Signed => "openid4vp-v1-signed",
            Self::Multisigned => "openid4vp-v1-multisigned",
        }
    }
}

impl fmt::Display for DcApiProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The DC API protocols the wallet registers with the platform: [`DcApiProtocols::ALL`] under
/// HAIP's width, [`DcApiProtocols::SIGNED`] for a deployment that admits signed requests alone,
/// [`DcApiProtocols::UNSIGNED`] for a build without the feature `signed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DcApiProtocols(&'static [DcApiProtocol]);

impl DcApiProtocols {
    /// The three protocols of A.1.
    pub const ALL: Self = Self(&DcApiProtocol::ALL);
    /// The signed and the multisigned protocol.
    pub const SIGNED: Self = Self(&[DcApiProtocol::Signed, DcApiProtocol::Multisigned]);
    /// The unsigned protocol.
    pub const UNSIGNED: Self = Self(&[DcApiProtocol::Unsigned]);

    /// Whether the wallet registers the protocol.
    #[must_use]
    pub fn holds(&self, protocol: DcApiProtocol) -> bool {
        self.0.contains(&protocol)
    }
}

/// Why a URI is unreadable (U3).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum UriError {
    /// No URI (RFC 3986 §3): fluent-uri's error.
    #[error("no URI: {0}")]
    #[explain(id = "uri.syntax")]
    Syntax(#[explain(skip)] String),
    /// A URI without a query.
    #[error("the URI holds no query")]
    #[explain(id = "uri.query")]
    Query,
    /// A query serde_urlencoded does not read: its error, which holds a message alone.
    #[error("the query: {0}")]
    #[explain(id = "uri.form")]
    Form(#[explain(skip)] String),
    /// A URI longer than [`MAX_TEXT`](crate::json::MAX_TEXT) bytes.
    #[error("the URI is longer than {} bytes", crate::json::MAX_TEXT)]
    #[explain(id = "uri.too_long")]
    TooLong,
}

/// An HTTP status code other than 200, from 100 to 599 (RFC 9110 §15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailedStatus(u16);

impl FailedStatus {
    /// The code; `None` for 200 and for a code outside 100 to 599.
    #[must_use]
    pub const fn new(code: u16) -> Option<Self> {
        if code == 200 || code < 100 || code > 599 {
            None
        } else {
            Some(Self(code))
        }
    }

    /// The code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.0
    }
}

impl fmt::Display for FailedStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Why the caller's fetch of a Request Object failed (§5.10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum FetchFailure {
    /// An HTTP status other than 200.
    #[error("the request_uri answered HTTP {status}")]
    #[explain(id = "fetch.status")]
    Status {
        /// The status.
        status: FailedStatus,
    },
    /// A media type other than `application/oauth-authz-req+jwt`.
    #[error("the request_uri answered another media type than application/oauth-authz-req+jwt")]
    #[explain(id = "fetch.media_type")]
    MediaType,
    /// No response: TLS, DNS, a timeout, the size limit.
    #[error("the request_uri gave no response")]
    #[explain(id = "fetch.transport")]
    Transport,
}

/// A request the wallet cannot read or must not process (the U rules). Its error goes where
/// section 4.5 of the flows design says.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum Unreadable {
    /// U1: a DC API protocol other than A.1's.
    #[error("DC API protocol {protocol:?} is none of OpenID4VP A.1")]
    #[explain(id = "arrival.protocol")]
    Protocol {
        /// The protocol identifier.
        protocol: String,
    },
    /// U1: a protocol of A.1 the wallet does not register.
    #[error("the wallet does not register the DC API protocol {protocol}")]
    #[explain(id = "arrival.unregistered")]
    Unregistered {
        /// The protocol.
        protocol: DcApiProtocol,
    },
    /// U2: DC API `data` without its protocol's shape.
    #[error("the DC API data does not have the {protocol} shape: {cause}")]
    #[explain(id = "arrival.shape")]
    Shape {
        /// The protocol.
        protocol: DcApiProtocol,
        /// What the shape lacks.
        #[source]
        cause: DataShape,
    },
    /// U3: parameters that are no JSON object with unique member names at every level.
    #[error("the parameters: {0}")]
    #[explain(id = "arrival.json")]
    Json(#[source] JsonError),
    /// U3: an Authorization Request URI that cannot be read.
    #[error("the Authorization Request URI: {0}")]
    #[explain(id = "arrival.uri")]
    Uri(#[source] UriError),
    /// U3: a `client_id`, in the URI or the parameters, outside RFC 6749 Appendix A.1's
    /// `*VSCHAR` (%x20-7E), U+FFFD included: what serde_urlencoded reads an octet that is no
    /// UTF-8 as.
    #[error("client_id {client_id:?} holds a character outside RFC 6749 Appendix A.1")]
    #[explain(id = "arrival.client_id")]
    ClientId {
        /// The `client_id`.
        client_id: String,
    },
    /// U4: a parameter given twice, known or unknown; one without a value counts as omitted
    /// (RFC 6749 §3.1).
    #[error("the parameter {parameter} is given twice")]
    #[explain(id = "arrival.repeated")]
    Repeated {
        /// The parameter's name.
        parameter: String,
    },
    /// U5: a URI request without `client_id` (§5.2, RFC 9101 §5).
    #[error("client_id is absent")]
    #[explain(id = "arrival.client_id_absent")]
    ClientIdAbsent,
    /// U6: `request` and `request_uri` together (RFC 9101 §5).
    #[error("request and request_uri are both present")]
    #[explain(id = "arrival.request_and_request_uri")]
    RequestAndRequestUri,
    /// U7: `request_uri` no absolute https URI with a host (RFC 9101 §5.2).
    #[error("request_uri {request_uri:?} is no absolute https URI with a host")]
    #[explain(id = "arrival.request_uri")]
    RequestUri {
        /// The `request_uri`.
        request_uri: String,
    },
    /// U8: `request_uri_method` neither `get` nor `post` (§5.1).
    #[error("request_uri_method {method:?} is neither get nor post")]
    #[explain(id = "arrival.request_uri_method")]
    RequestUriMethod {
        /// The method.
        method: String,
    },
    /// U9: the fetch failed (§5.10.2).
    #[error("the request_uri fetch failed: {0}")]
    #[explain(id = "arrival.fetch")]
    Fetch(#[source] FetchFailure),
    /// U10, U16: a Request Object that is no ES256 JWS.
    #[error("the Request Object: {0}")]
    #[explain(id = "arrival.jws")]
    Jws(#[source] JwsError),
    /// U11: a JWE Request Object after a GET, which posted no key (reading 21).
    #[error("the Request Object is a JWE; a GET posts no key to encrypt one to")]
    #[explain(id = "arrival.encrypted")]
    Encrypted,
    /// U11: a JWE Request Object after a POST that [`JweError`] refuses.
    #[error("the encrypted Request Object: {0}")]
    #[explain(id = "arrival.jwe")]
    Jwe(#[source] JweError),
    /// U11: a JWE the host's module cannot decrypt with the posted key.
    #[error("the encrypted Request Object does not decrypt under the posted key")]
    #[explain(id = "arrival.undecryptable")]
    Undecryptable,
    /// U12: `typ` absent or other than `oauth-authz-req+jwt` (§5).
    #[error("typ {typ:?}: the wallet processes oauth-authz-req+jwt alone")]
    #[explain(id = "arrival.typ")]
    Typ {
        /// The `typ`, when the header names one.
        typ: Option<String>,
    },
    /// U13: a Request Object holding `request` or `request_uri` (RFC 9101 §4).
    #[error("the Request Object holds {parameter}")]
    #[explain(id = "arrival.nested")]
    Nested {
        /// The parameter.
        parameter: NestedParameter,
    },
    /// U14: the `client_id` parameter and the Request Object's differ (§5.10.1).
    #[error("client_id {outer:?} and the Request Object's {inner:?} differ")]
    #[explain(id = "arrival.client_id_mismatch")]
    ClientIdMismatch {
        /// The parameter.
        outer: String,
        /// The Request Object's.
        inner: Option<String>,
    },
    /// U17: a multisigned request with `client_id` in its payload or an unprotected header
    /// (A.3.2.2).
    #[error("multisigned: client_id in the {member}, outside the protected headers")]
    #[explain(id = "arrival.placement")]
    Placement {
        /// Where the request names it.
        member: ClientIdPlacement,
    },
    /// U18: a URI without `request_uri` (HAIP §5.1: signed requests by `request_uri`).
    #[error("the URI holds no request_uri; the wallet reads signed Request Objects by reference")]
    #[explain(id = "arrival.parameters_in_uri")]
    ParametersInUri,
    /// U19: `request` (RFC 9101 §7 `request_not_supported`).
    #[error("the request parameter is unsupported; the wallet reads request_uri")]
    #[explain(id = "arrival.request_by_value")]
    RequestByValue,
}

/// Why `data` lacks the shape A.3.2.1 gives a signed request: a JSON object whose `request` is
/// the JWS.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum DataShape {
    /// `data` is no JSON object with unique member names.
    #[error("{0}")]
    #[explain(id = "arrival.data.json")]
    Json(#[source] JsonError),
    /// `request` is absent or no string.
    #[error("data.request is no string")]
    #[explain(id = "arrival.data.request")]
    Request,
}

/// The request as received. The caller keeps it: phase 2 and a replay parse it again.
#[derive(Debug, Clone)]
pub struct Received<'a> {
    form: ReceivedForm<'a>,
    digest: RequestDigest,
}

/// How the request arrived.
#[derive(Debug, Clone)]
pub enum ReceivedForm<'a> {
    /// Over the DC API, with the Origin the platform reports.
    DcApi {
        /// The Origin.
        origin: Origin<'a>,
        /// The request as `data` holds it.
        request: DcApiRequest<'a>,
    },
    /// By a URI: the URI, and the Request Object fetched from its `request_uri`.
    Uri {
        /// The URI as the link or the QR code holds it, its parameters read.
        uri: AuthorizationUri<'a>,
        /// The Request Object: the body, or a JWE body's plaintext.
        object: CompactJws<'a>,
    },
    /// By a URI, unsigned, under the `redirect_uri` Client Identifier Prefix (§5.9.3: "Requests
    /// using the redirect_uri Client Identifier Prefix cannot be signed"). Only a registry that
    /// takes `RedirectUri` reads one.
    UnsignedUri {
        /// The URI as the link or the QR code holds it.
        uri: &'a str,
        /// The URI's `client_id`, which names the `redirect_uri` prefix.
        client_id: ClientId<'a>,
        /// The parameters as JSON text: the URI's own query, each parameter §5.1 defines as an
        /// object or an array read as JSON (§5.1: "parameters containing objects are transferred
        /// as JSON-serialized strings"); or the payload of the Unsecured JWS Request Object
        /// fetched from its `request_uri` (RFC 9101 §5.2; RFC 7519 §6).
        parameters: String,
        /// Original Unsecured JWS when fetched by reference. Absent for inline parameters.
        object: Option<Cow<'a, str>>,
    },
}

/// A DC API request in its protocol's form (A.3).
#[derive(Debug, Clone)]
pub enum DcApiRequest<'a> {
    /// `data`, the parameters: a JSON object with unique member names at every level (U3).
    Unsigned(Parameters<'a>),
    /// `data.request`, a compact JWS.
    Signed(CompactJws<'a>),
    /// `data.request`, or `data` itself, a JWS JSON Serialization (A.3.2.2; reading 5).
    Multisigned(JsonJws<'a>),
}

impl<'a> Received<'a> {
    /// A DC API request (feature `dc-api`): its protocol, its `data` and the Origin the platform
    /// reports. Refused
    /// per U1 (a protocol outside A.1's or outside `protocols`), U2, U3 for unsigned `data`, U10
    /// and U16.
    ///
    /// # Errors
    ///
    /// The U rule `data` or the protocol breaks.
    #[cfg(feature = "dc-api")]
    pub fn dc_api(
        protocol: &str,
        data: &'a str,
        origin: Origin<'a>,
        protocols: &DcApiProtocols,
    ) -> Result<Self, Unreadable> {
        let protocol = DcApiProtocol::parse(protocol)?;
        if !protocols.holds(protocol) {
            return Err(Unreadable::Unregistered { protocol });
        }
        let request = match protocol {
            DcApiProtocol::Unsigned => {
                DcApiRequest::Unsigned(Parameters::parse(data).map_err(Unreadable::Json)?)
            }
            DcApiProtocol::Signed => {
                let jws = wrapped(data).map_err(|cause| Unreadable::Shape { protocol, cause })?;
                DcApiRequest::Signed(CompactJws::parse(jws).map_err(Unreadable::Jws)?)
            }
            // A.3.2.2's example puts the serialization in `data` itself (reading 5).
            DcApiProtocol::Multisigned => {
                let jws = match wrapped(data) {
                    Ok(jws) => jws,
                    Err(DataShape::Json(_) | DataShape::Request) => Cow::Borrowed(data),
                };
                DcApiRequest::Multisigned(JsonJws::parse(jws).map_err(Unreadable::Jws)?)
            }
        };
        let digest = match &request {
            DcApiRequest::Unsigned(_) => {
                RequestDigest::of(&[origin.as_str().as_bytes(), &[0], data.as_bytes()])
            }
            DcApiRequest::Signed(jws) => RequestDigest::of(&[
                origin.as_str().as_bytes(),
                &[1],
                jws.text().as_bytes(),
                jws.payload().as_bytes(),
            ]),
            DcApiRequest::Multisigned(jws) => RequestDigest::of(&[
                origin.as_str().as_bytes(),
                &[2],
                jws.text().as_bytes(),
                jws.payload().as_bytes(),
            ]),
        };
        Ok(Self {
            form: ReceivedForm::DcApi { origin, request },
            digest,
        })
    }

    /// A request by URI with its Request Object, its digest over the URI and the Request Object.
    #[cfg(feature = "uri")]
    pub(crate) fn uri(uri: AuthorizationUri<'a>, object: CompactJws<'a>) -> Self {
        let digest =
            RequestDigest::of(&[uri.as_str().as_bytes(), &[0x10], object.text().as_bytes()]);
        Self {
            form: ReceivedForm::Uri { uri, object },
            digest,
        }
    }

    /// An unsigned request by URI under the `redirect_uri` prefix: the URI, its `client_id`, and
    /// its parameters as JSON text; its digest over the URI and the parameters.
    #[cfg(feature = "uri")]
    pub(crate) fn unsigned_uri(
        uri: &'a str,
        client_id: ClientId<'a>,
        parameters: String,
        fetched_unsecured: Option<Cow<'a, str>>,
    ) -> Self {
        let digest = RequestDigest::of(&[uri.as_bytes(), &[0x11], parameters.as_bytes()]);
        Self {
            form: ReceivedForm::UnsignedUri {
                uri,
                client_id,
                parameters,
                object: fetched_unsecured,
            },
            digest,
        }
    }

    /// The original Unsecured JWS for a fetched `redirect_uri` request, if any.
    /// A peer must parse and bind this to the link again. It carries no signature.
    #[must_use]
    pub fn fetched_unsecured(&self) -> Option<&str> {
        match &self.form {
            ReceivedForm::UnsignedUri { object, .. } => object.as_deref(),
            _ => None,
        }
    }

    /// How the request arrived.
    #[must_use]
    pub const fn form(&self) -> &ReceivedForm<'a> {
        &self.form
    }

    /// The digest records commit to.
    #[must_use]
    pub const fn digest(&self) -> &RequestDigest {
        &self.digest
    }
}

#[cfg(feature = "dc-api")]
/// `data.request` as A.3.2.1 places a JWS: `data` a JSON object with unique member names whose
/// `request` is a string.
fn wrapped(data: &str) -> Result<Cow<'_, str>, DataShape> {
    let (_, members) = Object::parse_keeping(data, |_| true).map_err(DataShape::Json)?;
    let (_, request) = members
        .into_iter()
        .find(|(name, _)| name == "request")
        .ok_or(DataShape::Request)?;
    json::string(request).map_err(|_| DataShape::Request)
}
