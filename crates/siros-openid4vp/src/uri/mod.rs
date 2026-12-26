//! Requests by URI (OpenID4VP §5, RFC 9101): the Authorization Request URI a link or a QR code
//! holds, its `request_uri`, the fetch the caller performs, and the endpoints answers go to. URIs
//! parse with fluent-uri (RFC 3986), which keeps the text as received; serde_urlencoded reads the
//! query and writes the form bodies.
//!
//! The types compile in every build, as the core's enums carry them; their parsers, the fetch,
//! the POST and the Response URI's answer compile under the feature `uri`, encrypted Request
//! Objects under `request-decryption`. A `response_uri` parses in every build: each build holds
//! the URI form's case.

#[cfg(feature = "uri")]
mod answer;
#[cfg(feature = "uri")]
mod fetch;
mod form;
#[cfg(feature = "uri")]
mod query;

use fluent_uri::Uri;
use fluent_uri::component::{Host, Scheme};
use siros_explain::Explain;

#[cfg(feature = "uri")]
use crate::arrival::{Received, Unreadable, UriError};
use crate::ids::{ClientId, PrefixName};
#[cfg(feature = "uri")]
use crate::json::{MAX_TEXT, Node};
use crate::plugins::{ClientPrefix, MetadataSource};

pub use crate::arrival::{FailedStatus, FetchFailure};
#[cfg(feature = "uri")]
pub use answer::{AnswerError, AnswerMembers, AnswerReader, ResponseUriAnswer};
#[cfg(feature = "uri")]
pub use fetch::{Fetch, FetchAnswer, NoFetch, RequestObjectFetch, UriArrival};
pub use form::FormBody;
#[cfg(feature = "uri")]
pub use form::NotForm;

/// The POST of `wallet_metadata` to the `request_uri` (§5.10), a core component the registry
/// takes (`RegistryBuilder::request_post`): with it, a request whose `request_uri_method` is
/// `post` is fetched by POST.
#[cfg(feature = "uri")]
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestPost;

/// Encrypted Request Objects (§5.10: "If the Wallet requires the Verifier to encrypt the Request
/// Object, it SHOULD use the jwks parameter"), a core component the registry takes from a build
/// whose host holds `RequestDecryption`, beside [`RequestPost`]
/// (`RegistryBuilder::request_encryption`): each POST's `jwks` holds a key from
/// `RequestDecryption::ephemeral_key`, and a JWE Request Object decrypts through
/// `RequestDecryption::decrypt` under the algorithms `RequestDecryption::decrypts` states
/// (feature `request-decryption`).
#[cfg(feature = "request-decryption")]
#[derive(Debug, Clone, Copy, Default)]
pub struct EncryptedRequests;

/// The `redirect_uri` Client Identifier Prefix (§5.9.3), a core component the registry takes
/// (`RegistryBuilder::redirect_uri`). With it, the core reads an unsigned request by URI whose
/// `client_id` names the prefix, from the URI's parameters or from an Unsecured JWS Request Object
/// (RFC 7519 §6), and answers the Verifier at the Client Identifier's original part. Nothing
/// authenticates such a Verifier, so the request stays unsigned ("Requests using the redirect_uri
/// Client Identifier Prefix cannot be signed"), and its metadata is its `client_metadata` ("All
/// Verifier metadata parameters MUST be passed using the client_metadata parameter").
#[derive(Debug, Clone, Copy, Default)]
pub struct RedirectUri;

impl RedirectUri {
    /// The prefix's name.
    pub const NAME: PrefixName = siros_syntax::checked!(PrefixName, "redirect_uri");

    /// Whether `client_id` names the prefix.
    #[must_use]
    pub fn names(client_id: &ClientId<'_>) -> bool {
        client_id
            .prefixed()
            .is_some_and(|(prefix, _)| prefix == Self::NAME.as_str())
    }
}

impl ClientPrefix for RedirectUri {
    fn name(&self) -> PrefixName {
        Self::NAME
    }

    fn metadata(&self) -> MetadataSource {
        MetadataSource::Request
    }
}
#[cfg(feature = "uri")]
use query::QueryRead;

/// The most heap bytes [`AuthorizationUri::parse`] asks for per byte of its URI, on an allocator
/// that never frees: 53 on a 64-bit target and 33 on wasm32. The URI is [`MAX_TEXT`] bytes at
/// most.
///
/// - The reading keeps each name whose value is not empty. A kept name, its value and its
///   separator take 3 bytes at least.
/// - A kept name takes at most four slots of a vector of `Cow<str>`, which grows by doubling from
///   four slots. The names sorted to find a repeat take one `(&str, usize)` each. On a 64-bit
///   target, the two take 120 bytes per name: 40.
/// - A name or a value that holds `+` or an escape decodes into new buffers: 11.
///   - The copy with `+` replaced takes 1.
///   - The escapes' octets take 5, in a vector that grows by doubling from the unchanged prefix.
///   - The octets read as UTF-8 take 5, in a string that grows by doubling. An escaped octet that
///     is no UTF-8 becomes U+FFFD's 3 bytes, which its escape's 3 bytes cover.
/// - `request_uri` and a refused `client_id` copy their values: 2.
#[cfg(feature = "uri")]
pub const HEAP_PER_BYTE: usize =
    (4 * size_of::<std::borrow::Cow<'static, str>>() + size_of::<(&str, usize)>()).div_ceil(3)
        + 11
        + 2;

#[cfg(feature = "uri")]
const _: () = assert!(MAX_TEXT <= isize::MAX as usize / HEAP_PER_BYTE);

/// The `https` scheme, compared without regard to case (RFC 3986 §3.1).
const HTTPS: &Scheme = Scheme::new_or_panic("https");

/// An Authorization Request URI (§9): a URI (RFC 3986 §3) whose query holds the request, and the
/// parameters the core reads from it, each parsed by its type. serde_urlencoded reads the query
/// as `application/x-www-form-urlencoded` (RFC 6749 Appendix B: `+` a space; an escape whose
/// octets are no UTF-8 decoded as U+FFFD); `client_id` is a [`ClientId`] within RFC 6749 Appendix
/// A.1 (U3), `request_uri` a [`RequestUri`] (U7), `request_uri_method` a [`RequestUriMethod`]
/// (U8). Each of the three refuses a value holding U+FFFD; `request` is refused whatever it holds
/// (U6, U19); every other parameter is ignored (§5).
#[derive(Debug, Clone)]
pub struct AuthorizationUri<'a> {
    uri: Uri<&'a str>,
    client_id: ClientId<'a>,
    request_uri: RequestUri,
    method: RequestUriMethod,
}

impl<'a> AuthorizationUri<'a> {
    /// Parses the URI and reads its query (feature `uri`); refused per U3 to U8, U18 and U19, in
    /// this order: U3 (the URI's length, the URI, its query), U4 while reading, then U5, U3
    /// (`client_id`), U6, U19, U18, U7, U8. A URI longer than [`MAX_TEXT`] is refused before a
    /// byte of it is read. The reading asks for at most [`HEAP_PER_BYTE`] heap bytes per byte.
    ///
    /// # Errors
    ///
    /// The U rule the URI breaks.
    #[cfg(feature = "uri")]
    pub fn parse(text: &'a str) -> Result<Self, Unreadable> {
        match Self::read(text)? {
            UriForm::Reference(uri) => Ok(uri),
            UriForm::Value { .. } => Err(Unreadable::ParametersInUri),
            UriForm::Request { .. } => Err(Unreadable::RequestByValue),
        }
    }

    /// [`AuthorizationUri::parse`]'s reading, with the URI that holds its parameters and no
    /// `request_uri`, which U18 refuses unless the registry reads it ([`RedirectUri`]), and the
    /// URI that holds `request` by value, which U19 refuses unless it is signed under the prefix
    /// (A15).
    #[cfg(feature = "uri")]
    pub(crate) fn read(text: &'a str) -> Result<UriForm<'a>, Unreadable> {
        if text.len() > MAX_TEXT {
            return Err(Unreadable::Uri(UriError::TooLong));
        }
        let uri = Uri::parse(text).map_err(|e| Unreadable::Uri(UriError::Syntax(e.to_string())))?;
        let query = uri
            .query()
            .ok_or(Unreadable::Uri(UriError::Query))?
            .as_str();
        let (client_id, request_uri, method, request) = match query::read(query)? {
            QueryRead::Repeated(name) => {
                return Err(Unreadable::Repeated {
                    parameter: name.into_owned(),
                });
            }
            QueryRead::Read {
                client_id,
                request_uri,
                method,
                request,
            } => (client_id, request_uri, method, request),
        };
        let client_id = client_id.ok_or(Unreadable::ClientIdAbsent)?;
        let client_id =
            ClientId::parse(client_id).map_err(|e| Unreadable::ClientId { client_id: e.value })?;
        match (request, request_uri) {
            (Some(_), Some(_)) => Err(Unreadable::RequestAndRequestUri),
            (Some(request), None) => Ok(UriForm::Request { client_id, request }),
            (None, None) => Ok(UriForm::Value {
                text,
                query,
                client_id,
            }),
            (None, Some(request_uri)) => Ok(UriForm::Reference(Self {
                uri,
                client_id,
                request_uri: RequestUri::parse(request_uri.into_owned())?,
                method: RequestUriMethod::parse(method.as_deref())?,
            })),
        }
    }

    /// The URI as received.
    #[must_use]
    pub fn as_str(&self) -> &'a str {
        self.uri.as_str()
    }

    /// `client_id`, the full Client Identifier.
    #[must_use]
    pub const fn client_id(&self) -> &ClientId<'a> {
        &self.client_id
    }

    /// `request_uri`.
    #[must_use]
    pub const fn request_uri(&self) -> &RequestUri {
        &self.request_uri
    }

    /// `request_uri_method`; `get` when absent.
    #[must_use]
    pub const fn method(&self) -> RequestUriMethod {
        self.method
    }
}

/// What an Authorization Request URI holds: a reference to its Request Object, its parameters,
/// or its Request Object by value (feature `uri`).
#[cfg(feature = "uri")]
#[derive(Debug)]
pub(crate) enum UriForm<'a> {
    /// `client_id` and `request_uri`.
    Reference(AuthorizationUri<'a>),
    /// The parameters, with no `request_uri` and no `request`: the URI as received, its query,
    /// and its `client_id`.
    Value {
        text: &'a str,
        query: &'a str,
        client_id: ClientId<'a>,
    },
    /// `client_id` and `request` by value, with no `request_uri`.
    Request {
        client_id: ClientId<'a>,
        request: std::borrow::Cow<'a, str>,
    },
}

/// The parameters §5.1 defines as a JSON object or array, which a URI carries as JSON-serialized
/// strings (§5.1: "parameters containing objects are transferred as JSON-serialized strings").
#[cfg(feature = "uri")]
const JSON_PARAMETERS: [&str; 4] = [
    "client_metadata",
    "dcql_query",
    "transaction_data",
    "verifier_info",
];

/// The unsigned request a URI holds by value under the `redirect_uri` prefix (§5.9.3's example
/// request): each pair of `query` a parameter, read once (U4), a [`JSON_PARAMETERS`] value as the
/// JSON it serializes (U3), every other value as its string. `client_id` names the prefix: the
/// caller checked it.
///
/// # Errors
///
/// U3 or U4.
#[cfg(feature = "uri")]
pub(crate) fn by_value<'a>(
    text: &'a str,
    query: &'a str,
    client_id: ClientId<'a>,
) -> Result<Received<'a>, Unreadable> {
    let pairs = match query::pairs(query)? {
        query::PairsRead::Repeated(name) => {
            return Err(Unreadable::Repeated {
                parameter: name.into_owned(),
            });
        }
        query::PairsRead::Read(pairs) => pairs,
    };
    let members = pairs
        .into_iter()
        .map(|(name, value)| {
            let value = if JSON_PARAMETERS.contains(&name.as_ref()) {
                Node::parse(&value).map_err(Unreadable::Json)?.into_owned()
            } else {
                Node::String(std::borrow::Cow::Owned(value.into_owned()))
            };
            Ok((std::borrow::Cow::Owned(name.into_owned()), value))
        })
        .collect::<Result<Vec<_>, Unreadable>>()?;
    let parameters = Node::object(members).map_err(Unreadable::Json)?;
    Ok(Received::unsigned_uri(
        text,
        client_id,
        parameters.json_compact().to_string(),
        None,
    ))
}

/// Whether a URI is absolute `https` with a non-empty host, which fluent-uri leaves to its user
/// (`https:///r` parses, its host empty).
fn https_with_host(uri: &Uri<String>) -> bool {
    uri.scheme() == HTTPS
        && uri
            .authority()
            .is_some_and(|authority| match authority.host_parsed() {
                Host::RegName(name) => !name.as_str().is_empty(),
                _ => true,
            })
}

/// A `request_uri` (RFC 9101 §5.2): an absolute `https` URI with a host (U7). fluent-uri refuses
/// a character outside RFC 3986, U+FFFD included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestUri(Uri<String>);

impl RequestUri {
    /// The URI (feature `uri`); refused per U7.
    ///
    /// # Errors
    ///
    /// The text is no absolute `https` URI with a host.
    #[cfg(feature = "uri")]
    pub fn parse(text: String) -> Result<Self, Unreadable> {
        match Uri::parse(text) {
            Ok(uri) if https_with_host(&uri) => Ok(Self(uri)),
            Ok(uri) => Err(Unreadable::RequestUri {
                request_uri: uri.into_string(),
            }),
            Err((_, text)) => Err(Unreadable::RequestUri { request_uri: text }),
        }
    }

    /// The URI as received.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// A URI other than an absolute `https` URI with a host.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[explain(id = "uri.not_https")]
#[error("{uri:?} is no absolute https URI with a host")]
pub struct NotHttps {
    /// The text.
    pub uri: String,
}

/// A `response_uri` (§8.2): an absolute `https` URI with a host (A13), and that host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseUri {
    uri: Uri<String>,
    host: String,
}

impl ResponseUri {
    /// The URI; refused when it is no absolute `https` URI with a host.
    ///
    /// # Errors
    ///
    /// The text is no absolute `https` URI with a host.
    pub fn parse(text: String) -> Result<Self, NotHttps> {
        let uri = Uri::parse(text).map_err(|(_, uri)| NotHttps { uri })?;
        let host = uri
            .authority()
            .map(|authority| authority.host().to_owned())
            .filter(|_| https_with_host(&uri));
        match host {
            Some(host) => Ok(Self { uri, host }),
            None => Err(NotHttps {
                uri: uri.into_string(),
            }),
        }
    }

    /// The URI as received, which the handover and the delivery use unchanged.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.uri.as_str()
    }

    /// The host, as the URI writes it.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }
}

/// A `redirect_uri` the Response URI returns (§8.2): a URI with a scheme (RFC 3986 §3), a
/// fragment allowed (reading 23).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectTarget(Uri<String>);

/// A text that is no URI with a scheme: a relative reference, or no reference at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[explain(id = "uri.not_uri")]
#[error("{uri:?} is no URI with a scheme")]
pub struct NotUri {
    /// The text.
    pub uri: String,
}

impl RedirectTarget {
    /// The URI (feature `uri`).
    ///
    /// # Errors
    ///
    /// The text is no URI with a scheme.
    #[cfg(feature = "uri")]
    pub fn parse(text: String) -> Result<Self, NotUri> {
        Uri::parse(text)
            .map(Self)
            .map_err(|(_, uri)| NotUri { uri })
    }

    /// The URI as received.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The `response_code` the Response URI added to the `redirect_uri` (OpenID4VP 1.0 §13.3,
    /// steps 6 and 7; feature `uri`): the first member of that name in the fragment, else in the
    /// query. §8.2's example writes it in the fragment. A component's members are `name=value`
    /// pairs split at `&`, and each name and value is percent-decoded after the split (RFC 3986
    /// §2.1, §3.4, §3.5): an encoded `%26` stays inside its member. A member of an empty value
    /// carries no code.
    ///
    /// # Errors
    ///
    /// The member's value is no UTF-8 text once decoded.
    #[cfg(feature = "uri")]
    pub fn response_code(&self) -> Result<Option<ResponseCode>, NotText> {
        let in_fragment = self
            .0
            .fragment()
            .map(|fragment| response_code_in(fragment, self.as_str()))
            .transpose()?
            .flatten();
        if in_fragment.is_some() {
            return Ok(in_fragment);
        }
        Ok(self
            .0
            .query()
            .map(|query| response_code_in(query, self.as_str()))
            .transpose()?
            .flatten())
    }
}

/// The first `response_code` member of a component; `None` without one, or for an empty value.
#[cfg(feature = "uri")]
fn response_code_in<E: fluent_uri::pct_enc::Encoder>(
    component: &fluent_uri::pct_enc::EStr<E>,
    uri: &str,
) -> Result<Option<ResponseCode>, NotText> {
    for member in component.split('&') {
        let Some((name, value)) = member.split_once('=') else {
            continue;
        };
        if *name.decode().to_bytes() != *b"response_code" {
            continue;
        }
        let value = value.decode().to_string().map_err(|_| NotText {
            uri: uri.to_owned(),
        })?;
        return Ok((!value.is_empty()).then(|| ResponseCode(value.into_owned())));
    }
    Ok(None)
}

/// The fresh number the Response URI links with the Authorization Response it received, which the
/// Verifier extracts at the redirect (OpenID4VP 1.0 §13.3, steps 6 and 7): a non-empty text. Only
/// [`RedirectTarget::response_code`] makes one (feature `uri`).
#[cfg(feature = "uri")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseCode(String);

#[cfg(feature = "uri")]
impl ResponseCode {
    /// The code, percent-decoded.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A `redirect_uri` whose `response_code` is no UTF-8 text once percent-decoded (feature `uri`).
#[cfg(feature = "uri")]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
#[explain(id = "uri.response_code_text")]
#[error("the response_code of {uri:?} is no UTF-8 text once percent-decoded")]
pub struct NotText {
    /// The `redirect_uri`.
    pub uri: String,
}

/// The Redirect URIs a trust framework lists for the authenticated Verifier. OpenID Federation
/// for Wallet Architectures draft 06 §6.4.1: Wallets "MUST treat these values as the set of
/// trusted Redirect URIs". The Response URI's answer names a `redirect_uri` from the list, as an
/// exact string (RFC 9700 §2.1; RFC 6749 §3.1.2.3). [`Redirects::default`] holds no list, and
/// admits every `redirect_uri`. A POST's `Delivery` carries the bound Verifier's list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Redirects(Option<Vec<String>>);

impl Redirects {
    /// No list (feature `resolve`: an authenticated Verifier's or an error route's).
    #[cfg(feature = "resolve")]
    pub(crate) const UNLISTED: Self = Self(None);

    /// The list a binding states (`ClientBinding::redirect_uris`).
    #[cfg(feature = "signed")]
    pub(crate) const fn listed(uris: Vec<String>) -> Self {
        Self(Some(uris))
    }

    /// Whether `redirect_uri` is on the list, or no list applies.
    #[must_use]
    pub fn admits(&self, redirect_uri: &RedirectTarget) -> bool {
        self.0
            .as_ref()
            .is_none_or(|uris| uris.iter().any(|uri| uri == redirect_uri.as_str()))
    }
}

/// `request_uri_method` (§5.1): absent reads `get`; another value is U8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestUriMethod {
    /// `get`.
    Get,
    /// `post`.
    Post,
}

#[cfg(feature = "uri")]
impl RequestUriMethod {
    /// The method a parameter names; `get` when absent.
    fn parse(text: Option<&str>) -> Result<Self, Unreadable> {
        match text {
            None | Some("get") => Ok(Self::Get),
            Some("post") => Ok(Self::Post),
            Some(other) => Err(Unreadable::RequestUriMethod {
                method: other.to_owned(),
            }),
        }
    }
}
