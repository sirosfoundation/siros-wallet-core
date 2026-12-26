//! The request's parameters and signatures, read from what was received and verified by nothing
//! yet: what the matcher parses, and what authentication verifies.

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use serde_json::value::RawValue;

use crate::arrival::{DcApiRequest, Received, ReceivedForm, Unreadable};
#[cfg(feature = "transaction-data")]
use crate::hash::Hashes;
use crate::ids::{ClientId, Nonce, Origin};
use crate::jose::{CompactJws, JsonJws, ProtectedHeader, Signed};
use crate::json::{JsonError, Node, Object};
use crate::plugins::registry::Routes;
use crate::plugins::{Build, MetadataSource, Registry};
use crate::request::{ClientMetadata, MetadataError};
use crate::routing::{ChannelKind, Routing, RoutingRule};
use crate::scope::Scopes;

/// The request's parameters: DC API `data` or the Request Object's payload, a JSON object with
/// unique member names at every level. `client_metadata` is kept as received: its own levels are
/// C6's.
#[derive(Debug, Clone)]
pub struct Parameters<'r> {
    read: Object<'r>,
    client_metadata: Option<&'r RawValue>,
}

impl<'r> Parameters<'r> {
    /// The parameters of a JSON text.
    ///
    /// # Errors
    ///
    /// The text is no JSON object with unique member names at every level outside
    /// `client_metadata` (U3).
    pub fn parse(text: &'r str) -> Result<Self, JsonError> {
        let (read, kept) = Object::parse_keeping(text, |name| name == "client_metadata")?;
        Ok(Self {
            read,
            client_metadata: kept.into_iter().next().map(|(_, value)| value),
        })
    }

    /// `client_metadata` as received.
    #[must_use]
    pub const fn client_metadata(&self) -> Option<&'r RawValue> {
        self.client_metadata
    }

    /// A parameter's JSON value; `None` for an absent one and for `client_metadata`.
    #[must_use]
    pub fn json(&self, name: &str) -> Option<&Node<'r>> {
        self.read.get(name)
    }

    /// A parameter that is a JSON string; `Some(None)` for another value.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<Option<Cow<'r, str>>> {
        self.json(name).map(|value| match value {
            Node::String(text) => Some(text.clone()),
            _ => None,
        })
    }

    /// The parameters as JSON, `client_metadata` left out: the claims a Request Object's
    /// signature covers.
    #[must_use]
    pub const fn object(&self) -> &Object<'r> {
        &self.read
    }

    /// Whether the parameters name the member.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        match name {
            "client_metadata" => self.client_metadata.is_some(),
            _ => self.read.get(name).is_some(),
        }
    }
}

/// Where the request came from.
#[derive(Debug, Clone, Copy)]
pub enum Channel<'r> {
    /// The DC API, from this Origin.
    DcApi(&'r Origin<'r>),
    /// A URI: its Request Object fetched, or its parameters by value under the `redirect_uri`
    /// prefix.
    Uri,
}

impl Channel<'_> {
    /// The channel's kind.
    #[must_use]
    pub const fn kind(&self) -> ChannelKind {
        match self {
            Self::DcApi(_) => ChannelKind::DcApi,
            Self::Uri => ChannelKind::Uri,
        }
    }
}

/// The request's signatures, each the JWS the request arrived in, whose parse holds its
/// signatures.
#[derive(Debug, Clone)]
pub enum Signatures<'r> {
    /// An unsigned DC API request.
    Unsigned,
    /// An unsigned request by URI under the `redirect_uri` prefix (§5.9.3), and its parameters'
    /// `client_id`, which the URI's names.
    Unsecured {
        /// The `client_id`.
        client_id: ClientId<'r>,
    },
    /// A Request Object: one signature, and the `client_id` of its payload; `None` when the
    /// payload names none, which A3 refuses over the DC API and U14 by URI.
    One {
        /// The JWS.
        jws: &'r CompactJws<'r>,
        /// The payload's `client_id`.
        client_id: Option<ClientId<'r>>,
    },
    /// A multisigned DC API request: one or more signatures, each with the `client_id` of its
    /// protected header (A.3.2.2).
    Many(Multisigned<'r>),
}

/// A JWS JSON Serialization and its signers in the order received: one or more.
#[derive(Debug, Clone)]
pub struct Multisigned<'r> {
    jws: &'r JsonJws<'r>,
    first: Signer<'r>,
    rest: Vec<Signer<'r>>,
}

impl<'r> Multisigned<'r> {
    /// Each signature's `client_id`, read from its protected header (U3).
    fn read(jws: &'r JsonJws<'r>) -> Result<Self, Unreadable> {
        Ok(Self {
            jws,
            first: Signer::read(jws.first())?,
            rest: jws.rest().map(Signer::read).collect::<Result<_, _>>()?,
        })
    }

    /// The JWS.
    #[must_use]
    pub const fn jws(&self) -> &'r JsonJws<'r> {
        self.jws
    }

    /// The first signer.
    #[must_use]
    pub const fn first(&self) -> &Signer<'r> {
        &self.first
    }

    /// The signers after the first, in the order received.
    pub fn rest(&self) -> impl Iterator<Item = &Signer<'r>> {
        self.rest.iter()
    }
}

/// One signature of a multisigned request and the `client_id` of its protected header; `None`
/// when the header names none, which A3 refuses.
#[derive(Debug, Clone)]
pub struct Signer<'r> {
    signed: Signed<'r>,
    client_id: Option<ClientId<'r>>,
}

impl<'r> Signer<'r> {
    /// The signature and its header's `client_id`, within RFC 6749 Appendix A.1 (U3).
    fn read(signed: Signed<'r>) -> Result<Self, Unreadable> {
        let client_id = match signed.header().member("client_id") {
            None => None,
            Some(Node::String(text)) => Some(
                ClientId::parse(text.clone())
                    .map_err(|e| Unreadable::ClientId { client_id: e.value })?,
            ),
            Some(other) => {
                return Err(Unreadable::ClientId {
                    client_id: other.written_compact(),
                });
            }
        };
        Ok(Self { signed, client_id })
    }

    /// The signature.
    #[must_use]
    pub const fn signed(&self) -> Signed<'r> {
        self.signed
    }

    /// The protected header's `client_id`.
    #[must_use]
    pub const fn client_id(&self) -> Option<&ClientId<'r>> {
        self.client_id.as_ref()
    }
}

/// The request's parameters, signatures, routing and `client_metadata`, its mode and hash
/// algorithms the registry's it was read with, which every later step reads. The channel is the
/// received form's. `metadata` is where the Verifier's metadata comes from: `Framework` when a
/// signature's Client Identifier names a prefix that declares it.
#[derive(Debug, Clone)]
pub struct Envelope<'r>(Arc<Read<'r>>);

/// The heap an envelope asks for once: its shared state, and at most three routing refusals in
/// four slots.
pub(crate) const HEAP_BASE: usize =
    2 * size_of::<usize>() + size_of::<Read<'static>>() + 4 * size_of::<RoutingRule>();

/// What an [`Envelope`] read, once.
#[derive(Debug)]
struct Read<'r> {
    #[cfg(feature = "transaction-data")]
    hashes: Hashes<'r>,
    scopes: Scopes<'r>,
    received: &'r Received<'r>,
    parameters: Held<'r>,
    signatures: Signatures<'r>,
    routing: Routing<'r>,
    client_metadata: Result<ClientMetadata<'r>, MetadataError>,
    metadata: MetadataSource,
    nonce: Result<Nonce<'r>, NonceError>,
}

/// The parameters an envelope reads: an unsigned DC API request's stay its [`Received`]'s, and a
/// Request Object's are the envelope's.
#[derive(Debug)]
enum Held<'r> {
    Received(&'r Parameters<'r>),
    Payload(Parameters<'r>),
}

impl<'r> Held<'r> {
    const fn get(&self) -> &Parameters<'r> {
        match self {
            Self::Received(parameters) => parameters,
            Self::Payload(parameters) => parameters,
        }
    }
}

/// Why a request holds no `nonce` (§5.2), which `Request::parse` refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NonceError {
    /// Absent, empty, or no string.
    Absent,
    /// A string N1 refuses: no URL-safe ASCII.
    Unsafe,
}

/// The media type a Request Object's `typ` names (§5; RFC 9101 §10.8).
const REQUEST_OBJECT: &str = "oauth-authz-req+jwt";

impl<'r> Envelope<'r> {
    /// The envelope of a received request, its routing read over the registry's response types
    /// and modes: the type and the mode the request names on its channel. The envelope keeps the
    /// registry's. Refused per U3, U10, U12, U13, U14, U16 and U17; the routing's rules are
    /// refusals it holds.
    ///
    /// # Errors
    ///
    /// The U rule the request breaks.
    pub fn parse<H: Build>(
        received: &'r Received<'r>,
        registry: &'r Registry<H>,
    ) -> Result<Self, Unreadable> {
        let routes: &'r dyn Routes = registry;
        let (parameters, signatures) = match received.form() {
            ReceivedForm::DcApi { request, .. } => match request {
                DcApiRequest::Unsigned(parameters) => {
                    (Held::Received(parameters), Signatures::Unsigned)
                }
                DcApiRequest::Signed(jws) => {
                    let parameters = object(jws)?;
                    let client_id = client_id(&parameters)?;
                    (
                        Held::Payload(parameters),
                        Signatures::One { jws, client_id },
                    )
                }
                DcApiRequest::Multisigned(jws) => {
                    jws.signatures()
                        .try_for_each(|signed| typ(signed.header()))?;
                    let parameters =
                        nested(Parameters::parse(jws.payload()).map_err(Unreadable::Json)?)?;
                    if parameters.holds("client_id") {
                        return Err(Unreadable::Placement {
                            member: ClientIdPlacement::Payload,
                        });
                    }
                    if jws.signatures().any(|signed| {
                        signed
                            .unprotected()
                            .is_some_and(|header| header.get("client_id").is_some())
                    }) {
                        return Err(Unreadable::Placement {
                            member: ClientIdPlacement::UnprotectedHeader,
                        });
                    }
                    (
                        Held::Payload(parameters),
                        Signatures::Many(Multisigned::read(jws)?),
                    )
                }
            },
            ReceivedForm::UnsignedUri {
                client_id: outer,
                parameters,
                ..
            } => {
                let parameters = nested(Parameters::parse(parameters).map_err(Unreadable::Json)?)?;
                let client_id = match client_id(&parameters)? {
                    Some(inner) if inner == *outer => inner,
                    inner => {
                        return Err(Unreadable::ClientIdMismatch {
                            outer: outer.to_string(),
                            inner: inner.map(|inner| inner.to_string()),
                        });
                    }
                };
                (
                    Held::Payload(parameters),
                    Signatures::Unsecured { client_id },
                )
            }
            ReceivedForm::Uri { uri, object: jws } => {
                let parameters = object(jws)?;
                let client_id = client_id(&parameters)?;
                if client_id.as_ref() != Some(uri.client_id()) {
                    return Err(Unreadable::ClientIdMismatch {
                        outer: uri.client_id().to_string(),
                        inner: client_id.map(|inner| inner.to_string()),
                    });
                }
                (
                    Held::Payload(parameters),
                    Signatures::One { jws, client_id },
                )
            }
        };
        let given = parameters.get();
        let routing = Routing::read(given, &channel(received), routes);
        let client_metadata = ClientMetadata::parse(given.client_metadata());
        let metadata = metadata_source(&signatures, routes);
        let nonce = match given.text("nonce") {
            Some(Some(nonce)) if !nonce.is_empty() => {
                Nonce::parse(nonce).map_err(|_| NonceError::Unsafe)
            }
            _ => Err(NonceError::Absent),
        };
        Ok(Self(Arc::new(Read {
            #[cfg(feature = "transaction-data")]
            hashes: routes.hashes(),
            scopes: routes.scopes(),
            received,
            parameters,
            signatures,
            routing,
            client_metadata,
            metadata,
            nonce,
        })))
    }

    /// The hash algorithms of the registry the envelope was read with (B.3.3.1; feature
    /// `transaction-data`).
    #[cfg(feature = "transaction-data")]
    #[must_use]
    pub fn hashes(&self) -> Hashes<'r> {
        self.0.hashes
    }

    /// The scope queries of the registry the envelope was read with (§5.5).
    #[must_use]
    pub fn scopes(&self) -> Scopes<'r> {
        self.0.scopes
    }

    /// What the request asks of its answer: every later step reads it here.
    #[must_use]
    pub fn routing(&self) -> &Routing<'r> {
        &self.0.routing
    }

    /// `client_metadata` as read, or C6's refusal of it. A phase reads it through
    /// `Request::metadata`, which leaves it unread under a `Framework` prefix.
    pub(crate) fn client_metadata(&self) -> Result<&ClientMetadata<'r>, &MetadataError> {
        self.0.client_metadata.as_ref()
    }

    /// Where the Verifier's metadata comes from: `Framework` when a signature's Client
    /// Identifier names a prefix the registry declares so (§5.9.3).
    pub(crate) fn metadata_source(&self) -> MetadataSource {
        self.0.metadata
    }

    /// The `nonce` N1 accepts, read once for the request's rules and its route.
    pub(crate) fn nonce(&self) -> Result<&Nonce<'r>, NonceError> {
        match &self.0.nonce {
            Ok(nonce) => Ok(nonce),
            Err(e) => Err(*e),
        }
    }

    /// The request as received.
    #[must_use]
    pub fn received(&self) -> &'r Received<'r> {
        self.0.received
    }

    /// The channel the received form names.
    #[must_use]
    pub fn channel(&self) -> Channel<'r> {
        channel(self.0.received)
    }

    /// The parameters: the Request Object's alone when there is one (§5.10.1, RFC 9101 §6.3).
    #[must_use]
    pub fn parameters(&self) -> &Parameters<'r> {
        self.0.parameters.get()
    }

    /// The signatures.
    #[must_use]
    pub fn signatures(&self) -> &Signatures<'r> {
        &self.0.signatures
    }

    /// The `client_id` of a Request Object ([`Signatures::One`]) or of an unsigned request by URI
    /// ([`Signatures::Unsecured`]); `None` for an unsigned DC API request, whose `client_id` the
    /// wallet ignores (A.2), and for a multisigned one, whose signatures each name theirs.
    #[must_use]
    pub fn client_id(&self) -> Option<&ClientId<'r>> {
        match &self.0.signatures {
            Signatures::One { client_id, .. } => client_id.as_ref(),
            Signatures::Unsecured { client_id } => Some(client_id),
            Signatures::Unsigned | Signatures::Many(_) => None,
        }
    }

    /// `verifier_info` as read, for the trust service (reading 22).
    #[must_use]
    pub fn verifier_info(&self) -> Option<&Node<'r>> {
        self.parameters().json("verifier_info")
    }
}

fn channel<'r>(received: &'r Received<'r>) -> Channel<'r> {
    match received.form() {
        ReceivedForm::DcApi { origin, .. } => Channel::DcApi(origin),
        ReceivedForm::Uri { .. } | ReceivedForm::UnsignedUri { .. } => Channel::Uri,
    }
}

/// U12: `typ` names the Request Object's media type.
fn typ(header: &ProtectedHeader) -> Result<(), Unreadable> {
    if header.typ_is(REQUEST_OBJECT) {
        Ok(())
    } else {
        Err(Unreadable::Typ {
            typ: header.typ().map(|typ| typ.as_str().to_owned()),
        })
    }
}

/// A compact JWS's parameters: its `typ` (U12), its payload's JSON (U3), no nesting (U13).
fn object<'r>(jws: &'r CompactJws<'r>) -> Result<Parameters<'r>, Unreadable> {
    typ(jws.header())?;
    nested(Parameters::parse(jws.payload()).map_err(Unreadable::Json)?)
}

/// U13: a Request Object holds neither `request` nor `request_uri` (RFC 9101 §4).
fn nested(parameters: Parameters<'_>) -> Result<Parameters<'_>, Unreadable> {
    match NestedParameter::ALL
        .into_iter()
        .find(|name| parameters.holds(name.as_str()))
    {
        Some(name) => Err(Unreadable::Nested { parameter: name }),
        None => Ok(parameters),
    }
}

/// `Framework` when a signature's Client Identifier names a prefix that declares it, else
/// `Request`. A multisigned request with one such signature reads no `client_metadata` in phase
/// 1, since the signature that authenticates is unknown before phase 2.
fn metadata_source(signatures: &Signatures<'_>, routes: &dyn Routes) -> MetadataSource {
    let framework = |client_id: Option<&ClientId<'_>>| {
        client_id
            .and_then(ClientId::prefixed)
            .is_some_and(|(prefix, _)| routes.metadata_source(prefix) == MetadataSource::Framework)
    };
    let any = match signatures {
        Signatures::Unsigned | Signatures::Unsecured { .. } => false,
        Signatures::One { client_id, .. } => framework(client_id.as_ref()),
        Signatures::Many(signers) => {
            framework(signers.first().client_id())
                || signers.rest().any(|signer| framework(signer.client_id()))
        }
    };
    if any {
        MetadataSource::Framework
    } else {
        MetadataSource::Request
    }
}

/// The payload's `client_id`, within RFC 6749 Appendix A.1 (U3).
fn client_id<'r>(parameters: &Parameters<'r>) -> Result<Option<ClientId<'r>>, Unreadable> {
    match parameters.json("client_id") {
        None => Ok(None),
        Some(Node::String(text)) => ClientId::parse(text.clone())
            .map(Some)
            .map_err(|e| Unreadable::ClientId { client_id: e.value }),
        Some(other) => Err(Unreadable::ClientId {
            client_id: other.written_compact(),
        }),
    }
}

/// A parameter that nests a request in a Request Object (U13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedParameter {
    /// `request`.
    Request,
    /// `request_uri`.
    RequestUri,
}

impl NestedParameter {
    const ALL: [Self; 2] = [Self::Request, Self::RequestUri];

    /// The parameter's name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::RequestUri => "request_uri",
        }
    }
}

impl fmt::Display for NestedParameter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a multisigned request names a `client_id` outside its protected headers (U17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientIdPlacement {
    /// The payload.
    Payload,
    /// An unprotected header.
    UnprotectedHeader,
}

impl ClientIdPlacement {
    /// The place as a message names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Payload => "payload",
            Self::UnprotectedHeader => "unprotected header",
        }
    }
}

impl fmt::Display for ClientIdPlacement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
