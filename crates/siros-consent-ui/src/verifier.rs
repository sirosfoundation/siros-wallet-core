//! The authenticated Verifier as the consent screen shows it.

use siros_explain::Explain;
use siros_i18n::{Context, ResolveError, Text};
use siros_openid4vp::authenticate::{
    Authenticated, BoundEndpoint, EndpointBasis, MetadataSource, VerifierId,
};
use siros_openid4vp::claims::{ArrayIndex, Concrete, ConcretePath};
use siros_openid4vp::envelope::Channel;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::refusal::{ErrorCode, RequestRule};
use siros_openid4vp::request::{ClientMetadata, MetadataError};
use siros_openid4vp::rows::{
    BooleanText, ClaimText, DisplayItem, DisplayValue, Env, Icon, RawValue, ValueError, WalletText,
};
use siros_openid4vp::text::{DisplayText, TextError};

/// The authenticated Verifier at the top of the consent screen. It borrows the authentication
/// and the wallet's configuration, and it owns the texts it resolves.
///
/// The wallet app builds it once `Pending::authenticate` returns, before `Match::run`. Its
/// [`VerifierError::Rule`] then refuses the request alike in every wallet, whatever credentials
/// the wallet holds (OpenID4VP 1.0 §15.9).
#[derive(Debug, Clone)]
pub struct VerifierBlock<'a> {
    id: &'a VerifierId<'a>,
    name: Option<&'a Text>,
    client_name: Option<Text>,
    domain: Option<&'a str>,
    icon: Option<&'a Icon>,
    items: Vec<DisplayItem>,
}

/// Why the wallet shows no Verifier block.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum VerifierError {
    /// The request or its trust decision breaks a rule of the block. The wallet app refuses the
    /// request through `Route::refusal`, with `Refused::one(Refusal::new(rule))`.
    #[error(transparent)]
    Rule(#[from] VerifierRule),
    /// The context words no text of the block.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
}

/// A rule of the Verifier block that the request or its trust decision breaks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum VerifierRule {
    /// The request's `client_metadata` breaks rule C6. It is the Verifier's metadata under a
    /// prefix that declares [`MetadataSource::Request`] (OpenID4VP 1.0 §5.9.3).
    #[error(transparent)]
    Metadata(#[from] MetadataError),
    /// A member of the Verifier's metadata that RFC 7591 §2 defines as a string holds another
    /// value. The metadata is the request's `client_metadata`, or the framework's metadata under a
    /// prefix that declares [`MetadataSource::Framework`] (OpenID4VP 1.0 §5.9.3).
    #[error("{member} of {} is not a string", metadata_name(.metadata))]
    #[explain(id = "verifier.not_string")]
    NotString {
        /// The metadata's source.
        #[explain(skip)]
        metadata: MetadataSource,
        /// The member's name.
        member: &'static str,
    },
    /// The Verifier metadata's `client_name` breaks the rule of display text. The metadata is the
    /// request's `client_metadata`, or the framework's metadata under a prefix that declares
    /// [`MetadataSource::Framework`] (OpenID4VP 1.0 §5.9.3).
    #[error("client_name of {}: {cause}", metadata_name(.metadata))]
    #[explain(id = "verifier.client_name")]
    ClientName {
        /// The metadata's source.
        #[explain(skip)]
        metadata: MetadataSource,
        /// The rule the text breaks.
        #[source]
        cause: TextError,
    },
    /// A fact's name breaks the rule of display text.
    #[error("the name of the fact {fact}: {cause}")]
    #[explain(id = "verifier.fact_name")]
    FactName {
        /// The fact's path, its names escaped.
        fact: String,
        /// The rule the name breaks.
        #[source]
        cause: TextError,
    },
    /// A fact's string breaks the rule of display text.
    #[error("the fact {fact}: {cause}")]
    #[explain(id = "verifier.fact_text")]
    FactText {
        /// The fact's path, its names escaped.
        fact: String,
        /// The rule the string breaks.
        #[source]
        cause: TextError,
    },
    /// The context's `decimal` schema refuses the fact's number.
    #[error("the fact {fact}: {cause}")]
    #[explain(id = "verifier.fact_number")]
    FactNumber {
        /// The fact's path, its names escaped.
        fact: String,
        /// Why the schema refuses the number.
        #[source]
        cause: ValueError,
    },
}

/// The metadata that `source` names, as the Verifier knows it: `client_metadata`, or its trust
/// framework's metadata.
const fn metadata_name(source: &MetadataSource) -> &'static str {
    match source {
        MetadataSource::Request => "client_metadata",
        MetadataSource::Framework => "the framework's metadata",
    }
}

impl RequestRule for VerifierRule {
    /// `invalid_request` (OpenID4VP 1.0 §8.5), the code of C6 and A6.
    fn code(&self) -> ErrorCode {
        ErrorCode::INVALID_REQUEST
    }
}

impl<'a> VerifierBlock<'a> {
    /// The Verifier that `authenticated` holds, its logo as `env` resolved it, its texts worded
    /// by `context`.
    ///
    /// # Errors
    ///
    /// - [`VerifierRule::Metadata`]: the request's `client_metadata` breaks rule C6 under a prefix
    ///   that declares [`MetadataSource::Request`] (§5.9.3).
    /// - [`VerifierRule::NotString`]: the Verifier metadata's `client_name` or `logo_uri` holds no
    ///   string.
    /// - [`VerifierRule::ClientName`]: the Verifier metadata's `client_name` breaks the rule of
    ///   display text.
    /// - [`VerifierRule::FactName`], [`VerifierRule::FactText`] and
    ///   [`VerifierRule::FactNumber`]: a fact of the trust framework that the wallet cannot show.
    /// - [`VerifierError::Resolve`]: `context` words no text of the block.
    pub fn of(
        authenticated: &'a Authenticated<'_>,
        env: &'a Env,
        context: &Context,
    ) -> Result<Self, VerifierError> {
        let verifier = authenticated.verifier();
        let source = verifier.metadata_source();
        let metadata = verifier
            .metadata()
            .map_err(|refused| VerifierRule::Metadata(refused.clone()))?;
        let client_name = match string(metadata, source, "client_name")? {
            Some(name) => {
                let label = DisplayText::label(name).map_err(|cause| VerifierRule::ClientName {
                    metadata: source,
                    cause,
                })?;
                Some(context.resolve(&ClaimText::Label {
                    label: label.into_string(),
                })?)
            }
            None => None,
        };
        Ok(Self {
            id: verifier.id(),
            name: verifier.name(),
            client_name,
            domain: domain(authenticated),
            icon: env.resolved_icon(string(metadata, source, "logo_uri")?),
            items: match verifier.facts() {
                Some(facts) => fact_items(facts, &[], context)?,
                None => Vec::new(),
            },
        })
    }

    /// The Origin or the Client Identifier that authentication established.
    #[must_use]
    pub const fn id(&self) -> &'a VerifierId<'a> {
        self.id
    }

    /// The trust framework's name for the Verifier (`ClientBinding::name`).
    #[must_use]
    pub const fn name(&self) -> Option<&'a Text> {
        self.name
    }

    /// The Verifier metadata's `client_name` (RFC 7591 §2) in the wallet's wording. The request
    /// alone asserts it, unless a `Framework` prefix bound the metadata (§5.9.3).
    #[must_use]
    pub const fn client_name(&self) -> Option<&Text> {
        self.client_name.as_ref()
    }

    /// The host that the client identifier, the trust framework or the platform authenticates.
    #[must_use]
    pub const fn domain(&self) -> Option<&'a str> {
        self.domain
    }

    /// The image the host resolved for the Verifier metadata's `logo_uri` (RFC 7591 §2).
    #[must_use]
    pub const fn icon(&self) -> Option<&'a Icon> {
        self.icon
    }

    /// The trust framework's facts. A member's name labels its item, and an array's elements
    /// share the array's label.
    #[must_use]
    pub fn items(&self) -> &[DisplayItem] {
        &self.items
    }
}

/// The string member `member` of the Verifier's metadata, which comes from `source`; `None` when
/// absent. RFC 7591 §2 defines `client_name` and `logo_uri` as strings.
fn string<'m>(
    metadata: &'m ClientMetadata<'_>,
    source: MetadataSource,
    member: &'static str,
) -> Result<Option<&'m str>, VerifierRule> {
    metadata
        .member(member)
        .map(|node| {
            node.as_str().ok_or(VerifierRule::NotString {
                metadata: source,
                member,
            })
        })
        .transpose()
}

/// The host that the client identifier, the trust framework or the platform authenticates.
fn domain<'a>(authenticated: &'a Authenticated<'_>) -> Option<&'a str> {
    let verifier = authenticated.verifier();
    // The prefix authenticated the host. Under x509_san_dns, the identifier's DNS name matches a
    // dNSName SAN of the leaf certificate, whose chain the wallet validated (OpenID4VP 1.0
    // §5.9.3).
    if let Some(host) = verifier.host() {
        return Some(host.as_str());
    }
    match authenticated.envelope().channel() {
        // OpenID4VP 1.0 §2: the web or app platform asserts the Origin.
        Channel::DcApi(origin) => origin_host(origin.as_str()),
        Channel::Uri => match verifier.endpoint() {
            // The trust decision lists the endpoint, or the prefix's own endpoint rule vouches
            // for its host (rule A12).
            BoundEndpoint::ResponseUri {
                uri,
                basis: EndpointBasis::Framework,
            } => Some(uri.host()),
            // The request alone names the endpoint.
            BoundEndpoint::ResponseUri {
                basis: EndpointBasis::Request,
                ..
            }
            | BoundEndpoint::DcApi => None,
        },
    }
}

/// The host of a web origin, `scheme "://" host [":" port]`. An app origin of the platform's own
/// form has none (OpenID4VP 1.0 §2, "Origin").
fn origin_host(origin: &str) -> Option<&str> {
    let (_, authority) = origin.split_once("://")?;
    let host = match authority.strip_prefix('[') {
        Some(bracketed) => bracketed.split_once(']').map(|(address, _)| address)?,
        None => authority
            .split_once(':')
            .map_or(authority, |(host, _)| host),
    };
    (!host.is_empty()).then_some(host)
}

/// The items of the facts `object` holds under `path`.
fn fact_items(
    object: &Object<'_>,
    path: &[Concrete<'static>],
    context: &Context,
) -> Result<Vec<DisplayItem>, VerifierError> {
    object
        .members()
        .iter()
        .map(|member| {
            let mut id = path.to_vec();
            id.push(Concrete::Key(member.name.as_ref().to_owned().into()));
            let label =
                DisplayText::label(&member.name).map_err(|cause| VerifierRule::FactName {
                    fact: named(&id),
                    cause,
                })?;
            let label = context.resolve(&ClaimText::Label {
                label: label.into_string(),
            })?;
            fact_item(id, label, &member.value, context)
        })
        .collect()
}

/// The item of the fact `node` at `id`. An empty object or array shows its label alone.
fn fact_item(
    id: ConcretePath<'static>,
    label: Text,
    node: &Node<'_>,
    context: &Context,
) -> Result<DisplayItem, VerifierError> {
    Ok(match node {
        Node::Null => DisplayItem::leaf(
            id,
            label,
            DisplayValue::Text(context.resolve(&WalletText::Null)?),
        )
        .with_type("null")
        .with_raw(RawValue::Null),
        Node::Bool(value) => {
            let statement = if *value {
                BooleanText::Yes
            } else {
                BooleanText::No
            };
            DisplayItem::leaf(id, label, DisplayValue::Text(context.resolve(&statement)?))
                .with_type("boolean")
                .with_raw(RawValue::Bool(*value))
        }
        Node::Number(number) => {
            let statement =
                ClaimText::number(context.schemas(), number.text()).map_err(|cause| {
                    VerifierRule::FactNumber {
                        fact: named(&id),
                        cause,
                    }
                })?;
            DisplayItem::leaf(id, label, DisplayValue::Text(context.resolve(&statement)?))
                .with_type("number")
                .with_raw(RawValue::from_number(number))
        }
        Node::String(text) => {
            let value = DisplayText::value(text).map_err(|cause| VerifierRule::FactText {
                fact: named(&id),
                cause,
            })?;
            let statement = ClaimText::Text {
                value: value.into_string(),
            };
            DisplayItem::leaf(id, label, DisplayValue::Text(context.resolve(&statement)?))
        }
        Node::Object(object) => {
            let items = fact_items(object, &id, context)?;
            DisplayItem::group(id, label, items)
        }
        Node::Array(elements) => {
            let items = elements
                .iter()
                .enumerate()
                .map(|(index, element)| {
                    let mut element_id = id.clone();
                    element_id.push(Concrete::Index(ArrayIndex::new(index)));
                    fact_item(element_id, label.clone(), element, context)
                })
                .collect::<Result<_, _>>()?;
            DisplayItem::group(id, label, items)
        }
    })
}

/// A fact's path for an error message, each name escaped (`str::escape_debug`) so that the
/// message shows the characters that display text refuses.
fn named(path: &[Concrete<'_>]) -> String {
    path.iter()
        .map(|step| match step {
            Concrete::Key(name) => format!("[\"{}\"]", name.escape_debug()),
            Concrete::Index(index) => format!("[{}]", index.position()),
        })
        .collect()
}
