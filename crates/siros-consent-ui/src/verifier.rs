//! Projection of an authenticated Verifier into [`VerifierBlock`].

use std::borrow::Cow;

use siros_i18n::{Context, ResolveError};
use siros_openid4vp::authenticate::{Authenticated, BoundEndpoint, VerifierId};
use siros_openid4vp::claims::{ArrayIndex, Concrete, ConcretePath};
use siros_openid4vp::envelope::Channel;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::rows::{
    BooleanText, ClaimText, DisplayItem, DisplayValue, Env, RawValue, WalletText,
};
use siros_openid4vp::text::DisplayText;

use crate::model::{ImageResource, VerifierBlock};

impl VerifierBlock {
    /// Projects the authenticated Verifier, its validated `client_metadata`, and any
    /// trust-framework `facts` into a [`VerifierBlock`].
    ///
    /// - `name`: prefers the trust-framework-bound name (`Verifier::name()`), falling back to a
    ///   safe `client_metadata.client_name`.
    /// - `domain`: derived from `Origin`, `x509_san_dns`, bound `response_uri`, or DC API channel
    ///   origin.
    /// - `icon`: resolved from `client_metadata.logo_uri` through `env` when available.
    /// - `items`: structured [`DisplayItem`]s projected from trust-framework `Verifier::facts()`.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] if `context` cannot resolve a verifier text.
    pub fn of(
        authenticated: &Authenticated<'_>,
        env: &Env,
        context: &Context,
    ) -> Result<Self, ResolveError> {
        let verifier = authenticated.verifier();
        let metadata = authenticated.envelope().client_metadata().ok();

        let r#type = verifier.id().kind().to_owned();
        let id = verifier.id().as_str().to_owned();

        let name = match verifier.name() {
            Some(bound_name) => Some(bound_name.clone()),
            None => match metadata
                .and_then(|metadata| metadata.member("client_name"))
                .and_then(Node::as_str)
                .and_then(|raw| DisplayText::label(raw).ok())
            {
                Some(label) => Some(context.resolve(&ClaimText::Label {
                    label: label.into_string(),
                })?),
                None => None,
            },
        };

        let domain = derive_domain(authenticated);

        let icon = metadata
            .and_then(|metadata| metadata.member("logo_uri"))
            .and_then(Node::as_str)
            .and_then(|uri| env.resolved_icon(Some(uri)))
            .map(|resolved| ImageResource {
                uri: resolved.reference.as_str().to_owned(),
                media: Some(resolved.media.as_str().to_owned()),
                width: None,
                height: None,
                alt_text: None,
            });

        let items = match verifier.facts() {
            Some(facts) => project_object(facts, &[], context)?,
            None => Vec::new(),
        };

        Ok(Self {
            r#type,
            id,
            name,
            domain,
            icon,
            items,
        })
    }
}

/// Derives an authenticated host/domain string for display when available.
fn derive_domain(authenticated: &Authenticated<'_>) -> Option<String> {
    let verifier = authenticated.verifier();
    match verifier.id() {
        VerifierId::Origin(origin) => extract_host(origin.as_str()),
        VerifierId::Client(client_id) => {
            if let Some(("x509_san_dns", dns)) = client_id.prefixed()
                && !dns.is_empty()
            {
                return Some(dns.to_owned());
            }
            if let BoundEndpoint::ResponseUri { uri, .. } = verifier.endpoint() {
                return Some(uri.host().to_owned());
            }
            if let Channel::DcApi(origin) = authenticated.envelope().channel() {
                return extract_host(origin.as_str());
            }
            None
        }
    }
}

/// Extracts the host portion from an `origin` or absolute URI (`scheme://host[:port][/...]`).
fn extract_host(uri: &str) -> Option<String> {
    let (_, after_scheme) = uri.split_once("://")?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .filter(|s| !s.is_empty())?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, rest)| rest);
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let (ipv6, _) = bracketed.split_once(']')?;
        return (!ipv6.is_empty()).then(|| ipv6.to_owned());
    }
    let host = host_port
        .split_once(':')
        .map_or(host_port, |(host, _)| host);
    (!host.is_empty()).then(|| host.to_owned())
}

/// Recursively projects trust-framework `facts` members into [`DisplayItem`]s.
fn project_object(
    object: &Object<'_>,
    prefix: &[Concrete<'static>],
    context: &Context,
) -> Result<Vec<DisplayItem>, ResolveError> {
    let mut out = Vec::new();
    for member in object.members() {
        let Ok(safe_label) = DisplayText::label(member.name.as_ref()) else {
            continue;
        };
        let label = context.resolve(&ClaimText::Label {
            label: safe_label.into_string(),
        })?;
        let mut path = prefix.to_vec();
        path.push(Concrete::Key(Cow::Owned(member.name.as_ref().to_owned())));
        if let Some(item) = project_node(path, label, &member.value, context)? {
            out.push(item);
        }
    }
    Ok(out)
}

/// Projects one JSON fact node into a [`DisplayItem`], skipping unsafe strings cleanly.
fn project_node(
    path: ConcretePath<'static>,
    label: siros_i18n::Text,
    node: &Node<'_>,
    context: &Context,
) -> Result<Option<DisplayItem>, ResolveError> {
    match node {
        Node::Null => Ok(Some(
            DisplayItem::leaf(
                path,
                label,
                DisplayValue::Text(context.resolve(&WalletText::Null)?),
            )
            .with_type("null")
            .with_raw(RawValue::Null),
        )),
        Node::Bool(value) => {
            let statement = if *value {
                BooleanText::Yes
            } else {
                BooleanText::No
            };
            Ok(Some(
                DisplayItem::leaf(
                    path,
                    label,
                    DisplayValue::Text(context.resolve(&statement)?),
                )
                .with_type("boolean")
                .with_raw(RawValue::Bool(*value)),
            ))
        }
        Node::Number(number) => {
            let text = match ClaimText::number(context.schemas(), number.text()) {
                Ok(statement) => context.resolve(&statement)?,
                Err(_) => context.resolve(&ClaimText::Text {
                    value: number.text().to_owned(),
                })?,
            };
            Ok(Some(
                DisplayItem::leaf(path, label, DisplayValue::Text(text))
                    .with_type("number")
                    .with_raw(RawValue::from_number(number)),
            ))
        }
        Node::String(raw) => {
            let Ok(safe) = DisplayText::value(raw.as_ref()) else {
                return Ok(None);
            };
            let text = context.resolve(&ClaimText::Text {
                value: safe.into_string(),
            })?;
            Ok(Some(DisplayItem::leaf(
                path,
                label,
                DisplayValue::Text(text),
            )))
        }
        Node::Object(obj) => {
            let children = project_object(obj, &path, context)?;
            if children.is_empty() {
                Ok(None)
            } else {
                Ok(Some(DisplayItem::group(path, label, children)))
            }
        }
        Node::Array(elements) => {
            let mut children = Vec::new();
            for (index, element) in elements.iter().enumerate() {
                let mut elem_path = path.clone();
                elem_path.push(Concrete::Index(ArrayIndex::new(index)));
                if let Some(child) = project_node(elem_path, label.clone(), element, context)? {
                    children.push(child);
                }
            }
            if children.is_empty() {
                Ok(None)
            } else {
                Ok(Some(DisplayItem::group(path, label, children)))
            }
        }
    }
}
