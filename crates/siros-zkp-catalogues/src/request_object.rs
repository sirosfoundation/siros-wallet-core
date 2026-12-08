//! A Request Object the host validated, checked against the signed-request and
//! encrypted-response policy of nym_auth (nym_auth catalogue, "Binding" and "Response
//! confidentiality"), and the session it gives.

use serde_json::Value;
use siros_mdoc::{Handover, HandoverUri, SessionTranscript, Thumbprint};
use siros_openid4vp::cbor::CborError;
use siros_openid4vp::ids::{ClientId, Nonce, Origin};
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::{Build, Registry};
use siros_openid4vp::request::AgreeableKey;
use siros_openid4vp::routing::ChannelKind;

use crate::policy::{encrypted_mode, ClientIdFault, PolicyRule};

/// The channel a request arrived on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Channel {
    /// The Digital Credentials API, with the origin of the calling web page.
    DcApi {
        /// The calling origin, as the platform reports it.
        origin: Origin<'static>,
    },
    /// Redirects, including a `request_uri` from a QR code or a link.
    Redirect,
}

/// The channel's own value in the `Handover`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// The calling origin, over the Digital Credentials API.
    Origin(Origin<'static>),
    /// `response_uri`, over redirects.
    ResponseUri(String),
}

/// How a Request Object arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Signing {
    /// As a signed Request Object, whose signature and certificate chain the host checked.
    Signed,
    /// As a plain request.
    Unsigned,
}

/// A Request Object that follows the policy, read for the values the session binds.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckedRequest {
    client_id: ClientId<'static>,
    nonce: Nonce<'static>,
    endpoint: Endpoint,
    encryption_keys: Vec<Value>,
}

/// Checks a validated Request Object against the policy. `encryption_keys` are the keys of the
/// Verifier's metadata the host resolved, as JWKs. A prefix's own rule names that metadata
/// (OpenID4VP 1.0, Section 5.9.3):
/// - under `openid_federation`, the metadata of the Trust Chain, and the request's
///   `client_metadata` is ignored;
/// - under the other prefixes, the request's `client_metadata`.
///
/// The Response Mode meets [`encrypted_mode`] over `registry`.
///
/// # Errors
///
/// [`PolicyRule`]: the first rule the request breaks. `encryption_keys` empty:
/// [`PolicyRule::EncryptionKeyMissing`].
pub fn check_request<H: Build>(
    request_object: &Value,
    signing: Signing,
    channel: Channel,
    encryption_keys: &[Value],
    registry: &Registry<H>,
) -> Result<CheckedRequest, PolicyRule> {
    if signing == Signing::Unsigned {
        return Err(PolicyRule::Unsigned);
    }
    let request = request_object.as_object().ok_or(PolicyRule::NotObject)?;
    let text = |name: &str| request.get(name).and_then(Value::as_str);
    let client_id = text("client_id").ok_or(PolicyRule::ClientIdMissing)?;
    let client_id = ClientId::parse(client_id.to_owned())
        .map_err(|_| PolicyRule::ClientId(ClientIdFault::Syntax))?;
    if client_id.prefixed().is_none() {
        return Err(PolicyRule::ClientId(ClientIdFault::Unprefixed));
    }
    let nonce = text("nonce").ok_or(PolicyRule::NonceMissing)?;
    let nonce = Nonce::parse(nonce.to_owned()).map_err(|_| PolicyRule::NonceMalformed)?;
    let kind = match channel {
        Channel::Redirect => ChannelKind::Uri,
        Channel::DcApi { .. } => ChannelKind::DcApi,
    };
    if !text("response_mode").is_some_and(|mode| encrypted_mode(registry, kind, mode)) {
        return Err(PolicyRule::ResponseMode);
    }
    let endpoint = match channel {
        Channel::Redirect => {
            let uri = text("response_uri").ok_or(PolicyRule::ResponseUriMissing)?;
            Endpoint::ResponseUri(uri.to_owned())
        }
        Channel::DcApi { origin } => {
            let expected = request.get("expected_origins").and_then(Value::as_array);
            if !expected
                .is_some_and(|list| list.iter().any(|o| o.as_str() == Some(origin.as_str())))
            {
                return Err(PolicyRule::OriginNotExpected);
            }
            Endpoint::Origin(origin)
        }
    };
    if encryption_keys.is_empty() {
        return Err(PolicyRule::EncryptionKeyMissing);
    }
    Ok(CheckedRequest {
        client_id,
        nonce,
        endpoint,
        encryption_keys: encryption_keys.to_vec(),
    })
}

/// The host chose an encryption key that is none of the request's encryption keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("the JWK thumbprint is of no key the Verifier's metadata states")]
pub struct KeyNotInRequest;

impl CheckedRequest {
    /// `client_id`, with its Client Identifier Prefix.
    #[must_use]
    pub fn client_id(&self) -> &ClientId<'static> {
        &self.client_id
    }

    /// `nonce`.
    #[must_use]
    pub fn nonce(&self) -> &Nonce<'static> {
        &self.nonce
    }

    /// What the `Handover` binds besides `client_id` and `nonce`.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// The encryption keys of the Verifier's metadata, at least one.
    #[must_use]
    pub fn encryption_keys(&self) -> &[Value] {
        &self.encryption_keys
    }

    /// The SessionTranscript of this request's `Handover` (OpenID4VP 1.0, B.2.6), for the
    /// response-encryption key whose JWK SHA-256 Thumbprint is `jwk_thumbprint` (Section 8.3
    /// picks the key).
    ///
    /// # Errors
    ///
    /// [`HandoverError::KeyNotInRequest`] when no encryption key has that thumbprint: the
    /// session binds only values of the validated Request Object and its Verifier's metadata.
    pub fn transcript(
        &self,
        jwk_thumbprint: Thumbprint,
    ) -> Result<SessionTranscript, HandoverError> {
        let known = self
            .encryption_keys
            .iter()
            .any(|key| ec_jwk_thumbprint(key) == Some(jwk_thumbprint));
        if !known {
            return Err(HandoverError::KeyNotInRequest(KeyNotInRequest));
        }
        let handover = match &self.endpoint {
            Endpoint::Origin(origin) => Handover::DcApi {
                origin,
                nonce: &self.nonce,
                thumbprint: Some(jwk_thumbprint),
            },
            Endpoint::ResponseUri(uri) => Handover::Redirect {
                client_id: &self.client_id,
                nonce: &self.nonce,
                thumbprint: Some(jwk_thumbprint),
                response_uri: HandoverUri::new(uri),
            },
        };
        SessionTranscript::of(&handover).map_err(HandoverError::Cbor)
    }
}

/// Why a request gives no SessionTranscript.
#[derive(Debug, thiserror::Error)]
pub enum HandoverError {
    /// The key is no key of the request.
    #[error(transparent)]
    KeyNotInRequest(#[from] KeyNotInRequest),
    /// The handover does not encode.
    #[error("the handover does not encode")]
    Cbor(#[source] CborError),
}

/// The JWK SHA-256 Thumbprint (RFC 7638) of an EC public key `jwk` the wallet can agree a key
/// with, its `kid` present (OpenID4VP 1.0, Section 5.1): `None` for another key.
#[must_use]
pub fn ec_jwk_thumbprint(jwk: &Value) -> Option<Thumbprint> {
    if jwk.get("kty").and_then(Value::as_str) != Some("EC") {
        return None;
    }
    let written = jwk.to_string();
    let node = Node::parse(&written).ok()?;
    Thumbprint::of(&AgreeableKey::of(&node)?)
}
