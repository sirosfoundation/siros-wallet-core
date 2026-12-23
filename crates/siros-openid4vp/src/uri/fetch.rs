//! The fetch of a Request Object (§5.10, RFC 9101 §5.2): the GET or the POST the caller performs,
//! and the request it gives once the caller hands back the body.

use std::borrow::Cow;

use siros_explain::Explain;

use super::{AuthorizationUri, FormBody, RedirectUri, RequestUri, RequestUriMethod, UriForm};
use crate::arrival::{FetchFailure, Received, Unreadable};
use crate::authenticate::Unauthenticated;
use crate::detail;
use crate::host::CoreHost;
#[cfg(feature = "request-decryption")]
use crate::host::EphemeralKey;
use crate::ids::ClientId;
#[cfg(feature = "request-decryption")]
use crate::jose::CompactJwe;
use crate::jose::{CompactJws, JwsError, segments, typ_names, unsecured};
use crate::plugins::caused;
use crate::plugins::{Build, Fault, Registry};
use crate::recourse::{self, Rejected};
use crate::wallet_metadata::{MetadataRefused, RequestUriPost, WalletMetadata};

/// What the caller fetches, with `Accept: application/oauth-authz-req+jwt` (RFC 9101 §5.2.3,
/// §5.10): a GET of the `request_uri`, or a POST of this form body to it.
#[derive(Debug, Clone, Copy)]
pub enum RequestObjectFetch<'f> {
    /// GET the `request_uri`.
    Get(&'f RequestUri),
    /// POST the `application/x-www-form-urlencoded` body to the `request_uri`.
    Post {
        /// The `request_uri`.
        uri: &'f RequestUri,
        /// The body: `wallet_metadata`.
        body: &'f FormBody,
    },
}

/// What the caller's fetch gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchAnswer<'b> {
    /// The body, UTF-8.
    Body(&'b str),
    /// The fetch failed.
    Failed(FetchFailure),
}

/// Why a URI gives no fetch: the URI breaks a U rule, a `wallet_metadata` contributor broke its
/// declaration, or a module broke its contract.
#[derive(Debug, thiserror::Error, Explain)]
pub enum NoFetch {
    /// A U rule.
    #[error(transparent)]
    Unreadable(#[from] Unreadable),
    /// A contributor broke its declaration.
    #[error(transparent)]
    Metadata(#[from] MetadataRefused),
    /// The host's module or a format's member broke its contract.
    #[error(transparent)]
    Fault(#[from] Fault),
}

/// What a request by URI asks of the caller next (feature `uri`).
#[derive(Debug)]
#[must_use]
pub enum UriArrival<'a> {
    /// The Request Object the caller fetches.
    Fetch(Fetch<'a>),
    /// The request itself: the parameters the URI holds under the `redirect_uri` prefix, which
    /// a registry that takes [`RedirectUri`] reads (§5.9.3).
    Received(Received<'a>),
    /// The refusal of a signed Request Object that the URI holds by value under the
    /// `redirect_uri` prefix, when the registry takes [`RedirectUri`]: A15, as by reference. The
    /// error's route is the `response_uri` its payload names, unverified.
    Refused(Box<Rejected<'a>>),
}

impl<'a> UriArrival<'a> {
    /// The request a URI holds: by reference as [`Fetch::of`] reads it, or by value under the
    /// `redirect_uri` prefix when the registry takes [`RedirectUri`]. U18 refuses every other URI
    /// that holds its parameters. A `request` by value under the prefix is refused with A15 when it
    /// is a signed compact JWS (§5.9.3: such requests "cannot be signed"). U19 refuses every other
    /// `request` by value.
    ///
    /// # Errors
    ///
    /// U3 to U8, U18, U19; or the host's module or a format's member broke its contract.
    pub fn of<H: CoreHost>(
        uri: &'a str,
        registry: &Registry<H>,
        host: &H,
    ) -> Result<Self, NoFetch> {
        let under_prefix = |client_id: &ClientId<'_>| {
            registry.takes_redirect_uri() && RedirectUri::names(client_id)
        };
        match AuthorizationUri::read(uri)? {
            UriForm::Reference(uri) => Ok(Self::Fetch(Fetch::with(uri, registry, host)?)),
            UriForm::Value {
                text,
                query,
                client_id,
            } if under_prefix(&client_id) => {
                Ok(Self::Received(super::by_value(text, query, client_id)?))
            }
            UriForm::Value { .. } => Err(Unreadable::ParametersInUri.into()),
            UriForm::Request { client_id, request } if under_prefix(&client_id) => {
                match CompactJws::parse(request) {
                    Ok(object) => {
                        let cause = Unauthenticated::SignedRedirectUri {
                            client_id: client_id.to_string(),
                        };
                        let route = recourse::unverified_payload(object.payload());
                        Ok(Self::Refused(Box::new(Rejected::of(cause, route))))
                    }
                    // An Unsecured JWS or another text is U19's, as outside the prefix.
                    Err(_unsigned) => Err(Unreadable::RequestByValue.into()),
                }
            }
            UriForm::Request { .. } => Err(Unreadable::RequestByValue.into()),
        }
    }
}

/// A request by URI whose Request Object the caller fetches. Consumed by [`Fetch::resume`].
#[derive(Debug)]
#[must_use]
pub struct Fetch<'a> {
    uri: AuthorizationUri<'a>,
    method: FetchMethod,
}

/// How the Request Object is fetched: a POST carries `wallet_metadata`, whose `jwks` holds a
/// fresh key when the registry takes encrypted Request Objects; the fetch keeps the key a JWE
/// Request Object is encrypted to.
#[derive(Debug)]
enum FetchMethod {
    Get,
    Post {
        body: FormBody,
        #[cfg(feature = "request-decryption")]
        key: Option<EphemeralKey>,
    },
}

impl<'a> Fetch<'a> {
    /// The request a URI holds: `client_id`, `request_uri` and `request_uri_method`
    /// ([`AuthorizationUri::parse`]). A GET for `get`, and for `post` when the registry takes no
    /// [`RequestPost`](super::RequestPost) (§5.1); else a POST of `wallet_metadata` (§5.10),
    /// whose `jwks` holds a fresh key on a curve the decrypting module states when the registry
    #[cfg_attr(
        feature = "request-decryption",
        doc = "takes [`EncryptedRequests`](super::EncryptedRequests) (reading 21), and which lists the"
    )]
    #[cfg_attr(
        not(feature = "request-decryption"),
        doc = "takes `EncryptedRequests` (feature `request-decryption`; reading 21), and which lists the"
    )]
    /// algorithms the prefix's `Haip::verifies` states for the Request Object when the outer
    /// `client_id` names a registered prefix.
    ///
    /// # Errors
    ///
    /// U3 to U8, U18, U19; or the host's module or a format's member broke its contract.
    pub fn of<H: CoreHost>(
        uri: &'a str,
        registry: &Registry<H>,
        host: &H,
    ) -> Result<Self, NoFetch> {
        Self::with(AuthorizationUri::parse(uri)?, registry, host)
    }

    /// The fetch of a URI's Request Object, as [`Fetch::of`] describes it.
    fn with<H: CoreHost>(
        uri: AuthorizationUri<'a>,
        registry: &Registry<H>,
        host: &H,
    ) -> Result<Self, NoFetch> {
        let method = match (uri.method(), registry.post()) {
            (RequestUriMethod::Get, _) | (RequestUriMethod::Post, None) => FetchMethod::Get,
            (RequestUriMethod::Post, Some(post)) => {
                let key = post.ephemeral_key(host)?;
                let metadata = WalletMetadata::of(registry, host, uri.client_id(), key.as_ref())?;
                let body = FormBody::of(&RequestUriPost::of(&metadata))
                    .map_err(|e| caused(detail!("the request_uri POST's form"), e))?;
                FetchMethod::Post {
                    body,
                    #[cfg(feature = "request-decryption")]
                    key,
                }
            }
        };
        Ok(Self { uri, method })
    }

    /// What the caller GETs or POSTs.
    pub fn request(&self) -> RequestObjectFetch<'_> {
        match &self.method {
            FetchMethod::Get => RequestObjectFetch::Get(self.uri.request_uri()),
            FetchMethod::Post { body, .. } => RequestObjectFetch::Post {
                uri: self.uri.request_uri(),
                body,
            },
        }
    }

    /// The request with its Request Object: U9 on a failed fetch, which terminates (§5.10.2). A
    /// compact JWE after a POST that posted a key is decrypted with it through the registry's
    /// encrypted Request Objects, the key consumed; any other JWE is refused (U11); the Request
    /// Object is a compact JWS (U10). Under the `redirect_uri` prefix, when the registry takes
    /// [`RedirectUri`], an `alg` of `none` makes it an Unsecured JWS (RFC 7519 §6: an empty
    /// signature) whose `typ` names the Request Object's media type (U12): §5.9.3 keeps such a
    /// request unsigned, and authentication refuses a signed one (A15). A U10 body whose payload still decodes to a JSON object naming an absolute
    /// `https` `response_uri` with a host gets an unverified route.
    ///
    /// # Errors
    ///
    /// U9, U10, U11, U12, with the route [`Rejected`] describes.
    pub fn resume<H: CoreHost>(
        self,
        answer: FetchAnswer<'a>,
        registry: &Registry<H>,
        host: &H,
    ) -> Result<Received<'a>, Box<Rejected<'a>>> {
        let Self { uri, method } = self;
        let end_user = |cause| Box::new(Rejected::of(cause, None));
        let body = match answer {
            FetchAnswer::Failed(failure) => return Err(end_user(Unreadable::Fetch(failure))),
            FetchAnswer::Body(body) => body,
        };
        let text: Cow<'a, str> = if segments::<5>(body).is_some() {
            Cow::Owned(decrypted(body, method, registry, host).map_err(end_user)?)
        } else {
            Cow::Borrowed(body)
        };
        let refused = |cause: JwsError| {
            let route = recourse::unverified_body(&text, &cause);
            Box::new(Rejected::of(Unreadable::Jws(cause), route))
        };
        match CompactJws::parse(text.clone()) {
            Ok(object) => Ok(Received::uri(uri, object)),
            Err(JwsError::Algorithm { alg: Some(alg) })
                if alg == "none"
                    && registry.takes_redirect_uri()
                    && RedirectUri::names(uri.client_id()) =>
            {
                let object = unsecured(&text).map_err(refused)?;
                if !object.typ.as_deref().is_some_and(request_object) {
                    let route = recourse::unverified_payload(&object.payload);
                    let cause = Unreadable::Typ { typ: object.typ };
                    return Err(Box::new(Rejected::of(cause, route)));
                }
                let client_id = uri.client_id().clone();
                Ok(Received::unsigned_uri(
                    uri.as_str(),
                    client_id,
                    object.payload,
                    Some(text),
                ))
            }
            Err(cause) => Err(refused(cause)),
        }
    }
}

/// Whether a `typ` names the Request Object's media type (§5; RFC 9101 §10.8).
fn request_object(typ: &str) -> bool {
    typ_names(typ, "oauth-authz-req+jwt")
}

/// A compact JWE Request Object's plaintext, after a POST that posted a key: decrypted with it
/// through the registry's encrypted Request Objects, the key consumed. U11 for a JWE after a GET
/// or a POST that posted none, or one that does not decrypt; U10 for a plaintext beyond ASCII,
/// which holds no compact serialization (RFC 7515 §7.1).
#[cfg(feature = "request-decryption")]
fn decrypted<H: Build>(
    body: &str,
    method: FetchMethod,
    registry: &Registry<H>,
    host: &H,
) -> Result<String, Unreadable> {
    let (FetchMethod::Post { key: Some(key), .. }, Some(access)) = (
        method,
        registry
            .post()
            .and_then(crate::plugins::registry::Post::decryption),
    ) else {
        return Err(Unreadable::Encrypted);
    };
    let decryption = access(host);
    let jwe = CompactJwe::parse(body, &decryption.decrypts()).map_err(Unreadable::Jwe)?;
    let plaintext = decryption
        .decrypt(key, &jwe)
        .map_err(|_| Unreadable::Undecryptable)?;
    String::from_utf8(plaintext).map_err(|_| Unreadable::Jws(JwsError::Structure))
}

/// A compact JWE Request Object: U11, as the build registers no encrypted Request Objects and so
/// posts no key.
#[cfg(not(feature = "request-decryption"))]
fn decrypted<H: Build>(
    _body: &str,
    _method: FetchMethod,
    _registry: &Registry<H>,
    _host: &H,
) -> Result<String, Unreadable> {
    Err(Unreadable::Encrypted)
}
