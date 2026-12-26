//! What the format plug-ins' tests share: requests over the DC API as the model writes them, the
//! wallet's configuration, and credentials as the wallet registers them.

use std::borrow::Cow;
use std::num::NonZeroU32;

use siros_explain::Explain;
use siros_i18n::Context;
use siros_openid4vp::arrival::{DcApiProtocol, DcApiProtocols, Received, Unreadable};
use siros_openid4vp::authenticate::{Authenticated, OriginPolicy, TrustConfig};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::hash::{Blake2, K12, Sha2, Sha3};
use siros_openid4vp::host::Seconds;
use siros_openid4vp::host::{CoreHost, Haip, Has, RequestDecryption};
use siros_openid4vp::ids::{
    AuthorityType, AuthorityValue, CredentialId, DocumentKey, FormatId, InvalidId, InvalidTag,
    LocaleTag, Origin, TransactionType,
};
use siros_openid4vp::jose::{Skew, SkewTooLarge};
use siros_openid4vp::json::quote;
use siros_openid4vp::json::{JsonError, Node};
use siros_openid4vp::matching::UnmetCode;
use siros_openid4vp::modes::{DcApi, DcApiJwt, DirectPost, DirectPostJwt};
use siros_openid4vp::plugins::Fault;
use siros_openid4vp::plugins::{
    Build, HostedErrorMode, HostedMode, Registry, RegistryBuilder, RegistryError,
};
use siros_openid4vp::refusal::Refused;
use siros_openid4vp::request::Request;
use siros_openid4vp::routing::{Carries, ModeName, RoutedMode, VpToken};
use siros_openid4vp::rows::{Choice, Env, EnvError, Icon, ImageMedia};
use siros_openid4vp::scope::{ScopeQuery, ScopeValue};
use siros_openid4vp::uri::{EncryptedRequests, RequestPost};
use siros_openid4vp::wallet::{
    Credential, Document, Facts, HeldAuthority, Holder, RegistrationError,
};

use crate::issuer::{DOCUMENT, IssueError, issue};
use crate::sd_jwt_issuer;
use crate::{Binds, TestFormat, TestHost, TestProfile};

/// The Origin of the model's requests.
pub const ORIGIN: &str = "https://verifier.example";

/// The `nonce` of the model's requests.
pub const NONCE: &str = "n-0S6_WzA2Mj";

/// OpenID4VP B.2.6.1 and B.2.6.2's example key, to which the examples encrypt the response.
pub const B26_KEY: &str = r#"{"kty": "EC", "crv": "P-256", "x": "DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0", "y": "XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc", "use": "enc", "alg": "ECDH-ES", "kid": "1"}"#;

/// The RFC 7638 thumbprint of [`B26_KEY`] as B.2.6.1 and B.2.6.2 print it (KA1).
pub const B26_THUMBPRINT: &str = "4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047";

/// `client_metadata` holding [`B26_KEY`] alone.
///
/// # Errors
///
/// serde_json refuses the text.
pub fn b26_metadata() -> Result<Box<serde_json::value::RawValue>, serde_json::Error> {
    serde_json::value::RawValue::from_string(format!(r#"{{"jwks": {{"keys": [{B26_KEY}]}}}}"#))
}

/// The placement the plug-in of `format` states: the one of `plugins` whose identifier it is.
/// `None` for a format none of them is, or one whose proof carries no member.
#[must_use]
pub fn placement(
    plugins: &[&dyn siros_openid4vp::plugins::Format],
    format: &FormatId<'_>,
) -> Option<siros_openid4vp::wallet_metadata::Placement> {
    plugins
        .iter()
        .find(|plugin| plugin.id() == *format)
        .and_then(|plugin| plugin.placement())
}

/// What the registration view gains for a credential, as the plug-in of its format reads it:
/// the one of `plugins` whose identifier the credential's format is.
///
/// # Errors
///
/// None of them is the credential's format, or the plug-in cannot read the view.
pub fn additions<'c>(
    plugins: &[&dyn siros_openid4vp::plugins::Format],
    credential: &'c Credential<'c>,
) -> Result<Box<dyn siros_openid4vp::plugins::ViewAdditions + 'c>, Fault> {
    plugins
        .iter()
        .find(|plugin| plugin.id() == credential.format)
        .ok_or_else(|| {
            crate::fault(siros_openid4vp::detail!(
                "no plug-in of {format}",
                format = credential.format.to_string()
            ))
        })?
        .additions(credential)
}

/// The Client Identifier of the test Verifier's signed requests: the test prefix's.
pub const CLIENT_ID: &str = "test:verifier";

/// The protected header of the test Verifier's Request Objects.
pub const REQUEST_OBJECT_HEADER: &str = r#"{"alg":"ES256","typ":"oauth-authz-req+jwt"}"#;

/// A fixture that cannot exist.
#[derive(Debug, thiserror::Error, Explain)]
pub enum FixtureError {
    /// An identifier breaks its rule.
    #[error(transparent)]
    Id(#[from] InvalidId),
    /// A text that is no language tag.
    #[error(transparent)]
    Tag(#[from] InvalidTag),
    /// The configuration breaks its rule.
    #[error(transparent)]
    Env(#[from] EnvError),
    /// The registration breaks its rule.
    #[error(transparent)]
    Registration(#[from] RegistrationError),
    /// The view is no JSON.
    #[error("the view")]
    #[explain(id = "fixture.view")]
    View(#[from] JsonError),
    /// The parameters of a signed request are no JSON object text.
    #[error("the parameters are no JSON object text")]
    #[explain(id = "fixture.parameters")]
    Parameters,
    /// The view cannot be issued.
    #[error("the issued IssuerSigned")]
    #[explain(id = "fixture.issue")]
    Issue(#[from] IssueError),
    /// The request cannot be read.
    #[error(transparent)]
    Unreadable(#[from] Unreadable),
    /// The request breaks a rule.
    #[error(transparent)]
    Refused(#[from] Refused),
    /// A double failed.
    #[error(transparent)]
    Fault(#[from] Fault),
    /// The test app's wording does not load.
    #[error(transparent)]
    Wording(#[from] crate::render::AppError),
    /// The kit's registry cannot exist.
    #[error(transparent)]
    Registry(#[from] RegistryError),
    /// The trust configuration's skew is too large.
    #[error(transparent)]
    Skew(#[from] SkewTooLarge),
    /// The request is rejected, or a flow ends before the step a probe reads.
    #[error("the request is rejected: {0}")]
    #[explain(id = "fixture.rejected")]
    Rejected(#[explain(skip)] String),
    /// The wallet does not meet the request, or the consent holds more plans than the wallet's
    /// bound. The wallet answers the code through `Route::unmet`.
    #[error("the wallet does not meet the request: {}", .0.code())]
    #[explain(id = "fixture.unmet")]
    Unmet(#[explain(skip)] UnmetCode),
}

/// HAIP's width: a skew of 60 s, unsigned DC API requests accepted, `exp` and `aud` checked
/// when present.
///
/// # Errors
///
/// None: 60 s is within the skew's bound.
pub fn trust_config() -> Result<TrustConfig, FixtureError> {
    Ok(TrustConfig {
        skew: Skew::new(Seconds(60))?,
        origins: OriginPolicy::Accept,
    })
}

/// The envelope's request authenticated over the registry and the host: its questions answered
/// by the trust service double, which permits ([`crate::TestTrust`]), under [`trust_config`], the
/// binding worded by `context`.
///
/// # Errors
///
/// The request breaks an A rule, or `context` words no text of the binding.
pub fn authenticate<'e, H: CoreHost>(
    envelope: &'e Envelope<'e>,
    registry: &'e Registry<H>,
    context: &Context,
    host: &H,
) -> Result<Authenticated<'e>, FixtureError> {
    let config = trust_config()?;
    let trust = crate::TestTrust::default();
    envelope
        .questions(registry, &config, host)
        .and_then(|pending| {
            pending.authenticate(
                |evaluation| trust.decide(evaluation),
                &config,
                context,
                host,
            )
        })
        .map_err(|rejected| FixtureError::Rejected(rejected.failure().to_string()))
}

/// Request parameters: `dc_api`, the model's nonce, the DCQL query, then `extra` members.
#[must_use]
pub fn parameters(dcql: &str, extra: &str) -> String {
    let extra = if extra.is_empty() {
        String::new()
    } else {
        format!(",{extra}")
    };
    format!(
        r#"{{"response_type":"vp_token","response_mode":"dc_api","nonce":"{NONCE}","dcql_query":{dcql}{extra}}}"#
    )
}

/// An unsigned DC API request of the parameters, from the model's Origin.
///
/// # Errors
///
/// The parameters are no JSON object with unique member names (U3).
pub fn unsigned(parameters: &str) -> Result<Received<'_>, FixtureError> {
    received(DcApiProtocol::Unsigned, parameters)
}

/// The parameters with the test Verifier's `client_id` as their first member: a signed request's
/// payload.
///
/// # Errors
///
/// [`FixtureError::Parameters`]: the parameters do not open with `{`.
pub fn signed_parameters(parameters: &str) -> Result<String, FixtureError> {
    let rest = parameters
        .strip_prefix('{')
        .ok_or(FixtureError::Parameters)?;
    let separator = if rest.trim_start().starts_with('}') {
        ""
    } else {
        ","
    };
    Ok(format!(
        r#"{{"client_id":{}{separator}{rest}"#,
        quote(CLIENT_ID)
    ))
}

/// The `data` of a signed DC API request (A.3.2.1): `request`, a compact JWS the test Verifier
/// signs with ES256 over the parameters and its `client_id`.
///
/// # Errors
///
/// The parameters do not open with `{`, or the test Verifier's key is no P-256 scalar, a bug of
/// the kit.
pub fn signed_data(parameters: &str) -> Result<String, FixtureError> {
    let jws = crate::jose::compact_jws(
        &crate::jose::VERIFIER_SECRET,
        REQUEST_OBJECT_HEADER,
        &signed_parameters(parameters)?,
    )?;
    Ok(format!(r#"{{"request":{}}}"#, quote(&jws)))
}

/// A signed DC API request of its `data`, from the model's Origin.
///
/// # Errors
///
/// The data breaks a U rule.
pub fn signed(data: &str) -> Result<Received<'_>, FixtureError> {
    received(DcApiProtocol::Signed, data)
}

/// A DC API request in a protocol, from the model's Origin, every protocol registered.
///
/// # Errors
///
/// The data breaks a U rule.
pub fn received(protocol: DcApiProtocol, data: &str) -> Result<Received<'_>, FixtureError> {
    Ok(Received::dc_api(
        protocol.as_str(),
        data,
        Origin::parse(ORIGIN)?,
        &DcApiProtocols::ALL,
    )?)
}

/// The DC API protocol and `data` of an exported request: its parameters, or `{"request": JWS}`
/// for its Request Object.
#[must_use]
pub fn data_of<'a>(
    parameters: &'a str,
    request_object: Option<&str>,
) -> (DcApiProtocol, Cow<'a, str>) {
    match request_object {
        None => (DcApiProtocol::Unsigned, Cow::Borrowed(parameters)),
        Some(jws) => (
            DcApiProtocol::Signed,
            Cow::Owned(format!(r#"{{"request":{}}}"#, quote(jws))),
        ),
    }
}

/// Registers the hash algorithms ([`hashes`]) and OpenID4VP's response type, response modes and
/// Request Object POST and the scope query double ([`TestScope`]), as the flows' tests run them: `vp_token`; `dc_api` in the clear; `dc_api.jwt` and `direct_post.jwt` sealed
/// through the host's `Haip`; the errors of `direct_post.jwt` and of `direct_post`; the POST of
/// `wallet_metadata` with encrypted Request Objects through the host's `RequestDecryption`.
pub fn openid4vp<H>(builder: &mut RegistryBuilder<H>)
where
    H: CoreHost + Has<dyn Haip> + Has<dyn RequestDecryption>,
{
    hashes(builder);
    builder.response_type(VpToken);
    builder.mode(DcApi);
    builder.jwe_mode(DcApiJwt);
    builder.jwe_mode(DirectPostJwt);
    builder.error_mode(DirectPostJwt);
    builder.error_mode(DirectPost);
    builder.request_post(RequestPost);
    builder.request_encryption(EncryptedRequests);
    builder.scope(TestScope);
}

/// [`openid4vp`]'s registrations, the [`TestFormat`], and a [`TestProfile`] that binds as `binds`
/// tells under each of `types`.
///
/// # Errors
///
/// A type that is no transaction type, or a registry that cannot exist.
pub fn test_registry(binds: Binds, types: &[&str]) -> Result<Registry<TestHost>, FixtureError> {
    let mut builder = Registry::<TestHost>::builder();
    openid4vp(&mut builder);
    builder.format(TestFormat::new()?);
    let profile = builder.profile(TestProfile::new(binds));
    for kind in types {
        builder.exact(TransactionType::parse((*kind).to_owned())?, profile);
    }
    Ok(builder.build()?)
}

/// A DCQL example that the OpenID4VP 1.0 repository publishes (`1.0/examples/query_lang`), by its
/// file name without `.json`. siros-openid4vp's `tests/data/spec_vectors` holds the verbatim
/// copies.
///
/// # Errors
///
/// No copy has that name, or it cannot be read.
pub fn spec_vector(name: &str) -> std::io::Result<String> {
    std::fs::read_to_string(format!(
        "{}/../siros-openid4vp/tests/data/spec_vectors/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    ))
}

/// The scope query double (§5.5): `org.example.test` stands for one Credential Query of the test
/// format, `scoped`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestScope;

impl ScopeQuery for TestScope {
    fn scope(&self) -> ScopeValue {
        siros_syntax::checked!(ScopeValue, "org.example.test")
    }

    fn query(&self) -> &'static str {
        r#"{"credentials":[{"id":"scoped","format":"test","meta":{}}]}"#
    }
}

/// Registers the seventeen hash algorithms of the IANA registry B.3.3.1 names, as the
/// differential's build registers them (I9).
pub fn hashes<H: Build>(builder: &mut RegistryBuilder<H>) {
    for algorithm in Sha2::ALL {
        builder.hash(algorithm);
    }
    for algorithm in Sha3::ALL {
        builder.hash(algorithm);
    }
    for algorithm in Blake2::ALL {
        builder.hash(algorithm);
    }
    for algorithm in K12::ALL {
        builder.hash(algorithm);
    }
}

/// Registers OpenID4VP's response type and the modes a build without `Haip` answers in:
/// `vp_token`, `dc_api`, and the errors of `direct_post`; and the hash algorithms ([`hashes`]).
pub fn openid4vp_clear<H>(builder: &mut RegistryBuilder<H>)
where
    H: Build,
    DcApi: HostedMode<H>,
    DirectPost: HostedErrorMode<H>,
{
    hashes(builder);
    builder.response_type(VpToken);
    builder.mode(DcApi);
    builder.error_mode(DirectPost);
}

/// A registry of OpenID4VP's response type and modes alone ([`openid4vp`]) over the test host.
///
/// # Errors
///
/// The registry refuses the registrations, a bug of the kit.
pub fn routing_registry() -> Result<Registry<TestHost>, RegistryError> {
    let mut builder = Registry::<TestHost>::builder();
    openid4vp(&mut builder);
    builder.build()
}

thread_local! {
    /// The registry [`request_of`] reads a request's routing with, made once per thread.
    static ROUTING: Result<&'static Registry<TestHost>, RegistryError> =
        routing_registry().map(|registry| &*Box::leak(Box::new(registry)));
}

/// The registry of OpenID4VP's response type and modes alone ([`routing_registry`]), made once
/// per thread, which an envelope reads a request's routing with.
///
/// # Errors
///
/// The registry refuses the registrations, a bug of the kit.
pub fn routing() -> Result<&'static Registry<TestHost>, RegistryError> {
    ROUTING.with(Clone::clone)
}

/// The request a DC API arrival's envelope holds, its routing read over OpenID4VP's response type
/// and modes ([`openid4vp`]).
///
/// # Errors
///
/// The envelope breaks a U rule, or the request a rule of its parsing.
pub fn request_of<'r>(received: &'r Received<'r>) -> Result<Request<'r>, FixtureError> {
    let envelope = Envelope::parse(received, routing()?)?;
    Ok(Request::parse(&envelope)?)
}

/// A PNG icon of a logo URI, of `size` bytes.
pub fn icon(uri: &str, size: u32) -> Option<(String, Icon)> {
    Some((
        uri.to_owned(),
        Icon {
            reference: siros_openid4vp::rows::IconReference::Logo(uri.to_owned().into()),
            media: ImageMedia::PNG,
            size: NonZeroU32::new(size)?,
        },
    ))
}

/// RFC 4647 §3.4: the ranges Lookup tries for `range`, in order: the range, then each truncation
/// from the end, a single-character subtag dropped together with the subtag after it. The
/// replays of PaSO View §4 take it as their oracle.
#[must_use]
pub fn lookup_ranges(range: &str) -> Vec<String> {
    let mut subtags: Vec<&str> = range.split('-').collect();
    let mut out = Vec::new();
    while !subtags.is_empty() {
        out.push(subtags.join("-"));
        subtags.truncate(subtags.len().saturating_sub(1));
        while subtags.last().is_some_and(|subtag| subtag.len() == 1) {
            subtags.truncate(subtags.len().saturating_sub(1));
        }
    }
    out
}

/// A priority list as an app writes it from the platform's: each tag followed by its generic
/// form, the language with its script when the tag names one, unless the list already holds it
/// earlier (`[en-US, de-CH]` gives `[en-US, en, de-CH, de]`).
#[must_use]
pub fn with_generic_forms(tags: &[LocaleTag]) -> Vec<LocaleTag> {
    let mut out: Vec<LocaleTag> = Vec::with_capacity(tags.len() * 2);
    for tag in tags {
        let generic = match tag.as_str().split_once('-') {
            Some((language, rest)) => {
                let second = rest.split_once('-').map_or(rest, |(second, _)| second);
                if second.len() == 4 && second.bytes().all(|b| b.is_ascii_alphabetic()) {
                    format!("{language}-{second}")
                } else {
                    language.to_owned()
                }
            }
            None => tag.as_str().to_owned(),
        };
        for candidate in [Some(tag.clone()), LocaleTag::parse(&generic).ok()]
            .into_iter()
            .flatten()
        {
            if !out.contains(&candidate) {
                out.push(candidate);
            }
        }
    }
    out
}

/// The wallet's configuration: its priority list, its icons by logo URI, each slot's default
/// preselected.
///
/// # Errors
///
/// A tag that is no language tag, or an empty list.
pub fn env(locales: &[&'static str], icons: Vec<(String, Icon)>) -> Result<Env, FixtureError> {
    let tags = locales
        .iter()
        .map(|tag| LocaleTag::parse(tag))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Env::new(tags, icons, Choice::First)?)
}

/// A credential's registration: its id, format and view, its documents by key, whether it is
/// bound to a key, and its Trusted Authorities values by type.
#[derive(Debug, Clone)]
pub struct Held {
    /// The id.
    pub id: String,
    /// The Credential Format Identifier.
    pub format: String,
    /// The view, JSON.
    pub view: String,
    /// The documents, (key, content).
    pub documents: Vec<(String, Vec<u8>)>,
    /// Whether it is bound to a key the wallet holds.
    pub holder: Holder,
    /// The Trusted Authorities values, by type.
    pub authorities: Vec<(String, Vec<String>)>,
}

impl Held {
    /// A credential of a format with a view, bound to a key, without documents or authorities.
    pub fn new(id: &str, format: &str, view: impl Into<String>) -> Self {
        Self {
            id: id.to_owned(),
            format: format.to_owned(),
            view: view.into(),
            documents: Vec::new(),
            holder: Holder::Bound,
            authorities: Vec::new(),
        }
    }

    /// A credential of the [`TestFormat`] that answers `queries`, with algorithm A. It supports the
    /// transaction types `supports`.
    #[must_use]
    pub fn answering(id: &str, queries: &[&str], supports: &[&str]) -> Self {
        let list = |items: &[&str]| -> String {
            items
                .iter()
                .map(|item| quote(item))
                .collect::<Vec<_>>()
                .join(",")
        };
        let mut held = Self::new(
            id,
            "test",
            format!(r#"{{"answers":[{}],"alg":"A"}}"#, list(queries)),
        );
        held.documents.push((
            "test".to_owned(),
            format!(r#"{{"supports":[{}],"nonconforming":[]}}"#, list(supports)).into_bytes(),
        ));
        held
    }

    /// The credential with its issued form as its document: a `dc+sd-jwt` credential's compact
    /// SD-JWT, another's IssuerSigned under `mso_mdoc`.
    ///
    /// # Errors
    ///
    /// The view is no JSON, or the issuer stand-in cannot issue it.
    pub fn with_issued(mut self) -> Result<Self, FixtureError> {
        let view = Node::parse(&self.view)?;
        let document = if self.format == sd_jwt_issuer::DOCUMENT {
            (
                sd_jwt_issuer::DOCUMENT.to_owned(),
                match self.holder {
                    Holder::Bound => sd_jwt_issuer::issue(&view)?,
                    Holder::Unbound => sd_jwt_issuer::issue(&sd_jwt_issuer::without_key(&view)?)?,
                }
                .into_bytes(),
            )
        } else {
            (DOCUMENT.to_owned(), issue(&view)?)
        };
        self.documents.push(document);
        Ok(self)
    }

    /// The credential as the registration holds it.
    pub fn credential(&self) -> Result<Credential<'_>, FixtureError> {
        let documents = self
            .documents
            .iter()
            .map(|(key, content)| {
                Ok(Document {
                    key: DocumentKey::parse(key.as_str())?,
                    content: content.as_slice(),
                })
            })
            .collect::<Result<Vec<_>, FixtureError>>()?;
        let authorities = self
            .authorities
            .iter()
            .map(|(kind, values)| {
                Ok(HeldAuthority {
                    kind: AuthorityType::parse(kind.as_str())?,
                    values: values
                        .iter()
                        .map(|value| AuthorityValue::parse(value.as_str()))
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect::<Result<Vec<_>, FixtureError>>()?;
        Ok(Credential::new(
            CredentialId::parse(self.id.as_str())?,
            FormatId::parse(self.format.as_str())?,
            self.view.as_bytes(),
            documents,
            Facts::new(self.holder, authorities)?,
        )?)
    }
}

/// The ids the default plan preselects, its texts resolved by `context`. `env`'s `Preselection`
/// gives what a `multiple` slot preselects.
///
/// # Errors
///
/// - [`FixtureError::Refused`]: the request breaks a rule.
/// - [`FixtureError::Fault`]: a step faults.
/// - [`FixtureError::Unmet`]: the wallet does not meet the request (`Match::unmet`), or the
///   consent holds more plans than the bound (`TooManyPlans::unmet`).
pub fn first_selection<H: siros_openid4vp::plugins::Build>(
    request: &Request<'_>,
    wallet: &siros_openid4vp::wallet::Wallet<'_>,
    registry: &siros_openid4vp::plugins::Registry<H>,
    env: &Env,
    context: &Context,
) -> Result<Vec<String>, FixtureError> {
    use siros_openid4vp::matching::{Accepted, Consent, ConsentPlans, Match, Unplanned, Views};
    let accepted = Accepted::new(request, registry)?;
    let matched = Match::run(&accepted, wallet, env, context)?;
    let consent = Consent::of(&matched).ok_or_else(|| FixtureError::Unmet(matched.unmet()))?;
    let views = Views::of(&matched, env, context)?;
    let plans =
        ConsentPlans::of(&matched, &views, &consent, env).map_err(|unplanned| match unplanned {
            Unplanned::TooMany(too_many) => FixtureError::Unmet(too_many.unmet()),
            Unplanned::Fault(fault) => FixtureError::Fault(fault),
        })?;
    Ok(plans
        .default_plan()
        .selected_ids()
        .into_iter()
        .map(str::to_owned)
        .collect())
}

/// The VP Token of the response to [`first_selection`], the request's envelope authenticated
/// over the registry ([`authenticate`]), nothing published for phase 2's fetches, every text
/// resolved by `context`; the refusals, the unmet request, the rejection, the fault or the phase
/// 2 outcome otherwise.
///
/// # Errors
///
/// The text of the refusals, the unmet request, the rejection, the fault or the outcome.
pub fn answer_first<H: siros_openid4vp::host::CoreHost>(
    request: &Request<'_>,
    wallet: &siros_openid4vp::wallet::Wallet<'_>,
    registry: &siros_openid4vp::plugins::Registry<H>,
    env: &Env,
    context: &Context,
    host: &H,
) -> Result<String, String> {
    let ids =
        first_selection(request, wallet, registry, env, context).map_err(|e| e.to_string())?;
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let authenticated =
        authenticate(request.envelope(), registry, context, host).map_err(|e| e.to_string())?;
    let published = crate::Published::default();
    siros_openid4vp::resolve::Prepared::prepare(
        &authenticated,
        &ids,
        wallet,
        registry,
        env,
        context,
        host,
    )
    .and_then(|prepared| prepared.respond(|resource| published.answer(resource), host))
    .and_then(|signing| signing.sign(|ask| crate::TestHaip.sign(ask), host))
    .map(|built| built.response().vp_token().json())
    .map_err(|e| e.to_string())
}

/// The presentation of a query's option for a credential, as phase 2 makes it: the option among
/// those the query's [`AnsweredQuery::choose`] gives, presented over the host, a signature it
/// waits on answered by `sign`. A presentation that waits on a further ask is a fault.
///
/// # Errors
///
/// The format faults, the credential does not answer the option (a fault of the test doubles'
/// domain), or the presentation fails.
///
/// [`AnsweredQuery::choose`]: siros_openid4vp::host::AnsweredQuery::choose
pub fn present_option<H>(
    query: &dyn siros_openid4vp::host::AnsweredQuery<H>,
    credential: siros_openid4vp::host::Usable<'_>,
    position: usize,
    members: &siros_openid4vp::plugins::Members,
    session: &siros_openid4vp::session::Session<'_>,
    host: &H,
    sign: impl FnOnce(
        &siros_openid4vp::host::SignAsk,
    )
        -> Result<siros_openid4vp::host::Signature, siros_openid4vp::host::SignFailed>,
) -> Result<siros_openid4vp::host::Presentation, siros_openid4vp::host::PresentError> {
    let env = env(&["en"], Vec::new())
        .map_err(|e| crate::caused(siros_openid4vp::detail!("the fixture's env"), e))?;
    let provided: Vec<siros_openid4vp::plugins::Member> = members.names().cloned().collect();
    let answered = query
        .choose(credential, &env, &provided)?
        .into_iter()
        .find(|answered| answered.option().position() == position)
        .ok_or_else(|| {
            crate::fault(siros_openid4vp::detail!(
                "an option the credential does not answer"
            ))
        })?;
    let written = match answered.present(members, session, host)? {
        siros_openid4vp::host::Presented::Unsigned(unsigned) => {
            let signature = sign(unsigned.ask())?;
            unsigned.finish(signature)?
        }
        other => other,
    };
    match written {
        siros_openid4vp::host::Presented::Ready(presentation) => Ok(presentation),
        siros_openid4vp::host::Presented::Unsigned(_)
        | siros_openid4vp::host::Presented::Awaiting(_) => Err(crate::fault(
            siros_openid4vp::detail!("a presentation waits on an ask beyond one signature"),
        )
        .into()),
    }
}

/// `let $name = $parameters;` as a signed DC API request over the parameters, the test Verifier's
/// JWS holding them and its `client_id`: its data, its arrival and its request, each kept in the
/// caller's scope.
#[macro_export]
macro_rules! signed_request {
    (let $name:ident = $parameters:expr) => {
        let data = $crate::fixtures::signed_data($parameters).expect("the test Verifier signs");
        let received = $crate::fixtures::signed(&data).expect("the signed request arrives");
        let $name = $crate::fixtures::request_of(&received).expect("the signed request parses");
    };
}

/// The name of the response mode a request's routing answers in; `None` when C5 refuses its
/// mode.
#[must_use]
pub fn mode_of(request: &Request<'_>) -> Option<ModeName> {
    request
        .envelope()
        .routing()
        .mode()
        .filter(|mode| mode.carries() == Carries::Answers)
        .map(RoutedMode::name)
}

/// `let $name = $parameters;` as an unsigned DC API request of the parameters from the model's
/// Origin: its arrival and its request, kept in the caller's scope.
#[macro_export]
macro_rules! unsigned_request {
    (let $name:ident = $parameters:expr) => {
        let received = $crate::fixtures::unsigned($parameters).expect("the request arrives");
        let $name = $crate::fixtures::request_of(&received).expect("the request parses");
    };
}
