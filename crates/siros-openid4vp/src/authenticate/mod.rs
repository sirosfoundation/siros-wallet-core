//! Verifier authentication (§5.9, A.2, A.3): the Client Identifier read by its prefix (§5.9.1),
//! the prefix a plug-in that binds a key to the Verifier and vouches for its endpoint from the
//! caller's decisions; the core verifies the signature under the bound key. The matcher never
//! authenticates. The prefixes, the signature step and the rules on a Request Object's claims
//! compile under the feature `signed`; a build without it refuses every signed request with A2,
//! as a build registering no prefix does.

#[cfg(feature = "signed")]
mod key;
mod pending;

#[cfg(feature = "signed")]
use std::borrow::Cow;

#[cfg(feature = "signed")]
use dyn_clone::DynClone;
use siros_explain::Explain;
use siros_i18n::Text;
#[cfg(feature = "signed")]
use siros_i18n::{Context, ResolveError};
use siros_syntax::AllOf;

#[cfg(feature = "signed")]
use crate::effects::{Decided, Decision, Evaluation};
#[cfg(feature = "signed")]
use crate::envelope::Parameters;
#[cfg(feature = "signed")]
use crate::host::Timestamp;
use crate::ids::{ClientId, DnsName, Origin};
#[cfg(feature = "signed")]
use crate::jose::Signed;
use crate::jose::Skew;
use crate::json::Object;
#[cfg(feature = "signed")]
use crate::json::{Member, Node};
use crate::refusal::{ErrorCode, Refusal};
use crate::request::{ClientMetadata, MetadataError};
#[cfg(feature = "signed")]
use crate::rows::ClaimText;
#[cfg(feature = "signed")]
use crate::text::DisplayText;
use crate::text::TextError;
#[cfg(feature = "signed")]
use crate::uri::RequestUri;
use crate::uri::{Redirects, ResponseUri};

pub use crate::ids::PrefixName;
pub use crate::plugins::{ClientPrefix, MetadataSource};
#[cfg(feature = "signed")]
pub use key::{BoundKey, KeySource, StatedMetadata, Unverified, Verified, Verifying};
pub use pending::{Authenticated, Pending};

#[cfg(feature = "signed")]
/// What a prefix reads of a signed request. Only `Envelope::questions` makes one, from the
/// envelope and the signature the Client Identifier belongs to.
#[derive(Debug, Clone)]
pub struct ClientClaim<'c> {
    client_id: ClientId<'c>,
    signed: Signed<'c>,
    parameters: &'c Parameters<'c>,
    channel: ClaimChannel<'c>,
    verifier_info: Option<&'c Node<'c>>,
    query: Option<&'c Node<'c>>,
}

#[cfg(feature = "signed")]
impl<'c> ClientClaim<'c> {
    /// The full Client Identifier (§14.8).
    #[must_use]
    pub const fn client_id(&self) -> &ClientId<'c> {
        &self.client_id
    }

    /// The part after the prefix and its `:`.
    #[must_use]
    pub fn original(&self) -> &str {
        self.client_id
            .prefixed()
            .map_or("", |(_, original)| original)
    }

    /// The signature the Client Identifier belongs to.
    #[must_use]
    pub const fn signed(&self) -> Signed<'c> {
        self.signed
    }

    /// The request parameters.
    #[must_use]
    pub const fn parameters(&self) -> &'c Parameters<'c> {
        self.parameters
    }

    /// The channel, with what the prefix reads of it.
    #[must_use]
    pub const fn channel(&self) -> &ClaimChannel<'c> {
        &self.channel
    }

    /// `verifier_info` as read: the prefix puts it in its evaluation's context, and the trust
    /// service owns every rule on it (reading 22).
    #[must_use]
    pub const fn verifier_info(&self) -> Option<&'c Node<'c>> {
        self.verifier_info
    }

    /// `dcql_query` as read, in the same context, for the over-asking check (CS-13
    /// WU-INT-01).
    #[must_use]
    pub const fn query(&self) -> Option<&'c Node<'c>> {
        self.query
    }

    /// The context a prefix's evaluation carries: `channel` (`dc_api` or `uri`), the `origin`
    /// over the DC API, the `response_uri` and the `request_uri` by URI (§15.8.2), and
    /// `verifier_info` and `dcql_query` as read (reading 22).
    #[must_use]
    pub fn context(&self) -> Object<'static> {
        let text = |value: &str| Node::String(Cow::Owned(value.to_owned()));
        let mut members = Vec::new();
        match &self.channel {
            ClaimChannel::DcApi(origin) => {
                members.push(("channel", text("dc_api")));
                members.push(("origin", text(origin.as_str())));
            }
            ClaimChannel::Uri {
                request_uri,
                response_uri,
            } => {
                members.push(("channel", text("uri")));
                if let Some(uri) = response_uri {
                    members.push(("response_uri", text(uri.as_str())));
                }
                members.push(("request_uri", text(request_uri.as_str())));
            }
        }
        for (name, value) in [
            ("verifier_info", self.verifier_info),
            ("dcql_query", self.query),
        ] {
            if let Some(value) = value {
                members.push((name, value.clone().into_owned()));
            }
        }
        Object::distinct(
            members
                .into_iter()
                .map(|(name, value)| Member {
                    name: Cow::Borrowed(name),
                    value,
                })
                .collect(),
        )
    }
}

#[cfg(feature = "signed")]
/// The channel of a claim, with what the prefix reads of it.
#[derive(Debug, Clone)]
pub enum ClaimChannel<'c> {
    /// The DC API, from this Origin.
    DcApi(&'c Origin<'c>),
    /// A URI: the `request_uri` the Request Object came from (§15.8.2), and the request's
    /// `response_uri`, parsed (A13); `None` when the request names none, which A12 refuses.
    Uri {
        /// The `request_uri`.
        request_uri: &'c RequestUri,
        /// The `response_uri`.
        response_uri: Option<ResponseUri>,
    },
}

/// A prefix rule a claim breaks: the prefix the core called, and the plug-in's rule. The core
/// makes one from `PrefixHost::claim`'s refusal (A5) and from `Unbound::Rule` (A6).
#[derive(Debug, thiserror::Error, Explain)]
#[explain(id = "authenticate.prefix")]
#[error("{prefix}: {rule}")]
pub struct PrefixRefusal {
    prefix: PrefixName,
    #[source]
    rule: Box<dyn Explain>,
}

impl PrefixRefusal {
    /// The prefix.
    #[must_use]
    pub const fn prefix(&self) -> PrefixName {
        self.prefix
    }

    /// The plug-in's rule.
    #[must_use]
    pub fn rule(&self) -> &dyn Explain {
        &*self.rule
    }
}

#[cfg(feature = "signed")]
/// A prefix's claim over the build's host: its bounds name the modules it calls.
///
/// # Implementing
///
/// `PrefixHost::claim` reads the core-made [`ClientClaim`] and returns its rule's refusal (A5) or
/// a [`PrefixClaim`]: the evaluations the caller answers, the binding read from their decisions,
/// and by URI what vouches for the `response_uri`. The prefix binds a [`BoundKey`], which the core
/// alone makes from the decisions. The binding states the Verifier's metadata exactly when the
/// prefix declares [`MetadataSource::Framework`]; the core faults on a binding that breaks the
/// declaration. The core checks the `alg` against `Haip::verifies` before it asks the caller
/// (A7). It verifies the signature under the bound key through the `Haip` the registration
/// reached (A8), and binds the endpoint itself. So a prefix reaches no endpoint and no key the
/// request and the decisions do not give.
pub trait PrefixHost<H>: ClientPrefix {
    /// Reads a claim: the prefix's syntax and header rules, refused with the rule the claim
    /// breaks (A5), and the questions its trust framework answers.
    ///
    /// # Errors
    ///
    /// The prefix's rule the claim breaks.
    fn claim<'c>(
        &'c self,
        claim: ClientClaim<'c>,
        host: &H,
    ) -> Result<Box<dyn PrefixClaim + 'c>, Box<dyn Explain>>;
}

#[cfg(feature = "signed")]
/// A prefix the registry takes, as [`HostedFormat`](crate::plugins::HostedFormat) takes a format.
pub trait HostedPrefix<H>: PrefixHost<H> {}

#[cfg(feature = "signed")]
impl<H, P: PrefixHost<H>> HostedPrefix<H> for P {}

#[cfg(feature = "signed")]
dyn_clone::clone_trait_object!(<H> HostedPrefix<H>);

#[cfg(feature = "signed")]
/// A claim a prefix read: its evaluations, then its binding from their decisions, then, by URI,
/// what vouches for the endpoint. The core hands each method the decisions on the claim's own
/// evaluations, one per evaluation, in the order `questions` gave them. The core refuses a claim
/// with a `Deny` among its decisions (A6) before either method reads them.
pub trait PrefixClaim {
    /// The evaluations for the caller, in order. One at least is a `Decide`: a resolution grants
    /// nothing, and a claim without an access evaluation is the wallet's fault
    /// ([`PrefixFault::Undecided`]).
    fn questions(&self) -> Vec<Evaluation>;

    /// The key and what the framework states, from the decisions at `now` (A6); the
    /// framework's name for the Verifier as `context` words it. A JWS the decisions vouch for,
    /// such as a Verifier Attestation, verifies through `verifying`.
    ///
    /// # Errors
    ///
    /// The decisions bind nothing or break the prefix's rule, or `context` words no text of the
    /// binding.
    fn bind(
        &self,
        decided: Decided<'_>,
        now: Timestamp,
        skew: Skew,
        context: &Context,
        verifying: Verifying<'_>,
    ) -> Result<ClientBinding, Unbound>;

    /// What vouches for the request's `response_uri` (A12). The core asks it of a URI request
    /// alone, once `bind` holds, with the `response_uri` the request names; over the DC API the
    /// endpoint is the platform's.
    ///
    /// # Errors
    ///
    /// Nothing vouches for the `response_uri`.
    fn endpoint(
        &self,
        decided: Decided<'_>,
        response_uri: &ResponseUri,
    ) -> Result<EndpointBasis, Unbound>;
}

#[cfg(feature = "signed")]
/// A prefix plug-in that breaks the core's contract with it: a fault of the wallet, which ends
/// the authentication.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum PrefixFault {
    /// The claim asked no `Decide`. A resolution's `Permit` states that the subject resolved and
    /// grants nothing (AuthZEN Trust Registry Profile), so a claim needs an access evaluation.
    #[error("the claim asks no access evaluation")]
    #[explain(id = "authenticate.fault.undecided")]
    Undecided,
    /// The key the prefix binds lies in no access evaluation's decision context
    /// ([`Decided::stated`]).
    #[error("the bound key lies in no access evaluation's decision")]
    #[explain(id = "authenticate.fault.unstated")]
    Unstated,
    /// The claim asked no access evaluation at this place, so it holds no resource to read a key
    /// of ([`Decided::derived`]).
    #[error("evaluation {evaluation} of the claim is no access evaluation")]
    #[explain(id = "authenticate.fault.unasked")]
    Unasked {
        /// The evaluation's place in the claim's order.
        evaluation: usize,
    },
    /// The core reads no key of the resource the prefix asked about: its type has no reader, or
    /// it holds no key its reader reads ([`Decided::derived`]).
    #[error("no key of the resource of evaluation {evaluation}")]
    #[explain(id = "authenticate.fault.underived")]
    Underived {
        /// The evaluation's place in the claim's order.
        evaluation: usize,
    },
    /// The key the prefix binds lies outside the verified claims ([`Verified::key`]).
    #[error("the bound key lies outside the verified claims")]
    #[explain(id = "authenticate.fault.unattested")]
    Unattested,
    /// The prefix reads another count of decisions than its claim asked evaluations
    /// ([`Decided::replies`]).
    #[error("the prefix reads {read} decisions, and its claim asked {asked} evaluations")]
    #[explain(id = "authenticate.fault.miscounted")]
    Miscounted {
        /// The count the prefix reads.
        read: usize,
        /// The count the claim asked.
        asked: usize,
    },
    /// The prefix declares [`MetadataSource::Framework`], and its binding states no metadata.
    #[error("the prefix's trust framework supplies the Verifier's metadata, and it bound none")]
    #[explain(id = "authenticate.fault.unresolved")]
    Unresolved,
    /// The prefix declares [`MetadataSource::Request`], and its binding states metadata.
    #[error("the prefix reads the Verifier's metadata from client_metadata, and it bound other")]
    #[explain(id = "authenticate.fault.unsolicited")]
    Unsolicited,
}

#[cfg(feature = "signed")]
/// Why a claim binds nothing.
#[derive(Debug, thiserror::Error, Explain)]
pub enum Unbound {
    /// A6: a decision that binds nothing. The core refuses a `Deny` before the prefix reads the
    /// decisions.
    #[error("the trust framework does not bind the Verifier")]
    #[explain(id = "authenticate.unbound.denied")]
    Denied,
    /// A6: the decisions break the prefix's rule, its cause the plug-in's: a DID document
    /// without the `kid`'s verification method, an attestation's signature under its issuer's
    /// key.
    #[error("{0}")]
    #[explain(id = "authenticate.unbound.rule")]
    Rule(#[source] Box<dyn Explain>),
    /// A12: the decision's `endpoints` omit the `response_uri`, or the prefix's own endpoint
    /// rule refuses it (§5.9.3).
    #[error("the response_uri is none the framework allows")]
    #[explain(id = "authenticate.unbound.endpoint")]
    Endpoint,
    /// A6: the decision's name for the Verifier breaks the rule of display text
    /// ([`crate::text::DisplayText::label`]).
    #[error("the trust framework's name for the Verifier: {0}")]
    #[explain(id = "authenticate.unbound.name")]
    Name(#[source] TextError),
    /// The wallet's context words no text of the binding: a fault of the wallet, which ends the
    /// authentication.
    #[error("a text of the binding: {0}")]
    #[explain(id = "authenticate.unbound.unworded")]
    Unworded(#[from] ResolveError),
    /// The prefix breaks the core's contract with it: a fault of the wallet, which ends the
    /// authentication.
    #[error("{0}")]
    #[explain(id = "authenticate.unbound.fault")]
    Fault(#[source] PrefixFault),
}

#[cfg(feature = "signed")]
/// A decision's context in the vocabulary every prefix of this workspace reads, which the
/// caller's trust service writes: `name`, a string the consent shows; `facts`, an object of what
/// the framework states about the Verifier (`ClientBinding::facts`); `endpoints`, an array of the
/// URIs the framework allows (A12). A prefix reads its own members beside them.
#[derive(Debug, Clone)]
pub struct Vocabulary<'d> {
    name: Option<DisplayText>,
    facts: Option<&'d Object<'static>>,
    endpoints: Option<Vec<&'d str>>,
}

#[cfg(feature = "signed")]
impl<'d> Vocabulary<'d> {
    /// The vocabulary of a decision's context; none of its members for a decision without one.
    ///
    /// # Errors
    ///
    /// - [`Unbound::Denied`]: a member of another type binds nothing (A6).
    /// - [`Unbound::Name`]: `name` breaks the rule of display text ([`DisplayText::label`], A6).
    pub fn read(decision: &'d Decision) -> Result<Self, Unbound> {
        let member = |name: &str| {
            decision
                .context
                .as_ref()
                .and_then(|context| context.get(name))
        };
        let name = member("name")
            .map(|name| {
                DisplayText::label(name.as_str().ok_or(Unbound::Denied)?).map_err(Unbound::Name)
            })
            .transpose()?;
        let facts = member("facts")
            .map(|facts| facts.as_object().ok_or(Unbound::Denied))
            .transpose()?;
        let endpoints = member("endpoints")
            .map(|endpoints| {
                endpoints
                    .as_array()
                    .ok_or(Unbound::Denied)?
                    .iter()
                    .map(|uri| uri.as_str().ok_or(Unbound::Denied))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        Ok(Self {
            name,
            facts,
            endpoints,
        })
    }

    /// `name` as written.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_ref().map(DisplayText::as_str)
    }

    /// `name` as the wallet's `context` words a text the framework wrote (`ClaimText::Text`).
    /// A headless verifier check without a locale keeps the validated label verbatim.
    ///
    /// # Errors
    ///
    /// The loaded wallet catalogue cannot word this text.
    pub fn worded(&self, context: &Context) -> Result<Option<Text>, ResolveError> {
        self.name
            .as_ref()
            .map(|name| {
                if context.locale().is_none() {
                    let mut text = siros_i18n::TextWriter::new();
                    text.push_str(name.as_str());
                    return Ok(text.finish());
                }
                context.resolve(&ClaimText::Text {
                    value: name.as_str().to_owned(),
                })
            })
            .transpose()
    }

    /// `facts`.
    #[must_use]
    pub const fn facts(&self) -> Option<&'d Object<'static>> {
        self.facts
    }

    /// What `endpoints` vouch for: a `response_uri` they list exactly, apart from the request
    /// (`EndpointBasis::Framework`); `Unbound::Endpoint` for one off the list (A12); `None`
    /// without `endpoints`.
    #[must_use]
    pub fn vouches(&self, response_uri: &ResponseUri) -> Option<Result<EndpointBasis, Unbound>> {
        self.endpoints.as_ref().map(|endpoints| {
            endpoints
                .contains(&response_uri.as_str())
                .then_some(EndpointBasis::Framework)
                .ok_or(Unbound::Endpoint)
        })
    }
}

/// Where answers go, as the core bound it: the platform over the DC API; by URI the request's
/// `response_uri` and what vouches for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundEndpoint {
    /// The DC API return to the Origin.
    DcApi,
    /// The request's `response_uri`.
    ResponseUri {
        /// The endpoint.
        uri: ResponseUri,
        /// What vouches for it.
        basis: EndpointBasis,
    },
}

/// What vouches for a bound `response_uri` (RFC 6749 §4.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointBasis {
    /// The framework, apart from the request: the trust decision lists the endpoint, or the
    /// identifier the prefix authenticated names its host (§5.9.3). The error of a request that
    /// fails a later check goes there.
    Framework,
    /// The request, which names it: it stands once the request is authenticated.
    Request,
}

#[cfg(feature = "signed")]
/// What a prefix binds to the Verifier.
#[derive(Debug, Clone)]
pub struct ClientBinding {
    /// The key the signature verifies under, from the claim's decisions.
    pub key: BoundKey,
    /// How the trust framework names the Verifier, for the consent: the framework's text as the
    /// wallet's context words it.
    pub name: Option<Text>,
    /// What the trust framework states about the Verifier (its decision's context `facts`), for
    /// the plug-ins that read it.
    pub facts: Option<Object<'static>>,
    /// The host that the prefix authenticated, for the consent, such as `x509_san_dns`'s DNS
    /// name (§5.9.3).
    pub host: Option<DnsName<'static>>,
    /// The Verifier's metadata as the trust framework resolved it (§5.9.3 `openid_federation`:
    /// "The final Verifier metadata is obtained from the Trust Chain"). It is `Some` exactly
    /// under a prefix that declares [`MetadataSource::Framework`], and it replaces the request's
    /// `client_metadata`. The core faults on a binding that breaks the declaration.
    pub metadata: Option<StatedMetadata>,
    /// The Redirect URIs the trust framework lists for the Verifier. The Response URI's answer
    /// names a `redirect_uri` among them (`Redirects`; OpenID Federation for Wallet
    /// Architectures draft 06 §6.4.1). `None` lists none.
    pub redirect_uris: Option<Vec<String>>,
}

/// Whether the wallet asks the caller about the identity of an unsigned request, which no
/// signature binds: the Origin of a DC API request, or the Client Identifier of a request by URI
/// under the `redirect_uri` prefix (§5.9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginPolicy {
    /// The identity stands: the platform's Origin, or the Client Identifier that names the
    /// Response URI.
    Accept,
    /// An evaluation of the identity as the subject.
    Evaluate,
}

#[cfg(feature = "signed")]
/// A rule a profile or a deployment sets on an authenticated Request Object's claims, beside RFC
/// 7519's checks when present (A9, A10; feature `signed`): a claim it requires, a value it
/// restricts.
///
/// # Implementing
///
/// `check` reads the Request Object's payload claims as the signature covers them, after A10,
/// and returns its rule's refusal; the core refuses the request with A14 and the rule's code. The
/// rule reads claims alone and reaches no key or endpoint.
pub trait ObjectRule: DynClone + Send + Sync {
    /// The rule's refusal of the claims; `None` when they hold.
    fn check(&self, claims: &Object<'_>) -> Option<Refusal>;
}

#[cfg(feature = "signed")]
dyn_clone::clone_trait_object!(ObjectRule);

/// The wallet's authentication configuration.
#[derive(Debug, Clone, Copy)]
pub struct TrustConfig {
    /// The clock skew allowed.
    pub skew: Skew,
    /// Unsigned requests: over the DC API, and by URI under the `redirect_uri` prefix.
    pub origins: OriginPolicy,
}

/// Why the wallet does not authenticate the Verifier (the A rules).
#[derive(Debug, thiserror::Error, Explain)]
pub enum Unauthenticated {
    /// A1: the reserved `origin` prefix (§5.9.3).
    #[error("A1 the origin Client Identifier Prefix is reserved")]
    #[explain(id = "authenticate.a1")]
    Origin,
    /// A2: a prefix the wallet does not support, or none (a pre-registered client; §5.9.2). A
    /// signed request under `redirect_uri` is one in a registry that does not take the prefix;
    /// one that takes it refuses the request with A15.
    #[error("A2 the Client Identifier {client_id} names no prefix the wallet supports")]
    #[explain(id = "authenticate.a2")]
    UnknownPrefix {
        /// The `client_id`.
        client_id: String,
    },
    /// A3: a signed DC API request without `client_id` (A.2).
    #[error("A3 a signed request without client_id")]
    #[explain(id = "authenticate.a3")]
    ClientIdAbsent,
    /// A5: a prefix rule.
    #[error("A5 {0}")]
    #[explain(id = "authenticate.a5")]
    Prefix(#[source] PrefixRefusal),
    /// A7: the JWS `alg` is none the verifying module states (`Haip::verifies`; RFC 8725 §3.1).
    #[error("A7 alg {alg} is none the wallet verifies")]
    #[explain(id = "authenticate.a7")]
    Algorithm {
        /// The `alg`.
        alg: String,
    },
    /// A6: the trust framework denies the Verifier.
    #[error("A6 {client_id}: the trust framework does not bind the Verifier")]
    #[explain(id = "authenticate.a6")]
    Untrusted {
        /// The `client_id`.
        client_id: String,
    },
    /// A6: the trust framework's name for the Verifier breaks the rule of display text
    /// ([`crate::text::DisplayText::label`]).
    #[error("A6 {client_id}: the trust framework's name for the Verifier: {cause}")]
    #[explain(id = "authenticate.a6_name")]
    Name {
        /// The `client_id`.
        client_id: String,
        /// The rule the name breaks.
        #[source]
        cause: TextError,
    },
    /// A6: the decisions break the prefix's rule (`Unbound::Rule`).
    #[error("A6 {0}")]
    #[explain(id = "authenticate.a6_rule")]
    Binding(#[source] PrefixRefusal),
    /// A8: the signature does not verify under the bound key.
    #[error("A8 the signature does not verify")]
    #[explain(id = "authenticate.a8")]
    Signature,
    /// A9: the Request Object is expired or not yet valid (RFC 7519 §4.1.4, §4.1.5).
    #[error("A9 the Request Object is outside its validity: {0}")]
    #[explain(id = "authenticate.a9")]
    Validity(#[source] crate::jose::TimeError),
    /// A10: `aud` names another recipient than `https://self-issued.me/v2` (§5.8, RFC 7519
    /// §4.1.3).
    #[error("A10 aud {aud:?} names another recipient")]
    #[explain(id = "authenticate.a10")]
    Audience {
        /// The `aud`.
        aud: String,
    },
    /// A11: no signature of a multisigned request authenticates; each one's reason.
    #[error("A11 no signature authenticates the Verifier")]
    #[explain(id = "authenticate.a11")]
    NoSignature(#[explain(skip)] AllOf<Unauthenticated>),
    /// A12: by URI, no `response_uri`, or one the prefix's binding does not allow: outside the
    /// trust decision's list, or outside the prefix's own endpoint rule (§8.2, §5.9.3).
    #[error("A12 response_uri {response_uri:?} is none the framework allows")]
    #[explain(id = "authenticate.a12")]
    Endpoint {
        /// The `response_uri`, when the request names one.
        response_uri: Option<String>,
    },
    /// A13: a `response_uri` that is no absolute https URI with a host (RFC 9700 §2.6).
    #[error("A13 {0}")]
    #[explain(id = "authenticate.a13")]
    EndpointScheme(#[source] crate::uri::NotHttps),
    /// A14: a registered `ObjectRule` refuses the Request Object's claims; the code is the
    /// rule's.
    #[error("A14 {0}")]
    #[explain(id = "authenticate.a14")]
    Object(#[source] Refusal),
    /// A15: a signed request whose Client Identifier names the `redirect_uri` prefix, which the
    /// registry takes. §5.9.3: "Requests using the redirect_uri Client Identifier Prefix cannot
    /// be signed".
    #[error("A15 {client_id}: a redirect_uri request is unsigned")]
    #[explain(id = "authenticate.a15")]
    SignedRedirectUri {
        /// The `client_id`.
        client_id: String,
    },
    /// A12 under the `redirect_uri` prefix: the request names an endpoint other than the Client
    /// Identifier's original part, which §5.9.3 makes "the Verifier's Redirect URI (or Response
    /// URI when Response Mode direct_post is used)".
    #[error("A12 {endpoint:?} differs from the redirect_uri Client Identifier's URI")]
    #[explain(id = "authenticate.a12_redirect_uri")]
    RedirectEndpoint {
        /// The `response_uri` or `redirect_uri` the request names.
        endpoint: String,
    },
}

impl Unauthenticated {
    /// The rule's code (§8.5, RFC 9101 §6.2).
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Object(refusal) => refusal.code(),
            Self::Algorithm { .. }
            | Self::Signature
            | Self::Validity(_)
            | Self::Audience { .. }
            | Self::NoSignature(_) => ErrorCode::INVALID_REQUEST_OBJECT,
            Self::Origin
            | Self::UnknownPrefix { .. }
            | Self::ClientIdAbsent
            | Self::Prefix(_)
            | Self::Untrusted { .. }
            | Self::Name { .. }
            | Self::Binding(_)
            | Self::Endpoint { .. }
            | Self::EndpointScheme(_)
            | Self::SignedRedirectUri { .. }
            | Self::RedirectEndpoint { .. } => ErrorCode::INVALID_REQUEST,
        }
    }
}

/// The Verifier as authenticated.
#[derive(Debug, Clone)]
pub enum VerifierId<'r> {
    /// An unsigned DC API request: its Origin.
    Origin(&'r Origin<'r>),
    /// An unsigned request by URI under the `redirect_uri` prefix: its Client Identifier, which
    /// names the Response URI and which no signature authenticates (§5.9.3).
    RedirectUri(ClientId<'r>),
    /// A Client Identifier, and the registered prefix that authenticated it (§5.9.1).
    Client {
        /// The Client Identifier, prefix included.
        client_id: ClientId<'r>,
        /// The prefix the registry matched.
        prefix: PrefixName,
    },
}

impl<'r> VerifierId<'r> {
    /// `"origin"` for an Origin, `"redirect_uri"` for a `redirect_uri` Client Identifier, else
    /// the prefix the registry matched.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Origin(_) => "origin",
            Self::RedirectUri(_) => crate::uri::RedirectUri::NAME.as_str(),
            Self::Client { prefix, .. } => prefix.as_str(),
        }
    }

    /// The Origin, or the Client Identifier with its prefix.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Origin(origin) => origin.as_str(),
            Self::RedirectUri(client_id) | Self::Client { client_id, .. } => client_id.as_str(),
        }
    }

    /// The Client Identifier with its prefix; `None` for an Origin.
    #[must_use]
    pub const fn client_id(&self) -> Option<&ClientId<'r>> {
        match self {
            Self::Origin(_) => None,
            Self::RedirectUri(client_id) | Self::Client { client_id, .. } => Some(client_id),
        }
    }
}

/// The authenticated Verifier: who, how the framework names it, its metadata, its endpoint, and
/// where its key came from. Only [`Pending::authenticate`] makes one, inside the
/// [`Authenticated`] it returns.
#[derive(Debug, Clone)]
pub struct Verifier<'r> {
    id: VerifierId<'r>,
    #[cfg(feature = "signed")]
    key: Option<KeySource>,
    name: Option<Text>,
    facts: Option<Object<'static>>,
    host: Option<DnsName<'static>>,
    metadata: VerifierSource<'r>,
    redirects: Redirects,
    endpoint: BoundEndpoint,
}

/// Where the Verifier's metadata comes from: the request's `client_metadata`, which C6 may
/// refuse, or the trust framework (`ClientBinding::metadata`).
#[derive(Debug, Clone)]
pub(crate) enum VerifierSource<'r> {
    /// The request's `client_metadata`, or C6's refusal of it.
    Request(Result<&'r ClientMetadata<'r>, &'r MetadataError>),
    /// The framework's metadata (feature `signed`: a prefix binds it).
    #[cfg(feature = "signed")]
    Framework(ClientMetadata<'static>),
}

impl<'r> Verifier<'r> {
    /// Who.
    #[must_use]
    pub const fn id(&self) -> &VerifierId<'r> {
        &self.id
    }

    /// Where the key its Request Object verified under came from; `None` for an Origin, which
    /// signs nothing.
    #[cfg(feature = "signed")]
    #[must_use]
    pub const fn key(&self) -> Option<&KeySource> {
        self.key.as_ref()
    }

    /// The Redirect URIs its binding lists.
    #[must_use]
    pub const fn redirects(&self) -> &Redirects {
        &self.redirects
    }

    /// The framework's name for it.
    #[must_use]
    pub const fn name(&self) -> Option<&Text> {
        self.name.as_ref()
    }

    /// What the framework states about it (`ClientBinding::facts`).
    #[must_use]
    pub const fn facts(&self) -> Option<&Object<'static>> {
        self.facts.as_ref()
    }

    /// The host that its prefix authenticated (`ClientBinding::host`).
    #[must_use]
    pub const fn host(&self) -> Option<&DnsName<'static>> {
        self.host.as_ref()
    }

    /// The Verifier's metadata: the framework's when its prefix bound one (§5.9.3
    /// `openid_federation`), else the request's `client_metadata` (§5.9.3: all metadata but the
    /// key).
    ///
    /// # Errors
    ///
    /// The request's `client_metadata` breaks C6.
    pub const fn metadata(&self) -> Result<&ClientMetadata<'r>, &MetadataError> {
        match &self.metadata {
            VerifierSource::Request(metadata) => *metadata,
            #[cfg(feature = "signed")]
            VerifierSource::Framework(metadata) => Ok(metadata),
        }
    }

    /// Where [`Verifier::metadata`] comes from: the source its prefix declares (§5.9.3).
    #[must_use]
    pub const fn metadata_source(&self) -> MetadataSource {
        match &self.metadata {
            VerifierSource::Request(_) => MetadataSource::Request,
            #[cfg(feature = "signed")]
            VerifierSource::Framework(_) => MetadataSource::Framework,
        }
    }

    /// The endpoint answers go to.
    #[must_use]
    pub const fn endpoint(&self) -> &BoundEndpoint {
        &self.endpoint
    }
}
