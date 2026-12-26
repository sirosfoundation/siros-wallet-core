//! The rules of the signed-request and encrypted-response policy of nym_auth (nym_auth
//! catalogue, "Binding" and "Response confidentiality"), over a verified request and over the
//! request the credential picker reads.

use siros_openid4vp::arrival::{DcApiRequest, ReceivedForm};
use siros_openid4vp::authenticate::{Authenticated, Verifier, VerifierId as AuthenticatedId};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::host::AnsweredContext;
use siros_openid4vp::ids::ClientId;
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::plugins::{Build, Registry};
use siros_openid4vp::routing::{Carries, ChannelKind, ModeName};

use crate::verifier_id::{Stated, VerifierId, VerifierIdForm, VerifierIdRule};

/// The Client Identifier Prefix of an unsigned redirect request (OpenID4VP 1.0, Section 5.9.3).
const REDIRECT_URI: &str = "redirect_uri";

/// The Response Modes nym_auth admits, each on its channel ([`encrypted_mode`]).
const RESPONSE_MODES: [(ChannelKind, &str); 3] = [
    (ChannelKind::Uri, "direct_post.cwt"),
    (ChannelKind::Uri, "direct_post.jwt"),
    (ChannelKind::DcApi, "dc_api.jwt"),
];

/// Whether the answers of a Response Mode on a channel go sealed (OpenID4VP 1.0, Section 8.3).
pub trait Seals {
    /// Whether the answers of the mode `name` on `channel` go sealed.
    fn seals(&self, channel: ChannelKind, name: &str) -> bool;
}

/// The registry seals the answers of each `jwe_mode` registration ([`Registry::seals`]).
impl<H: Build> Seals for Registry<H> {
    fn seals(&self, channel: ChannelKind, name: &str) -> bool {
        Registry::seals(self, channel, name)
    }
}

/// Whether the Response Mode `name` of a request on `channel` meets nym_auth's rule. The
/// rulebook names the mode on the channel (nym_auth catalogue, "Response confidentiality"):
/// `direct_post.cwt` (`zkp_req`, Section 6.2) or `direct_post.jwt` over redirects, `dc_api.jwt`
/// over the Digital Credentials API. `seals` states that its answers go sealed (OpenID4VP 1.0,
/// Section 8.3). The core seals `direct_post.jwt` and `dc_api.jwt`, and siros-zkp-req's
/// `DirectPostCwt` seals `direct_post.cwt` itself once a build registers it with `sealing_mode`
/// (design doc, decision 14).
#[must_use]
pub fn encrypted_mode<S: Seals + ?Sized>(seals: &S, channel: ChannelKind, name: &str) -> bool {
    RESPONSE_MODES.contains(&(channel, name)) && seals.seals(channel, name)
}

/// The `format` of a registration certificate in `verifier_info` (ETSI TS 119 472-2 V1.2.1,
/// OIDFVP-HAIP-COMMON-REQ-RO-15).
const REGISTRATION_CERT_FORMAT: &str = "registration_cert";

/// A rule of the policy that a request breaks. Each makes the request invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", self.code())]
pub enum PolicyRule {
    /// The request is not signed.
    Unsigned,
    /// A Digital Credentials API request arrived as `openid4vp-v1-multisigned`: the catalogue
    /// requires `openid4vp-v1-signed`.
    Multisigned,
    /// The Request Object is not a JSON object.
    NotObject,
    /// `client_id` is missing or no string.
    ClientIdMissing,
    /// `client_id` is no Client Identifier (OpenID4VP 1.0, Section 5.9.1).
    ClientId(#[source] ClientIdFault),
    /// `nonce` is missing or no string.
    NonceMissing,
    /// `nonce` is empty or holds a character outside the ASCII URL-safe ones (OpenID4VP 1.0,
    /// Section 5.2).
    NonceMalformed,
    /// The Response Mode breaks [`encrypted_mode`].
    ResponseMode,
    /// A redirect request has no `response_uri`.
    ResponseUriMissing,
    /// Over the Digital Credentials API, the calling origin is not in `expected_origins`.
    OriginNotExpected,
    /// `client_metadata` carries no response-encryption key in `jwks`.
    EncryptionKeyMissing,
    /// `verifier_info` breaks OpenID4VP 1.0, Section 5.1: it is a non-empty array of objects,
    /// each with a string `format` and a `data` that is an object or a string.
    VerifierInfo,
}

impl PolicyRule {
    /// A stable identifier.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Unsigned => "unsigned",
            Self::Multisigned => "multisigned",
            Self::NotObject => "request_object_not_object",
            Self::ClientIdMissing => "client_id_missing",
            Self::ClientId(error) => error.code(),
            Self::NonceMissing => "nonce_missing",
            Self::NonceMalformed => "nonce_malformed",
            Self::ResponseMode => "response_mode",
            Self::ResponseUriMissing => "response_uri_missing",
            Self::OriginNotExpected => "origin_not_expected",
            Self::EncryptionKeyMissing => "encryption_key_missing",
            Self::VerifierInfo => "verifier_info_malformed",
        }
    }
}

/// Why `client_id` is no Client Identifier the policy reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ClientIdFault {
    /// The text breaks RFC 6749, Appendix A.1's `*VSCHAR`.
    #[error("not a string of RFC 6749's VSCHAR")]
    Syntax,
    /// The text names no Client Identifier Prefix: no `:` follows a prefix.
    #[error("no Client Identifier Prefix")]
    Unprefixed,
}

impl ClientIdFault {
    /// A stable identifier.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Syntax => "client_id_invalid",
            Self::Unprefixed => "client_id_unprefixed",
        }
    }
}

/// Why a verified request is no nym_auth request: a rule of the policy, or of the Verifier
/// identity. Each makes a nym_auth query invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.code())]
pub enum RequestRefusal {
    /// A rule of the signed-request and encrypted-response policy.
    Policy(#[source] PolicyRule),
    /// A rule of the `verifier_id` of the trust framework's form.
    VerifierId(#[source] VerifierIdRule),
    /// The request's `Handover` does not encode as CBOR.
    Transcript,
}

impl RequestRefusal {
    /// The rule's stable identifier.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Policy(rule) => rule.code(),
            Self::VerifierId(rule) => rule.code(),
            Self::Transcript => "session_transcript_unencodable",
        }
    }
}

/// What the policy reads of a request: the request the core authenticated, or the envelope the
/// credential picker reads.
pub trait PolicyRequest {
    /// The Client Identifier of a signed request; `None` for an unsigned DC API request, whose
    /// `client_id` the wallet ignores (OpenID4VP 1.0, A.2).
    fn client(&self) -> Option<&ClientId<'_>>;

    /// The `data` form of a DC API request; `None` by URI.
    fn dc_api_request(&self) -> Option<DcApiProtocol>;

    /// The name of the Response Mode the core routed the request to and answers in; `None` when
    /// the core refuses the request's mode (C5).
    fn response_mode(&self) -> Option<ModeName>;

    /// `verifier_info` as read.
    fn verifier_info(&self) -> Option<&Node<'_>>;

    /// What the trust decision states about the Verifier (`Verifier::facts`); `None` before
    /// the core authenticates the request, or when the decision states nothing.
    fn facts(&self) -> Option<&Object<'static>>;
}

/// The DC API protocol a request arrived under (OpenID4VP 1.0, A.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DcApiProtocol {
    /// `openid4vp-v1-unsigned`.
    Unsigned,
    /// `openid4vp-v1-signed`.
    Signed,
    /// `openid4vp-v1-multisigned`.
    Multisigned,
}

/// The Client Identifier of `request` when it meets the policy: signed under a prefix other
/// than `redirect_uri`, over the Digital Credentials API as `openid4vp-v1-signed`, and answered
/// in the Response Mode the core routes, which meets [`encrypted_mode`] over `seals`. Its
/// `verifier_info` meets OpenID4VP 1.0, Section 5.1. The core authenticated a request before
/// the wallet reads it: its Verifier is trusted.
///
/// # Errors
///
/// [`RequestRefusal`]: the first rule `request` breaks.
pub fn signed_and_encrypted<'r, R: PolicyRequest, S: Seals + ?Sized>(
    request: &'r R,
    seals: &S,
) -> Result<&'r ClientId<'r>, RequestRefusal> {
    checked(request, seals).map(|(client, _)| client)
}

/// The Client Identifier of [`signed_and_encrypted`], and whether `verifier_info` carries a
/// registration certificate.
fn checked<'r, R: PolicyRequest, S: Seals + ?Sized>(
    request: &'r R,
    seals: &S,
) -> Result<(&'r ClientId<'r>, bool), RequestRefusal> {
    let policy = RequestRefusal::Policy;
    let client = signed_client(request.client())?;
    if request.dc_api_request() == Some(DcApiProtocol::Multisigned) {
        return Err(policy(PolicyRule::Multisigned));
    }
    let channel = match request.dc_api_request() {
        None => ChannelKind::Uri,
        Some(_) => ChannelKind::DcApi,
    };
    if !request
        .response_mode()
        .is_some_and(|mode| encrypted_mode(seals, channel, mode.as_str()))
    {
        return Err(policy(PolicyRule::ResponseMode));
    }
    let carried = carries_registration(request.verifier_info()).map_err(policy)?;
    Ok((client, carried))
}

/// The Client Identifier of a signed request. `None` stands for an unsigned DC API request, and
/// a `redirect_uri:` Client Identifier names an unsigned request.
///
/// # Errors
///
/// [`PolicyRule::Unsigned`]: the request is unsigned.
fn signed_client<'a, 'c>(
    client: Option<&'a ClientId<'c>>,
) -> Result<&'a ClientId<'c>, RequestRefusal> {
    client
        .filter(|client| client.prefixed().map(|(prefix, _)| prefix) != Some(REDIRECT_URI))
        .ok_or(RequestRefusal::Policy(PolicyRule::Unsigned))
}

/// Whether `verifier_info` carries a registration certificate.
///
/// # Errors
///
/// [`PolicyRule::VerifierInfo`]: `verifier_info` breaks OpenID4VP 1.0, Section 5.1.
fn carries_registration(verifier_info: Option<&Node<'_>>) -> Result<bool, PolicyRule> {
    let Some(node) = verifier_info else {
        return Ok(false);
    };
    let attestations = node
        .as_array()
        .filter(|attestations| !attestations.is_empty())
        .ok_or(PolicyRule::VerifierInfo)?;
    let mut carried = false;
    for attestation in attestations {
        let format = attestation
            .get("format")
            .and_then(Node::as_str)
            .ok_or(PolicyRule::VerifierInfo)?;
        if !matches!(
            attestation.get("data"),
            Some(Node::Object(_) | Node::String(_))
        ) {
            return Err(PolicyRule::VerifierInfo);
        }
        carried |= format == REGISTRATION_CERT_FORMAT;
    }
    Ok(carried)
}

/// The `verifier_id` in the form `form` of a `request` that meets the policy
/// ([`signed_and_encrypted`]) and the `verifier_id` rules (nym_auth catalogue, "Verifier
/// identity"). The rules read the trust decision's facts ([`Stated`]):
///
/// - A registration certificate in `verifier_info` needs the trust service's verdict.
/// - The `x509_san_dns` form is the Client Identifier, under its prefix, without an
///   intermediary.
/// - The `semantic` form takes the verdict's semantics identifier, else the access
///   certificate's.
///
/// # Errors
///
/// [`RequestRefusal`]: the first rule `request` breaks.
pub fn admitted<R: PolicyRequest, S: Seals + ?Sized>(
    request: &R,
    form: VerifierIdForm,
    seals: &S,
) -> Result<VerifierId, RequestRefusal> {
    let (client, carried) = checked(request, seals)?;
    named(client, form, carried, request.facts())
}

/// The `verifier_id` in the form `form` of the Verifier whose Client Identifier is `client`, by
/// the rules of [`admitted`]. `verifier_info` is the request's, and `facts` are what the trust
/// decision states about the Verifier.
///
/// # Errors
///
/// [`RequestRefusal`]: a `redirect_uri:` Client Identifier names an unsigned request,
/// `verifier_info` breaks OpenID4VP 1.0, Section 5.1, or the Verifier breaks a `verifier_id`
/// rule.
pub fn stated_verifier_id(
    client: &ClientId<'_>,
    form: VerifierIdForm,
    verifier_info: Option<&Node<'_>>,
    facts: Option<&Object<'static>>,
) -> Result<VerifierId, RequestRefusal> {
    let client = signed_client(Some(client))?;
    let carried = carries_registration(verifier_info).map_err(RequestRefusal::Policy)?;
    named(client, form, carried, facts)
}

/// The `verifier_id` rules of [`admitted`], for a request that carries a registration
/// certificate when `carried`.
fn named(
    client: &ClientId<'_>,
    form: VerifierIdForm,
    carried: bool,
    facts: Option<&Object<'static>>,
) -> Result<VerifierId, RequestRefusal> {
    let stated = Stated::of(facts, carried).map_err(RequestRefusal::VerifierId)?;
    match form {
        VerifierIdForm::X509SanDns => VerifierId::x509_san_dns(client, stated.intermediary()),
        VerifierIdForm::Semantic => stated
            .semantic_identifier()
            .map(|identifier| VerifierId::semantic(&identifier)),
    }
    .map_err(RequestRefusal::VerifierId)
}

/// The DC API protocol of an envelope's request; `None` by URI.
fn protocol(envelope: &Envelope<'_>) -> Option<DcApiProtocol> {
    match envelope.received().form() {
        ReceivedForm::DcApi { request, .. } => Some(match request {
            DcApiRequest::Unsigned(_) => DcApiProtocol::Unsigned,
            DcApiRequest::Signed(_) => DcApiProtocol::Signed,
            DcApiRequest::Multisigned(_) => DcApiProtocol::Multisigned,
        }),
        ReceivedForm::Uri { .. } | ReceivedForm::UnsignedUri { .. } => None,
    }
}

/// The name of the mode the envelope's routing answers in.
fn answered(envelope: &Envelope<'_>) -> Option<ModeName> {
    envelope
        .routing()
        .mode()
        .filter(|mode| mode.carries() == Carries::Answers)
        .map(|mode| mode.name())
}

/// The request as the credential picker reads it, before the wallet authenticates it.
impl PolicyRequest for Envelope<'_> {
    fn client(&self) -> Option<&ClientId<'_>> {
        self.client_id()
    }

    fn dc_api_request(&self) -> Option<DcApiProtocol> {
        protocol(self)
    }

    fn response_mode(&self) -> Option<ModeName> {
        answered(self)
    }

    fn verifier_info(&self) -> Option<&Node<'_>> {
        Envelope::verifier_info(self)
    }

    fn facts(&self) -> Option<&Object<'static>> {
        None
    }
}

/// The Client Identifier the core authenticated the Verifier by; `None` for an Origin, and for a
/// `redirect_uri` Client Identifier, which no signature authenticates (§5.9.3).
fn authenticated_client<'v>(verifier: &'v Verifier<'_>) -> Option<&'v ClientId<'v>> {
    match verifier.id() {
        AuthenticatedId::Client { client_id, .. } => Some(client_id),
        AuthenticatedId::Origin(_) | AuthenticatedId::RedirectUri(_) => None,
    }
}

/// The request the core authenticated: its Verifier's Client Identifier, its channel, its
/// Response Mode, its `verifier_info` and the trust decision's facts.
impl PolicyRequest for Authenticated<'_> {
    fn client(&self) -> Option<&ClientId<'_>> {
        authenticated_client(self.verifier())
    }

    fn dc_api_request(&self) -> Option<DcApiProtocol> {
        protocol(self.envelope())
    }

    fn response_mode(&self) -> Option<ModeName> {
        answered(self.envelope())
    }

    fn verifier_info(&self) -> Option<&Node<'_>> {
        self.envelope().verifier_info()
    }

    fn facts(&self) -> Option<&Object<'static>> {
        self.verifier().facts()
    }
}

/// A request in phase 2 of the core's flows: the envelope the core read and the Verifier it
/// authenticated, both of one query's `AnsweredContext`.
#[derive(Debug, Clone, Copy)]
pub struct Verified<'a> {
    envelope: &'a Envelope<'a>,
    verifier: &'a Verifier<'a>,
}

impl<'a> Verified<'a> {
    /// The request a format's phase 2 reads `context` in.
    #[must_use]
    pub fn of(context: &AnsweredContext<'a>) -> Self {
        Self {
            envelope: context.context().request().envelope(),
            verifier: context.verifier(),
        }
    }
}

/// The Verifier's Client Identifier, the request's channel, Response Mode and `verifier_info`, and
/// the trust decision's facts, as for [`Authenticated`].
impl PolicyRequest for Verified<'_> {
    fn client(&self) -> Option<&ClientId<'_>> {
        authenticated_client(self.verifier)
    }

    fn dc_api_request(&self) -> Option<DcApiProtocol> {
        protocol(self.envelope)
    }

    fn response_mode(&self) -> Option<ModeName> {
        answered(self.envelope)
    }

    fn verifier_info(&self) -> Option<&Node<'_>> {
        self.envelope.verifier_info()
    }

    fn facts(&self) -> Option<&Object<'static>> {
        self.verifier.facts()
    }
}
