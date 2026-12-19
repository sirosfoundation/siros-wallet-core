//! The Response Mode `direct_post.cwt` (`zkp_req`, Section 6.2) as a mode plug-in that seals its
//! own answers: `direct_post` (OpenID4VP 1.0, Section 8.2) whose body is an encrypted CWT (RFC
//! 8392), a `COSE_Encrypt` (RFC 9052, Section 5.1, tag 96) of the CBOR Authorization Response
//! (Section 6.1), sent as `application/cwt`.
//!
//! A build registers [`DirectPostCwt`] with `sealing_mode` and `error_mode`, over a host that
//! holds a [`CwtEncrypt`]. The core checks the key and `enc` the mode chooses under the module's
//! statement, and binds the key to the session: `jwkThumbprint` of B.2.6.1's
//! `OpenID4VPHandover` is the thumbprint of the key the wallet encrypted to.

use std::error::Error;

use siros_explain::Explain;
use siros_openid4vp::cbor::{Composed, Value};
use siros_openid4vp::detail;
use siros_openid4vp::host::Has;
use siros_openid4vp::json::Node;
use siros_openid4vp::media::MediaType;
use siros_openid4vp::modes::{self, ErrorForm};
use siros_openid4vp::plugins::{Detail, Fault};
use siros_openid4vp::refusal::{ErrorCode, Refusal, RequestRule};
use siros_openid4vp::request::{
    AgreeableKey, Agreements, ContentEncryption, Curve, KeyAgreement, Request,
};
use siros_openid4vp::resolve::{
    AnswerContent, AuthorizationResponse, Body, ErrorContent, ErrorResponse, ModeRoute, PostBody,
};
use siros_openid4vp::routing::{
    ChannelKind, Encrypting, ErrorModeHost, Mode, ModeHost, ModeName, VerifierKey, VerifierMetadata,
};
use siros_openid4vp::uri::FormBody;
use siros_openid4vp::wallet_metadata::{MetadataMember, ParameterName};

/// The Response Mode's name.
const NAME: ModeName = siros_syntax::checked!(ModeName, "direct_post.cwt");

/// The media type of an encrypted CWT (RFC 8392, Section 9.2).
const CWT: &str = "application/cwt";

/// `A192GCM` (RFC 7518, Section 5.3), which `direct_post.cwt` admits beside HAIP's two.
pub const A192GCM: ContentEncryption<'static> =
    siros_syntax::checked!(ContentEncryption<'static>, "A192GCM");

/// The content encryptions `direct_post.cwt` admits (Section 6.2: "COSE values: A128GCM 1,
/// A192GCM 2, A256GCM 3"), A128GCM first: "default A128GCM".
pub const ENCRYPTIONS: [ContentEncryption<'static>; 3] = [
    ContentEncryption::A128GCM,
    A192GCM,
    ContentEncryption::A256GCM,
];

/// What `direct_post.cwt` seals to: "The key's `alg` is `ECDH-ES`" on P-256 (Section 6.2), which
/// the mode uses "as COSE ECDH-ES + HKDF-256", under [`ENCRYPTIONS`].
pub const STATEMENT: Agreements =
    Agreements::new(&[Curve::P_256], &[KeyAgreement::ECDH_ES], &ENCRYPTIONS);

/// The host's sealing of `direct_post.cwt`'s body (Section 6.2).
pub trait CwtEncrypt {
    /// The content encryptions it implements, each one of [`ENCRYPTIONS`].
    fn encryptions(&self) -> &'static [ContentEncryption<'static>];

    /// `plaintext` in a tagged `COSE_Encrypt` (RFC 9052, Section 5.1) to `key` by ECDH-ES +
    /// HKDF-256 direct key agreement (RFC 9053, Section 6.3, algorithm -25): a fresh ephemeral
    /// P-256 key in the recipient's unprotected header (label -1), the key's `kid` as UTF-8 bytes
    /// under label 4, the `COSE_KDF_Context` with nil PartyU and PartyV identities (RFC 9053,
    /// Section 5.2), `enc` in the protected header, a fresh IV, and an empty external AAD.
    ///
    /// # Errors
    ///
    /// The module broke its contract.
    fn encrypt(
        &self,
        key: &AgreeableKey<'_>,
        enc: ContentEncryption<'_>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Fault>;
}

/// `direct_post.cwt`: its answers and its errors sealed to the Verifier's key, each an
/// `application/cwt` body POSTed to the authenticated `response_uri`. An error goes as plain
/// `direct_post` form parameters on a route that holds no key (Section 6.2: "A Wallet that cannot
/// encrypt MAY send the error as plain `direct_post` form parameters").
#[derive(Debug, Clone, Copy, Default)]
pub struct DirectPostCwt;

/// A request `direct_post.cwt` cannot answer: Section 6.2's key rule under the statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Explain)]
pub enum CwtRule {
    /// No P-256 key of `client_metadata.jwks` of HAIP §5's shape whose `alg` is `ECDH-ES`.
    #[error("direct_post.cwt: client_metadata offers no ECDH-ES key on P-256")]
    #[explain(id = "cwt.key")]
    Key,
    /// No content encryption of [`ENCRYPTIONS`] that `encrypted_response_enc_values_supported`
    /// lists.
    #[error("direct_post.cwt: client_metadata lists no content encryption the wallet supports")]
    #[explain(id = "cwt.enc")]
    Enc,
}

impl RequestRule for CwtRule {
    fn code(&self) -> ErrorCode {
        ErrorCode::INVALID_REQUEST
    }
}

/// The mode could not write a body the core handed it.
#[derive(Debug, thiserror::Error, Explain)]
#[error("{detail}")]
#[explain(id = "cwt.fault")]
struct CwtFault {
    #[explain(skip)]
    detail: Detail,
    #[source]
    cause: Option<Box<dyn Error + Send + Sync>>,
}

/// The mode's fault, its log line written by `detail`.
fn fault(detail: Detail) -> Fault {
    Fault::new(CwtFault {
        detail,
        cause: None,
    })
}

/// The mode's fault caused by an error, its log line written by `detail`.
fn caused(detail: Detail, cause: impl Error + Send + Sync + 'static) -> Fault {
    Fault::new(CwtFault {
        detail,
        cause: Some(Box::new(cause)),
    })
}

/// Section 6.2's key under `sealer`: "The Wallet picks the Verifier's key as OpenID4VP 1.0,
/// Section 8.3 says", the first key of HAIP §5's shape (`modes::p256_shaped`) whose curve and
/// `alg` the statement states; then the first content encryption in the statement's order that
/// the Verifier lists, A128GCM when it lists none (`VerifierMetadata::lists`).
///
/// # Errors
///
/// [`CwtRule`]: no such key, or no such `enc`.
pub fn key_rule<'k>(
    metadata: &'k VerifierMetadata<'k>,
    sealer: &Agreements,
) -> Result<(VerifierKey<'k>, ContentEncryption<'static>), CwtRule> {
    let key = metadata
        .keys()
        .iter()
        .find(|candidate| {
            let key = candidate.key();
            modes::p256_shaped(key)
                && key.alg().is_some_and(|alg| {
                    STATEMENT.agrees(key.curve(), alg) && sealer.agrees(key.curve(), alg)
                })
        })
        .ok_or(CwtRule::Key)?;
    let enc = sealer
        .encryptions()
        .iter()
        .copied()
        .filter(|enc| STATEMENT.encrypts(*enc))
        .find(|enc| metadata.lists(*enc))
        .ok_or(CwtRule::Enc)?;
    Ok((key, enc))
}

/// A CBOR text string.
fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

/// Section 6.1's CBOR Authorization Response: `vp_token` and `state`. A `ZkpPresentation` is the
/// map itself, "A presentation of another format is the string it would be in JSON. A
/// presentation that is a JSON object becomes the text of that object." The CDDL holds no other
/// member, so a registered response parameter's member is a fault.
fn answer_plaintext(response: &AuthorizationResponse<'_>) -> Result<Vec<u8>, Fault> {
    if let Some(member) = response.members().first() {
        return Err(fault(detail!(
            "direct_post.cwt's Authorization Response holds vp_token and state alone, and the \
             build wrote {name}",
            name = member.name().as_str().to_owned()
        )));
    }
    let mut queries = Vec::new();
    for (query, presentations) in response.vp_token().queries() {
        let items = presentations
            .iter()
            .map(|presentation| match presentation.item() {
                Some(item) => Ok(Composed::Item(item)),
                None => {
                    let json = presentation.json();
                    match Node::parse(&json) {
                        Ok(Node::String(string)) => Ok(Composed::Value(text(&string))),
                        Ok(_) => Ok(Composed::Value(text(&json))),
                        Err(e) => Err(caused(detail!("a presentation's JSON text"), e)),
                    }
                }
            })
            .collect::<Result<Vec<_>, Fault>>()?;
        queries.push((text(query), Composed::Array(items)));
    }
    let mut members = vec![(text("vp_token"), Composed::Map(queries))];
    if let Some(state) = response.state() {
        members.push((text("state"), Composed::Value(text(state.as_str()))));
    }
    Composed::Map(members)
        .encode()
        .map_err(|e| caused(detail!("direct_post.cwt's Authorization Response"), e))
}

/// Section 6.1's CBOR error map: `error`, `error_description` when there is one, and `state`.
fn error_plaintext(error: &ErrorResponse<'_>) -> Result<Vec<u8>, Fault> {
    let mut members = vec![(text("error"), Composed::Value(text(error.code().as_str())))];
    if let Some(description) = error.description() {
        members.push((
            text("error_description"),
            Composed::Value(text(description.as_str())),
        ));
    }
    if let Some(echo) = error.echo() {
        members.push((text("state"), Composed::Value(text(echo.as_str()))));
    }
    Composed::Map(members)
        .encode()
        .map_err(|e| caused(detail!("direct_post.cwt's error response"), e))
}

/// The sealed plaintext as the `application/cwt` body.
fn sealed<H: Has<dyn CwtEncrypt>>(
    route: &ModeRoute<'_>,
    plaintext: &[u8],
    host: &H,
) -> Result<PostBody, Fault> {
    let key = route
        .encryption()
        .ok_or_else(|| fault(detail!("direct_post.cwt's route binds no key")))?;
    let sealed = host.module().encrypt(key.key(), key.enc(), plaintext)?;
    let media = MediaType::parse(CWT).map_err(|e| caused(detail!("{CWT}"), e))?;
    PostBody::of(media, sealed).map_err(|e| caused(detail!("an application/cwt body"), e))
}

impl Mode for DirectPostCwt {
    fn name(&self) -> ModeName {
        NAME
    }

    fn channel(&self) -> ChannelKind {
        ChannelKind::Uri
    }

    /// Section 6.2's key rule under the mode's statement; phase 2 narrows it to the module's.
    fn rules(&self, _: &Request<'_>, metadata: &VerifierMetadata<'_>) -> Vec<Refusal> {
        match key_rule(metadata, &STATEMENT) {
            Ok(_) => Vec::new(),
            Err(rule) => vec![Refusal::new(rule)],
        }
    }

    /// None: Section 6.2 names no `wallet_metadata` member.
    fn metadata_names(&self) -> &'static [ParameterName] {
        &[]
    }
}

impl<H: Has<dyn CwtEncrypt>> ModeHost<H> for DirectPostCwt {
    fn encryption<'k>(
        &self,
        metadata: &'k VerifierMetadata<'k>,
        sealer: &Agreements,
        _host: &H,
    ) -> Result<Encrypting<'k>, Refusal> {
        key_rule(metadata, sealer)
            .map(|(key, enc)| Encrypting::Own { key, enc })
            .map_err(Refusal::new)
    }

    /// None: Section 6.2 names no `wallet_metadata` member.
    fn wallet_metadata(
        &self,
        _sealer: &Agreements,
        _host: &H,
    ) -> Result<Vec<MetadataMember>, Fault> {
        Ok(Vec::new())
    }

    /// The statement under the module's content encryptions.
    fn sealer(&self, host: &H) -> Agreements {
        Agreements::new(
            STATEMENT.curves(),
            STATEMENT.agreements(),
            host.module().encryptions(),
        )
    }

    /// The `COSE_Encrypt` of Section 6.1's CBOR Authorization Response to the route's key.
    fn answer(
        &self,
        route: &ModeRoute<'_>,
        content: &AnswerContent<'_>,
        host: &H,
    ) -> Result<Body, Fault> {
        let AnswerContent::Clear(response) = content else {
            return Err(fault(detail!("direct_post.cwt seals its own answers")));
        };
        sealed(route, &answer_plaintext(response)?, host).map(Body::Post)
    }
}

/// "The layer-2 error map, encrypted the same way", or the plain `direct_post` form on a route
/// that holds no key.
impl<H: Has<dyn CwtEncrypt>> ErrorModeHost<H> for DirectPostCwt {
    fn error(
        &self,
        route: &ModeRoute<'_>,
        content: &ErrorContent<'_>,
        host: &H,
    ) -> Result<PostBody, Fault> {
        let ErrorContent::Clear(error) = content else {
            return Err(fault(detail!("direct_post.cwt seals its own errors")));
        };
        match route.encryption() {
            Some(_) => sealed(route, &error_plaintext(error)?, host),
            None => FormBody::of(&ErrorForm::of(error))
                .map(PostBody::form)
                .map_err(|e| caused(detail!("direct_post.cwt's plain error form"), e)),
        }
    }
}
