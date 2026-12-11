//! An authenticated request that meets the nym_auth policy (N2; nym_auth catalogue, "Binding",
//! "Response confidentiality" and "Verifier identity").

use siros_mdoc::{Handover, HandoverUri, SessionTranscript, Thumbprint};
use siros_openid4vp::arrival::ReceivedForm;
use siros_openid4vp::authenticate::{Authenticated, BoundEndpoint};
use siros_openid4vp::ids::Nonce;
use siros_openid4vp::modes::{DcApiJwt, DirectPostJwt, KeyChoice};
use siros_openid4vp::plugins::{Build, Registry};
use siros_openid4vp::routing::Mode;

use crate::policy::{admitted, PolicyRequest, PolicyRule, RequestRefusal};
use crate::presenter::Session;
use crate::verifier_id::VerifierIdForm;

/// A request the core authenticated that meets the nym_auth policy, with the session it binds.
#[derive(Clone)]
pub struct NymAuthRequest<'r> {
    request: &'r Authenticated<'r>,
    session: Session,
}

impl<'r> NymAuthRequest<'r> {
    /// The nym_auth request of `request`, its `verifier_id` in the form `verifier_id`.
    ///
    /// The request meets the policy ([`admitted`]) over `registry`, the registry the core read it
    /// with: signed, and answered in an encrypted Response Mode
    /// ([`crate::policy::encrypted_mode`]). The core authenticated it: its Verifier is
    /// trusted, and over the Digital Credentials API the calling origin is one it expects. The
    /// session's SessionTranscript binds the thumbprint of the key the core encrypts the
    /// response to: [`KeyChoice::of`] over the metadata the core bound (`Verifier::metadata`;
    /// OpenID4VP 1.0, Section 8.3). Under an `openid_federation` Verifier that metadata is the
    /// trust framework's, and the request's `client_metadata` is ignored (Section 5.9.3).
    ///
    /// The `verifier_id` derives from the request and the facts the trust service states
    /// ([`crate::verifier_id::Stated`]). It is the Client Identifier in the `x509_san_dns` form.
    /// In the `semantic` form it is `"semantic_id:"` and the end Relying Party's semantics
    /// identifier.
    ///
    /// # Errors
    ///
    /// [`RequestRefusal`]: the first rule `request` breaks.
    pub fn new<H: Build>(
        request: &'r Authenticated<'r>,
        verifier_id: VerifierIdForm,
        registry: &Registry<H>,
    ) -> Result<Self, RequestRefusal> {
        let verifier_id = admitted(request, verifier_id, registry)?;
        let transcript = transcript(request)?;
        Ok(Self {
            request,
            session: Session {
                transcript,
                verifier_id,
            },
        })
    }

    /// The request.
    pub fn request(&self) -> &'r Authenticated<'r> {
        self.request
    }

    /// The session: the request's SessionTranscript and the Verifier's `verifier_id`.
    pub fn session(&self) -> &Session {
        &self.session
    }
}

/// The SessionTranscript of `request`'s `Handover` (OpenID4VP 1.0, B.2.6), for the
/// response-encryption key the key rule chooses from the `jwks` of the metadata the core bound.
fn transcript(request: &Authenticated<'_>) -> Result<SessionTranscript, RequestRefusal> {
    let policy = RequestRefusal::Policy;
    let parameters = request.envelope().parameters();
    let metadata = request
        .verifier()
        .metadata()
        .map_err(|_| policy(PolicyRule::EncryptionKeyMissing))?;
    let mode = match request.envelope().received().form() {
        ReceivedForm::DcApi { .. } => DcApiJwt.name(),
        ReceivedForm::Uri { .. } | ReceivedForm::UnsignedUri { .. } => DirectPostJwt.name(),
    };
    let chosen =
        KeyChoice::of(mode, metadata).map_err(|_| policy(PolicyRule::EncryptionKeyMissing))?;
    let agreeable = metadata.agreeable_keys();
    let encryption_key = agreeable
        .get(chosen.place().position())
        .ok_or(policy(PolicyRule::EncryptionKeyMissing))?;
    let encryption_key =
        Thumbprint::of(encryption_key).map_err(|_| policy(PolicyRule::EncryptionKeyMissing))?;
    let nonce = parameters
        .text("nonce")
        .flatten()
        .ok_or(policy(PolicyRule::NonceMissing))?;
    let nonce = Nonce::parse(nonce).map_err(|_| policy(PolicyRule::NonceMalformed))?;
    let thumbprint = Some(encryption_key);
    let handover = match (
        request.envelope().received().form(),
        request.verifier().endpoint(),
    ) {
        (ReceivedForm::DcApi { origin, .. }, _) => Handover::DcApi {
            origin,
            nonce: &nonce,
            thumbprint,
        },
        (
            ReceivedForm::Uri { .. } | ReceivedForm::UnsignedUri { .. },
            BoundEndpoint::ResponseUri { uri, .. },
        ) => Handover::Redirect {
            client_id: request.client().ok_or(policy(PolicyRule::Unsigned))?,
            nonce: &nonce,
            thumbprint,
            response_uri: HandoverUri::from(uri),
        },
        (ReceivedForm::Uri { .. } | ReceivedForm::UnsignedUri { .. }, BoundEndpoint::DcApi) => {
            return Err(policy(PolicyRule::ResponseUriMissing));
        }
    };
    SessionTranscript::of(&handover).map_err(|_| RequestRefusal::Transcript)
}
