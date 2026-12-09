//! The engine's invitation service (issue #77): the provider-delegate key,
//! the create endpoint's signing, and the consume-path verifier.
//!
//! The provider (this engine's deployment) signs its own invitations with
//! a **generated-at-startup ES256 key** — wmp-invitation.md §1.2.5
//! ("signature-bound: signed by the sender's key or a delegate authorized
//! by the sender"): the engine IS the provider's delegate here (the
//! standalone server has no upstream wallet to ask), so the key it holds
//! is the provider's signing key for invitations. The public half goes in
//! the JWKS the counterparty fetches (the discovery path); the private
//! half signs.
//!
//! The `signature` field's shape (wmp-invitation §2.3): a **detached
//! unencoded JWS** over the invitation's JCS payload (RFC 8785) — RFC
//! 7797 (`b64: false`, `crit: ["b64"]`), RFC 7515 compact serialization
//! with the empty payload segment (`<header>..<signature>`), the `kid`
//! in the `<sender-identifier>#<key-fragment>` form. The counterparty
//! resolves the `kid`'s fragment to the provider's public key through
//! the JWKS (the well-known's `invitation_jwks` and `GET /wmp/jwks`).

use std::sync::Arc;

use wmp_core::handler::HandlerError;
use wmp_core::invitation::{Invitation, InvitationError};

/// The engine's invitation key pair: ES256, generated at startup (or
/// built from a caller-held JWK through [`InvitationKey::from_private_jwk`]),
/// never persisted by the engine (a restart invalidates outstanding
/// unsigned invitations — the store's nonces live as long as the process).
pub struct InvitationKey {
    /// The private JWK (signing).
    private: jose_rs::jwk::Jwk,
    /// The public JWK (verification / the JWKS entry).
    public: jose_rs::jwk::Jwk,
    /// The key's JWKS entry: the public JWK with its `kid` and `use`.
    jwk: serde_json::Map<String, serde_json::Value>,
}

impl InvitationKey {
    /// Generates a fresh ES256 pair.
    pub fn generate() -> Result<Self, String> {
        let mut private = jose_rs::jwk::generate::generate_ec("P-256")
            .map_err(|err| format!("the invitation key generation failed: {err}"))?;
        private.alg = Some("ES256".to_owned());
        Self::from_private_jwk(private)
    }

    /// Builds the key from a caller-held private JWK — the seam for
    /// deployments that keep their own invitation key (the counterpart
    /// of [`crate::participant::PemParticipantCredential::new`]; the
    /// standalone engine generates at startup instead). The JWK MUST
    /// pin `alg` to ES256: the §2.3 JWS the engine mints is ES256, and
    /// a key of another shape cannot produce it.
    pub fn from_private_jwk(private: jose_rs::jwk::Jwk) -> Result<Self, String> {
        if private.alg.as_deref() != Some("ES256") {
            return Err("the invitation key must be an ES256 JWK (alg pinned)".to_owned());
        }
        let public_json = private
            .to_public_jwk()
            .to_json()
            .map_err(|err| format!("the invitation public JWK failed: {err}"))?;
        let public: jose_rs::jwk::Jwk = serde_json::from_str(&public_json)
            .map_err(|err| format!("the invitation public JWK parse failed: {err}"))?;
        let thumbprint = jose_rs::jwk::thumbprint::thumbprint_sha256(&public)
            .map_err(|err| format!("the invitation key thumbprint failed: {err}"))?;
        let serde_json::Value::Object(mut jwk) = serde_json::from_str(&public_json)
            .map_err(|err| format!("the invitation public JWK parse failed: {err}"))?
        else {
            return Err("the invitation public JWK is not a JSON object".to_owned());
        };
        jwk.insert("kid".to_owned(), thumbprint.into());
        jwk.insert("use".to_owned(), "sig".into());
        Ok(Self {
            private,
            public,
            jwk,
        })
    }

    /// Signs an invitation (wmp-invitation §2.3): the JCS payload as a
    /// detached unencoded JWS — RFC 7797 `b64: false` with
    /// `crit: ["b64"]`, the compact serialization's empty payload
    /// segment (`<header>..<signature>`) — the `kid` in the
    /// `<sender>#<key-fragment>` form the section names. The signature
    /// covers the payload octets `M` (RFC 7797 §5.2:
    /// `ASCII(BASE64URL(protected)) || '.' || M`) but does not carry
    /// them; the verifier rebuilds the input from the invitation it
    /// holds.
    ///
    /// # Errors
    ///
    /// [`InvitationError::Unmarshal`] when the payload cannot be
    /// canonicalized; [`InvitationError::Key`] when the `kid` or the
    /// JWS operation fails.
    pub fn sign(&self, invitation: &mut Invitation) -> Result<(), InvitationError> {
        let payload = invitation.signing_payload()?;
        let kid = self.kid(&invitation.sender)?;
        let mut header = jose_rs::header::JoseHeader::new("ES256");
        header.kid = Some(kid);
        header.crit = Some(vec!["b64".to_owned()]);
        header
            .extra
            .insert("b64".to_owned(), serde_json::Value::Bool(false));
        let opts = jose_rs::jws::SignOptions::new().with_b64(false);
        // The detached flattened sign runs the same signing input as the
        // detached compact form (the payload is signed, not carried); the
        // parts re-assemble into the compact serialization §2.3 requires.
        let jws = jose_rs::jws::json::sign_flattened_detached_with_jwk_opts(
            &self.private,
            &payload,
            &header,
            None,
            &opts,
        )
        .map_err(|err| InvitationError::Key(err.to_string()))?;
        invitation.signature = format!("{}..{}", jws.protected, jws.signature);
        Ok(())
    }

    /// Verifies an invitation's `signature` (wmp-invitation §2.3): a
    /// detached unencoded JWS over the invitation's JCS payload, its
    /// `kid` the `<sender>#<key-fragment>` form. Refuses what §2.3
    /// refuses: an attached JWS (the payload segment must be empty),
    /// a `kid` naming another sender or another key, and a signature
    /// that does not cover the payload octets.
    ///
    /// # Errors
    ///
    /// [`InvitationError::Signature`] on every refusal;
    /// [`InvitationError::Key`] when this key cannot name itself (the
    /// `kid` comparison cannot run).
    pub fn verify(&self, invitation: &Invitation) -> Result<(), InvitationError> {
        if invitation.signature.is_empty() {
            return Err(InvitationError::Signature);
        }
        // §2.3's compact serialization: three segments, the middle one
        // empty (the payload is detached, RFC 7515 §7.3).
        let segments: Vec<&str> = invitation.signature.split('.').collect();
        let &[protected, "", signature] = segments.as_slice() else {
            return Err(InvitationError::Signature);
        };
        // The kid binding: the protected header's kid must name this
        // invitation's sender and this key (the fragment). A kid for
        // another sender does not verify even when the signature itself
        // is sound — the invitation would bind the wrong identity.
        let header = jose_rs::jws::compact::decode_header(&invitation.signature)
            .map_err(|_| InvitationError::Signature)?;
        let kid = header.kid.ok_or(InvitationError::Signature)?;
        if kid != self.kid(&invitation.sender)? {
            return Err(InvitationError::Signature);
        }
        let payload = invitation.signing_payload()?;
        let jws = jose_rs::jws::json::FlattenedJws {
            payload: None,
            protected: protected.to_owned(),
            header: None,
            signature: signature.to_owned(),
        };
        jose_rs::jws::json::verify_flattened_detached_with_jwk(&self.public, &jws, &payload)
            .map(|_| ())
            .map_err(|_| InvitationError::Signature)
    }

    /// The key fragment of the §2.3 `kid`: the public JWK's RFC 7638
    /// S256 thumbprint — the value the JWKS entry carries as its
    /// `kid`, so a verifier that split the §2.3 kid at `#` finds the
    /// entry by it.
    ///
    /// # Errors
    ///
    /// [`InvitationError::Key`] when the thumbprint cannot be computed
    /// — the literal-placeholder fallback is gone; a key that cannot
    /// name itself cannot be resolved by any verifier.
    pub fn thumbprint(&self) -> Result<String, InvitationError> {
        jose_rs::jwk::thumbprint::thumbprint_sha256(&self.public)
            .map_err(|err| InvitationError::Key(err.to_string()))
    }

    /// The §2.3 `kid`: `<sender-identifier>#<key-fragment>`,
    /// resolvable to the inviter's public key (this engine's delegate
    /// key resolves through the provider's JWKS).
    ///
    /// # Errors
    ///
    /// [`InvitationError::Key`] when the fragment cannot be computed.
    pub fn kid(&self, sender: &str) -> Result<String, InvitationError> {
        Ok(format!("{sender}#{}", self.thumbprint()?))
    }

    /// The public JWK as JSON (the JWKS entry).
    ///
    /// # Errors
    ///
    /// [`InvitationError::Key`] when serialization fails — an
    /// empty-string default would publish a JWKS entry no verifier
    /// can use.
    pub fn public_jwk_json(&self) -> Result<String, InvitationError> {
        self.public
            .to_json()
            .map_err(|err| InvitationError::Key(err.to_string()))
    }

    /// The key's JWKS entry (RFC 7517 §4): the public JWK, its `kid` and
    /// `use: sig`, built once with the key.
    pub fn jwk(&self) -> &serde_json::Map<String, serde_json::Value> {
        &self.jwk
    }
}

/// The consume-path verifier: the engine's own key verifies the
/// invitation (the provider-delegate model — the standalone server has no
/// other trust root for its own provider's invitations).
pub struct EngineInvitationVerifier {
    key: Arc<InvitationKey>,
}

impl EngineInvitationVerifier {
    /// The verifier over the engine's invitation key.
    pub fn new(key: Arc<InvitationKey>) -> Self {
        Self { key }
    }
}

impl wmp_core::invitation::InvitationVerifier for EngineInvitationVerifier {
    fn verify_invitation(&self, inv: &Invitation) -> Result<(), HandlerError> {
        self.key.verify(inv).map_err(|_| {
            wmp_core::error::RpcError::new(
                wmp_core::error::ERR_NOT_AUTHORIZED,
                Some(serde_json::json!({
                    "reason": "invitation signature verification failed",
                })),
            )
            .into()
        })
    }
}
