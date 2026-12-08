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
//! The `signature` field is the detached JWS of wmp-invitation §2.3: the
//! compact serialization `protected..signature` (RFC 7515 Appendix F) with
//! `b64: false` and `crit: ["b64"]` (RFC 7797). The payload is
//! [`Invitation::signing_payload`], the RFC 8785 form of every field except
//! `signature`.
//!
//! The header `kid` is the key's RFC 7638 thumbprint, the `kid` of its
//! entry in `/wmp/jwks`. A verifier resolves it by an exact match there
//! (wmp-invitation §2.3: the `kid` MUST be resolvable). §2.3's form
//! `<sender-identifier>#<key-fragment>` needs one sender per key. The
//! engine signs for every principal with one key, and the sender is no
//! §2.1 identifier yet, so the `kid` carries no sender.

use std::sync::Arc;

use wmp_core::handler::HandlerError;
use wmp_core::invitation::{Invitation, InvitationError};

/// The sender schemes whose invitation header must carry `x5c`
/// (wmp-invitation §2.3). The engine's generated key has no certificate.
const X5C_SCHEMES: [&str; 2] = ["x509:san:dns:", "x509:san:uri:"];

/// Why an invitation's signature does not verify.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum SignatureRefusal {
    /// The signature is no detached compact JWS `protected..signature`.
    #[error("the signature is no detached compact JWS")]
    Form,
    /// The protected header does not decode as a JSON object.
    #[error("the protected header does not decode: {0}")]
    Header(String),
    /// The protected header lacks `b64: false` or `crit: ["b64"]`.
    #[error("the protected header lacks b64: false and crit: [\"b64\"] (wmp-invitation §2.3)")]
    Unencoded,
    /// The `kid` names another key.
    #[error("the kid {found:?} is not {expected:?}")]
    Kid {
        /// The kid of this key.
        expected: String,
        /// The kid of the header.
        found: Option<String>,
    },
    /// The invitation's payload does not encode.
    #[error("the signing payload: {0}")]
    Payload(String),
    /// The signature does not verify over the payload.
    #[error("the signature does not verify: {0}")]
    Signature(String),
}

/// The engine's invitation key pair: ES256, generated at startup, never
/// persisted (a restart invalidates outstanding unsigned invitations —
/// the store's nonces live as long as the process).
pub struct InvitationKey {
    /// The private JWK (signing).
    private: jose_rs::jwk::Jwk,
    /// The public JWK (verification / the JWKS entry).
    public: jose_rs::jwk::Jwk,
    /// The key's JWKS entry: the public JWK with its `kid` and `use`.
    jwk: serde_json::Map<String, serde_json::Value>,
    /// The RFC 7638 thumbprint of the public key: the JWKS entry's `kid`.
    thumbprint: String,
}

impl InvitationKey {
    /// Generates a fresh ES256 pair.
    pub fn generate() -> Result<Self, String> {
        let mut private = jose_rs::jwk::generate::generate_ec("P-256")
            .map_err(|err| format!("the invitation key generation failed: {err}"))?;
        private.alg = Some("ES256".to_owned());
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
        jwk.insert("kid".to_owned(), thumbprint.clone().into());
        jwk.insert("use".to_owned(), "sig".into());
        Ok(Self {
            private,
            public,
            jwk,
            thumbprint,
        })
    }

    /// Signs an invitation (wmp-invitation §2.3), setting its `signature`
    /// to the detached compact JWS over [`Invitation::signing_payload`].
    ///
    /// # Errors
    ///
    /// [`InvitationError::NeedsX5c`] for an `x509:san:dns` or
    /// `x509:san:uri` sender, whose header §2.3 requires to carry `x5c`.
    /// [`InvitationError::Sign`] for a failed signature.
    pub fn sign(&self, invitation: &mut Invitation) -> Result<(), InvitationError> {
        if X5C_SCHEMES
            .iter()
            .any(|scheme| invitation.sender.starts_with(scheme))
        {
            return Err(InvitationError::NeedsX5c(invitation.sender.clone()));
        }
        let payload = invitation.signing_payload()?;
        let mut header = jose_rs::header::JoseHeader::new("ES256");
        header.kid = Some(self.thumbprint.clone());
        header.crit = Some(vec!["b64".to_owned()]);
        header
            .extra
            .insert("b64".to_owned(), serde_json::Value::Bool(false));
        let jws = jose_rs::jws::json::sign_flattened_detached_with_jwk_opts(
            &self.private,
            &payload,
            &header,
            None,
            &jose_rs::jws::compact::SignOptions::new().with_b64(false),
        )
        .map_err(|err| InvitationError::Sign(err.to_string()))?;
        invitation.signature = format!("{}..{}", jws.protected, jws.signature);
        Ok(())
    }

    /// Verifies an invitation's `signature` against this key
    /// (wmp-invitation §2.3).
    ///
    /// # Errors
    ///
    /// Each [`SignatureRefusal`].
    pub fn verify(&self, invitation: &Invitation) -> Result<(), SignatureRefusal> {
        let (protected, signature) = invitation
            .signature
            .split_once("..")
            .filter(|(protected, signature)| {
                !protected.is_empty()
                    && !signature.is_empty()
                    && !protected.contains('.')
                    && !signature.contains('.')
            })
            .ok_or(SignatureRefusal::Form)?;
        let header_bytes = wmp_core::invitation::decode_base64url(protected)
            .map_err(|err| SignatureRefusal::Header(err.to_string()))?;
        let header: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&header_bytes)
                .map_err(|err| SignatureRefusal::Header(err.to_string()))?;
        if header.get("b64") != Some(&serde_json::Value::Bool(false))
            || header.get("crit") != Some(&serde_json::json!(["b64"]))
        {
            return Err(SignatureRefusal::Unencoded);
        }
        let found = header
            .get("kid")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        if found.as_deref() != Some(self.thumbprint.as_str()) {
            return Err(SignatureRefusal::Kid {
                expected: self.thumbprint.clone(),
                found,
            });
        }
        let payload = invitation
            .signing_payload()
            .map_err(|err| SignatureRefusal::Payload(err.to_string()))?;
        let jws = jose_rs::jws::json::FlattenedJws {
            payload: None,
            protected: protected.to_owned(),
            header: None,
            signature: signature.to_owned(),
        };
        jose_rs::jws::json::verify_flattened_with_jwk_opts(
            &self.public,
            &jws,
            Some(&payload),
            &jose_rs::jws::compact::VerifyOptions::new(),
        )
        .map(|_payload| ())
        .map_err(|err| SignatureRefusal::Signature(err.to_string()))
    }

    /// The `kid` of the key's JWKS entry and of each invitation header:
    /// the public JWK's RFC 7638 thumbprint.
    pub fn kid(&self) -> &str {
        &self.thumbprint
    }

    /// The key's JWKS entry (RFC 7517 §4): the public JWK, its `kid` and
    /// `use: sig`.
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
        self.key.verify(inv).map_err(|refusal| {
            eprintln!("engine-server: invitation {:?}: {refusal}", inv.nonce);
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
