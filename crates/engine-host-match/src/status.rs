// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! OAuth Token Status List §§5.1 and 8.3 for SD-JWT VC. Here the status
//! issuer uses the credential signing key. Delegated keys require a separate
//! trust policy. Only an authenticated reference exposes a fetch target.

mod payload;

use std::sync::Arc;

use siros_openid4vp::jose::{CompactJws, PublicJwk, VerificationKey};
use siros_openid4vp::json::Node;

use crate::signature::SignatureCheck;
use payload::Payload;

/// Public keys from one issuer's metadata. A key ID must select a unique
/// signature key (RFC 7517 §§4–5). Ignore keys meant for encryption.
pub struct IssuerKeys(Vec<VerificationKey>);

impl IssuerKeys {
    /// Read a JWK Set without collapsing duplicate members.
    #[must_use]
    pub fn parse(jwks: &str) -> Option<Self> {
        let document = Node::parse(jwks).ok()?;
        let mut keys = Vec::new();
        for entry in document.get("keys")?.as_array()? {
            let key = PublicJwk::parse(entry.clone()).ok()?;
            if key.member("use").is_some_and(|v| v.as_str() != Some("sig")) {
                continue;
            }
            if let Some(ops) = key.member("key_ops") {
                if !matches!(ops.as_array()?, [op] if op.as_str() == Some("verify")) {
                    continue;
                }
            }
            if key.member("keys").is_some()
                || key.member("kid").is_some_and(|v| v.as_str().is_none())
            {
                return None;
            }
            keys.push(VerificationKey::of(key));
        }
        (!keys.is_empty()).then_some(Self(keys))
    }

    /// Verify a delivered SD-JWT against the issuer and exact credential type
    /// accepted by the user. The issuer controls neither the wallet's key handle
    /// nor the order in which the proofs were made.
    #[must_use]
    pub fn issued(&self, data: &str, issuer: &str, vct: &str) -> Option<IssuedCopy> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let jwt = siros_sdjwt::SdJwt::parse(data).ok()?;
        let signed = IssuerSignature::read(&jwt)?;
        let signer = self.authenticate(&signed)?;
        let registration = jwt.registration(&siros_sdjwt::Resolved::default()).ok()?;
        let view = &registration.view;
        if view.get("issuer")?.as_str()? != issuer || view.get("type")?.as_str()? != vct {
            return None;
        }
        let thumbprint = match registration.key {
            None => None,
            Some(binding) => {
                let jwk = binding.jwk();
                let digest = siros_mdoc::Thumbprint::of_jwk(&jwk).ok()?;
                let key = VerificationKey::of(PublicJwk::parse(jwk).ok()?);
                SignatureCheck::of_jwk(binding.algorithm, &key).ok()?;
                Some(URL_SAFE_NO_PAD.encode(digest.as_bytes()))
            }
        };
        Some(IssuedCopy {
            signer: signer_jwk(signer),
            thumbprint,
            validity: (registration.not_before, registration.not_after),
        })
    }

    fn authenticate(&self, signed: &IssuerSignature) -> Option<&VerificationKey> {
        let signer = self.signer(&signed.0)?;
        verify(&signed.0, signer)?;
        Some(signer)
    }

    fn signer(&self, jwt: &CompactJws<'_>) -> Option<&VerificationKey> {
        let mut candidates = self.0.iter().filter(|key| {
            jwt.header().kid().is_none_or(|kid| {
                key.jwk().member("kid").and_then(Node::as_str) == Some(kid.as_str())
            })
        });
        let key = candidates.next()?;
        candidates.next().is_none().then_some(key)
    }
}

/// Authenticated receipt facts. The host still needs to trust the issuer
/// key and identify the matching local holder key before committing.
pub struct IssuedCopy {
    /// Credential signing key, for the issuer trust policy.
    pub signer: String,
    /// RFC 7638 thumbprint of the signed holder binding, if present.
    pub thumbprint: Option<String>,
    validity: (Option<f64>, Option<f64>),
}

impl IssuedCopy {
    /// Recheck the lifetime after asynchronous trust callbacks.
    #[must_use]
    pub fn current(&self, now: u64) -> bool {
        super::current(self.validity, now)
    }
}

fn signer_jwk(signer: &VerificationKey) -> String {
    Node::Object(signer.jwk().object().clone()).written_compact()
}

fn verify(jwt: &CompactJws<'_>, key: &VerificationKey) -> Option<()> {
    let alg = jwt.header().alg().as_str();
    if key
        .jwk()
        .member("alg")
        .is_some_and(|v| v.as_str() != Some(alg))
    {
        return None;
    }
    let signed = jwt.signed();
    SignatureCheck::of_jwk(alg, key)
        .ok()?
        .verify(signed.signing_input(), signed.signature().as_bytes())
        .ok()
}

/// Retain the protected signing input and signature once per registered revision.
#[derive(Clone)]
pub(crate) struct IssuerSignature(Arc<CompactJws<'static>>);

impl IssuerSignature {
    pub(crate) fn read(jwt: &siros_sdjwt::SdJwt) -> Option<Self> {
        let jws = CompactJws::parse(jwt.issuer_jwt().as_str().to_owned()).ok()?;
        (jws.header().typ_is("dc+sd-jwt") || jws.header().typ_is("vc+sd-jwt"))
            .then(|| Self(Arc::new(jws)))
    }
}

/// A local reference bound to a credential revision and the stored issuer.
pub struct StatusQuery {
    issuer: String,
    uri: String,
    index: u64,
    signed: IssuerSignature,
    validity: (Option<f64>, Option<f64>),
}

impl StatusQuery {
    pub(crate) fn new(
        issuer: &str,
        uri: &str,
        index: u64,
        signed: &IssuerSignature,
        validity: (Option<f64>, Option<f64>),
    ) -> Self {
        Self {
            issuer: issuer.into(),
            uri: uri.into(),
            index,
            signed: signed.clone(),
            validity,
        }
    }

    /// The issuer bound by the wallet at issuance.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Check the Referenced Token first (§8.3). The host must authorize the
    /// resulting issuer and signer before the status list is retrieved.
    #[must_use]
    pub fn authenticate<'a>(&'a self, keys: &'a IssuerKeys) -> Option<Authenticated<'a>> {
        let signer = keys.authenticate(&self.signed)?;
        Some(Authenticated {
            query: self,
            keys,
            signer,
        })
    }
}

/// An issuer-signed list reference. Only the list URI goes to the provider.
pub struct Authenticated<'a> {
    query: &'a StatusQuery,
    keys: &'a IssuerKeys,
    signer: &'a VerificationKey,
}

impl Authenticated<'_> {
    /// Signed endpoint, also the required token subject.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.query.uri
    }

    /// The actual credential signer to put before the trust service.
    #[must_use]
    pub fn signer(&self) -> String {
        signer_jwk(self.signer)
    }

    /// Bind the signed Status List Token to its owner, signer and endpoint.
    #[must_use]
    pub fn verify(&self, token: &str, now: u64) -> Option<VerifiedList> {
        let jws = CompactJws::parse(token).ok()?;
        if !jws.header().typ_is("statuslist+jwt")
            || self.keys.signer(&jws)? != self.signer
            || jws.header().alg() != self.query.signed.0.header().alg()
        {
            return None;
        }
        verify(&jws, self.signer)?;
        let payload = Payload::read(jws.payload(), &self.query.issuer, self.uri(), now)?;
        Some(VerifiedList {
            issuer: self.query.issuer.clone(),
            uri: self.uri().into(),
            signer: self.signer.clone(),
            payload,
        })
    }
}

/// Status values defined by the Token Status List specification. Other
/// values need an application-specific interpretation and remain unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStatus {
    /// The token has a valid entry.
    Valid,
    /// The issuer revoked the credential.
    Revoked,
    /// The issuer temporarily suspended the credential.
    Suspended,
}

/// A checked, decompressed list that can answer all its issuer's matching references.
pub struct VerifiedList {
    issuer: String,
    uri: String,
    signer: VerificationKey,
    payload: Payload,
}

impl VerifiedList {
    /// Signed issue time in Unix seconds.
    #[must_use]
    pub fn issued_at(&self) -> u64 {
        self.payload.issued_at()
    }

    /// First required refresh or expiry in Unix seconds, when supplied.
    #[must_use]
    pub fn expires_at(&self) -> Option<u64> {
        self.payload.expires_at()
    }

    /// Recheck both validity intervals and the authenticated association at use.
    #[must_use]
    pub fn lookup(&self, reference: &Authenticated<'_>, now: u64) -> Option<CredentialStatus> {
        if self.issuer != reference.query.issuer
            || self.uri != reference.uri()
            || &self.signer != reference.signer
            || now < self.issued_at()
            || self.expires_at().is_some_and(|at| now >= at)
            || !super::current(reference.query.validity, now)
        {
            return None;
        }
        match self.payload.at(reference.query.index)? {
            0 => Some(CredentialStatus::Valid),
            1 => Some(CredentialStatus::Revoked),
            2 => Some(CredentialStatus::Suspended),
            _ => None,
        }
    }
}
