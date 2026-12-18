//! The SDK callback interfaces bridged to the engine's ports (the gap-F2
//! wiring): the Kotlin/Swift implementations of this crate's
//! [`Host`], [`HttpClient`] and [`Pdp`] callback interfaces, wrapped as the
//! `engine-ports` traits the engine core runs on — plus the built-ins
//! the adapter supplies itself (the system clock, the OS randomness,
//! the in-memory persistence, the no-op telemetry).
//!
//! The engine core sees only `engine-ports`; the SDK sees only the
//! UniFFI types; the adapter maps between them.

use crate::proving::{decode_proof_job, encode_proof_answer, ProofAnswer, ProofWireError};
use crate::{
    AttestationParams, ConsentParams, ConsentResult, CredentialSelectionParams,
    DecryptCredentialResponseParams, DpopProofParams, EvaluationRequest, Host, HttpClient,
    IssuanceHost, MatchParams, MatchResult, Pdp, PresentationHost, ProofHost, ResolveRequest,
    ResponseEncryptionKeyParams, SdkError, SignParams, SignPurpose, SignResult, SigningKeyParams,
    VpParams,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

/// The SDK's `Host` callback as the engine's port: every sub-flow ask
/// crosses the UniFFI boundary through here.
pub struct HostBridge {
    pub(crate) host: Box<dyn Host>,
    /// The presentation core's asks; `None` answers each `Unsupported`.
    pub(crate) presentation: Option<Box<dyn PresentationHost>>,
    /// The `zkp_req` format's asks; `None` answers each `Unsupported`.
    pub(crate) proofs: Option<Box<dyn ProofHost>>,
    pub(crate) proof_systems: Option<Vec<String>>,
    /// The issuance asks of a key attestation, a holder commitment and auxiliary data; `None`
    /// answers each `Unsupported`.
    pub(crate) issuance: Option<Box<dyn IssuanceHost>>,
}

/// The SDK's `HttpClient` callback as the engine's port: every fetch
/// the engine makes goes through the app's platform stack.
pub struct HttpClientBridge(pub(crate) Box<dyn HttpClient>);

/// The SDK's `Pdp` callback as the engine's trust port — `None` is the
/// unconfigured PDP, whose every operation answers `NotImplemented`
/// (the engine's trust evaluation fails closed on it).
pub struct PdpBridge(pub(crate) Option<Box<dyn Pdp>>);

/// The foreign error to the host error: a decline is the user's, the
/// rest the host cannot answer.
impl HostBridge {
    /// The presentation host, or `Unsupported` when the app gave none.
    fn presentation(&self) -> Result<&dyn PresentationHost, engine_ports::HostError> {
        self.presentation
            .as_deref()
            .ok_or(engine_ports::HostError::Unsupported)
    }

    /// The proof host, or `Unsupported` when the app gave none.
    fn proofs(&self) -> Result<&dyn ProofHost, engine_ports::HostError> {
        self.proofs
            .as_deref()
            .ok_or(engine_ports::HostError::Unsupported)
    }

    /// The issuance host, or `Unsupported` when the app gave none.
    fn issuance(&self) -> Result<&dyn IssuanceHost, engine_ports::HostError> {
        self.issuance
            .as_deref()
            .ok_or(engine_ports::HostError::Unsupported)
    }
}

/// A JSON member of an app's answer, `what` naming it: text that is no JSON of `T`'s shape fails
/// the ask, as no other answer does.
fn json_member<T: serde::de::DeserializeOwned>(
    what: &str,
    text: &str,
) -> Result<T, engine_ports::HostError> {
    serde_json::from_str(text).map_err(|err| {
        engine_ports::HostError::Cannot(format!("{what} is not the engine's shape: {err}"))
    })
}

fn host_error(err: SdkError) -> engine_ports::HostError {
    match err {
        SdkError::Declined => engine_ports::HostError::Declined,
        SdkError::Cannot(detail) => engine_ports::HostError::Cannot(detail),
        // A transport failure on the host's side is not a decline: the
        // host could not answer.
        SdkError::NetworkRefused => {
            engine_ports::HostError::Cannot("the host's network refused".to_owned())
        }
        SdkError::Transport(detail) => engine_ports::HostError::Cannot(detail),
        SdkError::NotImplemented => {
            engine_ports::HostError::Cannot("the host does not implement this".to_owned())
        }
        SdkError::Internal => engine_ports::HostError::Cannot("the host failed".to_owned()),
    }
}

/// The foreign error to the PDP error: an unreachable evaluator is
/// never "no PDP configured".
fn pdp_error(err: SdkError) -> engine_ports::PdpError {
    match err {
        SdkError::NetworkRefused | SdkError::Transport(_) => engine_ports::PdpError::Unreachable,
        SdkError::Declined => engine_ports::PdpError::Error("the PDP declined".to_owned()),
        SdkError::Cannot(detail) => engine_ports::PdpError::Error(detail),
        SdkError::NotImplemented => engine_ports::PdpError::NotImplemented,
        SdkError::Internal => engine_ports::PdpError::Error("the PDP failed".to_owned()),
    }
}

#[async_trait::async_trait]
impl engine_ports::HttpClient for HttpClientBridge {
    async fn send(
        &self,
        request: engine_ports::HttpRequest,
    ) -> Result<engine_ports::HttpResponse, engine_ports::HttpError> {
        self.0
            .send(request.into())
            .await
            .map(Into::into)
            .map_err(|err| match err {
                SdkError::NetworkRefused => engine_ports::HttpError::Refused,
                SdkError::Transport(detail) => engine_ports::HttpError::Transport(detail),
                other => engine_ports::HttpError::Transport(other.to_string()),
            })
    }
}

impl From<engine_ports::HttpRequest> for crate::HttpRequest {
    fn from(r: engine_ports::HttpRequest) -> Self {
        Self {
            method: r.method,
            url: r.url,
            headers: r
                .headers
                .into_iter()
                .map(|(name, value)| crate::HeaderPair { name, value })
                .collect(),
            body: r.body,
            purpose: r.purpose.into(),
            max_response_bytes: r.max_response_bytes as u64,
            redirects: match r.redirects {
                engine_ports::RedirectPolicy::None => crate::RedirectPolicy::None,
                engine_ports::RedirectPolicy::Max(hops) => crate::RedirectPolicy::Max(hops as u32),
            },
            allow_plaintext: r.allow_plaintext,
            timeout_ms: r.timeout_ms,
        }
    }
}

impl From<crate::HttpResponse> for engine_ports::HttpResponse {
    fn from(r: crate::HttpResponse) -> Self {
        Self {
            status: r.status,
            headers: r
                .headers
                .into_iter()
                .map(|header| (header.name, header.value))
                .collect(),
            body: r.body,
        }
    }
}

impl From<engine_ports::FetchPurpose> for crate::FetchPurpose {
    fn from(p: engine_ports::FetchPurpose) -> Self {
        match p {
            engine_ports::FetchPurpose::IssuerMetadata => Self::IssuerMetadata,
            engine_ports::FetchPurpose::AsMetadata => Self::AsMetadata,
            engine_ports::FetchPurpose::Offer => Self::Offer,
            engine_ports::FetchPurpose::Nonce => Self::Nonce,
            engine_ports::FetchPurpose::Token => Self::Token,
            engine_ports::FetchPurpose::Credential => Self::Credential,
            engine_ports::FetchPurpose::Deferred => Self::Deferred,
            engine_ports::FetchPurpose::Notification => Self::Notification,
            engine_ports::FetchPurpose::RequestObject => Self::RequestObject,
            engine_ports::FetchPurpose::ClientMetadata => Self::ClientMetadata,
            engine_ports::FetchPurpose::DirectPost => Self::DirectPost,
            engine_ports::FetchPurpose::Jwks => Self::Jwks,
            engine_ports::FetchPurpose::Logo => Self::Logo,
            engine_ports::FetchPurpose::Pdp => Self::Pdp,
            engine_ports::FetchPurpose::AsJwks => Self::AsJwks,
            engine_ports::FetchPurpose::StatusList => Self::StatusList,
        }
    }
}

#[async_trait::async_trait]
impl engine_ports::Host for HostBridge {
    fn receives_issuance(&self) -> bool {
        self.issuance.is_some()
    }

    async fn receive_issuance(
        &self,
        receipt: engine_ports::IssuanceReceipt,
    ) -> Result<(), engine_ports::HostError> {
        self.issuance()?
            .receive_issuance(receipt.into())
            .await
            .map_err(host_error)
    }

    async fn request_sign(
        &self,
        params: engine_ports::SignParams,
    ) -> Result<engine_ports::SignResult, engine_ports::HostError> {
        let params: SignParams = params.into();
        self.host
            .request_sign(params)
            .await
            .map(Into::into)
            .map_err(host_error)
    }

    async fn request_signing_key(
        &self,
        params: engine_ports::SigningKeyParams,
    ) -> Result<engine_ports::SigningKeyResult, engine_ports::HostError> {
        let params = SigningKeyParams {
            flow_id: params.flow_id,
            credential_configuration_id: params.credential_configuration_id,
            key_id: params.key_id,
            fresh: params.fresh,
            algorithm: params.algorithm,
        };
        // The trait's contract: an app that throws `Cannot` or `Declined` offers no key, and the
        // engine reads `Declined` so.
        let answer = match self.host.request_signing_key(params).await {
            Ok(answer) => answer,
            Err(SdkError::Cannot(_) | SdkError::Declined) => {
                return Err(engine_ports::HostError::Declined)
            }
            Err(err) => return Err(host_error(err)),
        };
        engine_ports::SigningKeyResult::try_from(answer).map_err(|err| {
            engine_ports::HostError::Cannot(format!(
                "the signing key's jwk is not the engine's shape: {err}"
            ))
        })
    }

    async fn request_response_encryption_key(
        &self,
        params: engine_ports::ResponseEncryptionKeyParams,
    ) -> Result<engine_ports::ResponseEncryptionKeyResult, engine_ports::HostError> {
        // Issue #59: the SDK's `public_jwk` rides as JSON text (the
        // uniffi-Record string shape); the engine-ports Value form is
        // parsed here, and a refusal (the legacy host's default) maps to
        // the engine-ports Cannot — negotiate_with_host's fallback.
        let answer = self
            .host
            .request_response_encryption_key(ResponseEncryptionKeyParams {
                flow_id: params.flow_id,
                credential_configuration_id: params.credential_configuration_id,
                alg: params.alg,
                enc: params.enc,
                required: params.required,
            })
            .await
            .map_err(host_error)?;
        Ok(engine_ports::ResponseEncryptionKeyResult {
            public_jwk: json_member(
                "the response-encryption key's public_jwk",
                &answer.public_jwk,
            )?,
        })
    }

    async fn request_decrypt_credential_response(
        &self,
        params: engine_ports::DecryptCredentialResponseParams,
    ) -> Result<engine_ports::DecryptCredentialResponseResult, engine_ports::HostError> {
        let answer = self
            .host
            .request_decrypt_credential_response(DecryptCredentialResponseParams {
                flow_id: params.flow_id,
                credential_configuration_id: params.credential_configuration_id,
                deferred: params.deferred,
                jwe: params.jwe,
            })
            .await
            .map_err(host_error)?;
        Ok(engine_ports::DecryptCredentialResponseResult {
            response: json_member("the decrypted credential response", &answer.response)?,
        })
    }

    async fn request_key_attestation(
        &self,
        params: engine_ports::KeyAttestationParams,
    ) -> Result<engine_ports::KeyAttestationResult, engine_ports::HostError> {
        let key_attestation = self
            .issuance()?
            .request_key_attestation(params.try_into()?)
            .await
            .map_err(host_error)?;
        Ok(engine_ports::KeyAttestationResult { key_attestation })
    }

    async fn request_holder_commitment(
        &self,
        params: engine_ports::HolderCommitmentParams,
    ) -> Result<engine_ports::HolderCommitmentResult, engine_ports::HostError> {
        if params.holder_commitments != [engine_core::oid4vci::privatedata::PSC] {
            return Err(engine_ports::HostError::Unsupported);
        }
        let bytes = self
            .issuance()?
            .request_holder_commitment(crate::receipt::IssuanceSubject {
                flow_id: params.flow_id,
                credential_issuer: params.credential_issuer,
                credential_configuration_id: params.credential_configuration_id,
                credential_type: params.credential_type,
            })
            .await
            .map_err(host_error)?;
        Ok(engine_ports::HolderCommitmentResult {
            psc: URL_SAFE_NO_PAD.encode(bytes),
        })
    }

    async fn request_auxiliary_data(
        &self,
        params: engine_ports::AuxiliaryDataParams,
    ) -> Result<engine_ports::AuxiliaryDataResult, engine_ports::HostError> {
        let subject = crate::receipt::IssuanceSubject {
            flow_id: params.flow_id,
            credential_issuer: params.credential_issuer,
            credential_configuration_id: params.credential_configuration_id,
            credential_type: params.credential_type,
        };
        let entries = params
            .entries
            .iter()
            .cloned()
            .map(crate::receipt::AuxiliaryEntry::try_from)
            .collect::<Result<_, _>>()?;
        let answers = self
            .issuance()?
            .request_auxiliary_data(subject, entries)
            .await
            .map_err(host_error)?;
        if answers.len() != params.entries.len() {
            return Err(engine_ports::HostError::Cannot(
                "expected one answer per requested entry".into(),
            ));
        }
        let mut values = Vec::new();
        for (entry, answer) in params.entries.into_iter().zip(answers) {
            if let Some(value) = answer {
                values.push(engine_ports::AuxiliaryDataValue {
                    entry,
                    value: value.try_into()?,
                });
            }
        }
        Ok(engine_ports::AuxiliaryDataResult { values })
    }

    async fn request_match(
        &self,
        params: engine_ports::MatchParams,
    ) -> Result<engine_ports::MatchResult, engine_ports::HostError> {
        let params: MatchParams = params.into();
        self.host
            .request_match(params)
            .await
            .map(Into::into)
            .map_err(host_error)
    }

    async fn request_vp(
        &self,
        params: engine_ports::VpParams,
    ) -> Result<engine_ports::VpResult, engine_ports::HostError> {
        let params: VpParams = params.into();
        self.host
            .request_vp(params)
            .await
            .map(Into::into)
            .map_err(host_error)
    }

    async fn request_dpop_proof(
        &self,
        params: engine_ports::DpopProofParams,
    ) -> Result<engine_ports::DpopProofResult, engine_ports::HostError> {
        let params: DpopProofParams = params.into();
        self.host
            .request_dpop_proof(params)
            .await
            .map(Into::into)
            .map_err(host_error)
    }

    async fn request_consent(
        &self,
        params: engine_ports::ConsentParams,
    ) -> Result<engine_ports::ConsentResult, engine_ports::HostError> {
        let params = ConsentParams {
            flow_id: params.flow_id,
            verifier: params.verifier.into(),
            purpose: params.purpose,
            requested_claims: params.requested_claims,
            transaction_data: params.transaction_data,
        };
        self.host
            .request_consent(params)
            .await
            .map(|ConsentResult { consented }| engine_ports::ConsentResult { consented })
            .map_err(host_error)
    }

    async fn request_tx_code(&self, flow_id: &str) -> Result<String, engine_ports::HostError> {
        self.host
            .request_tx_code(flow_id.to_owned())
            .await
            .map_err(host_error)
    }

    async fn open_authorization(
        &self,
        flow_id: &str,
        url: &str,
    ) -> Result<(), engine_ports::HostError> {
        self.host
            .open_authorization(flow_id.to_owned(), url.to_owned())
            .await
            .map_err(host_error)
    }

    async fn request_attestation(
        &self,
        params: engine_ports::AttestationParams,
    ) -> Result<engine_ports::AttestationResult, engine_ports::HostError> {
        let params = AttestationParams {
            flow_id: params.flow_id,
            audience: params.audience,
            client_id: params.client_id,
            challenge: params.challenge,
            algorithms: params.algorithms,
        };
        let answer = self
            .host
            .request_attestation(params)
            .await
            .map_err(host_error)?;
        Ok(engine_ports::AttestationResult {
            wia: answer.wia,
            pop: answer.pop,
        })
    }

    async fn request_credential_selection(
        &self,
        params: engine_ports::CredentialSelectionParams,
    ) -> Result<engine_ports::CredentialSelectionResult, engine_ports::HostError> {
        let params = CredentialSelectionParams {
            flow_id: params.flow_id,
            credential_issuer: params.credential_issuer,
            tx_code: params.tx_code.map(Into::into),
            available: params.available.into_iter().map(Into::into).collect(),
        };
        let answer = self
            .host
            .request_credential_selection(params)
            .await
            .map_err(host_error)?;
        Ok(engine_ports::CredentialSelectionResult {
            credential_configuration_id: answer.credential_configuration_id,
            credential_configuration_ids: answer.credential_configuration_ids,
        })
    }

    async fn request_wallet(
        &self,
        params: engine_ports::WalletParams,
    ) -> Result<engine_ports::WalletResult, engine_ports::HostError> {
        let presentation = self.presentation()?;
        presentation
            .request_wallet(params.flow_id)
            .await
            .map_err(host_error)?
            .into_wallet()
            .map_err(host_error)
    }

    async fn request_core_consent(
        &self,
        params: engine_ports::CoreConsentParams,
    ) -> Result<engine_ports::CoreConsentResult, engine_ports::HostError> {
        let presentation = self.presentation()?;
        let (screen, review) = crate::review::Review::from_params(params).map_err(host_error)?;
        let choice = presentation.review(screen).await.map_err(host_error)?;
        review.choose(&choice).map_err(host_error)
    }

    async fn request_authentication(
        &self,
        params: engine_ports::AuthenticationParams,
    ) -> Result<engine_ports::AuthenticationResult, engine_ports::HostError> {
        self.presentation()?
            .authenticate(params.into())
            .await
            .map_err(host_error)?
            .try_into()
    }

    async fn request_act(
        &self,
        params: engine_ports::ActParams,
    ) -> Result<engine_ports::ActResult, engine_ports::HostError> {
        self.presentation()?
            .on_held_error(params.into())
            .await
            .map(Into::into)
            .map_err(host_error)
    }

    /// Whether the app gave the proof host.
    fn proves(&self) -> bool {
        self.proofs.is_some()
    }

    fn proof_systems(&self) -> Option<&[String]> {
        self.proof_systems.as_deref()
    }

    async fn request_seed(
        &self,
        params: engine_ports::SeedParams,
    ) -> Result<engine_ports::SeedResult, engine_ports::HostError> {
        let seed = self
            .proofs()?
            .seed(params.credential_id)
            .await
            .map_err(host_error)?;
        Ok(engine_ports::SeedResult {
            secret_seed: URL_SAFE_NO_PAD.encode(seed),
        })
    }

    async fn request_proof(
        &self,
        params: engine_ports::ProofParams,
    ) -> Result<engine_ports::ProofResult, engine_ports::HostError> {
        let proofs = self.proofs()?;
        let invalid = || engine_ports::HostError::Cannot("invalid proof job or result".into());
        let job = URL_SAFE_NO_PAD.decode(params.job).map_err(|_| invalid())?;
        let answer = match decode_proof_job(job) {
            Ok(job) => proofs.prove(job).await.map_err(host_error)?,
            Err(ProofWireError::JobUnread { refusal, .. }) => ProofAnswer::Refused { refusal },
            Err(_) => return Err(invalid()),
        };
        let bytes = encode_proof_answer(answer).map_err(|_| invalid())?;
        Ok(engine_ports::ProofResult {
            answer: URL_SAFE_NO_PAD.encode(bytes),
        })
    }

    fn progress(&self, flow_id: &str, step: &str, detail: Option<String>) {
        self.host
            .progress(flow_id.to_owned(), step.to_owned(), detail);
    }
}

impl From<engine_ports::SignPurpose> for SignPurpose {
    fn from(p: engine_ports::SignPurpose) -> Self {
        match p {
            engine_ports::SignPurpose::KeyProof => Self::KeyProof,
            engine_ports::SignPurpose::ClientAssertion => Self::ClientAssertion,
            engine_ports::SignPurpose::DpopProof => Self::DpopProof,
            engine_ports::SignPurpose::SdJwtKeyBinding => Self::SdJwtKeyBinding,
            engine_ports::SignPurpose::MdocDeviceAuthentication => Self::MdocDeviceAuthentication,
            engine_ports::SignPurpose::ZkpStatement => Self::ZkpStatement,
        }
    }
}

impl From<engine_ports::SignParams> for SignParams {
    fn from(p: engine_ports::SignParams) -> Self {
        Self {
            flow_id: p.flow_id,
            purpose: p.purpose.into(),
            to_sign: p.to_sign,
            key_id: p.key_id,
            algorithm: p.algorithm,
            credential_configuration_id: p.credential_configuration_id,
        }
    }
}

impl From<SignResult> for engine_ports::SignResult {
    fn from(r: SignResult) -> Self {
        Self {
            signature: r.signature,
        }
    }
}

impl From<MatchResult> for engine_ports::MatchResult {
    fn from(r: MatchResult) -> Self {
        Self {
            selections: r.selections.into_iter().map(Into::into).collect(),
        }
    }
}

#[async_trait::async_trait]
impl engine_ports::Pdp for PdpBridge {
    async fn evaluate(
        &self,
        request: engine_ports::EvaluationRequest,
    ) -> Result<engine_ports::EvaluationResponse, engine_ports::PdpError> {
        let Some(pdp) = self.0.as_ref() else {
            return Err(engine_ports::PdpError::NotImplemented);
        };
        let request: EvaluationRequest = request.into();
        let answer = pdp.evaluate(request).await.map_err(pdp_error)?;
        // The FFI record carries the context as JSON text (the UniFFI convention). Text that is
        // no JSON fails the evaluation.
        engine_ports::EvaluationResponse::try_from(answer).map_err(|err| {
            engine_ports::PdpError::Error(format!("the PDP's context is no JSON: {err}"))
        })
    }

    async fn resolve(
        &self,
        request: engine_ports::ResolveRequest,
    ) -> Result<engine_ports::ResolveResponse, engine_ports::PdpError> {
        let Some(pdp) = self.0.as_ref() else {
            return Err(engine_ports::PdpError::NotImplemented);
        };
        let request = ResolveRequest {
            uri: request.uri,
            resource_type: request.resource_type,
        };
        pdp.resolve(request)
            .await
            .map(|answer| engine_ports::ResolveResponse {
                metadata: answer.metadata,
                trust_info: answer.trust_info,
            })
            .map_err(pdp_error)
    }

    async fn evaluate_entitlement(
        &self,
        request: engine_ports::EntitlementRequest,
    ) -> Result<engine_ports::EntitlementDecision, engine_ports::PdpError> {
        let Some(pdp) = self.0.as_ref() else {
            return Err(engine_ports::PdpError::NotImplemented);
        };
        let request = crate::EntitlementRequest {
            issuer: request.issuer,
            metadata: request.metadata,
            key_material: request.key_material,
            offers: request
                .offers
                .into_iter()
                .map(|offer| crate::EntitlementOffer {
                    format: offer.format,
                    credential_type: offer.credential_type,
                })
                .collect(),
        };
        let answer = pdp.evaluate_entitlement(request).await.map_err(pdp_error)?;
        Ok(engine_ports::EntitlementDecision {
            allowed: answer.allowed,
            mode: answer.mode.into(),
            evaluated: answer.evaluated,
            findings: answer
                .findings
                .into_iter()
                .map(|finding| engine_ports::EntitlementFinding {
                    code: finding.code.into(),
                    message: finding.message,
                    credential_type: finding.credential_type,
                })
                .collect(),
            findings_truncated: answer.findings_truncated,
        })
    }
}

// ─── The built-ins ───────────────────────────────────────────────────────

/// The system clock: the OS's own time, what a mobile app has.
#[derive(Default)]
pub struct SystemClock;

#[async_trait::async_trait]
impl engine_ports::Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_default()
    }

    async fn sleep(&self, duration_ms: u64) {
        tokio::time::sleep(std::time::Duration::from_millis(duration_ms)).await;
    }
}

/// The OS randomness: the device's secure entropy.
pub struct OsRng;

impl engine_ports::Rng for OsRng {
    fn fill(&self, buf: &mut [u8]) -> bool {
        use std::io::Read;
        match std::fs::File::open("/dev/urandom") {
            Ok(mut file) => file.read_exact(buf).is_ok(),
            Err(_) => false,
        }
    }
}

/// Volatile SDK storage, using the device's Unix clock.
pub type InMemoryKv = engine_core::memory::InMemoryKv<SystemClock>;

/// The no-op telemetry.
pub struct NoopTelemetry;

impl engine_ports::Telemetry for NoopTelemetry {
    fn event(&self, _event: engine_ports::TelemetryEvent) {}
}
