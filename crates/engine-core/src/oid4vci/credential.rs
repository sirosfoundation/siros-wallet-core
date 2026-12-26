//! The credential request: the key proofs through the Host, the credential
//! endpoint POST, and the response — S2's second step.

use engine_ports::{
    FetchPurpose, Host, HttpClient, HttpError, HttpRequest, ProofKey, Redacted, RedirectPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::token::TokenResponse;
use super::types::IssuerMetadata;
use super::wire::SigningInput;

/// The maximum size of a credential response: 4 MiB (the encrypted forms
/// are larger than the plain form).
const MAX_CREDENTIAL_BYTES: usize = 4 << 20;

/// One entry of a batch `credentials[]` credential response (OID4VCI §7.5). Its `Debug` writes
/// [`Redacted`] for the auxiliary data, whose `opening` is a Secret Value.
#[derive(Clone, Serialize, Deserialize)]
pub struct CredentialEntry {
    /// The credential itself (the JWT / SD-JWT string).
    #[serde(default)]
    pub credential: Option<String>,
    /// The entry's `format`, which a draft-era issuer sends. OpenID4VCI 1.0 §8.3 defines no such
    /// member. The issuance fails when it differs from the configuration's `format` (§12.2.4).
    #[serde(default)]
    pub format: Option<String>,
    /// The entry's notification id (OID4VCI §11.1), when it carries one.
    #[serde(default)]
    pub notification_id: Option<String>,
    /// The Credential Auxiliary Data entries for this credential (Credential
    /// Auxiliary Data §7), when the issuer sends them: an `opening` is a
    /// Secret Value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auxiliary_data: Option<Value>,
}

impl std::fmt::Debug for CredentialEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialEntry")
            .field("credential", &self.credential.as_ref().map(|_| Redacted))
            .field("format", &self.format)
            .field("notification_id", &self.notification_id)
            .field(
                "auxiliary_data",
                &self.auxiliary_data.as_ref().map(|_| Redacted),
            )
            .finish()
    }
}

/// The parsed credential response. Its `Debug` writes [`Redacted`] for the members a delivered
/// secret arrives in (privatedata-spec 5A.2): `credential_metadata`, `auxiliary_data` and each
/// entry's.
#[derive(Clone, Serialize, Deserialize)]
pub struct CredentialResponse {
    /// The credential, when the issuer answered directly (the plain form
    /// or the format-specific member).
    #[serde(default)]
    pub credential: Option<String>,
    /// The response's `format`, which a draft-era issuer sends beside the credential.
    /// OpenID4VCI 1.0's Credential Response (§8.3) carries none: the configuration's `format`
    /// (§12.2.4) names the credential's. The issuance fails when this member differs from it.
    #[serde(default)]
    pub format: Option<String>,
    /// The batch member `credentials[]` (OID4VCI §7.5's batch shape) -
    /// SUNET's GDC apigw answers a single-credential request with this
    /// array anyway, so the first entry IS the credential (found driving
    /// the GDC issuance, 2026-11-07: the engine read a flat `credential`
    /// and answered "the issuance delivered no credential" while the
    /// credential sat in `credentials[0]`). Swept off by the #11
    /// tests-out-of-src merge's conflict resolution (the branch predated
    /// 1b78321), found via the wallet-frontend wasm integration
    /// 2026-11-16 - RESTORED, and the regression test pins it.
    #[serde(default)]
    pub credentials: Vec<CredentialEntry>,
    /// The transaction id, when the issuer deferred the credential.
    #[serde(default)]
    pub transaction_id: Option<String>,
    /// The acceptance interval, when deferred.
    #[serde(default)]
    pub interval: Option<i64>,
    /// The nonce, when the issuer sent a new one.
    #[serde(default)]
    pub nonce: Option<String>,
    /// The `notification_id` (OID4VCI 1.0 §11.1), when the issuer
    /// requires the credential-accepted notification: the wallet's
    /// notification MUST echo this exact value.
    #[serde(default)]
    pub notification_id: Option<String>,
    /// The response-level `credential_metadata` (the 1.0/1.1 member),
    /// kept raw: the plain-secret check reads it (Auxiliary Data v0.1
    /// §7.1 — auxiliary_data MUST NOT travel a plain response), the
    /// display data is the client's to take. The completion relays it
    /// (issue #59, the Go engine's `oid4vci_blind_response.go` parity)
    /// so the wallet's receipt check can store what the issuer
    /// delivered — the ssc seed's delivery path.
    #[serde(default)]
    pub credential_metadata: Option<serde_json::Value>,
    /// The first credential's Credential Auxiliary Data entries (§7): the
    /// single-credential shape's own member, else the first object's of
    /// `credentials`. The completion relays them to the host. A plain
    /// response that carries the member refuses as
    /// [`CredentialError::PlainSecret`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auxiliary_data: Option<Value>,
    /// Whether this response arrived ENCRYPTED (issue #59): the
    /// completion's per-result `credential_response_encrypted` flag
    /// reads it, so the wallet knows a `to_wallet` secret travelled a
    /// response it (not the engine) opened. Not a wire member of the
    /// response — set by the fetch paths.
    #[serde(skip, default)]
    pub encrypted: bool,
    /// Wallet key references from the successful request. An issuer cannot supply these.
    #[serde(skip)]
    pub proof_keys: Vec<ProofKey>,
}

impl std::fmt::Debug for CredentialResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialResponse")
            .field("credential", &self.credential.as_ref().map(|_| Redacted))
            .field("format", &self.format)
            .field("credentials", &self.credentials)
            .field("transaction_id", &self.transaction_id)
            .field("interval", &self.interval)
            .field("nonce", &self.nonce)
            .field("notification_id", &self.notification_id)
            .field(
                "credential_metadata",
                &self.credential_metadata.as_ref().map(|_| Redacted),
            )
            .field(
                "auxiliary_data",
                &self.auxiliary_data.as_ref().map(|_| Redacted),
            )
            .field("encrypted", &self.encrypted)
            .finish()
    }
}

/// Why the credential request refused.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// The host could not provide the proofs.
    #[error("oid4vci: key proofs failed: {0}")]
    Proofs(String),
    /// The host's answer to the signing-key ask failed, for a host that exposes its keys.
    #[error("oid4vci: the host's signing key: {0}")]
    SigningKey(String),
    /// No proof type was agreed with the issuer (OpenID4VCI 1.0 Appendix F).
    #[error("oid4vci: the proof type: {0}")]
    ProofType(String),
    /// No proof algorithm was agreed with the issuer, or the host's key is of another
    /// algorithm than the one agreed (#272); or the host's client-held DPoP proof
    /// matches none of the algorithms negotiated with the authorization server
    /// (RFC 9449 §5.1) after the token bound the flow to one key (§4.3) — the
    /// credential request is refused, never re-keyed mid-flow (#404).
    #[error("oid4vci: the proof algorithm: {0}")]
    ProofAlgorithm(String),
    /// The proof key's JWK has no RFC 7638 thumbprint: a key type whose required members no
    /// thumbprint names (an unknown or absent `kty`), a member of its type's set that is
    /// missing, or a canonical form no serializer writes. The `kid` names the key: the
    /// request fails, never a proof whose key is named by an empty string (#350).
    #[error("oid4vci: the RFC 7638 thumbprint of the JWK failed: {0}")]
    Thumbprint(String),
    /// The credential endpoint answered a non-200.
    #[error("oid4vci: credential endpoint answered {0}")]
    Status(u16),
    /// The transport failed.
    #[error("oid4vci: credential request failed: {0}")]
    Fetch(String),
    /// The request body could not be built: it must be encrypted to the issuer's key, and cannot
    /// be (OpenID4VCI 1.0 §11.3).
    #[error(transparent)]
    RequestBody(#[from] super::encryption::RequestBodyError),
    /// The response body is not a credential response.
    #[error("oid4vci: credential response is not JSON")]
    NotJson,
    /// The response carries a `format` that differs from the configuration's. The configuration's
    /// `format` (OpenID4VCI 1.0 §12.2.4) names the credential's, and the Credential Response
    /// (§8.3) carries none.
    #[error(
        "oid4vci: the credential response's format {response:?} differs from the configuration's format {configuration:?}"
    )]
    FormatMismatch {
        /// The configuration's `format`.
        configuration: String,
        /// The `format` the response carries.
        response: String,
    },
    /// The response is a JWE but the wallet offered no key (§7.3).
    #[error("oid4vci: the response is encrypted but no key was offered")]
    EncryptedWithoutKey,
    /// A plain response carried a Secret Value in one of the members a secret
    /// arrives in (privatedata-spec 5A.2): nothing was stored, nothing logged.
    #[error("oid4vci: auxiliary_data arrived in a plain response; the issuer must encrypt it")]
    PlainSecret,
    /// The issuer rejected the auxiliary data (§6.5): an entry
    /// conflicts with a value it holds for the subject. Never retried.
    #[error("oid4vci: the issuer reported an auxiliary_data_conflict")]
    AuxiliaryDataConflict,
    /// The issuer holds another `psc` for the subject (the SIROS
    /// `org.siros.psc_conflict:` error). The message is the issuer's: it tells
    /// the End-User what to do. Never retried.
    #[error("oid4vci: PSC_CONFLICT: {0}")]
    PscConflict(String),
    /// A response object of `credentials` lacks a `to_wallet` commitment entry
    /// the configuration lists, or its `opening` (§7.1): the issuance fails,
    /// and nothing of the response is stored.
    #[error("oid4vci: the response lacks a to_wallet auxiliary_data entry it lists")]
    AuxiliaryDataMissing,
    /// A delivered nym_auth seed opens no commitment of its credential, or cannot be checked
    /// against it (privatedata-spec 5A.2): the issuance fails, and nothing of the response is
    /// stored.
    #[error(transparent)]
    Seed(#[from] super::seeds::SeedError),
    /// The wallet offered a key and the issuer answered plain (§7.3:
    /// the issuer MUST encrypt when a key was offered). The P0.6
    /// verification found the Go engine accepts this; the Rust core
    /// follows the spec and refuses — the vectors pin the decision.
    #[error("oid4vci: plain response after the encryption key was offered")]
    PlainAfterKeyOffered,
    /// The encrypted response could not be decrypted.
    #[error("oid4vci: response decrypt failed: {0}")]
    Decrypt(String),
    /// The issuer answered `invalid_nonce` (or an error body carrying a
    /// refreshed `c_nonce`): retry once with a fresh nonce.
    #[error("oid4vci: invalid_nonce from the credential endpoint")]
    InvalidNonce {
        /// The `c_nonce` from the error body, when the issuer sent one.
        c_nonce: Option<String>,
    },
}

/// The DPoP binding of a resource request (the credential request),
/// when the token the AS issued is DPoP-bound (RFC 9449 §4.3): a fresh
/// proof over the credential endpoint, with `ath` bound to the token.
pub struct ResourceDpop<'a> {
    /// The flow the request belongs to (the client-held proof ask).
    pub flow_id: &'a str,
    /// The device key to sign with, when the flow names one — a
    /// renewal reuses the key its refresh_token was bound to.
    pub key_id: Option<&'a str>,
    /// The flow's DPoP key — the same key that proved the token request.
    pub key: &'a super::dpop::DpopKey,
    /// The negotiated algorithms (RFC 9449 §5.1) the client-held proof
    /// may use — the intersection of the AS's
    /// `dpop_signing_alg_values_supported` and the wallet's preference,
    /// most preferred first; empty when the AS publishes no list
    /// (unconstrained, issue #404). A host proof that matches none of
    /// them is a flow error: the token is already bound to the key that
    /// proved the token request.
    pub algorithms: &'a [super::key_algorithm::KeyAlgorithm],
    /// The Rng port (the proof's `jti`).
    pub rng: &'a dyn engine_ports::Rng,
    /// The Clock port's now (the proof's `iat`).
    pub now_unix: i64,
    /// The server-provided DPoP nonce (RFC 9449 §8), captured from the
    /// token response: the resource request's proof carries it.
    pub dpop_nonce: Option<&'a str>,
}

/// The auxiliary inputs of the credential request: the response-
/// encryption offer and the DPoP binding, both optional.
#[derive(Default)]
pub struct CredentialRequestAux<'a> {
    /// The negotiated response encryption with the wallet's ephemeral
    /// key, when the issuer supports it.
    pub encryption: Option<&'a super::encryption::NegotiatedResponseEncryption>,
    /// The DPoP binding, when the token is DPoP-bound.
    pub dpop: Option<ResourceDpop<'a>>,
    /// The reissuance kid: a renewal's proof is signed with the
    /// EXISTING keypair the issuer knows (ARF ISSU_65 same-key
    /// re-signing) — the key id on the host's sign ask.
    pub reissuance_kid: Option<&'a str>,
    /// The advertised `to_issuer` auxiliary-data entries the wallet can
    /// send (Credential Auxiliary Data v0.1 §6): verbatim, riding the
    /// proof JWT's `auxiliary_data` member — the engine places them
    /// (it builds the TBS), so no opening can enter by construction.
    pub auxiliary_data_to_issuer: &'a [serde_json::Value],
    /// The advertised `to_wallet` entries, verbatim, so the client can
    /// check its response against them (§7.2).
    pub auxiliary_data_to_wallet: &'a [serde_json::Value],
    /// The `to_wallet` `commitment` entries every response object of
    /// `credentials` must carry with its `opening` (§7.1).
    pub auxiliary_data_expected: &'a [serde_json::Value],
    /// The `psc` holder commitment the `jwt` proofs carry as `org.siros.psc`.
    pub psc: Option<&'a super::privatedata::Psc>,
    /// The proofs must be `jwt` proofs: a `psc` claim and a `claim_value` entry
    /// travel in no Key Attestation (Credential Auxiliary Data §4.2).
    pub jwt_only: bool,
    /// The response delivers a secret to the wallet, so a request that cannot be
    /// encrypted fails.
    pub delivers_secret: bool,
    /// The wallet's key algorithms, most preferred first (#272); the default (ES256, then
    /// ES384) when `None`.
    pub key_preference: Option<&'a super::key_algorithm::KeyPreference>,
    /// The wallet's proof types, most preferred first; `jwt` alone when `None`.
    pub proof_types: Option<&'a super::proof_type::ProofTypePreference>,
    /// The Clock port's now (the proof's `iat`).
    pub now_unix: i64,
    /// The deployment's request-encryption policy.
    pub request_encryption: super::encryption::RequestEncryptionPolicy,
}

/// Requests a credential from the issuer's credential endpoint, with the
/// key proofs the host signed and the access token.
///
/// The proof is a JWT the host signs over the `proof_tokens` the engine
/// builds: the JWT header + payload for the issuer's `nonce` and
/// `credential_issuer` audience. The engine builds the to-be-signed input
/// and asks the host through `Host::request_sign`; the host signs with the
/// key the credential is bound to.
#[allow(clippy::too_many_arguments)] // the credential request's explicit context; a bundle would hide the flow id the e2e found
pub async fn request_credential(
    http: &dyn HttpClient,
    host: &dyn Host,
    metadata: &IssuerMetadata,
    token: &TokenResponse,
    configuration_id: &str,
    flow_id: &str,
    aux: Option<&CredentialRequestAux<'_>>,
    nonce: Option<&str>,
) -> Result<CredentialResponse, CredentialError> {
    // `flow_id` is the RUNNING flow's id: the host asks below name it as
    // their child flows' parent, and `host` asks the client of the flow's
    // session. A constant here would name a flow the client never
    // started.
    let encryption = aux.and_then(|aux| aux.encryption);
    let dpop = aux.and_then(|aux| aux.dpop.as_ref());
    // Build the proof's to-be-signed input: a JWT with the `nonce` and
    // the `credential_issuer` audience (OpenID4VCI §7.5, JWT proof).
    let mut proof_payload = serde_json::json!({
        "iss": metadata.credential_issuer,
        "aud": metadata.credential_issuer,
        "iat": aux.map(|aux| aux.now_unix).unwrap_or_default(),
        "nonce": nonce.unwrap_or_default(),
    });
    // The advertised to_issuer entries ride the proof (§6): the engine
    // places them verbatim — it builds the TBS, so a secret can never
    // enter (the parse already refused an opening in the advertisement,
    // and the host signs what the engine built, byte for byte).
    let to_issuer = aux.map(|aux| aux.auxiliary_data_to_issuer).unwrap_or(&[]);
    if !to_issuer.is_empty() {
        if let Some(object) = proof_payload.as_object_mut() {
            object.insert(
                "auxiliary_data".to_owned(),
                serde_json::Value::Array(to_issuer.to_vec()),
            );
        }
    }
    // The SIROS holder commitment: every proof carries `org.siros.psc`.
    if let Some(psc) = aux.and_then(|aux| aux.psc) {
        if let Some(object) = proof_payload.as_object_mut() {
            object.insert(
                super::privatedata::PSC_CLAIM.to_owned(),
                Value::String(psc.as_str().to_owned()),
            );
        }
    }
    // The proof header identifies the signing key (OpenID4VCI 1.0
    // §7.5.1: exactly one of `jwk`, `kid`, or `x5c` — the unregistered
    // device key travels as the `jwk`, with the RFC 7638 thumbprint as
    // its `kid` — the SDK's `jose.calculateJwkThumbprint(jwk,
    // "sha256")` convention). Keys live in the app; the host answers
    // with the public JWK only. A host that cannot answer keeps the
    // bare header (the legacy shape).
    //
    // RESTORED 2026-11-17 (the #11 merge sweep's third instance —
    // found via the conformance suite): the sweep also took the batch
    // proof loop and, fatally for every issuance, the `answer_kid`
    // threading. The header's jwk names the key the signing-key ask
    // returned; the sign ask MUST name that same kid back — a host
    // routes sign asks by kid (the mini host, the SDK adapters), so
    // without the threading the host signs with its default key while
    // the header claims another: the suite's issuer answers 401
    // `invalid_proof: JWT signature validation failed` on every
    // credential request (the v0.2.19 conformance HAR, both variants,
    // all modules).
    //
    // The batch size (OID4VCI §E.1): how many proofs this request carries —
    // `batch_size` from the issuer metadata, 1 when the issuer advertises none
    // (or ≤1). The suite's batch-credential-issuance module requires the
    // proofs count to match the batch it granted (found driving it: one
    // proof read as "batch issuance behavior cannot be evaluated"). The
    // `jwt` proof type is one proof per credential; a single `attestation`
    // proof covers the whole batch (the Go engine's rule).
    let batch_size: usize = metadata
        .batch_credential_issuance
        .as_ref()
        .map(|batch| batch.batch_size.max(1) as usize)
        .unwrap_or(1);
    // The proof type (OpenID4VCI 1.0 Appendix F): the wallet's most preferred one that the
    // configuration lists. A `jwt` proof per credential (F.1), or one `attestation` of the whole
    // batch's keys (F.3).
    let configuration = metadata
        .credential_configurations
        .get(configuration_id)
        .unwrap_or(&serde_json::Value::Null);
    let default_proof_types = super::proof_type::ProofTypePreference::default();
    let preference = match aux.is_some_and(|aux| aux.jwt_only) {
        true => &default_proof_types,
        false => aux
            .and_then(|aux| aux.proof_types)
            .unwrap_or(&default_proof_types),
    };
    let proof_type = preference
        .negotiate(configuration)
        .map_err(|err| CredentialError::ProofType(err.to_string()))?;
    let default_preference = super::key_algorithm::KeyPreference::default();
    let key_preference = aux
        .and_then(|aux| aux.key_preference)
        .unwrap_or(&default_preference);
    let mut proof_keys = Vec::new();
    let proofs = match proof_type {
        super::proof_type::ProofType::Attestation => {
            let attestation = attestation_proof(
                host,
                &AttestationAsk {
                    metadata,
                    configuration_id,
                    configuration,
                    flow_id,
                    nonce: nonce.filter(|nonce| !nonce.is_empty()),
                    count: batch_size,
                    key_preference,
                    to_issuer,
                },
            )
            .await?;
            let proofs = serde_json::json!({ "attestation": [attestation.as_str()] });
            proof_keys = attestation.into_keys();
            proofs
        }
        super::proof_type::ProofType::Jwt => {
            // The proof's algorithm (#272): the wallet's most preferred one that the
            // configuration's `proof_signing_alg_values_supported` names (Appendix F.1).
            // A configuration that accepts none of them is refused, never answered with
            // another algorithm.
            let algorithm = key_preference
                .proof_algorithm(configuration)
                .map_err(|err| CredentialError::ProofAlgorithm(err.to_string()))?;
            let mut proofs: Vec<String> = Vec::with_capacity(batch_size);
            for i in 0..batch_size {
                let mut proof_header = serde_json::json!({
                    "typ": "openid4vci-proof+jwt",
                    "alg": algorithm.jose_name(),
                });
                // The batch rule (batch_size > 1): every proof in a batch binds to
                // a FRESH key — two proofs over the same key link the credentials
                // to each other (SDJWT-10.1, the suite's
                // VCIEnsureProofKeysAreDistinct: "Two proofs in the credential
                // request prove possession of the same key; each credential in a
                // batch must be bound to a fresh key so verifiers cannot link
                // them"). A single proof (batch_size 1 — every ordinary issuance
                // runs this loop too) keeps the flow's device key; a batch
                // renewal's first proof keeps its named reissuance kid — THE key
                // the credential must bind to.
                let fresh =
                    batch_size > 1 && !(i == 0 && aux.and_then(|aux| aux.reissuance_kid).is_some());
                // The kid of the key the proof header carries — a fresh key's
                // answer names it; thread it into the sign ask so the host signs
                // with the very key it handed over.
                let mut answer_kid = aux.and_then(|aux| aux.reissuance_kid).map(str::to_owned);
                // A host that exposes no signing key answers `Unsupported`, and a holder that
                // offers none answers `Declined`. The proof header then names no key, as on
                // `main`. Every other failure is the issuance's.
                let answer = match host
                    .request_signing_key(engine_ports::SigningKeyParams {
                        flow_id: flow_id.to_owned(),
                        // go-wallet-backend#558's twin: the configuration this key
                        // is for, so the client pairs it with the completion entry
                        // carrying the same id.
                        credential_configuration_id: Some(configuration_id.to_owned()),
                        key_id: aux.and_then(|aux| aux.reissuance_kid).map(str::to_owned),
                        fresh,
                        algorithm: algorithm.jose_name().to_owned(),
                    })
                    .await
                {
                    Ok(answer) => Some(answer),
                    Err(
                        engine_ports::HostError::Unsupported | engine_ports::HostError::Declined,
                    ) => None,
                    Err(err) => return Err(CredentialError::SigningKey(err.to_string())),
                };
                if let Some(answer) = answer {
                    // The host answers a key of the asked algorithm, or none: a key of
                    // another would sign a proof its header misnames.
                    let named_key = answer.jwk.get("kty").is_some();
                    if named_key
                        && super::key_algorithm::KeyAlgorithm::of_jwk(&answer.jwk)
                            != Some(algorithm)
                    {
                        return Err(CredentialError::ProofAlgorithm(format!(
                            "the host answered a key that is not {}",
                            algorithm.jose_name()
                        )));
                    }
                    // The public JWK rides the header with its thumbprint
                    // `kid`; a JWK whose kid cannot be derived refuses the
                    // request — never a proof whose key is named by an empty
                    // string (#350).
                    let public_jwk = public_jwk_for_header(&answer.jwk)?;
                    if let Some(kid) = answer.jwk.get("kid").and_then(Value::as_str) {
                        answer_kid = Some(kid.to_owned());
                    }
                    if let Some(thumbprint) = public_jwk.get("kid").and_then(Value::as_str) {
                        proof_keys.push(ProofKey {
                            thumbprint: thumbprint.to_owned(),
                            key_id: answer_kid.clone(),
                        });
                    }
                    if let Some(header) = proof_header.as_object_mut() {
                        header.insert("jwk".to_owned(), public_jwk);
                    }
                }
                let input = SigningInput::new(&proof_header, &proof_payload)
                    .map_err(|err| CredentialError::Proofs(err.to_string()))?;
                let sign_result = host
                    .request_sign(engine_ports::SignParams {
                        flow_id: flow_id.to_owned(),
                        purpose: engine_ports::SignPurpose::KeyProof,
                        to_sign: input.to_sign(),
                        // go-wallet-backend#558's twin: this proof is one
                        // configuration's credential.
                        credential_configuration_id: Some(configuration_id.to_owned()),
                        key_id: answer_kid,
                        algorithm: algorithm.jose_name().to_owned(),
                    })
                    .await
                    .map_err(|err| CredentialError::Proofs(err.to_string()))?;
                proofs.push(input.finish(sign_result));
            }

            serde_json::json!({ "jwt": proofs })
        }
    };

    // Build the credential request body. OID4VCI 1.0 §7.5: `proofs` is
    // an object keyed by the proof type, its value the array of proofs
    // of that type — `{"jwt": ["..."]}` (the single `proof` member was
    // the pre-1.0 drafts' shape, and the draft-era array of
    // `{proof_type, jwt}` objects is not the 1.0 form either). And §6:
    // when the AS granted credential identifiers in response to our
    // authorization_details, the Credential Request names one of those
    // INSTEAD of the configuration id — an issuer that honours
    // authorization_details rejects the pair.
    let mut request_body = serde_json::json!({
        "credential_configuration_id": configuration_id,
        "proofs": proofs,
    });
    if let Some(identifier) = super::auth_params::granted_credential_identifier(
        token.authorization_details.as_ref(),
        configuration_id,
    ) {
        let Some(body) = request_body.as_object_mut() else {
            return Err(CredentialError::NotJson);
        };
        body.remove("credential_configuration_id");
        body.insert(
            "credential_identifier".to_owned(),
            Value::String(identifier),
        );
    }

    // The credential endpoint: the metadata's member when it carries
    // one (the P0.6-verified Go behaviour — never a constructed path
    // when the metadata named it), else the constructed fallback.
    let credential_endpoint = if metadata.credential_endpoint.is_empty() {
        format!(
            "{}/credential",
            metadata.credential_issuer.trim_end_matches('/'),
        )
    } else {
        metadata.credential_endpoint.clone()
    };

    // The DPoP binding (RFC 9449 §4.3): a DPoP-bound token authorizes
    // with the DPoP scheme, and the request carries a fresh proof with
    // `ath` bound to the token.
    let dpop_token = token.token_type.eq_ignore_ascii_case("DPoP");
    let authorization = if dpop_token {
        format!("DPoP {}", token.access_token)
    } else {
        format!("Bearer {}", token.access_token)
    };

    // The DPoP nonce retry loop (RFC 9449 §8.1): the resource server
    // may demand its own nonce — the token response's nonce binds the
    // AS, not the credential endpoint — answering 401
    // `use_dpop_nonce` with a fresh `DPoP-Nonce` header. The proof is
    // rebuilt with the fresh nonce and the request retried once; a
    // second demand is terminal (the status check below reports it).
    let mut dpop_nonce = dpop.and_then(|dpop| dpop.dpop_nonce).map(str::to_owned);
    let mut response: Option<engine_ports::HttpResponse> = None;
    // The response key the sent body offers: a request that cannot be encrypted drops an optional
    // one (§8.2), and its response then arrives plain.
    let mut offered = encryption;
    for attempt in 0..2 {
        // §11.3 request-body encryption: the issuer's
        // `credential_request_encryption` key set. When published, the
        // Credential Request IS a JWE to the issuer's key (the `kid`
        // naming it, the `enc` from its supported list) — Spherity's
        // issuer enforces it alongside a response-encryption offer
        // ("to prevent the response-encryption key from being
        // substituted by an attacker", their `invalid_encryption_parameters`
        // refusal of the plain request).
        //
        // The wire content type follows the body: `application/jwt` for
        // the JWE (§11.3's form), `application/json` for the plain body.
        // The `encryption_required` flag (§11.3): a config that demands
        // encryption but cannot be satisfied (no key, no negotiable pair)
        // FAILS the request — never the plain body the issuer would
        // refuse; when not required, an unusable config softens to the
        // plain body (the issuer takes it or leaves it).
        let request = super::encryption::request_body(
            metadata,
            &request_body,
            super::encryption::RequestEncryptionNeed {
                policy: aux.map(|aux| aux.request_encryption).unwrap_or_default(),
                delivers_secret: aux.is_some_and(|aux| aux.delivers_secret),
            },
            // The encryption offer (§8.2): the negotiated alg/enc and the wallet's public key.
            // When offered, the issuer MUST encrypt the response.
            encryption,
        )?;
        offered = encryption.filter(|_| request.offers_response_key);

        let mut headers = vec![
            ("content-type".to_owned(), request.content_type.to_owned()),
            ("accept".to_owned(), "application/json".to_owned()),
            ("authorization".to_owned(), authorization.clone()),
        ];
        if dpop_token {
            if let Some(dpop) = dpop {
                // A resource request's proof (RFC 9449 §4.3): the token
                // is DPoP-bound to the key that proved the token request,
                // so a client-held proof that matches none of the
                // negotiated algorithms is a flow error — never a
                // silent switch to the engine-held key, which would
                // break the binding (issue #404).
                let proof = super::dpop::resource_proof_for(
                    host,
                    Some(dpop.key),
                    super::dpop::ProofRequest {
                        flow_id: dpop.flow_id,
                        key_id: dpop.key_id,
                        htm: "POST",
                        htu: &credential_endpoint,
                        access_token: Some(&token.access_token),
                        nonce: dpop_nonce.as_deref(),
                        algorithms: dpop.algorithms,
                        rng: dpop.rng,
                        now_unix: dpop.now_unix,
                    },
                )
                .await
                .map_err(|err| CredentialError::ProofAlgorithm(err.to_string()))?;
                if let Some(proof) = proof {
                    headers.push(("DPoP".to_owned(), proof));
                }
            }
        }

        let sent = http
            .send(HttpRequest {
                method: "POST".to_owned(),
                url: credential_endpoint.clone(),
                headers,
                body: request.bytes,
                purpose: FetchPurpose::Credential,
                max_response_bytes: MAX_CREDENTIAL_BYTES,
                redirects: RedirectPolicy::None,
                allow_plaintext: false,
                timeout_ms: 30_000,
            })
            .await
            .map_err(|err| {
                // Issue #72's diagnostics: the transport failure's class.
                eprintln!(
                    "engine: credential POST to {} failed: {}",
                    credential_endpoint,
                    match &err {
                        HttpError::Refused => "refused".to_owned(),
                        HttpError::Transport(detail) => format!("transport {detail}"),
                    }
                );
                match err {
                    HttpError::Refused => {
                        CredentialError::Fetch("refused by the adapter".to_owned())
                    }
                    HttpError::Transport(detail) => CredentialError::Fetch(detail),
                }
            })?;

        // A conflict is terminal even when the response also demands a DPoP nonce: it is
        // never retried, never hidden (go-wallet-backend `relayPSCConflict`).
        if attempt == 1 || !super::dpop::is_dpop_nonce_error(&sent) || conflict(&sent).is_some() {
            response = Some(sent);
            break;
        }
        // The fresh nonce for the retried proof.
        dpop_nonce = super::dpop::dpop_nonce_from_response(&sent);
    }
    let response = match response {
        Some(response) => response,
        // Unreachable: the last attempt always stores its response
        // before it breaks.
        None => {
            return Err(CredentialError::Fetch(
                "the endpoint never answered".to_owned(),
            ))
        }
    };

    // Issue #72's diagnostics: the stall point (the engine went silent between
    // the proof and the POST on a v0.2.28 phone scan). The outcome lines name
    // the path taken; nothing of the request or response content. Placed
    // BEFORE the non-200 branch: a refusal (the missing-attestation 400 of
    // the lost-ask scan) logs its status too, not only the 200 path.
    eprintln!(
        "engine: credential response for {} answered {} (encrypted={})",
        configuration_id,
        response.status,
        super::encryption::is_encrypted_response("", &response.body)
    );
    // The diagnostic body log (issue #72's round 2): a refusal's ERROR BODY —
    // the issuer's own error text (`invalid_proof`, `invalid_request` …) —
    // is the only tellable statement of WHY the issuer refused, and a
    // refusal's body carries no credential material (the credentials ride
    // 200 responses). Opt-in: `ENGINE_LOG_REFUSAL_BODIES=1` names the
    // diagnostic deployments; the default refuses to log anything.
    if response.status != 200
        && std::env::var("ENGINE_LOG_REFUSAL_BODIES")
            .map(|v| v == "1")
            .unwrap_or(false)
    {
        // The first 256 bytes only, and only of a REFUSAL (the credentials
        // ride 200 responses, never here).
        let head: &[u8] = response.body.get(..256).unwrap_or(&response.body);
        eprintln!(
            "engine: credential refusal body for {}: {}",
            configuration_id,
            String::from_utf8_lossy(head)
        );
    }
    // OpenID4VCI 1.0 §8.3: a Credential Response answers 200 with the credentials, or 202 when the
    // issuer defers them. Any other status is a Credential Error Response (§8.3.1).
    if response.status != 200 && response.status != 202 {
        // The flow error is the caller's to send (the Go engine deliberately does not send one
        // from the request helper).
        if let Some(conflict) = conflict(&response) {
            return Err(conflict);
        }
        let body: serde_json::Value =
            serde_json::from_slice(&response.body).unwrap_or(serde_json::Value::Null);
        if let Some(retry) = nonce_retry(&body) {
            return Err(retry);
        }
        return Err(CredentialError::Status(response.status));
    }

    let was_encrypted = super::encryption::is_encrypted_response("", &response.body);
    // The deferred acceptance (OpenID4VCI 1.0 §8.3): 202 with a `transaction_id`, which the caller
    // polls the deferred credential endpoint with. The opened body takes `main`'s nonce rule
    // first, so a 202 that refreshes `c_nonce` retries. A 202 without a `transaction_id` stays an
    // error.
    if response.status == 202 {
        let body: Value = opened(
            host,
            flow_id,
            configuration_id,
            offered,
            &response.body,
            was_encrypted,
        )
        .await?;
        if let Some(retry) = nonce_retry(&body) {
            return Err(retry);
        }
        let mut deferred: CredentialResponse =
            serde_json::from_value(body).map_err(|_| CredentialError::NotJson)?;
        deferred.encrypted = was_encrypted;
        deferred.proof_keys = proof_keys;
        return match deferred.transaction_id {
            Some(_) => Ok(deferred),
            None => Err(CredentialError::Status(response.status)),
        };
    }
    let mut credential_response: CredentialResponse = opened(
        host,
        flow_id,
        configuration_id,
        offered,
        &response.body,
        was_encrypted,
    )
    .await?;
    // The encrypted-arrival flag (issue #59): the completion's
    // per-result `credential_response_encrypted` reads it.
    credential_response.encrypted = was_encrypted;
    credential_response.proof_keys = proof_keys;

    settled(
        credential_response,
        was_encrypted,
        aux.map(|aux| aux.auxiliary_data_expected).unwrap_or(&[]),
    )
}

/// The response as the completion reads it, the Credential Response's and the Deferred
/// Credential Response's alike (OpenID4VCI 1.0 §8.3, §9.2): the first object of `credentials`
/// filled in, and the checks of what a secret delivery needs.
///
/// # Errors
///
/// [`CredentialError::PlainSecret`] for a plain response that carries a secret,
/// [`CredentialError::AuxiliaryDataMissing`] for a `to_wallet` entry of `expected` missing, and
/// [`CredentialError::Seed`] for a seed that does not open its credential's commitment.
pub(super) fn settled(
    credential_response: CredentialResponse,
    was_encrypted: bool,
    expected: &[Value],
) -> Result<CredentialResponse, CredentialError> {
    // The batch shape's credential: the first entry (this request was for
    // one configuration). See the field's doc comment.
    let credential_response = if credential_response.credential.is_none() {
        let mut filled = credential_response.clone();
        if let Some(entry) = filled.credentials.first() {
            filled.credential = entry.credential.clone();
            if filled.notification_id.is_none() {
                filled.notification_id = entry.notification_id.clone();
            }
        }
        filled
    } else {
        credential_response
    };
    let mut credential_response = credential_response;
    if credential_response.auxiliary_data.is_none() {
        credential_response.auxiliary_data = credential_response
            .credentials
            .first()
            .and_then(|entry| entry.auxiliary_data.clone());
    }

    // The plain-secret check (privatedata-spec 5A.2: "The wallet or its OpenID4VCI client MUST
    // refuse a plain (unencrypted) response that carries [a Secret Value] … This applies to the
    // Deferred Credential Response as well."). A secret arrives in one of these members, and a
    // plain response that carries any of them refuses, whether the configuration advertised it
    // or not:
    // - the response-level `credential_metadata`: its `auxiliary_data` (privatedata-spec 5A.1)
    //   or the legacy `org.siros.secret_seed`;
    // - the response's own `auxiliary_data`, the single-credential shape, which the completion
    //   relays;
    // - each object of `credentials` (Credential Auxiliary Data §7).
    // An encrypted response carries them as the to_wallet plan expects.
    if !was_encrypted {
        let plain_secret = credential_response
            .credential_metadata
            .as_ref()
            .is_some_and(|metadata| {
                super::auxiliary::has_auxiliary_data_member(metadata)
                    || super::privatedata::delivers_secret_seed(metadata)
            })
            || credential_response.auxiliary_data.is_some()
            || credential_response
                .credentials
                .iter()
                .any(|entry| entry.auxiliary_data.is_some());
        if plain_secret {
            return Err(CredentialError::PlainSecret);
        }
    }

    // §7.1: each `to_wallet` commitment entry the configuration lists comes with
    // each credential, at its location, with its `opening`. A deferred
    // acceptance carries no credential yet.
    if !expected.is_empty() && credential_response.transaction_id.is_none() {
        let complete = !credential_response.credentials.is_empty()
            && credential_response.credentials.iter().all(|entry| {
                expected
                    .iter()
                    .all(|listed| carries(entry.auxiliary_data.as_ref(), listed))
            });
        if !complete {
            return Err(CredentialError::AuxiliaryDataMissing);
        }
    }

    // privatedata-spec 5A.2: each seed opens its credential's commitment before the host
    // receives it.
    super::seeds::check(&credential_response)?;

    Ok(credential_response)
}

/// Checks each `format` that `response` carries against `configuration`, the format of the
/// configuration the request named. OpenID4VCI 1.0's Credential Response (§8.3) and Deferred
/// Credential Response (§9.2) carry none. A draft-era issuer sends one beside the credential, or
/// in each object of `credentials`.
///
/// # Errors
///
/// [`CredentialError::FormatMismatch`] for the first `format` that differs from `configuration`.
pub(super) fn check_format(
    response: &CredentialResponse,
    configuration: &str,
) -> Result<(), CredentialError> {
    let mut carried = response.format.iter().chain(
        response
            .credentials
            .iter()
            .filter_map(|entry| entry.format.as_ref()),
    );
    match carried.find(|format| *format != configuration) {
        Some(format) => Err(CredentialError::FormatMismatch {
            configuration: configuration.to_owned(),
            response: format.clone(),
        }),
        None => Ok(()),
    }
}

/// Whether a response object's `auxiliary_data` holds the listed `to_wallet`
/// entry: one of its type, at its location, with a string `opening` (§4.1, §7).
fn carries(entries: Option<&Value>, listed: &Value) -> bool {
    let location = |entry: &Value| {
        (
            entry.get("type").cloned(),
            entry.get("path").cloned(),
            entry.get("value_digest").cloned(),
        )
    };
    entries.and_then(Value::as_array).is_some_and(|entries| {
        entries.iter().any(|entry| {
            location(entry) == location(listed)
                && entry.get("opening").is_some_and(Value::is_string)
        })
    })
}

/// The issuer's conflict, when the error response is one: the SIROS `psc`
/// conflict, or Credential Auxiliary Data's `auxiliary_data_conflict` (§6.5).
/// Retrying never helps; the issuer resolves it out of band.
fn conflict(response: &engine_ports::HttpResponse) -> Option<CredentialError> {
    if let Some(message) = super::privatedata::psc_conflict(response.status, &response.body) {
        return Some(CredentialError::PscConflict(message));
    }
    let body: Value = serde_json::from_slice(&response.body).ok()?;
    (response.status == 400
        && body.get("error").and_then(Value::as_str) == Some("auxiliary_data_conflict"))
    .then_some(CredentialError::AuxiliaryDataConflict)
}

/// What an `attestation` key proof asks of the host.
struct AttestationAsk<'a> {
    metadata: &'a IssuerMetadata,
    configuration_id: &'a str,
    configuration: &'a Value,
    flow_id: &'a str,
    nonce: Option<&'a str>,
    count: usize,
    key_preference: &'a super::key_algorithm::KeyPreference,
    to_issuer: &'a [Value],
}

/// The `attestation` key proof (OpenID4VCI 1.0 Appendix F.3): the host's Key Attestation of
/// `count` fresh keys of the wallet's most preferred algorithm, checked against the ask.
async fn attestation_proof(
    host: &dyn Host,
    ask: &AttestationAsk<'_>,
) -> Result<super::key_attestation::KeyAttestation, CredentialError> {
    let algorithm = ask
        .key_preference
        .algorithms()
        .first()
        .copied()
        .ok_or_else(|| {
            CredentialError::ProofAlgorithm("the wallet names no key algorithm".to_owned())
        })?;
    let proof_type = ask
        .configuration
        .get("proof_types_supported")
        .and_then(|types| types.get("attestation"));
    // OpenID4VCI 1.0 Appendix F.3, §12.2.4: `proof_signing_alg_values_supported` is an array of
    // case sensitive strings.
    let signing_algorithms: Option<Vec<String>> = match proof_type
        .and_then(|proof_type| proof_type.get("proof_signing_alg_values_supported"))
    {
        None => None,
        Some(member) => Some(
            member
                .as_array()
                .and_then(|names| {
                    names
                        .iter()
                        .map(|name| name.as_str().map(str::to_owned))
                        .collect::<Option<Vec<_>>>()
                })
                .ok_or_else(|| {
                    CredentialError::ProofType(format!(
                        "the attestation proof type's proof_signing_alg_values_supported is no array of strings: {member}"
                    ))
                })?,
        ),
    };
    let answer = host
        .request_key_attestation(engine_ports::KeyAttestationParams {
            flow_id: ask.flow_id.to_owned(),
            credential_configuration_id: ask.configuration_id.to_owned(),
            credential_issuer: ask.metadata.credential_issuer.clone(),
            nonce: ask.nonce.map(str::to_owned),
            count: ask.count,
            algorithm: algorithm.jose_name().to_owned(),
            key_attestations_required: proof_type
                .and_then(|proof_type| proof_type.get("key_attestations_required"))
                .cloned(),
            auxiliary_data: ask.to_issuer.to_vec(),
        })
        .await
        .map_err(|err| CredentialError::Proofs(err.to_string()))?;
    super::key_attestation::KeyAttestation::parse(
        &answer.key_attestation,
        &super::key_attestation::Asked {
            nonce: ask.nonce,
            count: ask.count,
            algorithm,
            signing_algorithms: signing_algorithms.as_deref(),
            auxiliary_data: ask.to_issuer,
        },
    )
    .map_err(|err| CredentialError::Proofs(err.to_string()))
}

/// Requests the credential with the `invalid_nonce` retry-once loop.
///
/// The P0.6-verified behaviour (the Go engine's `retries <= 1` loop):
/// - The initial nonce comes from the issuer's nonce endpoint (§7) when
///   the metadata advertises one, falling back to the token's `c_nonce`.
/// - On `invalid_nonce` (or an error body carrying a refreshed `c_nonce`),
///   the fresh nonce comes from the endpoint first, then the body's
///   `c_nonce`; the proofs are re-requested and the request retried once.
/// - A second `invalid_nonce` is terminal, with the underlying error.
#[allow(clippy::too_many_arguments)] // the credential request's explicit context; a bundle would hide the flow id the e2e found
pub async fn request_credential_with_retry(
    http: &dyn HttpClient,
    host: &dyn Host,
    metadata: &IssuerMetadata,
    token: &TokenResponse,
    configuration_id: &str,
    flow_id: &str,
    aux: Option<&CredentialRequestAux<'_>>,
    initial_nonce: Option<&str>,
) -> Result<CredentialResponse, CredentialError> {
    // The initial nonce: the endpoint first (§7), then the token's c_nonce.
    let mut nonce = resolve_nonce(http, host, metadata, aux, initial_nonce).await;

    for retry in 0..=1 {
        // The retry re-sends the same encryption offer and DPoP binding
        // (a fresh proof, the same key) — P0.6.
        match request_credential(
            http,
            host,
            metadata,
            token,
            configuration_id,
            flow_id,
            aux,
            nonce.as_deref(),
        )
        .await
        {
            Ok(response) => return Ok(response),
            Err(CredentialError::InvalidNonce { c_nonce }) if retry == 0 => {
                // The fresh nonce: the endpoint first, then the body's
                // c_nonce (the legacy fallback).
                nonce = resolve_nonce(http, host, metadata, aux, c_nonce.as_deref()).await;
                if nonce.is_none() {
                    return Err(CredentialError::InvalidNonce { c_nonce });
                }
                continue;
            }
            Err(CredentialError::InvalidNonce { c_nonce }) => {
                // Terminal after the retry: surface the underlying error.
                return Err(CredentialError::InvalidNonce { c_nonce });
            }
            Err(other) => return Err(other),
        }
    }

    Err(CredentialError::Status(0))
}

/// Resolves the nonce: the issuer's nonce endpoint first (§7), then the
/// fallback from the token response or the error body.
async fn resolve_nonce(
    http: &dyn HttpClient,
    host: &dyn Host,
    metadata: &IssuerMetadata,
    aux: Option<&CredentialRequestAux<'_>>,
    fallback: Option<&str>,
) -> Option<String> {
    if let Some(endpoint) = metadata.nonce_endpoint.as_deref().filter(|e| !e.is_empty()) {
        if let Ok(fresh) = super::nonce::fetch_nonce(http, host, endpoint, aux).await {
            return Some(fresh);
        }
    }
    fallback.filter(|n| !n.is_empty()).map(str::to_owned)
}

/// The public JWK as a proof header carries it: the public members
/// only (no private material ever crosses the port boundary twice),
/// the RFC 7638 thumbprint as the `kid` (no `key_ops` - the Go engine's
/// verification) — the SDK's proof-header shape. A JWK whose thumbprint
/// cannot be derived refuses the request: the `kid` names the key, and
/// a name the engine cannot compute is an error, never an empty
/// string (#350).
fn public_jwk_for_header(jwk: &Value) -> Result<Value, CredentialError> {
    let Some(object) = jwk.as_object() else {
        return Ok(jwk.clone());
    };
    // The private members (RFC 7518 §6) never ride a proof header.
    const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "k", "oth"];
    let public: serde_json::Map<String, Value> = object
        .iter()
        .filter(|(name, _)| !PRIVATE.contains(&name.as_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let mut jwk = Value::Object(public);
    let kid = rfc7638_thumbprint(&jwk)?;
    // The members are inserted, never indexed into: the JWK is an
    // object by construction, and indexing panics.
    if let Some(object) = jwk.as_object_mut() {
        object.insert("kid".to_owned(), Value::String(kid));
        // No `key_ops` (RFC 7517 §4) in a PROOF header's JWK: the Go engine's
        // wallet-generated proofs carry the bare JWK + kid, and `key_ops:
        // ["verify"]` on a key that is SIGNING is semantically contradictory
        // (a strict issuer rejects the proof - found driving the GDC
        // issuance: the credential endpoint answered 400). The #11 merge
        // sweep restored the pre-drive `key_ops` insert with its conflict
        // resolution (the branch predated 1b78321); removed again
        // 2026-11-17 with the rest of the sweep's casualties here.
    }
    Ok(jwk)
}

/// The RFC 7638 JWK thumbprint (SHA-256, base64url): the hash of the
/// canonical JSON built from the key type's required members only, in
/// lexicographic order, with no whitespace — the SDK's
/// `jose.calculateJwkThumbprint(jwk, "sha256")` convention. The `kid`
/// is always this thumbprint, never a random or conventional name.
///
/// The members are siros-mdoc's [`siros_mdoc::Thumbprint`]'s — EC,
/// RSA and `oct` (RFC 7638 §3.2), OKP (RFC 8037 §2) and AKP (RFC 9964 §6,
/// the ML-DSA thumbprint, #351) — and a JWK has this thumbprint only when
/// its key type's members are named and every one of them is present.
/// Anything else refuses: the `kid` is data, and a key the engine
/// cannot name must fail the request, never carry an empty string for
/// a `kid` (#350).
pub(super) fn rfc7638_thumbprint(jwk: &Value) -> Result<String, CredentialError> {
    let thumbprint = siros_mdoc::Thumbprint::of_text(&jwk.to_string())
        .map_err(|fault| CredentialError::Thumbprint(fault.to_string()))?;
    Ok(jose_rs::base64url::encode(thumbprint.as_bytes()))
}

/// The P0.6-verified rule, `main`'s: a body that carries `error` `invalid_nonce`, or any refreshed
/// `c_nonce`, asks the caller to retry with a fresh nonce. `None` for another body.
fn nonce_retry(body: &Value) -> Option<CredentialError> {
    let c_nonce = body
        .get("c_nonce")
        .and_then(Value::as_str)
        .filter(|n| !n.is_empty())
        .map(str::to_owned);
    let is_invalid_nonce = body.get("error").and_then(Value::as_str) == Some("invalid_nonce");
    (is_invalid_nonce || c_nonce.is_some()).then_some(CredentialError::InvalidNonce { c_nonce })
}

/// A Credential Response's body, 200 or 202, read as `T`. A JWE opens under the key the sent
/// request offered. A plain body after an offered key is refused: once the
/// request offers a key, the issuer encrypts the Credential Response, immediate or deferred
/// (OpenID4VCI 1.0 §8.3).
///
/// # Errors
///
/// [`CredentialError::EncryptedWithoutKey`] for a JWE when no key was offered,
/// [`CredentialError::PlainAfterKeyOffered`] for a plain body after one,
/// [`CredentialError::Decrypt`] for a JWE that does not open, and [`CredentialError::NotJson`]
/// for a body that is no credential response.
async fn opened<T: serde::de::DeserializeOwned>(
    host: &dyn Host,
    flow_id: &str,
    configuration_id: &str,
    offered: Option<&super::encryption::NegotiatedResponseEncryption>,
    body: &[u8],
    encrypted: bool,
) -> Result<T, CredentialError> {
    if !encrypted {
        if offered.is_some() {
            return Err(CredentialError::PlainAfterKeyOffered);
        }
        return serde_json::from_slice(body).map_err(|_| CredentialError::NotJson);
    }
    let Some(encryption) = offered else {
        return Err(CredentialError::EncryptedWithoutKey);
    };
    let jwe = String::from_utf8_lossy(body).into_owned();
    if encryption.key.is_client() {
        // Issue #59's client-held key: the host holds the private
        // half, so the HOST opens the response (the Go engine's
        // `decrypt_credential_response` ask, #558's shape: the
        // configuration this response is for, `deferred` false —
        // this answers the credential request, not a deferred one).
        // The plaintext response exists only on the host; the engine
        // parses the JSON it relays back, nothing else.
        // Issue #72's diagnostics: the decrypt ask fires (the stall
        // window's last visible point).
        eprintln!(
            "engine: decrypt ask firing for {} (client-held)",
            configuration_id
        );
        let answer = host
            .request_decrypt_credential_response(engine_ports::DecryptCredentialResponseParams {
                flow_id: flow_id.to_owned(),
                credential_configuration_id: configuration_id.to_owned(),
                deferred: false,
                jwe,
            })
            .await
            .map_err(|err| CredentialError::Decrypt(err.to_string()))?;
        serde_json::from_value(answer.response).map_err(|_| CredentialError::NotJson)
    } else {
        // The legacy engine-held key: the in-process decrypt.
        let key = engine_encryption_key(&encryption.key)
            .map_err(|err| CredentialError::Decrypt(err.to_string()))?;
        super::encryption::decrypted(&jwe, key)
            .map_err(|err| CredentialError::Decrypt(err.to_string()))
    }
}

/// The engine-held key of a [super::encryption::ResponseKey], for the
/// legacy in-process decrypt. The client-held arm never reaches the
/// decrypt: its responses open on the host (the caller matches the
/// custody first), so this reads the engine arm and nothing else.
fn engine_encryption_key(
    key: &super::encryption::ResponseKey,
) -> Result<&super::encryption::EphemeralResponseKey, CredentialError> {
    match key {
        super::encryption::ResponseKey::Engine(key) => Ok(key),
        super::encryption::ResponseKey::Client { .. } => Err(CredentialError::EncryptedWithoutKey),
    }
}
