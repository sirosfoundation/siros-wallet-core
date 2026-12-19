#![cfg(feature = "present")]

//! G4: nym_auth's seed travels from the issuer to the `zkp_req` presentation. The engine issues
//! nym_auth 0.7's vector, the host stores the seed the response delivers, and the presentation's
//! `seed` ask answers that stored seed.
//!
//! Two deliveries carry the seed:
//! - the nym_auth rulebook's ("Issuance of the seeds"): Credential Auxiliary Data, the seed the
//!   `opening` of `bsc`'s `aes-128` commitment, beside the wallet's `psc` commitment. The
//!   decoy-digest layout locates them by `value_digest`, and the item layout by `path`, in a PID
//!   too;
//! - the Go engine's `org.siros.secret_seed` member of the response's `credential_metadata`
//!   (go-wallet-backend `oid4vci.go:3640-3730`).
//!
//! The oracle is the rulebook's 0.7 vector: its `holder_openings.secret_seed` and `psc`.
//!
//! Credential Auxiliary Data §3 decides which `to_issuer` entries reach the issuer: "A Wallet
//! MUST ignore entries of an unrecognized `type`." The host recognises an entry by answering it.

mod common;

use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::zkp::{run, verifier_session, zkp_metadata, zkp_query, NYM};
use common::{wallet, Acts, Log, Permitting, Proofs, Sink, WalletHost};
use engine_core::oid4vci::Oid4vciFlow;
use engine_core::runtime::{FlowContext, FlowHandler};
use engine_ports::{
    AuxiliaryDataParams, AuxiliaryDataResult, AuxiliaryDataValue, ConsentParams, ConsentResult,
    Host, HostError, HttpClient, HttpError, HttpRequest, HttpResponse, MatchParams, MatchResult,
    SignParams, SignResult,
};
use serde_json::{json, Value};
use siros_mdoc::stored::StoredMdoc;
use siros_zkp_catalogues::attestation::{seed_opens, SecretSeed};
use siros_zkp_catalogues::testing::v07::{item_vectors, unhex, vectors, Vector};
use siros_zkp_catalogues::testing::{TestProver, TestVerifier};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_catalogues::wire::ProofAnswer;
use zeroize::Zeroizing;

const ISSUER: &str = "https://nym.example";
const NAMESPACE: &str = "eu.nym_auth.v1";

/// How the issuer delivers the seed.
#[derive(Clone, Copy, Debug)]
enum Delivery {
    /// The rulebook's Credential Auxiliary Data, located by `value_digest`.
    Rulebook,
    /// The rulebook's Credential Auxiliary Data, located by `path` (the item layout).
    RulebookPath,
    /// The Go engine's `org.siros.secret_seed`.
    SecretSeed,
}

/// The issuer of nym_auth 0.7's vector. It encrypts each response to the key the request offers
/// (OpenID4VCI 1.0 §8.3), and records the wallet's `to_issuer` entries.
struct NymIssuer {
    vector_data: String,
    /// The credential's `docType`.
    doc_type: String,
    seed: [u8; 16],
    delivery: Delivery,
    /// The `to_issuer` entries the issuer announces beside the rulebook's.
    announced: Vec<Value>,
    /// The `auxiliary_data` of each Credential Request's proof.
    sent_entries: Mutex<Vec<Option<Value>>>,
}

/// The issuer's request-encryption key: the EC private key of RFC 7517, Appendix A.2, whose
/// public half its metadata's `credential_request_encryption` publishes.
fn request_key() -> jose_rs::jwk::Jwk {
    let mut key: jose_rs::jwk::Jwk = serde_json::from_value(json!({
        "kty": "EC", "crv": "P-256",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
        "d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
        "use": "enc", "kid": "1"
    }))
    .expect("RFC 7517's key");
    key.alg = Some("ECDH-ES".to_owned());
    key
}

fn json_reply(body: &Value) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: body.to_string().into_bytes(),
    }
}

impl NymIssuer {
    fn configuration(&self) -> Value {
        let mut configuration = json!({
            "format": "mso_mdoc",
            "doctype": self.doc_type,
            "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}}
        });
        match self.delivery {
            // The announcement the rulebook requires of the mso_mdoc form, verbatim.
            Delivery::Rulebook => {
                configuration["auxiliary_data_supported"] = json!({
                    "to_wallet": [ { "type": "commitment", "alg": "aes-128",
                                     "value_digest": { "namespace": NAMESPACE, "digest_id": 0 },
                                     "required": true } ],
                    "to_issuer": [ { "type": "commitment", "alg": "aes-128",
                                     "value_digest": { "namespace": NAMESPACE, "digest_id": 1 } } ]
                });
                if let Some(to_issuer) =
                    configuration["auxiliary_data_supported"]["to_issuer"].as_array_mut()
                {
                    to_issuer.extend(self.announced.iter().cloned());
                }
            }
            Delivery::RulebookPath => {
                configuration["auxiliary_data_supported"] = json!({
                    "to_wallet": [ { "type": "commitment", "alg": "aes-128",
                                     "path": [NAMESPACE, "bsc"], "required": true } ],
                    "to_issuer": [ { "type": "commitment", "alg": "aes-128",
                                     "path": [NAMESPACE, "psc"] } ]
                });
            }
            Delivery::SecretSeed => {
                configuration["credential_metadata"] =
                    json!({"org.siros.secret_seed": {"namespaces": [NAMESPACE]}});
            }
        }
        configuration
    }

    /// The Credential Response, encrypted to the request's key.
    fn credential(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        // The request comes encrypted to the issuer's key (OpenID4VCI 1.0 §8.2).
        let jwe = String::from_utf8_lossy(&request.body).into_owned();
        let plaintext = jose_rs::jwe::compact::decrypt_with_jwk(&request_key(), &jwe)
            .map_err(|e| HttpError::Transport(format!("the request is no JWE to my key: {e}")))?;
        let body: Value = serde_json::from_slice(&plaintext)
            .map_err(|e| HttpError::Transport(format!("the request is no JSON: {e}")))?;
        // The wallet's `to_issuer` entries ride its proof (Credential Auxiliary Data §6.1).
        let proof = body["proofs"]["jwt"][0].as_str().unwrap_or_default();
        let payload = proof.split('.').nth(1).unwrap_or_default();
        let payload: Value = URL_SAFE_NO_PAD
            .decode(payload)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Value::Null);
        self.sent_entries
            .lock()
            .expect("sent")
            .push(payload.get("auxiliary_data").cloned());

        let mut credential = json!({"credential": self.vector_data});
        let mut response = json!({});
        match self.delivery {
            Delivery::Rulebook => {
                credential["auxiliary_data"] = json!([{
                    "type": "commitment", "alg": "aes-128",
                    "value_digest": { "namespace": NAMESPACE, "digest_id": 0 },
                    "opening": URL_SAFE_NO_PAD.encode(self.seed)
                }]);
            }
            Delivery::RulebookPath => {
                credential["auxiliary_data"] = json!([{
                    "type": "commitment", "alg": "aes-128",
                    "path": [NAMESPACE, "bsc"],
                    "opening": URL_SAFE_NO_PAD.encode(self.seed)
                }]);
            }
            Delivery::SecretSeed => {
                let hex: String = self.seed.iter().map(|b| format!("{b:02x}")).collect();
                response["credential_metadata"] =
                    json!({"org.siros.secret_seed": {NAMESPACE: hex}});
            }
        }
        response["credentials"] = json!([credential]);

        let offer = &body["credential_response_encryption"];
        let mut recipient: jose_rs::jwk::Jwk = serde_json::from_value(offer["jwk"].clone())
            .map_err(|e| HttpError::Transport(format!("no key offered: {e}")))?;
        recipient.alg = Some("ECDH-ES".to_owned());
        let enc = match offer["enc"].as_str() {
            Some("A256GCM") => jose_rs::algorithm::JweEncryption::A256GCM,
            other => return Err(HttpError::Transport(format!("enc {other:?}"))),
        };
        let jwe = jose_rs::jwe::compact::encrypt_with_jwk_header(
            &recipient,
            jose_rs::header::JoseHeader::for_jwe(jose_rs::algorithm::JweAlgorithm::EcdhEs, enc),
            response.to_string().as_bytes(),
            enc,
        )
        .map_err(|e| HttpError::Transport(format!("encrypt: {e}")))?;
        Ok(HttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/jwt".to_owned())],
            body: jwe.into_bytes(),
        })
    }
}

#[async_trait::async_trait]
impl HttpClient for NymIssuer {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        match request.url.as_str() {
            "https://nym.example/.well-known/openid-credential-issuer" => {
                Ok(json_reply(&self.metadata()))
            }
            "https://nym.example/.well-known/oauth-authorization-server" => {
                Ok(json_reply(&json!({
                    "issuer": ISSUER, "token_endpoint": "https://nym.example/token"
                })))
            }
            "https://nym.example/token" => Ok(json_reply(&json!({
                "access_token": "at-nym", "token_type": "Bearer", "c_nonce": "n-nym"
            }))),
            "https://nym.example/credential" => self.credential(&request),
            other => Err(HttpError::Transport(format!("unexpected fetch: {other}"))),
        }
    }
}

impl NymIssuer {
    /// The Credential Issuer Metadata (OpenID4VCI 1.0 §12.2).
    fn metadata(&self) -> Value {
        json!({
                "credential_issuer": ISSUER,
                "credential_endpoint": "https://nym.example/credential",
                "credential_response_encryption": {
                    "alg_values_supported": ["ECDH-ES"],
                    "enc_values_supported": ["A256GCM"],
                    "encryption_required": true
                },
                "credential_request_encryption": {
                    "jwks": {"keys": [{
                        "kty": "EC", "crv": "P-256",
                        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
                        "use": "enc", "kid": "1", "alg": "ECDH-ES"
                    }]},
                    "enc_values_supported": ["A256GCM"]
                },
                "credential_configurations_supported": { "nym": self.configuration() }
        })
    }
}

/// The wallet at issuance: it signs, and gives the `psc` commitment its private seed opens.
struct Issuing {
    psc: String,
    /// The entries of another type it recognises, each with the members it adds.
    recognised: Vec<(Value, Value)>,
    /// The entries each auxiliary-data ask names.
    asked: Mutex<Vec<Value>>,
}

impl Issuing {
    fn new(psc: String, recognised: Vec<(Value, Value)>) -> Self {
        Self {
            psc,
            recognised,
            asked: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait::async_trait]
impl Host for Issuing {
    async fn request_sign(&self, _params: SignParams) -> Result<SignResult, HostError> {
        Ok(SignResult {
            signature: vec![1; 64],
        })
    }
    async fn request_auxiliary_data(
        &self,
        params: AuxiliaryDataParams,
    ) -> Result<AuxiliaryDataResult, HostError> {
        self.asked
            .lock()
            .expect("asked")
            .extend(params.entries.iter().cloned());
        Ok(AuxiliaryDataResult {
            values: params
                .entries
                .into_iter()
                .filter_map(|entry| {
                    let value = if entry["type"] == json!("commitment") {
                        json!(self.psc)
                    } else {
                        self.recognised
                            .iter()
                            .find(|(known, _)| *known == entry)
                            .map(|(_, members)| members.clone())?
                    };
                    Some(AuxiliaryDataValue { entry, value })
                })
                .collect(),
        })
    }
    async fn request_match(&self, _params: MatchParams) -> Result<MatchResult, HostError> {
        Err(HostError::Cannot("no match".to_owned()))
    }
    async fn request_consent(&self, _params: ConsentParams) -> Result<ConsentResult, HostError> {
        Err(HostError::Cannot("no consent".to_owned()))
    }
    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        Err(HostError::Cannot("no code".to_owned()))
    }
    async fn open_authorization(&self, _flow_id: &str, _url: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn progress(&self, _flow_id: &str, _step: &str, _detail: Option<String>) {}
}

/// The issuance flow's context over `host` and `issuer`, its peer writing to `sink`.
fn issuance(host: Arc<dyn Host>, issuer: Arc<NymIssuer>, sink: Arc<Sink>) -> FlowContext {
    let mut context = common::context(
        Arc::new(WalletHost::new(
            Arc::new(Log::default()),
            None,
            Acts::Return,
        )),
        Arc::new(common::Http::new(Arc::new(Log::default()), Vec::new())),
        sink,
    );
    let ports = engine_core::Ports {
        host,
        http: issuer,
        pdp: Arc::new(Permitting),
        ..(*context.ports).clone()
    };
    context.ports = Arc::new(ports);
    context.flow_id = "flow-nym-1".to_owned();
    context.flow_type = "oid4vci".to_owned();
    context
}

/// What the host stores of the completion: the seed the response delivered, once it opens the
/// credential's commitment (the rulebook §7.1 check, which the page's `seedCommits` runs).
fn stored_seed(completion: &Value, delivery: Delivery) -> [u8; 16] {
    let entry = &completion["credentials"][0];
    let seed = match delivery {
        Delivery::Rulebook | Delivery::RulebookPath => {
            use engine_core::oid4vci::seeds::proof_seed;

            let data = entry["credential"].as_str().expect("credential");
            let entries = &entry["auxiliary_data"];
            let seed = proof_seed(data, entries).expect("delivered opening");
            let mut altered = entries[0].clone();
            let mut wrong = *seed;
            wrong[0] ^= 1;
            altered["opening"] = json!(URL_SAFE_NO_PAD.encode(wrong));
            assert!(proof_seed(data, &json!([altered])).is_err());
            assert!(proof_seed(data, &json!([entries[0], entries[0]])).is_err());
            seed.to_vec()
        }
        Delivery::SecretSeed => unhex(
            entry["credential_metadata"]["org.siros.secret_seed"][NAMESPACE]
                .as_str()
                .expect("the seed"),
        ),
    };
    let seed: [u8; 16] = seed.try_into().expect("16 bytes");
    let mdoc =
        StoredMdoc::parse(entry["credential"].as_str().expect("the credential")).expect("an mdoc");
    assert_eq!(
        seed_opens(&mdoc, &SecretSeed::new(Zeroizing::new(seed))),
        Ok(true),
        "the delivered seed opens bsc"
    );
    seed
}

/// The presentation of `vector`'s credential, the host answering the seed ask from `seed`.
async fn present(vector: &Vector, seed: [u8; 16]) -> Vec<String> {
    let log = Arc::new(Log::default());
    let host = WalletHost::new(
        Arc::clone(&log),
        Some(wallet(&[common::zkp::nym_held(vector)])),
        Acts::Return,
    )
    .proving(Proofs {
        seeds: vec![(NYM.to_owned(), seed)],
        devices: vec![(NYM.to_owned(), vector.device_key().to_bytes().into())],
        prove: Box::new(|job| {
            ProofAnswer::of(job, &TestProver { fail: None })
                .encode()
                .expect("the answer encodes")
        }),
    });
    let run = run(log, host, vector).await;
    // The Verifier's checks accept the presentation: the seed opened `bsc` in phase 2.
    verify(
        &VerifyInput {
            query: &zkp_query(vector),
            client_metadata: &zkp_metadata(vector),
            session: &verifier_session(),
            presentation: &run.presentation(),
            now: vector.proof_time(),
            tolerance: Tolerance::seconds(60, 600),
            trust_anchors: &[vector.trust_anchor()],
        },
        &TestVerifier,
    )
    .unwrap_or_else(|rejection| panic!("the Verifier's checks refuse: {rejection}"));
    run.asks()
}

/// The issuance of `vector` with the `seed` the issuer delivers as `delivery`: the flow's outcome
/// and the completion the host receives.
async fn issue(
    vector: &Vector,
    delivery: Delivery,
    seed: [u8; 16],
) -> (
    Arc<NymIssuer>,
    Result<(), wmp_core::handler::HandlerError>,
    Option<Value>,
) {
    let psc = URL_SAFE_NO_PAD.encode(unhex(
        vector.json["commitments"]["psc"]
            .as_str()
            .unwrap_or_default(),
    ));
    let issuer = Arc::new(NymIssuer {
        vector_data: vector.data(),
        doc_type: vector.doc_type().to_owned(),
        seed,
        delivery,
        announced: Vec::new(),
        sent_entries: Mutex::new(Vec::new()),
    });
    let sink = Arc::new(Sink::default());
    let ctx = issuance(
        Arc::new(Issuing::new(psc, Vec::new())),
        Arc::clone(&issuer),
        Arc::clone(&sink),
    );
    let start = common::start(json!({
        "credential_issuer": ISSUER,
        "credential_configuration_ids": ["nym"],
        "grants": {"urn:ietf:params:oauth:grant-type:pre-authorized_code": {
            "pre-authorized_code": "pre-nym"
        }}
    }));
    let outcome = Oid4vciFlow.start_flow(&ctx, &start).await.map(|_| ());
    (issuer, outcome, sink.completion())
}

/// The deliveries the test issues: the decoy-digest vector by `value_digest` and by the Go
/// engine's member, and the item-layout PID by `path`.
fn deliveries() -> [(Vector, Delivery); 3] {
    let [decoy, zero_psc, _] = vectors();
    let [_, _, pid] = item_vectors();
    [
        (decoy, Delivery::Rulebook),
        (zero_psc, Delivery::SecretSeed),
        (pid, Delivery::RulebookPath),
    ]
}

#[tokio::test]
async fn the_seed_stored_at_issuance_answers_the_presentations_seed_ask() {
    for (vector, delivery) in deliveries() {
        let name = format!("{} {delivery:?}", vector.name);
        let (issuer, outcome, completion) = issue(&vector, delivery, vector.secret_seed()).await;
        outcome.unwrap_or_else(|e| panic!("{name}: the issuance: {e:?}"));
        let completion = completion.expect("the issuance completes");

        // The rulebook's 0.7 vector: the seed, and the psc the private seed commits to.
        let seed = stored_seed(&completion, delivery);
        assert_eq!(seed, vector.secret_seed(), "{name}");
        let psc = URL_SAFE_NO_PAD.encode(unhex(
            vector.json["commitments"]["psc"]
                .as_str()
                .unwrap_or_default(),
        ));
        let location = match delivery {
            Delivery::Rulebook => {
                Some(json!({ "value_digest": { "namespace": NAMESPACE, "digest_id": 1 } }))
            }
            Delivery::RulebookPath => Some(json!({ "path": [NAMESPACE, "psc"] })),
            Delivery::SecretSeed => None,
        };
        if let Some(location) = location {
            let mut entry = json!({ "type": "commitment", "alg": "aes-128", "commitment": psc });
            if let (Some(entry), Some(location)) = (entry.as_object_mut(), location.as_object()) {
                entry.extend(location.clone());
            }
            assert_eq!(
                *issuer.sent_entries.lock().expect("sent"),
                [Some(json!([entry]))],
                "{name}: the wallet's psc rides its proof"
            );
        }

        let asks = present(&vector, seed).await;
        assert!(
            asks.contains(&format!("ask seed {NYM}")),
            "{name}: {asks:?}"
        );
    }
}

/// privatedata-spec 5A.2: "A mismatch is a failed issuance: the seed MUST NOT be stored or used".
/// The engine checks each delivered seed against its credential. A seed with one bit flipped
/// fails the flow, and the host receives no completion. The engine's typed result names the
/// cause: the credential request answers `SeedError::Mismatch`.
#[tokio::test]
async fn a_seed_that_opens_no_commitment_fails_the_issuance() {
    for (vector, delivery) in deliveries() {
        let name = format!("{} {delivery:?}", vector.name);
        let mut seed = vector.secret_seed();
        seed[0] ^= 0x01;
        let (issuer, outcome, completion) = issue(&vector, delivery, seed).await;
        assert!(outcome.is_err(), "{name}: the flow fails");
        assert!(
            completion.is_none(),
            "{name}: the host receives no completion"
        );

        let requested = requested(&issuer).await;
        assert!(
            matches!(
                requested,
                Err(engine_core::oid4vci::credential::CredentialError::Seed(
                    engine_core::oid4vci::seeds::SeedError::Mismatch
                ))
            ),
            "{name}: {requested:?}"
        );
    }
}

/// The engine's Credential Request to `issuer`, its response key engine-held: the typed result
/// the flow turns into its error.
async fn requested(
    issuer: &NymIssuer,
) -> Result<
    engine_core::oid4vci::credential::CredentialResponse,
    engine_core::oid4vci::credential::CredentialError,
> {
    let metadata: engine_core::oid4vci::types::IssuerMetadata =
        serde_json::from_value(issuer.metadata()).expect("the metadata parses");
    let token: engine_core::oid4vci::token::TokenResponse =
        serde_json::from_value(json!({"access_token": "at-nym", "token_type": "Bearer"}))
            .expect("the token parses");
    let key =
        engine_core::oid4vci::encryption::EphemeralResponseKey::generate("P-256").expect("keygen");
    let encryption = engine_core::oid4vci::encryption::NegotiatedResponseEncryption {
        negotiated: engine_core::oid4vci::encryption::NegotiatedEncryption {
            alg: "ECDH-ES".to_owned(),
            enc: "A256GCM".to_owned(),
        },
        key: engine_core::oid4vci::encryption::ResponseKey::Engine(Box::new(key)),
        required: true,
    };
    let host = Issuing::new(String::new(), Vec::new());
    engine_core::oid4vci::credential::request_credential(
        issuer,
        &host,
        &metadata,
        &token,
        "nym",
        "flow-1",
        Some(&engine_core::oid4vci::credential::CredentialRequestAux {
            encryption: Some(&encryption),
            delivers_secret: true,
            ..engine_core::oid4vci::credential::CredentialRequestAux::default()
        }),
        Some("n-nym"),
    )
    .await
}

/// Credential Auxiliary Data §3: "A Wallet MUST ignore entries of an unrecognized `type`." The
/// engine asks the host for every announced `to_issuer` entry, and the issuer receives only the
/// entries the host answers, each with the host's value. A `required` entry the host leaves
/// unanswered fails the request, before it is sent.
#[tokio::test]
async fn an_announced_entry_reaches_the_issuer_only_with_the_hosts_answer() {
    let vector = &vectors()[0];
    let psc = URL_SAFE_NO_PAD.encode(unhex(
        vector.json["commitments"]["psc"]
            .as_str()
            .unwrap_or_default(),
    ));
    let psc_entry = json!({ "type": "commitment", "alg": "aes-128",
        "value_digest": { "namespace": NAMESPACE, "digest_id": 1 }, "commitment": psc });
    let optional = json!({"type": "org.example.future", "purpose": "membership"});
    let required = json!({"type": "org.example.future", "purpose": "membership", "required": true});
    let members = json!({"token": "T-1"});
    let refusal = format!(
        "auxiliary_data_unsupported: {}",
        engine_core::oid4vci::auxiliary::AuxValueError::RequiredMissing
    );
    // (the announced entry, whether the host answers it, the entries the issuer receives, or
    // the refusal of the request).
    let rows: [(&Value, bool, Result<Value, &str>); 3] = [
        (
            &optional,
            true,
            Ok(
                json!([psc_entry, {"type": "org.example.future", "purpose": "membership",
                "token": "T-1"}]),
            ),
        ),
        (&optional, false, Ok(json!([psc_entry]))),
        (&required, false, Err(refusal.as_str())),
    ];
    for (announced, answers, expected) in rows {
        let issuer = Arc::new(NymIssuer {
            vector_data: vector.data(),
            doc_type: vector.doc_type().to_owned(),
            seed: vector.secret_seed(),
            delivery: Delivery::Rulebook,
            announced: vec![announced.clone()],
            sent_entries: Mutex::new(Vec::new()),
        });
        let recognised = if answers {
            vec![(announced.clone(), members.clone())]
        } else {
            Vec::new()
        };
        let host = Arc::new(Issuing::new(psc.clone(), recognised));
        let sink = Arc::new(Sink::default());
        let ctx = issuance(
            Arc::clone(&host) as Arc<dyn Host>,
            Arc::clone(&issuer),
            Arc::clone(&sink),
        );
        let start = common::start(json!({
            "credential_issuer": ISSUER,
            "credential_configuration_ids": ["nym"],
            "grants": {"urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                "pre-authorized_code": "pre-nym"
            }}
        }));
        let outcome = Oid4vciFlow.start_flow(&ctx, &start).await;
        let row = format!("{announced} answered {answers}");
        assert!(
            host.asked.lock().expect("asked").contains(announced),
            "{row}: the host is asked for the entry"
        );
        let sent = issuer.sent_entries.lock().expect("sent").clone();
        match (expected, outcome) {
            (Ok(entries), Ok(_)) => assert_eq!(sent, [Some(entries)], "{row}"),
            (Err(reason), Err(wmp_core::handler::HandlerError::Rpc(error))) => {
                let data: Value = error
                    .data
                    .as_ref()
                    .and_then(|data| serde_json::from_str(data.get()).ok())
                    .unwrap_or(Value::Null);
                assert_eq!(data["reason"], json!(reason), "{row}");
                assert!(sent.is_empty(), "{row}: no request reaches the issuer");
            }
            (expected, outcome) => panic!("{row}: expected {expected:?}, got {outcome:?}"),
        }
    }
}
