//! The `zkp_req` plug-in through the core's flows. The request is signed, by URI, under
//! `x509_san_dns`, answered in `direct_post.jwt`. Phase 1 matches and consents; phase 2 presents
//! in the `vp_token` the core seals. The test prover answers the plug-in's proof ask over the wire.
//! The Verifier's checks (`verify::verify`) accept each presentation with the test prover's
//! verifier. Its pseudonym is the one each source of truth gives:
//! - the v1 items: the `sha-256` PRF written out (`testing::expected_pseudonym`);
//! - nym_auth 0.7's decoy-digest layout: the rulebook's vector,
//!   `expected.pseudonyms_aes128.known-offender-matching-ssc`.
//!
//! The refusal table holds one fixture per rule the plug-in adds. The standard flow and
//! `review_request` give each request vector of siros-zkp-req one verdict.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ciborium::value::Value as Ciborium;
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use siros_explain::Explain;
use siros_mdoc::{Handover, HandoverUri, SessionTranscript};
use siros_openid4vp::arrival::{DcApiProtocols, Received};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::host::{Haip, Platform, RequestDecryption, SignFailed, Timestamp};
use siros_openid4vp::ids::Origin;
use siros_openid4vp::ids::{ClientId, Nonce, QueryId};
use siros_openid4vp::json::{Node, Object};
use siros_openid4vp::matching::{Accepted, ExcludedBy, Match, UnmetCode};
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::request::{Multiplicity, QueryIndex, Request};
use siros_openid4vp::resolve::{Delivery, Outcome, Prepared};
use siros_openid4vp::wallet::Wallet as Credentials;
use siros_testkit::fixtures::{env, first_selection, Held};
use siros_testkit::render::Language;
use siros_testkit::{Published, TestPlatform, TestRequestDecryption};
use siros_trust::Certificate;
use siros_x509::X509SanDns;
use siros_zkp_catalogues::catalogue::CatalogueRule;
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::plugin::{
    NymSecrets, QueryRule, Registered, RegistrationError, Unpaired, ZkpReq, DOCUMENT,
};
use siros_zkp_catalogues::policy::{PolicyRule, RequestRefusal};
use siros_zkp_catalogues::presenter::Session;
use siros_zkp_catalogues::testing::v07::{client_metadata07, query07, vectors};
use siros_zkp_catalogues::verifier_id::{Intermediary, VerifierId, VerifierIdForm, VerifierIdRule};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_catalogues::wire::ProofAnswer;
use siros_zkp_req::{review_request, RequestReview, RulePosition};
use support::*;

siros_testkit::test_host! {
    /// The wallet's host: the platform at the proof time, the holders' device keys and the seeds
    /// the issuers delivered.
    pub struct Wallet {
        handles {
            platform: TestPlatform => Platform,
            keystore: DeviceHaip => Haip,
            secrets: TestSecrets => NymSecrets,
        }
        zero_sized { TestRequestDecryption => RequestDecryption }
        optional {}
        lacks {}
    }
}

/// A nym_auth credential the wallet holds: its id, its IssuerSigned, its device key and the seed
/// its issuer delivered.
struct Holding {
    id: &'static str,
    stored: String,
    device: SigningKey,
    seed: [u8; 16],
}

impl Holding {
    /// The credential under `zkp_req`, as the plug-in's registration holds it.
    fn held(&self) -> Held {
        let registered = Registered::of(&self.stored).unwrap();
        let mut held = Held::new(
            self.id,
            "zkp_req",
            String::from_utf8(registered.view().as_bytes().to_vec()).unwrap(),
        );
        held.documents.push((
            DOCUMENT.to_owned(),
            registered.document().as_bytes().to_vec(),
        ));
        held
    }
}

/// The host at `now` of the wallet that holds `holdings`.
fn host(now: i64, holdings: &[&Holding]) -> Wallet {
    Wallet {
        platform: TestPlatform::at(Timestamp(u64::try_from(now).unwrap())),
        keystore: DeviceHaip {
            keys: holdings
                .iter()
                .map(|holding| (holding.id.to_owned(), holding.device.clone()))
                .collect(),
        },
        secrets: TestSecrets {
            seeds: holdings
                .iter()
                .map(|holding| (holding.id.to_owned(), holding.seed))
                .collect(),
        },
    }
}

/// The registry of siros-testkit's OpenID4VP plug-ins, `x509_san_dns` and the plug-in, its
/// `verifier_id` in `form`.
fn registry(form: VerifierIdForm) -> Registry<Wallet> {
    let mut builder = Registry::<Wallet>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.client_prefix(X509SanDns);
    builder.format(ZkpReq::new().unwrap().fixing(form));
    builder.build().unwrap()
}

/// The v1 credential of the test issuer, its Document Signer self-signed.
fn v1_holding(ds: &Issuer) -> Holding {
    let spec = Spec::default();
    Holding {
        id: "nym-v1",
        stored: issue(ds, &spec),
        device: key(spec.device),
        seed: spec.seed,
    }
}

/// The decoy-digest credential of a nym_auth 0.7 vector.
fn v07_holding(vector: &siros_zkp_catalogues::testing::v07::Vector) -> Holding {
    Holding {
        id: "nym-v07",
        stored: vector.data(),
        device: vector.device_key(),
        seed: vector.secret_seed(),
    }
}

/// Phase 2's answer to phase 1's first selection, over the request as the core authenticated
/// it: the Authorization Response the delivery seals to the Verifier.
fn respond(
    signed: &SignedRequest,
    registry: &Registry<Wallet>,
    host: &Wallet,
    facts: Option<Object<'static>>,
    held: &[Held],
) -> Result<Value, Outcome> {
    signed.authenticated_in(registry, host, facts, |authenticated| {
        let env = env(&["en"], Vec::new()).unwrap();
        let context = Language::English.shared().unwrap();
        let credentials =
            Credentials::new(held.iter().map(|held| held.credential().unwrap()).collect()).unwrap();
        let request = Request::authenticated(authenticated).unwrap();
        let ids = first_selection(&request, &credentials, registry, &env, context).unwrap();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let built = Prepared::prepare(
            authenticated,
            &ids,
            &credentials,
            registry,
            &env,
            context,
            host,
        )?
        .respond(|resource| Published::default().answer(resource), host)?
        .complete(
            |ask| host.keystore.sign(ask),
            |ask| {
                ProofAnswer::of(ask.input(), &TestProver { fail: None })
                    .encode()
                    .map_err(|e| {
                        SignFailed::Fault(siros_testkit::caused(
                            siros_openid4vp::detail!("the test prover's answer"),
                            e,
                        ))
                    })
            },
            host,
        )?;
        Ok(sealed(built.delivery(), &built.response().json()))
    })
}

/// The Authorization Response a `direct_post.jwt` delivery POSTs as `response`: the plaintext
/// of siros-testkit's readable JWE, which equals `response`.
fn sealed(delivery: &Delivery, response: &str) -> Value {
    let Delivery::Post { endpoint, body, .. } = delivery else {
        panic!("§8.3.1: a POST, got {delivery:?}")
    };
    let form = std::str::from_utf8(body.bytes()).unwrap();
    let jwe = form.strip_prefix("response=").unwrap();
    let parts: Vec<&str> = jwe.split('.').collect();
    let [_, "", "", plaintext, ""] = parts.as_slice() else {
        panic!("a compact JWE: {jwe}")
    };
    let plaintext = URL_SAFE_NO_PAD.decode(plaintext).unwrap();
    assert_eq!(plaintext, response.as_bytes(), "the sealed answer");
    let response: Value = serde_json::from_slice(&plaintext).unwrap();
    json!({"endpoint": endpoint.as_str(), "response": response})
}

/// The one presentation of the query `nym` in `answered`'s `vp_token`, the CBOR of its
/// base64url (`zkp_req`, Section 6.1).
fn presentation(answered: &Value) -> Vec<u8> {
    let vp_token = answered["response"]["vp_token"].to_string();
    let mut presentations = siros_zkp_req::presentations_of(
        &vp_token,
        &QueryId::parse("nym").unwrap(),
        Multiplicity::One,
    )
    .unwrap();
    assert_eq!(presentations.len(), 1);
    presentations.remove(0)
}

/// The value of `results` under `handle`, read with ciborium.
fn result(presentation: &[u8], handle: &str) -> Ciborium {
    let top: Ciborium = ciborium::from_reader(presentation).unwrap();
    let results = top
        .as_map()
        .unwrap()
        .iter()
        .find(|(name, _)| name.as_text() == Some("results"))
        .unwrap()
        .1
        .clone();
    results
        .as_map()
        .unwrap()
        .iter()
        .find(|(name, _)| name.as_text() == Some(handle))
        .unwrap_or_else(|| panic!("results without {handle}"))
        .1
        .clone()
}

/// v1: the signed request's presentation, which the Verifier's checks accept. Its pseudonym is
/// the `sha-256` PRF's for `x509_san_dns:verifier.example`, written out.
#[test]
fn a_v1_credential_answers_through_the_core() {
    let query = query(Some("18+"), true);
    let ds = Issuer::root(0x11, "Test Document Signer");
    let holding = v1_holding(&ds);
    let answered = respond(
        &signed_request(&query, NONCE),
        &registry(VerifierIdForm::X509SanDns),
        &host(NOW, &[&holding]),
        None,
        &[holding.held()],
    )
    .unwrap();
    assert_eq!(answered["endpoint"], json!(RESPONSE_URI));
    let bytes = presentation(&answered);
    assert_eq!(
        result(&bytes, "nym").as_bytes().unwrap().as_slice(),
        expected_pseudonym(&SEED, CLIENT_ID)
    );
    assert_eq!(result(&bytes, "adult"), Ciborium::Bool(true));
    let verified = verify(
        &VerifyInput {
            query: &query,
            client_metadata: &client_metadata(),
            session: &session(&query, NONCE),
            presentation: &bytes,
            now: DateTime::from_unix(NOW + 5).unwrap(),
            tolerance: Tolerance::seconds(60, 600),
            trust_anchors: &[Certificate::parse(&ds.der).unwrap()],
        },
        &TestVerifier,
    )
    .unwrap();
    assert_eq!(verified.issuer.certificate().der(), ds.der);
}

/// The Verifier of nym_auth 0.7's vectors, `x509_san_dns:rp.example.com`.
const RP: &str = "rp.example.com";

/// The Request Object of the Verifier [`RP`] for `query`.
fn rp_request(query: &Value) -> Value {
    json!({
        "response_type": "vp_token",
        "response_mode": "direct_post.jwt",
        "response_uri": format!("https://{RP}/response"),
        "client_id": format!("x509_san_dns:{RP}"),
        "nonce": NONCE,
        "client_metadata": client_metadata07(),
        "dcql_query": {"credentials": [query]}
    })
}

/// The session the Verifier [`RP`] rebuilds from its own request (OpenID4VP 1.0, B.2.6.1).
fn rp_session() -> Session {
    let client_id = ClientId::parse(format!("x509_san_dns:{RP}")).unwrap();
    let nonce = Nonce::parse(NONCE).unwrap();
    let response_uri = format!("https://{RP}/response");
    let thumbprint = siros_zkp_catalogues::request_object::jwk_thumbprint(&encryption_jwk());
    let transcript = SessionTranscript::of(&Handover::Redirect {
        client_id: &client_id,
        nonce: &nonce,
        thumbprint: Some(thumbprint.unwrap()),
        response_uri: HandoverUri::new(&response_uri),
    })
    .unwrap();
    Session {
        transcript,
        verifier_id: VerifierId::x509_san_dns(&client_id, Intermediary::Absent).unwrap(),
    }
}

/// nym_auth 0.7's decoy-digest vectors (default, `_zero_psc`, `_odd_y`): each credential's
/// presentation through the core, which the Verifier's checks accept at the vector's proof time.
/// Its pseudonym is the vector's `expected.pseudonyms_aes128.known-offender-matching-ssc`.
#[test]
fn each_v07_vector_answers_through_the_core_with_its_pseudonym() {
    let query = query07(Some("13-17"));
    for vector in vectors() {
        let name = vector.name;
        let holding = v07_holding(&vector);
        let now = vector.proof_time().unix();
        let answered = respond(
            &signed_object_by(&rp_request(&query), RP),
            &registry(VerifierIdForm::X509SanDns),
            &host(now, &[&holding]),
            None,
            &[holding.held()],
        )
        .unwrap_or_else(|outcome| panic!("{name}: {outcome}"));
        let bytes = presentation(&answered);
        assert_eq!(
            result(&bytes, "nym").as_bytes().unwrap().as_slice(),
            vector.pseudonym(),
            "{name}"
        );
        verify(
            &VerifyInput {
                query: &query,
                client_metadata: &client_metadata07(),
                session: &rp_session(),
                presentation: &bytes,
                now: vector.proof_time(),
                tolerance: Tolerance::seconds(60, 600),
                trust_anchors: &[vector.trust_anchor()],
            },
            &TestVerifier,
        )
        .unwrap_or_else(|rejection| panic!("{name}: {rejection}"));
    }
}

/// The source of `error` of type `T`, down its chain.
fn cause<'a, T: Error + 'static>(error: &'a (dyn Error + 'static)) -> Option<&'a T> {
    let mut at = Some(error);
    while let Some(error) = at {
        if let Some(found) = error.downcast_ref::<T>() {
            return Some(found);
        }
        at = error.source();
    }
    None
}

/// A refusal rule the plug-in adds.
#[derive(Debug, Clone, Copy)]
enum Rule {
    /// An option whose functions no system the Verifier lists supports: the credential answers
    /// the other option alone (`zkp_req`, Section 1.3).
    UnsupportedOption,
    /// A credential under `zkp_req` that holds no nym_auth attestation: excluded, and the
    /// request unmet as `vp_formats_not_supported`; the registration refuses it first.
    NoLayout,
    /// The Verifier lists no system that reads the credential's layout: excluded.
    NotListed,
    /// A query for another credential type, which no system proves over: excluded.
    OtherType,
    /// `proof_backend_values` is empty (`zkp_req`, Section 1.2): `invalid_request`.
    Formats,
    /// `_req` holds more items than an option of the core numbers: `invalid_request`.
    Items,
    /// A function the nym_auth catalogue does not define: `invalid_request`.
    Catalogue,
    /// An unsigned DC API request (nym_auth rulebook, "Binding"): `invalid_request`.
    Unsigned,
    /// The `semantic` form, and a trust decision that states no semantics identifier: the query
    /// is invalid (nym_auth rulebook, "Verifier identity").
    SemanticWithoutFact,
}

/// One fixture per rule. Each checks why: the refusal names its rule, and for the exclusions the
/// same request answers without the broken part.
#[test]
fn the_plugin_refuses_by_its_rules() {
    let ds = Issuer::root(0x11, "Test Document Signer");
    let holding = v1_holding(&ds);
    for rule in [
        Rule::UnsupportedOption,
        Rule::NoLayout,
        Rule::NotListed,
        Rule::OtherType,
        Rule::Formats,
        Rule::Items,
        Rule::Catalogue,
        Rule::Unsigned,
        Rule::SemanticWithoutFact,
    ] {
        match rule {
            Rule::UnsupportedOption => unsupported_option(&holding),
            Rule::NoLayout => no_layout(&holding, &ds),
            Rule::NotListed => not_listed(&holding),
            Rule::OtherType => other_type(&holding),
            Rule::Formats => formats(&holding),
            Rule::Items => items(&holding),
            Rule::Catalogue => catalogue(&holding),
            Rule::Unsigned => unsigned(),
            Rule::SemanticWithoutFact => semantic_without_fact(&holding),
        }
    }
}

/// What phase 1's match gives for a request's one query.
struct Matched {
    /// Each exclusion: the credential's id, the plug-in kind and the reason's id.
    excluded: Vec<(String, ExcludedBy, &'static str)>,
    /// The candidates' ids.
    candidates: Vec<String>,
    /// The code of the request unmet.
    unmet: UnmetCode,
}

/// Phase 1's match of `held` for the signed request.
fn matched(signed: &SignedRequest, host: &Wallet, held: &[Held]) -> Matched {
    let registry = registry(VerifierIdForm::X509SanDns);
    signed.authenticated_in(&registry, host, None, |authenticated| {
        let request = Request::authenticated(authenticated).unwrap();
        let accepted = Accepted::new(&request, &registry).unwrap();
        let credentials =
            Credentials::new(held.iter().map(|held| held.credential().unwrap()).collect()).unwrap();
        let env = env(&["en"], Vec::new()).unwrap();
        let matched = Match::run(
            &accepted,
            &credentials,
            &env,
            Language::English.shared().unwrap(),
        )
        .unwrap();
        let excluded = matched
            .excluded()
            .iter()
            .map(|excluded| {
                (
                    excluded.credential.id.to_string(),
                    excluded.by,
                    excluded.exclude.id(),
                )
            })
            .collect();
        let candidates = matched
            .candidates(QueryIndex::new(0).unwrap())
            .iter()
            .map(|candidate| candidate.credential.id.to_string())
            .collect();
        Matched {
            excluded,
            candidates,
            unmet: matched.unmet(),
        }
    })
}

/// Asserts that `held` alone is excluded from `signed`'s query by `unpaired`, and the request
/// unmet as `vp_formats_not_supported` (`zkp_req`, Section 5).
fn excluded_alone(signed: &SignedRequest, host: &Wallet, held: Held, unpaired: Unpaired) {
    let id = held.id.clone();
    let Matched {
        excluded,
        candidates,
        unmet,
    } = matched(signed, host, &[held]);
    assert_eq!(
        excluded,
        [(
            id,
            ExcludedBy::Format,
            siros_explain::Explain::id(&unpaired)
        )]
    );
    assert!(candidates.is_empty());
    assert_eq!(unmet, UnmetCode::VpFormatsNotSupported);
}

/// The Verifier lists nym_auth 0.7's system alone, which reads no v1 credential. With the v1
/// systems listed, the credential answers (`a_v1_credential_answers_through_the_core`).
fn not_listed(holding: &Holding) {
    let mut object = request_object(&query(Some("18+"), true), NONCE);
    object["client_metadata"] = client_metadata07();
    excluded_alone(
        &signed_object(&object),
        &host(NOW, &[holding]),
        holding.held(),
        Unpaired::NotListed,
    );
}

/// The item layout: `bsc` as a data element of `eu.nym_auth.v1` (nym_auth 0.7, "Layouts"). The
/// registration takes it; no system reads it until its system file pins an artifact.
/// A `zkp_req` query for a `bbs_cd` schema of no rulebook of the wallet. An `mso_mdoc` query of
/// any `docType` is a nym_auth query (nym_auth 0.7, "Credential Query").
fn other_type(holding: &Holding) {
    let mut query = query(Some("18+"), true);
    query["meta"] =
        json!({"source_format": "bbs_cd", "schema_id_value": "org.example.membership.1"});
    excluded_alone(
        &signed_request(&query, NONCE),
        &host(NOW, &[holding]),
        holding.held(),
        Unpaired::OtherType,
    );
}

/// The one refusal phase 1 gives for the signed request of `object`.
fn refused(object: &Value, holding: &Holding) -> Refusal {
    let registry = registry(VerifierIdForm::X509SanDns);
    let mut refusals = signed_object(object).authenticated_in(
        &registry,
        &host(NOW, &[holding]),
        None,
        |authenticated| {
            let request = Request::authenticated(authenticated).unwrap();
            let Err(refused) = Accepted::new(&request, &registry) else {
                panic!("phase 1 refuses the request");
            };
            refused.into_refusals()
        },
    );
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    let refusal = refusals.remove(0);
    assert_eq!(refusal.code().as_str(), "invalid_request");
    refusal
}

/// `zkp_req`, Section 1.2: `proof_backend_values` is a non-empty array.
fn formats(holding: &Holding) {
    let mut object = request_object(&query(Some("18+"), true), NONCE);
    object["client_metadata"]["vp_formats_supported"]["zkp_req"]["proof_backend_values"] =
        json!([]);
    let refusal = refused(&object, holding);
    assert_eq!(
        cause::<siros_zkp_req::RequestRule>(&refusal),
        Some(&siros_zkp_req::RequestRule::ProofBackendValuesInvalid(
            siros_zkp_req::MemberFault::Empty
        ))
    );
}

/// 65 `pseudonym` items in the one option: the core numbers 64.
fn items(holding: &Holding) {
    let mut query = query(None, false);
    query["_req"] = Value::Array(
        (0..=64)
            .map(|k| {
                json!({"fn_id": "pseudonym", "return": format!("nym{k}"),
                    "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}})
            })
            .collect(),
    );
    let refusal = refused(&request_object(&query, NONCE), holding);
    assert_eq!(refusal.id(), QueryRule::Items.id());
}

/// `_req` item 1 names `valid_on`, which the catalogue does not define.
fn catalogue(holding: &Holding) {
    let mut query = query(None, false);
    query["_req"]
        .as_array_mut()
        .unwrap()
        .push(json!({"fn_id": "valid_on"}));
    let refusal = refused(&request_object(&query, NONCE), holding);
    assert_eq!(
        cause::<CatalogueRule>(&refusal).map(CatalogueRule::code),
        Some("function_unknown")
    );
}

/// An unsigned DC API request names no Client Identifier: the matcher's phase 1 refuses it
/// before any authentication.
fn unsigned() {
    let registry = registry(VerifierIdForm::X509SanDns);
    let mut object = request_object(&query(Some("18+"), true), NONCE);
    object["response_mode"] = json!("dc_api.jwt");
    for member in ["client_id", "response_uri"] {
        object.as_object_mut().unwrap().remove(member);
    }
    let data = object.to_string();
    let received = Received::dc_api(
        "openid4vp-v1-unsigned",
        &data,
        Origin::parse("https://verifier.example").unwrap(),
        &DcApiProtocols::ALL,
    )
    .unwrap();
    let envelope = Envelope::parse(&received, &registry).unwrap();
    let request = Request::parse(&envelope).unwrap();
    let Err(refused) = Accepted::new(&request, &registry) else {
        panic!("phase 1 refuses an unsigned request");
    };
    let [refusal] = refused.refusals() else {
        panic!("one refusal: {refused:?}");
    };
    assert_eq!(
        cause::<RequestRefusal>(refusal),
        Some(&RequestRefusal::Policy(PolicyRule::Unsigned))
    );
}

/// `_req_sets` `[[0], [1]]`: `_req` 0 asks the `aes-128` PRF, which no v1 system computes
/// (system rulebooks, Section 2); `_req` 1 the `sha-256` PRF. The credential answers option 1
/// alone, and phase 2 presents it.
fn unsupported_option(holding: &Holding) {
    let pseudonym = |prf: &str, handle: &str| {
        json!({"fn_id": "pseudonym", "return": handle,
            "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": prf}})
    };
    let query = json!({"id": "nym", "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc", "doctype_value": DOCTYPE},
        "_req": [pseudonym("aes-128", "nym_aes"), pseudonym("sha-256", "nym")],
        "_req_sets": [[0], [1]]});
    let registry = registry(VerifierIdForm::X509SanDns);
    let host = host(NOW, &[holding]);
    let held = [holding.held()];
    let signed = signed_request(&query, NONCE);
    let options = signed.authenticated_in(&registry, &host, None, |authenticated| {
        let request = Request::authenticated(authenticated).unwrap();
        let accepted = Accepted::new(&request, &registry).unwrap();
        let credentials = Credentials::new(vec![held[0].credential().unwrap()]).unwrap();
        let env = env(&["en"], Vec::new()).unwrap();
        let matched = Match::run(
            &accepted,
            &credentials,
            &env,
            Language::English.shared().unwrap(),
        )
        .unwrap();
        matched.candidates(QueryIndex::new(0).unwrap())[0]
            .options
            .iter()
            .map(|option| option.position())
            .collect::<Vec<_>>()
    });
    assert_eq!(options, [1]);
    let answered = respond(&signed, &registry, &host, None, &held).unwrap();
    let bytes = presentation(&answered);
    assert_eq!(
        result(&bytes, "nym").as_bytes().unwrap().as_slice(),
        expected_pseudonym(&SEED, CLIENT_ID)
    );
}

/// An mdoc of another `docType`: the registration refuses it. A credential registered under
/// `zkp_req` without the registration is excluded by the format, and the request is unmet as
/// `vp_formats_not_supported` (`zkp_req`, Section 5). The nym_auth credential beside it answers.
fn no_layout(holding: &Holding, ds: &Issuer) {
    let other = issue(
        ds,
        &Spec {
            doc_type: "org.example.membership.1",
            ..Spec::default()
        },
    );
    assert!(matches!(
        Registered::of(&other),
        Err(RegistrationError::NoLayout)
    ));
    let mut stray = Held::new(
        "stray",
        "zkp_req",
        r#"{"type": "org.example.membership.1"}"#,
    );
    stray
        .documents
        .push((DOCUMENT.to_owned(), other.into_bytes()));
    let signed = signed_request(&query(Some("18+"), true), NONCE);
    let host = host(NOW, &[holding]);
    excluded_alone(&signed, &host, stray.clone(), Unpaired::NoLayout);
    let Matched {
        excluded,
        candidates,
        ..
    } = matched(&signed, &host, &[stray, holding.held()]);
    assert_eq!(excluded.len(), 1);
    assert_eq!(candidates, ["nym-v1"]);
}

/// The `semantic` form with no `semantics_identifier` in the trust decision's facts: phase 2
/// refuses the query with `semantic_id_missing`, as `invalid_request`. With the identifier the
/// same request presents, its pseudonym the `semantic_id:` form's.
fn semantic_without_fact(holding: &Holding) {
    let query = query(Some("18+"), true);
    let registry = registry(VerifierIdForm::Semantic);
    let host = host(NOW, &[holding]);
    let signed = signed_request(&query, NONCE);
    let held = [holding.held()];
    let Err(Outcome::Refused(refused)) = respond(&signed, &registry, &host, None, &held) else {
        panic!("the semantic form without the fact is refused");
    };
    let [refusal] = refused.refusals() else {
        panic!("one refusal: {refused:?}");
    };
    assert_eq!(refusal.code().as_str(), "invalid_request");
    let rule = cause::<RequestRefusal>(refusal).unwrap();
    assert_eq!(
        *rule,
        RequestRefusal::VerifierId(VerifierIdRule::SemanticIdMissing)
    );
    assert_eq!(rule.code(), "semantic_id_missing");
    let identifier = "VATFR-12345678901";
    let Node::Object(facts) =
        Node::parse(&format!(r#"{{"semantics_identifier": "{identifier}"}}"#))
            .unwrap()
            .into_owned()
    else {
        panic!("facts are an object");
    };
    let answered = respond(&signed, &registry, &host, Some(facts), &held).unwrap();
    let bytes = presentation(&answered);
    assert_eq!(
        result(&bytes, "nym").as_bytes().unwrap().as_slice(),
        expected_pseudonym(&SEED, &format!("semantic_id:{identifier}"))
    );
}

/// What the core's flows answer for a request, read at the protocol layer.
#[derive(Debug)]
enum Phase1 {
    /// The DCQL reader or the plug-in refuses it under a rule of DCQL or of `zkp_req`.
    Refused(RequestReview),
    /// Phase 1 accepts it, with these options of its one query.
    Accepted(Vec<Vec<usize>>),
    /// The plug-in refuses it under a later rule: of the core's numbering, of the catalogue or of
    /// nym_auth's policy.
    Later,
}

/// A JSON member of a request vector, or the JSON its text member holds. Text that is not JSON
/// reads as `null`, as the vectors' README states.
fn vector_member(vector: &Value, value_key: &str, text_key: &str) -> Value {
    match (vector.get(value_key), vector.get(text_key)) {
        (Some(value), _) => value.clone(),
        (None, Some(Value::String(text))) => serde_json::from_str(text).unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

/// The request vectors' `client_metadata`, with the response key that `direct_post.jwt` needs.
/// `null` states no metadata.
fn with_response_key(metadata: &Value) -> Value {
    let mut stated = match metadata {
        Value::Object(_) => metadata.clone(),
        Value::Null => json!({}),
        other => panic!("a vector's client_metadata is an object or null: {other}"),
    };
    stated["jwks"] = json!({"keys": [encryption_jwk()]});
    stated
}

/// Phase 1 of the core's flows for the signed request of `query` and `metadata`. The request
/// carries `state`, which a request by URI needs when a query waives holder binding (P7).
fn phase1(query: &Value, metadata: &Value, registry: &Registry<Wallet>, host: &Wallet) -> Phase1 {
    let mut object = request_object(query, NONCE);
    object["client_metadata"] = with_response_key(metadata);
    object["state"] = json!("review");
    signed_object(&object).authenticated_in(registry, host, None, |authenticated| {
        let request = match Request::authenticated(authenticated) {
            Ok(request) => request,
            Err(refused) => {
                let [refusal] = refused.refusals() else {
                    panic!("one refusal: {refused:?}");
                };
                let Err(read) = read_query(query, |_| ()) else {
                    panic!("the DCQL reader reads the query: {refusal}");
                };
                assert_eq!(refusal.id(), read.id(), "the DCQL reader's rule");
                return Phase1::Refused(RequestReview::dcql(refusal));
            }
        };
        let refused = match Accepted::new(&request, registry) {
            Ok(accepted) => {
                return Phase1::Accepted(
                    accepted
                        .options(QueryIndex::new(0).unwrap())
                        .iter()
                        .map(|option| option.items().iter().map(|item| item.get()).collect())
                        .collect(),
                )
            }
            Err(refused) => refused,
        };
        let [refusal] = refused.refusals() else {
            panic!("one refusal: {refused:?}");
        };
        if let Some(rule) = cause::<siros_zkp_req::RequestRule>(refusal) {
            return Phase1::Refused(RequestReview::rule(rule));
        }
        let later = refusal.id() == QueryRule::Items.id()
            || cause::<CatalogueRule>(refusal).is_some()
            || cause::<RequestRefusal>(refusal).is_some();
        assert!(later, "a refusal of no rule of the plug-in: {refusal}");
        Phase1::Later
    })
}

/// The standard flow and `reviewZkpReqRequest` judge a request with one reading, `read_request`.
/// Each request vector of siros-zkp-req gets one verdict from both: the same refusal, or no
/// refusal and the same options. The core routes a query by its `format`, so the plug-in reads no
/// query of another format, and that vector is left out.
#[test]
fn the_flow_and_the_review_give_one_verdict() {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../siros-zkp-req/tests/vectors/request");
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    paths.sort();
    let registry = registry(VerifierIdForm::X509SanDns);
    let host = host(NOW, &[]);
    let other_format = RequestReview::Refused {
        code: "format_not_zkp_req",
        at: RulePosition::Query,
    };
    let mut judged = 0;
    for path in &paths {
        let name = path.file_stem().unwrap().to_string_lossy();
        let vector: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let query = vector_member(&vector, "query", "query_text");
        let metadata = vector_member(&vector, "client_metadata", "client_metadata_text");
        let review = review_request(&query, &metadata);
        if review == other_format {
            continue;
        }
        match (phase1(&query, &metadata, &registry, &host), &review) {
            (Phase1::Refused(flow), review) => assert_eq!(&flow, review, "{name}"),
            (Phase1::Accepted(flow), RequestReview::Valid { options, .. }) => {
                assert_eq!(&flow, options, "{name}");
            }
            (Phase1::Later, RequestReview::Valid { .. }) => {}
            (flow, review) => panic!("{name}: the flow gives {flow:?}, the review {review:?}"),
        }
        judged += 1;
    }
    assert_eq!(
        judged + 1,
        paths.len(),
        "each vector but the one of another format"
    );
}
