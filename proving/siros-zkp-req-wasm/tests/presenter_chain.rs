//! The presenter chain test — a wasm-bindgen test, run with
//! `wasm-pack test --node` (the same runner the engine-adapter-wasm tests
//! use). The chain the JS surface wraps, over the testing fixtures: the
//! session the JS host's inputs give (the handover CBOR and the
//! verifier_id), the answer from the fixture credential, the presenter's
//! steps in order. The real-proof e2e (`proving/e2e`, `--ignored`)
//! remains the full validation with real artifacts.
//!
//! #198's registry: the chain the surface wraps composes through the
//! rulebook registry — the default entry (`config nym_auth`, the
//! config-composed chain the #198 cutover validated live as the default)
//! or the `native nym_auth` entry (the hand-written chain, the example
//! native plugin) the input's optional `rulebook` member selects. The
//! chain tests below drive the config composition (the default); the
//! entry test pins the two wasm exports to the one path, and the
//! rulebook-member test pins the selection surface.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use wasm_bindgen_test::wasm_bindgen_test;

use siros_zkp_catalogues::attestation::SecretSeed;
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::pattern::answer::Answer as ConfigAnswer;
use siros_zkp_catalogues::pattern::grammar::Query as ConfigQuery;
use siros_zkp_catalogues::pattern::present::Prepared as ConfigPrepared;
use siros_zkp_catalogues::pattern::systems::SystemSpec;
use siros_zkp_catalogues::pattern::witness::{Tested as ConfigTested, Usable as ConfigUsable};
use siros_zkp_catalogues::presenter::Unanswerable;
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::signature::Signature;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::testing::{
    client_metadata, device_signature, expected_pseudonym, issue, query, session, Issuer, Spec,
    CLIENT_ID, NONCE, NOW, SEED,
};
use siros_zkp_req::{ZkpFormats, ZkpReqQuery};
use zeroize::Zeroizing;

/// The config-composed chain of `query` and `data` with `system`, in the session of
/// [`NONCE`](siros_zkp_catalogues::testing::NONCE): the spec from the rulebook's systems
/// table, the query the standard pattern reads, the pair, the attestation, the answer and
/// the prepared statement — the composition both wasm entries run.
fn config_prepared(
    system: NymAuthSystem,
    query: &serde_json::Value,
    data: &str,
    seed: &[u8; 16],
    now: DateTime,
) -> ConfigPrepared<NymAuthRulebook> {
    // The pair: the request's client_metadata supplies the formats, the
    // rulebook's systems table the spec.
    let zkp_query = siros_zkp_catalogues::testing::read_query(query, ZkpReqQuery::parse)
        .unwrap()
        .unwrap();
    let config_query = match ConfigQuery::<NymAuthRulebook>::read(zkp_query).unwrap() {
        siros_zkp_catalogues::pattern::grammar::Read::Query(query) => *query,
        _ => panic!("a nym_auth query"),
    };
    let formats = ZkpFormats::from_client_metadata(&client_metadata()).unwrap();
    let spec = SystemSpec::<NymAuthSystem>::find::<NymAuthRulebook>(&system.id()).unwrap();
    let pair = config_query
        .options()
        .map(|option| option.pair(&formats, spec, now.date()))
        .find_map(Result::ok)
        .unwrap();

    // The attestation: the fixture credential, the same admission the wasm
    // layer runs.
    let mdoc = siros_mdoc::stored::StoredMdoc::parse(data).unwrap();
    let tested = ConfigTested::<NymAuthRulebook>::of(&mdoc, now).unwrap();
    let issuer = admission(query, &mdoc, now);
    let usable = ConfigUsable::<NymAuthRulebook>::new(tested, issuer, &config_query).unwrap();

    // The answer and the prepared statement — the wasm surface's `prepare`.
    let answer =
        ConfigAnswer::<NymAuthRulebook>::new(pair, usable, &SecretSeed::new(Zeroizing::new(*seed)))
            .unwrap();
    ConfigPrepared::<NymAuthRulebook>::in_session(answer, &session(query, NONCE)).unwrap()
}

/// The presenter chain the wasm surface exposes: the session from the
/// host's facts, the pair over the request's formats, the attestation
/// the seed opens with its issuer admitted, the prepared statement, the
/// device signature, the job — and the statement's verifier input carries
/// the session's verifier_id (the pseudonym scopes to it), the pseudonym
/// the rulebook config's derivation gives.
#[wasm_bindgen_test]
pub fn the_presenter_chain_the_js_surface_wraps() {
    let system = NymAuthSystem::LongfellowV1;
    let query = query(Some("18+"), true);
    let now = DateTime::from_unix(NOW).expect("the testing NOW is a valid date");

    let data = issue(
        &Issuer::root(0x11, "Test Document Signer"),
        &Spec::default(),
    );
    let prepared = config_prepared(system, &query, &data, &SEED, now);

    // The derivation's known answer: the rulebook config's closure gives
    // the fixture pseudonym (the one the reference gives too — the
    // equivalence tests' bar).
    assert_eq!(
        prepared.pseudonym().as_bytes(),
        &expected_pseudonym(&SEED, CLIENT_ID)
    );

    // dataToSign → the host's ES256 → job: the steps the JS host drives.
    let to_sign = prepared.data_to_sign().as_bytes();
    let signature: Signature = device_signature(Spec::default().device, to_sign);
    let job = prepared.job(&signature).unwrap();

    // The statement's verifier input carries the session's verifier_id:
    // the pseudonym scopes to it (the fixture verifier's client_id).
    assert_eq!(
        job.statement()
            .verifier_input
            .as_ref()
            .expect("pseudonym")
            .as_bytes()
            .len(),
        32,
        "the verifier input is the 32-byte pseudonym input"
    );
}

/// The bound-form `age_check` through the same chain — the grammar the
/// deployed verifier chains emit (the realeyes demo's
/// `nym_auth_pseudonym_age` preset: `{"le": "2008-11-20"}`, the item the
/// web wallet refused as `param_unknown` before the catalogue accepted
/// the bound form: #149). The fixture credential (born 2000-01-01)
/// holds the bound at any proof date.
#[wasm_bindgen_test]
pub fn the_bound_form_age_check_runs_the_same_chain() {
    use serde_json::json;
    let system = NymAuthSystem::LongfellowV1;
    // The demo's own item, verbatim — `le` alone, an open earliest end.
    let query = json!({
        "id": "nym_attestation",
        "format": "zkp_req",
        "meta": {"source_format": "mso_mdoc",
                 "doctype_value": "eu.europa.ec.eudi.nym_auth.1"},
        "_req": [
            {"fn_id": "pseudonym", "return": "nym",
             "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
            {"fn_id": "age_check", "return": "age-1", "params": {"le": "2008-11-20"}}
        ]
    });

    let now = DateTime::from_unix(NOW).expect("the testing NOW is a valid date");
    let data = issue(
        &Issuer::root(0x11, "Test Document Signer"),
        &Spec::default(),
    );

    // The config-composed chain builds against the bound window, the
    // statement prepares, the job forms: the chain the JS host drives,
    // end to end, over the verifier chains' own grammar.
    let prepared = config_prepared(system, &query, &data, &SEED, now);
    assert_eq!(
        prepared.pseudonym().as_bytes(),
        &expected_pseudonym(&SEED, CLIENT_ID)
    );
    let to_sign = prepared.data_to_sign().as_bytes();
    let signature: Signature = device_signature(Spec::default().device, to_sign);
    let job = prepared.job(&signature).unwrap();
    assert_eq!(
        job.statement()
            .verifier_input
            .as_ref()
            .expect("pseudonym")
            .as_bytes()
            .len(),
        32,
        "the verifier input is the 32-byte pseudonym input"
    );
}

/// #167's reproduction at the proving path (#186): a STALE seed — one
/// from an earlier record the replace semantics have since retired —
/// must never produce a proof. The engine hands the presenter the
/// record's credential and its seed as independent inputs (whatever the
/// host's record/seed state held); the presenter re-derives the
/// commitment relation itself (privatedata §5A.2 — the seed is opened
/// again, for this use) and refuses: the honest `seed_mismatch`, the
/// same typed error the catalogues' refusal table pins, never an
/// invalid proof at the verifier. A plain `#[test]`: the chain is pure
/// Rust (no wasm-bindgen surface), so the proving workspace's host job
/// runs it — the wasm-bindgen tests above stay the browser surface's.
#[test]
pub fn the_stale_seed_refuses_the_answer_never_proves() {
    let system = NymAuthSystem::LongfellowV1;
    let query = query(Some("18+"), true);

    // The pair and the attestation of the FRESH record — the chain the
    // honest test above drives.
    let now = DateTime::from_unix(NOW).expect("the testing NOW is a valid date");
    let data = issue(
        &Issuer::root(0x11, "Test Document Signer"),
        &Spec::default(),
    );

    // The stale seed: an earlier record's opening — NOT the one this
    // record's ssc commits to. The answer refuses with the typed
    // `seed_mismatch` (the pseudonym's item), never a proof: whatever
    // the engine's record/seed state held, the proving path re-derives
    // the commitment relation itself.
    let zkp_query = siros_zkp_catalogues::testing::read_query(&query, ZkpReqQuery::parse)
        .unwrap()
        .unwrap();
    let config_query = match ConfigQuery::<NymAuthRulebook>::read(zkp_query).unwrap() {
        siros_zkp_catalogues::pattern::grammar::Read::Query(query) => *query,
        _ => panic!("the fixture query is a nym_auth query"),
    };
    let formats = ZkpFormats::from_client_metadata(&client_metadata()).unwrap();
    let spec = SystemSpec::<NymAuthSystem>::find::<NymAuthRulebook>(&system.id()).unwrap();
    let pair = config_query
        .options()
        .map(|option| option.pair(&formats, spec, now.date()))
        .find_map(Result::ok)
        .unwrap();
    let mdoc = siros_mdoc::stored::StoredMdoc::parse(&data).unwrap();
    let tested = ConfigTested::<NymAuthRulebook>::of(&mdoc, now).unwrap();
    let issuer = admission(&query, &mdoc, now);
    let usable = ConfigUsable::<NymAuthRulebook>::new(tested, issuer, &config_query).unwrap();

    let stale = [0x5a_u8; 16];
    match ConfigAnswer::<NymAuthRulebook>::new(
        pair,
        usable,
        &SecretSeed::new(Zeroizing::new(stale)),
    ) {
        Ok(_) => panic!("a stale seed must never answer — an invalid proof at the verifier"),
        Err(Unanswerable::Failed(failures)) => {
            assert_eq!(
                failures,
                vec![siros_zkp_catalogues::outcome::ZkpError::Item {
                    option: None,
                    item: siros_zkp_req::ItemIndex::new(0),
                    code: siros_zkp_catalogues::outcome::ItemCode::SeedMismatch,
                }],
                "the refusal is the seed_mismatch class, the honest typed error"
            );
        }
        Err(other) => panic!("the wrong refusal: {other:?}"),
    }
}

/// The registry's selection at the entry surface (#198): the optional `rulebook` member of
/// the prepare input selects the entry — `"config nym_auth"` (also what an absent member
/// selects: the default, unchanged) or `"native nym_auth"` (the native plugin). Both
/// entries prepare the same fixture to the same `dataToSign` (the chains are
/// byte-identical — the equivalence tests' bar); a member the registry does not carry
/// refuses with `unknown_rulebook`; and the native entry refuses the stale seed exactly
/// as the default does. A wasm-bindgen test — the JsValue surface is the browser's.
#[wasm_bindgen_test]
pub fn the_rulebook_member_selects_the_entry() {
    use serde_json::json;
    use wasm_bindgen::JsValue;

    let query = query(Some("18+"), true);
    let data = issue(
        &Issuer::root(0x11, "Test Document Signer"),
        &Spec::default(),
    );
    let handover = handover_of(&session(&query, NONCE));
    let input = |rulebook: Option<&str>, seed: [u8; 16]| {
        let mut input = json!({
            "system": NymAuthSystem::LongfellowV1.id().as_str(),
            "query": query.to_string(),
            "clientMetadata": client_metadata().to_string(),
            "credential": data,
            "seed": seed.to_vec(),
            "handover": handover.clone(),
            "verifierIdForm": "x509_san_dns",
            "verifierId": CLIENT_ID,
        });
        if let Some(rulebook) = rulebook {
            input["rulebook"] = json!(rulebook);
        }
        input
    };
    // The entry input, as the JSON the host would hand the surface.
    let js = |value: serde_json::Value| js_sys::JSON::parse(&value.to_string()).expect("JSON");

    // The absent member selects the default (config); both explicit entries — the config
    // default and the native plugin — prepare the same fixture to the same dataToSign.
    let absent = siros_zkp_req_wasm::ZkpPresenter::prepare(js(input(None, SEED)))
        .expect("the absent member selects the default entry");
    let config =
        siros_zkp_req_wasm::ZkpPresenter::prepare(js(input(Some("config nym_auth"), SEED)))
            .expect("the config entry prepares the fixture");
    let native =
        siros_zkp_req_wasm::ZkpPresenter::prepare(js(input(Some("native nym_auth"), SEED)))
            .expect("the native entry prepares the fixture");
    assert_eq!(
        absent.data_to_sign(),
        config.data_to_sign(),
        "the default and the config entry are the one path"
    );
    assert_eq!(
        native.data_to_sign(),
        config.data_to_sign(),
        "the native entry composes the same chain — byte-identical"
    );

    // A member the registry does not carry: both entries refuse with `unknown_rulebook`.
    let unknown = |entry: &dyn Fn(JsValue) -> Result<siros_zkp_req_wasm::ZkpPresenter, JsValue>| {
        let Err(refused) = entry(js(input(Some("config residence"), SEED))) else {
            panic!("an unknown entry refuses")
        };
        js_sys::Reflect::get(&refused, &JsValue::from_str("code"))
            .expect("the refusal carries a code")
    };
    assert_eq!(
        unknown(&siros_zkp_req_wasm::ZkpPresenter::prepare),
        JsValue::from_str("unknown_rulebook")
    );
    assert_eq!(
        unknown(&siros_zkp_req_wasm::ZkpPresenter::prepare_composed),
        JsValue::from_str("unknown_rulebook")
    );

    // The stale seed through the native entry: the same honest refusal as the default's —
    // the answer refuses the seed that does not open the commitment, never a proof.
    let stale = |entry: &dyn Fn(JsValue) -> Result<siros_zkp_req_wasm::ZkpPresenter, JsValue>,
                 rulebook: Option<&str>| {
        let Err(refused) = entry(js(input(rulebook, [0x5a; 16]))) else {
            panic!("a stale seed must never prepare")
        };
        js_sys::Reflect::get(&refused, &JsValue::from_str("code"))
            .expect("the refusal carries a code")
    };
    assert_eq!(
        stale(
            &siros_zkp_req_wasm::ZkpPresenter::prepare,
            Some("native nym_auth")
        ),
        stale(&siros_zkp_req_wasm::ZkpPresenter::prepare, None),
        "the native entry refuses the stale seed as the default does"
    );
    assert_eq!(
        stale(
            &siros_zkp_req_wasm::ZkpPresenter::prepare_composed,
            Some("native nym_auth")
        ),
        stale(
            &siros_zkp_req_wasm::ZkpPresenter::prepare_composed,
            Some("config nym_auth")
        ),
        "both entries refuse the stale seed identically"
    );
}

/// The cutover's entry-surface pin (#198): the two wasm exports are the
/// one config-composed path. `prepare` — the default, the entry the
/// deployed mini-wallet calls — composes through the config
/// (`rulebook::NymAuthRulebook` over the standard pattern), and
/// `prepareComposed` — the name the validation harness drove live at
/// realeyes — is the same chain: the same input answers with the same
/// `dataToSign`, and the same stale-seed input refuses with the same
/// code. A wasm-bindgen test — the JsValue surface is the browser's.
#[wasm_bindgen_test]
pub fn the_two_entries_are_the_one_config_composed_path() {
    use serde_json::json;
    use wasm_bindgen::JsValue;

    let query = query(Some("18+"), true);
    let data = issue(
        &Issuer::root(0x11, "Test Document Signer"),
        &Spec::default(),
    );
    let handover = handover_of(&session(&query, NONCE));
    let input = |seed: [u8; 16]| {
        json!({
            "system": NymAuthSystem::LongfellowV1.id().as_str(),
            "query": query.to_string(),
            "clientMetadata": client_metadata().to_string(),
            "credential": data,
            "seed": seed.to_vec(),
            "handover": handover.clone(),
            "verifierIdForm": "x509_san_dns",
            "verifierId": CLIENT_ID,
        })
    };
    // The entry input, as the JSON the host would hand the surface (the
    // same round trip `WasmEngine::request` runs).
    let js = |value: serde_json::Value| js_sys::JSON::parse(&value.to_string()).expect("JSON");

    // The same input through both entries: the same prepared state.
    let honest = js(input(SEED));
    let default = siros_zkp_req_wasm::ZkpPresenter::prepare(honest.clone())
        .expect("the default entry prepares the fixture");
    let composed = siros_zkp_req_wasm::ZkpPresenter::prepare_composed(honest)
        .expect("the composed entry prepares the fixture");
    assert_eq!(
        default.data_to_sign(),
        composed.data_to_sign(),
        "the two entries give the same dataToSign — the one path"
    );

    // A stale seed: both entries refuse with the same code.
    let stale = js(input([0x5a; 16]));
    let code = |entry: Result<siros_zkp_req_wasm::ZkpPresenter, JsValue>| match entry {
        Ok(_) => panic!("a stale seed must never prepare"),
        Err(ref err) => js_sys::Reflect::get(err, &JsValue::from_str("code"))
            .expect("the refusal carries a code")
            .as_string()
            .expect("the refusal's code is a string"),
    };
    assert_eq!(
        code(siros_zkp_req_wasm::ZkpPresenter::prepare(stale.clone())),
        code(siros_zkp_req_wasm::ZkpPresenter::prepare_composed(stale)),
        "the two entries refuse the stale seed identically"
    );
}

/// Catches a `vpTokenJson` that reads another shape than `assemble` writes: decision O7 puts the
/// shape of the nym_auth rulebook's PR #12 on the wire. A real proof of the fixture runs through
/// the wasm surface, and the `vp_token` carries `assemble`'s bytes unchanged, as the base64url of
/// RFC 4648 §5 without padding (`zkp_req`, Section 6.1). Node's `Buffer` computes that apart.
#[wasm_bindgen_test]
#[ignore = "a real Longfellow proof: run with --release after proving/scripts/fetch-artifacts.sh"]
pub fn assembles_answer_passes_through_vp_token_json_unchanged() {
    use serde_json::json;
    use wasm_bindgen::JsValue;

    let query = query(Some("18+"), true);
    let data = issue(
        &Issuer::root(0x11, "Test Document Signer"),
        &Spec::default(),
    );
    let input = json!({
        "system": NymAuthSystem::LongfellowV1.id().as_str(),
        "query": query.to_string(),
        "clientMetadata": client_metadata().to_string(),
        "credential": data,
        "seed": SEED.to_vec(),
        "handover": handover_of(&session(&query, NONCE)),
        "verifierIdForm": "x509_san_dns",
        "verifierId": CLIENT_ID,
    });
    let presenter = siros_zkp_req_wasm::ZkpPresenter::prepare(
        js_sys::JSON::parse(&input.to_string()).expect("JSON"),
    )
    .expect("the presenter prepares the fixture");
    let signature = device_signature(Spec::default().device, &presenter.data_to_sign());
    let job = presenter
        .job(signature.as_bytes().to_vec())
        .expect("the job");

    // The v1 circuits, embedded at compile time as the prover retry tests embed them.
    let circuits = include_bytes!("../../artifacts/longfellow/circuits.zst");
    let mut provers = siros_zkp_req_wasm::ZkpProvers::new().unwrap();
    provers.load_longfellow(circuits).expect("the prover loads");
    let output = provers.prove_job(&job).expect("the proof");
    let presentation = presenter.assemble(&output).expect("the presentation");

    let entry = js_sys::Object::new();
    js_sys::Reflect::set(&entry, &"query_id".into(), &"nym".into()).expect("set query_id");
    js_sys::Reflect::set(
        &entry,
        &"presentations".into(),
        &js_sys::Array::of1(&js_sys::Uint8Array::from(presentation.as_slice())),
    )
    .expect("set presentations");
    let token = siros_zkp_req_wasm::vp_token_json(js_sys::Array::of1(&entry).into())
        .expect("the vp_token takes assemble's answer");

    let base64url = js_sys::Function::new_with_args(
        "bytes",
        "return Buffer.from(bytes).toString('base64url');",
    );
    let expected = base64url
        .call1(
            &JsValue::NULL,
            &js_sys::Uint8Array::from(presentation.as_slice()),
        )
        .expect("Buffer encodes")
        .as_string()
        .expect("a string");
    let token: serde_json::Value = serde_json::from_str(&token).expect("JSON");
    assert_eq!(token, json!({ "nym": [expected] }));
}

/// The admission of the fixture credential's issuer chain by `query`'s `trusted_authorities`,
/// against an empty trust store, at `now`: the admission the wasm layer runs.
fn admission(
    query: &serde_json::Value,
    mdoc: &siros_mdoc::stored::StoredMdoc,
    now: DateTime,
) -> siros_trust::AdmittedIssuer {
    let x5chain = mdoc.issuer_auth().x5chain();
    let chain = siros_trust::IssuerChain::parse(
        x5chain.first().as_bytes(),
        x5chain
            .certificates()
            .skip(1)
            .map(siros_openid4vp::wallet::DerCertificate::as_bytes),
    )
    .unwrap();
    let store = siros_trust::TrustStore::parse("[]").unwrap();
    siros_zkp_catalogues::testing::read_query(query, |query| {
        siros_trust::AdmittedIssuer::resolve(
            query,
            Some(&chain),
            &store,
            siros_openid4vp::host::Timestamp(u64::try_from(now.unix()).unwrap()),
        )
    })
    .unwrap()
    .unwrap()
}

/// The Handover of `session`'s SessionTranscript `[null, null, Handover]` (OpenID4VP 1.0,
/// B.2.6), as the host passes it to the presenter.
fn handover_of(session: &siros_zkp_catalogues::presenter::Session) -> Vec<u8> {
    match siros_openid4vp::cbor::decode(session.transcript.as_bytes()).unwrap() {
        siros_openid4vp::cbor::Value::Array(items) => {
            siros_openid4vp::cbor::encode_deterministic(&items[2]).unwrap()
        }
        other => panic!("a SessionTranscript is an array: {other:?}"),
    }
}

/// Only the enabled system may run. The standard envelope, unlike the
/// deployed v0.4 presentation, carries both the backend and the approved choice.
#[wasm_bindgen_test]
pub fn standalone_keeps_the_approved_option_and_checks_before_loading() {
    use serde_json::json;
    use siros_zkp_catalogues::{
        testing::{encryption_jwk, TestProver, RESPONSE_URI},
        wire::ProofAnswer,
    };
    use siros_zkp_req_wasm::{PendingVerification, PreparedProof};
    use wasm_bindgen::JsValue;

    let issuer = Issuer::root(0x11, "Test Document Signer");
    let mut query = query(Some("18+"), true);
    query["_req_sets"] = json!([[0], [0, 1]]);
    let js = |value: serde_json::Value| js_sys::JSON::parse(&value.to_string()).unwrap();
    let request = |option| {
        js(json!({
            "query": query, "clientMetadata": client_metadata(), "option": option,
            "channel": { "responseUri": RESPONSE_URI }, "clientId": CLIENT_ID,
            "nonce": NONCE, "responseKey": encryption_jwk()
        }))
    };
    let credential = js(json!({"issuerSigned": issue(&issuer, &Spec::default())}));
    js_sys::Reflect::set(
        &credential,
        &"seed".into(),
        &js_sys::Uint8Array::from(SEED.as_slice()),
    )
    .unwrap();
    let system = NymAuthSystem::VegaV1.id().to_string();
    let prepared = PreparedProof::prepare(request(1), credential, vec![system.clone()]).unwrap();
    assert_eq!(prepared.system(), system);
    let signature = device_signature(Spec::default().device, &prepared.data_to_sign());
    let job = prepared.job(signature.as_bytes()).unwrap();
    let answer = ProofAnswer::of(&job, &TestProver { fail: None })
        .encode()
        .unwrap();
    let presentation = prepared.assemble(&answer).unwrap();
    let trust = js(json!({"skew": 30, "maxAge": 120}));
    let anchor = js_sys::Uint8Array::from(issuer.der.as_slice());
    js_sys::Reflect::set(&trust, &"anchors".into(), &js_sys::Array::of1(&anchor)).unwrap();
    let checked = PendingVerification::check(request(1), &presentation, trust.clone()).unwrap();
    assert_eq!(checked.system(), system);
    let error = PendingVerification::check(request(0), &presentation, trust)
        .err()
        .unwrap();
    assert_eq!(
        js_sys::Reflect::get(&error, &JsValue::from_str("code")).unwrap(),
        JsValue::from_str("option_mismatch")
    );
}
