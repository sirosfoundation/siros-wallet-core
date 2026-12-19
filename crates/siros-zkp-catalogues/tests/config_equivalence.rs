//! The CI layer of the nym_auth rulebook config's three-layer validation (#198): the
//! config-composed path — the standard pattern (`siros_zkp_catalogues::pattern`) driven by
//! `NymAuthRulebook` — over the SAME vectors and fixtures the reference's own tests run,
//! with the outputs asserted identical.
//!
//! The reference (the hand-written modules) stays the default everywhere; this file is the
//! byte-equivalence bar the operator's directive sets: if the standard pattern cannot
//! express the existing rulebook exactly, the library is wrong before any second rulebook
//! arrives. The build and the live realeyes test are the later layers.
//!
//! - The request vectors (`tests/vectors/request/`): both reads of every vector give the
//!   same rule, or the same acceptance.
//! - The presentation vectors (`tests/vectors/presentation/`): both structure checks give
//!   the same rejection.
//! - The honest flow per system: both composed chains give the same statement, the same
//!   data to sign, the same job, and BYTE-IDENTICAL presentations; each Verifier accepts
//!   both with the same verdict.
//! - The refusal fixtures: both paths refuse the same inputs with the same typed errors.
//! - The systems table: the config's rows are the reference enum's own values.
//! - The readdit differential: the config path's statement is the reference's, which
//!   `readdit.rs` proves equals readdit's own computation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use serde_json::{json, Value};
use siros_mdoc::stored::StoredMdoc as Mdoc;
use siros_openid4vp::cbor::Value as Cbor;
use siros_trust::{AdmittedIssuer, Certificate, IssuerChain, TrustStore, Unadmitted};
use siros_zkp_catalogues::attestation::{SecretSeed, TestedAttestation};
use siros_zkp_catalogues::catalogue::{CatalogueRule, Catalogued, NymAuthQuery};
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::layout::Layout;
use siros_zkp_catalogues::pattern::answer::Answer as ConfigAnswer;
use siros_zkp_catalogues::pattern::grammar::Query as ConfigQuery;
use siros_zkp_catalogues::pattern::present::Prepared as ConfigPrepared;
use siros_zkp_catalogues::pattern::systems::SystemSpec;
use siros_zkp_catalogues::pattern::verify as config_verify;
use siros_zkp_catalogues::pattern::witness::{Tested as ConfigTested, Usable as ConfigUsable};
use siros_zkp_catalogues::presenter::{Answer, Prepared};
use siros_zkp_catalogues::prover::{ProofOutput, ProverFailure};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::testing::{
    client_metadata, device_signature, expected_pseudonym, issue, query, session, Issuer, Spec,
    TestProver, TestVerifier, CLIENT_ID, NONCE, NOW, SEED,
};
use siros_zkp_catalogues::verifier_id::PseudonymValue;
use siros_zkp_catalogues::verify::{check_presentation, verify, Rejection, Tolerance, VerifyInput};
use siros_zkp_req::{
    presentations_of, ProofEnvelope, ResultKey, ZkpFormats, ZkpPresentation, ZkpReqQuery,
};
use zeroize::Zeroizing;

type Read = siros_zkp_catalogues::pattern::grammar::Read<NymAuthRulebook>;

/// The Verifier's input for a presentation, at the flow test's clock and tolerance.
fn verify_input<'a>(
    query: &'a Value,
    metadata: &'a Value,
    trust_anchors: &'a [Certificate],
    presentation: &'a [u8],
    session: &'a siros_zkp_catalogues::presenter::Session,
) -> VerifyInput<'a> {
    VerifyInput {
        query,
        client_metadata: metadata,
        session,
        presentation,
        now: DateTime::from_unix(NOW + 5).unwrap(),
        tolerance: Tolerance::seconds(60, 600),
        trust_anchors,
    }
}

/// The catalogued query of `query`, both paths — the two reads must agree.
fn catalogued(query: &Value) -> (NymAuthQuery, ConfigQuery<NymAuthRulebook>) {
    let parsed = siros_zkp_catalogues::testing::read_query(query, ZkpReqQuery::parse)
        .unwrap()
        .unwrap();
    let reference = match NymAuthQuery::from_query(parsed.clone()).unwrap() {
        Catalogued::NymAuth(query) => query,
        Catalogued::OtherType(_) => panic!("a nym_auth query"),
    };
    let config = match ConfigQuery::<NymAuthRulebook>::read(parsed).unwrap() {
        Read::Query(query) => *query,
        Read::OtherType => panic!("a nym_auth query"),
    };
    (reference, config)
}

/// The rule a query breaks, as the request vectors' JSON carries it (the shape
/// `request_vectors.rs` checks against the vectors' `expect`).
fn rule_json(rule: CatalogueRule) -> Value {
    let mut out = json!({"error": rule.code()});
    match rule {
        CatalogueRule::FunctionUnknown { item }
        | CatalogueRule::ParamUnknown { item }
        | CatalogueRule::PseudonymReturnMissing { item }
        | CatalogueRule::ConfigInvalid { item, .. }
        | CatalogueRule::VerInvalid { item, .. }
        | CatalogueRule::PrfInvalid { item, .. }
        | CatalogueRule::PrfUndefined { item, .. }
        | CatalogueRule::VerifierContextInvalid { item, .. }
        | CatalogueRule::RangeSyntax { item, .. }
        | CatalogueRule::RangeInverted { item } => out["item"] = item.value().into(),
        CatalogueRule::PseudonymRepeated { option }
        | CatalogueRule::AgeCheckRepeated { option } => {
            out["option"] = option.map(|option| option.value()).into();
        }
        CatalogueRule::SchemaIdInvalid(_) | CatalogueRule::HolderBindingWaived => {}
    }
    out
}

/// Every request vector: the reference and the config-composed path read it identically,
/// and the config path alone satisfies the vector's own `expect`.
#[test]
fn the_request_vectors_agree() {
    let dir = format!("{}/tests/vectors/request", env!("CARGO_MANIFEST_DIR"));
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "no vector in {dir}");
    let failures: Vec<String> = paths
        .iter()
        .filter_map(|path| {
            let vector: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            let query = match (vector.get("query"), vector.get("query_text")) {
                (Some(v), _) => v.clone(),
                (None, Some(Value::String(t))) => serde_json::from_str(t).unwrap_or(Value::Null),
                _ => Value::Null,
            };
            let metadata = match (
                vector.get("client_metadata"),
                vector.get("client_metadata_text"),
            ) {
                (Some(v), _) => v.clone(),
                (None, Some(Value::String(t))) => serde_json::from_str(t).unwrap_or(Value::Null),
                _ => Value::Null,
            };
            let parsed = siros_zkp_catalogues::testing::read_query(&query, ZkpReqQuery::parse)
                .ok()?
                .ok()?;
            if ZkpFormats::from_client_metadata(&metadata).is_err() {
                return None;
            }
            let reference = match NymAuthQuery::from_query(parsed.clone()) {
                Ok(Catalogued::NymAuth(_)) => json!({"valid": {"catalogue": true}}),
                Ok(Catalogued::OtherType(_)) => json!({"valid": {"catalogue": false}}),
                Err(rule) => rule_json(rule),
            };
            let config = match ConfigQuery::<NymAuthRulebook>::read(parsed) {
                Ok(Read::Query(_)) => json!({"valid": {"catalogue": true}}),
                Ok(Read::OtherType) => json!({"valid": {"catalogue": false}}),
                Err(rule) => rule_json(rule),
            };
            if config != reference {
                Some(format!(
                    "{}: the reference gave {reference}, the config path {config}",
                    path.display()
                ))
            } else if reference != vector["expect"] {
                Some(format!(
                    "{}: both gave {reference}, want {}",
                    path.display(),
                    vector["expect"]
                ))
            } else {
                None
            }
        })
        .collect();
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// The code of a structure rejection, as `presentation_vectors.rs` maps it.
fn rejection_code(r: &Rejection) -> &'static str {
    use siros_zkp_catalogues::prover::ProofFailure;
    use siros_zkp_req::{EncodingError, StructureRejection};
    fn structure_code(s: &StructureRejection) -> &'static str {
        match s {
            StructureRejection::SystemNotListed => "system_not_listed",
            StructureRejection::BackendNotListed => "backend_not_listed",
            StructureRejection::SystemNotOnBackend => "system_not_on_backend",
            StructureRejection::ReqSetMissing => "req_set_missing",
            StructureRejection::ReqSetExtra => "req_set_extra",
            StructureRejection::ReqSetUnknown => "req_set_unknown",
            StructureRejection::ResultKeys => "result_keys",
            StructureRejection::ResultNotTrue { .. } => "result_not_true",
        }
    }
    match r {
        Rejection::Presentation(EncodingError::Cbor(e)) => e.code(),
        Rejection::Presentation(EncodingError::NotMap) => "presentation_not_map",
        Rejection::Presentation(EncodingError::UnknownMember) => "presentation_unknown_member",
        Rejection::Presentation(EncodingError::Missing(_)) => "presentation_member_missing",
        Rejection::Presentation(EncodingError::WrongType(_)) => "presentation_member_wrong_type",
        Rejection::Presentation(EncodingError::OutOfRange(_)) => "presentation_member_range",
        Rejection::Structure(s) => structure_code(s),
        Rejection::Request(_) | Rejection::Unsupported(_) => "request",
        Rejection::Clock => "clock",
        Rejection::Transcript => "transcript",
        Rejection::ProofEncoding(_) | Rejection::Proof(ProofFailure::Encoding) => "proof_encoding",
        Rejection::IssuerKeySet(_) => "issuer_key_set",
        Rejection::ProofTime(_) => "proof_time",
        Rejection::Results(_) => "results",
        Rejection::Proof(ProofFailure::Invalid) => "proof_invalid",
        Rejection::Proof(ProofFailure::PublicInput) => "public_input",
        Rejection::Proof(ProofFailure::Internal) => "verifier_internal",
    }
}

/// Every presentation vector: both structure checks give the same rejection.
#[test]
fn the_presentation_vectors_agree() {
    let dir = format!("{}/tests/vectors/presentation", env!("CARGO_MANIFEST_DIR"));
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "no vector in {dir}");
    let failures: Vec<String> = paths
        .iter()
        .filter_map(|path| {
            let vector: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            let query = match (vector.get("query"), vector.get("query_text")) {
                (Some(v), _) => v.clone(),
                (None, Some(Value::String(t))) => serde_json::from_str(t).unwrap_or(Value::Null),
                _ => Value::Null,
            };
            let metadata = match (
                vector.get("client_metadata"),
                vector.get("client_metadata_text"),
            ) {
                (Some(v), _) => v.clone(),
                (None, Some(Value::String(t))) => serde_json::from_str(t).unwrap_or(Value::Null),
                _ => Value::Null,
            };
            let parsed = siros_zkp_catalogues::testing::read_query(&query, ZkpReqQuery::parse)
                .ok()?
                .ok()?;
            ZkpFormats::from_client_metadata(&metadata).ok()?;
            let text = match (vector.get("vp_token"), vector.get("vp_token_text")) {
                (Some(v), _) => v.to_string(),
                (None, Some(Value::String(t))) => t.clone(),
                _ => panic!("a vector has vp_token or vp_token_text"),
            };
            let presentations = presentations_of(&text, parsed.id(), parsed.multiplicity()).ok()?;
            presentations
                .iter()
                .filter_map(|bytes| {
                    let reference = check_presentation(&query, &metadata, bytes).err();
                    let config = config_verify::check_presentation::<NymAuthRulebook>(
                        &query, &metadata, bytes,
                    )
                    .err();
                    let reference = reference.as_ref().map(rejection_code);
                    let config = config.as_ref().map(rejection_code);
                    (reference != config).then(|| {
                        format!(
                            "{}: the reference gave {reference:?}, the config path {config:?}",
                            path.display()
                        )
                    })
                })
                .next()
        })
        .collect();
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// The config-composed path's spec of a system.
fn spec_of(system: NymAuthSystem) -> &'static SystemSpec<NymAuthSystem> {
    SystemSpec::<NymAuthSystem>::find::<NymAuthRulebook>(&system.id()).unwrap()
}

/// The config's systems table is the reference enum's own values: the identifiers, the
/// proof backends, the pinned artifacts, the `zk_proof` length rule and the bound window.
#[test]
fn the_systems_table_matches_the_reference() {
    for &system in Layout::V1Items.systems() {
        let spec = spec_of(system);
        assert_eq!(spec.tag, system);
        assert_eq!(spec.id, system.id());
        assert_eq!(spec.backends, system.backends());
        assert_eq!(
            spec.artifact.compressed,
            system.circuit_artifact().compressed
        );
        assert_eq!(spec.artifact.content, system.circuit_artifact().content);
        assert_eq!(spec.zk_proof_len, system.zk_proof_len());
        assert_eq!(spec.window, system.bound_window());
    }
}

/// The admission of the credential's issuer chain for the query, against an empty trust
/// store, at `now` — the same glue `testing::presenting` and the wasm presenter run.
fn admission(query: &Value, mdoc: &Mdoc, now: DateTime) -> Result<AdmittedIssuer, Unadmitted> {
    let x5chain = mdoc.issuer_auth().x5chain();
    let chain = IssuerChain::parse(
        x5chain.first().as_bytes(),
        x5chain
            .certificates()
            .skip(1)
            .map(siros_openid4vp::wallet::DerCertificate::as_bytes),
    )
    .unwrap();
    siros_zkp_catalogues::testing::read_query(query, |query| {
        AdmittedIssuer::resolve(
            query,
            Some(&chain),
            &TrustStore::parse("[]").unwrap(),
            siros_openid4vp::host::Timestamp(u64::try_from(now.unix()).unwrap()),
        )
    })
    .unwrap()
}

/// The reference's composed chain for `query` and `data` with `system`, in the session of
/// [`NONCE`]: the pair, the attestation, the answer and the prepared statement.
fn reference_prepared(
    system: NymAuthSystem,
    query: &Value,
    data: &str,
    seed: &[u8; 16],
) -> Prepared {
    let now = DateTime::from_unix(NOW).unwrap();
    let (nym, formats) = {
        let parsed = siros_zkp_catalogues::testing::read_query(query, ZkpReqQuery::parse)
            .unwrap()
            .unwrap();
        let nym = match NymAuthQuery::from_query(parsed).unwrap() {
            Catalogued::NymAuth(nym) => nym,
            Catalogued::OtherType(_) => panic!("a nym_auth query"),
        };
        let formats = ZkpFormats::from_client_metadata(&client_metadata()).unwrap();
        (nym, formats)
    };
    let pair = nym
        .options()
        .map(|option| option.pair(&formats, system, now.date()))
        .find_map(Result::ok)
        .unwrap();
    let mdoc = Mdoc::parse(data).unwrap();
    let tested = TestedAttestation::of(&mdoc, now).unwrap();
    let issuer = admission(query, &mdoc, now).unwrap();
    let usable =
        siros_zkp_catalogues::attestation::UsableAttestation::new(tested, issuer, &nym).unwrap();
    let answer = Answer::new(pair, usable, &SecretSeed::new(Zeroizing::new(*seed))).unwrap();
    Prepared::in_session(answer, &session(query, NONCE)).unwrap()
}

/// The config-composed chain for the same inputs: the same phases, composed by the
/// standard pattern from the rulebook's config.
fn config_prepared(
    system: NymAuthSystem,
    query: &Value,
    data: &str,
    seed: &[u8; 16],
) -> ConfigPrepared<NymAuthRulebook> {
    let now = DateTime::from_unix(NOW).unwrap();
    let (_, formats) = {
        let parsed = siros_zkp_catalogues::testing::read_query(query, ZkpReqQuery::parse)
            .unwrap()
            .unwrap();
        ZkpFormats::from_client_metadata(&client_metadata())
            .map(|formats| (parsed, formats))
            .unwrap()
    };
    let config_query = match ConfigQuery::<NymAuthRulebook>::read(
        siros_zkp_catalogues::testing::read_query(query, ZkpReqQuery::parse)
            .unwrap()
            .unwrap(),
    )
    .unwrap()
    {
        Read::Query(query) => *query,
        Read::OtherType => panic!("a nym_auth query"),
    };
    let pair = config_query
        .options()
        .map(|option| option.pair(&formats, spec_of(system), now.date()))
        .find_map(Result::ok)
        .unwrap();
    let mdoc = Mdoc::parse(data).unwrap();
    let tested = ConfigTested::<NymAuthRulebook>::of(&mdoc, now).unwrap();
    let issuer = admission(query, &mdoc, now).unwrap();
    let usable = ConfigUsable::new(tested, issuer, &config_query).unwrap();
    let answer = ConfigAnswer::new(pair, usable, &SecretSeed::new(Zeroizing::new(*seed))).unwrap();
    ConfigPrepared::in_session(answer, &session(query, NONCE)).unwrap()
}

/// The honest flow, per system: the two composed chains agree on the statement, the data to
/// sign, the job and the pseudonym; the presentations are BYTE-IDENTICAL; and each
/// Verifier accepts both with the same verdict.
#[test]
fn the_honest_flow_is_byte_identical_per_system() {
    let query = {
        let mut q = query(Some("18+"), true);
        q["_req_sets"] = json!([[0, 1], [0]]);
        q
    };
    let ds = Issuer::root(0x11, "Test Document Signer");
    let data = issue(&ds, &Spec::default());
    for &system in Layout::V1Items.systems() {
        let reference = reference_prepared(system, &query, &data, &SEED);
        let config = config_prepared(system, &query, &data, &SEED);

        // The statement, the data to sign and the derivation's pseudonym.
        assert_eq!(config.statement(), reference.statement(), "{system:?}");
        assert_eq!(
            config.data_to_sign().as_bytes(),
            reference.data_to_sign().as_bytes(),
            "{system:?}"
        );
        assert_eq!(
            config.pseudonym().as_bytes(),
            &expected_pseudonym(&SEED, CLIENT_ID),
            "{system:?}"
        );

        // The job: the same public values, the same issuer-signed bytes, the same seed.
        let signature =
            device_signature(Spec::default().device, reference.data_to_sign().as_bytes());
        let reference_job = reference.job(&signature).unwrap();
        let config_job = config.job(&signature).unwrap();
        assert_eq!(
            config_job.statement(),
            reference_job.statement(),
            "{system:?}"
        );
        assert_eq!(
            config_job.issuer_signed(),
            reference_job.issuer_signed(),
            "{system:?}"
        );
        assert_eq!(
            config_job.secret_seed(),
            reference_job.secret_seed(),
            "{system:?}"
        );
        assert_eq!(
            config_job.device_signature().as_bytes(),
            reference_job.device_signature().as_bytes(),
            "{system:?}"
        );

        // The presentation: byte-identical.
        let reference_bytes = reference
            .prove(&signature, &TestProver { fail: None })
            .unwrap()
            .encode()
            .unwrap();
        let config_bytes = config
            .prove(&signature, &TestProver { fail: None })
            .unwrap()
            .encode()
            .unwrap();
        assert_eq!(
            config_bytes, reference_bytes,
            "{system:?}: the presentations differ"
        );

        // Each Verifier accepts both presentations, with the same verdict.
        let trust_anchors = [Certificate::parse(&ds.der).unwrap()];
        let metadata = client_metadata();
        let reference_session = session(&query, NONCE);
        for bytes in [&reference_bytes, &config_bytes] {
            let reference_verified = verify(
                &verify_input(&query, &metadata, &trust_anchors, bytes, &reference_session),
                &TestVerifier,
            )
            .unwrap();
            let config_verified = config_verify::verify::<NymAuthRulebook>(
                &verify_input(&query, &metadata, &trust_anchors, bytes, &reference_session),
                &TestVerifier,
            )
            .unwrap();
            assert_eq!(reference_verified.system, system);
            assert_eq!(config_verified, reference_verified, "{system:?}");
        }
    }
}

/// The readdit differential's inputs: the config-composed chain gives the same statement
/// the reference gives — which `readdit.rs` proves equals readdit's own computation — and
/// assembles a presentation from readdit's own proof output.
#[test]
fn the_readdit_values_agree() {
    let facts: Value = serde_json::from_str(include_str!("vectors/readdit.json")).unwrap();
    let query = query(Some("18+"), true);
    let data = facts["inputs"]["credential"].as_str().unwrap();
    let hex = |v: &Value| -> Vec<u8> {
        let text = v.as_str().unwrap();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    };
    for &system in Layout::V1Items.systems() {
        let reference = reference_prepared(system, &query, data, &SEED);
        let config = config_prepared(system, &query, data, &SEED);
        assert_eq!(config.statement(), reference.statement(), "{system:?}");
        assert_eq!(
            config.data_to_sign().as_bytes(),
            reference.data_to_sign().as_bytes(),
            "{system:?}"
        );
        // Assembling with readdit's own proof output: the config path's pseudonym is the
        // one readdit computed.
        let reference_name = match system {
            NymAuthSystem::LongfellowV1 => "longfellow",
            NymAuthSystem::VegaV1 => "vega",
            NymAuthSystem::LongfellowV07
            | NymAuthSystem::LongfellowV07Item
            | NymAuthSystem::LongfellowV2
            | NymAuthSystem::LongfellowV2Item
            | NymAuthSystem::LongfellowV2Age
            | NymAuthSystem::LongfellowV2ItemAge => {
                panic!("the config shape reads the v1 items alone")
            }
        };
        let output = ProofOutput {
            zk_proof: siros_zkp_req::ZkProof::new(vec![7; system.zk_proof_len().unwrap_or(64)]),
            pseudonym: Some(
                PseudonymValue::try_from(hex(&facts[reference_name]["pseudonym"]).as_slice())
                    .unwrap(),
            ),
        };
        config.assemble(&output).unwrap();
    }
}

/// The pair refusals, the credential failures, the answer failures and the prove failures:
/// both paths refuse the same fixture with the same typed error.
#[test]
fn the_refusal_rules_agree() {
    let now = DateTime::from_unix(NOW).unwrap();
    let ds = Issuer::root(0x11, "Test Document Signer");

    // --- The pair: the same refusals for the same metadata and query edits. ---
    let mut metadata = client_metadata();
    metadata["vp_formats_supported"]["zkp_req"]["system_id_values"] =
        json!(["urn:circuits:vega:nym_auth:v1"]);
    let not_listed = metadata;
    let mut metadata = client_metadata();
    metadata["vp_formats_supported"]["zkp_req"]["proof_backend_values"] = json!(["vega-v1"]);
    let no_backend = metadata;
    let mut bbs = query(None, false);
    bbs["meta"] =
        json!({"source_format": "bbs_cd", "schema_id_value": "eu.europa.ec.eudi.nym_auth.bbs.1"});
    bbs["_req"][0]["params"]["prf"] = json!("hashdh-bls12381g1");
    let mut no_pseudonym = query(Some("18+"), false);
    no_pseudonym["_req"].as_array_mut().unwrap().remove(0);
    let mut psc = query(None, false);
    psc["_req"][0]["params"]["config"] = json!("known-offender-matching-psc");
    let mut bounds = query(None, false);
    bounds["_req"] = json!([
        {"fn_id": "pseudonym", "return": "nym",
         "params": {"config": "known-offender-matching-ssc", "ver": 1, "prf": "sha-256"}},
        {"fn_id": "age_check", "params": {"range": "2027+"}}
    ]);
    let cases: [(&str, Value, Value, &[NymAuthSystem]); 6] = [
        (
            "system_not_listed",
            query(None, false),
            not_listed,
            &[NymAuthSystem::LongfellowV1],
        ),
        (
            "no_listed_backend",
            query(None, false),
            no_backend,
            &[NymAuthSystem::LongfellowV1],
        ),
        (
            "credential_type",
            bbs,
            client_metadata(),
            Layout::V1Items.systems(),
        ),
        (
            "no_pseudonym",
            no_pseudonym,
            client_metadata(),
            Layout::V1Items.systems(),
        ),
        ("config", psc, client_metadata(), Layout::V1Items.systems()),
        (
            "age_bounds",
            bounds,
            client_metadata(),
            Layout::V1Items.systems(),
        ),
    ];
    for (name, query, metadata, systems) in cases {
        let (nym, config_query) = catalogued(&query);
        let formats = ZkpFormats::from_client_metadata(&metadata).unwrap();
        for system in systems {
            let reference = nym
                .options()
                .map(|option| option.pair(&formats, *system, now.date()))
                .find_map(Result::err)
                .unwrap_or_else(|| panic!("{name}: expected a refusal"));
            let config = config_query
                .options()
                .map(|option| option.pair(&formats, spec_of(*system), now.date()))
                .find_map(Result::err)
                .unwrap_or_else(|| panic!("{name}: expected a refusal"));
            assert_eq!(config, reference, "{name}, {system:?}");
        }
    }

    // --- The credential tests: the same codes for the same defects. ---
    let credentials = [
        (
            "validity",
            Spec {
                valid_until: "2026-06-01T00:00:00Z",
                ..Spec::default()
            },
        ),
        (
            "issuer_signature",
            Spec {
                wrong_signature: true,
                ..Spec::default()
            },
        ),
        (
            "other_doc_type",
            Spec {
                doc_type: "eu.europa.ec.eudi.other.1",
                ..Spec::default()
            },
        ),
    ];
    for (name, spec) in credentials {
        let mdoc = Mdoc::parse(&issue(&ds, &spec)).unwrap();
        let reference = TestedAttestation::of(&mdoc, now).unwrap_err();
        let config = ConfigTested::<NymAuthRulebook>::of(&mdoc, now).unwrap_err();
        assert_eq!(config.codes(), reference.codes(), "{name}");
        assert_eq!(config.code(), reference.code(), "{name}");
    }

    // --- The answer: the assertion and the seed. ---
    let answer_cases = [
        (
            "age_out_of_range",
            query(Some("18+"), false),
            Spec {
                birth_date: "2015-01-01",
                ..Spec::default()
            },
            SEED,
        ),
        (
            "seed_mismatch",
            query(None, false),
            Spec::default(),
            [0x5a; 16],
        ),
    ];
    for (name, query, spec, seed) in answer_cases {
        let data = issue(&ds, &spec);
        let now = DateTime::from_unix(NOW).unwrap();
        let (nym, config_query) = catalogued(&query);
        let formats = ZkpFormats::from_client_metadata(&client_metadata()).unwrap();
        let mdoc = Mdoc::parse(&data).unwrap();
        let issuer = admission(&query, &mdoc, now).unwrap();
        let reference = {
            let pair = nym
                .options()
                .map(|option| option.pair(&formats, NymAuthSystem::LongfellowV1, now.date()))
                .find_map(Result::ok)
                .unwrap();
            let tested = TestedAttestation::of(&mdoc, now).unwrap();
            let usable = siros_zkp_catalogues::attestation::UsableAttestation::new(
                tested,
                issuer.clone(),
                &nym,
            )
            .unwrap();
            Answer::new(pair, usable, &SecretSeed::new(Zeroizing::new(seed)))
                .map(drop)
                .unwrap_err()
        };
        let config = {
            let pair = config_query
                .options()
                .map(|option| {
                    option.pair(&formats, spec_of(NymAuthSystem::LongfellowV1), now.date())
                })
                .find_map(Result::ok)
                .unwrap();
            let tested = ConfigTested::<NymAuthRulebook>::of(&mdoc, now).unwrap();
            let usable = ConfigUsable::new(tested, issuer, &config_query).unwrap();
            ConfigAnswer::new(pair, usable, &SecretSeed::new(Zeroizing::new(seed)))
                .map(drop)
                .unwrap_err()
        };
        assert_eq!(config, reference, "{name}");
    }

    // --- The job and the prover: the same failures. ---
    let query = query(None, false);
    let data = issue(&ds, &Spec::default());
    let reference = reference_prepared(NymAuthSystem::LongfellowV1, &query, &data, &SEED);
    let config = config_prepared(NymAuthSystem::LongfellowV1, &query, &data, &SEED);
    let wrong_device = device_signature(0x44, reference.data_to_sign().as_bytes());
    assert_eq!(
        config.job(&wrong_device).unwrap_err(),
        reference.job(&wrong_device).unwrap_err(),
        "device_binding"
    );
    let signature = device_signature(Spec::default().device, reference.data_to_sign().as_bytes());
    let failing = TestProver {
        fail: Some(ProverFailure::CredentialForm),
    };
    assert_eq!(
        config.prove(&signature, &failing).unwrap_err(),
        reference.prove(&signature, &failing).unwrap_err(),
        "credential_form"
    );
    let wrong_pseudonym = ProofOutput {
        zk_proof: siros_zkp_req::ZkProof::new(vec![0; 64]),
        pseudonym: Some(PseudonymValue::new([0xaa; 32])),
    };
    assert_eq!(
        config.assemble(&wrong_pseudonym).unwrap_err(),
        reference.assemble(&wrong_pseudonym).unwrap_err(),
        "pseudonym_mismatch"
    );
    // The `zk_proof` length rule: Vega's rulebook states the exact length, and 64 bytes
    // is not it.
    let reference = reference_prepared(NymAuthSystem::VegaV1, &query, &data, &SEED);
    let config = config_prepared(NymAuthSystem::VegaV1, &query, &data, &SEED);
    let bad_length = ProofOutput {
        zk_proof: siros_zkp_req::ZkProof::new(vec![0; 64]),
        pseudonym: Some(PseudonymValue::new(expected_pseudonym(&SEED, CLIENT_ID))),
    };
    assert_eq!(
        config.assemble(&bad_length).unwrap_err(),
        reference.assemble(&bad_length).unwrap_err(),
        "zk_proof_length"
    );
}

/// The Verifier's refusals: the same rejection codes for the same edited presentations.
#[test]
fn the_verify_refusals_agree() {
    let query = {
        let mut q = query(Some("18+"), true);
        q["_req_sets"] = json!([[0, 1], [0]]);
        q
    };
    let ds = Issuer::root(0x11, "Test Document Signer");
    let data = issue(&ds, &Spec::default());
    let prepared = reference_prepared(NymAuthSystem::LongfellowV1, &query, &data, &SEED);
    let honest = prepared
        .prove(
            &device_signature(Spec::default().device, prepared.data_to_sign().as_bytes()),
            &TestProver { fail: None },
        )
        .unwrap()
        .encode()
        .unwrap();
    let trust_anchors = [Certificate::parse(&ds.der).unwrap()];
    let metadata = client_metadata();

    // G5's tamper cases: the proof check refuses each after every earlier check
    // passed (the Verifier built its statement from the changed value).
    let later_proof_time = |p: &mut ZkpPresentation| {
        let mut envelope = ProofEnvelope::decode(&p.proof).unwrap();
        for (name, value) in &mut envelope.inputs {
            if name.as_str() == "proof_time" {
                *value = Cbor::Tag(0, Box::new(Cbor::Text("2026-10-09T12:00:01Z".to_owned())));
            }
        }
        p.proof = envelope.encode().unwrap();
    };
    let flipped_pseudonym = |p: &mut ZkpPresentation| {
        for (handle, value) in &mut p.results {
            if let (true, Cbor::Bytes(nym)) = (handle.as_str() == "nym", value) {
                nym[0] ^= 1;
            }
        }
    };
    /// One tamper case: its name, the edit it applies, and the session nonce it verifies in.
    type Edit = (&'static str, fn(&mut ZkpPresentation), &'static str);
    let edits: [Edit; 3] = [
        ("proof_time", later_proof_time, NONCE),
        ("result", flipped_pseudonym, NONCE),
        ("other_request", |_| {}, "aNotherNonce-0123456789"),
    ];
    for (name, edit, nonce) in edits {
        let mut p = ZkpPresentation::decode(&honest).unwrap();
        edit(&mut p);
        let bytes = p.encode().unwrap();
        let session = session(&query, nonce);
        let reference = verify(
            &verify_input(&query, &metadata, &trust_anchors, &bytes, &session),
            &TestVerifier,
        )
        .unwrap_err();
        let config = config_verify::verify::<NymAuthRulebook>(
            &verify_input(&query, &metadata, &trust_anchors, &bytes, &session),
            &TestVerifier,
        )
        .unwrap_err();
        assert_eq!(
            rejection_code(&config),
            rejection_code(&reference),
            "{name}"
        );
    }

    // One structural refusal: a result the query does not know is `result_keys`, at
    // both the structure check and the full verify.
    let mut p = ZkpPresentation::decode(&honest).unwrap();
    p.results.push((ResultKey::new("extra"), Cbor::Bool(true)));
    let bytes = p.encode().unwrap();
    let reference_session = session(&query, NONCE);
    let reference = check_presentation(&query, &metadata, &bytes).unwrap_err();
    let config = config_verify::check_presentation::<NymAuthRulebook>(&query, &metadata, &bytes)
        .unwrap_err();
    assert_eq!(
        rejection_code(&config),
        rejection_code(&reference),
        "result_keys"
    );
    let reference = verify(
        &verify_input(
            &query,
            &metadata,
            &trust_anchors,
            &bytes,
            &reference_session,
        ),
        &TestVerifier,
    )
    .unwrap_err();
    let config = config_verify::verify::<NymAuthRulebook>(
        &verify_input(
            &query,
            &metadata,
            &trust_anchors,
            &bytes,
            &reference_session,
        ),
        &TestVerifier,
    )
    .unwrap_err();
    assert_eq!(
        rejection_code(&config),
        rejection_code(&reference),
        "result_keys"
    );
}
