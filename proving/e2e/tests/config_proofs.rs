//! The config-composed chain with REAL proofs, per system (#198's CI layer: the proving e2e
//! against the standard pattern driven by `NymAuthRulebook`) — the same fixtures
//! `real_proofs.rs` drives through the reference, with the outputs asserted identical.
//!
//! The config-composed presenter produces the same `ProofJob` the reference's does — the
//! prover interface's own type — so the real backends prove it unchanged; the statement,
//! the assembled presentation and the Verifier's verdict are the reference chain's.
//!
//! Slow, so ignored. `proving/scripts/fetch-artifacts.sh`, then
//! `cargo test --release --manifest-path proving/Cargo.toml -- --ignored`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use serde_json::{json, Value};
use siros_mdoc::stored::StoredMdoc;
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::wallet::DerCertificate;
use siros_trust::{AdmittedIssuer, Certificate, IssuerChain, TrustStore, Unadmitted};
use siros_zkp_backend_longfellow::{LongfellowProver, LongfellowVerifier};
use siros_zkp_backend_vega::VegaNymAuth;
use siros_zkp_catalogues::artifact::Pinned;
use siros_zkp_catalogues::attestation::{SecretSeed, TestedAttestation};
use siros_zkp_catalogues::catalogue::{Catalogued, NymAuthQuery};
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::pattern::answer::Answer as ConfigAnswer;
use siros_zkp_catalogues::pattern::grammar::Query as ConfigQuery;
use siros_zkp_catalogues::pattern::present::Prepared as ConfigPrepared;
use siros_zkp_catalogues::pattern::systems::SystemSpec;
use siros_zkp_catalogues::pattern::verify as config_verify;
use siros_zkp_catalogues::pattern::witness::{Tested as ConfigTested, Usable as ConfigUsable};
use siros_zkp_catalogues::presenter::Answer;
use siros_zkp_catalogues::prover::{ProofVerifier, Prover};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::testing::{
    client_metadata, device_signature, expected_pseudonym, issue, query, read_query, session,
    Issuer, Spec, CLIENT_ID, NONCE, NOW, SEED,
};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_req::{ZkpFormats, ZkpReqQuery};
use zeroize::Zeroizing;

/// The fetched artifact at `path`, checked against `system`'s pin.
fn pinned(system: NymAuthSystem, path: &str) -> Pinned {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../artifacts")
        .join(path);
    let bytes = std::fs::read(&file).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; run proving/scripts/fetch-artifacts.sh",
            file.display()
        )
    });
    Pinned::check(&system.circuit_artifact().compressed, bytes).unwrap()
}

/// The admission of the fixture credential's issuer for the query, at `now`.
fn admission(
    query: &Value,
    mdoc: &StoredMdoc,
    now: DateTime,
) -> Result<AdmittedIssuer, Unadmitted> {
    let x5chain = mdoc.issuer_auth().x5chain();
    let chain = IssuerChain::parse(
        x5chain.first().as_bytes(),
        x5chain.certificates().skip(1).map(DerCertificate::as_bytes),
    )
    .unwrap();
    read_query(query, |query| {
        AdmittedIssuer::resolve(
            query,
            Some(&chain),
            &TrustStore::parse("[]").unwrap(),
            Timestamp(u64::try_from(now.unix()).unwrap()),
        )
    })
    .unwrap()
}

/// The config-composed chain for `query` and `data` with `system`: the pattern's phases
/// over the rulebook's config, in the session of [`NONCE`].
fn config_prepared(
    system: NymAuthSystem,
    query: &Value,
    data: &str,
    seed: &[u8; 16],
) -> ConfigPrepared<NymAuthRulebook> {
    let now = DateTime::from_unix(NOW).unwrap();
    let zkp_query = read_query(query, ZkpReqQuery::parse).unwrap().unwrap();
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
    let mdoc = StoredMdoc::parse(data).unwrap();
    let tested = ConfigTested::<NymAuthRulebook>::of(&mdoc, now).unwrap();
    let issuer = admission(query, &mdoc, now).unwrap();
    let usable = ConfigUsable::new(tested, issuer, &config_query).unwrap();
    let answer = ConfigAnswer::new(pair, usable, &SecretSeed::new(Zeroizing::new(*seed))).unwrap();
    ConfigPrepared::in_session(answer, &session(query, NONCE)).unwrap()
}

/// The reference's chain for the same inputs, for the job and statement comparison.
fn reference_prepared(
    system: NymAuthSystem,
    query: &Value,
    data: &str,
    seed: &[u8; 16],
) -> siros_zkp_catalogues::presenter::Prepared {
    let now = DateTime::from_unix(NOW).unwrap();
    let zkp_query = read_query(query, ZkpReqQuery::parse).unwrap().unwrap();
    let nym = match NymAuthQuery::from_query(zkp_query).unwrap() {
        Catalogued::NymAuth(nym) => nym,
        Catalogued::OtherType(_) => panic!("the fixture query is a nym_auth query"),
    };
    let formats = ZkpFormats::from_client_metadata(&client_metadata()).unwrap();
    let pair = nym
        .options()
        .map(|option| option.pair(&formats, system, now.date()))
        .find_map(Result::ok)
        .unwrap();
    let mdoc = StoredMdoc::parse(data).unwrap();
    let tested = TestedAttestation::of(&mdoc, now).unwrap();
    let issuer = admission(query, &mdoc, now).unwrap();
    let usable =
        siros_zkp_catalogues::attestation::UsableAttestation::new(tested, issuer, &nym).unwrap();
    let answer = Answer::new(pair, usable, &SecretSeed::new(Zeroizing::new(*seed))).unwrap();
    siros_zkp_catalogues::presenter::Prepared::in_session(answer, &session(query, NONCE)).unwrap()
}

/// One system's real proving over the config-composed chain: the job equals the reference
/// chain's, the real prover proves it, the assembled presentation verifies with the real
/// verifier — and the reference's Verifier accepts it too.
fn run(
    system: NymAuthSystem,
    prover: &dyn Prover<NymAuthRulebook>,
    verifier: &dyn ProofVerifier<NymAuthSystem>,
) {
    let ds = Issuer::root(0x11, "Test Document Signer");
    let data = issue(&ds, &Spec::default());
    let query = {
        let mut q = query(Some("18+"), true);
        q["_req_sets"] = json!([[0, 1], [0]]);
        q
    };

    let reference = reference_prepared(system, &query, &data, &SEED);
    let config = config_prepared(system, &query, &data, &SEED);

    // The same data to sign, the same statement — and the same job for the real prover.
    assert_eq!(
        config.data_to_sign().as_bytes(),
        reference.data_to_sign().as_bytes()
    );
    assert_eq!(config.statement(), reference.statement());
    let signature = device_signature(Spec::default().device, config.data_to_sign().as_bytes());
    let reference_job = reference.job(&signature).unwrap();
    let config_job = config.job(&signature).unwrap();
    assert_eq!(config_job.statement(), reference_job.statement());
    assert_eq!(config_job.issuer_signed(), reference_job.issuer_signed());
    assert_eq!(config_job.secret_seed(), reference_job.secret_seed());

    // The real prover proves the config-composed chain's job.
    let output = prover.prove(&config_job).unwrap();
    assert_eq!(
        output.pseudonym.as_ref().unwrap().as_bytes(),
        &expected_pseudonym(&SEED, CLIENT_ID)
    );
    let presentation = config.assemble(&output).unwrap();

    // The real Verifier, through the config-composed verify: accepted.
    let trust_anchors = [Certificate::parse(&ds.der).unwrap()];
    let metadata = client_metadata();
    let reference_session = session(&query, NONCE);
    let input = VerifyInput {
        query: &query,
        client_metadata: &metadata,
        session: &reference_session,
        presentation: &presentation.encode().unwrap(),
        now: DateTime::from_unix(NOW + 5).unwrap(),
        tolerance: Tolerance::seconds(60, 600),
        trust_anchors: &trust_anchors,
    };
    let verified = config_verify::verify::<NymAuthRulebook>(&input, verifier).unwrap();
    assert_eq!(verified.statement().system(), system);
    let pseudonym = expected_pseudonym(&SEED, CLIENT_ID).to_vec();
    assert!(verified
        .results()
        .iter()
        .any(|(handle, value)| *handle == "nym"
            && *value == siros_openid4vp::cbor::Value::Bytes(pseudonym.clone())));

    // And the reference's own Verifier accepts the config path's presentation.
    verify(&input, verifier).unwrap();
}

/// Longfellow's real circuits, over the config-composed chain.
#[test]
#[ignore = "real proofs: run with --release after proving/scripts/fetch-artifacts.sh"]
fn longfellow_config_composed() {
    let circuits = pinned(NymAuthSystem::LongfellowV1, "longfellow/circuits.zst");
    let prover = LongfellowProver::load(&circuits).unwrap();
    let verifier = LongfellowVerifier::load(&circuits).unwrap();
    run(NymAuthSystem::LongfellowV1, &prover, &verifier);
}

/// Vega's real circuits, over the config-composed chain.
#[test]
#[ignore = "real proofs: run with --release after proving/scripts/fetch-artifacts.sh"]
fn vega_config_composed() {
    let keys = VegaNymAuth::load(&pinned(NymAuthSystem::VegaV1, "vega/shapes.zst")).unwrap();
    run(NymAuthSystem::VegaV1, &keys, &keys);
}
