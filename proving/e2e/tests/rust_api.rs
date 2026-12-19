//! Native callers choose providers once, then supply circuit bytes on demand.
//! Exercise the public 0.7 vectors without an engine or Wasm runtime.
#![allow(clippy::unwrap_used)]

use siros_trust::TrustStore;
use siros_zkp_catalogues::{
    attestation::SecretSeed,
    standalone::{Credential, Request},
    testing::v07::{vectors, Channel07, Vector},
    verify::Tolerance,
    Zkp,
};
use zeroize::Zeroizing;

const CHANNEL: Channel07 = Channel07::Redirect;

fn native() -> Zkp {
    Zkp::new(siros_zkp_backend_longfellow::providers().chain(siros_zkp_backend_vega::providers()))
        .unwrap()
}

fn request(vector: &Vector, range: &str) -> Request {
    Request {
        query: vector.query(Some(range)),
        client_metadata: vector.client_metadata(),
        session: vector.session(CHANNEL),
        option: None,
    }
}

#[test]
fn holder_can_check_the_request_before_loading_or_signing() {
    assert_eq!(Zkp::new([]).err(), Some("invalid_plugins"));
    let provider = siros_zkp_backend_vega::providers().next().unwrap();
    assert_eq!(
        Zkp::new([provider, provider]).err(),
        Some("invalid_plugins")
    );

    let [vector, ..] = vectors();
    let zkp = native();
    let now = vector.proof_time();
    let data = vector.data();
    let seed = SecretSeed::new(Zeroizing::new(vector.secret_seed()));
    let store = TrustStore::parse("[]").unwrap();
    let credential = Credential {
        issuer_signed: &data,
        seed: &seed,
        issuer_trust_store: &store,
    };
    let allowed = request(&vector, "16+");
    assert_eq!(
        zkp.can_prove(&allowed, credential, now),
        Ok(vector.system())
    );
    assert_eq!(
        zkp.can_prove(&request(&vector, "99+"), credential, now),
        Err("age_out_of_range")
    );
    assert_eq!(
        zkp.prove(&allowed, credential, now, |_| Err("unexpected_signing")),
        Err("circuit_loader_required")
    );
}

fn round_trip(vector: &Vector, directory: &str) {
    let mut zkp = native();
    let request = request(vector, "16+");
    let now = vector.proof_time();
    let system = vector.system();
    let pin = zkp.circuit(system).unwrap().unwrap();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../artifacts")
        .join(directory)
        .join(pin.name);
    let bytes = std::fs::read(path).unwrap();
    let mut corrupt = bytes.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert_eq!(zkp.load_circuit(system, corrupt), Err("artifact_pin"));
    assert_eq!(zkp.circuit(system).unwrap(), Some(pin));
    zkp.load_circuit(system, bytes).unwrap();
    assert!(zkp.circuit(system).unwrap().is_none());

    let credential = Credential {
        issuer_signed: &vector.data(),
        seed: &SecretSeed::new(Zeroizing::new(vector.secret_seed())),
        issuer_trust_store: &TrustStore::parse("[]").unwrap(),
    };
    let presentation = zkp
        .prove(&request, credential, now, |bytes| {
            assert_eq!(bytes, vector.device_sig_structure(CHANNEL));
            Ok(vector.device_signature(CHANNEL))
        })
        .unwrap();
    let verified = zkp
        .verify(
            &request,
            &presentation,
            now,
            Tolerance::seconds(0, 60),
            &[vector.trust_anchor()],
        )
        .unwrap();
    assert_eq!(verified.system, system);
    assert_eq!(verified.results.is_empty(), system.age_only());
}

#[test]
#[ignore = "real proof: run in release mode after proving/scripts/fetch-artifacts.sh"]
fn external_circuit_serves_both_prover_and_verifier() {
    let [vector, ..] = vectors();
    round_trip(&vector, "longfellow-v07");
}

#[cfg(feature = "v2")]
#[test]
#[ignore = "real proof: use the staged v2 workspace in release mode"]
fn age_only_proof_returns_no_pseudonym() {
    let [vector, ..] = vectors();
    round_trip(&vector.age_only(), "longfellow-v2-age");
}
