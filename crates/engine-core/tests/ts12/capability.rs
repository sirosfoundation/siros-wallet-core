//! The `transaction_data` capability's surface (wmp-openid4x §2.3): the
//! wire shape the wallet's offer must take — `versions` and `hash_algs` —
//! and the gate's rule: an orchestrator sends entries only to a wallet
//! whose OFFERED capabilities list a version it supports, and the offer
//! is read as offered, never as the negotiated result.

use serde_json::json;
use wmp_core::types::{
    Capabilities, TransactionDataCap, CAPABILITY_TRANSACTION_DATA, TRANSACTION_DATA_VERSION_1,
};

/// The wallet's offer is §2.3's wire shape: the capability named
/// `transaction_data`, its parameters the versions the wallet implements
/// and the hash algorithms it computes — the exact members of the
/// profile's example, so an orchestrator reading the offer by the profile
/// finds what it expects.
#[test]
fn the_wallets_capability_offer_is_the_profiles_wire_shape() {
    let offered = TransactionDataCap {
        versions: vec![TRANSACTION_DATA_VERSION_1],
        hash_algs: vec!["sha-256".to_owned()],
    };
    let wire = serde_json::to_value(&offered).expect("the offer serializes");
    assert_eq!(
        wire,
        json!({"versions": [1], "hash_algs": ["sha-256"]}),
        "wmp-openid4x §2.3's example parameters"
    );
    let mut capabilities = Capabilities::default();
    capabilities.0.insert(
        CAPABILITY_TRANSACTION_DATA.to_owned(),
        serde_json::value::RawValue::from_string(wire.to_string())
            .expect("the parameters are JSON"),
    );
    assert!(
        capabilities.offers_transaction_data(TRANSACTION_DATA_VERSION_1),
        "a v1 offer answers v1"
    );
}

/// The gate's rule (§2.3): the test is on what the wallet OFFERED, not on
/// the negotiated result — negotiation may fall back to every orchestrator
/// capability when a wallet offers none, which is not evidence the wallet
/// supports anything. No capability, an unparsable value, or a version
/// the offer does not list all read as not offered, and the orchestrator
/// MUST NOT send the wallet `transaction_data` (it answers `-31005` and
/// reports `invalid_transaction_data` to the verifier).
#[test]
fn the_gate_reads_what_the_wallet_offered_not_the_negotiated_result() {
    assert!(
        !Capabilities::default().offers_transaction_data(TRANSACTION_DATA_VERSION_1),
        "no offer is no support"
    );
    let mut unparsable = Capabilities::default();
    unparsable.0.insert(
        CAPABILITY_TRANSACTION_DATA.to_owned(),
        serde_json::value::RawValue::from_string(r#""not an object""#.to_owned())
            .expect("the value is JSON"),
    );
    assert!(
        !unparsable.offers_transaction_data(TRANSACTION_DATA_VERSION_1),
        "an unparsable offer is no support"
    );
    let mut other_version = Capabilities::default();
    other_version.0.insert(
        CAPABILITY_TRANSACTION_DATA.to_owned(),
        serde_json::value::RawValue::from_string(r#"{"versions": [2]}"#.to_owned())
            .expect("the value is JSON"),
    );
    assert!(
        !other_version.offers_transaction_data(TRANSACTION_DATA_VERSION_1),
        "a v2-only offer does not answer v1"
    );
}
