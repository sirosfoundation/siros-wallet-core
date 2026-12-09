// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The cross-repo API's surface — the first consumer report's four gaps
//! (the CLI wallet session's wiring attempt, commit 79146af), each
//! guarded against its return:
//!
//! 1. The consumer names every type of the glue's signatures through
//!    the glue alone (the re-exports), never reaching into the
//!    presentation crates' own paths.
//! 2. A no-transaction source exists to implement (the honest walking
//!    skeleton), and the `DateTime` the config wants constructs from
//!    the wall clock.
//! 3. The store projection: the consumer holds store records — the
//!    entry constructor is public and the projection assigns the
//!    state's numeric ids invisibly — and the pick resolves to the
//!    STORE's own identifier, what the presenter's store reads.
//! 4. The proof-choice closure's argument types name through the glue.

use engine_host_match::{
    match_request, match_store, now, parse_entries, EngineMatchRequest, MatchConfig,
    NoTransactions, ProofChoice, StoreCredential, UsableCredential, ZkpQuery,
};
use engine_ports::{MatchParams, VerifierInfo};
use serde_json::json;
use siros_wallet_state::{BatchId, CredentialEntry, CredentialId, InstanceId, KeyId};

use siros_presentation::testing::wallet::{sd_jwt, VCT};

/// The engine's match ask for a DCQL query document.
fn params(query: serde_json::Value) -> MatchParams {
    MatchParams {
        flow_id: "flow-1".to_owned(),
        dcql_query: Some(query),
        scope: String::new(),
        verifier: VerifierInfo {
            name: "The Verifier".to_owned(),
            client_id: "https://verifier.example".to_owned(),
            client_id_scheme: engine_ports::ClientIdScheme::X509SanDns,
            domain: "verifier.example".to_owned(),
            logo_uri: String::new(),
            trusted: true,
            framework: String::new(),
            reason: String::new(),
            trust_context: None,
            registration: None,
        },
        transaction_data: Vec::new(),
        client_metadata: None,
    }
}

fn request(query: serde_json::Value) -> EngineMatchRequest {
    EngineMatchRequest::of(
        &params(query),
        siros_oid4vp::RequestSignature::Signed,
        siros_transaction_data::Channel::Redirect,
    )
    .expect("the request parses")
}

/// The proof-choice closure's argument types — the consumer builds the
/// Box naming them through the glue (gap 4).
#[test]
fn the_proof_choice_closure_names_its_types_through_the_glue() {
    let choose: engine_host_match::ProofChoiceFn = Box::new(
        |_credential: &UsableCredential<'_>, _zkp: &ZkpQuery| -> Result<ProofChoice, String> {
            Err("no zkp in this test".to_owned())
        },
    );
    drop(choose);
}

/// The `DateTime` the config wants constructs from the wall clock, and
/// the no-transaction source implements the bound the config asks (gap
/// 2) — the walking skeleton wires a full MatchConfig with them alone.
#[test]
fn the_config_constructs_from_the_wall_clock_and_the_no_source() {
    let when = now().expect("the wall clock is after the epoch");
    let config: MatchConfig<'_, NoTransactions> = MatchConfig {
        trust: Box::leak(Box::new(
            siros_trust::TrustStore::parse("[]").expect("the empty store parses"),
        )),
        now: when,
        systems: &[],
        policy: Ok(()),
        choose: Box::new(|_, _| -> Result<ProofChoice, String> {
            Err("no zkp in this test".to_owned())
        }),
        source: Box::leak(Box::new(NoTransactions)),
        records: &[],
    };
    // A real query over an empty wallet state answers no-offer with
    // the wiring in place: the skeleton's MatchConfig is a complete
    // config, proven by reaching the matching itself.
    let empty = request(json!({
        "credentials": [{
            "id": "pid",
            "format": "dc+sd-jwt",
            "meta": {"vct_values": [VCT]}
        }]
    }));
    let Err(engine_host_match::MatchError::NoOffer(_)) = match_request(&empty, &[], config) else {
        panic!("the empty wallet offers nothing");
    };
}

/// The entry constructor is public (gap 1): the consumer builds the
/// wallet state's entry shape from its own records.
#[test]
fn the_entry_constructor_builds_the_state_shape() {
    let entry = CredentialEntry::of(
        CredentialId::new(7),
        "dc+sd-jwt".to_owned(),
        "the credential bytes".to_owned(),
        KeyId::known("key-7".to_owned()),
        InstanceId::new(7),
        BatchId::new(7),
        None,
        None,
        Vec::new(),
    );
    assert_eq!(entry.credential_id().to_string(), "7");
    assert_eq!(entry.format().as_str(), "dc+sd-jwt");
    // An unknown binding key stays None: the credential matches only
    // the queries that ask no holder binding.
    let unbound = CredentialEntry::of(
        CredentialId::new(8),
        "dc+sd-jwt".to_owned(),
        "more bytes".to_owned(),
        None,
        InstanceId::new(8),
        BatchId::new(8),
        None,
        None,
        Vec::new(),
    );
    assert!(unbound.key_id().is_none());
}

/// The store projection (gaps 1 and 3): the consumer holds store
/// records, and the pick resolves to the STORE's own identifier — the
/// string the presenter's store reads back, not the numeric id the
/// projection assigned.
#[test]
fn the_store_projection_picks_with_the_stores_own_identifier() {
    let credential = sd_jwt(VCT, &[("given_name", json!("Alice"))]);
    let store = vec![StoreCredential {
        store_id: "8b1b1e0e-4f2d-4a7c-9f3e-2d5c6a7b8d9e".to_owned(),
        format: "dc+sd-jwt".to_owned(),
        data: credential,
        binding_kid: Some("key-1".to_owned()),
    }];
    let config: MatchConfig<'_, NoTransactions> = MatchConfig {
        trust: Box::leak(Box::new(
            siros_trust::TrustStore::parse("[]").expect("the empty store parses"),
        )),
        now: now().expect("the wall clock"),
        systems: &[],
        policy: Ok(()),
        choose: Box::new(|_, _| -> Result<ProofChoice, String> {
            Err("no zkp in this test".to_owned())
        }),
        source: Box::leak(Box::new(NoTransactions)),
        records: &[],
    };
    let matched = match_store(
        &request(json!({
            "credentials": [{
                "id": "pid",
                "format": "dc+sd-jwt",
                "meta": {"vct_values": [VCT]},
                "claims": [{"path": ["given_name"]}]
            }]
        })),
        &store,
        config,
    )
    .expect("the store projection offers");

    // The render names the store's identifier, never the projection's
    // numeric one.
    let members = matched.members(0);
    assert_eq!(
        members[0].1,
        vec!["8b1b1e0e-4f2d-4a7c-9f3e-2d5c6a7b8d9e".to_owned()],
        "the member names the store's own id: {members:?}"
    );

    // The store-path pick: the glue builds the Pick from the store's
    // own identifier; the numeric id never reaches the consumer.
    let pick = matched
        .pick_of(0, "pid", "8b1b1e0e-4f2d-4a7c-9f3e-2d5c6a7b8d9e")
        .expect("the store pick builds");
    let answer = matched.pick(&[pick]).expect("the pick answers");
    assert_eq!(
        answer.selections[0].credential_id, "8b1b1e0e-4f2d-4a7c-9f3e-2d5c6a7b8d9e",
        "the selection names what the presenter's store reads"
    );
}

/// The parse path the wallet-state consumers use still answers (the
/// non-store projection unchanged).
#[test]
fn the_wallet_state_path_still_answers() {
    let credential = sd_jwt(VCT, &[("given_name", json!("Alice"))]);
    let entry = CredentialEntry::of(
        CredentialId::new(1),
        "dc+sd-jwt".to_owned(),
        credential,
        KeyId::known("key-1".to_owned()),
        InstanceId::new(1),
        BatchId::new(1),
        None,
        None,
        Vec::new(),
    );
    let parsed = parse_entries(&[entry]);
    assert_eq!(parsed.len(), 1, "the built entry parses");
}
