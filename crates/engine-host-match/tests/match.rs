// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The glue's guarantees, proven over the presentation core's own
//! fixtures: the fixture SD-JWT offers through the engine's
//! `MatchParams` shape, the pick resolves into the engine's
//! `MatchResult`, and the disclosed claims are exactly the DCQL query's
//! own selection — `siros-dcql`'s claim selection (OpenID4VP 1.0,
//! Section 6.3) is the tested primitive this glue must name, not
//! re-derive. The chainless fixture admits because the query names no
//! `trusted_authorities` (TR3: a credential without a chain is admitted
//! only by a query that names no authority).

use std::convert::Infallible;

use engine_host_match::{
    match_request, parse_entries, EngineMatchRequest, MatchConfig, MatchError,
};
use engine_ports::{MatchParams, VerifierInfo};
use serde_json::{json, Value};
use siros_credential::UsableCredential;
use siros_dcql::QueryId;
use siros_oid4vp::RequestSignature;
use siros_presentation::testing::wallet::{sd_jwt, VCT};
use siros_presentation::{OfferIndex, Pick, ProofChoice, TransactionSource};
use siros_transaction_data::{Channel, TransactionDataError};
use siros_wallet_state::WalletState;

/// The wallet state of `(format, data, id)` entries — the same entry
/// shape the presentation tests' fixture wallet builds (the state's own
/// `parse` is the reader under test here: the glue reads what the state
/// gives).
fn state(entries: &[(&str, &str, u64)]) -> WalletState {
    let credentials: Vec<Value> = entries
        .iter()
        .map(|(format, data, id)| {
            json!({
                "credentialId": id,
                "format": format,
                "data": data,
                "kid": format!("key-{id}"),
                "instanceId": id,
                "batchId": id,
                "credentialIssuerIdentifier": "https://issuer.example",
                "credentialConfigurationId": "example"
            })
        })
        .collect();
    let text = json!({
        "schemaVersion": 4,
        "credentials": credentials,
        "keypairs": [],
        "presentations": [],
        "settings": {"openidRefreshTokenMaxAgeInSeconds": "0"},
        "credentialIssuanceSessions": []
    })
    .to_string();
    WalletState::parse(&text).unwrap_or_else(|_| panic!("the fixture state parses"))
}

/// The engine's match ask for a DCQL query document.
fn params(query: Value) -> MatchParams {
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

/// A source that serves nothing: the request carries no transaction
/// data, so the pipeline never asks it.
struct NoTransactions;

impl TransactionSource<UsableCredential<'_>> for NoTransactions {
    type Deferral = Infallible;

    fn first_match(
        &self,
        _entries: &[&siros_transaction_data::Entry],
        _credential: &UsableCredential<'_>,
    ) -> Result<siros_transaction_data::Selection, TransactionDataError> {
        unreachable!("the request carries no transaction data")
    }

    fn knows(
        &self,
        _entry: &siros_transaction_data::Entry,
        _credential: &UsableCredential<'_>,
    ) -> bool {
        false
    }
}

/// The match config the fixture warrants: an empty trust store (the
/// query names no authority), the fixture's now, no nym systems, the
/// policy passed, a choose that never runs (no `zkp_req` query), no
/// transaction source, no history.
fn config() -> MatchConfig<'static, NoTransactions> {
    MatchConfig {
        trust: Box::leak(Box::new(
            siros_trust::TrustStore::parse("[]").expect("the empty store parses"),
        )),
        now: siros_codec::date::DateTime::parse("2026-12-04T10:00:00Z")
            .expect("the fixture now parses"),
        systems: &[],
        policy: Ok(()),
        choose: Box::new(|_credential, _zkp| -> Result<ProofChoice, String> {
            Err("the claims-only test never chooses a proof".to_owned())
        }),
        source: Box::leak(Box::new(NoTransactions)),
        records: &[],
    }
}

#[test]
fn the_fixture_credential_offers_and_the_pick_answers_the_engine() {
    let credential = sd_jwt(
        VCT,
        &[
            ("given_name", json!("Alice")),
            ("family_name", json!("Doe")),
        ],
    );
    let wallet = state(&[("dc+sd-jwt", &credential, 1)]);
    let credentials = parse_entries(wallet.credentials());
    assert_eq!(credentials.len(), 1, "the fixture entry parses");

    let request = EngineMatchRequest::of(
        &params(json!({
            "credentials": [{
                "id": "pid",
                "format": "dc+sd-jwt",
                "meta": {"vct_values": [VCT]},
                "claims": [{"path": ["given_name"]}]
            }]
        })),
        RequestSignature::Signed,
        Channel::Redirect,
    )
    .expect("the request parses");
    let matched = match_request(&request, &credentials, config()).expect("the match offers");

    // The one offer answers the one query with the one credential.
    assert_eq!(matched.offers().len(), 1, "one offer over one credential");
    let members = matched.members(0);
    assert_eq!(members.len(), 1, "the offer's members: {members:?}");
    assert_eq!(members[0].0, "pid", "the member answers the query by id");
    assert_eq!(
        members[0].1,
        vec!["1".to_owned()],
        "the member names the wallet credential"
    );

    // The pick resolves into the engine's answer, with the claims the
    // query itself selected (Section 6.3's ["given_name"]).
    let answer = matched
        .pick(&[Pick::new(
            OfferIndex::new(0),
            QueryId::parse("pid").expect("the query id"),
            siros_wallet_state::CredentialId::new(1),
        )])
        .expect("the pick answers");
    assert_eq!(answer.selections.len(), 1, "one selection per query");
    assert_eq!(answer.selections[0].credential_query_id, "pid");
    assert_eq!(answer.selections[0].credential_id, "1");
    assert_eq!(
        answer.selections[0].disclosed_claims,
        vec![json!(["given_name"]).to_string()],
        "the disclosed claim is the query's own selection, as a full DCQL claim path"
    );
}

#[test]
fn a_query_for_another_type_offers_nothing() {
    let credential = sd_jwt(VCT, &[("given_name", json!("Alice"))]);
    let wallet = state(&[("dc+sd-jwt", &credential, 1)]);
    let credentials = parse_entries(wallet.credentials());

    let request = EngineMatchRequest::of(
        &params(json!({
            "credentials": [{
                "id": "other",
                "format": "dc+sd-jwt",
                "meta": {"vct_values": ["https://issuer.example/other"]}
            }]
        })),
        RequestSignature::Signed,
        Channel::Redirect,
    )
    .expect("the request parses");
    let refused = match_request(&request, &credentials, config());
    let Err(error) = refused else {
        panic!("a query the wallet does not answer offers nothing");
    };
    assert!(
        matches!(error, MatchError::NoOffer(_)),
        "the refusal is no-offer: {error}"
    );
}

#[test]
fn a_scope_request_is_refused_not_guessed() {
    let mut scope_params = params(json!({
        "credentials": [{
            "id": "pid",
            "format": "dc+sd-jwt",
            "meta": {"vct_values": [VCT]}
        }]
    }));
    scope_params.dcql_query = None;
    scope_params.scope = "pid".to_owned();
    let refused =
        EngineMatchRequest::of(&scope_params, RequestSignature::Signed, Channel::Redirect);
    let Err(error) = refused else {
        panic!("a scope ask is a protocol fault to refuse");
    };
    assert!(
        matches!(error, MatchError::Scope),
        "the refusal names the scope: {error}"
    );
}
