//! Scope proof selection to the installation. Exercise the registered catalogue
//! through both phases of the same engine used by the real proof vectors.
mod common;

use common::zkp::{
    nym_host, request_of, try_with_catalogues, verifier_session, zkp_metadata, zkp_query,
    zkp_request,
};
use common::{wallet, Acts, Log, Proofs, WalletHost};
use engine_oid4vp::EngineHost;
use serde_json::json;
use siros_openid4vp::host::{AnsweredContext, AnsweredQuery, FormatHost};
use siros_openid4vp::plugins::{Format, FormatQuery};
use siros_openid4vp::refusal::Refusal;
use siros_openid4vp::routing::QueryContext;
use siros_syntax::AllOf;
use siros_testkit::fixtures::Held;
use siros_testkit::TestFormat;
use siros_zkp_catalogues::capability::Capability;
use siros_zkp_catalogues::plugin::{CatalogueError, NymAuth, ParsedQuery, WalletCatalogue, ZkpReq};
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::testing::v07::{item_vectors, vectors};
use siros_zkp_catalogues::testing::{TestProver, TestVerifier};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_catalogues::wire::ProofAnswer;
use siros_zkp_req::{ProofBackend, SystemId, ZkpReqQuery};
use std::sync::Arc;

/// The test kit's format as an independent, seedless catalogue. Its test
/// presentation only exercises dispatch. It makes no cryptographic claim.
struct Independent(TestFormat);

const EXAMPLE_BACKENDS: &[ProofBackend] = &[ProofBackend::from_static("example")];
impl WalletCatalogue<EngineHost> for Independent {
    fn capabilities(&self) -> Vec<Capability> {
        vec![Capability {
            system: SystemId::new("urn:example:membership"),
            backends: EXAMPLE_BACKENDS,
        }]
    }

    fn claims(&self, query: &ZkpReqQuery) -> bool {
        query
            .items()
            .iter()
            .any(|item| item.fn_id().as_str() == "member")
    }

    fn query<'q>(
        &'q self,
        input: ParsedQuery<'q>,
        context: QueryContext<'q>,
    ) -> Result<Box<dyn FormatQuery + 'q>, AllOf<Refusal>> {
        self.0.query(input.query, context)
    }

    fn answer<'q>(
        &'q self,
        input: ParsedQuery<'q>,
        context: AnsweredContext<'q>,
    ) -> Result<Box<dyn AnsweredQuery<EngineHost> + 'q>, AllOf<Refusal>> {
        self.0.answer(input.query, context)
    }
}

#[tokio::test]
async fn an_independent_catalogue_runs_without_accessing_the_seed_or_nym_prover() {
    let [vector, ..] = vectors();
    let mut wallet_format = ZkpReq::new().unwrap();
    wallet_format
        .register(Independent(TestFormat::new().unwrap()))
        .unwrap();
    let mut metadata = zkp_metadata(&vector);
    metadata["vp_formats_supported"]["zkp_req"] = json!({
        "proof_backend_values": ["example"], "system_id_values": ["urn:example:membership"]
    });
    let query = json!({
        "id":"membership", "format":"zkp_req",
        "meta":{"source_format":"mso_mdoc","doctype_value":"org.example.membership"},
        "_req":[{"fn_id":"member"}]
    });
    let request = request_of(&metadata, &json!([query]), "direct_post.jwt");
    let log = Arc::new(Log::default());
    let held = Held::new(
        "card",
        "zkp_req",
        r#"{"type":"org.example.membership","answers":["membership"]}"#.to_owned(),
    );
    let host =
        WalletHost::new(Arc::clone(&log), Some(wallet(&[held])), Acts::Return).proving(Proofs {
            seeds: vec![],
            devices: vec![],
            prove: Box::new(|_| panic!("unexpected proof job")),
        });
    let (run, result) = try_with_catalogues(log, host, &vector, request, Some(wallet_format)).await;
    result.unwrap();
    assert_eq!(run.asks(), ["ask consent", "ask authentication Presence"]);
    assert!(run.response()["vp_token"]["membership"].is_array());
}

#[test]
fn the_advertisement_only_contains_registered_capabilities_and_conflicts_are_atomic() {
    let mut format =
        ZkpReq::<EngineHost>::from_catalogue(NymAuth::new(&[NymAuthSystem::VegaV1])).unwrap();
    format
        .register(Independent(TestFormat::new().unwrap()))
        .unwrap();
    let expected = json!({
        "proof_backend_values":["vega-v1", "example"],
        "system_id_values":["urn:circuits:vega:nym_auth:v1", "urn:example:membership"]
    });
    assert!(matches!(
        format.register(NymAuth::default()),
        Err(CatalogueError::Duplicate(_))
    ));
    assert!(matches!(
        format.register(NymAuth::new(&[])),
        Err(CatalogueError::Empty)
    ));
    let metadata: serde_json::Value =
        serde_json::from_str(&format.wallet_formats().unwrap().json_compact().to_string()).unwrap();
    assert_eq!(metadata, expected);
}

#[tokio::test]
async fn a_supported_but_disabled_system_never_reaches_a_seed_sign_or_prove_ask() {
    let [vector, ..] = vectors();
    let log = Arc::new(Log::default());
    let host = nym_host(&log, &vector, Some(Box::new(|_| panic!("disabled system"))));
    let format =
        ZkpReq::from_system_ids(&[NymAuthSystem::LongfellowV2.id().as_str().to_owned()]).unwrap();
    let (run, result) =
        try_with_catalogues(log, host, &vector, zkp_request(&vector), Some(format)).await;
    result.unwrap();
    assert!(!run.asks().iter().any(|ask| ask.starts_with("ask seed")
        || ask.starts_with("ask sign")
        || ask.starts_with("ask proof")));
    assert_eq!(run.response()["error"], "vp_formats_not_supported");
}

#[tokio::test]
async fn an_age_query_skips_the_listed_pseudonym_system_and_returns_no_handle() {
    let [fixed, ..] = vectors();
    let [_, _, pid] = item_vectors();
    for original in [fixed, pid.without_psc()] {
        let nym = original.v2();
        let nym_system = nym.system();
        let vector = nym.age_only();
        let mut metadata = zkp_metadata(&vector);
        metadata["vp_formats_supported"]["zkp_req"]["system_id_values"] =
            json!([nym_system.id().as_str(), vector.system().id().as_str()]);
        let query = zkp_query(&vector);
        let request = request_of(&metadata, &json!([query]), "direct_post.jwt");
        let log = Arc::new(Log::default());
        let host = nym_host(
            &log,
            &vector,
            Some(Box::new(|job| {
                ProofAnswer::of(job, &TestProver { fail: None })
                    .encode()
                    .unwrap()
            })),
        );
        let format = ZkpReq::from_catalogue(NymAuth::new(&NymAuthSystem::V2)).unwrap();
        let (run, result) = try_with_catalogues(log, host, &vector, request, Some(format)).await;
        result.unwrap();
        let verified = verify(
            &VerifyInput {
                query: &query,
                client_metadata: &metadata,
                session: &verifier_session(),
                presentation: &run.presentation(),
                now: vector.proof_time(),
                tolerance: Tolerance::seconds(60, 600),
                trust_anchors: &[vector.trust_anchor()],
            },
            &TestVerifier,
        )
        .unwrap();
        assert_eq!(verified.system, vector.system());
        assert!(verified.results.is_empty());
    }
}
