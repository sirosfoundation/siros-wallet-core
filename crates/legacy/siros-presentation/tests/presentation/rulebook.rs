//! The rulebook registry's dispatch through the native respond flow (#198): the plan's
//! `rulebook` selection — `config nym_auth` (the default) or `native nym_auth` (the native
//! plugin, the hand-written chain) — picks the chain phase 2 composes the nym_auth proof
//! with. Both selections give byte-identical presentations, and the verifier accepts
//! either (the equivalence bar the chains' own tests pin; this pins the dispatch).

use ciborium::Value as Ciborium;
use serde_json::json;
use siros_codec::date::DateTime;
use siros_oid4vp::{ClientId, Handover, VerifiedRequest};
use siros_presentation::PlanInput;
use siros_trust::Certificate;
use siros_zkp_catalogues::presenter::Session;
use siros_zkp_catalogues::registry::Shape;
use siros_zkp_catalogues::testing::{query, Spec, TestVerifier};
use siros_zkp_catalogues::verifier_id::{Intermediary, VerifierId};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};

use crate::verifier::{
    client_metadata, decrypt_cwt, get, redirect_handover, redirect_signed, signed_client_id, NONCE,
    NOW, STATE,
};
use crate::wallet::{nym_auth, nym_auth_issuer, respond, Held, Wallet};

/// A wallet holding the nym_auth attestation.
fn wallet() -> Wallet {
    let (data, auxiliary) = nym_auth(&Spec::default());
    let mut nym = Held::new(1, "mso_mdoc", data);
    nym.metadata = Some(auxiliary);
    Wallet::new(vec![nym])
}

/// A request for a nym_auth proof: a pseudonym and an adult's age check, over a redirect
/// with `direct_post.cwt`.
fn request() -> VerifiedRequest {
    redirect_signed(&json!({
        "response_type": "vp_token",
        "response_mode": "direct_post.cwt",
        "nonce": NONCE,
        "state": STATE,
        "client_metadata": client_metadata(),
        "dcql_query": {"credentials": [query(Some("18+"), true)]}
    }))
}

/// The wallet's `nym` presentation of `request`, with the host's `rulebook` selection.
fn presented(input: &PlanInput<'_>) -> Vec<u8> {
    let response = respond(input);
    let authorization = decrypt_cwt(response.submission());
    let token = get(&authorization, &Ciborium::Text("vp_token".into()));
    let [presentation] = &get(token, &Ciborium::Text("nym".into()))
        .as_array()
        .unwrap()[..]
    else {
        panic!("one presentation")
    };
    let mut encoded = Vec::new();
    ciborium::into_writer(presentation, &mut encoded).unwrap();
    encoded
}

/// nym_auth's verifier accepts `presentation`, the CBOR `ZkpPresentation` answering
/// `query`, in the session of the redirect handover.
fn accepted(query: &serde_json::Value, presentation: &[u8]) {
    let client_id = ClientId::parse(&signed_client_id()).unwrap();
    let session = Session {
        handover: Handover::from_cbor(&redirect_handover()).unwrap(),
        verifier_id: VerifierId::x509_san_dns(&client_id, Intermediary::Absent).unwrap(),
    };
    let trust_anchors = [Certificate::parse(&nym_auth_issuer()).unwrap()];
    let verified = verify(
        &VerifyInput {
            query,
            client_metadata: &client_metadata(),
            session: &session,
            presentation,
            now: DateTime::from_unix(NOW + 5).unwrap(),
            tolerance: Tolerance::seconds(60, 600),
            trust_anchors: &trust_anchors,
        },
        &TestVerifier,
    )
    .unwrap();
    assert_eq!(verified.issuer.certificate().der(), nym_auth_issuer());
}

/// The respond flow composes either rulebook shape to the same bytes: the registry's
/// dispatch selects the chain (`config nym_auth` — the default — or `native nym_auth`),
/// and the presentations are byte-identical, each accepted by the verifier.
#[test]
fn the_respond_flow_composes_either_rulebook_identically() {
    let wallet = wallet();
    let request = request();
    let query = query(Some("18+"), true);

    let mut config = wallet.input(&request);
    config.rulebook = Shape::Config;
    let mut native = wallet.input(&request);
    native.rulebook = Shape::Native;

    let config = presented(&config);
    let native = presented(&native);
    assert_eq!(
        config, native,
        "the registry's two entries give byte-identical presentations"
    );
    accepted(&query, &config);
    accepted(&query, &native);
}

/// The plan's default selection is the config-composed chain (#198's cutover, validated
/// live as the default): an unmodified wallet input — no `rulebook` field set — composes
/// the same presentation the explicit `config nym_auth` entry does.
#[test]
fn the_default_selection_is_the_config_composed_chain() {
    let wallet = wallet();
    let request = request();
    let query = query(Some("18+"), true);

    assert_eq!(Shape::DEFAULT, Shape::Config);
    let default = presented(&wallet.input(&request));

    let mut config = wallet.input(&request);
    config.rulebook = Shape::Config;
    assert_eq!(
        default,
        presented(&config),
        "the default selection composes the config entry's chain"
    );
    accepted(&query, &default);
}
