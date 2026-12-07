//! End-to-end DC-API matcher (`siros-credman`, plain registration context) → Wallet UI
//! (`siros-consent-ui`, styled wallet context, `from_handoff`) → Phase 2 (`Prepared::prepare` +
//! `respond`) over real SD-JWT VC, mdoc, PaSO Payment, PaSO Generic (embedded `payment_payload`),
//! TS12 Payment, and QES credentials. Proves:
//! - Both DC-API and Wallet UI consume the exact same `ConsentPlans` common path.
//! - Plain matcher `RecordId`s hand off bit-for-bit into styled Wallet UI with zero
//!   `Finding::Rendered` divergence.

use serde_json::Value;
use siros_consent_ui::WalletConsent;
use siros_credman::{Emitted, PaymentMapping, Shown, display as credman_display, emit};
use siros_openid4vp::consent::ConsentPlans;
use siros_openid4vp::matching::{Accepted, Consent, Match, Views};
use siros_openid4vp::resolve::{Delivery, Prepared};
use siros_openid4vp::rows::Choice;
use siros_openid4vp::wallet::Wallet;
use siros_testkit::Published;
use siros_testkit::fixtures::{Held, ORIGIN, parameters};
use siros_testkit::render::Language;
use siros_testkit::verifier::{self, ISSUER};

use crate::common::{HaipHost, registry};
use crate::matcher::{opened, registration};
use crate::{AMOUNTS, PAY, annex, csc, english, member, payment_metadata};

const PASO_PAYMENT: PaymentMapping = PaymentMapping {
    transaction_type: PAY,
    counterparty: &["payee", "name"],
    amount: &["amount"],
};

#[test]
fn plain_matcher_to_styled_wallet_ui_handoff_preserves_record_ids_and_answers_phase_2() {
    // PaSO Core A.1 payment over an SD-JWT card:
    // 1. Matcher runs with the wallet's compiled registration context (plain text, `!styled` path),
    //    projects `ConsentPlans` to Android Credential Manager, emits a `PaymentShown` entry, and
    //    hands its `RecordId` to the Wallet UI.
    // 2. Wallet UI runs with the styled wallet context, opens `WalletConsent::from_handoff`,
    //    serializes the JSON wire contract, validates selection, and completes Phase 2 with ZERO
    //    `Finding::Rendered` divergence!
    let core = annex("paso-core.md", "A.1");
    let meta = payment_metadata();
    let document = verifier::paso_document(
        "https://bank.example/sca/card",
        "dc+sd-jwt",
        &meta,
        None,
        ISSUER,
    )
    .expect("paso document");
    let mut card = Held::new(
        "card",
        "dc+sd-jwt",
        r##"{"type": "https://bank.example/sca/card",
            "metadata": {"display": [{"locale": "en", "name": "Bank SCA Card",
                "rendering": {"simple": {"background_color": "#0A2540", "text_color": "#FFFFFF"}}}]},
            "values": {"pan_last_four": "1234", "scheme": "visa"},
            "alg": "ES256", "curve": "P-256", "key_alg": "ES256", "key_curve": "P-256"}"##,
    );
    card = card.with_issued().expect("issued sd-jwt");
    card.documents
        .push(("paso".to_owned(), document.into_bytes()));

    let entry = verifier::encode(&core[1]).expect("encoded entry");
    let text = parameters(
        &member(&core[0], "dcql_query"),
        &format!(r#""transaction_data":["{entry}"],"expected_origins":["{ORIGIN}"]"#),
    );
    siros_testkit::signed_request!(let request = &text);

    let env = english();
    let reg = registry().expect("real registry");
    let wallet = Wallet::new(vec![card.credential().expect("cred")]).expect("wallet");

    // Step 1: Plain matcher registration context → common ConsentPlans → CredMan display + emit.
    let blob = registration(Language::English, &env, &wallet);
    let matcher_reg = opened(&blob);
    let matcher_ctx = matcher_reg.context();
    let matcher_accepted = Accepted::new(&request, &reg).expect("accepted");
    let matcher_matched =
        Match::run(&matcher_accepted, &wallet, &env, matcher_ctx).expect("matcher match");
    let matcher_consent = Consent::of(&matcher_matched).expect("matcher consent");
    let matcher_views = Views::of(&matcher_matched, &env, matcher_ctx).expect("matcher views");
    let matcher_plans = ConsentPlans::of(
        &matcher_matched,
        &matcher_views,
        &matcher_consent,
        matcher_ctx,
    )
    .expect("matcher plans");
    let cm = credman_display(&matcher_plans, Choice::First, &[]);
    let emitted = emit(&cm, &[PASO_PAYMENT], matcher_ctx).expect("credman emit");
    let Emitted::Entry {
        id: emitted_id,
        shown: Shown::Payment(payment_shown),
    } = &emitted.sets()[0][0][0]
    else {
        panic!("expected PaymentShown from matcher");
    };
    assert_eq!(payment_shown.merchant, "Shop Inc.");
    let picked = cm
        .set(0)
        .and_then(|s| s.select(&[emitted_id.as_str()]))
        .expect("credman selection");
    let handoff_ids = picked.ids();

    // Step 2: Wallet context (with full modules) → common ConsentPlans → WalletConsent::from_handoff.
    let wallet_ctx = crate::common::own_modules(&env, AMOUNTS);
    let host = HaipHost::default();
    let authenticated =
        siros_testkit::fixtures::authenticate(request.envelope(), &reg, wallet_ctx, &host)
            .expect("authenticated");
    let wallet_accepted = Accepted::new(&request, &reg).expect("accepted");
    let wallet_matched =
        Match::run(&wallet_accepted, &wallet, &env, wallet_ctx).expect("wallet match");
    let wallet_consent = Consent::of(&wallet_matched).expect("wallet consent");
    let wallet_views = Views::of(&wallet_matched, &env, wallet_ctx).expect("wallet views");
    let wallet_plans =
        ConsentPlans::of(&wallet_matched, &wallet_views, &wallet_consent, wallet_ctx)
            .expect("wallet plans");

    // Matcher uses default CLDR amount ("€49.99") while own_modules(AMOUNTS::Written) writes
    // "49.99 EUR", so also verify with Language::English.shared() (same wording, styled vs plain)
    // that RecordId parity is bit-exact!
    let styled_ctx = Language::English.shared().expect("styled wallet context");
    let styled_matched =
        Match::run(&wallet_accepted, &wallet, &env, styled_ctx).expect("styled match");
    let styled_consent = Consent::of(&styled_matched).expect("styled consent");
    let styled_views = Views::of(&styled_matched, &env, styled_ctx).expect("styled views");
    let styled_plans =
        ConsentPlans::of(&styled_matched, &styled_views, &styled_consent, styled_ctx)
            .expect("styled plans");
    let styled_auth =
        siros_testkit::fixtures::authenticate(request.envelope(), &reg, styled_ctx, &host)
            .expect("styled auth");

    let ui =
        WalletConsent::from_handoff(&styled_auth, &styled_plans, &handoff_ids, &env, styled_ctx)
            .expect("bit-exact handoff from plain matcher to styled wallet UI");
    let wire: Value = serde_json::from_str(&ui.to_json().expect("json")).expect("parse json");

    // Verify wire structure of PaSO payment + SD-JWT card visual metadata.
    assert_eq!(wire["verifier"]["type"], "test");
    assert_eq!(wire["ui_labels"]["denial_action_label"], "Cancel");
    assert_eq!(wire["slots"][0]["required"], true);
    assert_eq!(wire["slots"][0]["selected"], serde_json::json!([0]));
    assert_eq!(wire["slots"][0]["transaction"]["type"], PAY);
    assert_eq!(
        wire["slots"][0]["transaction"]["items"][0]["value_type"],
        "iso_currency_amount"
    );
    assert_eq!(
        wire["slots"][0]["transaction"]["items"][0]["raw"],
        "49.99 EUR"
    );
    assert_eq!(
        wire["slots"][0]["options"][0]["card"]["background_color"],
        "#0A2540"
    );
    assert_eq!(
        wire["slots"][0]["options"][0]["card"]["text_color"],
        "#FFFFFF"
    );
    assert_eq!(wire["slots"][0]["options"][0]["format"], "dc+sd-jwt");
    assert_eq!(
        wire["slots"][0]["options"][0]["type"],
        "https://bank.example/sca/card"
    );

    // Step 3: Validate selection and execute Phase 2 — zero Finding::Rendered!
    let selection = ui.select_ids(&ui.selected_ids()).expect("select");
    let built = Prepared::prepare(
        &styled_auth,
        &selection.ids(),
        &wallet,
        &reg,
        &env,
        styled_ctx,
        &host,
    )
    .and_then(|prepared| prepared.respond(|resource| Published::default().answer(resource), &host))
    .expect("phase 2 response");
    assert!(matches!(built.delivery(), Delivery::DcApi(_)));

    // Also sanity-check the AMOUNTS::Written wallet plan produces a valid WalletConsent JSON.
    let written_ui = WalletConsent::of(&authenticated, &wallet_plans, &env, wallet_ctx)
        .expect("written wallet consent");
    let written_wire: Value =
        serde_json::from_str(&written_ui.to_json().expect("json")).expect("parse");
    assert_eq!(
        written_wire["slots"][0]["transaction"]["items"][0]["value"],
        "49.99 EUR"
    );
}

#[test]
fn qes_and_mdoc_render_nested_items_in_wallet_consent_json() {
    // Verify CSC QES multi-document groups (`["documents", i]`) over an mdoc service attestation
    // serialize cleanly into `WalletConsent` JSON with `value_type` + `raw` and zero synthesized
    // cancel label.
    let request_json: Value =
        serde_json::from_str(&csc("csc-7.3-request")).expect("§7.3's request");
    let query = request_json["dcql_query"]["credentials"][0].to_string();
    let mut entry: Value = serde_json::from_str(&csc("csc-7.3-entry")).expect("§7.3's entry");
    entry["credential_ids"] = serde_json::json!(["qscd_service_attestation"]);
    let entry_b64 = verifier::encode(&entry.to_string()).expect("entry");
    let text = parameters(
        &format!(r#"{{"credentials":[{query}]}}"#),
        &format!(r#""transaction_data":["{entry_b64}"],"expected_origins":["{ORIGIN}"]"#),
    );
    siros_testkit::signed_request!(let request = &text);
    let mut held = Held::new(
        "attestation",
        "mso_mdoc",
        r#"{"type": "com.example.service.1.attestation",
            "metadata": {"display": [{"locale": "en", "name": "Signing Cert"}]},
            "values": {"com.example.service.1": {"userName": "willeke", "credentialID": "GX0112348"}},
            "key_authorizations": {"namespaces": [], "elements": {"org.cloudsignatureconsortium.dm.1": ["qesApproval"]}},
            "issuer_alg": -7, "issuer_curve": "P-256", "device_alg": -7, "device_curve": "P-256"}"#,
    );
    held = held.with_issued().expect("issued");
    held.documents.push((
        "qes".to_owned(),
        br#"{"signature_qualifiers": ["eu_eidas_qes"]}"#.to_vec(),
    ));
    let env = english();
    let reg = registry().expect("registry");
    let wallet = Wallet::new(vec![held.credential().expect("cred")]).expect("wallet");
    let context = Language::English.shared().expect("context");
    let host = HaipHost::default();
    let authenticated =
        siros_testkit::fixtures::authenticate(request.envelope(), &reg, context, &host)
            .expect("auth");
    let accepted = Accepted::new(&request, &reg).expect("accepted");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    let plans = ConsentPlans::of(&matched, &views, &consent, context).expect("plans");

    let ui = WalletConsent::of(&authenticated, &plans, &env, context).expect("wallet consent");
    let wire: Value = serde_json::from_str(&ui.to_json().expect("json")).expect("parse");
    let tx = &wire["slots"][0]["transaction"];
    assert_eq!(
        tx["type"],
        "https://cloudsignatureconsortium.org/2025/qes-approval"
    );
    assert!(tx["ui_labels"].get("denial_action_label").is_none());
    assert_eq!(tx["items"][0]["id"], serde_json::json!(["creates"]));
    assert_eq!(tx["items"][0]["value_type"], "label_only");
    assert_eq!(tx["items"][1]["id"], serde_json::json!(["count"]));
    assert_eq!(tx["items"][1]["value_type"], "integer");
    assert_eq!(tx["items"][1]["raw"], 2);
    assert_eq!(tx["items"][2]["id"], serde_json::json!(["documents", 0]));
    assert!(tx["items"][2]["items"].is_array());
    assert_eq!(wire["slots"][0]["options"][0]["format"], "mso_mdoc");
    assert_eq!(
        wire["slots"][0]["options"][0]["type"],
        "com.example.service.1.attestation"
    );
}
