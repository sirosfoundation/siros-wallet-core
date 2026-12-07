//! The common `ConsentPlans` / `ConsentPlan` / `ConsentSlot` / `CredentialOption` structure shared
//! by DC-API (`siros-credman`) and the Wallet UI (`siros-consent-ui`): DCQL factoring, singleton
//! alternative merging, heterogeneous-transaction partitioning (PaSO Core §7.4.2), `multiple` and
//! C3 enforcement, picker handoff, and selection into Phase 2 `Prepared::prepare`.

mod common;

use siros_openid4vp::consent::{
    ConsentPlans, HandoffError, PlanSelectionError, UiLabels, wallet_ui_labels,
};
use siros_openid4vp::ids::TransactionType;
use siros_openid4vp::matching::{Accepted, Consent, Match, Views};
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::resolve::{Delivery, Prepared};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::{Binds, Published, TestFormat, TestHost, TestProfile};

use common::{Held, PASO_A5, entry, env, parameters, registry, request_of, unsigned, vector};

fn build_plans(text: &str, held: &[Held], registry: &Registry<TestHost>) -> ConsentPlans {
    let received = unsigned(text).expect("received");
    let request = request_of(&received).expect("request");
    let wallet = Wallet::new(held.iter().map(Held::credential).collect()).expect("wallet");
    let env = env("en");
    let accepted = Accepted::new(&request, registry).expect("accepted");
    let context = siros_testkit::render::Language::English
        .shared()
        .expect("the test app");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    ConsentPlans::of(&matched, &views, &consent, context).expect("consent plans")
}

#[test]
fn paso_a5_merges_singleton_alternatives_and_keeps_root_ui_labels_separate() {
    let a5 = parameters(
        &PASO_A5.replace("dc+sd-jwt", "test"),
        &format!(
            r#""transaction_data":["{}"]"#,
            entry(r#"{"type":"t1","credential_ids":["sca_card","sca_account"]}"#)
        ),
    );
    let held = [
        Held::answering("card", &["sca_card"], &["t1"]),
        Held::answering("account", &["sca_account"], &["t1"]),
        Held::answering("pid", &["pid"], &[]),
    ];
    let reg = registry(Binds::First);
    let plans = build_plans(&a5, &held, &reg);
    let context = siros_testkit::render::Language::English
        .shared()
        .expect("the test app");

    // Root ui_labels strictly hold the wallet's own defaults, never the transaction's title.
    assert_eq!(plans.ui_labels, wallet_ui_labels(context).expect("labels"));
    assert_eq!(plans.plans.len(), 1);
    let plan = plans.default_plan().expect("default plan");
    assert_eq!(plan.slots.len(), 2);

    // Slot 0: merged required transaction slot holding both sca_card and sca_account.
    let s0 = &plan.slots[0];
    assert!(s0.required);
    assert!(!s0.multiple);
    assert_eq!(s0.selected, [0]);
    let tx = s0.transaction.as_ref().expect("transaction on slot 0");
    assert_eq!(tx.r#type, "t1");
    assert_eq!(
        tx.ui_labels
            .as_ref()
            .and_then(|u| u.get(UiLabels::TRANSACTION_TITLE))
            .expect("tx title")
            .to_string(),
        "entries 0"
    );
    let s0_creds: Vec<&str> = s0
        .options
        .iter()
        .map(|o| o.credential_id.as_str())
        .collect();
    assert_eq!(s0_creds, ["card", "account"]);

    // Slot 1: optional plain slot with pid, default selected.
    let s1 = &plan.slots[1];
    assert!(!s1.required);
    assert!(!s1.multiple);
    assert_eq!(s1.selected, [0]);
    assert!(s1.transaction.is_none());
    assert_eq!(s1.options.len(), 1);
    assert_eq!(s1.options[0].credential_id.as_str(), "pid");

    // Selecting option 1 in slot 0 and skipping slot 1 returns only account's RecordId.
    let chosen = plan.select(&[vec![1], vec![]]).expect("valid selection");
    assert_eq!(chosen, [&s0.options[1].id]);
}

#[test]
fn heterogeneous_transactions_partition_into_separate_plans() {
    // Two entries of the same profile: card_v2 supports t2 (entry 0), card_v1 only supports t1
    // (entry 1), mirroring PaSO Core §7.4.2 v2 → v1 fallback. Their TransactionBlocks differ, so
    // they partition into two separate plans where each slot's transaction is unambiguous.
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("test format"));
    let profile = builder.profile(TestProfile::new(Binds::First));
    builder.exact(TransactionType::parse("t2").expect("type"), profile);
    builder.exact(TransactionType::parse("t1").expect("type"), profile);
    let reg = builder.build().expect("registry");

    let text = parameters(
        r#"{"credentials":[{"id":"q","format":"test"}]}"#,
        &format!(
            r#""transaction_data":["{}","{}"]"#,
            entry(r#"{"type":"t2","credential_ids":["q"]}"#),
            entry(r#"{"type":"t1","credential_ids":["q"]}"#),
        ),
    );
    let held = [
        Held::answering("card_v2", &["q"], &["t2", "t1"]),
        Held::answering("card_v1", &["q"], &["t1"]),
        Held::answering("card_v2_b", &["q"], &["t2"]),
    ];
    let plans = build_plans(&text, &held, &reg);
    assert_eq!(plans.plans.len(), 2);

    // Plan 0 (first seen): entry 0 (t2) with both card_v2 and card_v2_b grouped together.
    let p0 = &plans.plans[0];
    assert_eq!(p0.slots.len(), 1);
    assert_eq!(p0.slots[0].transaction.as_ref().expect("tx").r#type, "t2");
    let p0_creds: Vec<&str> = p0.slots[0]
        .options
        .iter()
        .map(|o| o.credential_id.as_str())
        .collect();
    assert_eq!(p0_creds, ["card_v2", "card_v2_b"]);

    // Plan 1: entry 1 (t1) with card_v1 alone.
    let p1 = &plans.plans[1];
    assert_eq!(p1.slots.len(), 1);
    assert_eq!(p1.slots[0].transaction.as_ref().expect("tx").r#type, "t1");
    let p1_creds: Vec<&str> = p1.slots[0]
        .options
        .iter()
        .map(|o| o.credential_id.as_str())
        .collect();
    assert_eq!(p1_creds, ["card_v1"]);

    // Handoff of card_v1's RecordId unambiguously resolves to Plan 1.
    let v1_id = p1.slots[0].options[0].id.as_str();
    let handed = plans.with_handoff(&[v1_id]).expect("handoff to plan 1");
    assert_eq!(handed.transaction().expect("tx").r#type, "t1");
    assert_eq!(handed.slots[0].selected, [0]);
}

#[test]
fn compound_alternatives_and_handoff_disambiguation() {
    let alternatives = parameters(
        &vector("credentials_alternatives").replace("dc+sd-jwt", "test"),
        "",
    );
    let ids = [
        "pid",
        "other_pid",
        "pid_reduced_cred_1",
        "pid_reduced_cred_2",
        "nice_to_have",
    ];
    let held: Vec<Held> = ids
        .iter()
        .map(|id| Held::answering(id, &[id], &[]))
        .collect();
    let reg = registry(Binds::First);
    let plans = build_plans(&alternatives, &held, &reg);

    assert_eq!(plans.plans.len(), 2);
    // Plan 0: [ {pid, other_pid}, optional {nice_to_have} ]
    assert_eq!(plans.plans[0].slots.len(), 2);
    assert_eq!(plans.plans[0].slots[0].options.len(), 2);
    assert!(plans.plans[0].slots[0].required);
    assert!(!plans.plans[0].slots[1].required);
    // Plan 1: [ {pid_reduced_cred_1}, {pid_reduced_cred_2}, optional {nice_to_have} ]
    assert_eq!(plans.plans[1].slots.len(), 3);
    assert!(plans.plans[1].slots[0].required);
    assert!(plans.plans[1].slots[1].required);
    assert!(!plans.plans[1].slots[2].required);

    // Handoff picking reduced_1 + reduced_2 (skipping nice_to_have) resolves Plan 1 with slot 2
    // unselected.
    let r1 = plans.plans[1].slots[0].options[0].id.as_str();
    let r2 = plans.plans[1].slots[1].options[0].id.as_str();
    let nth = plans.plans[1].slots[2].options[0].id.as_str();
    let handed = plans.with_handoff(&[r1, r2]).expect("plan 1 handoff");
    assert_eq!(handed.slots.len(), 3);
    assert_eq!(handed.slots[0].selected, [0]);
    assert_eq!(handed.slots[1].selected, [0]);
    assert_eq!(handed.slots[2].selected, Vec::<usize>::new());

    // Handoff picking other_pid + nice_to_have resolves Plan 0 with slot 0 = [1], slot 1 = [0].
    let other_pid = plans.plans[0].slots[0].options[1].id.as_str();
    let handed0 = plans
        .with_handoff(&[other_pid, nth])
        .expect("plan 0 handoff");
    assert_eq!(handed0.slots.len(), 2);
    assert_eq!(handed0.slots[0].selected, [1]);
    assert_eq!(handed0.slots[1].selected, [0]);

    // Missing required credentials or duplicate IDs are refused.
    assert_eq!(
        plans.with_handoff(&[nth]),
        Err(HandoffError::NoMatchingPlan)
    );
    assert_eq!(
        plans.with_handoff(&[r1, r1]),
        Err(HandoffError::DuplicateId { id: r1.to_owned() })
    );
}

#[test]
fn multiple_enforces_distinct_credentials_and_c3_disables_multiple_for_transactions() {
    let reg = registry(Binds::First);
    // Plain multiple query with two options on x0 and one option on x1, x2.
    let multiple = parameters(
        r#"{"credentials":[{"id":"m","format":"test","multiple":true,"options":[[0,1],[0]]}]}"#,
        "",
    );
    let held = [
        Held::answering("x0", &["m"], &[]),
        Held::answering("x1", &["m"], &[]),
        Held::answering("x2", &["m"], &[]),
    ];
    let plans = build_plans(&multiple, &held, &reg);
    assert_eq!(plans.plans.len(), 1);
    let plan = &plans.plans[0];
    assert_eq!(plan.slots.len(), 1);
    let slot = &plan.slots[0];
    assert!(slot.required);
    assert!(slot.multiple);
    assert_eq!(slot.selected, [0]);
    // 3 candidates × 2 answerable options = 6 options grouped by credential_id.
    assert_eq!(slot.options.len(), 6);

    // Selecting x0 option 1 + x2 option 0 succeeds (distinct credential_ids).
    let ok = plan.select(&[vec![1, 4]]).expect("distinct credentials");
    assert_eq!(ok, [&slot.options[1].id, &slot.options[4].id]);

    // Selecting two options of x0 fails with DuplicateCredential.
    assert_eq!(
        plan.select(&[vec![0, 1]]),
        Err(PlanSelectionError::DuplicateCredential {
            slot: 0,
            credential_id: "x0".to_owned(),
        })
    );
    assert_eq!(
        plan.select(&[vec![]]),
        Err(PlanSelectionError::RequiredSlotEmpty { slot: 0 })
    );

    // Handoff with [x0/1, x2/0] pre-selects [1, 4].
    let handed = plans
        .with_handoff(&[slot.options[1].id.as_str(), slot.options[4].id.as_str()])
        .expect("multiple handoff");
    assert_eq!(handed.slots[0].selected, [1, 4]);

    // Handoff with two options of x0 is refused.
    assert_eq!(
        plans.with_handoff(&[slot.options[0].id.as_str(), slot.options[1].id.as_str()]),
        Err(HandoffError::NoMatchingPlan)
    );

    // C3: a transaction-bearing `multiple: true` query has `slot.multiple == false`.
    let tx_multiple = parameters(
        r#"{"credentials":[{"id":"m","format":"test","multiple":true}]}"#,
        &format!(
            r#""transaction_data":["{}"]"#,
            entry(r#"{"type":"t1","credential_ids":["m"]}"#)
        ),
    );
    let tx_held = [
        Held::answering("b1", &["m"], &["t1"]),
        Held::answering("b2", &["m"], &["t1"]),
    ];
    let tx_plans = build_plans(&tx_multiple, &tx_held, &reg);
    assert_eq!(tx_plans.plans.len(), 1);
    assert!(!tx_plans.plans[0].slots[0].multiple);
    assert_eq!(
        tx_plans.plans[0].select(&[vec![0, 1]]),
        Err(PlanSelectionError::MultipleNotAllowed { slot: 0, count: 2 })
    );
}

#[test]
fn unheld_optional_sets_produce_no_empty_slot_and_select_feeds_phase_two() {
    let reg = registry(Binds::First);
    let optional = parameters(
        r#"{"credentials":[{"id":"q","format":"test"},{"id":"r","format":"test"}],
            "credential_sets":[{"options":[["q"]]},{"options":[["r"]],"required":false}]}"#,
        "",
    );
    // Wallet only holds q, not optional r.
    let held = [Held::answering("c", &["q"], &[])];
    let received = unsigned(&optional).expect("received");
    let request = request_of(&received).expect("request");
    let wallet = Wallet::new(held.iter().map(Held::credential).collect()).expect("wallet");
    let env = env("en");
    let accepted = Accepted::new(&request, &reg).expect("accepted");
    let context = siros_testkit::render::Language::English
        .shared()
        .expect("the test app");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    let plans = ConsentPlans::of(&matched, &views, &consent, context).expect("plans");

    // Only slot q appears — no empty slot for unheld optional r.
    assert_eq!(plans.plans.len(), 1);
    let plan = plans.default_plan().expect("plan");
    assert_eq!(plan.slots.len(), 1);
    assert_eq!(plan.slots[0].options[0].credential_id.as_str(), "c");

    // Selected record IDs go straight into Phase 2 `Prepared::prepare`.
    let default_ids = plan.selected_ids();
    let validated = plan.select_ids(&default_ids).expect("select_ids");
    let id_strs: Vec<&str> = validated.iter().map(|id| id.as_str()).collect();
    let host = TestHost::default();
    let authenticated =
        siros_testkit::fixtures::authenticate(request.envelope(), &reg, context, &host)
            .expect("authentic");
    let response = Prepared::prepare(
        &authenticated,
        &id_strs,
        &wallet,
        &reg,
        &env,
        context,
        &host,
    )
    .and_then(|prepared| prepared.respond(|resource| Published::default().answer(resource), &host))
    .expect("response");
    let Delivery::DcApi(data) = response.delivery() else {
        panic!("DC API delivery");
    };
    let json: serde_json::Value = serde_json::from_str(data.as_str()).expect("json");
    assert!(json["vp_token"]["q"].is_array());
    assert!(json["vp_token"].get("r").is_none());

    // All-optional request where wallet holds nothing produces a valid empty plan.
    let all_optional = parameters(
        r#"{"credentials":[{"id":"r","format":"test"}],
            "credential_sets":[{"options":[["r"]],"required":false}]}"#,
        "",
    );
    let empty_plans = build_plans(&all_optional, &[], &reg);
    assert_eq!(empty_plans.plans.len(), 1);
    assert!(empty_plans.plans[0].slots.is_empty());
    assert_eq!(empty_plans.plans[0].select(&[]), Ok(Vec::new()));
    assert_eq!(empty_plans.plans[0].select_ids(&[]), Ok(Vec::new()));
}
