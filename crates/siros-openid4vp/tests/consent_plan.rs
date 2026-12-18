//! The consent plans every consent UI lays out: DCQL factoring, singleton alternative merging,
//! heterogeneous-transaction partitioning (PaSO Core §7.4.2 step 2), the first alternative's
//! default (PaSO Core §7.4.1), `multiple` with its preselection and C3, the plan bound, and picker
//! handoff.

mod common;

use siros_openid4vp::consent::{
    ConsentPlans, ConsentSlot, HandoffError, PlanSelectionError, Unplanned,
};
use siros_openid4vp::matching::{Accepted, Consent, Match, Views};
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::rows::{Env, Preselection};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::fixtures::spec_vector;
use siros_testkit::{Binds, TestHost};

use common::{Held, PASO_A5, entry, env, parameters, request_of, test_registry, unsigned};

/// Runs `check` on the consent plans of the request `text` against the credentials `held`.
fn plans_of<R>(
    text: &str,
    held: &[Held],
    registry: &Registry<TestHost>,
    env: &Env,
    check: impl FnOnce(Result<ConsentPlans, Unplanned>) -> R,
) -> R {
    let received = unsigned(text).expect("received");
    let request = request_of(&received).expect("request");
    let wallet = Wallet::new(
        held.iter()
            .map(|held| held.credential().expect("credential"))
            .collect(),
    )
    .expect("wallet");
    let accepted = Accepted::new(&request, registry).expect("accepted");
    let context = siros_testkit::render::Language::English
        .shared()
        .expect("the test app");
    let matched = Match::run(&accepted, &wallet, env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, env, context).expect("views");
    check(ConsentPlans::of(&matched, &views, &consent, env))
}

/// Runs `check` on the consent plans under the test app's [`Env`].
fn with_plans<R>(
    text: &str,
    held: &[Held],
    registry: &Registry<TestHost>,
    check: impl FnOnce(&ConsentPlans) -> R,
) -> R {
    plans_of(text, held, registry, &env("en"), |plans| {
        check(&plans.expect("consent plans"))
    })
}

/// The credential of each option of `slot`.
fn holders(slot: &ConsentSlot) -> Vec<&str> {
    slot.options()
        .iter()
        .map(|option| option.credential_id().as_str())
        .collect()
}

/// PaSO Annex A.5's transaction, which the card and the account authorize.
fn a5_transaction() -> String {
    format!(
        r#""transaction_data":["{}"]"#,
        entry(r#"{"type":"t1","credential_ids":["sca_card","sca_account"]}"#)
    )
}

/// The credentials of PaSO Annex A.5: a card and an account that support t1, and a PID.
fn a5_held() -> [Held; 3] {
    [
        Held::answering("card", &["sca_card"], &["t1"]),
        Held::answering("account", &["sca_account"], &["t1"]),
        Held::answering("pid", &["pid"], &[]),
    ]
}

#[test]
fn paso_a5_merges_singleton_alternatives() {
    let a5 = parameters(&PASO_A5.replace("dc+sd-jwt", "test"), &a5_transaction());
    with_plans(
        &a5,
        &a5_held(),
        &test_registry(Binds::First, &["t1"]).expect("registry"),
        |plans| {
            assert_eq!(plans.plans().count(), 1);
            let plan = plans.default_plan();
            let [s0, s1] = plan.slots() else {
                panic!("two slots");
            };

            // Slot 0: merged required transaction slot holding both sca_card and sca_account.
            assert!(s0.required());
            assert!(!s0.multiple());
            assert_eq!(s0.selected(), [0]);
            assert_eq!(
                s0.transaction().expect("transaction on slot 0").r#type,
                "t1"
            );
            assert_eq!(holders(s0), ["card", "account"]);

            // Slot 1: optional plain slot with pid, default selected.
            assert!(!s1.required());
            assert!(!s1.multiple());
            assert_eq!(s1.selected(), [0]);
            assert!(s1.transaction().is_none());
            assert_eq!(holders(s1), ["pid"]);

            // Selecting option 1 in slot 0 and skipping slot 1 returns only account's RecordId.
            let chosen = plan.select(&[vec![1], vec![]]).expect("valid selection");
            assert_eq!(chosen, [s0.options()[1].id()]);
        },
    );
}

/// PaSO Core §7.4.1: "The Wallet SHOULD default to the first alternative's selection for each
/// slot." A first alternative that omits a slot makes the default select nothing there, whatever
/// the `Preselection`.
#[test]
fn a_slot_the_first_alternative_omits_preselects_nothing() {
    let reg = test_registry(Binds::First, &["t1"]).expect("registry");
    let policies = [
        Preselection::Nothing,
        Preselection::First,
        Preselection::All,
    ];
    // PaSO Annex A.5 with each payment instrument alone before it with the PID; the PID query
    // single-choice, then `multiple`.
    let a5 = PASO_A5.replace("dc+sd-jwt", "test");
    let reordered = a5.replace(
        r#"[["sca_card", "pid"], ["sca_card"], ["sca_account", "pid"], ["sca_account"]]"#,
        r#"[["sca_card"], ["sca_card", "pid"], ["sca_account"], ["sca_account", "pid"]]"#,
    );
    let multiple = reordered.replace(
        r#"{"id": "pid", "format": "test","#,
        r#"{"id": "pid", "format": "test", "multiple": true,"#,
    );
    assert!(
        reordered != a5 && multiple != reordered,
        "the fixture's edits"
    );
    for dcql in [&reordered, &multiple] {
        let text = parameters(dcql, &a5_transaction());
        for policy in policies {
            let env = env("en").with_preselection(policy);
            plans_of(&text, &a5_held(), &reg, &env, |plans| {
                let plans = plans.expect("consent plans");
                let [instrument, pid] = plans.default_plan().slots() else {
                    panic!("two slots");
                };
                assert_eq!(holders(instrument), ["card", "account"]);
                assert_eq!(instrument.selected(), [0], "{policy:?}");
                assert_eq!(holders(pid), ["pid"]);
                assert!(!pid.required());
                assert_eq!(pid.selected(), Vec::<usize>::new(), "{dcql} {policy:?}");
            });
        }
    }
    // The alternatives [x] and [x, a, b]: the default plan holds x's slot alone, and the other
    // plan the slots of a and b too.
    let text = parameters(
        r#"{"credentials":[{"id":"x","format":"test"},{"id":"a","format":"test"},
            {"id":"b","format":"test"}],"credential_sets":[{"options":[["x"],["x","a","b"]]}]}"#,
        "",
    );
    let held = [
        Held::answering("hx", &["x"], &[]),
        Held::answering("ha", &["a"], &[]),
        Held::answering("hb", &["b"], &[]),
    ];
    for policy in policies {
        let env = env("en").with_preselection(policy);
        plans_of(&text, &held, &reg, &env, |plans| {
            let plans = plans.expect("consent plans");
            let shapes: Vec<Vec<Vec<&str>>> = plans
                .plans()
                .map(|plan| plan.slots().iter().map(holders).collect())
                .collect();
            assert_eq!(
                shapes,
                [vec![vec!["hx"]], vec![vec!["hx"], vec!["ha"], vec!["hb"]]],
                "{policy:?}"
            );
        });
    }
}

#[test]
fn heterogeneous_transactions_partition_into_separate_plans() {
    // Two entries of the same profile: card_v2 supports t2 (entry 0), card_v1 only supports t1
    // (entry 1), as in PaSO Core Annex A.7's v2 → v1 fallback. Their TransactionBlocks differ, so
    // they partition into two separate plans where each slot's transaction is unambiguous.
    let reg = test_registry(Binds::First, &["t2", "t1"]).expect("registry");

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
    with_plans(&text, &held, &reg, |plans| {
        let all: Vec<_> = plans.plans().collect();
        let [p0, p1] = all.as_slice() else {
            panic!("two plans");
        };

        // Plan 0 (first seen): entry 0 (t2) with both card_v2 and card_v2_b grouped together.
        assert_eq!(p0.slots().len(), 1);
        assert_eq!(p0.slots()[0].transaction().expect("tx").r#type, "t2");
        assert_eq!(holders(&p0.slots()[0]), ["card_v2", "card_v2_b"]);

        // Plan 1: entry 1 (t1) with card_v1 alone.
        assert_eq!(p1.slots().len(), 1);
        assert_eq!(p1.slots()[0].transaction().expect("tx").r#type, "t1");
        assert_eq!(holders(&p1.slots()[0]), ["card_v1"]);

        // Handoff of card_v1's RecordId unambiguously resolves to Plan 1.
        let v1_id = p1.slots()[0].options()[0].id().as_str();
        let handed = plans.with_handoff(&[v1_id]).expect("handoff to plan 1");
        assert_eq!(handed.slots()[0].transaction().expect("tx").r#type, "t1");
        assert_eq!(handed.slots()[0].selected(), [0]);
    });
}

#[test]
fn compound_alternatives_and_handoff_disambiguation() {
    let alternatives = parameters(
        &spec_vector("credentials_alternatives")
            .expect("a published vector")
            .replace("dc+sd-jwt", "test"),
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
    with_plans(
        &alternatives,
        &held,
        &test_registry(Binds::First, &["t1"]).expect("registry"),
        |plans| {
            let all: Vec<_> = plans.plans().collect();
            let [plan0, plan1] = all.as_slice() else {
                panic!("two plans");
            };

            // Handoff picking reduced_1 + reduced_2 (skipping nice_to_have) resolves Plan 1 with
            // slot 2 unselected.
            let r1 = plan1.slots()[0].options()[0].id().as_str();
            let r2 = plan1.slots()[1].options()[0].id().as_str();
            let nth = plan1.slots()[2].options()[0].id().as_str();
            assert!(plans.selection(&[r2, r1]).is_none());
            assert!(plans.selection(&[r1, r2]).is_some());
            let handed = plans.with_handoff(&[r1, r2]).expect("plan 1 handoff");
            assert_eq!(handed.slots().len(), 3);
            assert_eq!(handed.slots()[0].selected(), [0]);
            assert_eq!(handed.slots()[1].selected(), [0]);
            assert_eq!(handed.slots()[2].selected(), Vec::<usize>::new());

            // Handoff picking other_pid + nice_to_have resolves Plan 0 with slot 0 = [1], slot 1 =
            // [0].
            let other_pid = plan0.slots()[0].options()[1].id().as_str();
            let handed0 = plans
                .with_handoff(&[other_pid, nth])
                .expect("plan 0 handoff");
            assert_eq!(handed0.slots().len(), 2);
            assert_eq!(handed0.slots()[0].selected(), [1]);
            assert_eq!(handed0.slots()[1].selected(), [0]);

            // Missing required credentials or duplicate IDs are refused.
            assert_eq!(
                plans.with_handoff(&[nth]),
                Err(HandoffError::NoMatchingPlan)
            );
            assert_eq!(
                plans.with_handoff(&[r1, r1]),
                Err(HandoffError::DuplicateId { id: r1.to_owned() })
            );
        },
    );
}

/// A `multiple` slot takes options of distinct credentials, and it preselects what the wallet's
/// `Preselection` gives. A required slot that the policy leaves empty preselects its first option
/// (PaSO Core §7.4.1). A single-choice slot preselects its first option. C3 makes a transaction's
/// slot single-choice.
#[test]
fn a_multiple_slot_takes_distinct_credentials_and_preselects_by_policy() {
    let reg = test_registry(Binds::First, &["t1"]).expect("registry");
    let queries = r#""credentials":[{"id":"m","format":"test","multiple":true,"options":[[0,1],[0]]},
            {"id":"s","format":"test"}]"#;
    let text = parameters(&format!("{{{queries}}}"), "");
    // m's optional Credential Set puts ∅ after m (`Request::alternatives`), so the first
    // alternative holds m.
    let optional = parameters(
        &format!(
            r#"{{{queries},"credential_sets":[{{"options":[["m"]],"required":false}},
            {{"options":[["s"]]}}]}}"#
        ),
        "",
    );
    let held = [
        Held::answering("x0", &["m"], &[]),
        Held::answering("x1", &["m"], &[]),
        Held::answering("x2", &["m"], &[]),
        Held::answering("y0", &["s"], &[]),
        Held::answering("y1", &["s"], &[]),
    ];
    // Each of x0, x1 and x2 answers both options of m, so m's options are x0, x0, x1, x1, x2, x2.
    // Each policy's definition gives m's preselection: required, then optional.
    let table: [(Preselection, &[usize], &[usize]); 3] = [
        (Preselection::Nothing, &[0], &[]),
        (Preselection::First, &[0], &[0]),
        (Preselection::All, &[0, 2, 4], &[0, 2, 4]),
    ];
    for (policy, required, unrequired) in table {
        let env = env("en").with_preselection(policy);
        for (request, m_required, m_selected) in
            [(&text, true, required), (&optional, false, unrequired)]
        {
            plans_of(request, &held, &reg, &env, |plans| {
                let plans = plans.expect("consent plans");
                assert_eq!(plans.plans().count(), 1);
                let plan = plans.default_plan();
                let [m, s] = plan.slots() else {
                    panic!("two slots");
                };
                assert_eq!(m.required(), m_required);
                assert!(m.multiple());
                assert!(s.required() && !s.multiple());
                assert_eq!(holders(m), ["x0", "x0", "x1", "x1", "x2", "x2"]);
                assert_eq!(holders(s), ["y0", "y1"]);
                assert_eq!(m.selected(), m_selected, "{policy:?} {m_required}");
                assert_eq!(s.selected(), [0], "{policy:?} {m_required}");
                let confirmed = plan.select_ids(&plan.selected_ids());
                assert!(confirmed.is_ok(), "{policy:?} {m_required}: {confirmed:?}");
            });
        }
    }
    with_plans(&text, &held, &reg, |plans| {
        let plan = plans.default_plan();
        let [m, s] = plan.slots() else {
            panic!("two slots");
        };
        let id = |at: usize| m.options()[at].id().as_str();
        let y0 = s.options()[0].id().as_str();

        // x0's second option and x2's first: distinct credentials.
        let ok = plan
            .select(&[vec![1, 4], vec![0]])
            .expect("distinct credentials");
        assert_eq!(
            ok,
            [
                m.options()[1].id(),
                m.options()[4].id(),
                s.options()[0].id()
            ]
        );
        // Both options of x0 fail with DuplicateCredential.
        assert_eq!(
            plan.select(&[vec![0, 1], vec![0]]),
            Err(PlanSelectionError::DuplicateCredential {
                slot: 0,
                credential_id: "x0".to_owned(),
            })
        );
        let handed = plans
            .with_handoff(&[id(1), id(4), y0])
            .expect("multiple handoff");
        assert_eq!(handed.slots()[0].selected(), [1, 4]);
        assert_eq!(handed.slots()[1].selected(), [0]);
        assert_eq!(
            plans.with_handoff(&[id(0), id(1), y0]),
            Err(HandoffError::NoMatchingPlan)
        );
    });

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
    with_plans(&tx_multiple, &tx_held, &reg, |plans| {
        assert_eq!(plans.plans().count(), 1);
        let plan = plans.default_plan();
        assert!(!plan.slots()[0].multiple());
        assert_eq!(
            plan.select(&[vec![0, 1]]),
            Err(PlanSelectionError::MultipleNotAllowed { slot: 0, count: 2 })
        );
    });
}

/// Ten optional Credential Sets of one two-query option each make 2^10 plans, above the design's
/// bound of 256 (section 4.2, "The plan bound"). The count depends on what the wallet holds, so
/// the Verifier receives `access_denied` (OpenID4VP 1.0 §15.4.1, §15.9). `Unplanned` holds no
/// `Refused`, which the exhaustive match checks.
#[test]
fn a_consent_of_more_plans_than_the_bound_is_unmet() {
    let queries: Vec<String> = (0..20).map(|k| format!("q{k}")).collect();
    let credentials: Vec<String> = queries
        .iter()
        .map(|id| format!(r#"{{"id":"{id}","format":"test"}}"#))
        .collect();
    let sets: Vec<String> = (0..10)
        .map(|k| {
            format!(
                r#"{{"options":[["q{}","q{}"]],"required":false}}"#,
                2 * k,
                2 * k + 1
            )
        })
        .collect();
    let text = parameters(
        &format!(
            r#"{{"credentials":[{}],"credential_sets":[{}]}}"#,
            credentials.join(","),
            sets.join(",")
        ),
        "",
    );
    let answered: Vec<&str> = queries.iter().map(String::as_str).collect();
    let held = [Held::answering("c", &answered, &[])];
    plans_of(
        &text,
        &held,
        &test_registry(Binds::First, &["t1"]).expect("registry"),
        &env("en"),
        |plans| match plans {
            Err(Unplanned::TooMany(_)) => {}
            Err(Unplanned::Fault(fault)) => panic!("the plan bound: {fault}"),
            Ok(plans) => panic!("the plan bound: {} plans", plans.plans().count()),
        },
    );
}

/// A Credential Set the wallet holds nothing for makes no slot. An optional one still leaves one
/// plan, since its ∅ alone makes a branch of no slot.
#[test]
fn only_held_sets_make_slots() {
    let optional = parameters(
        r#"{"credentials":[{"id":"q","format":"test"},{"id":"r","format":"test"}],
            "credential_sets":[{"options":[["q"]]},{"options":[["r"]],"required":false}]}"#,
        "",
    );
    // The wallet holds a credential for q alone.
    let held = [Held::answering("c", &["q"], &[])];
    with_plans(
        &optional,
        &held,
        &test_registry(Binds::First, &["t1"]).expect("registry"),
        |plans| {
            assert_eq!(plans.plans().count(), 1);
            let [slot] = plans.default_plan().slots() else {
                panic!("q's slot alone");
            };
            assert_eq!(holders(slot), ["c"]);
        },
    );
}

#[test]
fn picker_hints_bind_the_origin_and_ordered_queries_but_still_require_review() {
    use siros_openid4vp::arrival::{DcApiProtocols, Received};
    use siros_openid4vp::ids::{CredentialId, Origin};
    use siros_openid4vp::matching::{Invocation, MatchDecision, UnmetCode};
    use siros_openid4vp::request::QueryIndex;

    let text = parameters(
        r#"{"credentials":[{"id":"a","format":"test"},{"id":"b","format":"test"}]}"#,
        "",
    );
    let received = unsigned(&text).expect("request");
    let other = Received::dc_api(
        "openid4vp-v1-unsigned",
        &text,
        Origin::parse("https://other.example").expect("origin"),
        &DcApiProtocols::ALL,
    )
    .expect("second origin");
    let request = request_of(&received).expect("request");
    let registry = test_registry(Binds::First, &["t1"]).expect("registry");
    let accepted = Accepted::new(&request, &registry).expect("accepted");
    let context = siros_testkit::render::Language::English
        .shared()
        .expect("context");
    let first = Held::answering("first", &["a", "b"], &[]);
    let second = Held::answering("second", &["a"], &[]);
    let sole = Wallet::new(vec![first.credential().expect("first")]).expect("sole");
    let both = Wallet::new(vec![
        first.credential().expect("first"),
        second.credential().expect("second"),
    ])
    .expect("both");
    let decide = |wallet: &Wallet<'_>, mode| {
        accepted
            .match_wallet(wallet, &env("en"), context, mode)
            .expect("match")
    };
    let denied = MatchDecision::Refused(UnmetCode::AccessDenied);
    assert!(matches!(
        decide(&sole, Invocation::Unattended),
        MatchDecision::Ready(_)
    ));
    assert_eq!(decide(&both, Invocation::Unattended), denied);
    let pick = |query, id| {
        (
            QueryIndex::new(query).expect("query"),
            CredentialId::parse(id).expect("id"),
        )
    };
    let slots = [pick(0, "second"), pick(1, "first")];
    let picker = Invocation::Picker {
        request: request.digest(),
        slots: &slots,
    };
    assert_eq!(decide(&sole, picker), denied);
    let reversed = [slots[1].clone(), slots[0].clone()];
    assert_eq!(
        decide(
            &both,
            Invocation::Picker {
                request: request.digest(),
                slots: &reversed
            }
        ),
        denied
    );
    assert_eq!(
        decide(
            &both,
            Invocation::Picker {
                request: other.digest(),
                slots: &slots
            }
        ),
        denied
    );
    let MatchDecision::Review(plans) = decide(&both, picker) else {
        panic!("review required")
    };
    let plan = plans.default_plan();
    assert_eq!(
        plan.slots().iter().map(holders).collect::<Vec<_>>(),
        [vec!["second"], vec!["first"]]
    );
    let repeated = [pick(0, "first"), pick(1, "first")];
    let MatchDecision::Review(plans) = decide(
        &both,
        Invocation::Picker {
            request: request.digest(),
            slots: &repeated,
        },
    ) else {
        panic!("one credential can answer both slots")
    };
    let ids = plans.default_plan().selected_ids();
    assert_ne!(ids[0], ids[1]);
}
