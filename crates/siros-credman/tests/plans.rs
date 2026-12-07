//! Android Credential Manager projection over the common `ConsentPlans` structure: DCQL ordering,
//! `Choice::First` vs `Choice::LetChoose`, `multiple: true`, C3 single-transaction enforcement,
//! selection readback errors, and round-trip handoff into `ConsentPlans::with_handoff`.

use siros_credman::{Choice as Shown, Display, SelectionError, display};
use siros_openid4vp::consent::ConsentPlans;
use siros_openid4vp::ids::{LocaleTag, TransactionType};
use siros_openid4vp::matching::{Accepted, Consent, Match, Views};
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::rows::{Choice, Env};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::fixtures::{Held, parameters, request_of, unsigned};
use siros_testkit::render::Language;
use siros_testkit::{Binds, TestFormat, TestHost, TestProfile};

const PASO_A5: &str = r#"{
  "credentials": [
    {"id": "sca_card", "format": "test"},
    {"id": "sca_account", "format": "test"},
    {"id": "pid", "format": "test"}
  ],
  "credential_sets": [
    {"options": [["sca_card"], ["sca_account"]]},
    {"options": [["pid"]], "required": false}
  ]
}"#;

const CREDENTIALS_ALTERNATIVES: &str = r#"{
  "credentials": [
    {"id": "pid", "format": "test"},
    {"id": "other_pid", "format": "test"},
    {"id": "pid_reduced_cred_1", "format": "test"},
    {"id": "pid_reduced_cred_2", "format": "test"},
    {"id": "nice_to_have", "format": "test"}
  ],
  "credential_sets": [
    {"options": [["pid"], ["other_pid"], ["pid_reduced_cred_1", "pid_reduced_cred_2"]]},
    {"options": [["nice_to_have"]], "required": false}
  ]
}"#;

fn registry() -> Registry<TestHost> {
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("test format"));
    let profile = builder.profile(TestProfile::new(Binds::First));
    builder.exact(TransactionType::parse("t1").expect("type"), profile);
    builder.build().expect("registry")
}

fn holding(id: &str, queries: &[&str], supports: &[&str]) -> Held {
    let q_list: Vec<String> = queries.iter().map(|q| format!("\"{q}\"")).collect();
    let s_list: Vec<String> = supports.iter().map(|s| format!("\"{s}\"")).collect();
    let mut held = Held::new(
        id,
        "test",
        format!(r#"{{"answers":[{}],"alg":"A"}}"#, q_list.join(",")),
    );
    held.documents.push((
        "test".to_owned(),
        format!(
            r#"{{"supports":[{}],"nonconforming":[]}}"#,
            s_list.join(",")
        )
        .into_bytes(),
    ));
    held
}

/// Renders the CredMan sets projected from `ConsentPlans` as `(query/credential/option)` or `"none"`.
fn sets(text: &str, held: &[Held], choice: Choice) -> Vec<Vec<Vec<String>>> {
    let received = unsigned(text).expect("received");
    let request = request_of(&received).expect("request");
    let reg = registry();
    let creds = held.iter().map(|h| h.credential().expect("cred")).collect();
    let wallet = Wallet::new(creds).expect("wallet");
    let env = Env::new(
        vec![LocaleTag::parse("en").expect("tag")],
        Vec::new(),
        choice,
    )
    .expect("env");
    let accepted = Accepted::new(&request, &reg).expect("accepted");
    let context = Language::English.shared().expect("the test app");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    let plans = ConsentPlans::of(&matched, &views, &consent, &env).expect("plans");
    let shown = display(&plans, choice, &[]);
    shown
        .sets()
        .iter()
        .map(|set| {
            set.iter()
                .map(|slot| {
                    slot.iter()
                        .map(|c| match c {
                            Shown::Nothing => "none".to_owned(),
                            Shown::Static(s) => s.id.as_str().to_owned(),
                            Shown::Option { option, .. } => {
                                let node = siros_openid4vp::json::Node::parse(option.id().as_str())
                                    .expect("record json");
                                let arr = node.as_array().expect("record array");
                                let siros_openid4vp::json::Node::Number(opt) = &arr[2] else {
                                    panic!("option index number");
                                };
                                format!(
                                    "{}/{}/{}",
                                    arr[0].as_str().expect("query"),
                                    arr[1].as_str().expect("cred"),
                                    opt.text(),
                                )
                            }
                        })
                        .collect()
                })
                .collect()
        })
        .collect()
}

fn texts(sets: &[&[&[&str]]]) -> Vec<Vec<Vec<String>>> {
    sets.iter()
        .map(|set| {
            set.iter()
                .map(|slot| slot.iter().map(|e| (*e).to_owned()).collect())
                .collect()
        })
        .collect()
}

#[test]
fn credential_manager_sets_project_from_common_consent_plans_in_request_order() {
    let a5 = parameters(PASO_A5, "");
    let held = [
        holding("card", &["sca_card"], &[]),
        holding("account", &["sca_account"], &[]),
        holding("pid", &["pid"], &[]),
    ];
    assert_eq!(
        sets(&a5, &held, Choice::First),
        texts(&[&[
            &["sca_card/card/0", "sca_account/account/0"],
            &["pid/pid/0", "none"]
        ]])
    );
    assert_eq!(
        sets(&a5, &held, Choice::LetChoose),
        texts(&[
            &[&["sca_card/card/0"], &["pid/pid/0"]],
            &[&["sca_card/card/0"], &["none"]],
            &[&["sca_account/account/0"], &["pid/pid/0"]],
            &[&["sca_account/account/0"], &["none"]],
        ])
    );

    // credentials_alternatives: the coupled option is its own plan / set with two slots.
    let alternatives = parameters(CREDENTIALS_ALTERNATIVES, "");
    let ids = [
        "pid",
        "other_pid",
        "pid_reduced_cred_1",
        "pid_reduced_cred_2",
        "nice_to_have",
    ];
    let held: Vec<Held> = ids.iter().map(|id| holding(id, &[id], &[])).collect();
    assert_eq!(
        sets(&alternatives, &held, Choice::First),
        texts(&[
            &[
                &["pid/pid/0", "other_pid/other_pid/0"],
                &["nice_to_have/nice_to_have/0", "none"]
            ],
            &[
                &["pid_reduced_cred_1/pid_reduced_cred_1/0"],
                &["pid_reduced_cred_2/pid_reduced_cred_2/0"],
                &["nice_to_have/nice_to_have/0", "none"]
            ],
        ])
    );

    // Coupled alternatives [c, b], [a, d], [c, d], [a, b] missing b factor into {c, a} × {d}.
    let coupled = parameters(
        r#"{"credentials": [{"id": "a", "format": "test"}, {"id": "b", "format": "test"}, {"id": "c", "format": "test"}, {"id": "d", "format": "test"}],
            "credential_sets": [{"options": [["c", "b"], ["a", "d"], ["c", "d"], ["a", "b"]]}]}"#,
        "",
    );
    let held: Vec<Held> = ["a", "c", "d"]
        .iter()
        .map(|id| holding(id, &[id], &[]))
        .collect();
    assert_eq!(
        sets(&coupled, &held, Choice::First),
        texts(&[&[&["c/c/0", "a/a/0"], &["d/d/0"]]])
    );

    // multiple: every non-empty subset once, by its first member; the first set holds every candidate.
    let multiple = parameters(
        r#"{"credentials": [{"id": "m", "format": "test", "multiple": true}]}"#,
        "",
    );
    let held: Vec<Held> = ["x0", "x1", "x2"]
        .iter()
        .map(|id| holding(id, &["m"], &[]))
        .collect();
    assert_eq!(
        sets(&multiple, &held, Choice::First),
        texts(&[
            &[&["m/x0/0"], &["m/x1/0", "none"], &["m/x2/0", "none"]],
            &[&["m/x1/0"], &["m/x2/0", "none"]],
            &[&["m/x2/0"]]
        ])
    );

    // Multi-option candidate within a single-choice slot stays grouped in one slot.
    let member = parameters(
        r#"{"credentials": [{"id": "member", "format": "test", "options": [[0, 1], [0]]}]}"#,
        "",
    );
    let mut stale = holding("stale", &["member"], &[]);
    stale.view = r#"{"answers": ["member"], "answerable": {"member": [1]}, "alg": "A"}"#.to_owned();
    assert_eq!(
        sets(
            &member,
            &[holding("both", &["member"], &[]), stale],
            Choice::First
        ),
        texts(&[&[&["member/both/0", "member/both/1", "member/stale/1"]]])
    );
}

#[test]
fn multiple_with_transaction_offers_one_credential_per_selection() {
    let entry = siros_testkit::verifier::encode(r#"{"type": "t1", "credential_ids": ["m"]}"#)
        .expect("entry");
    let text = parameters(
        r#"{"credentials": [{"id": "m", "format": "test", "multiple": true}]}"#,
        &format!(r#""transaction_data":["{entry}"]"#),
    );
    let held = [
        holding("b1", &["m"], &["t1"]),
        holding("b2", &["m"], &["t1"]),
    ];
    assert_eq!(
        sets(&text, &held, Choice::First),
        texts(&[&[&["m/b1/0", "m/b2/0"]]])
    );
    assert_eq!(
        sets(&text, &held, Choice::LetChoose),
        texts(&[&[&["m/b1/0"]], &[&["m/b2/0"]]])
    );
}

#[test]
fn selection_readback_validates_slots_transactions_and_hands_off_to_consent_plans() {
    let text = parameters(
        r#"{"credentials":[{"id":"q","format":"test"},{"id":"r","format":"test"}]}"#,
        "",
    );
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("request");
    let reg = registry();
    let held = [holding("c", &["q"], &[]), holding("d", &["r"], &[])];
    let wallet =
        Wallet::new(held.iter().map(|h| h.credential().expect("cred")).collect()).expect("wallet");
    let env = Env::new(
        vec![LocaleTag::parse("en").expect("tag")],
        Vec::new(),
        Choice::First,
    )
    .expect("env");
    let accepted = Accepted::new(&request, &reg).expect("accepted");
    let context = Language::English.shared().expect("the test app");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    let plans = ConsentPlans::of(&matched, &views, &consent, &env).expect("plans");
    let shown = display(&plans, Choice::First, &[]);

    let ids: Vec<&str> = shown.sets()[0]
        .iter()
        .map(|slot| slot[0].id().as_str())
        .collect();
    let set = shown.set(0).expect("set 0");
    let selection = set.select(&ids).expect("selection");
    assert_eq!(selection.ids(), ids);

    // CredMan selection hands off cleanly to the common ConsentPlans structure.
    let handed = plans.with_handoff(&selection.ids()).expect("handoff");
    assert_eq!(handed.selected_ids(), ids);

    assert_eq!(
        shown.set(1).err(),
        Some(SelectionError::NoSet { set: 1, sets: 1 })
    );
    assert_eq!(
        set.select(&ids[..1]).err(),
        Some(SelectionError::Length {
            set: set.index(),
            ids: 1,
            slots: 2
        })
    );
    let swapped = [ids[1], ids[0]];
    assert!(matches!(
        set.select(&swapped),
        Err(SelectionError::NotAChoice { slot: 0, .. })
    ));

    // C3: choosing two transaction-bearing entries in a synthetic display is refused.
    let entry = siros_testkit::verifier::encode(r#"{"type": "t1", "credential_ids": ["m"]}"#)
        .expect("entry");
    let tx_text = parameters(
        r#"{"credentials": [{"id": "m", "format": "test", "multiple": true}]}"#,
        &format!(r#""transaction_data":["{entry}"]"#),
    );
    let received = unsigned(&tx_text).expect("received");
    let request = request_of(&received).expect("request");
    let tx_held = [
        holding("b1", &["m"], &["t1"]),
        holding("b2", &["m"], &["t1"]),
    ];
    let wallet = Wallet::new(
        tx_held
            .iter()
            .map(|h| h.credential().expect("cred"))
            .collect(),
    )
    .expect("wallet");
    let accepted = Accepted::new(&request, &reg).expect("accepted");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    let tx_plans = ConsentPlans::of(&matched, &views, &consent, &env).expect("plans");
    let slot = &tx_plans.default_plan().slots()[0];
    let both = Display::from_sets(vec![vec![
        vec![Shown::Option {
            option: slot.options()[0],
            transaction: slot.transaction(),
        }],
        vec![Shown::Option {
            option: slot.options()[1],
            transaction: slot.transaction(),
        }],
    ]]);
    let tx_ids = [
        slot.options()[0].id().as_str(),
        slot.options()[1].id().as_str(),
    ];
    assert_eq!(
        both.set(0).and_then(|s| s.select(&tx_ids)).err(),
        Some(SelectionError::TwoTransactions)
    );
}
