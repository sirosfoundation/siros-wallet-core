//! Credential Manager's sets over the consent plans: the request's order in either offer shape,
//! `multiple`, the bound on the sets, and the selection read back from Credential Manager's ids,
//! which hands off to the plans.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use siros_credman::{Choice as Shown, Display, SelectionError, TooManySets, display};
use siros_openid4vp::consent::{ConsentPlans, MAX_PLANS};
use siros_openid4vp::json::Node;
use siros_openid4vp::matching::{Accepted, Consent, Match, Views};
use siros_openid4vp::rows::Choice;
use siros_openid4vp::wallet::Wallet;
use siros_testkit::Binds;
use siros_testkit::fixtures::{
    Held, env, parameters, request_of, spec_vector, test_registry, unsigned,
};
use siros_testkit::render::Language;

thread_local! {
    /// The bytes the thread has asked the allocator for.
    static ASKED: Cell<usize> = const { Cell::new(0) };
}

/// The system allocator, counting the bytes each thread asks for.
struct Counting;

// SAFETY: each method forwards its arguments to `System` under the caller's contract.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ASKED.with(|asked| asked.set(asked.get() + layout.size()));
        // SAFETY: the caller's contract is `System.alloc`'s.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract is `System.dealloc`'s, and `System` allocated `ptr`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ASKED.with(|asked| asked.set(asked.get() + new_size));
        // SAFETY: the caller's contract is `System.realloc`'s, and `System` allocated `ptr`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The bytes the thread asks for while `run` runs, and its result.
fn asked<T>(run: impl FnOnce() -> T) -> (usize, T) {
    let before = ASKED.with(Cell::get);
    let result = run();
    (ASKED.with(Cell::get) - before, result)
}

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

/// Runs `check` on the consent plans of the request `text` over the credentials `held`, under the
/// default `Preselection`.
fn plans<R>(text: &str, held: &[Held], check: impl FnOnce(&ConsentPlans<'_>) -> R) -> R {
    let received = unsigned(text).expect("received");
    let request = request_of(&received).expect("request");
    let registry = test_registry(Binds::First, &["t1"]).expect("registry");
    let credentials = held.iter().map(|h| h.credential().expect("cred")).collect();
    let wallet = Wallet::new(credentials).expect("wallet");
    let env = env(&["en"], Vec::new()).expect("env");
    let accepted = Accepted::new(&request, &registry).expect("accepted");
    let context = Language::English.shared().expect("the test app");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    check(&ConsentPlans::of(&matched, &views, &consent, &env).expect("plans"))
}

/// The Credential Manager sets of the plans in the offer shape `choice`, each option as
/// `query/credential/option`.
fn sets(text: &str, held: &[Held], choice: Choice) -> Vec<Vec<Vec<String>>> {
    plans(text, held, |plans| {
        display(plans, choice, &[])
            .expect("display")
            .sets()
            .iter()
            .map(|set| {
                set.iter()
                    .map(|slot| {
                        slot.iter()
                            .map(|c| match c {
                                Shown::Nothing => "none".to_owned(),
                                Shown::Static(s) => s.id.as_str().to_owned(),
                                Shown::Option(option) => {
                                    let node =
                                        Node::parse(option.id().as_str()).expect("record json");
                                    let arr = node.as_array().expect("record array");
                                    let Node::Number(opt) = &arr[2] else {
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
    })
}

/// The ids of each choice of each slot of each set of `shown`.
fn ids<'p>(shown: &Display<'p>) -> Vec<Vec<Vec<&'p str>>> {
    shown
        .sets()
        .iter()
        .map(|set| {
            set.iter()
                .map(|slot| slot.iter().map(|choice| choice.id().as_str()).collect())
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
        Held::answering("card", &["sca_card"], &[]),
        Held::answering("account", &["sca_account"], &[]),
        Held::answering("pid", &["pid"], &[]),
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
        .map(|id| Held::answering(id, &[id], &[]))
        .collect();
    assert_eq!(
        sets(&coupled, &held, Choice::First),
        texts(&[&[&["c/c/0", "a/a/0"], &["d/d/0"]]])
    );

    // multiple: every non-empty subset once, by its first member. The required slot preselects its
    // first option, so each later credential offers "none" first.
    let multiple = parameters(
        r#"{"credentials": [{"id": "m", "format": "test", "multiple": true}]}"#,
        "",
    );
    let held: Vec<Held> = ["x0", "x1", "x2"]
        .iter()
        .map(|id| Held::answering(id, &["m"], &[]))
        .collect();
    assert_eq!(
        sets(&multiple, &held, Choice::First),
        texts(&[
            &[&["m/x0/0"], &["none", "m/x1/0"], &["none", "m/x2/0"]],
            &[&["m/x1/0"], &["none", "m/x2/0"]],
            &[&["m/x2/0"]]
        ])
    );

    // Multi-option candidate within a single-choice slot stays grouped in one slot.
    let member = parameters(
        r#"{"credentials": [{"id": "member", "format": "test", "options": [[0, 1], [0]]}]}"#,
        "",
    );
    let mut stale = Held::answering("stale", &["member"], &[]);
    stale.view = r#"{"answers": ["member"], "answerable": {"member": [1]}, "alg": "A"}"#.to_owned();
    assert_eq!(
        sets(
            &member,
            &[Held::answering("both", &["member"], &[]), stale],
            Choice::First
        ),
        texts(&[&[&["member/both/0", "member/both/1", "member/stale/1"]]])
    );
}

#[test]
fn selection_readback_validates_slots_and_hands_off_to_consent_plans() {
    let text = parameters(
        r#"{"credentials":[{"id":"q","format":"test"},{"id":"r","format":"test"}]}"#,
        "",
    );
    let held = [
        Held::answering("c", &["q"], &[]),
        Held::answering("d", &["r"], &[]),
    ];
    plans(&text, &held, |plans| {
        let shown = display(plans, Choice::First, &[]).expect("display");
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
    });
}

/// The display counts its sets before it builds a way or a set.
/// - In LetChoose, a display past [`MAX_PLANS`] sets takes First's shape. A display holds one
///   vector per set, so LetChoose's sets built before the count ask for more bytes than First's
///   display.
/// - Past [`MAX_PLANS`] sets in First's shape, it refuses with [`TooManySets`], which the wallet
///   answers `access_denied` through the unmet path. A `multiple` slot of c credentials has c
///   First ways, which hold c(c+1)/2 Credential Manager slots. So ways built before the count ask
///   for a heap that grows with c², and the refusal stays below one set vector per plan and
///   credential.
#[test]
fn a_display_past_the_set_bound_is_counted_before_its_sets_are_built() {
    let text = parameters(
        r#"{"credentials": [{"id": "m", "format": "test", "multiple": true}, {"id": "s", "format": "test"}],
            "credential_sets": [{"options": [["m"], ["s"]]}]}"#,
        "",
    );
    let set = std::mem::size_of::<Vec<Vec<Shown<'_>>>>();
    // In LetChoose, m's eight credentials give 2^8 - 1 = 255 sets, and s gives one per credential.
    for (singles, sets) in [(1, 256), (2, 257)] {
        let mut held: Vec<Held> = (0..8)
            .map(|k| Held::answering(&format!("x{k}"), &["m"], &[]))
            .collect();
        held.extend((0..singles).map(|k| Held::answering(&format!("s{k}"), &["s"], &[])));
        plans(&text, &held, |plans| {
            let (first_bytes, first) = asked(|| display(plans, Choice::First, &[]));
            let first = first.map(|shown| ids(&shown));
            assert_eq!(
                first.as_ref().map(Vec::len),
                Ok(8 + 1),
                "one First set per way"
            );
            let (bytes, shown) = asked(|| display(plans, Choice::LetChoose, &[]));
            let shown = shown.map(|shown| ids(&shown));
            if sets <= MAX_PLANS {
                assert_eq!(shown.map(|shown| shown.len()), Ok(sets));
            } else {
                assert_eq!(shown, first, "LetChoose past the bound takes First's shape");
                assert!(
                    bytes <= first_bytes,
                    "LetChoose past the bound asks for {bytes} bytes, First's display {first_bytes}"
                );
            }
        });
    }

    // A required `multiple` query and eight optional sets of one two-query option each make 2^8
    // plans. With 100 credentials for m, each plan gives 100 First sets.
    let (plans_count, credentials) = (256, 100);
    let queries: Vec<String> = (0..16).map(|k| format!("q{k}")).collect();
    let listed: Vec<String> = queries
        .iter()
        .map(|id| format!(r#"{{"id":"{id}","format":"test"}}"#))
        .collect();
    let sets: Vec<String> = (0..8)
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
            r#"{{"credentials":[{{"id":"m","format":"test","multiple":true}},{}],
                "credential_sets":[{{"options":[["m"]]}},{}]}}"#,
            listed.join(","),
            sets.join(",")
        ),
        "",
    );
    let answered: Vec<&str> = queries.iter().map(String::as_str).collect();
    let mut held: Vec<Held> = (0..credentials)
        .map(|k| Held::answering(&format!("x{k}"), &["m"], &[]))
        .collect();
    held.push(Held::answering("c", &answered, &[]));
    plans(&text, &held, |plans| {
        assert_eq!(plans.plans().count(), plans_count);
        let bound = plans_count * credentials * set;
        for mode in [Choice::First, Choice::LetChoose] {
            let (bytes, shown) = asked(|| display(plans, mode, &[]));
            assert_eq!(shown.err(), Some(TooManySets));
            assert!(
                bytes < bound,
                "the {mode:?} refusal asks for {bytes} bytes, past {bound}"
            );
        }
    });
}
