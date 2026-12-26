//! Exercise the Android entry-set boundary with real consent plans and the matcher's ABI.
#![cfg(feature = "android")]

use siros_credman::android::abi::{DelegationType, EntryKind, EntrySet, SetSink};
use siros_credman::android::{Picker, SendError};
use siros_credman::{Presentable, display};
use siros_openid4vp::ids::CredentialId;
use siros_openid4vp::matching::{Accepted, Consent, ConsentPlans, Match, Views};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::Binds;
use siros_testkit::fixtures::{Held, env, parameters, request_of, test_registry, unsigned};
use siros_testkit::render::Language;

const QUERY: &str = r#"{"credentials":[{"id":"q","format":"test"}]}"#;

#[derive(Default)]
struct Capture {
    level: u32,
    entries: Vec<(String, String, DelegationType)>,
}

impl SetSink for Capture {
    fn add_entry_set<K: EntryKind>(&mut self, set: &EntrySet<'_, K>) {
        for slot in set.slots() {
            for e in slot.alternatives() {
                self.entries.push((
                    e.cred_id().as_str().to_owned(),
                    e.metadata(self.level).as_str().to_owned(),
                    e.delegation().expect("explicit per-entry delegation"),
                ));
            }
        }
    }
}

fn offer(ids: &[&str], extra: &str, check: impl FnOnce(Picker<'_>)) {
    let params = parameters(QUERY, extra);
    let received = unsigned(&params).expect("received");
    let request = request_of(&received).expect("request");
    let registry = test_registry(Binds::First, &["t1"]).expect("registry");
    let held: Vec<_> = ids
        .iter()
        .map(|id| Held::answering(id, &["q"], &["t1"]))
        .collect();
    let wallet = Wallet::new(
        held.iter()
            .map(|h| h.credential().expect("credential"))
            .collect(),
    )
    .expect("wallet");
    let env = env(&["en"], Vec::new()).expect("env");
    let context = Language::English.shared().expect("test app");
    let accepted = Accepted::new(&request, &registry).expect("accepted");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    let plans = ConsentPlans::of(&matched, &views, &consent, &env).expect("plans");
    let display = display(&plans, env.choice(), &[]).expect("display");
    let keys: Vec<_> = ids
        .iter()
        .map(|id| CredentialId::parse(*id).expect("id"))
        .collect();
    check(Picker {
        display: &display,
        context,
        request: &request,
        presentable: Presentable(&keys),
    });
}

fn send(picker: &Picker<'_>, level: u32) -> Capture {
    let mut sink = Capture {
        level,
        ..Capture::default()
    };
    picker
        .send_to(&mut sink, level, |_| Some(&[1]))
        .expect("offer");
    sink
}

#[test]
fn full_needs_the_platform_selection_and_current_wallet_facts() {
    offer(&["c"], "", |picker| {
        let set = picker.display.set(0).expect("set");
        let sink = send(&picker, 7);
        let [(id, metadata, delegation)] = sink.entries.as_slice() else {
            panic!("one entry")
        };
        assert_eq!(*delegation, DelegationType::Full);
        let background = |id: &str, metadata: &str| {
            set.select_background(picker.request, picker.presentable, &[(id, metadata)])
        };
        assert_eq!(background(id, metadata).expect("full").ids(), [id.as_str()]);
        assert!(background("unrelated", metadata).is_err());
        assert!(
            set.select_background(picker.request, Presentable(&[]), &[(id, metadata)])
                .is_err()
        );
        assert!(
            set.select_background(picker.request, picker.presentable, &[])
                .is_err()
        );
        for invalid in [
            "{}".to_owned(),
            "not json".to_owned(),
            metadata.replace("skipped\":false", "skipped\":true"),
            metadata.replace("complete\":true", "complete\":false"),
            metadata.replace("required\":false", "required\":true"),
            metadata.replace("slot\":0", "slot\":1"),
            metadata.replace("set\":0", "set\":1"),
            metadata.replace("level\":7", "level\":6"),
            metadata.replace("level\":7", "level\":7e0"),
            metadata.replace("slot\":0", "slot\":-0"),
            metadata.replace("set\":0", "set\":0.0"),
            metadata.replace("level\":7", "level\":4294967296"),
            format!("{metadata}{}", " ".repeat(1024)),
        ] {
            assert!(background(id, &invalid).is_err(), "{invalid}");
        }
        for level in 2..7 {
            let legacy = send(&picker, level);
            let (id, metadata, delegation) = &legacy.entries[0];
            assert_eq!(*delegation, DelegationType::NoDelegation);
            assert!(metadata.contains("\"wallet_ui_required\":true"));
            assert!(background(id, metadata).is_err());
        }
    });
}

#[test]
fn field_clipping_and_host_omission_are_distinct() {
    offer(&[&"c".repeat(4096)], "", |picker| {
        let sink = send(&picker, 7);
        let (id, metadata, delegation) = &sink.entries[0];
        assert_eq!(*delegation, DelegationType::NoDelegation);
        assert!(metadata.contains("\"display_skipped\":false"));
        assert!(metadata.contains("\"display_complete\":false"));
        assert!(metadata.contains("\"wallet_ui_required\":true"));
        let forged = metadata
            .replace("complete\":false", "complete\":true")
            .replace("required\":true", "required\":false");
        assert!(
            picker
                .display
                .set(0)
                .expect("set")
                .select_background(picker.request, picker.presentable, &[(id, &forged)])
                .is_err()
        );
    });
}

#[test]
fn one_unresolved_slot_keeps_every_alternative_in_the_wallet() {
    offer(&["c", "d"], "", |picker| {
        let sink = send(&picker, 7);
        assert_eq!(sink.entries.len(), 2);
        for (_, metadata, delegation) in sink.entries {
            assert_eq!(delegation, DelegationType::NoDelegation);
            assert!(metadata.contains("\"wallet_ui_required\":true"));
        }
        let mut sink = Capture::default();
        assert!(matches!(
            picker.send_to(&mut sink, 1, |_| Some(&[1])),
            Err(SendError::Unsupported)
        ));
        let mut assets = [Some(&[1][..]), None].into_iter();
        assert!(matches!(
            picker.send_to(&mut sink, 7, |_| assets.next().flatten()),
            Err(SendError::Icon)
        ));
        assert!(sink.entries.is_empty());
    });
}

#[test]
fn transaction_requires_review_even_if_the_platform_would_delegate() {
    let entry =
        siros_testkit::verifier::encode(r#"{"type":"t1","credential_ids":["q"]}"#).expect("entry");
    offer(
        &["c"],
        &format!(r#""transaction_data":["{entry}"]"#),
        |picker| {
            let sink = send(&picker, 7);
            let (id, metadata, delegation) = &sink.entries[0];
            assert_eq!(*delegation, DelegationType::NoDelegation);
            let forged = metadata.replace("required\":true", "required\":false");
            assert!(
                picker
                    .display
                    .set(0)
                    .expect("set")
                    .select_background(picker.request, picker.presentable, &[(id, &forged)])
                    .is_err()
            );
        },
    );
}
