//! The wire schema of the crate's README, over a request the core matches and plans: each field
//! of a screen, the shared fields stated once for every screen, and styled texts with their
//! offsets in UTF-16 code units.

use serde_json::{Value, json};
use siros_consent_ui::{VerifierBlock, WalletConsent, WalletConsents};
use siros_i18n::{Bidi, Context};
use siros_openid4vp::consent::ConsentPlans;
use siros_openid4vp::ids::LocaleTag;
use siros_openid4vp::matching::{Accepted, Consent, Match, Views};
use siros_openid4vp::rows::{Choice, Env};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::fixtures::{self, Held, ORIGIN, authenticate, parameters, request_of, unsigned};
use siros_testkit::render::{self, Language};
use siros_testkit::{Binds, TestHost};

const LOGO: &str = "https://acme.example/logo.png";

/// The wire forms of the default screen and of every screen, worded by `context`, for Acme
/// Shop's unsigned request: a required slot of a `t2` transaction, then an optional slot.
fn acme(context: &Context) -> (Value, Value) {
    let registry = fixtures::test_registry(Binds::First, &["t2"]).expect("the registry");
    let entry = siros_testkit::verifier::encode(r#"{"type":"t2","credential_ids":["sca"]}"#)
        .expect("the entry");
    let dcql = r#"{
        "credentials": [{"id": "sca", "format": "test"}, {"id": "pid", "format": "test"}],
        "credential_sets": [
            {"options": [["sca"]]},
            {"options": [["pid"]], "required": false}
        ]
    }"#;
    let params = parameters(
        dcql,
        &format!(
            r#""transaction_data":["{entry}"],"client_metadata":{{"client_name":"Acme Shop","logo_uri":"{LOGO}"}}"#
        ),
    );
    let received = unsigned(&params).expect("the request arrives");
    let request = request_of(&received).expect("the request");
    let held = [
        Held::answering("card_1", &["sca"], &["t2"]),
        Held::answering("pid_1", &["pid"], &[]),
    ];
    let wallet = Wallet::new(
        held.iter()
            .map(|held| held.credential().expect("a credential"))
            .collect(),
    )
    .expect("the wallet");
    let env = Env::new(
        vec![LocaleTag::parse("en").expect("a tag")],
        fixtures::icon(LOGO, 128).into_iter().collect(),
        Choice::First,
    )
    .expect("the env");
    let host = TestHost::default();
    let authenticated =
        authenticate(request.envelope(), &registry, context, &host).expect("authenticated");
    let verifier = VerifierBlock::of(&authenticated, &env, context).expect("the Verifier");
    let accepted = Accepted::new(&request, &registry).expect("accepted");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("the match");
    let consent = Consent::of(&matched).expect("the consent");
    let views = Views::of(&matched, &env, context).expect("the views");
    let plans = ConsentPlans::of(&matched, &views, &consent, &env).expect("the plans");
    let one = WalletConsent::of(verifier.clone(), &plans, context)
        .expect("the screen")
        .to_json(&|_| None)
        .expect("its JSON");
    let every = WalletConsents::of(verifier, &plans, context)
        .expect("the screens")
        .to_json(&|_| None)
        .expect("their JSON");
    (
        serde_json::from_str(&one).expect("JSON"),
        serde_json::from_str(&every).expect("JSON"),
    )
}

#[test]
fn a_screen_carries_each_field_of_the_schema() {
    let (wire, every) = acme(Language::English.shared().expect("the test app"));

    let verifier = &wire["verifier"];
    assert_eq!(verifier["type"], "origin");
    assert_eq!(verifier["id"], ORIGIN);
    assert!(verifier.get("name").is_none());
    assert_eq!(verifier["client_name"], "Acme Shop");
    assert_eq!(verifier["domain"], "verifier.example");
    assert_eq!(
        verifier["icon"],
        json!({"kind": "wallet", "media": "image/png"})
    );
    assert!(verifier.get("items").is_none());

    let slots = wire["slots"].as_array().expect("the slots");
    assert_eq!(slots.len(), 2);
    let paying = &slots[0];
    assert_eq!(paying["required"], true);
    assert_eq!(paying["multiple"], false);
    assert_eq!(paying["selected"], json!([0]));
    assert_eq!(paying["transaction"]["type"], "t2");
    assert!(paying["transaction"]["ui_labels"]["transaction_title"].is_string());
    assert!(paying["transaction"]["ui_labels"]["security_hint"].is_string());
    assert!(
        !paying["transaction"]["items"]
            .as_array()
            .expect("items")
            .is_empty()
    );
    let option = &paying["options"][0];
    assert!(option.get("transaction").is_none());
    assert!(option["id"].is_string());
    assert_eq!(option["credential_id"], "card_1");
    assert_eq!(option["format"], "test");
    assert_eq!(option["type"], "test");
    assert!(option["card"]["title"].is_string());
    assert_eq!(
        option["card"]["icon"],
        json!({"kind": "wallet", "media": "image/png"})
    );
    let optional = &slots[1];
    assert_eq!(optional["required"], false);
    assert_eq!(optional["multiple"], false);
    assert_eq!(optional["selected"], json!([0]));
    assert!(optional.get("transaction").is_none());
    assert_eq!(optional["options"][0]["credential_id"], "pid_1");

    // Every screen states the Verifier and the page's labels once; each plan holds its slots.
    assert_eq!(every["verifier"], wire["verifier"]);
    assert_eq!(every["ui_labels"], wire["ui_labels"]);
    assert_eq!(every["plans"], json!([{"slots": wire["slots"]}]));
}

/// The test app's English, the wallet's labels and the profile's hint in styled markup.
fn styled() -> Context<'static> {
    let [cldr, openid4vp, paso, qes, zkp, testkit] = Language::English.sources();
    let openid4vp = openid4vp
        .replace("share = Share", "share = 🔒 {#strong}Share now{/strong}!")
        .replace(
            "request_title = Share your data",
            "request_title = {#strong}hello {#emphasis}world{/emphasis}{/strong} {#underline}ok{/underline}",
        );
    let testkit = testkit.replace(
        "hint = hint {$reference}",
        "hint = {#strong}Check{/strong} {$reference}",
    );
    render::loaded(Bidi::None, [cldr, &openid4vp, paso, qes, zkp, &testkit])
        .expect("the styled app")
}

#[test]
fn styled_labels_carry_utf16_spans_and_the_security_hint_stays_plain() {
    let (wire, _) = acme(&styled());
    let labels = &wire["ui_labels"];
    let hint = &wire["slots"][0]["transaction"]["ui_labels"]["security_hint"];
    assert!(
        hint.as_str().is_some_and(|hint| hint.starts_with("Check ")),
        "{hint}"
    );

    #[cfg(feature = "styled")]
    {
        // 🔒 is two UTF-16 code units and the space one, so "Share now" spans [3, 12).
        assert_eq!(
            labels["affirmative_action_label"],
            json!({
                "text": "🔒 Share now!",
                "spans": [{"start": 3, "end": 12, "style": "bold"}]
            })
        );
        // The bold run spans both of its spans; italic and underline nest or follow it.
        assert_eq!(
            labels["transaction_title"],
            json!({
                "text": "hello world ok",
                "spans": [
                    {"start": 0, "end": 11, "style": "bold"},
                    {"start": 6, "end": 11, "style": "italic"},
                    {"start": 12, "end": 14, "style": "underline"}
                ]
            })
        );
    }

    #[cfg(not(feature = "styled"))]
    {
        assert_eq!(labels["affirmative_action_label"], "🔒 Share now!");
        assert_eq!(labels["transaction_title"], "hello world ok");
    }
}
