//! JSON wire contract conformance tests for `siros-consent-ui`: exact TypeScript schema shape,
//! UTF-16 `RichText` span offsets (including surrogate pairs and coalesced nested styles),
//! plain-text `security_hint`, exact RFC 8259 numeric `raw` literals, `VerifierBlock` projection,
//! DC-API picker handoff via `siros-credman`, and Phase 2 `Prepared::prepare` round-trip.

use std::borrow::Cow;
use std::num::NonZeroU32;

use serde_json::{Value, json};
use siros_consent_ui::{
    CardImage, CardVisual, ConsentPlans, DisplayItem, DisplayValue, ImageResource, PathStep,
    PlanSelectionError, RawValue, Slot, TransactionBlock, UiLabels, VerifierBlock, WalletConsent,
    WalletConsents,
};
use siros_credman::display as credman_display;
use siros_i18n::{Bidi, Context, Message};
use siros_openid4vp::ids::{LocaleTag, TransactionType};
use siros_openid4vp::matching::{Accepted, Consent, Match, Views};
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::resolve::{Delivery, Prepared};
use siros_openid4vp::rows::{Choice, Env, Icon, IconReference, ImageMedia};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::fixtures::{Held, ORIGIN, authenticate, parameters, request_of, unsigned};
use siros_testkit::render::Language;
use siros_testkit::{Binds, Published, TestFormat, TestHost, TestProfile};

fn registry() -> Registry<TestHost> {
    let mut builder = Registry::<TestHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(TestFormat::new().expect("test format"));
    let profile = builder.profile(TestProfile::new(Binds::First));
    builder.exact(TransactionType::parse("t1").expect("type"), profile);
    builder.exact(TransactionType::parse("t2").expect("type"), profile);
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

/// Custom test message by id for styled UTF-16 span tests.
struct TestMsg(&'static str);

impl Message for TestMsg {
    fn id(&self) -> &str {
        self.0
    }
    fn arg(&self, _key: &str) -> Option<&dyn siros_i18n::Arg> {
        None
    }
}

#[test]
fn wallet_consent_json_matches_typescript_wire_contract() {
    let reg = registry();
    let entry_b64 = siros_testkit::verifier::encode(r#"{"type":"t2","credential_ids":["sca"]}"#)
        .expect("entry");
    let dcql = r#"{
        "credentials": [
            {"id": "sca", "format": "test"},
            {"id": "pid", "format": "test"}
        ],
        "credential_sets": [
            {"options": [["sca"]]},
            {"options": [["pid"]], "required": false}
        ]
    }"#;
    let params = parameters(
        dcql,
        &format!(
            r#""transaction_data":["{entry_b64}"],"client_metadata":{{"client_name":"Acme Shop","logo_uri":"https://acme.example/logo.png"}}"#
        ),
    );
    let received = unsigned(&params).expect("received");
    let request = request_of(&received).expect("request");
    let held = [
        holding("card_1", &["sca"], &["t2"]),
        holding("pid_1", &["pid"], &[]),
    ];
    let wallet =
        Wallet::new(held.iter().map(|h| h.credential().expect("cred")).collect()).expect("wallet");
    let verifier_logo = Icon {
        reference: IconReference::Logo(Cow::Borrowed("https://acme.example/logo.png")),
        media: ImageMedia::PNG,
        size: NonZeroU32::new(128).expect("size"),
    };
    let env = Env::new(
        vec![LocaleTag::parse("en").expect("tag")],
        vec![("https://acme.example/logo.png".to_owned(), verifier_logo)],
        Choice::First,
    )
    .expect("env");
    let context = Language::English.shared().expect("context");
    let host = TestHost::default();
    let authenticated = authenticate(request.envelope(), &reg, context, &host).expect("auth");
    let accepted = Accepted::new(&request, &reg).expect("accepted");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    let plans = ConsentPlans::of(&matched, &views, &consent, context).expect("plans");

    let ui = WalletConsent::of(&authenticated, &plans, &env, context).expect("wallet consent");
    let wire_str = ui.to_json().expect("json");
    let wire: Value = serde_json::from_str(&wire_str).expect("valid json");

    // Root shape: strictly `verifier`, `ui_labels`, `slots`.
    let root = wire.as_object().expect("root object");
    assert_eq!(root.len(), 3);
    assert!(root.contains_key("verifier"));
    assert!(root.contains_key("ui_labels"));
    assert!(root.contains_key("slots"));

    // Verifier block: unsigned DC API uses "origin", domain extracted from Origin, client_name &
    // resolved logo_uri projected from client_metadata.
    let verifier = &wire["verifier"];
    assert_eq!(verifier["type"], "origin");
    assert_eq!(verifier["id"], ORIGIN);
    assert_eq!(verifier["name"], "Acme Shop");
    assert_eq!(verifier["domain"], "verifier.example");
    assert_eq!(verifier["icon"]["uri"], "https://acme.example/logo.png");
    assert_eq!(verifier["icon"]["media"], "image/png");
    assert!(verifier.get("items").is_none());

    // Root `ui_labels` holds strictly the wallet's own defaults in deterministic sorted order.
    let root_labels = wire["ui_labels"].as_object().expect("ui_labels map");
    let root_keys: Vec<&str> = root_labels.keys().map(String::as_str).collect();
    assert_eq!(
        root_keys,
        [
            "affirmative_action_label",
            "denial_action_label",
            "transaction_title"
        ]
    );
    assert_eq!(root_labels["denial_action_label"], "Cancel");

    // Slots: 2 slots — slot 0 required with transaction, slot 1 optional without transaction.
    let slots = wire["slots"].as_array().expect("slots array");
    assert_eq!(slots.len(), 2);

    let s0 = &slots[0];
    assert_eq!(s0["required"], true);
    assert_eq!(s0["multiple"], false);
    assert_eq!(s0["selected"], json!([0]));
    assert_eq!(s0["transaction"]["type"], "t2");
    assert!(s0["transaction"]["ui_labels"]["transaction_title"].is_string());
    assert!(s0["transaction"]["ui_labels"]["security_hint"].is_string());
    assert!(
        s0["transaction"]["ui_labels"]
            .get("denial_action_label")
            .is_none(),
        "transaction ui_labels must not synthesize wallet default cancel"
    );
    let tx_items = s0["transaction"]["items"].as_array().expect("tx items");
    assert!(!tx_items.is_empty());
    // Ensure option has exact TypeScript fields and NO `transaction` field on option.
    let opt0 = &s0["options"][0];
    assert!(opt0.get("transaction").is_none());
    assert_eq!(opt0["credential_id"], "card_1");
    assert_eq!(opt0["format"], "test");
    assert_eq!(opt0["type"], "test");
    assert!(opt0["id"].is_string());
    assert!(opt0["card"]["title"].is_string());
    assert_eq!(opt0["card"]["icon"]["uri"], "wallet:card");
    assert_eq!(opt0["card"]["icon"]["media"], "image/png");

    let s1 = &slots[1];
    assert_eq!(s1["required"], false);
    assert_eq!(s1["multiple"], false);
    assert_eq!(s1["selected"], json!([0]));
    assert!(s1.get("transaction").is_none());
    assert_eq!(s1["options"][0]["credential_id"], "pid_1");

    // Selection round-trip: skip optional slot 1, pass WalletConsentSelection to Prepared::prepare.
    let selection = ui.select(&[vec![0], vec![]]).expect("select");
    let sel_json: Value =
        serde_json::from_str(&selection.to_json().expect("sel json")).expect("json");
    assert_eq!(sel_json, json!([opt0["id"]]));
    let sel_by_ids = ui.select_ids(&selection.ids()).expect("select_ids");
    assert_eq!(sel_by_ids, selection);

    let response = Prepared::prepare(
        &authenticated,
        &selection.ids(),
        &wallet,
        &reg,
        &env,
        context,
        &host,
    )
    .and_then(|prepared| prepared.respond(|resource| Published::default().answer(resource), &host))
    .expect("phase 2 response");
    let Delivery::DcApi(data) = response.delivery() else {
        panic!("DC API delivery");
    };
    let vp: Value = serde_json::from_str(data.as_str()).expect("json");
    assert!(vp["vp_token"]["sca"].is_array());
    assert!(vp["vp_token"].get("pid").is_none());
}

#[test]
fn rich_text_utf16_spans_security_hint_and_exact_raw_numbers() {
    // Emoji `🔒` is 2 UTF-16 code units (surrogate pair) so JS `.slice(start, end)` aligns
    // directly with our emitted offsets. Nested `{#strong}a {#emphasis}b{/emphasis}{/strong}`
    // coalesces the contiguous bold range across the inner italic span.
    let context = Context::builder()
        .bidi(Bidi::None)
        .build()
        .module(
            "@locale en\n---\n[t]\n\
             plain = Plain label\n\
             emoji_bold = 🔒 {#strong}Pay now{/strong}!\n\
             nested = {#strong}hello {#emphasis}world{/emphasis}{/strong} {#underline}ok{/underline}\n\
             styled_hint = {#strong}Check recipient{/strong}\n",
        )
        .expect("module");
    let resolve = |id| context.resolve(&TestMsg(id)).expect("resolve");

    let mut ui_labels = UiLabels::new();
    ui_labels.insert(UiLabels::TRANSACTION_TITLE, resolve("t.plain"));
    ui_labels.insert(UiLabels::AFFIRMATIVE_ACTION_LABEL, resolve("t.emoji_bold"));
    ui_labels.insert(UiLabels::SECURITY_HINT, resolve("t.styled_hint"));
    ui_labels.insert("z_custom", resolve("t.nested"));

    let tx = TransactionBlock {
        r#type: "urn:example:custom:1".to_owned(),
        ui_labels: Some(ui_labels.clone()),
        items: vec![
            DisplayItem::leaf(
                vec![PathStep::key("exact_decimal")],
                resolve("t.plain"),
                DisplayValue::Text(resolve("t.plain")),
            )
            .with_type("number")
            .with_raw(RawValue::Number("12345678901234567890.00050".to_owned())),
            DisplayItem::group(
                vec![PathStep::key("documents"), PathStep::index(0)],
                resolve("t.nested"),
                vec![
                    DisplayItem::label_only(
                        vec![
                            PathStep::key("documents"),
                            PathStep::index(0),
                            PathStep::key("note"),
                        ],
                        resolve("t.emoji_bold"),
                    )
                    .with_type("label_only"),
                ],
            ),
        ],
    };

    let req_params = parameters(r#"{"credentials":[{"id":"q","format":"test"}]}"#, "");
    let req_received = unsigned(&req_params).expect("received");
    let req_parsed = request_of(&req_received).expect("request");
    let consent = WalletConsent {
        verifier: VerifierBlock {
            r#type: "origin".to_owned(),
            id: "https://shop.example".to_owned(),
            name: None,
            domain: Some("shop.example".to_owned()),
            icon: Some(ImageResource {
                uri: "https://shop.example/icon.png".to_owned(),
                media: Some("image/png".to_owned()),
                width: Some(48),
                height: Some(48),
                alt_text: Some("Shop".to_owned()),
            }),
            items: Vec::new(),
        },
        ui_labels,
        slots: vec![Slot {
            required: true,
            multiple: false,
            selected: vec![0],
            transaction: Some(tx),
            options: vec![siros_consent_ui::CredentialOption {
                id: siros_openid4vp::matching::Record::new(
                    &siros_openid4vp::ids::QueryId::parse("q").expect("q"),
                    &siros_openid4vp::ids::CredentialId::parse("c").expect("c"),
                    siros_openid4vp::plugins::Options::new(vec![
                        siros_openid4vp::plugins::OptionItems::new(Vec::new()),
                    ])
                    .indexed()
                    .next()
                    .expect("opt")
                    .0,
                    &[],
                    None,
                    req_parsed.digest(),
                    siros_openid4vp::matching::ShownDigest::of(
                        &siros_openid4vp::ids::FormatId::parse("test").expect("fmt"),
                        &siros_openid4vp::consent::DrawnCard {
                            credential_type: "test".to_owned(),
                            card: CardVisual {
                                title: resolve("t.plain"),
                                subtitle: None,
                                description: None,
                                icon: CardImage::new(Icon::DEFAULT),
                                background_color: Some("#003399".to_owned()),
                                text_color: Some("#FFFFFF".to_owned()),
                                background_image: None,
                            },
                            items: Vec::new(),
                        },
                        None,
                    ),
                )
                .id()
                .clone(),
                credential_id: siros_openid4vp::ids::CredentialId::parse("c").expect("c"),
                format: siros_openid4vp::ids::FormatId::parse("test").expect("fmt"),
                r#type: "test".to_owned(),
                card: CardVisual {
                    title: resolve("t.plain"),
                    subtitle: None,
                    description: None,
                    icon: CardImage::new(Icon::DEFAULT).with_alt_text(Some("Card".to_owned())),
                    background_color: Some("#003399".to_owned()),
                    text_color: Some("#FFFFFF".to_owned()),
                    background_image: None,
                },
                items: Vec::new(),
            }],
        }],
    };

    let raw_json = consent.to_json().expect("serialize");
    // Exact RFC 8259 numeric literal preserved verbatim (not rounded through f64!).
    assert!(
        raw_json.contains(r#""raw":12345678901234567890.00050"#),
        "{raw_json}"
    );
    let wire: Value = serde_json::from_str(&raw_json).expect("parse");

    // Plain text serializes as a plain JSON string.
    assert_eq!(wire["ui_labels"]["transaction_title"], "Plain label");
    // `security_hint` ALWAYS serializes as a plain string even when the underlying Text had spans!
    assert_eq!(wire["ui_labels"]["security_hint"], "Check recipient");
    assert_eq!(
        wire["slots"][0]["transaction"]["ui_labels"]["security_hint"],
        "Check recipient"
    );
    // Card visual fields & alt_text.
    assert_eq!(
        wire["slots"][0]["options"][0]["card"]["background_color"],
        "#003399"
    );
    assert_eq!(
        wire["slots"][0]["options"][0]["card"]["text_color"],
        "#FFFFFF"
    );
    assert_eq!(
        wire["slots"][0]["options"][0]["card"]["icon"]["alt_text"],
        "Card"
    );
    // Nested group path `["documents", 0]` encodes string + integer untagged.
    assert_eq!(
        wire["slots"][0]["transaction"]["items"][1]["id"],
        json!(["documents", 0])
    );
    assert_eq!(
        wire["slots"][0]["transaction"]["items"][1]["items"][0]["value_type"],
        "label_only"
    );

    #[cfg(feature = "styled")]
    {
        // "🔒 " is 3 UTF-16 code units (2 for 🔒 + 1 for space); "Pay now" is 7 code units → [3, 10).
        assert_eq!(
            wire["ui_labels"]["affirmative_action_label"],
            json!({
                "text": "🔒 Pay now!",
                "spans": [{ "start": 3, "end": 10, "style": "bold" }]
            })
        );
        // Nested "{#strong}hello {#emphasis}world{/emphasis}{/strong} {#underline}ok{/underline}"
        // → bold [0, 11), italic [6, 11), underline [12, 14).
        assert_eq!(
            wire["ui_labels"]["z_custom"],
            json!({
                "text": "hello world ok",
                "spans": [
                    { "start": 0, "end": 11, "style": "bold" },
                    { "start": 6, "end": 11, "style": "italic" },
                    { "start": 12, "end": 14, "style": "underline" }
                ]
            })
        );
    }

    #[cfg(not(feature = "styled"))]
    {
        assert_eq!(wire["ui_labels"]["affirmative_action_label"], "🔒 Pay now!");
        assert_eq!(wire["ui_labels"]["z_custom"], "hello world ok");
    }
}

#[test]
fn dc_api_credman_selection_hands_off_cleanly_to_wallet_consent_ui() {
    let reg = registry();
    let dcql = r#"{
        "credentials": [
            {"id": "pid", "format": "test"},
            {"id": "other_pid", "format": "test"},
            {"id": "r1", "format": "test"},
            {"id": "r2", "format": "test"},
            {"id": "opt", "format": "test"}
        ],
        "credential_sets": [
            {"options": [["pid"], ["other_pid"], ["r1", "r2"]]},
            {"options": [["opt"]], "required": false}
        ]
    }"#;
    let params = parameters(dcql, "");
    let received = unsigned(&params).expect("received");
    let request = request_of(&received).expect("request");
    let held: Vec<Held> = ["pid", "other_pid", "r1", "r2", "opt"]
        .into_iter()
        .map(|id| holding(id, &[id], &[]))
        .collect();
    let wallet =
        Wallet::new(held.iter().map(|h| h.credential().expect("cred")).collect()).expect("wallet");
    let env = Env::new(
        vec![LocaleTag::parse("en").expect("tag")],
        Vec::new(),
        Choice::First,
    )
    .expect("env");
    let context = Language::English.shared().expect("context");
    let host = TestHost::default();
    let authenticated = authenticate(request.envelope(), &reg, context, &host).expect("auth");
    let accepted = Accepted::new(&request, &reg).expect("accepted");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");

    // 1. Common consent structure produced ONCE by siros-openid4vp:
    let plans = ConsentPlans::of(&matched, &views, &consent, context).expect("plans");

    // 2. DC-API (siros-credman) projects the exact same ConsentPlans:
    let cm = credman_display(&plans, Choice::First, &[]);
    // User picks set 1 (`r1`, `r2`, and skips `opt` via `"none"`):
    let set1 = cm.set(1).expect("set 1");
    let picked = [
        set1.slots()[0][0].id().as_str(),
        set1.slots()[1][0].id().as_str(),
        "none",
    ];
    let cm_selection = set1.select(&picked).expect("credman select");
    let handoff_ids = cm_selection.ids();
    assert_eq!(handoff_ids.len(), 2);

    // 3. Wallet UI (siros-consent-ui) consumes the exact same ConsentPlans with picker handoff:
    let ui = WalletConsent::from_handoff(&authenticated, &plans, &handoff_ids, &env, context)
        .expect("wallet consent from handoff");
    assert_eq!(ui.slots.len(), 3);
    assert_eq!(ui.slots[0].selected, [0]);
    assert_eq!(ui.slots[1].selected, [0]);
    assert_eq!(ui.slots[2].selected, Vec::<usize>::new());
    assert_eq!(ui.selected_ids(), handoff_ids);

    // Confirming with an empty required slot fails with PlanSelectionError::RequiredSlotEmpty.
    assert_eq!(
        ui.select(&[vec![], vec![0], vec![]]),
        Err(PlanSelectionError::RequiredSlotEmpty { slot: 0 })
    );

    // WalletConsents exposes both disjoint plans cleanly.
    let all = WalletConsents::of(&authenticated, &plans, &env, context).expect("all consents");
    assert_eq!(all.plans.len(), 2);
    assert!(all.to_json().expect("json").contains("\"plans\""));
}
