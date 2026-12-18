//! The wallet's consent screen over PaSO Core A.1's payment and an SD-JWT card: the handoff of
//! Credential Manager's record ids from the matcher's plain context to the wallet's styled one,
//! the images on the wire, the Verifier's authenticated domain, and the trust framework's facts.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use siros_consent_ui::{VerifierBlock, VerifierError, VerifierRule, WalletConsent, WireError};
use siros_credman::{Emitted, Shown, display as credman_display, emit};
use siros_openid4vp::authenticate::{Authenticated, MetadataSource};
use siros_openid4vp::envelope::Envelope;
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::ids::LocaleTag;
use siros_openid4vp::json::Node;
use siros_openid4vp::matching::{Accepted, Consent, ConsentPlans, Match, Views};
use siros_openid4vp::media::MediaType;
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::request::Request;
use siros_openid4vp::resolve::{Delivery, Prepared};
use siros_openid4vp::rows::{Choice, Env, HttpsUrl};
use siros_openid4vp::text::TextError;
use siros_openid4vp::wallet::Wallet;
use siros_paso::{Fetch, PasoProfile};
use siros_testkit::fixtures::{self, Held, ORIGIN, parameters};
use siros_testkit::render::Language;
use siros_testkit::verifier::{self, ISSUER};
use siros_testkit::x509::x509_hash;
use siros_testkit::{Published, TestTrust};

use crate::common::{HaipHost, png, registry, registry_with, sri};
use crate::flows::{
    DNS, RESPONSE_URI, SAN, authentic, by_uri, leaf, link, pid, signed_object, uri_payload,
};
use crate::matcher::{opened, registration};
use crate::{NOW, PAY, annex, english, member, payment_metadata};

/// The card's logo, which the wallet resolved at issuance.
const CARD_LOGO: &str = "https://bank.example/card.png";

/// The bank's SCA card: an SD-JWT VC that carries Payment A.1's metadata, drawn in its colours
/// and with its logo.
fn card() -> Held {
    let document = verifier::paso_document(
        "https://bank.example/sca/card",
        "dc+sd-jwt",
        &payment_metadata(),
        None,
        ISSUER,
    )
    .expect("the PaSO document");
    let mut card = Held::new(
        "card",
        "dc+sd-jwt",
        r##"{"type": "https://bank.example/sca/card",
            "metadata": {"display": [{"locale": "en", "name": "Bank SCA Card",
                "rendering": {"simple": {"background_color": "#0A2540", "text_color": "#FFFFFF",
                    "logo": {"uri": "https://bank.example/card.png", "alt_text": "Bank"}}}}]},
            "values": {"pan_last_four": "1234", "scheme": "visa"},
            "alg": "ES256", "curve": "P-256", "key_alg": "ES256", "key_curve": "P-256"}"##,
    )
    .with_issued()
    .expect("the issued SD-JWT");
    card.documents
        .push(("paso".to_owned(), document.into_bytes()));
    card
}

/// Core A.1's DC API request with `entry` as its transaction data and `extra` members, signed by
/// the test Verifier.
fn request_text(entry: &str, extra: &str) -> String {
    let core = annex("paso-core.md", "A.1");
    let entry = verifier::encode(entry).expect("the encoded entry");
    parameters(
        &member(&core[0], "dcql_query"),
        &format!(r#""transaction_data":["{entry}"],"expected_origins":["{ORIGIN}"]{extra}"#),
    )
}

/// The default screen's JSON for `request` over `held` under `env`, worded by the test app's
/// English: the Verifier's block first, as the wallet app builds it, then the plans. `fetched`
/// gives the host's image bytes.
fn wire<'b>(
    authenticated: &Authenticated<'_>,
    request: &Request<'_>,
    held: &Held,
    registry: &Registry<HaipHost>,
    env: &Env,
    fetched: &dyn Fn(&HttpsUrl) -> Option<&'b [u8]>,
) -> Result<Result<String, WireError>, VerifierError> {
    let context = Language::English.shared().expect("the test app");
    let verifier = VerifierBlock::of(authenticated, env, context)?;
    let wallet = Wallet::new(vec![held.credential().expect("the credential")]).expect("the wallet");
    let accepted = Accepted::new(request, registry).expect("accepted");
    let matched = Match::run(&accepted, &wallet, env, context).expect("the match");
    let consent = Consent::of(&matched).expect("the consent");
    let views = Views::of(&matched, env, context).expect("the views");
    let plans = ConsentPlans::of(&matched, &views, &consent, env).expect("the plans");
    let screen = WalletConsent::of(verifier, &plans, context).expect("the screen");
    Ok(screen.to_json(fetched))
}

/// The default screen's JSON for the signed request of `text` over the bank card, authenticated
/// under `trust`.
fn screen(text: &str, trust: &TestTrust) -> Result<String, VerifierError> {
    siros_testkit::signed_request!(let request = text);
    let registry = registry().expect("the registry");
    let authenticated = authentic(request.envelope(), &registry, trust, &HaipHost::default());
    wire(
        &authenticated,
        &request,
        &card(),
        &registry,
        &english(),
        &|_| None,
    )
    .map(|json| json.expect("its JSON"))
}

/// The item of the wire's `items` whose id is `id`, at any depth.
fn item<'w>(items: &'w Value, id: &Value) -> Option<&'w Value> {
    items.as_array()?.iter().find_map(|entry| {
        if entry["id"] == *id {
            Some(entry)
        } else {
            item(&entry["items"], id)
        }
    })
}

#[test]
fn plain_matcher_to_styled_wallet_ui_handoff_preserves_record_ids_and_answers_phase_2() {
    // PaSO Core A.1 payment over an SD-JWT card:
    // 1. The matcher runs with the wallet's compiled registration context (plain text), shows the
    //    plans to Credential Manager, emits a `PaymentShown` entry and hands its record id on.
    // 2. The wallet runs with its styled context, opens `WalletConsent::from_handoff` and
    //    completes phase 2 without a `Finding::Rendered`.
    let core = annex("paso-core.md", "A.1");
    let text = request_text(&core[1], "");
    siros_testkit::signed_request!(let request = &text);

    let env = english();
    let reg = registry().expect("real registry");
    let card = card();
    let wallet = Wallet::new(vec![card.credential().expect("cred")]).expect("wallet");

    // Step 1: Plain matcher registration context → common ConsentPlans → CredMan display + emit.
    let blob = registration(Language::English, &env, &wallet);
    let matcher_reg = opened(&blob);
    let matcher_ctx = matcher_reg.context();
    let accepted = Accepted::new(&request, &reg).expect("accepted");
    let matcher_matched = Match::run(&accepted, &wallet, &env, matcher_ctx).expect("matcher match");
    let matcher_consent = Consent::of(&matcher_matched).expect("matcher consent");
    let matcher_views = Views::of(&matcher_matched, &env, matcher_ctx).expect("matcher views");
    let matcher_plans = ConsentPlans::of(&matcher_matched, &matcher_views, &matcher_consent, &env)
        .expect("matcher plans");
    let cm = credman_display(&matcher_plans, Choice::First, &[]).expect("credman display");
    let emitted = emit(&cm, matcher_ctx).expect("credman emit");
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

    // Step 2: the wallet's styled context → common ConsentPlans → WalletConsent::from_handoff.
    let host = HaipHost::default();
    let styled_ctx = Language::English.shared().expect("styled wallet context");
    let styled_matched = Match::run(&accepted, &wallet, &env, styled_ctx).expect("styled match");
    let styled_consent = Consent::of(&styled_matched).expect("styled consent");
    let styled_views = Views::of(&styled_matched, &env, styled_ctx).expect("styled views");
    let styled_plans = ConsentPlans::of(&styled_matched, &styled_views, &styled_consent, &env)
        .expect("styled plans");
    let styled_auth =
        siros_testkit::fixtures::authenticate(request.envelope(), &reg, styled_ctx, &host)
            .expect("styled auth");

    let verifier = VerifierBlock::of(&styled_auth, &env, styled_ctx).expect("the Verifier");
    let ui = WalletConsent::from_handoff(verifier, &styled_plans, &handoff_ids, styled_ctx)
        .expect("bit-exact handoff from plain matcher to styled wallet UI");
    let wire: Value =
        serde_json::from_str(&ui.to_json(&|_| None).expect("json")).expect("parse json");

    // The wire carries the PaSO payment and the SD-JWT card's rendering metadata.
    assert_eq!(wire["verifier"]["type"], "test");
    assert_eq!(wire["slots"][0]["required"], true);
    assert_eq!(wire["slots"][0]["selected"], json!([0]));
    assert_eq!(wire["slots"][0]["transaction"]["type"], PAY);
    let amount = &wire["slots"][0]["transaction"]["payment"]["amount"];
    assert_eq!(amount["value_type"], "iso_currency_amount");
    // Core A.1's `amount` as its payload writes it.
    assert_eq!(amount["raw"], "49.99 EUR");
    let option = &wire["slots"][0]["options"][0];
    // The metadata's opaque colours go as `#RRGGBB` (CSS Color Module Level 4 §5.2).
    assert_eq!(option["card"]["background_color"], "#0A2540");
    assert_eq!(option["card"]["text_color"], "#FFFFFF");
    assert_eq!(option["format"], "dc+sd-jwt");
    assert_eq!(option["type"], "https://bank.example/sca/card");

    // Step 3: the plan confirms the preselection, and phase 2 answers it.
    let ids: Vec<&str> = ui
        .plan()
        .select_ids(&ui.plan().selected_ids())
        .expect("select")
        .into_iter()
        .map(|id| id.as_str())
        .collect();
    let built = Prepared::prepare(&styled_auth, &ids, &wallet, &reg, &env, styled_ctx, &host)
        .and_then(|prepared| {
            prepared
                .respond(|resource| Published::default().answer(resource), &host)
                .and_then(|signing| signing.sign(|ask| siros_testkit::TestHaip.sign(ask), &host))
        })
        .expect("phase 2 response");
    assert!(matches!(built.delivery(), Delivery::DcApi(_)));
}

/// Every image on the wire is bytes the core verified, a placeholder, or the wallet's own copy
/// (PaSO View §3, §5.3): the request's and the card's image URLs never reach it. A Data URL holds
/// the image's bytes. PNGs of 57, 58 and 59 bytes give each base64 padding (RFC 4648 §4).
#[test]
fn every_wire_image_is_verified_bytes_a_placeholder_or_the_wallets_copy() {
    const FETCHED: &str = "https://pay.example/fetched.png";
    const PENDING: &str = "https://pay.example/pending.png";
    const LOGO: &str = "https://shop.example/logo.png";
    let core = annex("paso-core.md", "A.1");
    let fetched = png(12, 7, &[7, 7, 7]);
    let png_media = MediaType::parse("image/png").expect("a media type");
    let registry = registry_with(PasoProfile::default().with_resource(
        HttpsUrl::parse(FETCHED).expect("an https URL"),
        Fetch::Fetched {
            content: fetched.clone(),
            media: png_media,
        },
    ))
    .expect("the registry");
    let env = Env::new(
        vec![LocaleTag::parse("en").expect("en")],
        [fixtures::icon(CARD_LOGO, 64), fixtures::icon(LOGO, 64)]
            .into_iter()
            .flatten()
            .collect(),
        Choice::First,
    )
    .expect("the env");
    let host = HaipHost::default();
    // The payee's logo, its `#integrity` sibling, and the bytes it shows once embedded.
    let embedded = |idat: &[u8]| {
        let bytes = png(12, 7, idat);
        let url = format!("data:image/png;base64,{}", STANDARD.encode(&bytes));
        (url, None, Some(bytes))
    };
    let logos = [
        embedded(&[]),
        embedded(&[0]),
        embedded(&[0, 0]),
        (
            FETCHED.to_owned(),
            Some(sri(&fetched)),
            Some(fetched.clone()),
        ),
        (PENDING.to_owned(), Some(sri(&fetched)), None),
    ];
    for (logo, integrity, bytes) in logos {
        let mut entry: Value = serde_json::from_str(&core[1]).expect("Core A.1's entry");
        entry["payload"]["payee"]["logo"] = json!(logo);
        if let Some(integrity) = integrity {
            entry["payload"]["payee"]["logo#integrity"] = json!(integrity);
        }
        let text = request_text(
            &entry.to_string(),
            &format!(r#","client_metadata":{{"logo_uri":"{LOGO}"}}"#),
        );
        siros_testkit::signed_request!(let request = &text);
        let authenticated = authentic(request.envelope(), &registry, &TestTrust::default(), &host);
        // The screen's JSON when the host holds `bytes` at FETCHED.
        let written = |bytes: Option<&[u8]>| {
            let host = |url: &HttpsUrl| bytes.filter(|_| url.ascii() == FETCHED);
            wire(&authenticated, &request, &card(), &registry, &env, &host).expect("the Verifier")
        };
        let json = written(Some(&fetched)).expect("the JSON");
        for url in [FETCHED, PENDING, LOGO, CARD_LOGO] {
            assert!(!json.contains(url), "{url} on the wire: {json}");
        }
        let shown: Value = serde_json::from_str(&json).expect("JSON");
        let value = &item(
            &shown["slots"][0]["transaction"]["items"],
            &json!(["payee", "logo"]),
        )
        .expect("the logo's item")["value"];
        match bytes {
            Some(bytes) => {
                assert_eq!(value["kind"], "embedded", "{logo}");
                let data = value["data"].as_str().expect("a Data URL");
                let encoded = data
                    .strip_prefix("data:image/png;base64,")
                    .expect("a Data URL of a PNG");
                assert_eq!(STANDARD.decode(encoded).expect("base64"), bytes);
                assert_eq!((&value["width"], &value["height"]), (&json!(12), &json!(7)));
            }
            None => assert_eq!(value, &json!({"kind": "pending"})),
        }
        assert_eq!(
            shown["slots"][0]["options"][0]["card"]["icon"],
            json!({"kind": "wallet", "media": "image/png", "alt_text": "Bank"})
        );
        assert_eq!(
            shown["verifier"]["icon"],
            json!({"kind": "wallet", "media": "image/png"})
        );
        if logo == FETCHED {
            // The host's bytes are the bytes the matcher verified, or the screen has no JSON.
            let other = [fetched.as_slice(), b"\0"].concat();
            assert!(matches!(
                written(Some(&other)),
                Err(WireError::Integrity { url }) if url == FETCHED
            ));
            assert!(matches!(
                written(None),
                Err(WireError::Unfetched { url }) if url == FETCHED
            ));
        }
    }
}

/// The screen's domain is a host that the client identifier or the trust framework authenticates
/// (OpenID4VP 1.0 §5.9.3, rule A12). An `x509_hash` Verifier whose decision lists no endpoint names
/// its `response_uri` itself, so its screen shows none.
#[test]
fn a_request_by_uri_shows_the_domain_its_client_identifier_authenticates() {
    let registry = registry().expect("the registry");
    let host = HaipHost::at(Timestamp(NOW));
    let leaf = leaf();
    let listing = TestTrust {
        endpoints: Some(vec![RESPONSE_URI.to_owned()]),
        ..TestTrust::default()
    };
    for (client_id, trust, domain) in [
        (SAN.to_owned(), TestTrust::default(), json!(DNS)),
        (x509_hash(&leaf), TestTrust::default(), Value::Null),
        (x509_hash(&leaf), listing, json!(DNS)),
    ] {
        let uri = link(&client_id, "");
        let mut body = String::new();
        let received = by_uri(
            &uri,
            &registry,
            &host,
            |_| signed_object(&uri_payload(&client_id, "direct_post.jwt", "")),
            &mut body,
        );
        let envelope = Envelope::parse(&received, &registry).expect("the envelope");
        let authenticated = authentic(&envelope, &registry, &trust, &host);
        let request = Request::parse(&envelope).expect("the request");
        let shown: Value = serde_json::from_str(
            &wire(
                &authenticated,
                &request,
                &pid(),
                &registry,
                &english(),
                &|_| None,
            )
            .expect("the Verifier")
            .expect("the JSON"),
        )
        .expect("JSON");
        assert_eq!(shown["verifier"]["domain"], domain, "{client_id}");
    }
}

/// The trust framework's facts under the test prefix, as JSON.
fn facts(json: &str) -> TestTrust {
    let facts = Node::parse(json).expect("JSON").into_owned();
    TestTrust {
        facts: facts.as_object().cloned(),
        ..TestTrust::default()
    }
}

/// A fact shows its number as written (RFC 8259 §6) and an array element at its position. A fact
/// or a `client_metadata` member that the wallet cannot show breaks a rule of the Verifier's block,
/// and its error names it.
#[test]
fn facts_show_as_items_and_a_text_the_wallet_refuses_builds_no_screen() {
    let core = annex("paso-core.md", "A.1");
    let plain = request_text(&core[1], "");
    let written = screen(
        &plain,
        &facts(r#"{"fee": 12345678901234567890.00050, "documents": [{"note": "signed"}]}"#),
    )
    .expect("the screen");
    assert!(
        written.contains(r#""raw":12345678901234567890.00050"#),
        "{written}"
    );
    let shown: Value = serde_json::from_str(&written).expect("JSON");
    let items = &shown["verifier"]["items"];
    assert!(
        item(items, &json!(["documents", 0, "note"])).is_some(),
        "{items}"
    );

    let named = |client_name: &str| {
        request_text(
            &core[1],
            &format!(r#","client_metadata":{{"client_name":{client_name}}}"#),
        )
    };
    let refused = [
        (
            screen(&plain, &facts("{\"Bank\\u202e\": \"x\"}")),
            VerifierRule::FactName {
                fact: r#"["Bank\u{202e}"]"#.to_owned(),
                cause: TextError::Unsafe,
            },
        ),
        (
            screen(&plain, &facts("{\"bank\": \"x\\u202e\"}")),
            VerifierRule::FactText {
                fact: r#"["bank"]"#.to_owned(),
                cause: TextError::Unsafe,
            },
        ),
        (
            screen(&named("\"Shop\\u202e\""), &TestTrust::default()),
            VerifierRule::ClientName {
                metadata: MetadataSource::Request,
                cause: TextError::Unsafe,
            },
        ),
        (
            screen(&named("7"), &TestTrust::default()),
            VerifierRule::NotString {
                metadata: MetadataSource::Request,
                member: "client_name",
            },
        ),
    ];
    for (built, rule) in refused {
        assert_eq!(built.map(drop), Err(VerifierError::Rule(rule)));
    }
    // An exponent is no decimal of the context's schemas.
    assert!(matches!(
        screen(&plain, &facts(r#"{"fee": 1e5}"#)),
        Err(VerifierError::Rule(VerifierRule::FactNumber { fact, .. })) if fact == r#"["fee"]"#
    ));
}
