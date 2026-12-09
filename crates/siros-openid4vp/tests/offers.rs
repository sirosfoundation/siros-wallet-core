//! Candidate option factoring (`answer_slots`, `option_of`, `option_items`), `RecordId` wire
//! round-trip, `ShownDigest` injectivity and style-independence, and transaction binding through
//! `ConsentPlans` into Phase 2.

mod common;

use siros_openid4vp::claims::Foreign;
use siros_openid4vp::consent::{CardVisual, ConsentPlans, DrawnCard, TransactionBlock, UiLabels};
use siros_openid4vp::ids::{CredentialId, FormatId};
use siros_openid4vp::matching::{
    Accepted, Consent, Match, Record, ReturnedRecord, ShownDigest, Views, answer_slots,
    option_items, option_of,
};
use siros_openid4vp::plugins::{Attested, AttestedName, AttestedText, OptionItems, Options};
use siros_openid4vp::request::{Item, ItemSet, Request};
use siros_openid4vp::resolve::{Delivery, Prepared};
use siros_openid4vp::rows::{CardImage, DisplayItem, DisplayValue, Icon, WalletText};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::{Binds, Published, TestHost};

use common::{Held, env, parameters, request_of, test_registry, unsigned};

fn items(numbers: &[usize]) -> ItemSet {
    ItemSet::of(numbers.iter().map(|n| Item::new(*n).expect("item")))
}

/// A candidate's choices as the wallet lists them: each choice's items, then each option's.
fn listed(
    slots: Result<Vec<(ItemSet, Vec<ItemSet>)>, Foreign>,
) -> Vec<(Vec<usize>, Vec<Vec<usize>>)> {
    let numbers = |set: ItemSet| set.iter().map(Item::get).collect();
    slots
        .expect("the candidate's options are the query's")
        .into_iter()
        .map(|(block, options)| (numbers(block), options.into_iter().map(numbers).collect()))
        .collect()
}

#[test]
fn a_candidates_options_factor_like_the_credential_sets() {
    let env = env("en");
    let registry = test_registry(Binds::First, &["t1"]).expect("registry");
    let run = |options: &str, held: &[Held], check: &dyn Fn(&Request<'_>, &Match<'_>)| {
        let text = parameters(
            &format!(
                r#"{{"credentials": [{{"id": "q", "format": "test", "options": {options}}}]}}"#
            ),
            "",
        );
        let received = unsigned(&text).expect("received");
        let request = request_of(&received).expect("request");
        let wallet = Wallet::new(
            held.iter()
                .map(|held| held.credential().expect("credential"))
                .collect(),
        )
        .expect("wallet");
        let accepted = Accepted::new(&request, &registry).expect("accepted");
        let context = siros_testkit::render::Language::English
            .shared()
            .expect("the test app");
        let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
        check(&request, &matched);
    };
    let mut stale = Held::answering("stale", &["q"], &[]);
    stale.view = r#"{"answers": ["q"], "answerable": {"q": [1]}, "alg": "A"}"#.to_owned();
    // zkp_req §2.1 [[0, 1], [0]]: item 0 always, item 1 optional; choosing 1 answers option 0.
    run(
        "[[0, 1], [0]]",
        &[Held::answering("both", &["q"], &[]), stale],
        &|request, matched| {
            let q = request.indexed_queries().next().expect("q").0;
            let options = matched.accepted().options(q);
            let both = &matched.candidates(q)[0];
            assert_eq!(
                listed(answer_slots(options, both)),
                [(vec![0], vec![vec![0]]), (vec![1], vec![vec![1], vec![]])]
            );
            let mut indices = options.indexed().map(|(option, _)| option);
            let (first, second) = (
                indices.next().expect("two options"),
                indices.next().expect("two options"),
            );
            assert_eq!(
                (
                    option_of(options, both, items(&[0, 1])),
                    option_of(options, both, items(&[0]))
                ),
                (Ok(Some(first)), Ok(Some(second)))
            );
            assert_eq!(
                option_items(options, &both.options, first),
                Ok((
                    vec![Item::new(0).expect("item")],
                    vec![Item::new(1).expect("item")]
                )),
                "item 0 is general, item 1 chosen"
            );
        },
    );
    // The choices follow the order the Verifier lists the items in.
    run(
        "[[1, 0], [1]]",
        &[Held::answering("both", &["q"], &[])],
        &|request, matched| {
            let q = request.indexed_queries().next().expect("q").0;
            let both = &matched.candidates(q)[0];
            assert_eq!(
                listed(answer_slots(matched.accepted().options(q), both)),
                [(vec![1], vec![vec![1]]), (vec![0], vec![vec![0], vec![]])]
            );
        },
    );
    // A system missing one combination couples the choices; a complete
    // one leaves two independent choices.
    let mut partial = Held::answering("partial", &["q"], &[]);
    partial.view = r#"{"answers": ["q"], "answerable": {"q": [0, 1, 2]}, "alg": "A"}"#.to_owned();
    run(
        "[[0, 2], [0, 3], [1, 2], [1, 3]]",
        &[partial, Held::answering("all", &["q"], &[])],
        &|request, matched| {
            let q = request.indexed_queries().next().expect("q").0;
            let options = matched.accepted().options(q);
            let [partial, complete] = matched.candidates(q) else {
                panic!("two candidates")
            };
            assert_eq!(
                listed(answer_slots(options, partial)),
                [(vec![0, 1, 2, 3], vec![vec![0, 2], vec![0, 3], vec![1, 2]])]
            );
            assert_eq!(
                listed(answer_slots(options, complete)),
                [
                    (vec![0, 1], vec![vec![0], vec![1]]),
                    (vec![2, 3], vec![vec![2], vec![3]])
                ]
            );
        },
    );
}

#[test]
fn a_record_id_reads_back_as_the_json_of_its_fields() {
    let text = parameters(
        &common::test_queries(&["q"]),
        &format!(
            r#""transaction_data":["{0}","{0}","{0}"]"#,
            common::entry(r#"{"type": "t1", "credential_ids": ["q"]}"#)
        ),
    );
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("request");
    let entries: Vec<_> = request
        .indexed_entries()
        .map(|(index, _)| index)
        .skip(1)
        .collect();
    let credential = CredentialId::parse("c \"1\" \\ \u{1} é").expect("id");
    let attested = Attested::new(vec![
        (
            AttestedName::new("display_locale"),
            AttestedText::new("de\n"),
        ),
        (AttestedName::new("x"), AttestedText::new("é")),
    ])
    .expect("attested");
    let query = &request.queries()[0].id();
    let context = siros_testkit::render::Language::English
        .shared()
        .expect("the test app");
    let format = FormatId::parse("test").expect("format");
    let drawn = DrawnCard {
        credential_type: "test".to_owned(),
        card: CardVisual {
            icon: CardImage::new(Icon::DEFAULT),
            title: context
                .resolve(&WalletText::Credential)
                .expect("the test app words the title"),
            subtitle: None,
            description: None,
            background_color: None,
            text_color: None,
            background_image: None,
        },
        items: Vec::new(),
    };
    let shown = ShownDigest::of(&format, &drawn, None);
    let options = Options::new(vec![OptionItems::new(Vec::new()); 3]);
    let (third, _) = options.indexed().nth(2).expect("three options");
    let record = Record::new(
        query,
        &credential,
        third,
        &entries,
        Some(&attested),
        request.digest(),
        shown,
    );
    assert!(ReturnedRecord::parse(record.id().as_str()).is_ok());
    let read: serde_json::Value = serde_json::from_str(record.id().as_str()).expect("json");
    assert_eq!(
        read,
        serde_json::json!(["q", "c \"1\" \\ \u{1} é", 2, [1, 2], {"display_locale": "de\n", "x": "é"}, request.digest().as_str(), shown.hex()])
    );
    // An id is a record in that shape only: each of these breaks it in one field.
    for malformed in [
        r#"[1, "c", 0, [], {}, "d", "s"]"#,
        r#"["q", 1, 0, [], {}, "d", "s"]"#,
        r#"["q", "c", -1, [], {}, "d", "s"]"#,
        r#"["q", "c", 0, [1.5], {}, "d", "s"]"#,
        r#"["q", "c", 0, [], {"a": 1}, "d", "s"]"#,
        r#"["q", "c", 0, [], {}, 1, "s"]"#,
        r#"["q", "c", 0, [], {}, "d", {}]"#,
        r#"["q", "c", 0, [], {}, "d"]"#,
    ] {
        assert!(ReturnedRecord::parse(malformed).is_err(), "{malformed}");
    }
    assert!(ReturnedRecord::parse(r#"["q", "c", 0, [], {}, "d", "s"]"#).is_ok());
}

/// A text of the test's own wording, by id.
struct Own(&'static str);

impl siros_i18n::Message for Own {
    fn id(&self) -> &str {
        self.0
    }
    fn arg(&self, _key: &str) -> Option<&dyn siros_i18n::Arg> {
        None
    }
}

#[test]
fn a_shown_digest_tells_apart_texts_that_share_their_characters_and_leaves_out_styles() {
    use siros_openid4vp::claims::Concrete;
    use siros_openid4vp::consent::{HeaderItem, PaymentHeader};
    let context = siros_i18n::Context::builder()
        .bidi(siros_i18n::Bidi::None)
        .build()
        .module(
            "@locale en\n---\n[t]\na = a\nb = b\nc = c\nab = ab\nbc = bc\nabc = abc\n\
             split = a{#strong}bc{/strong}\nlate = ab{#strong}c{/strong}\n\
             stressed = a{#emphasis}bc{/emphasis}\n",
        )
        .expect("the test's wording");
    let text = |id| context.resolve(&Own(id)).expect("worded");
    let format = FormatId::parse("test").expect("format");
    let drawn = |title, subtitle: Option<&'static str>, items: Vec<DisplayItem>| DrawnCard {
        credential_type: "test".to_owned(),
        card: CardVisual {
            icon: CardImage::new(Icon::DEFAULT),
            title: text(title),
            subtitle: subtitle.map(text),
            description: None,
            background_color: None,
            text_color: None,
            background_image: None,
        },
        items,
    };
    let tx_labels = UiLabels::of(text("t.a"), text("t.b"), text("t.c"));
    let key = |k: &str| vec![Concrete::Key(k.to_owned().into())];
    let leaf = |k: &str, l: &'static str, v: &'static str| {
        DisplayItem::leaf(key(k), text(l), DisplayValue::Text(text(v)))
    };
    let label_only = |k: &str, l: &'static str| DisplayItem::label_only(key(k), text(l));
    let transaction = TransactionBlock {
        r#type: "tx".to_owned(),
        ui_labels: tx_labels,
        items: Vec::new(),
        payment: None,
    };
    // A payment header shows its items apart from the others: the payee and the amount shown in
    // the header are another screen than the two shown as items. Another amount in the header is
    // another screen too (PSD2 RTS Art. 5(1)(a)).
    let header_item = |k: &str, l, v| HeaderItem::of(leaf(k, l, v)).expect("a leaf showing a text");
    let unheaded = TransactionBlock {
        items: vec![leaf("m", "t.a", "t.b"), leaf("p", "t.c", "t.a")],
        ..transaction.clone()
    };
    let headed = |amount| TransactionBlock {
        payment: Some(PaymentHeader {
            counterparty: header_item("m", "t.a", "t.b"),
            amount: header_item("p", "t.c", amount),
        }),
        ..transaction.clone()
    };
    // Each case's letters, read in order, are another case's: a hash of the letters alone
    // merges them.
    let shown = [
        ShownDigest::of(&format, &drawn("t.abc", None, vec![]), None),
        ShownDigest::of(&format, &drawn("t.ab", Some("t.c"), vec![]), None),
        ShownDigest::of(&format, &drawn("t.a", Some("t.bc"), vec![]), None),
        ShownDigest::of(
            &format,
            &drawn("t.a", None, vec![leaf("x", "t.b", "t.c")]),
            None,
        ),
        ShownDigest::of(
            &format,
            &drawn("t.a", None, vec![label_only("x", "t.bc")]),
            None,
        ),
        ShownDigest::of(
            &format,
            &drawn(
                "t.a",
                None,
                vec![label_only("x", "t.b"), label_only("y", "t.c")],
            ),
            None,
        ),
        ShownDigest::of(
            &format,
            &drawn(
                "t.a",
                None,
                vec![DisplayItem::group(
                    key("s"),
                    text("t.c"),
                    vec![label_only("x", "t.b")],
                )],
            ),
            None,
        ),
        ShownDigest::of(&format, &drawn("t.a", None, vec![]), Some(&transaction)),
        ShownDigest::of(&format, &drawn("t.a", None, vec![]), Some(&unheaded)),
        ShownDigest::of(&format, &drawn("t.a", None, vec![]), Some(&headed("t.a"))),
        ShownDigest::of(&format, &drawn("t.a", None, vec![]), Some(&headed("t.b"))),
        ShownDigest::of(
            &format,
            &drawn(
                "t.a",
                None,
                vec![
                    label_only("a", "t.a"),
                    label_only("b", "t.b"),
                    label_only("c", "t.c"),
                ],
            ),
            None,
        ),
    ];
    let mut hexes: Vec<String> = shown.iter().map(ShownDigest::hex).collect();
    hexes.sort();
    hexes.dedup();
    assert_eq!(hexes.len(), shown.len());
    // A matcher draws plain text and a wallet styled text: one digest for both.
    for styled in ["t.split", "t.late", "t.stressed"] {
        assert_eq!(
            ShownDigest::of(&format, &drawn(styled, None, vec![]), None),
            shown[0],
            "{styled}"
        );
    }
}

#[test]
fn a_transaction_binds_its_entry_through_the_record_into_the_response() {
    let text = parameters(
        &common::test_queries(&["q"]),
        &format!(
            r#""transaction_data":["{}"]"#,
            common::entry(r#"{"type": "t1", "credential_ids": ["q"]}"#)
        ),
    );
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("request");
    let registry = test_registry(Binds::First, &["t1"]).expect("registry");
    let held = Held::answering("c", &["q"], &["t1"]);
    let wallet = Wallet::new(vec![held.credential().expect("credential")]).expect("wallet");
    let env = env("en");
    let accepted = Accepted::new(&request, &registry).expect("accepted");
    let context = siros_testkit::render::Language::English
        .shared()
        .expect("the test app");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    let plans = ConsentPlans::of(&matched, &views, &consent, &env).expect("plans");
    let plan = plans.default_plan();
    let id = plan.selected_ids()[0].to_owned();
    // The record names the entry and attests what the profile attests; the transaction block holds
    // the transaction's UI labels.
    assert!(id.contains(r#",[0],{"entries":"0"},"#), "{id}");
    assert_eq!(
        plan.slots()[0]
            .transaction()
            .map(|tx| tx.ui_labels.title())
            .expect("a transaction block")
            .to_string(),
        "entries 0"
    );
    let host = TestHost::default();
    let authenticated =
        siros_testkit::fixtures::authenticate(request.envelope(), &registry, context, &host)
            .expect("authentic");
    let ids: &[&str] = &[&id];
    let response = Prepared::prepare(
        &authenticated,
        ids,
        &wallet,
        &registry,
        &env,
        context,
        &host,
    )
    .and_then(|prepared| prepared.respond(|resource| Published::default().answer(resource), &host))
    .and_then(|signing| signing.sign(|ask| siros_testkit::TestHaip.sign(ask), &host))
    .expect("response");
    // dc_api answers with the response parameters as the DigitalCredential's data (Annex A).
    let Delivery::DcApi(data) = response.delivery() else {
        panic!("a DC API delivery");
    };
    let data: serde_json::Value = serde_json::from_str(data.as_str()).expect("data");
    assert_eq!(data.as_object().map(serde_json::Map::len), Some(1));
    assert_eq!(data["vp_token"]["q"][0]["proof"]["binding"], "0");
}
