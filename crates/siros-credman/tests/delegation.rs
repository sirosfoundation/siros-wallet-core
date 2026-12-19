//! A9 and K4 over the display's sets: a set needs the wallet's display unless every entry's
//! credential is presentable without the wallet's UI, the request carries no `transaction_data`,
//! every row shows whole, nothing is left to choose and Credential Manager showed everything; the
//! matcher sends `Full` delegation for a set that needs none, and the wallet refuses a background
//! fulfilment of a set that needs it with `access_denied`. A row that makes no field fails the
//! facts, as it fails the emission.

use siros_credman::{
    Delegation, Emission, Fulfilment, HostDisplay, NoName, NotEmitted, Presentable, SetFacts,
    StaticEntry, TransactionData, Unshown, WalletDisplay, display, emit,
};
use siros_i18n::{Bidi, Context, Text};
use siros_openid4vp::claims::Concrete;
use siros_openid4vp::consent::CardVisual;
use siros_openid4vp::ids::CredentialId;
use siros_openid4vp::matching::{Accepted, Consent, ConsentPlans, Match, Views};
use siros_openid4vp::refusal::ErrorCode;
use siros_openid4vp::rows::{CardImage, ClaimText, DisplayItem, Icon};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::Binds;
use siros_testkit::fixtures::{Held, env, parameters, request_of, test_registry, unsigned};
use siros_testkit::render::{self, ENGLISH_TESTKIT, Language};

/// A text far longer than a picker line, which a field clips (A9's clipped fields).
const PARAGRAPH: usize = 4096;

const QUERY: &str = r#"{"credentials":[{"id":"q","format":"test"}]}"#;
const OPTIONAL: &str = r#"{"credentials":[{"id":"q","format":"test"},{"id":"r","format":"test"}],
    "credential_sets":[{"options":[["q"]]},{"options":[["r"]],"required":false}]}"#;

/// A text as the context resolves the value written.
fn written(context: &Context, value: String) -> Text {
    context
        .resolve(&ClaimText::Text { value })
        .expect("the test app words a written text")
}

/// The facts of the display's first set, over the wallet's static entry, and the display's
/// emission, both read in `context`.
fn judged(
    parameters: &str,
    wallet: &[Held],
    presentable: &[&str],
    context: &Context<'_>,
) -> (Result<SetFacts, NoName>, Result<Emission, NotEmitted>) {
    let received = unsigned(parameters).expect("received");
    let request = request_of(&received).expect("request");
    let registry = test_registry(Binds::First, &["t1"]).expect("registry");
    let credentials = wallet
        .iter()
        .map(|holding| holding.credential().expect("credential"))
        .collect();
    let wallet = Wallet::new(credentials).expect("wallet");
    let env = env(&["en"], Vec::new()).expect("env");
    let accepted = Accepted::new(&request, &registry).expect("accepted");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("match");
    let consent = Consent::of(&matched).expect("consent");
    let views = Views::of(&matched, &env, context).expect("views");
    let plans = ConsentPlans::of(&matched, &views, &consent, &env).expect("plans");
    let statics = [StaticEntry {
        id: siros_openid4vp::ids::StaticEntryId::parse("notice").expect("an id"),
        card: CardVisual {
            title: written(context, "Notice".to_owned()),
            subtitle: None,
            description: None,
            icon: CardImage::new(Icon::DEFAULT),
            background_color: None,
            text_color: None,
            background_image: None,
        },
        items: vec![DisplayItem::label_only(
            vec![Concrete::Key("notice".into())],
            written(context, "n".repeat(PARAGRAPH)),
        )],
    }];
    let shown = display(&plans, env.choice(), &statics).expect("display");
    let presentable: Vec<CredentialId<'_>> = presentable
        .iter()
        .map(|id| CredentialId::parse(*id).expect("id"))
        .collect();
    let presentable = Presentable(&presentable);
    let transactions = TransactionData::of(&request);
    (
        SetFacts::of(&shown.sets()[0], presentable, transactions),
        emit(&shown, context),
    )
}

/// The facts A9 reads from a case's set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Facts {
    presentable: bool,
    transactions: TransactionData,
    settled: bool,
    whole: bool,
}

impl Facts {
    const fn of(facts: &SetFacts) -> Self {
        Self {
            presentable: facts.presentable(),
            transactions: facts.transactions(),
            settled: facts.settled(),
            whole: facts.whole(),
        }
    }
}

/// A case: its name, the request, the wallet, the credentials presentable without the wallet's
/// UI, Credential Manager's display level, and the facts A9 reads.
type Case<'c> = (
    &'c str,
    String,
    Vec<Held>,
    &'c [&'c str],
    HostDisplay,
    Facts,
);

#[test]
fn a_set_needs_the_wallet_display_unless_a9_holds() {
    let transaction = |dcql: &str, query: &str| {
        let entry = format!(r#"{{"type":"t1","credential_ids":["{query}"]}}"#);
        parameters(
            dcql,
            &format!(
                r#""transaction_data":["{}"]"#,
                siros_testkit::verifier::encode(&entry).expect("entry")
            ),
        )
    };
    let one = [Held::answering("c", &["q"], &["t1"])];
    // A credential id a field shows as its value: the test format's first row.
    let paragraph = ["c".repeat(PARAGRAPH)];
    let paragraph = [paragraph[0].as_str()];
    let met = Facts {
        presentable: true,
        transactions: TransactionData::Absent,
        settled: true,
        whole: true,
    };
    let full = HostDisplay::Full;
    // The test profile's transaction shows its logo, an image no field shows.
    let cases: [Case<'_>; 8] = [
        (
            "presentable, settled, whole, shown",
            parameters(QUERY, ""),
            one.to_vec(),
            &["c"],
            full,
            met,
        ),
        (
            "presentable on the wallet's UI alone",
            parameters(QUERY, ""),
            one.to_vec(),
            &[],
            full,
            Facts {
                presentable: false,
                ..met
            },
        ),
        (
            "a transaction",
            transaction(QUERY, "q"),
            one.to_vec(),
            &["c"],
            full,
            Facts {
                transactions: TransactionData::Carried,
                whole: false,
                ..met
            },
        ),
        (
            "transaction_data binding a query the set does not answer",
            transaction(OPTIONAL, "r"),
            one.to_vec(),
            &["c"],
            full,
            Facts {
                transactions: TransactionData::Carried,
                ..met
            },
        ),
        (
            "two candidates in one slot",
            parameters(QUERY, ""),
            vec![
                Held::answering("c", &["q"], &["t1"]),
                Held::answering("d", &["q"], &["t1"]),
            ],
            &["c", "d"],
            full,
            Facts {
                settled: false,
                ..met
            },
        ),
        (
            "an optional addition",
            parameters(OPTIONAL, ""),
            vec![
                Held::answering("c", &["q"], &["t1"]),
                Held::answering("d", &["r"], &["t1"]),
            ],
            &["c", "d"],
            full,
            Facts {
                settled: false,
                ..met
            },
        ),
        (
            "a clipped field",
            parameters(QUERY, ""),
            vec![Held::answering(paragraph[0], &["q"], &["t1"])],
            &paragraph,
            full,
            Facts {
                whole: false,
                ..met
            },
        ),
        (
            "Credential Manager skipped text",
            parameters(QUERY, ""),
            one.to_vec(),
            &["c"],
            HostDisplay::Skipped,
            met,
        ),
    ];
    let context = Language::English.shared().expect("the test app");
    for (case, request, wallet, presentable, host, want) in cases {
        let (facts, emission) = judged(&request, &wallet, presentable, context);
        assert!(emission.is_ok(), "{case}: {emission:?}");
        let facts = facts.expect(case);
        let background = Fulfilment::Background(host).check(facts);
        assert_eq!(Facts::of(&facts), want, "{case}");
        let display = WalletDisplay::of(facts, host);
        let want = if want == met && host == full {
            WalletDisplay::NotNeeded
        } else {
            WalletDisplay::Needed
        };
        assert_eq!(display, want, "{case}");
        match want {
            WalletDisplay::NotNeeded => {
                assert_eq!(Delegation::of(display), Delegation::Full, "{case}");
                assert_eq!(background, Ok(()), "{case}");
            }
            WalletDisplay::Needed => {
                assert_eq!(Delegation::of(display), Delegation::None, "{case}");
                let refused = background.expect_err(case);
                assert_eq!(refused.code(), ErrorCode::ACCESS_DENIED, "{case}");
            }
        }
    }
}

#[test]
fn an_empty_offer_cannot_delegate() {
    let facts = SetFacts::of(&[], Presentable(&[]), TransactionData::Absent).expect("no fields");
    assert!(
        Fulfilment::Background(HostDisplay::Full)
            .check(facts)
            .is_err()
    );
}

/// A label without a visible character makes no field (android-credman-sys ABI.md §5): the set's
/// facts fail with `NoName`, as its emission does.
#[test]
fn a_row_without_a_name_fails_the_facts_as_it_fails_the_emission() {
    let nameless = ENGLISH_TESTKIT.replacen("\nwritten = {$text}\n", "\nwritten = \u{3164}\n", 1);
    assert_ne!(
        nameless, ENGLISH_TESTKIT,
        "the test app writes a written text"
    );
    let sources = Language::English.sources().map(|source| {
        if source == ENGLISH_TESTKIT {
            nameless.as_str()
        } else {
            source
        }
    });
    let context = render::loaded(Bidi::None, sources).expect("the nameless wording");
    let (facts, emission) = judged(
        &parameters(QUERY, ""),
        &[Held::answering("c", &["q"], &["t1"])],
        &["c"],
        &context,
    );
    assert_eq!(facts.map(|_| ()), Err(NoName));
    let refused = emission.expect_err("the entry does not emit");
    assert_eq!(refused.cause, Unshown::Field(NoName));
}
