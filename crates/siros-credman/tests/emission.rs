//! The matcher's emission over its registration: the context it opens from the registration's
//! catalogs resolves what the wallet's resolves, and its configuration is the wallet's, so it
//! emits the entries of the wallet's display; a choice that does not emit fails the emission; an
//! icon Credential Manager does not draw gives way to the wallet's.

use siros_credman::register::write;
use siros_credman::{
    Base, CredmanEntry, Emission, Emitted, NotEmitted, Registration, StaticEntry, Unshown, display,
    emit,
};
use siros_i18n::{Bidi, Context, LocaleTag, Message, ReadAt, ResolveError, Text};
use siros_openid4vp::claims::Concrete;
use siros_openid4vp::consent::CardVisual;
use siros_openid4vp::ids::StaticEntryId;
use siros_openid4vp::matching::{Accepted, Consent, ConsentPlans, Match, Views, statements};
use siros_openid4vp::rows::{
    CardImage, ClaimText, DisplayItem, DisplayValue, Env, Icon, IconReference, ImageMedia,
    Preselection,
};
use siros_openid4vp::wallet::Wallet;
use siros_syntax::AllOf;
use siros_testkit::fixtures::{Held, parameters, request_of, test_registry, unsigned};
use siros_testkit::render::{self, ENGLISH_OPENID4VP, Language};
use siros_testkit::{Binds, TestFormat};

const QUERY: &str = r#"{"credentials":[{"id":"q","format":"test"}]}"#;
const OPTIONAL: &str = r#"{"credentials":[{"id":"q","format":"test"},{"id":"r","format":"test"}],
    "credential_sets":[{"options":[["q"]]},{"options":[["r"]],"required":false}]}"#;
const MULTIPLE: &str = r#"{"credentials":[{"id":"m","format":"test","multiple":true}]}"#;

/// A request, the wallet it is matched over, and what the wallet preselects in a `multiple` slot.
struct Case {
    parameters: String,
    wallet: Vec<Held>,
    preselection: Preselection,
}

/// The cases: a request without a transaction, one with a transaction, one whose optional set
/// offers the empty choice, and a `multiple` query under [`Preselection::All`].
fn cases() -> [Case; 4] {
    let entry =
        siros_testkit::verifier::encode(r#"{"type":"t1","credential_ids":["q"]}"#).expect("entry");
    [
        Case {
            parameters: parameters(QUERY, ""),
            wallet: vec![Held::answering("c", &["q"], &["t1"])],
            preselection: Preselection::Nothing,
        },
        Case {
            parameters: parameters(QUERY, &format!(r#""transaction_data":["{entry}"]"#)),
            wallet: vec![Held::answering("c", &["q"], &["t1"])],
            preselection: Preselection::Nothing,
        },
        Case {
            parameters: parameters(OPTIONAL, ""),
            wallet: vec![
                Held::answering("c", &["q"], &["t1"]),
                Held::answering("d", &["r"], &["t1"]),
            ],
            preselection: Preselection::Nothing,
        },
        Case {
            parameters: parameters(MULTIPLE, ""),
            wallet: vec![
                Held::answering("x0", &["m"], &[]),
                Held::answering("x1", &["m"], &[]),
            ],
            preselection: Preselection::All,
        },
    ]
}

/// A display's choice ids, per set and slot, and the emission of the display.
struct Emitting {
    ids: Vec<Vec<Vec<String>>>,
    emission: Result<Emission, NotEmitted>,
}

impl Case {
    /// The wallet of the case's credentials.
    fn wallet(&self) -> Wallet<'_> {
        let credentials = self
            .wallet
            .iter()
            .map(|holding| holding.credential().expect("credential"))
            .collect();
        Wallet::new(credentials).expect("wallet")
    }

    /// The display of the request matched over the wallet in `context`, the static entries
    /// `statics` resolves opening every set, and its emission.
    fn emitted(
        &self,
        context: &Context<'_>,
        statics: impl Fn(&Context<'_>) -> Vec<StaticEntry>,
        env: &Env,
    ) -> Emitting {
        let registry = test_registry(Binds::First, &["t1"]).expect("registry");
        let received = unsigned(&self.parameters).expect("received");
        let request = request_of(&received).expect("request");
        let wallet = self.wallet();
        let accepted = Accepted::new(&request, &registry).expect("accepted");
        let matched = Match::run(&accepted, &wallet, env, context).expect("match");
        let consent = Consent::of(&matched).expect("consent");
        let views = Views::of(&matched, env, context).expect("views");
        let plans = ConsentPlans::of(&matched, &views, &consent, env).expect("plans");
        let statics = statics(context);
        let shown = display(&plans, env.choice(), &statics).expect("display");
        let ids = shown
            .sets()
            .iter()
            .map(|set| {
                set.iter()
                    .map(|slot| slot.iter().map(|c| c.id().as_str().to_owned()).collect())
                    .collect()
            })
            .collect();
        Emitting {
            ids,
            emission: emit(&shown, context),
        }
    }
}

/// The ids of what an emission adds, per set and slot.
fn emitted_ids(emission: &Emission) -> Vec<Vec<Vec<String>>> {
    emission
        .sets()
        .iter()
        .map(|set| {
            set.iter()
                .map(|slot| {
                    slot.iter()
                        .map(|emitted| match emitted {
                            Emitted::Entry { id, .. } | Emitted::Nothing { id, .. } => {
                                id.as_str().to_owned()
                            }
                        })
                        .collect()
                })
                .collect()
        })
        .collect()
}

fn tag(text: &str) -> LocaleTag {
    LocaleTag::parse(text).expect("a tag")
}

/// A text as the context resolves the value written.
fn written(context: &Context<'_>, value: &str) -> Text {
    context
        .resolve(&ClaimText::Text {
            value: value.to_owned(),
        })
        .expect("the test app words a written text")
}

/// The wallet's static entry `notice`.
fn notice(context: &Context<'_>) -> Vec<StaticEntry> {
    vec![StaticEntry {
        id: StaticEntryId::parse("notice").expect("an id"),
        card: CardVisual {
            title: written(context, "Notice"),
            subtitle: None,
            description: None,
            icon: CardImage::new(Icon::DEFAULT),
            background_color: None,
            text_color: None,
            background_image: None,
        },
        items: vec![DisplayItem::leaf(
            vec![Concrete::Key("kind".into())],
            written(context, "Kind"),
            DisplayValue::Text(written(context, "notice")),
        )],
    }]
}

/// The registration of the test app's English `sources` under `bidi` and `env`'s settings,
/// holding the texts of the statements of `case`'s cards.
fn registration(sources: Vec<String>, bidi: Bidi, case: &Case, env: &Env) -> Vec<u8> {
    let base = Base::load(
        tag("en"),
        AllOf::one(tag("en")),
        env.choice(),
        env.preselection(),
        bidi,
        render::builder().expect("the test app's builder"),
        AllOf::new(sources).expect("sources"),
    )
    .expect("the sources load");
    let format = TestFormat::new().expect("test format");
    let statements = statements(&case.wallet(), &[&format], env, base.context().schemas())
        .expect("the cards' statements");
    let held: Vec<&dyn Message> = statements.iter().map(|statement| &**statement).collect();
    write(&base, &held).expect("written")
}

/// The matcher's reading of a registration over the test app's formatters.
fn opened(blob: &dyn ReadAt) -> Registration<'_> {
    Registration::open(blob, render::functions()).expect("opened")
}

/// The matcher's configuration: the registration's priority list, offer shape and preselection.
fn configured(registration: &Registration<'_>) -> Env {
    Env::new(
        registration.priority().items().to_vec(),
        Vec::new(),
        registration.choice(),
    )
    .expect("env")
    .with_preselection(registration.preselection())
}

/// The test app's English sources.
fn english() -> Vec<String> {
    Language::English
        .sources()
        .iter()
        .map(|source| (*source).to_owned())
        .collect()
}

/// The `Env` of the English priority list.
fn env() -> Env {
    Env::new(
        vec![tag("en")],
        Vec::new(),
        siros_openid4vp::rows::Choice::First,
    )
    .expect("env")
}

/// The wallet's code path: the matcher's context, built from the registration, resolves what
/// the wallet's own context resolves under either bidi choice. The matcher's configuration is the
/// wallet's. So the matcher emits the wallet's display, every choice under its id, the empty
/// choice with the wallet's icon and its wording.
#[test]
fn the_matcher_emits_the_wallets_display() {
    let mut nothing = 0;
    for bidi in [Bidi::Default, Bidi::None] {
        let wallet_context =
            render::loaded(bidi, Language::English.sources()).expect("the wallet's context");
        for case in cases() {
            let env = env().with_preselection(case.preselection);
            let blob = registration(english(), bidi, &case, &env);
            let registration = opened(&blob);
            let matcher_env = configured(&registration);
            assert_eq!(matcher_env, env, "the wallet's configuration");
            let matcher = case.emitted(registration.context(), notice, &matcher_env);
            let wallet = case.emitted(&wallet_context, notice, &env);
            assert_eq!(matcher.emission, wallet.emission, "{}", case.parameters);
            // The first set opens on the default (PaSO Core §7.4.1). `All` preselects both
            // credentials, so no slot of it opens on the empty choice.
            if case.preselection == Preselection::All {
                assert!(
                    matcher.ids[0].iter().all(|slot| slot[0] != "none"),
                    "Credential Manager opens on the All default: {:?}",
                    matcher.ids[0]
                );
            }
            let emission = matcher.emission.expect("every choice emits");
            assert_eq!(emitted_ids(&emission), matcher.ids);
            for emitted in emission.sets().iter().flatten().flatten() {
                if let Emitted::Nothing { id, icon, title } = emitted {
                    assert_eq!(id.as_str(), "none");
                    assert_eq!(icon.icon(), &Icon::NONE);
                    assert_eq!(title, "None", "the test app's wording");
                    nothing += 1;
                }
            }
        }
    }
    assert!(nothing > 0, "a case offers the empty choice");
}

/// The empty choice, its title unworded in the context, fails the emission, which names the choice
/// and why.
#[test]
fn a_choice_that_does_not_emit_fails_the_emission() {
    let unworded = ENGLISH_OPENID4VP.replacen("\nnone = None\n", "\n", 1);
    assert_ne!(
        unworded, ENGLISH_OPENID4VP,
        "the test app words the empty choice"
    );
    let without_none: Vec<String> = english()
        .into_iter()
        .map(|source| {
            if source == ENGLISH_OPENID4VP {
                unworded.clone()
            } else {
                source
            }
        })
        .collect();
    let [_, _, optional, _] = cases();
    let env = env();
    let blob = registration(without_none, Bidi::None, &optional, &env);
    let registration = opened(&blob);
    let emitting = optional.emitted(registration.context(), notice, &env);
    assert!(
        emitting
            .ids
            .iter()
            .flatten()
            .flatten()
            .any(|shown| shown == "none"),
        "the display holds the empty choice"
    );
    let refused = emitting
        .emission
        .expect_err("the empty choice does not emit");
    let cause = Unshown::Resolve(ResolveError::Unknown {
        id: "openid4vp.wallet.none".to_owned(),
    });
    assert_eq!((refused.entry.as_str(), &refused.cause), ("none", &cause));
}

/// android-credman-sys ABI.md §5: Credential Manager decodes a PNG or a JPEG, and drops an entry
/// without an icon, so an icon of another media type gives way to the wallet's card icon.
#[test]
fn an_icon_credential_manager_does_not_draw_gives_way_to_the_wallets() {
    let context = Language::English.shared().expect("the test app");
    for (media, drawn) in [
        ("image/png", true),
        ("image/jpeg", true),
        ("image/svg+xml", false),
        ("image/webp", false),
    ] {
        let logo = Icon {
            reference: IconReference::Logo("logo".into()),
            media: ImageMedia::parse(media).expect("an image media type"),
            ..Icon::DEFAULT
        };
        let entry = CredmanEntry::of_static(&StaticEntry {
            id: StaticEntryId::parse("notice").expect("an id"),
            card: CardVisual {
                title: written(context, "Notice"),
                subtitle: None,
                description: None,
                icon: CardImage::new(logo.clone()),
                background_color: None,
                text_color: None,
                background_image: None,
            },
            items: Vec::new(),
        });
        let want = if drawn { logo } else { Icon::DEFAULT };
        assert_eq!(*entry.icon().icon(), want, "{media}");
    }
}
