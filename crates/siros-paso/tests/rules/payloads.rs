//! Core §7.1 and §7.4.2, View §2-4 and the rulebooks on a payload: conformance, templates,
//! images, the rulebooks' rules, the wallet's bound on items, and the locales.

use siros_i18n::Bidi;
use siros_openid4vp::media::MediaType;
use siros_openid4vp::rows::HttpsUrl;
use siros_paso::image::ImageFailure;
use siros_paso::labels::{Directional, LabelViolation};
use siros_paso::outcome::{NotCompatible, Outcome};
use siros_paso::render::ItemBound;
use siros_paso::{Fetch, PasoProfile};
use siros_testkit::render::{Language, loaded};

use crate::common::{CUSTOM, PAY, data_png, en, env, plain, png, sri};

use super::{claims, render, render_in, render_with, shown};

#[test]
pub(super) fn a_payload_that_does_not_conform_makes_the_entry_not_compatible() {
    let n = format!(r#"{{"path": ["n"], "display": {}}}"#, shown("N"));
    // A template reads a string: no template value is a boolean.
    for value_type in ["color", "template:boolean"] {
        decided!(
            render(
                &claims(&format!(
                    r#"{n}, {{"path": ["v"], "value_type": "{value_type}", "display": {}}}"#,
                    shown("V")
                )),
                r#"{"transaction_id": "t", "n": "a"}"#
            ),
            Outcome::NotCompatible(NotCompatible::ValueType { .. })
        );
    }
    decided!(
        render(&claims(&n), r#"[]"#),
        Outcome::NotCompatible(NotCompatible::PayloadNotObject)
    );
    decided!(
        render(
            &claims(r#"{"path": ["a"]}, {"path": ["a", "b"]}"#),
            r#"{"transaction_id": "t", "a": "x"}"#
        ),
        Outcome::NotCompatible(NotCompatible::Mismatch(_))
    );
    decided!(
        render(
            &claims(&format!(
                r#"{{"path": ["d"], "value_type": "iso_date", "display": {}}}"#,
                shown("D")
            )),
            r#"{"transaction_id": "t", "d": "2026-02-30"}"#
        ),
        Outcome::NotCompatible(NotCompatible::Value { .. })
    );
    // A template value conforms to its inner value type with the payload, whichever locale
    // would show it.
    decided!(
        render(
            &claims(
                r#"{"path": ["d"], "value_type": "template:iso_date", "display": [{"locale": "fr", "name": "D"}]}"#
            ),
            r#"{"transaction_id": "t", "d": "not a date"}"#
        ),
        Outcome::NotCompatible(NotCompatible::Value { .. })
    );
    decided!(
        render(
            &claims(&format!(
                r#"{{"path": ["i"], "value_type": "image", "display": {}}}"#,
                shown("I")
            )),
            r#"{"transaction_id": "t", "i": 5}"#
        ),
        Outcome::NotCompatible(NotCompatible::ImageNotString { .. })
    );
    decided!(
        render(&claims(&n), r#"{"transaction_id": "t", "n": "a\u202eb"}"#),
        Outcome::NotCompatible(NotCompatible::PayloadDirectional { .. })
    );
    decided!(
        render(&claims(&n), r#"{"transaction_id": "t", "n": "a\u2066b"}"#),
        Outcome::NotCompatible(NotCompatible::PayloadDirectional { .. })
    );
    assert!(
        render(
            &claims(&n),
            r#"{"transaction_id": "t", "n": "a\u2066b\u2069"}"#
        )
        .is_ok(),
        "a closed isolate passes"
    );
    // Coverage: a field no claim path addresses, wherever it sits: a member, an empty container
    // beside a deeper path, a scalar where a path continues, a member of an array element.
    let deep = format!(r#"{{"path": ["p", "q"], "display": {}}}"#, shown("Q"));
    let items = format!(
        r#"{{"path": ["items", null, "name"], "display": {}}}"#,
        shown("I")
    );
    for (meta, payload) in [
        (&n, r#"{"transaction_id": "t", "n": "a", "extra": "x"}"#),
        (
            &deep,
            r#"{"transaction_id": "t", "p": {"q": "a"}, "extra": {}}"#,
        ),
        (&deep, r#"{"transaction_id": "t", "p": "a"}"#),
        (
            &items,
            r#"{"transaction_id": "t", "items": [{"name": "a", "extra": "b"}]}"#,
        ),
    ] {
        decided!(
            render(&claims(meta), payload),
            Outcome::NotCompatible(NotCompatible::Uncovered { .. })
        );
    }
    // The directional rule reaches the strings inside a covered container.
    let any = format!(
        r#"{{"path": ["i"], "value_type": "label_only", "display": {}}}"#,
        shown("I")
    );
    decided!(
        render(
            &claims(&any),
            r#"{"transaction_id": "t", "i": {"x": ["a\u202eb"]}}"#
        ),
        Outcome::NotCompatible(NotCompatible::PayloadDirectional { .. })
    );
    // Conformance (Core §7.4.2 step 2) decides before the locale (View §4): the entry gives way
    // to the next one instead of excluding the credential.
    let date = format!(
        r#"{{"path": ["d"], "value_type": "iso_date", "display": {}}}"#,
        shown("D")
    );
    decided!(
        render_with(
            CUSTOM,
            &claims(&date),
            r#"{"transaction_id": "t", "d": "2026-02-30"}"#,
            &env(&["de"]),
            &PasoProfile::default()
        ),
        Outcome::NotCompatible(NotCompatible::Value { .. })
    );
    decided!(
        render(
            &claims(&format!(
                r#"{{"path": ["m"], "mandatory": true, "display": {}}}"#,
                shown("M")
            )),
            r#"{"transaction_id": "t"}"#
        ),
        Outcome::NotCompatible(NotCompatible::MandatoryAbsent { .. })
    );
    decided!(
        render(
            &claims(&format!(
                r#"{{"path": ["s"], "value_type": "template:mini_markdown", "display": {}}}"#,
                shown("S")
            )),
            r#"{"transaction_id": "t", "s": 5}"#
        ),
        Outcome::NotCompatible(NotCompatible::TemplateNotString { .. })
    );
}

#[test]
pub(super) fn each_template_rule_makes_the_entry_not_compatible() {
    let label = |text: &str| {
        format!(
            r#"[{{"locale": "en", "name": "{text}", "display_type": "template:mini_markdown"}}]"#
        )
    };
    let forbidden = [
        (
            r#"{"path": ["i"], "value_type": "image", "display": [{"locale": "en", "name": "Logo"}]}"#,
            format!("\"{}\"", data_png(8, 8)),
        ),
        (
            r#"{"path": ["i"], "value_type": "label_only", "display": [{"locale": "en", "name": "Note"}]}"#,
            "\"x\"".to_owned(),
        ),
        (
            r#"{"path": ["i"], "value_type": "template:mini_markdown", "display": [{"locale": "en", "name": "Sum"}]}"#,
            "\"y\"".to_owned(),
        ),
    ];
    // A forbidden reference is the metadata's, or the payload's template value's: refused
    // after a reference the payload lacks.
    for (reference, value) in forbidden {
        let referencing = [
            (format!(r#""display": {}"#, label("{3} See {1}")), r#""a""#),
            (
                r#""value_type": "template:mini_markdown", "display": [{"locale": "en", "name": "N"}]"#.to_owned(),
                r#""{3} See {1}""#,
            ),
        ];
        for (n, text) in referencing {
            decided!(
                render(
                    &claims(&format!(r#"{reference}, {{"path": ["n"], {n}}}, {{"path": ["absent"]}}"#)),
                    &format!(r#"{{"transaction_id": "t", "i": {value}, "n": {text}}}"#)
                ),
                Outcome::NotCompatible(NotCompatible::ForbiddenReference { placeholder, .. })
                    if placeholder.get() == 1
            );
        }
    }
    decided!(
        render(
            &claims(&format!(
                r#"{{"path": ["n"], "display": {}}}, {{"path": ["k"]}}"#,
                label("See {2}")
            )),
            r#"{"transaction_id": "t", "n": "a", "k": 5}"#
        ),
        Outcome::NotCompatible(NotCompatible::ReferenceNotString { placeholder: claim }) if claim.get() == 2
    );
    let items = r#"{"transaction_id": "t", "items": [{"name": "A", "qty": "1"}], "sum": "3"}"#;
    decided!(
        render(
            &claims(&format!(
                r#"{{"path": ["items", null, "name"]}}, {{"path": ["items", null, "qty"], "display": {}}}, {{"path": ["sum"], "display": {}}}"#,
                shown("Q"),
                label("Total for {1}")
            )),
            items
        ),
        Outcome::NotCompatible(NotCompatible::MoreNulls { placeholder: claim }) if claim.get() == 1
    );
    // No entry survives in any locale: not compatible (View §3 template), not excluded.
    decided!(
        render(
            &claims(&format!(
                r#"{{"path": ["n"], "display": {}}}, {{"path": ["absent"]}}"#,
                label("Total {2}")
            )),
            r#"{"transaction_id": "t", "n": "a"}"#
        ),
        Outcome::NotCompatible(NotCompatible::TemplatesExhausted)
    );
    // §3.3's limits apply to the label as shown (View §2): 40 characters and a date and time
    // written in 17, shown in 21.
    decided!(
        render(
            &claims(&format!(
                r#"{{"path": ["d"], "value_type": "iso_date_time", "display": {}}}, {{"path": ["n"], "display": {}}}"#,
                shown("D"),
                label(&format!("{}{{1}}", "x".repeat(40)))
            )),
            r#"{"transaction_id": "t", "d": "2026-06-02T10:15Z", "n": "a"}"#
        ),
        Outcome::NotCompatible(NotCompatible::RenderedLabel {
            violation: LabelViolation::TooLong {
                clusters: 61,
                max: 60
            },
            ..
        })
    );
    // The rendered label shows the value inside the emphasis: U+3000 alone.
    decided!(
        render(
            &claims(&format!(
                r#"{{"path": ["n"], "display": {}}}, {{"path": ["k"]}}"#,
                label("*{2}*")
            )),
            r#"{"transaction_id": "t", "n": "a", "k": "\u3000"}"#
        ),
        Outcome::NotCompatible(NotCompatible::RenderedLabel {
            violation: LabelViolation::Invisible,
            ..
        })
    );
}

#[test]
pub(super) fn each_image_failure_makes_the_entry_not_compatible() {
    let meta = claims(&format!(
        r#"{{"path": ["payee", "name"], "display": {}}}, {{"path": ["payee", "logo"], "value_type": "image", "display": {}}}"#,
        shown("Payee"),
        shown("Logo")
    ));
    let url = "https://cdn.example/l.png";
    let logo = png(32, 32);
    let fetched = |content: Vec<u8>, media: &str| {
        PasoProfile::default().with_resource(
            HttpsUrl::parse(url).expect("url"),
            Fetch::Fetched {
                content,
                media: MediaType::parse(media).expect("a media type"),
            },
        )
    };
    let payload = |logo_value: &str, integrity: Option<&str>| {
        let sibling =
            integrity.map_or_else(String::new, |i| format!(r#", "logo#integrity": "{i}""#));
        format!(
            r#"{{"transaction_id": "t", "payee": {{"name": "P", "logo": "{logo_value}"{sibling}}}}}"#
        )
    };
    let cases: [(&str, String, PasoProfile, ImageFailure); 10] = [
        (
            "no #integrity",
            payload(url, None),
            fetched(logo.clone(), "image/png"),
            ImageFailure::NoIntegrity,
        ),
        (
            "digest mismatch",
            payload(url, Some(&sri(b"x"))),
            fetched(logo.clone(), "image/png"),
            ImageFailure::IntegrityMismatch,
        ),
        (
            "over 2048 pixels",
            payload(url, Some(&sri(&png(2049, 1)))),
            fetched(png(2049, 1), "image/png"),
            ImageFailure::Oversized {
                width: 2049,
                height: 1,
            },
        ),
        (
            "over 512 KiB",
            payload(url, Some(&sri(&[logo.as_slice(), &[0; 524_288]].concat()))),
            fetched([logo.as_slice(), &[0; 524_288]].concat(), "image/png"),
            ImageFailure::TooLarge,
        ),
        (
            "its fetch failed",
            payload(url, Some(&sri(&logo))),
            PasoProfile::default().with_resource(
                HttpsUrl::parse(url).expect("url"),
                Fetch::Failed("connection refused".to_owned()),
            ),
            ImageFailure::Fetch("connection refused".to_owned()),
        ),
        (
            "a media type no image has",
            payload(url, Some(&sri(&logo))),
            fetched(logo.clone(), "image/gif"),
            ImageFailure::MediaType {
                media_type: MediaType::parse("image/gif").expect("a media type"),
            },
        ),
        (
            "content no image of its type",
            payload(url, Some(&sri(b"GIF89a"))),
            fetched(b"GIF89a".to_vec(), "image/png"),
            ImageFailure::Unreadable,
        ),
        (
            "neither a Data URL nor https",
            payload("http://cdn.example/l.png", Some(&sri(&logo))),
            PasoProfile::default(),
            ImageFailure::NeitherDataNorHttps,
        ),
        (
            "bad base64",
            payload("data:image/png;base64,abc", None),
            PasoProfile::default(),
            ImageFailure::BadBase64,
        ),
        (
            "a Data URL over 512 KiB encoded",
            payload(
                &format!("data:image/png;base64,{}", "A".repeat(524_292)),
                None,
            ),
            PasoProfile::default(),
            ImageFailure::EncodedTooLarge,
        ),
    ];
    for (why, payload, profile, failure) in cases {
        let rendered = render_with(CUSTOM, &meta, &payload, &en(), &profile);
        match &rendered {
            Err(Outcome::NotCompatible(NotCompatible::Image { failure: got, .. })) => {
                assert_eq!(got, &failure, "{why}");
            }
            other => panic!("{why}: {other:?}"),
        }
    }
}

#[test]
pub(super) fn each_rulebook_payload_rule_makes_the_entry_not_compatible() {
    let generic = "urn:paso:sca:global:generic:x:1";
    let g = |payload: &str| {
        let customs: Vec<String> = (0..11)
            .map(|k| {
                format!(
                    r#"{{"path": ["c{k}"], "display": {}}}"#,
                    shown(&format!("C{k}"))
                )
            })
            .collect();
        render_with(
            generic,
            &claims(&customs.join(", ")),
            payload,
            &en(),
            &PasoProfile::default(),
        )
    };
    let eleven: Vec<String> = (0..11).map(|k| format!(r#""c{k}": "v""#)).collect();
    decided!(
        g(&format!(
            r#"{{"transaction_id": "t", {}}}"#,
            eleven.join(", ")
        )),
        Outcome::NotCompatible(NotCompatible::GenericProperties)
    );
    // Eleven properties, the most Generic §3 allows.
    assert!(
        g(&format!(
            r#"{{"transaction_id": "t", {}}}"#,
            eleven[..10].join(", ")
        ))
        .is_ok()
    );
    decided!(
        g(r#"{"c0": "v"}"#),
        Outcome::NotCompatible(NotCompatible::GenericTransactionId)
    );
    decided!(
        g(r#"{"transaction_id": "t", "c0": 5}"#),
        Outcome::NotCompatible(NotCompatible::GenericCustom { .. })
    );
    decided!(
        g(r#"{"transaction_id": "t", "zz": "v"}"#),
        Outcome::NotCompatible(NotCompatible::Uncovered { .. })
    );
    decided!(
        g(r#"{"transaction_id": "t", "payment_payload": {"amount": "1.00 EUR"}}"#),
        Outcome::NotCompatible(NotCompatible::GenericPayment { .. })
    );
    let mandate = "urn:paso:sca:global:mandate:1";
    decided!(
        render_with(
            mandate,
            "{}",
            r#"{"mandate_id": "M", "mandatee": {"name": "A"}, "action": "B", "valid_until": "2026-06-09", "payment_payload": {"amount": "1.00 EUR"}}"#,
            &en(),
            &PasoProfile::default()
        ),
        Outcome::NotCompatible(NotCompatible::MandatePayment { .. })
    );
    let payment = claims(&format!(
        r#"{{"path": ["amount"], "value_type": "iso_currency_amount", "display": {}}}, {{"path": ["payee", "name"], "display": {}}}, {{"path": ["payee", "id"]}}"#,
        shown("Amount"),
        shown("Payee")
    ));
    decided!(
        render_with(
            PAY,
            &payment,
            r#"{"transaction_id": "t", "amount": "1.00 EUR", "payee": {"name": "P"}}"#,
            &en(),
            &PasoProfile::default()
        ),
        Outcome::NotCompatible(NotCompatible::PaymentRequired { .. })
    );
}

/// View §2: a formatted value holds no directional embedding, override or open isolate. The
/// wallet's wording of a boolean opens an override.
#[test]
pub(super) fn a_formatted_value_with_a_directional_override_makes_the_entry_not_compatible() {
    let overriding: Vec<String> = Language::English
        .sources()
        .iter()
        .map(|source| source.replacen("\nyes = Yes\n", "\nyes = \u{202e}Yes\n", 1))
        .collect();
    assert_ne!(
        overriding,
        Language::English.sources().map(str::to_owned),
        "the test app words a boolean's yes"
    );
    let context = loaded(Bidi::None, &overriding).expect("the wording loads");
    let meta = claims(&format!(
        r#"{{"path": ["flag"], "value_type": "boolean", "display": {}}}"#,
        shown("Flag")
    ));
    let payload = r#"{"transaction_id": "t", "flag": true}"#;
    let profile = PasoProfile::default();
    assert!(
        render_in(
            CUSTOM,
            &meta,
            payload,
            &en(),
            crate::common::context(&en()),
            &profile
        )
        .is_ok()
    );
    decided!(
        render_in(CUSTOM, &meta, payload, &en(), &context, &profile),
        Outcome::NotCompatible(NotCompatible::FormattedDirectional {
            violation: Directional::Embedding('\u{202e}'),
            ..
        })
    );
}

#[test]
pub(super) fn more_items_than_the_wallets_bound_make_the_entry_not_compatible() {
    let meta = claims(&format!(
        r#"{{"path": ["items", null, "v"], "display": {}}}"#,
        shown("V")
    ));
    let items = |n: usize| {
        format!(
            r#"{{"transaction_id": "t", "items": [{}]}}"#,
            vec![r#"{"v": "x"}"#; n].join(", ")
        )
    };
    // View §2: 197 rows and 3 UI elements reach the least bound, 200; 198 rows pass it.
    assert!(render(&meta, &items(197)).is_ok());
    decided!(
        render(&meta, &items(198)),
        Outcome::NotCompatible(NotCompatible::TooManyItems { items: 201, .. })
    );
    // The security hint is a fourth UI element.
    let hinted = format!(
        r#"{}, "ui_labels": {{"security_hint": [{{"locale": "en", "value": "Check"}}]}}}}"#,
        meta.strip_suffix('}').expect("an object")
    );
    assert!(render(&hinted, &items(196)).is_ok());
    decided!(
        render(&hinted, &items(197)),
        Outcome::NotCompatible(NotCompatible::TooManyItems { items: 201, .. })
    );
    // Any additional rulebook-defined `ui_labels` key also counts toward View §2's item bound.
    let custom_ui = format!(
        r#"{}, "ui_labels": {{"security_hint": [{{"locale": "en", "value": "Check"}}], "custom_notice": [{{"locale": "en", "value": "Extra"}}]}}}}"#,
        meta.strip_suffix('}').expect("an object")
    );
    assert!(render(&custom_ui, &items(195)).is_ok());
    decided!(
        render(&custom_ui, &items(196)),
        Outcome::NotCompatible(NotCompatible::TooManyItems { items: 201, .. })
    );
    let wider = PasoProfile::default().with_bound(ItemBound::new(201).expect("bound"));
    assert!(render_with(CUSTOM, &meta, &items(198), &en(), &wider).is_ok());
    assert!(
        ItemBound::new(199).is_err(),
        "View §2's bound is at least 200"
    );
}

#[test]
pub(super) fn no_locale_completing_every_array_excludes_the_credential() {
    let meta = claims(&format!(r#"{{"path": ["n"], "display": {}}}"#, shown("N")));
    decided!(
        render_with(
            CUSTOM,
            &meta,
            r#"{"transaction_id": "t", "n": "a"}"#,
            &env(&["de"]),
            &PasoProfile::default()
        ),
        Outcome::Excluded(_)
    );
}

/// I33's known answers: RFC 4647 §3.4's Lookup (`de-CH` over `de` gives `de`, `en-US` over `en`
/// gives `en`, `en` over `en-GB` gives none) and View §4 (a default entry is a match and the tag
/// stands; with no match the credential is excluded): the locale selected and the label shown.
/// A claim's `display`, a priority list, and the locale selected with the label shown, or none.
type Selection<'c> = (&'c str, &'c [&'c str], Option<(&'c str, &'c str)>);

#[test]
fn view_4_selects_by_rfc_4647_lookup_and_the_default_entry() {
    let cases: [Selection<'_>; 6] = [
        (
            r#"[{"locale": "de", "name": "N de"}]"#,
            &["de-CH"],
            Some(("de-CH", "N de")),
        ),
        (
            r#"[{"locale": "en", "name": "N en"}]"#,
            &["en-US"],
            Some(("en-US", "N en")),
        ),
        (r#"[{"locale": "en-GB", "name": "N GB"}]"#, &["en"], None),
        (
            r#"[{"locale": "en-GB", "name": "N GB"}, {"name": "N default"}]"#,
            &["en"],
            Some(("en", "N default")),
        ),
        (
            r#"[{"name": "N default"}]"#,
            &["de-CH"],
            Some(("de-CH", "N default")),
        ),
        (
            r#"[{"locale": "fr", "name": "N fr"}, {"locale": "de", "name": "N de"}]"#,
            &["en", "de-CH", "de"],
            Some(("de-CH", "N de")),
        ),
    ];
    for (display, priority, want) in cases {
        let meta = claims(&format!(r#"{{"path": ["n"], "display": {display}}}"#));
        let env = env(priority);
        let rendered = render_with(
            CUSTOM,
            &meta,
            r#"{"transaction_id": "t", "n": "a"}"#,
            &env,
            &PasoProfile::default(),
        );
        let Some((locale, label)) = want else {
            decided!(rendered, Outcome::Excluded(_));
            continue;
        };
        let view = rendered.expect("renders").view;
        assert_eq!(view.locale.as_str(), locale, "{display} over {priority:?}");
        assert_eq!(plain(&view.rows[0].item.label), label, "{display}");
    }
}
