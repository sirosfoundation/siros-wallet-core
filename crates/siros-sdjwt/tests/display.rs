//! The card and its rows from SD-JWT VC Type Metadata (§7, §8), against the draft's Appendix B.2
//! (`data/figure-28-*`, `figure-29-*`: Figures 28 and 29 of draft-ietf-oauth-sd-jwt-vc-14) and
//! the effective metadata of §8.5.2 (`data/figure-21-*`, Figure 21).

use siros_i18n::Context;
use siros_openid4vp::claims::kit::IssuedMetadata;
use siros_openid4vp::consent::DrawnCard;
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::Shown;
use siros_openid4vp::request::Item;
use siros_openid4vp::rows::{Colour, DisplayItem};
use siros_sdjwt::{Registered, Resolved, SdJwtVc};
use siros_testkit::fixtures::{Held, env, icon, parameters, request_of, unsigned};
use siros_testkit::probe::read_parsed;
use siros_testkit::render::Language;

const FIGURE_28: &str = include_str!("data/figure-28-sd-jwt-vc-payload.json");
const FIGURE_29: &str = include_str!("data/figure-29-type-metadata.json");
const LOGO: &str = "https://betelgeuse.example.com/public/education-logo.png";
const LOGO_DE: &str = "https://betelgeuse.example.com/public/education-logo-de.png";

/// The test app's English context, whose wording writes a label and a text value as written.
fn english() -> &'static Context<'static> {
    Language::English.shared().expect("the test app")
}

/// Pre-order flattens a [`DisplayItem`] tree into `(label, optional_text_value)` pairs.
fn flatten_pairs(items: &[DisplayItem], out: &mut Vec<(String, Option<String>)>) {
    for item in items {
        out.push((item.label.to_string(), item.text().map(ToString::to_string)));
        flatten_pairs(&item.items, out);
    }
}

/// The card the plug-in draws for a credential of the view, every claim of the query shown:
/// its title, its icon's reference, and its flattened items as (label, value), in English.
fn card(
    view: &str,
    paths: &[&str],
    locales: &[&'static str],
) -> (String, String, Vec<(String, Option<String>)>) {
    let drawn = drawn(view, paths, locales);
    let mut rows = Vec::new();
    flatten_pairs(&drawn.items, &mut rows);
    (
        drawn.card.title.to_string(),
        drawn.card.icon.icon.reference.as_str().to_owned(),
        rows,
    )
}

fn drawn(view: &str, paths: &[&str], locales: &[&'static str]) -> DrawnCard {
    let kind = Node::parse(view).expect("view");
    let kind = kind.get("type").and_then(Node::as_str).expect("type");
    let claims: Vec<String> = paths
        .iter()
        .map(|path| format!(r#"{{"path": {path}}}"#))
        .collect();
    let dcql = format!(
        r#"{{"credentials": [{{"id": "edu", "format": "dc+sd-jwt", "meta": {{"vct_values": ["{kind}"]}}, "claims": [{}]}}]}}"#,
        claims.join(", ")
    );
    let text = parameters(&dcql, "");
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("request");
    let view = view.to_owned();
    let locales = locales.to_vec();
    let paths = paths.len();
    read_parsed(
        &request,
        &request.queries()[0],
        SdJwtVc::new().expect("format"),
        move |query| {
            let held = Held::new("edu", "dc+sd-jwt", view);
            let icons = [icon(LOGO, 1000), icon(LOGO_DE, 1000)]
                .into_iter()
                .map(|icon| icon.expect("icon"))
                .collect();
            let env = env(&locales, icons).expect("env");
            let items: Vec<Item> = (0..paths).map(|k| Item::new(k).expect("item")).collect();
            query
                .draw(
                    &held.credential().expect("credential"),
                    Shown {
                        everyone: &items,
                        chosen: &[],
                    },
                    &env,
                    english(),
                )
                .expect("card")
        },
    )
    .expect("the query")
}

fn rows(pairs: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
    pairs
        .iter()
        .map(|(label, value)| ((*label).to_owned(), Some((*value).to_owned())))
        .collect()
}

#[test]
fn appendix_b_2_shows_its_card_and_claim_labels() {
    let view = format!(
        r#"{{"type": "https://betelgeuse.example.com/education_credential/v42", "metadata": {FIGURE_29}, "values": {FIGURE_28}}}"#
    );
    let leaves = [
        r#"["name"]"#,
        r#"["address", "street_address"]"#,
        r#"["degrees", null, "field_of_study"]"#,
        r#"["degrees", null, "date_awarded"]"#,
    ];
    let degrees = [
        "Intergalactic Politics",
        "Space Navigation",
        "Quantum Mechanics",
        "2020-05-15",
        "2018-06-20",
        "2016-07-25",
    ];
    let mut en = vec![
        ("Name", "Zaphod Beeblebrox"),
        ("Street Address", "42 Galaxy Way"),
    ];
    en.extend(degrees[..3].iter().map(|v| ("Field of Study", *v)));
    en.extend(degrees[3..].iter().map(|v| ("Date Awarded", *v)));
    let mut de = vec![
        ("Vor- und Nachname", "Zaphod Beeblebrox"),
        ("Straße", "42 Galaxy Way"),
    ];
    de.extend(degrees[..3].iter().map(|v| ("Studienfach", *v)));
    de.extend(degrees[3..].iter().map(|v| ("Verleihungsdatum", *v)));
    // The display entry and each claim's label in the locale (§7, §8.2); rows in the metadata's
    // claims order (OpenID4VCI B.2), null selecting every degree.
    assert_eq!(
        card(&view, &leaves, &["en-US"]),
        (
            "Betelgeuse Education Credential".to_owned(),
            LOGO.to_owned(),
            rows(&en)
        )
    );
    assert_eq!(
        card(&view, &leaves, &["de-DE"]),
        (
            "Betelgeuse-Bildungsnachweis".to_owned(),
            LOGO_DE.to_owned(),
            rows(&de)
        )
    );
    // en: basic filtering finds en-US, the first tag extending it.
    let (title, _, name) = card(&view, &leaves[..1], &["en"]);
    assert_eq!(
        (title.as_str(), name),
        (
            "Betelgeuse Education Credential",
            rows(&[("Name", "Zaphod Beeblebrox")])
        )
    );
    // A container is a heading row, then its members; an element without a label shows its
    // name.
    let (_, _, containers) = card(&view, &[r#"["address"]"#, r#"["degrees"]"#], &["en-US"]);
    let labels: Vec<&str> = containers.iter().map(|(label, _)| label.as_str()).collect();
    assert_eq!(
        labels,
        [
            "Address",
            "Street Address",
            "city",
            "postal_code",
            "country",
            "Degrees",
            "Field of Study",
            "Date Awarded",
            "Field of Study",
            "Date Awarded",
            "Field of Study",
            "Date Awarded"
        ]
    );
}

#[test]
fn the_effective_metadata_of_section_8_5_2_labels_the_claims() {
    // The child type's effective claim metadata (Figure 21): Full Name from the base type, Town
    // overriding City, Nationalities added.
    let figure_21 = include_str!("data/figure-21-effective-claim-metadata.json");
    let view = format!(
        r#"{{"type": "https://example.com/custom-type-metadata", "metadata": {figure_21}, "values": {{"name": "Arthur Dent", "address": {{"city": "Milliways"}}, "nationalities": ["British"]}}}}"#
    );
    let (_, _, rows) = card(
        &view,
        &[
            r#"["name"]"#,
            r#"["address", "city"]"#,
            r#"["nationalities"]"#,
        ],
        &["en"],
    );
    let labels: Vec<&str> = rows.iter().map(|(label, _)| label.as_str()).collect();
    assert_eq!(labels, ["Full Name", "Town", "Nationalities"]);
}

/// Design §10.3, using OpenID4VCI 1.0 §12.2.4's display shapes. Resolve the
/// configuration and the effective type separately for every localized field.
#[test]
fn configured_display_overrides_type_defaults_per_property_and_locale() {
    let parsed = |text: &str| Node::parse(text).expect("json").into_owned();
    let object = |text: &str| parsed(text).as_object().cloned();
    let resolved = |type_metadata: &str| Resolved {
        metadata: object(type_metadata),
        issued: IssuedMetadata {
            issuer_display: Some(parsed(
                r#"[{"name": "Example University", "locale": "fr"}]"#,
            )),
            configuration: object(
                r#"{"display": [
                    {"name": "IdentityCredential", "locale": "en-US",
                     "logo": {"uri": "https://betelgeuse.example.com/public/education-logo.png"}},
                    {"name": "Identitaet", "locale": "de"}],
                  "claims": [
                    {"path": ["given_name"], "display": [
                       {"name": "Given Name", "locale": "en-US"},
                       {"name": "Vorname", "locale": "de"}]},
                    {"path": ["family_name"], "display": [{"name": "Surname", "locale": "en-US"}]}]}"#,
            ),
            ..IssuedMetadata::default()
        },
        ..Resolved::default()
    };
    let issued = siros_testkit::sd_jwt_issuer::issue(
        &Node::parse(
            r#"{"type": "t", "metadata": {}, "values": {"given_name": "Erika", "family_name": "Mustermann"},
                "alg": "ES256", "curve": "P-256"}"#,
        )
        .expect("view"),
    )
    .expect("issued");
    let view = |type_metadata: &str| {
        let registered = Registered::of(&issued, &resolved(type_metadata)).expect("registered");
        String::from_utf8(registered.view().as_bytes().to_vec()).expect("view")
    };
    let paths = [r#"["given_name"]"#, r#"["family_name"]"#];
    let draw = |document: &str, locales: &[&'static str]| {
        let (title, icon, rows) = card(&view(document), &paths, locales);
        let labels: Vec<String> = rows.into_iter().map(|(label, _)| label).collect();
        (title, icon, labels)
    };
    let french = r#"{"vct": "t", "display": [{"name": "Identité", "locale": "fr"}],
        "claims": [{"path": ["given_name"], "display": [{"label": "Prénom", "locale": "fr"}]}]}"#;
    let english = r##"{"vct": "t", "display": [
        {"name": "Identity", "locale": "en-us", "rendering": {"simple": {"text_color":"#FF0000",
           "logo": {"uri": "https://example.org/another.png", "alt_text": "Different image"}}}},
        {"locale": "en", "description": "Identity document", "rendering": {"simple": {
           "logo": {"uri": "https://betelgeuse.example.com/public/education-logo.png", "alt_text": "University"}}}}],
        "claims": [{"path": ["given_name"], "display": [{"label": "Name", "locale": "en-US"}]}]}"##;
    let shows =
        |title: &str, labels: [&str; 2]| (title.to_owned(), labels.map(str::to_owned).to_vec());
    // A Type Metadata entry stating no name leaves its language to OpenID4VCI's.
    let nameless = r#"{"vct": "t", "display": [{"locale": "de"}]}"#;
    let untagged = r#"{"vct":"t","display":[{"name":"Default"}],
        "claims":[{"path":["given_name"],"display":[{"label":"Default name"}]}]}"#;
    let cases = [
        (
            untagged,
            &["en-US"][..],
            shows("IdentityCredential", ["Given Name", "Surname"]),
        ),
        (
            untagged,
            &["it"][..],
            shows("Default", ["Default name", "family_name"]),
        ),
        (
            nameless,
            &["de"][..],
            shows("Identitaet", ["Vorname", "family_name"]),
        ),
        (
            french,
            &["fr"][..],
            shows("Identité", ["Prénom", "family_name"]),
        ),
        (
            french,
            &["en-US"][..],
            shows("IdentityCredential", ["Given Name", "Surname"]),
        ),
        (
            french,
            &["de"][..],
            shows("Identitaet", ["Vorname", "family_name"]),
        ),
        (
            english,
            &["en-US"][..],
            shows("IdentityCredential", ["Given Name", "Surname"]),
        ),
    ];
    for (document, locales, expected) in cases {
        let (title, _, labels) = draw(document, locales);
        assert_eq!((title, labels), expected, "{locales:?}");
    }
    // Both layers contribute to rendering.simple. A localized name does not
    // mask a description available in the parent language.
    let card = drawn(&view(english), &paths, &["en-US"]).card;
    assert_eq!(card.icon.icon.reference.as_str(), LOGO);
    assert_eq!(card.icon.alt_text.as_deref(), Some("University"));
    assert!(card.text_color.is_some());
    assert_eq!(
        card.description.map(|v| v.to_string()).as_deref(),
        Some("Identity document")
    );
    // The Credential Issuer's name for the language, else the credential's `iss`, which this
    // credential does not state.
    let subtitle = |document: &str, locales| {
        drawn(&view(document), &paths, locales)
            .card
            .subtitle
            .as_ref()
            .map(ToString::to_string)
    };
    assert_eq!(
        subtitle(french, &["fr"]).as_deref(),
        Some("Example University")
    );
    assert_eq!(subtitle(french, &["de"]), None);
    // A document merged into `metadata` cannot state the Credential Issuer's name.
    let claiming = r#"{"vct": "t", "issuer_display": [{"name": "Spoof", "locale": "de"}]}"#;
    assert_eq!(subtitle(claiming, &["de"]), None);
}

#[test]
fn rendering_simple_extracts_card_visual_styling_and_background_image() {
    const BG: &str = "https://betelgeuse.example.com/public/card-bg.png";
    let metadata = format!(
        r##"{{
            "display": [{{
                "locale": "en-US",
                "name": "Galaxy ID",
                "description": "Official citizen credential",
                "rendering": {{
                    "simple": {{
                        "logo": {{ "uri": "{LOGO}", "alt_text": "Galaxy emblem" }},
                        "background_image": {{ "uri": "{BG}", "alt_text": "Starfield background" }},
                        "background_color": "#0F172A",
                        "text_color": "#F8FAFC"
                    }}
                }}
            }}]
        }}"##
    );
    let view = format!(
        r#"{{"type": "https://betelgeuse.example.com/id/v1", "metadata": {metadata}, "values": {{"name": "Arthur"}}}}"#
    );
    let dcql = r#"{"credentials": [{"id": "edu", "format": "dc+sd-jwt", "meta": {"vct_values": ["https://betelgeuse.example.com/id/v1"]}, "claims": [{"path": ["name"]}]}]}"#;
    let text = parameters(dcql, "");
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("request");
    let card = read_parsed(
        &request,
        &request.queries()[0],
        SdJwtVc::new().expect("format"),
        move |query| {
            let held = Held::new("edu", "dc+sd-jwt", view);
            let icons = [icon(LOGO, 1000), icon(BG, 2000)]
                .into_iter()
                .map(|item| item.expect("icon"))
                .collect();
            let env = env(&["en-US"], icons).expect("env");
            let items = [Item::new(0).expect("item")];
            query
                .draw(
                    &held.credential().expect("credential"),
                    Shown {
                        everyone: &items,
                        chosen: &[],
                    },
                    &env,
                    english(),
                )
                .expect("drawn")
        },
    )
    .expect("query");
    assert_eq!(card.card.title.to_string(), "Galaxy ID");
    assert_eq!(
        card.card.description.as_ref().map(ToString::to_string),
        Some("Official citizen credential".to_owned())
    );
    assert_eq!(card.card.icon.icon.reference.as_str(), LOGO);
    assert_eq!(card.card.icon.alt_text.as_deref(), Some("Galaxy emblem"));
    let rgba = |c: Colour| (c.red(), c.green(), c.blue(), c.alpha());
    assert_eq!(
        card.card.background_color.map(rgba),
        Some((0x0f, 0x17, 0x2a, 0xff))
    );
    assert_eq!(
        card.card.text_color.map(rgba),
        Some((0xf8, 0xfa, 0xfc, 0xff))
    );
    let bg = card
        .card
        .background_image
        .as_ref()
        .expect("resolved background image");
    assert_eq!(bg.icon.reference.as_str(), BG);
    assert_eq!(bg.alt_text.as_deref(), Some("Starfield background"));
}
