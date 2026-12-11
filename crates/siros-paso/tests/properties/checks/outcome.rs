//! View §2-4 on each rendering: check_props.py's `check_outcome`.

use serde_json::{Value, json};
use siros_i18n::{Context, Text};
use siros_openid4vp::consent::UiLabels;
use siros_openid4vp::rows::WalletText;
use siros_paso::Rendered;
use siros_paso::mandate::MandateLabel;
use siros_paso::markdown::plain as unmarked;
use siros_paso::outcome::Outcome;

use crate::common::plain;

use super::replay::{Array, Replay, shows_template};
use super::{Tally, at, concrete, given, header_paths, kind_of, mandate_claims, select};

/// View §2-4 on one entry rendered for the card: `display_locale` and each display array's text
/// against View §4's step 1 replayed over the metadata and the payload (the credential excluded
/// when no tag of the list matches every array), label and value kinds, full-text rows,
/// coverage, the hint, the payment.
pub(super) fn outcome(
    kind: &str,
    entry: &Value,
    types: &Value,
    rendered: &Result<Rendered, Outcome>,
    (locales, context): (&[&str], &Context),
    tally: &mut Tally,
) {
    let view = match rendered {
        Err(Outcome::Unsupported(_)) => return tally.add("unsupported"),
        Err(Outcome::NotCompatible(_)) => return tally.add("not compatible"),
        Err(Outcome::Excluded(_)) => None,
        Ok(rendered) => Some(&rendered.view),
    };
    let mandate = kind.contains(":mandate:");
    let meta = given(entry, types).expect("the metadata that rendered");
    let replay = Replay::of(mandate, &meta, &entry["payload"]);
    let Some(view) = view else {
        tally.add("excluded");
        assert_eq!(
            replay.select(locales, false),
            None,
            "P-locale excluded: {meta}"
        );
        return;
    };
    tally.add("rendered");
    if mandate {
        tally.add("renderings by the Mandate rulebook");
    }
    let locale = view.locale.as_str();
    assert_eq!(
        replay.select(locales, true).as_deref(),
        Some(locale),
        "P-display_locale replayed: {meta}"
    );
    if locales.first() != Some(&locale) {
        tally.add("display_locale after the first tag");
    }
    if !["en", "de"].contains(&locale) {
        tally.add("display_locale a regional tag");
    }
    // A label's text as written: a mini_markdown label's text without its markup.
    let written = |label: &Value, text: &str, typed_by: &str| match label
        .get(typed_by)
        .and_then(Value::as_str)
    {
        Some("mini_markdown" | "template:mini_markdown") => unmarked(text),
        _ => text.to_owned(),
    };
    let claim_count = meta["claims"].as_array().map_or(0, Vec::len);
    // The text the replayed entry gives: as written, or a template's text around its values.
    let matches = |shown: &str, want: &Value, text_at: &str, typed_by: &str| {
        let text = want[text_at].as_str().expect("a label's text");
        let template = want
            .get(typed_by)
            .and_then(Value::as_str)
            .is_some_and(|kind| kind.starts_with("template:"));
        if template {
            let shows =
                shows_template(shown, text, claim_count, |run| written(want, run, typed_by));
            (shows, true)
        } else {
            (shown == written(want, text, typed_by), false)
        }
    };
    let payload = &entry["payload"];
    let spec = mandate_claims();
    let claims = if mandate {
        Vec::new()
    } else {
        meta["claims"].as_array().expect("claims").clone()
    };
    for row in &view.rows {
        let path = concrete(&row.item.id);
        let value_type = if mandate {
            let claim = spec
                .iter()
                .find(|claim| claim.displayed && json!(claim.path) == json!(path))
                .expect("a displayed Mandate claim");
            let own: Vec<Text> = MandateLabel::ALL
                .iter()
                .map(|label| context.resolve(label).expect("the test app words it"))
                .collect();
            assert!(own.contains(&row.item.label), "P-label own {row:?}");
            claim.value_type.clone()
        } else {
            let claim = &claims[row.claim.get()];
            let want = replay
                .entry(Array::Claim(row.claim.get()), locale)
                .expect("P-replay: the claim's array matches");
            let shown = plain(&row.item.label);
            let (shows, template) = matches(&shown, want, "name", "display_type");
            assert!(shows, "P-replayed label {shown:?} against {want}");
            if template {
                tally.add("template labels replayed");
            }
            claim
                .get("value_type")
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        // View §3: an item carries its claim's declared value_type, a template's inner type.
        assert_eq!(
            row.item.value_type,
            value_type
                .as_deref()
                .map(|declared| declared.strip_prefix("template:").unwrap_or(declared)),
            "P-value_type {row:?}"
        );
        match &row.item.value {
            Some(_) => {
                assert_eq!(
                    row.kind.map_or("<none>", |kind| kind.as_str()),
                    kind_of(value_type.as_deref()),
                    "P-kind {row:?}"
                );
                tally.add("rows checked for kind");
            }
            None => {
                tally.add("full-text rows");
                assert!(
                    value_type.as_deref() == Some("label_only") || at(payload, &path).is_null(),
                    "P-full {row:?}"
                );
            }
        }
    }
    // View §2: the rows show every displayed claim instance the payload holds, each once.
    let mut want: Vec<Value> = if mandate {
        spec.iter()
            .filter(|claim| claim.displayed)
            .flat_map(|claim| {
                let pointer: Vec<Value> = claim.path.iter().map(|p| json!(p)).collect();
                select(payload, &pointer)
            })
            .map(|path| json!(path))
            .collect()
    } else {
        claims
            .iter()
            .enumerate()
            .filter(|(_, claim)| claim.get("display").is_some())
            .flat_map(|(k, claim)| {
                select(payload, claim["path"].as_array().expect("a path"))
                    .into_iter()
                    .map(move |path| json!([k, path]))
            })
            .collect()
    };
    let mut got: Vec<Value> = view
        .rows
        .iter()
        .map(|row| {
            if mandate {
                json!(concrete(&row.item.id))
            } else {
                json!([row.claim.get(), concrete(&row.item.id)])
            }
        })
        .collect();
    want.sort_by_key(Value::to_string);
    got.sort_by_key(Value::to_string);
    assert_eq!(got, want, "P-coverage");
    let ui = meta.get("ui_labels");
    let ui_array = |key: &str| ui.and_then(|u| u.get(key)).and_then(Value::as_array);
    // The given metadata words the Mandate rulebook's security_hint alone.
    let keys: &[&str] = if mandate {
        &[UiLabels::SECURITY_HINT]
    } else {
        &[
            UiLabels::SECURITY_HINT,
            UiLabels::TRANSACTION_TITLE,
            UiLabels::AFFIRMATIVE_ACTION_LABEL,
            UiLabels::DENIAL_ACTION_LABEL,
        ]
    };
    for &key in keys {
        let got = view.ui_labels.get(key).map(plain);
        if ui_array(key).is_none() {
            // View §2: the hint shows exactly when the metadata gives it. The rulebook words an
            // absent title and confirm action, and the wallet an absent denial (checked below).
            if key == UiLabels::SECURITY_HINT {
                assert_eq!(got, None, "P-ui label {key} unwritten");
            }
            continue;
        }
        let want = replay
            .entry(Array::Ui(key), locale)
            .expect("P-replay: the UI label's array matches");
        let shown = got.expect("P-a UI label the metadata gives shows");
        let (shows, template) = matches(&shown, want, "value", "value_type");
        assert!(shows, "P-replayed ui label {key}: {shown:?} against {want}");
        tally.add("ui labels checked for locale");
        if template {
            tally.add("template labels replayed");
        }
    }
    // Proof Metadata §3.2: a denial label the metadata does not give is the wallet's own. The
    // Mandate rulebook reads the metadata's security_hint alone.
    if mandate || ui_array(UiLabels::DENIAL_ACTION_LABEL).is_none() {
        let own = context
            .resolve(&WalletText::Deny)
            .expect("the test app words the denial");
        assert_eq!(view.ui_labels.deny(), &own, "P-the wallet's own denial");
        tally.add("the wallet's own denial");
    }
    // The design doc's payment header (PSD2 RTS Art. 5(1)(a)): a Payment entry presents as a
    // payment exactly when its payee name and amount show a text.
    assert_eq!(
        view.payment.is_some(),
        header_paths(entry, &meta).is_some(),
        "P-payment rows {view:?}"
    );
}
