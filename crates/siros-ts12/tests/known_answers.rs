//! KA21 to KA24 (each against its source) and I33's TS12 part: expected values from CS-12 §7.2 and
//! §8.1, WE BUILD's test bed, TS12 §3.6, PaSO View §3 and RFC 4647 §3.4.
//!
//! CS-12 §8.1's examples write `transaction_data_hashes_alg` as a string; OpenID4VP B.3.3.1 defines
//! an array (reading 27), which the entries here hold.

mod common;

use common::{CS12_IBAN, CS12_USER, SCA_ACCOUNT, TESTBED_IBAN, bound_entry};
use siros_openid4vp::plugins::{Bound, NoCandidate};
use siros_openid4vp::rows::{DisplayItem, DisplayValue, RawValue};
use siros_paso::outcome::Excluded;

const CS12_PAYMENT: &str = r#"{"type": "urn:eudi:sca:payment:1", "credential_ids": ["sca"],
  "transaction_data_hashes_alg": ["sha-256"],
  "payload": {"transaction_id": "9c3b1e2a-6f21-4e2a-9a71-2b7e6a5d1234",
    "payee": {"name": "Example Merchant B.V.", "id": "NL-KVK-12345678"},
    "currency": "EUR", "amount": 129.95}}"#;

const CS12_LOGIN: &str = r#"{"type": "urn:eudi:sca:login_risk_transaction:1",
  "credential_ids": ["sca"], "transaction_data_hashes_alg": ["sha-256"],
  "payload": {"transaction_id": "3f8a2c71-9b4d-4e3a-8c5e-7a1b2c3d4e5f",
    "service": "Example Bank Online Banking", "action": "Update postal address"}}"#;

/// The test bed's default payment (`nxd-ts12PaymentUtils.js`).
const TESTBED_PAYMENT: &str = r#"{"type": "urn:eudi:sca:payment:1", "credential_ids": ["sca"],
  "transaction_data_hashes_alg": ["sha-256"],
  "payload": {"transaction_id": "0d8a4b9e-3e8e-4b9c-8e6b-2f1a7c5d9e01",
    "date_time": "2026-10-01T12:30:15.123Z",
    "payee": {"name": "Demo Merchant", "id": "merchant-001"},
    "currency": "EUR", "amount": 42.5}}"#;

/// The items' labels and values, as plain text.
fn rows(bound: &Bound) -> Vec<(String, String)> {
    bound
        .transaction
        .items
        .iter()
        .map(|item| {
            let value = match item.value.as_ref().expect("a value") {
                DisplayValue::Text(text) => text.to_string(),
                other => panic!("a text value: {other:?}"),
            };
            (item.label.to_string(), value)
        })
        .collect()
}

/// Every item, a group's items after its own, each as its label and its value's text; a label
/// alone shows no value.
fn shown(bound: &Bound) -> Vec<(String, Option<String>)> {
    fn walk(items: &[DisplayItem], out: &mut Vec<(String, Option<String>)>) {
        for item in items {
            let value = item.value.as_ref().map(|value| match value {
                DisplayValue::Text(text) => text.to_string(),
                other => panic!("a text value: {other:?}"),
            });
            out.push((item.label.to_string(), value));
            walk(&item.items, out);
        }
    }
    let mut out = Vec::new();
    walk(&bound.transaction.items, &mut out);
    out
}

fn row(label: &str, value: Option<&str>) -> (String, Option<String>) {
    (label.to_owned(), value.map(str::to_owned))
}

/// The payment header's counterparty and amount, as plain text.
fn header(bound: &Bound) -> (String, String) {
    let header = bound
        .transaction
        .payment
        .as_ref()
        .expect("a payment header");
    (
        header.counterparty.value.to_string(),
        header.amount.value.to_string(),
    )
}

fn pair(label: &str, value: &str) -> (String, String) {
    (label.to_owned(), value.to_owned())
}

/// KA21: CS-12 §8.1's payment, its `amount` the JSON number 129.95 (TS12 §4.3.1), shows its
/// payee and its amount with its currency, and its confirm and cancel labels. The amount's item
/// reads the template's interpolation as `iso_currency_amount`, and its `raw` is that string.
#[test]
fn ka21_cs12s_payment_presents_its_header_and_action() {
    let bound = bound_entry(CS12_IBAN, CS12_PAYMENT, &["en-GB", "en"]).expect("offered");
    assert_eq!(bound.transaction.r#type, "urn:eudi:sca:payment:1");
    assert_eq!(header(&bound), pair("Example Merchant B.V.", "129.95 EUR"));
    let amount = &bound
        .transaction
        .payment
        .as_ref()
        .expect("a payment header")
        .amount;
    assert_eq!(amount.value_type, Some("iso_currency_amount"));
    assert_eq!(amount.raw, Some(RawValue::String("129.95 EUR".to_owned())));
    assert_eq!(
        bound.transaction.ui_labels.confirm().to_string(),
        "Confirm Payment"
    );
    assert_eq!(
        bound.transaction.ui_labels.deny().to_string(),
        "Cancel Payment"
    );
}

#[test]
fn ka22_cs12s_login_presents_its_rows() {
    let bound = bound_entry(CS12_USER, CS12_LOGIN, &["en-GB", "en"]).expect("offered");
    assert_eq!(
        bound.transaction.r#type,
        "urn:eudi:sca:login_risk_transaction:1"
    );
    assert_eq!(bound.transaction.payment, None);
    assert_eq!(
        rows(&bound),
        [
            pair("Service", "Example Bank Online Banking"),
            pair("Action", "Update postal address"),
        ]
    );
}

/// KA23: the test bed's payment, its `amount` the JSON number 42.5, shows its amount with EUR's
/// two minor digits (ISO 4217).
#[test]
fn ka23_the_test_beds_payment_shows_its_labelled_fields() {
    let bound = bound_entry(TESTBED_IBAN, TESTBED_PAYMENT, &["en-GB", "en"]).expect("offered");
    assert_eq!(header(&bound), pair("Demo Merchant", "42.50 EUR"));
    // The test bed labels the transaction ID even though it sets `visualisation` to 4.
    assert_eq!(
        rows(&bound),
        [
            pair("Transaction ID", "0d8a4b9e-3e8e-4b9c-8e6b-2f1a7c5d9e01"),
            pair("Currency", "EUR"),
        ]
    );
    assert_eq!(
        bound.transaction.ui_labels.confirm().to_string(),
        "Confirm payment"
    );
}

/// TS12 §4.3.1's `amount`, a JSON number, shows its exact decimal value with its currency's minor
/// digits (ISO 4217: EUR 2, JPY 0, BHD 3); a value with more fractional digits than its
/// currency's, a negative one (View §3 `iso_currency_amount`) and one beyond 38 digits render for
/// no credential.
#[test]
fn an_amount_shows_its_exact_decimal_value_in_its_currencys_minor_digits() {
    for (amount, currency, shown) in [
        ("42.5", "EUR", Some("42.50 EUR")),
        ("10.0", "JPY", Some("10 JPY")),
        ("4.25E1", "EUR", Some("42.50 EUR")),
        ("1e2", "JPY", Some("100 JPY")),
        ("0.001", "BHD", Some("0.001 BHD")),
        (
            "12345678901234567.89",
            "EUR",
            Some("12345678901234567.89 EUR"),
        ),
        ("10.125", "EUR", None),
        ("-1", "EUR", None),
        ("1e400", "EUR", None),
    ] {
        let payment = TESTBED_PAYMENT
            .replace(r#""amount": 42.5"#, &format!(r#""amount": {amount}"#))
            .replace(
                r#""currency": "EUR""#,
                &format!(r#""currency": "{currency}""#),
            );
        let read = match bound_entry(TESTBED_IBAN, &payment, &["en"]) {
            Ok(bound) => Some(header(&bound).1),
            Err(NoCandidate::Excluded(_)) => None,
            Err(fault) => panic!("{amount} {currency}: {fault:?}"),
        };
        assert_eq!(read.as_deref(), shown, "{amount} {currency}");
    }
}

/// Only a configured URN the credential lists can supply a PaSO type. The issuer provides
/// the labels while the bundled configuration defines the header, value types and templates.
#[test]
fn the_issuer_can_label_a_configured_type_but_cannot_replace_or_add_one() {
    use serde_json::{Value, json};

    let kind = "urn:eudi:sca:payment:1";
    let mut own: Value = serde_json::from_str(CS12_IBAN).expect("metadata");
    let mut payment = own["transaction_data_types"][kind].take();
    payment["claims"][0]["display"][0]["label"] = json!("Total");
    payment["claims"][0]["value_type"] = json!("boolean");
    payment["claims"][0]["value_template"] = json!("{0}");
    payment["payment"] = json!({"counterparty": ["payee", "id"]});
    own["transaction_data_types"] = json!({
        kind: payment,
        "urn:eudi:sca:payment:2": {"claims_uri": "https://example.com/other"}
    });
    let metadata = own.to_string();
    let document: Value = serde_json::from_slice(&common::document(&metadata)).expect("PaSO");
    let types = document["transaction_data_types"]
        .as_object()
        .expect("types");
    assert_eq!(types.len(), 1);
    assert_eq!(types[kind]["claims"][0]["display"][0]["name"], "Total");
    let bound = bound_entry(&metadata, CS12_PAYMENT, &["en"]).expect("offered");
    assert_eq!(header(&bound), pair("Example Merchant B.V.", "129.95 EUR"));
}

/// Section 4.10.2: PaSO decides visibility. An absent, invalid or unexpected
/// `visualisation` must produce the same PaSO document as any numbered level.
#[test]
fn visualisation_is_ignored_with_or_without_display_labels() {
    use serde_json::{Value, json};

    let kind = "urn:eudi:sca:login_risk_transaction:1";
    let action = pair("Action", "Update postal address");
    let service = pair("Service", "Example Bank Online Banking");
    let mut own: Value = serde_json::from_str(CS12_USER).expect("metadata");
    for (claim, expected) in [
        (
            json!({"path": ["payload", "service"]}),
            vec![action.clone()],
        ),
        (
            json!({"path": ["payload", "service"], "display": [{"lang": "en", "label": "Service"}]}),
            vec![service, action],
        ),
    ] {
        own["transaction_data_types"][kind]["claims"][0] = claim;
        let metadata = own.to_string();
        let bound = bound_entry(&metadata, CS12_LOGIN, &["en"]).expect("offered");
        assert_eq!(rows(&bound), expected);
        let baseline = common::document(&metadata);
        for value in [
            json!(1),
            json!(2),
            json!(3),
            json!(4),
            json!(5),
            json!("ignored"),
            Value::Null,
        ] {
            own["transaction_data_types"][kind]["claims"][0]["visualisation"] = value;
            assert_eq!(common::document(&own.to_string()), baseline);
        }
    }
}

#[cfg(feature = "resolve")]
#[test]
fn ka24_each_factor_answers_a_value_ts12_lists() {
    use std::num::NonZeroU32;

    use siros_openid4vp::host::{
        AttackDetection, Factor, Inherence, Isolation, Knowledge, Modality, Possession, Sensor,
    };
    use siros_ts12::{AmrCategory, amr};

    let pin = |digits| Factor::Knowledge(Knowledge::Pin(NonZeroU32::new(digits)));
    let phrase = |chars| Factor::Knowledge(Knowledge::Passphrase(NonZeroU32::new(chars)));
    let inherence = |modality, sensor| {
        Factor::Inherence(Inherence {
            modality,
            sensor,
            isolation: Isolation::Hardware,
            false_accepts: None,
            attack_detection: AttackDetection::Present,
        })
    };
    use AmrCategory::{Inherence as I, Knowledge as K, Possession as P};
    let table = [
        (pin(5), K, "pin_less_than_6_digits"),
        (pin(6), K, "pin_6_or_more_digits"),
        (phrase(7), K, "passphrase_less_than_8_chars"),
        (phrase(8), K, "passphrase_8_to_11_chars"),
        (phrase(11), K, "passphrase_8_to_11_chars"),
        (phrase(12), K, "passphrase_12_or_more_chars"),
        (Factor::Knowledge(Knowledge::Pattern), K, "pattern"),
        (Factor::Knowledge(Knowledge::Pin(None)), K, "other"),
        (Factor::Knowledge(Knowledge::Passphrase(None)), K, "other"),
        (Factor::Knowledge(Knowledge::Unknown), K, "other"),
        (
            Factor::Possession(Possession::RemoteWscd),
            P,
            "key_in_remote_wscd",
        ),
        (
            Factor::Possession(Possession::LocalExternalWscd),
            P,
            "key_in_local_external_wscd",
        ),
        (
            Factor::Possession(Possession::LocalInternalWscd),
            P,
            "key_in_local_internal_wscd",
        ),
        (
            Factor::Possession(Possession::LocalNativeWscd),
            P,
            "key_in_local_native_wscd",
        ),
        (Factor::Possession(Possession::Software), P, "other"),
        (
            inherence(Modality::Fingerprint, Sensor::Device),
            I,
            "fingerprint_device",
        ),
        (
            inherence(Modality::Fingerprint, Sensor::External),
            I,
            "fingerprint_external",
        ),
        (inherence(Modality::Face, Sensor::Device), I, "face_device"),
        (
            inherence(Modality::Face, Sensor::External),
            I,
            "face_external",
        ),
        (inherence(Modality::Iris, Sensor::Device), I, "other"),
        (inherence(Modality::Unknown, Sensor::External), I, "other"),
    ];
    for (factor, category, method) in table {
        let read = amr(&factor);
        assert_eq!(
            (read.category(), read.name()),
            (category, method),
            "{factor:?}"
        );
    }
}

/// CS-12 §7.2's `sca-user` metadata with every label under `en-GB`, as WE BUILD's test bed writes
/// its labels.
fn british() -> String {
    CS12_USER.replace(r#""lang": "en","#, r#""lang": "en-GB","#)
}

/// I33: WE BUILD's `en-GB` labels are English, so Lookup reaches them from every list that holds
/// English, under the list's first tag (RFC 4647 §3.4), and from no other.
#[test]
fn i33_the_test_beds_english_reaches_every_list_holding_english() {
    for locales in [
        &["en-US", "en"][..],
        &["en-US"][..],
        &["en-GB"][..],
        &["en"][..],
    ] {
        let bound = bound_entry(&british(), CS12_LOGIN, locales).expect("offered");
        assert_eq!(
            bound.transaction.ui_labels.confirm().to_string(),
            "Confirm",
            "{locales:?}"
        );
    }
    let refused = bound_entry(&british(), CS12_LOGIN, &["de"]).expect_err("no English");
    let NoCandidate::Excluded(excluded) = refused else {
        panic!("a fault: {refused:?}");
    };
    let rule: &dyn std::error::Error = excluded.rule();
    assert!(rule.downcast_ref::<Excluded>().is_some(), "{excluded}");
}

/// I33: a tag standing alone answers its language's generic tag, its region and variants dropped
/// and its script kept, and a grandfathered tag stays whole (RFC 5646 §2.1). A list naming the
/// language alone reaches no entry under a script.
#[test]
fn i33_a_tag_standing_alone_answers_its_generic_tag() {
    for (written, list, answers) in [
        ("en-GB", "en", true),
        ("de-1996", "de", true),
        ("zh-Hant-TW", "zh-Hant", true),
        ("zh-Hans-CN", "zh-Hans", true),
        ("zh-Hant-TW", "zh", false),
        ("art-lojban", "art-lojban", true),
        ("art-lojban", "art", false),
        ("en-GB-oed", "en", false),
        ("sgn-BE-FR", "sgn", false),
    ] {
        let own = british().replace(r#""en-GB""#, &format!(r#""{written}""#));
        match bound_entry(&own, CS12_LOGIN, &[list]) {
            Ok(bound) => {
                assert!(answers, "{written} under {list}");
                assert_eq!(
                    bound.transaction.ui_labels.confirm().to_string(),
                    "Confirm",
                    "{written}"
                );
            }
            Err(NoCandidate::Excluded(excluded)) => {
                let rule: &dyn std::error::Error = excluded.rule();
                assert!(
                    !answers && rule.downcast_ref::<Excluded>().is_some(),
                    "{written} under {list}: {excluded}"
                );
            }
            Err(fault) => panic!("{written} under {list}: {fault:?}"),
        }
    }
}

/// I33: of regions standing alone, the first converts and the second keeps its tag and answers its
/// own region; beside an entry under the generic tag, each keeps its tag.
#[test]
fn i33_one_entry_takes_the_generic_tag() {
    let beside = |tag: &str, text: &str| {
        british().replace(
            r#""value": "Confirm" }"#,
            &format!(r#""value": "Confirm" }}, {{ "lang": "{tag}", "value": "{text}" }}"#),
        )
    };
    let confirm = |own: &str, tag: &'static str| {
        let bound = bound_entry(own, CS12_LOGIN, &[tag]).expect("offered");
        bound.transaction.ui_labels.confirm().to_string()
    };
    let regions = beside("en-US", "Approve");
    assert_eq!(confirm(&regions, "en-GB"), "Confirm");
    assert_eq!(confirm(&regions, "en"), "Confirm");
    assert_eq!(confirm(&regions, "en-US"), "Approve");
    let generic = beside("EN", "Approve");
    assert_eq!(confirm(&generic, "en-GB"), "Confirm");
    assert_eq!(confirm(&generic, "en"), "Approve");
}

/// TS12 §4.3.3: an account access shows the AISP's three members under its label, and the
/// description; `transaction_id` and `date_time`, which the metadata leaves out, stay internal
/// (section 4.10.2). The metadata's title and confirm label show.
#[test]
fn an_account_access_presents_its_aisp_and_its_description() {
    let entry = r#"{"type": "urn:eudi:sca:account_access:1", "credential_ids": ["sca"],
      "transaction_data_hashes_alg": ["sha-256"],
      "payload": {"transaction_id": "a1", "date_time": "2026-12-10T09:00:00Z",
        "aisp": {"legal_name": "Example AISP Ltd", "brand_name": "ExampleView",
          "domain_name": "aisp.example.com"},
        "description": "Read balances and transactions"}}"#;
    let bound = bound_entry(SCA_ACCOUNT, entry, &["en"]).expect("offered");
    assert_eq!(bound.transaction.r#type, "urn:eudi:sca:account_access:1");
    assert_eq!(bound.transaction.payment, None);
    assert_eq!(
        shown(&bound),
        [
            row("Account information service", None),
            row("Legal name", Some("Example AISP Ltd")),
            row("Brand", Some("ExampleView")),
            row("Domain", Some("aisp.example.com")),
            row("Access", Some("Read balances and transactions")),
        ]
    );
    let labels = &bound.transaction.ui_labels;
    assert_eq!(labels.title().to_string(), "Account access");
    assert_eq!(labels.confirm().to_string(), "Allow access");
}

/// TS12 §4.3.4: an e-mandate shows `start_date` and `end_date` as written, a date or a date and
/// time (decision O9), and its `purpose`. Its first collection's `amount`, a JSON number, shows
/// with its own `currency` in EUR's two minor digits (ISO 4217), as a payment's does.
#[test]
fn an_emandate_shows_its_dates_as_written_and_its_first_collection() {
    let entry = r#"{"type": "urn:eudi:sca:emandate:1", "credential_ids": ["sca"],
      "transaction_data_hashes_alg": ["sha-256"],
      "payload": {"transaction_id": "m1", "start_date": "2026-12-01",
        "end_date": "2027-11-30T23:59:59Z", "reference_number": "MNDT-42",
        "creditor_id": "DE98ZZZ09999999999", "purpose": "Monthly gym membership",
        "payment_payload": {"transaction_id": "m1-1",
          "payee": {"name": "Example Gym GmbH", "id": "DE98ZZZ09999999999"},
          "currency": "EUR", "amount": 25}}}"#;
    let bound = bound_entry(SCA_ACCOUNT, entry, &["en"]).expect("offered");
    assert_eq!(bound.transaction.r#type, "urn:eudi:sca:emandate:1");
    assert_eq!(
        shown(&bound),
        [
            row("Valid from", Some("2026-12-01")),
            row("Valid until", Some("2027-11-30T23:59:59Z")),
            row("Mandate reference", Some("MNDT-42")),
            row("Creditor", Some("DE98ZZZ09999999999")),
            row("Mandate", Some("Monthly gym membership")),
            row("First collection", None),
            row("Payee", None),
            row("Name", Some("Example Gym GmbH")),
            row("Amount", Some("25.00 EUR")),
        ]
    );
    assert_eq!(
        bound.transaction.ui_labels.confirm().to_string(),
        "Sign mandate"
    );
}
