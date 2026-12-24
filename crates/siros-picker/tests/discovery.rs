// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
#![cfg(feature = "encoder")]

use siros_picker::{Error, Format, Group, Reference, encode};

const A: Reference = Reference::new([1; 16]);
const B: Reference = Reference::new([2; 16]);
const C: Reference = Reference::new([3; 16]);

fn pid(references: &[Reference]) -> Group<'_> {
    Group {
        format: Format::Mdoc,
        types: &["eu.pid"],
        title: "Identity",
        issuer: Some("Static issuer"),
        icon: b"issuer-logo",
        fields: vec![],
        shape: None,
        references,
    }
}

#[test]
fn inventory_order_and_grouping_do_not_republish_or_duplicate_assets() {
    let extra = || Group {
        types: &["org.mdl"],
        ..pid(&[C])
    };
    let snapshot = encode(&[extra(), pid(&[B, A])]).unwrap();
    assert_eq!(snapshot, encode(&[pid(&[A]), pid(&[B]), extra()]).unwrap());
    for text in ["Identity", "Static issuer", "issuer-logo", "eu.pid"] {
        assert_eq!(
            snapshot
                .windows(text.len())
                .filter(|w| *w == text.as_bytes())
                .count(),
            1
        );
    }
    assert_eq!(encode(&[pid(&[C]), extra()]), Err(Error::InvalidGroup));
    assert!(encode(&[pid(&[])]).unwrap().is_empty());
}

#[test]
fn missing_and_long_labels_preserve_usable_static_titles() {
    let title = "e\u{301}".repeat(120);
    let bytes = encode(&[
        Group {
            title: &title,
            ..pid(&[A])
        },
        Group {
            title: "",
            issuer: None,
            ..pid(&[B])
        },
    ])
    .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains(&title));
    assert!(text.contains("e\u{301}…"));
    assert_eq!(text.matches("eu.pid").count(), 1);
    assert_eq!(
        encode(&[Group {
            title: "",
            types: &[],
            ..pid(&[A])
        }]),
        Err(Error::InvalidGroup)
    );
}

#[cfg(feature = "android")]
mod picker {
    use super::*;
    use android_credman::{DelegationType, EntryKind, EntrySet, SetSink};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};
    use siros_picker::{SelectionHint, discover};
    use std::io::{self, Cursor, Read, Seek, SeekFrom};

    #[derive(Debug, Default, PartialEq)]
    struct Capture(Vec<(String, Value)>, Vec<String>);

    impl SetSink for Capture {
        fn add_entry_set<K: EntryKind>(&mut self, set: &EntrySet<'_, K>) {
            for (slot, options) in set.slots().enumerate() {
                for entry in options.alternatives() {
                    let token = entry.cred_id().as_str();
                    assert!(Reference::from_token(token).is_some());
                    for field in entry.fields() {
                        assert!(field.value.is_none());
                        self.1.push(field.name.as_str().to_owned());
                    }
                    assert!(entry.link().is_none() && entry.metadata_display_text().is_none());
                    assert_eq!(entry.delegation(), Some(DelegationType::NoDelegation));
                    let data: Value = serde_json::from_str(entry.data().unwrap().as_str()).unwrap();
                    assert_eq!(data["set"].to_string(), set.id().as_str());
                    assert_eq!(data["slot"], slot);
                    for level in [2, 7] {
                        let wire = entry.metadata(level);
                        let hint = SelectionHint::from_metadata(wire.as_str()).unwrap();
                        assert_eq!(hint.set.to_string(), set.id().as_str());
                        assert_eq!(hint.slot, slot);
                        assert_eq!(hint.query, data["query"]);
                        assert_eq!(hint.request, data["request"]);
                        assert_eq!(
                            hint.wallet_only,
                            data["wallet_only"].as_bool().unwrap_or_default()
                        );
                        let returned: Value = serde_json::from_str(wire.as_str()).unwrap();
                        assert_eq!(returned["data"], data);
                        assert_eq!(returned["data"]["display_complete"], false);
                        assert_eq!(returned["data"]["wallet_ui_required"], true);
                    }
                    self.0.push((token.to_owned(), data));
                }
            }
        }
    }

    fn request(query: Value) -> Vec<u8> {
        json!({"requests":[{"protocol":"openid4vp-v1-unsigned","data":{"dcql_query":query}}]})
            .to_string()
            .into_bytes()
    }

    #[test]
    fn same_type_cards_do_not_pool_fields_or_proof_options() {
        use siros_picker::{PickerLabels, ProofSystem, Shape};
        let card = |references, path: &str, functions: &[&str]| Group {
            fields: vec![(path.into(), Some("Label".into()))],
            shape: Some(Shape {
                ordinary: true,
                systems: vec![ProofSystem {
                    id: "circuit".into(),
                    backends: vec!["backend".into()],
                    options: vec![functions.iter().map(|s| s.to_string()).collect()],
                    prf: functions.contains(&"pseudonym").then(|| "aes-128".into()),
                }],
            }),
            ..pid(references)
        };
        let snapshot = siros_picker::encode_localized(
            &[
                card(&[A], r#"["ns","name"]"#, &["age_check"]),
                card(&[B], r#"["ns","other"]"#, &["pseudonym"]),
                card(&[C], r#"["ns","other"]"#, &["age_check", "pseudonym"]),
            ],
            Some(PickerLabels {
                title: "Proof".into(),
                age: "Age".into(),
                pseudonym: "Pseudonym".into(),
                review: "Review".into(),
            }),
        )
        .unwrap();
        let data = json!({
            "client_metadata":{"vp_formats_supported":{"zkp_req":{"system_id_values":["circuit"],"proof_backend_values":["backend"]}}},
            "dcql_query":{"credentials":[
                {"id":"id","format":"mso_mdoc","meta":{"doctype_value":"eu.pid"},"claims":[{"path":["ns","name"]}]},
                {"id":"proof","format":"zkp_req","meta":{"doctype_value":"eu.pid"},"_req":[
                    {"fn_id":"pseudonym","params":{"prf":"aes-128"}},{"fn_id":"age_check","params":{"range":"18+"}}
                ]}
            ]}
        });
        let input = json!({"requests":[{"protocol":"openid4vp-v1-unsigned","data":data}]});
        let mut out = Capture::default();
        discover(
            input.to_string().as_bytes(),
            &mut Cursor::new(snapshot),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out.0.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>(),
            [A.token(), C.token()]
        );
        assert_eq!(out.1, ["Label", "Pseudonym", "Age 18+"]);
    }

    #[test]
    fn proof_rows_use_registered_wording_and_only_validated_request_ranges() {
        let labels = siros_picker::PickerLabels {
            title: "Todistus".into(),
            review: "Tarkista".into(),
            age: "Ikä".into(),
            pseudonym: "Peitenimi".into(),
        };
        let card = Group {
            fields: vec![(r#"["ns","given_name"]"#.into(), Some("Etunimi".into()))],
            ..pid(&[A])
        };
        let snapshot = siros_picker::encode_localized(&[card], Some(labels)).unwrap();
        for (range, options, rows) in [
            ("18+", Value::Null, vec!["Peitenimi", "Ikä 18+"]),
            ("18+", json!([[0], [1]]), vec!["Tarkista"]),
            ("18+\nOther", Value::Null, vec!["Tarkista"]),
        ] {
            let input = request(json!({"credentials":[{"id":"q", "format":"zkp_req",
                "_req_sets":options,"_req":[{"fn_id":"pseudonym"}, {"fn_id":"age_check","params":{"range":range}}]},
                {"id":"pid","format":"mso_mdoc","meta":{"doctype_value":"eu.pid"},"claims":[{"path":["ns","given_name"]}]}]}));
            let mut out = Capture::default();
            discover(&input, &mut Cursor::new(&snapshot), &mut out).unwrap();
            assert_eq!(out.0.len(), 2);
            assert_eq!(out.1, [rows, vec!["Etunimi"]].concat());
        }
    }

    #[test]
    fn proof_age_and_transaction_values_do_not_affect_candidates_or_return_metadata() {
        let snapshot = encode(&[pid(&[A, B])]).unwrap();
        let mut results = Vec::new();
        for value in ["2000-01-01", "2010-01-01"] {
            let input = json!({"requests":[{"protocol":"openid4vp-v1-unsigned","data":{
                "transaction_data":[format!("private-{value}")],
                "dcql_query":{"credentials":[{"id":"age","format":"zkp_req","meta":{"source_format":"mso_mdoc","doctype_value":"eu.pid"},
                   "_req":[{"fn_id":"age_check","params":{"le":value}}]}]}
            }}]});
            let mut out = Capture::default();
            discover(
                input.to_string().as_bytes(),
                &mut Cursor::new(&snapshot),
                &mut out,
            )
            .unwrap();
            results.push(out);
        }
        assert_eq!(results[0], results[1]);
        let hint = json!({"request":0,"set":0,"slot":0,"query":0,"display_complete":false,"wallet_ui_required":true});
        assert_eq!(results[0].0, [(A.token(), hint.clone()), (B.token(), hint)]);
    }

    #[test]
    fn alternatives_preserve_request_query_and_repeated_reference_in_slot_order() {
        let sd = Group {
            format: Format::SdJwt,
            types: &["child", "parent"],
            ..pid(&[C])
        };
        let snapshot = encode(&[sd, pid(&[A])]).unwrap();
        let payload = json!({"dcql_query":{
            "credentials":[
                {"id":"md","format":"mso_mdoc","meta":{"doctype_value":"eu.pid"}},
                {"id":"other","format":"mso_mdoc","meta":{"doctype_value":"missing"}},
                {"id":"age","format":"zkp_req"},
                {"id":"sd","format":"dc+sd-jwt","meta":{"vct_values":["parent"],"doctype_value":[]}}
            ],
            "credential_sets":[{"options":[["other","age"],["md","age"],["sd"]]}]
        }});
        let body = URL_SAFE_NO_PAD.encode(payload.to_string());
        let signed =
            json!({"protocol":"openid4vp-v1-signed","data":{"request":format!("e30.{body}.AA")}});
        let multi = json!({"protocol":"openid4vp-v1-multisigned","data":{"payload":body,"signatures":[{}]}});
        let envelope = json!({"requests":[{"protocol":"unknown"},signed,multi]});
        let mut out = Capture::default();
        discover(
            envelope.to_string().as_bytes(),
            &mut Cursor::new(snapshot),
            &mut out,
        )
        .unwrap();
        let mapping: Vec<_> = out
            .0
            .iter()
            .map(|(id, d)| json!([d["request"], d["set"], d["slot"], d["query"], id]))
            .collect();
        assert_eq!(
            json!(mapping),
            json!([
                [1, 0, 0, 2, A.token()],
                [1, 0, 1, 0, A.token()],
                [1, 1, 0, 3, C.token()],
                [2, 2, 0, 2, A.token()],
                [2, 2, 1, 0, A.token()],
                [2, 3, 0, 3, C.token()]
            ])
        );
    }

    // Reject even a partial read of another type's icon. Short reads exercise the same
    // stream semantics as CredentialReader when the host copies less than requested.
    struct Guarded(Cursor<Vec<u8>>);
    impl Seek for Guarded {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }
    impl Read for Guarded {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let n = bytes.len().min(7);
            let copied = self.0.read(&mut bytes[..n])?;
            assert!(!bytes[..copied].contains(&0xf7));
            Ok(copied)
        }
    }

    #[test]
    fn unrelated_icons_are_never_read_even_when_a_set_is_missing_its_last_slot() {
        let other = Group {
            types: &["org.mdl"],
            icon: &[0xf7; 4096],
            ..pid(&[C])
        };
        let mut source = Guarded(Cursor::new(encode(&[pid(&[A]), other]).unwrap()));
        let mut out = Capture::default();
        discover(
            &request(json!({
                "credentials":[
                    {"id":"md","format":"mso_mdoc","meta":{"doctype_value":"org.mdl"}},
                    {"id":"none","format":"dc+sd-jwt"},
                    {"id":"pid","format":"mso_mdoc","meta":{"doctype_value":"eu.pid"}}
                ],
                "credential_sets":[{"options":[["md","none"],["pid"]]}]
            })),
            &mut source,
            &mut out,
        )
        .unwrap();
        assert_eq!(out.0.len(), 1);
        assert_eq!(out.0[0].0, A.token());
    }

    #[test]
    fn excessive_combinations_force_a_fresh_chooser() {
        let credentials: Vec<_> = (0..10).map(|id| json!({"id":id.to_string()})).collect();
        let sets: Vec<_> = (0..10)
            .map(|id| json!({"options":[[id.to_string()]], "required":false}))
            .collect();
        let query = request(json!({"credentials":credentials,"credential_sets":sets}));
        let mut out = Capture::default();
        discover(
            &query,
            &mut Cursor::new(encode(&[pid(&[A])]).unwrap()),
            &mut out,
        )
        .unwrap();
        assert!(!out.0.is_empty());
        assert!(out.0.iter().all(|(_, d)| d["wallet_only"] == true));
    }

    #[test]
    fn incompatible_or_truncated_snapshots_never_emit_a_partial_result() {
        let valid = encode(&[pid(&[A, B])]).unwrap();
        let query = request(json!({"credentials":[{"id":"pid","format":"mso_mdoc"}]}));
        let mut incompatible = valid.clone();
        incompatible[3] ^= 1;
        for blob in [&incompatible[..], &valid[..valid.len() - 1], &valid[..5]] {
            let mut out = Capture::default();
            assert_eq!(
                discover(&query, &mut Cursor::new(blob), &mut out),
                Err(Error::InvalidSnapshot)
            );
            assert!(out.0.is_empty());
        }
    }
}
