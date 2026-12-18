// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The store's credentials as the core reads them: the seven OpenID4VP 1.0 DCQL examples
//! (`siros-openid4vp/tests/data/spec_vectors`) answered as §6.1 to §6.4 and §7 state, issuer
//! admission by the trust store (§6.1.1), the least-used instance of a batch (C5), the legacy
//! `vc+sd-jwt` typ presented, another typ unusable beside a credential that registers, and an SCA
//! attestation's TS12 metadata that siros-ts12 cannot write.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use engine_host_match::{
    register, state_wallet, store_wallet, Binding, Change, Documents, Inventory, Projection,
    ProjectionError, Provisioned, Refusal, RefusedForm, Registrar, Registration, Resolved,
    StatusCheck, StoreCredential, Unavailable,
};
use engine_ports::RegisteredCredential;
use serde_json::{json, Value};
use siros_mdoc::{DeviceMac, TestDeviceMac};
use siros_openid4vp::claims::{Claims, Step};
use siros_openid4vp::host::Timestamp;
use siros_openid4vp::host::{Haip, Platform, RequestDecryption};
use siros_openid4vp::ids::CredentialType;
use siros_openid4vp::ids::{AuthorityType, AuthorityValue, CredentialId, DocumentKey, FormatId};
use siros_openid4vp::json::Node;
use siros_openid4vp::matching::{Accepted, Match};
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::wallet::{Credential, Document, Facts, HeldAuthority, Holder, Wallet};
use siros_sdjwt::RegistrationError;
use siros_syntax::{Entry, Keyed};
use siros_testkit::fixtures::{
    answer_first, env, openid4vp, parameters, request_of, spec_vector, unsigned, NONCE,
};
use siros_testkit::sd_jwt_reading::{read, Read};
use siros_testkit::x509::{ca_root, certificate, point, Leaf};
use siros_testkit::{render, TestHaip, TestPlatform, TestRequestDecryption};
use siros_trust::TrustStore;
use siros_ts12::ComposeError;
use siros_wallet_state::WalletState;

/// A credential the wallet holds: its label, its format, its type and its claims.
struct Held {
    label: &'static str,
    mdoc: bool,
    kind: &'static str,
    values: &'static str,
}

/// One example: its file, the wallet, and what each credential answers.
struct Row {
    vector: &'static str,
    wallet: &'static [Held],
    answers: &'static [(
        &'static str,
        &'static str,
        &'static [&'static [&'static str]],
    )],
}

const IDC: &str = "https://credentials.example.com/identity_credential";
const MVRC: &str = "org.iso.7367.1.mVRC";
const MDL: &str = "org.iso.18013.5.1.mDL";

const TABLE: [Row; 7] = [
    // §6.4.1: without claim_sets, the one option holds every claim.
    Row {
        vector: "simple",
        wallet: &[
            Held {
                label: "answers",
                mdoc: false,
                kind: IDC,
                values: r#"{"family_name": "Doe", "given_name": "Jane", "address": {"street_address": "Main St 1", "locality": "Berlin"}}"#,
            },
            Held {
                label: "other-type",
                mdoc: false,
                kind: "https://other.example/credential",
                values: r#"{"family_name": "Doe", "given_name": "Jane", "address": {"street_address": "Main St 1"}}"#,
            },
            Held {
                label: "lacks-claim",
                mdoc: false,
                kind: IDC,
                values: r#"{"family_name": "Doe", "given_name": "Jane", "address": {"locality": "Berlin"}}"#,
            },
        ],
        answers: &[(
            "answers",
            "my_credential",
            &[&[
                r#"["family_name"]"#,
                r#"["given_name"]"#,
                r#"["address","street_address"]"#,
            ]],
        )],
    },
    // §7.2: an mdoc path is a name space and an element identifier.
    Row {
        vector: "simple_mdoc",
        wallet: &[
            Held {
                label: "answers",
                mdoc: true,
                kind: MVRC,
                values: r#"{"org.iso.7367.1": {"vehicle_holder": "Jane Doe"}, "org.iso.18013.5.1": {"given_name": "Jane"}}"#,
            },
            Held {
                label: "other-type",
                mdoc: true,
                kind: MDL,
                values: r#"{"org.iso.7367.1": {"vehicle_holder": "Jane Doe"}, "org.iso.18013.5.1": {"given_name": "Jane"}}"#,
            },
            Held {
                label: "lacks-claim",
                mdoc: true,
                kind: MVRC,
                values: r#"{"org.iso.7367.1": {"vehicle_holder": "Jane Doe"}, "org.iso.18013.5.1": {"family_name": "Doe"}}"#,
            },
        ],
        answers: &[(
            "answers",
            "my_credential",
            &[&[
                r#"["org.iso.7367.1","vehicle_holder"]"#,
                r#"["org.iso.18013.5.1","given_name"]"#,
            ]],
        )],
    },
    // §6.1: each query matches by its own format and meta.
    Row {
        vector: "multi_credentials",
        wallet: &[
            Held {
                label: "answers-pid",
                mdoc: false,
                kind: IDC,
                values: r#"{"given_name": "Jane", "family_name": "Doe", "address": {"street_address": "Main St 1"}}"#,
            },
            Held {
                label: "answers-mdl",
                mdoc: true,
                kind: MVRC,
                values: r#"{"org.iso.7367.1": {"vehicle_holder": "Jane Doe"}, "org.iso.18013.5.1": {"given_name": "Jane"}}"#,
            },
            Held {
                label: "other-type",
                mdoc: true,
                kind: MDL,
                values: r#"{"org.iso.7367.1": {"vehicle_holder": "Jane Doe"}, "org.iso.18013.5.1": {"given_name": "Jane"}}"#,
            },
            Held {
                label: "lacks-claim",
                mdoc: false,
                kind: IDC,
                values: r#"{"given_name": "Jane", "family_name": "Doe"}"#,
            },
        ],
        answers: &[
            (
                "answers-pid",
                "pid",
                &[&[
                    r#"["given_name"]"#,
                    r#"["family_name"]"#,
                    r#"["address","street_address"]"#,
                ]],
            ),
            (
                "answers-mdl",
                "mdl",
                &[&[
                    r#"["org.iso.7367.1","vehicle_holder"]"#,
                    r#"["org.iso.18013.5.1","given_name"]"#,
                ]],
            ),
        ],
    },
    // §6.2: credential_sets choose among queries; each query still matches by §6.1 and §6.4.
    Row {
        vector: "credentials_alternatives",
        wallet: &[
            Held {
                label: "answers",
                mdoc: false,
                kind: IDC,
                values: r#"{"given_name": "Jane", "family_name": "Doe", "address": {"street_address": "Main St 1"}}"#,
            },
            Held {
                label: "other-type",
                mdoc: false,
                kind: "https://unknown.example/pid",
                values: r#"{"given_name": "Jane", "family_name": "Doe", "address": {"street_address": "Main St 1"}}"#,
            },
            Held {
                label: "lacks-claim",
                mdoc: false,
                kind: IDC,
                values: r#"{"given_name": "Jane", "address": {"street_address": "Main St 1"}}"#,
            },
        ],
        answers: &[(
            "answers",
            "pid",
            &[&[
                r#"["given_name"]"#,
                r#"["family_name"]"#,
                r#"["address","street_address"]"#,
            ]],
        )],
    },
    // §6.4.1: claim_sets are the options, in the Verifier's order; a credential answers each option
    // whose claims it holds.
    Row {
        vector: "claims_alternatives",
        wallet: &[
            Held {
                label: "answers",
                mdoc: false,
                kind: IDC,
                values: r#"{"family_name": "Doe", "postal_code": "90210", "locality": "Berlin", "region": "BE", "date_of_birth": "1990-01-01"}"#,
            },
            Held {
                label: "other-type",
                mdoc: false,
                kind: "https://other.example/credential",
                values: r#"{"family_name": "Doe", "postal_code": "90210", "locality": "Berlin", "region": "BE", "date_of_birth": "1990-01-01"}"#,
            },
            Held {
                label: "lacks-claim",
                mdoc: false,
                kind: IDC,
                values: r#"{"family_name": "Doe", "postal_code": "90210", "region": "BE", "date_of_birth": "1990-01-01"}"#,
            },
        ],
        answers: &[
            (
                "answers",
                "pid",
                &[
                    &[
                        r#"["family_name"]"#,
                        r#"["locality"]"#,
                        r#"["region"]"#,
                        r#"["date_of_birth"]"#,
                    ],
                    &[
                        r#"["family_name"]"#,
                        r#"["postal_code"]"#,
                        r#"["date_of_birth"]"#,
                    ],
                ],
            ),
            (
                "lacks-claim",
                "pid",
                &[&[
                    r#"["family_name"]"#,
                    r#"["postal_code"]"#,
                    r#"["date_of_birth"]"#,
                ]],
            ),
        ],
    },
    // §6.3: a claim with values matches when a selected value equals one of them.
    Row {
        vector: "value_matching_simple",
        wallet: &[
            Held {
                label: "answers",
                mdoc: false,
                kind: IDC,
                values: r#"{"family_name": "Doe", "given_name": "Jane", "address": {"street_address": "Main St 1"}, "postal_code": "90211"}"#,
            },
            Held {
                label: "other-type",
                mdoc: false,
                kind: "https://other.example/credential",
                values: r#"{"family_name": "Doe", "given_name": "Jane", "address": {"street_address": "Main St 1"}, "postal_code": "90210"}"#,
            },
            Held {
                label: "lacks-claim",
                mdoc: false,
                kind: IDC,
                values: r#"{"family_name": "Doe", "given_name": "Jane", "address": {"street_address": "Main St 1"}}"#,
            },
            Held {
                label: "other-value",
                mdoc: false,
                kind: IDC,
                values: r#"{"family_name": "Smith", "given_name": "Jane", "address": {"street_address": "Main St 1"}, "postal_code": "90210"}"#,
            },
        ],
        answers: &[(
            "answers",
            "my_credential",
            &[&[
                r#"["family_name"]"#,
                r#"["given_name"]"#,
                r#"["address","street_address"]"#,
                r#"["postal_code"]"#,
            ]],
        )],
    },
    // §6.1 and §6.2: each query matches on its own; the optional set adds what the wallet holds.
    Row {
        vector: "complex_mdoc",
        wallet: &[
            Held {
                label: "answers",
                mdoc: true,
                kind: MDL,
                values: r#"{"org.iso.18013.5.1": {"given_name": "Jane", "family_name": "Doe", "portrait": "AAEC", "resident_address": "Main St 1", "resident_country": "DE"}}"#,
            },
            Held {
                label: "other-type",
                mdoc: true,
                kind: MVRC,
                values: r#"{"org.iso.18013.5.1": {"given_name": "Jane", "family_name": "Doe", "portrait": "AAEC", "resident_address": "Main St 1", "resident_country": "DE"}}"#,
            },
            Held {
                label: "lacks-claim",
                mdoc: true,
                kind: MDL,
                values: r#"{"org.iso.18013.5.1": {"given_name": "Jane", "family_name": "Doe", "resident_address": "Main St 1", "resident_country": "DE"}}"#,
            },
        ],
        answers: &[
            (
                "answers",
                "mdl-id",
                &[&[
                    r#"["org.iso.18013.5.1","given_name"]"#,
                    r#"["org.iso.18013.5.1","family_name"]"#,
                    r#"["org.iso.18013.5.1","portrait"]"#,
                ]],
            ),
            (
                "answers",
                "mdl-address",
                &[&[
                    r#"["org.iso.18013.5.1","resident_address"]"#,
                    r#"["org.iso.18013.5.1","resident_country"]"#,
                ]],
            ),
            (
                "lacks-claim",
                "mdl-address",
                &[&[
                    r#"["org.iso.18013.5.1","resident_address"]"#,
                    r#"["org.iso.18013.5.1","resident_country"]"#,
                ]],
            ),
        ],
    },
];

/// 2026-12-10T00:00:00Z, inside the test certificates' and credentials' validity.
const NOW: Timestamp = Timestamp(1_796_860_800);

/// The test issuer's chain: its certificate, which the test root issued, then the root.
fn chain() -> Vec<Vec<u8>> {
    let leaf = Leaf {
        subject: "SIROS test issuer",
        point: point(&[7; 32]).expect("a P-256 scalar"),
        dns: &[],
        uris: &[],
    };
    vec![
        certificate(&leaf).expect("the leaf"),
        ca_root().expect("the root"),
    ]
}

/// The credential `held` as the test issuer issues it, with its chain, in its stored form.
fn stored(held: &Held, chained: bool) -> StoreCredential {
    let keyed = if held.mdoc {
        r#""issuer_alg": -7, "device_alg": -7, "device_curve": "P-256""#
    } else {
        r#""alg": "ES256", "key_alg": "ES256""#
    };
    let view = Node::parse(&format!(
        r#"{{"type": "{}", "metadata": {{}}, "values": {}, {keyed}}}"#,
        held.kind, held.values
    ))
    .expect("a view")
    .into_owned();
    let chain = if chained { chain() } else { Vec::new() };
    let (format, data) = if held.mdoc {
        let issued = siros_testkit::issuer::issue_chained(&view, &chain).expect("an mdoc");
        ("mso_mdoc", URL_SAFE_NO_PAD.encode(issued))
    } else if chained {
        let issued = siros_testkit::sd_jwt_issuer::issue_chained(&view, &chain);
        ("dc+sd-jwt", issued.expect("an SD-JWT"))
    } else {
        let issued = siros_testkit::sd_jwt_issuer::issue(&view);
        ("dc+sd-jwt", issued.expect("an SD-JWT"))
    };
    StoreCredential {
        store_id: held.label.to_owned(),
        format: format.to_owned(),
        data,
        binding_kid: Some(format!("key-{}", held.label)),
    }
}

/// The credentials of a projection in which every credential registers.
fn every(projection: Projection) -> Vec<RegisteredCredential> {
    assert!(
        projection.unusable.is_empty(),
        "every credential registers: {:?}",
        projection.unusable
    );
    projection.credentials
}

/// The documents of a registration, decoded as the engine decodes them.
fn documents(registered: &RegisteredCredential) -> Vec<(String, Vec<u8>)> {
    registered
        .documents
        .iter()
        .map(|document| {
            let bytes = URL_SAFE_NO_PAD
                .decode(&document.content)
                .expect("base64url");
            (document.key.clone(), bytes)
        })
        .collect()
}

/// The core's credential of a registration the projection wrote, over its decoded `documents`:
/// what the engine reads from the `request_wallet` answer.
fn credential<'a>(
    registered: &'a RegisteredCredential,
    documents: &'a [(String, Vec<u8>)],
) -> Credential<'a> {
    let authorities = registered
        .authorities
        .iter()
        .map(|held| HeldAuthority {
            kind: AuthorityType::parse(held.kind.as_str()).expect("a type"),
            values: held
                .values
                .iter()
                .map(|value| AuthorityValue::parse(value.as_str()).expect("a value"))
                .collect(),
        })
        .collect();
    let holder = if registered.bound {
        Holder::Bound
    } else {
        Holder::Unbound
    };
    Credential::new(
        CredentialId::parse(registered.id.as_str()).expect("an id"),
        FormatId::parse(registered.format.as_str()).expect("a format"),
        registered.view.as_bytes(),
        documents
            .iter()
            .map(|(key, content)| Document {
                key: DocumentKey::parse(key.as_str()).expect("a key"),
                content,
            })
            .collect(),
        Facts::new(holder, authorities).expect("facts"),
    )
    .expect("a credential")
}

siros_testkit::test_host! {
    /// The host of the core path's formats: each module a test double.
    #[derive(Debug, Clone, Default)]
    struct FormatsHost {
        handles { platform: TestPlatform => Platform }
        zero_sized { TestHaip => Haip, TestRequestDecryption => RequestDecryption }
        optional { TestDeviceMac => DeviceMac }
        lacks {}
    }
}

/// The registry of the core path's formats, SD-JWT VC and mdoc, over the test host.
fn registry() -> Registry<FormatsHost> {
    let mut builder = Registry::<FormatsHost>::builder();
    openid4vp(&mut builder);
    builder.format(siros_sdjwt::SdJwtVc::new().expect("SD-JWT VC"));
    builder.format(siros_mdoc::Mdoc::new().expect("mdoc"));
    builder.build().expect("the registry")
}

/// A claims path pointer as JSON text.
fn path_text(steps: &[Step<'_>]) -> String {
    let steps: Vec<Value> = steps
        .iter()
        .map(|step| match step {
            Step::Key(name) => json!(name),
            Step::Index(at) => json!(at.position()),
            Step::All => Value::Null,
            Step::Beyond(number) => json!(number.text()),
        })
        .collect();
    Value::Array(steps).to_string()
}

/// The core's wallet over the registrations and their decoded `documents`.
fn held<'a>(
    registered: &'a [RegisteredCredential],
    documents: &'a [Vec<(String, Vec<u8>)>],
) -> Wallet<'a> {
    Wallet::new(
        registered
            .iter()
            .zip(documents)
            .map(|(registered, documents)| credential(registered, documents))
            .collect(),
    )
    .expect("the wallet")
}

/// For the DCQL query `dcql` over the registrations: each credential's answered queries with the
/// claims paths of each option it answers, sorted within an option.
fn answered(
    dcql: &str,
    extra: &str,
    registered: &[RegisteredCredential],
) -> Vec<(String, String, Vec<Vec<String>>)> {
    let text = parameters(dcql, extra);
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("the request");
    let registry = registry();
    let accepted = Accepted::new(&request, &registry).expect("accepted");
    let decoded: Vec<Vec<(String, Vec<u8>)>> = registered.iter().map(documents).collect();
    let wallet = held(registered, &decoded);
    let env = env(&["en"], Vec::new()).expect("env");
    let context = render::Language::English.shared().expect("the test app");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("the match");
    let mut out = Vec::new();
    for (index, query) in request.indexed_queries() {
        let claims = Claims::parse(query.object()).expect("claims");
        for candidate in matched.candidates(index) {
            let options = candidate
                .options
                .iter()
                .map(|option| {
                    let mut paths: Vec<String> = claims
                        .items(*option)
                        .expect("the option's items")
                        .iter()
                        .map(|item| path_text(claims.claim(*item).expect("a claim").path().steps()))
                        .collect();
                    paths.sort();
                    paths
                })
                .collect();
            out.push((
                candidate.credential.id.to_string(),
                query.id().to_string(),
                options,
            ));
        }
    }
    out.sort();
    out
}

/// The presentation the core gives the DCQL query `dcql`'s query `query` over the registrations,
/// the default plan consented, as a Verifier reads it (RFC 9901 §7.2).
fn presented(dcql: &str, query: &str, registered: &[RegisteredCredential]) -> Read {
    let text = parameters(dcql, "");
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("the request");
    let decoded: Vec<Vec<(String, Vec<u8>)>> = registered.iter().map(documents).collect();
    let token = answer_first(
        &request,
        &held(registered, &decoded),
        &registry(),
        &env(&["en"], Vec::new()).expect("env"),
        render::Language::English.shared().expect("the test app"),
        &FormatsHost::default(),
    )
    .expect("the response");
    let token = Node::parse(&token).expect("vp_token");
    let presentation = token
        .get(query)
        .and_then(Node::as_array)
        .and_then(|presentations| presentations.first())
        .and_then(Node::as_str)
        .expect("a presentation that is a string (OpenID4VP §8.1)");
    read(presentation).expect("a presentation a Verifier takes")
}

/// The table's answers in [`answered`]'s form.
fn expected(row: &Row) -> Vec<(String, String, Vec<Vec<String>>)> {
    let mut out: Vec<_> = row
        .answers
        .iter()
        .map(|(label, query, options)| {
            let options = options
                .iter()
                .map(|paths| {
                    let mut paths: Vec<String> = paths
                        .iter()
                        .map(|path| {
                            serde_json::from_str::<Value>(path)
                                .expect("a path")
                                .to_string()
                        })
                        .collect();
                    paths.sort();
                    paths
                })
                .collect();
            ((*label).to_owned(), (*query).to_owned(), options)
        })
        .collect();
    out.sort();
    out
}

/// D-2: over the store's credentials, the core answers each DCQL example as the hand table
/// states.
#[test]
fn the_store_answers_the_dcql_examples_as_the_specification_states() {
    let trust = TrustStore::parse("[]").expect("the empty store");
    let provisioned = Provisioned {
        trust: &trust,
        now: NOW,
    };
    for row in &TABLE {
        let store: Vec<StoreCredential> =
            row.wallet.iter().map(|held| stored(held, true)).collect();
        let registered = every(store_wallet(&store, provisioned));
        let dcql = spec_vector(row.vector).expect("a published vector");
        assert_eq!(
            answered(&dcql, "", &registered),
            expected(row),
            "{}",
            row.vector
        );
    }
}

/// The same ES256 algorithm can describe both P-256 and brainpoolP256r1 (B.2.4).
#[test]
fn the_document_signer_key_selects_the_fully_specified_algorithm() {
    let mdl = Held {
        label: "mdl",
        mdoc: true,
        kind: MDL,
        values: r#"{"org.iso.18013.5.1":{"family_name":"Doe"}}"#,
    };
    let trust = TrustStore::parse("[]").unwrap();
    let registered = every(store_wallet(
        &[stored(&mdl, true)],
        Provisioned {
            trust: &trust,
            now: NOW,
        },
    ));
    let dcql = json!({"credentials": [{
        "id":"licence", "format":"mso_mdoc", "meta":{"doctype_value":MDL},
        "claims":[{"path":["org.iso.18013.5.1","family_name"],"intent_to_retain":false}]
    }]})
    .to_string();
    for (alg, count) in [(-7, 1), (-9, 1), (-265, 0)] {
        let metadata = json!({"vp_formats_supported":{"mso_mdoc":{"issuerauth_alg_values":[alg]}}});
        let extra = format!(r#""client_metadata":{metadata}"#);
        assert_eq!(answered(&dcql, &extra, &registered).len(), count, "{alg}");
    }
}

/// TR3: a query's `trusted_authorities` admits the credential whose issuer chain has a path to
/// the trust store's entry of that authority, and no other (OpenID4VP 1.0 §6.1.1).
#[test]
fn the_trust_store_admits_the_issuer_a_query_names() {
    let holder = Held {
        label: "chained",
        mdoc: false,
        kind: IDC,
        values: r#"{"given_name": "Jane"}"#,
    };
    let unchained = Held {
        label: "unchained",
        ..holder
    };
    let store = [stored(&holder, true), stored(&unchained, false)];
    let record = json!([{
        "type": "etsi_tl",
        "value": "https://tl.example",
        "certificates": [base64::engine::general_purpose::STANDARD.encode(ca_root().expect("root"))],
    }])
    .to_string();
    let dcql = json!({"credentials": [{
        "id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": [IDC]},
        "trusted_authorities": [{"type": "etsi_tl", "values": ["https://tl.example"]}],
        "claims": [{"path": ["given_name"]}],
    }]})
    .to_string();
    let admitting = TrustStore::parse(&record).expect("the store");
    let registered = every(store_wallet(
        &store,
        Provisioned {
            trust: &admitting,
            now: NOW,
        },
    ));
    let admitted: Vec<String> = answered(&dcql, "", &registered)
        .into_iter()
        .map(|(id, ..)| id)
        .collect();
    assert_eq!(admitted, ["chained"]);
    let empty = TrustStore::parse("[]").expect("the empty store");
    let registered = every(store_wallet(
        &store,
        Provisioned {
            trust: &empty,
            now: NOW,
        },
    ));
    assert!(
        answered(&dcql, "", &registered).is_empty(),
        "an empty store admits no issuer"
    );
}

fn for_inventory(source: StoreCredential) -> engine_ports::StoredCredential {
    engine_ports::StoredCredential {
        id: source.store_id,
        format: source.format,
        data: source.data,
        key_id: source.binding_kid,
        type_metadata: None,
        extends: Vec::new(),
        issuer_display: None,
        configuration: None,
        response: None,
    }
}

fn issuer_trust_list() -> String {
    json!([{
        "type":"etsi_tl","value":"https://tl.example",
        "certificates":[base64::engine::general_purpose::STANDARD.encode(ca_root().unwrap())],
    }])
    .to_string()
}

/// A selection must stop working when the backing instance or its ability to sign goes away.
#[test]
fn a_cached_selection_requires_the_current_instance_key_status_and_time() {
    let source = Held {
        label: "held",
        mdoc: true,
        kind: "org.iso.18013.5.1.mDL",
        values: r#"{"org.iso.18013.5.1":{"family_name":"Doe"}}"#,
    };
    let mut record = for_inventory(stored(&source, true));
    let now = Registrar::new(None, NOW.0 as i64).unwrap();
    let mut inventory = Inventory::default();
    let docs = Documents::default();
    inventory
        .replace(std::slice::from_ref(&record), &docs)
        .unwrap();
    assert_eq!(inventory.update(&record, &docs).unwrap(), Change::Unchanged);
    let held = inventory.get("held").unwrap();
    held.forms(&now, |binding| {
        assert!(matches!(
            binding,
            Binding::Signature {
                key_id: "key-held",
                algorithm: "ES256"
            }
        ));
        Ok(())
    })
    .unwrap();
    let admitted = Registrar::new(Some(&issuer_trust_list()), NOW.0 as i64).unwrap();
    let trusted = |registrar: &Registrar| {
        held.forms(registrar, |_| Ok(()))
            .unwrap()
            .credential
            .authorities
            .iter()
            .any(|a| a.kind == "etsi_tl")
    };
    assert!(trusted(&admitted));
    assert!(!trusted(&now));
    for reason in [
        Unavailable::Suspended,
        Unavailable::Revoked,
        Unavailable::StatusUnknown,
        Unavailable::KeyUnavailable,
    ] {
        assert!(
            matches!(held.forms(&now, |_| Err(reason)), Err(Refusal::Unavailable(r)) if r == reason)
        );
    }
    let expired = Registrar::new(None, 1_798_761_600).unwrap();
    assert!(matches!(
        held.forms(&expired, |_| Ok(())),
        Err(Refusal::OutsideValidity)
    ));
    let reviewed = held.revision();
    assert!(reviewed.matches(&record, &docs));
    record.key_id = Some("rotated".into());
    assert!(!reviewed.matches(&record, &docs));
    record.key_id = None;
    inventory.update(&record, &docs).unwrap();
    assert!(matches!(
        inventory.get("held").unwrap().forms(&now, |_| Ok(())),
        Err(Refusal::Unavailable(Unavailable::KeyUnavailable))
    ));
    record.data.clear();
    inventory.update(&record, &docs).unwrap();
    assert!(matches!(
        inventory.get("held").unwrap().forms(&now, |_| Ok(())),
        Err(Refusal::Registration(ProjectionError::Mdoc { .. }))
    ));
    inventory.remove("held");
    assert!(inventory.get("held").is_none());
    record = for_inventory(stored(&source, true));
    inventory.update(&record, &docs).unwrap();
    inventory.replace(&[], &docs).unwrap();
    assert!(inventory.get("held").is_none());
    assert!(inventory.replace(&[record.clone(), record], &docs).is_err());
    assert!(inventory.get("held").is_none());
}

/// An inherited type can affect both matching and display. Replacing or withdrawing a
/// parent changes the cached registration even when the issued SD-JWT has not changed.
#[test]
fn a_host_supplied_type_name_cannot_authorize_an_ancestor() {
    let source = Held {
        label: "held",
        mdoc: false,
        kind: IDC,
        values: r#"{"given_name":"Jane"}"#,
    };
    let mut record = for_inventory(stored(&source, false));
    let now = Registrar::new(None, NOW.0 as i64).unwrap();
    let mut inventory = Inventory::default();
    let base = "https://issuer.example/base";
    record.extends.push(base.into());
    record.type_metadata = Some(json!({"vct": IDC,"extends":base}).to_string());
    let missing = |inventory: &Inventory| {
        assert!(
            matches!(inventory.get("held").unwrap().forms(&now, |_| Ok(())),
            Err(Refusal::Registration(ProjectionError::TypeMetadata {
                cause: siros_sdjwt::type_metadata::ResolveError::Missing {vct}, ..
            })) if vct.as_str() == base)
        );
    };
    inventory.update(&record, &Documents::default()).unwrap();
    missing(&inventory);
    for label in ["Personal", "Business"] {
        let bytes =
            serde_json::to_vec(&json!({"vct":base,"display":[{"locale":"en","name":label}]}))
                .unwrap();
        let docs = Documents::new(
            Keyed::new(vec![Entry::new(
                CredentialType::parse(base.to_owned()).unwrap(),
                bytes,
            )])
            .unwrap(),
            Keyed::empty(),
        )
        .unwrap();
        assert_eq!(inventory.update(&record, &docs).unwrap(), Change::Metadata);
        let held = inventory
            .get("held")
            .unwrap()
            .forms(&now, |_| Ok(()))
            .unwrap();
        let view: Value = serde_json::from_str(&held.credential.view).unwrap();
        assert_eq!(view["metadata"]["display"][0]["name"], label);
        assert_eq!(view["extends"], json!([base]));
    }
    inventory.update(&record, &Documents::default()).unwrap();
    missing(&inventory);
}

/// A bad document only excludes its own credential (design, decision 22). The credentials on
/// either side keep their own metadata (SD-JWT VC §8) and the same provisioned issuer facts.
#[test]
fn batch_registration_keeps_documents_and_failures_with_their_own_records() {
    let source = stored(
        &Held {
            label: "held",
            mdoc: false,
            kind: IDC,
            values: r#"{"given_name":"Jane"}"#,
        },
        true,
    );
    let held = |id: &str, metadata: &str| engine_ports::StoredCredential {
        id: id.into(),
        type_metadata: Some(metadata.into()),
        ..for_inventory(source.clone())
    };
    let trust = issuer_trust_list();
    let registrar = Registrar::new(Some(&trust), NOW.0.try_into().unwrap()).unwrap();
    let batch = registrar.project(&[
        held(
            "first",
            r#"{"display":[{"locale":"en","name":"Personal"}]}"#,
        ),
        held("broken", "[]"),
        held("last", r#"{"display":[{"locale":"en","name":"Business"}]}"#),
    ]);
    assert!(matches!(
        batch.unusable.as_slice(),
        [ProjectionError::TypeMetadata { credential, cause: siros_sdjwt::type_metadata::ResolveError::Extension(siros_sdjwt::type_metadata::ExtendError::Shape) }]
            if credential == "broken"
    ));
    let [first, last] = batch.credentials.as_slice() else {
        panic!("both valid credentials register")
    };
    for (form, id, label) in [(first, "first", "Personal"), (last, "last", "Business")] {
        assert_eq!(form.id, id);
        let view: Value = serde_json::from_str(&form.view).unwrap();
        assert_eq!(view["metadata"]["display"][0]["name"], label);
        assert!(form
            .authorities
            .iter()
            .any(|a| a.values.iter().any(|v| v == "https://tl.example")));
    }
}

/// C5: the wallet state registers one instance per batch, the one the fewest presentation
/// records name.
#[test]
fn the_wallet_state_registers_the_least_used_instance_of_each_batch() {
    let held = Held {
        label: "pid",
        mdoc: false,
        kind: IDC,
        values: r#"{"given_name": "Jane"}"#,
    };
    let data = stored(&held, false).data;
    let entry = |id: u64, batch: u64, instance: u64| {
        json!({"credentialId": id, "format": "dc+sd-jwt", "data": data, "kid": "key",
            "instanceId": instance, "batchId": batch, "credentialIssuerIdentifier": "",
            "credentialConfigurationId": ""})
    };
    let record = |used: &[u64]| {
        json!({"presentationId": 1, "transactionId": 1, "data": "", "usedCredentialIds": used,
            "presentationTimestampSeconds": 1_750_000_000, "audience": "https://verifier.example"})
    };
    let mut unavailable = entry(13, 7, 0);
    unavailable["kid"] = json!("lost");
    let mut available = entry(12, 7, 1);
    available["metadata"] = json!([
        {"type":"display","value":[{"locale":"en","name":"Employee"}]},
        {"type":"auxiliary_data","value":[{"opening":"secret"}]}
    ]);
    let state = WalletState::parse(
        &json!({
            "schemaVersion": 4,
            "credentials": [unavailable, entry(11, 7, 2), available, entry(21, 8, 0)],
            "keypairs": [{"kid":"key"}],
            "presentations": [record(&[11]), record(&[11, 21])],
        })
        .to_string(),
    )
    .unwrap_or_else(|_| panic!("the wallet state parses"));
    let trust = TrustStore::parse("[]").expect("the empty store");
    let registered = every(state_wallet(
        &state,
        Provisioned {
            trust: &trust,
            now: NOW,
        },
    ));
    let ids: Vec<&str> = registered.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["12", "21"]);
    let view: Value = serde_json::from_str(&registered[0].view).unwrap();
    assert_eq!(view["metadata"]["display"][0]["name"], "Employee");
    assert!(!registered[0].view.contains("secret"));
}

/// A stored credential whose format names no delivery is unusable, with its reason: `zkp_req`,
/// a presentation format (`zkp_req` §2), and a wallet-state entry whose format is unknown (the
/// empty `format`, privatedata 3.1 §6).
#[test]
fn a_format_that_names_no_delivery_is_unusable() {
    let held = Held {
        label: "pid",
        mdoc: false,
        kind: IDC,
        values: r#"{"given_name": "Jane"}"#,
    };
    let trust = TrustStore::parse("[]").expect("the empty store");
    let provisioned = Provisioned {
        trust: &trust,
        now: NOW,
    };
    let mut credential = stored(&held, false);
    credential.format = "zkp_req".to_owned();
    let projection = store_wallet(std::slice::from_ref(&credential), provisioned);
    assert!(projection.credentials.is_empty());
    assert!(
        matches!(
            projection.unusable.as_slice(),
            [ProjectionError::StoredAsZkpReq { .. }]
        ),
        "{:?}",
        projection.unusable
    );

    let state = WalletState::parse(
        &json!({
            "schemaVersion": 4,
            "credentials": [{"credentialId": 11, "format": "", "data": credential.data, "kid": "key",
                "instanceId": 0, "batchId": 7, "credentialIssuerIdentifier": "",
                "credentialConfigurationId": ""}],
            "keypairs": [],
            "presentations": [],
        })
        .to_string(),
    )
    .unwrap_or_else(|_| panic!("the wallet state parses"));
    let projection = state_wallet(&state, provisioned);
    assert!(projection.credentials.is_empty());
    assert!(
        matches!(
            projection.unusable.as_slice(),
            [ProjectionError::NoFormat { .. }]
        ),
        "{:?}",
        projection.unusable
    );
}

/// SD-JWT VC -28 §2.2.1: the Issuer-signed JWT's `typ` is `dc+sd-jwt`; -18 §2.2.1 accepts the
/// legacy `vc+sd-jwt` too (design, reading 31). From the store and from the wallet state, a legacy
/// credential registers and the core presents it with its Key Binding JWT. Another `typ` makes the
/// credential unusable with `Typ`, and the wallet's other credential registers and presents
/// (design, decision 22).
#[test]
fn the_legacy_typ_registers_and_presents() {
    let view = |kind: &str, name: &str| {
        Node::parse(&format!(
            r#"{{"type": "{kind}", "metadata": {{}}, "values": {{"given_name": "{name}"}}, "alg": "ES256", "key_alg": "ES256"}}"#
        ))
        .expect("a view")
        .into_owned()
    };
    // The wallet's other credential, of a type the typed credential's query does not ask.
    const OTHER: &str = "https://credentials.example.com/other";
    let query = |kind: &str| {
        json!({"credentials": [{
            "id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": [kind]},
            "claims": [{"path": ["given_name"]}],
        }]})
        .to_string()
    };
    let other = siros_testkit::sd_jwt_issuer::issue(&view(OTHER, "John")).expect("an SD-JWT");
    let trust = TrustStore::parse("[]").expect("the empty store");
    let provisioned = Provisioned {
        trust: &trust,
        now: NOW,
    };
    // (the Issuer-signed JWT's typ, whether it registers).
    let rows = [("vc+sd-jwt", true), ("example+sd-jwt", false)];
    for (typ, registers) in rows {
        let data =
            siros_testkit::sd_jwt_issuer::issue_typed(&view(IDC, "Jane"), typ).expect("an SD-JWT");
        let store = [
            StoreCredential {
                store_id: "typed".to_owned(),
                format: "dc+sd-jwt".to_owned(),
                data: data.clone(),
                binding_kid: Some("key".to_owned()),
            },
            StoreCredential {
                store_id: "other".to_owned(),
                format: "dc+sd-jwt".to_owned(),
                data: other.clone(),
                binding_kid: Some("key".to_owned()),
            },
        ];
        // A wallet state names the format of a legacy credential `vc+sd-jwt`.
        let entry = |id: u64, format: &str, data: &str| {
            json!({"credentialId": id, "format": format, "data": data, "kid": "key",
                "instanceId": 0, "batchId": id, "credentialIssuerIdentifier": "",
                "credentialConfigurationId": ""})
        };
        let state = WalletState::parse(
            &json!({
                "schemaVersion": 4,
                "credentials": [entry(1, "vc+sd-jwt", &data), entry(2, "dc+sd-jwt", &other)],
                "keypairs": [{"kid":"key"}],
                "presentations": [],
            })
            .to_string(),
        )
        .unwrap_or_else(|_| panic!("the wallet state parses"));
        let answers = [
            ("store", "typed", "other", store_wallet(&store, provisioned)),
            ("wallet state", "1", "2", state_wallet(&state, provisioned)),
        ];
        for (source, typed, other, projection) in answers {
            let ids: Vec<&str> = projection
                .credentials
                .iter()
                .map(|registered| registered.id.as_str())
                .collect();
            if registers {
                assert_eq!(ids, [typed, other], "{typ} from the {source}");
                assert!(
                    projection.unusable.is_empty(),
                    "{typ} from the {source}: {:?}",
                    projection.unusable
                );
                let read = presented(&query(IDC), "pid", &projection.credentials);
                assert_eq!(
                    read.header.get("typ").and_then(Node::as_str),
                    Some(typ),
                    "{source}: the Issuer-signed JWT as issued"
                );
                assert_eq!(
                    read.claims.get("given_name").and_then(Node::as_str),
                    Some("Jane"),
                    "{source}: the disclosed claim"
                );
                let binding = read.key_binding.expect("RFC 9901 §4.3: a Key Binding JWT");
                assert_eq!(
                    binding.payload.get("nonce").and_then(Node::as_str),
                    Some(NONCE),
                    "{source}: B.3.6: the request's nonce"
                );
            } else {
                assert_eq!(ids, [other], "{typ} from the {source}: the other registers");
                match projection.unusable.as_slice() {
                    [ProjectionError::SdJwt {
                        credential,
                        cause: RegistrationError::Typ,
                    }] if credential == typed => {}
                    unusable => panic!("{typ} from the {source}: unusable {unusable:?}"),
                }
                let read = presented(&query(OTHER), "pid", &projection.credentials);
                assert_eq!(
                    read.claims.get("given_name").and_then(Node::as_str),
                    Some("John"),
                    "{source}: the other credential presents"
                );
            }
        }
    }
}

/// TS12 §4.1: a `claims_uri` names a document the wallet fetches at registration. Type Metadata
/// whose `_uri` member the app did not resolve gives the reserving `ts12` document, which lists
/// no type, and the refusal names the URL (`Forms::refused`). TS12 §3's `category` still
/// makes the credential an SCA attestation, which rb-sca-iban §9 keeps for presentations with
/// transaction data.
#[test]
fn an_sca_attestation_whose_ts12_document_does_not_compose_registers_reserved() {
    const SCA: &str = "https://bank.example/sca/account/1.0";
    const URL: &str = "https://bank.example/sca/claims.json";
    let metadata = format!(
        r#"{{"vct": "{SCA}", "category": "urn:eu:europa:ec:eudi:sua:sca",
            "transaction_data_types": {{"urn:eudi:sca:account_access:1": {{
              "claims_uri": "{URL}",
              "ui_labels": {{"affirmative_action_label": [{{"lang": "en", "value": "Allow"}}]}}}}}}}}"#
    );
    let held = Held {
        label: "sca",
        mdoc: false,
        kind: SCA,
        values: r#"{"iban": "NL91ABNA0417164300"}"#,
    };
    let trust = TrustStore::parse("[]").expect("the empty store");
    let provisioned = Provisioned {
        trust: &trust,
        now: NOW,
    };
    let resolved = Resolved {
        type_metadata: Some(&metadata),
        ..Resolved::default()
    };
    let registration = register(&stored(&held, false), &resolved, provisioned);
    let Some(Registration::Registered(forms)) = &registration else {
        panic!("the attestation registers: {registration:?}");
    };
    let held_documents = documents(&forms.credential);
    let keys: Vec<&str> = held_documents.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(keys, [siros_sdjwt::DOCUMENT, siros_ts12::DOCUMENT]);
    let reserving: Value =
        serde_json::from_slice(&held_documents[1].1).expect("the ts12 document's JSON");
    assert_eq!(
        reserving,
        json!({"transaction_data_types": {}}),
        "the reserving document lists no type"
    );
    let [RefusedForm::Ts12 { credential, cause }] = forms.refused.as_slice() else {
        panic!("the refusal travels: {:?}", forms.refused);
    };
    assert_eq!(credential, "sca");
    assert!(
        matches!(cause, ComposeError::Unfetched { url } if url.ascii() == URL),
        "{cause:?}"
    );
    let resolved = metadata.replace(
        &format!(r#""claims_uri": "{URL}""#),
        r#""claims": [{"path": ["payload", "description"], "display": [{"lang": "en", "label": "Access"}]}]"#,
    );
    let record = stored(&held, false);
    let translated = |input: Resolved<'_>, refusals: usize| {
        let Some(Registration::Registered(forms)) = register(&record, &input, provisioned) else {
            panic!("the SCA attestation registers");
        };
        assert_eq!(forms.refused.len(), refusals);
        assert!(forms.zkp_req.is_none());
        let docs = documents(&forms.credential);
        let [(sd, _), (ts, body)] = docs.as_slice() else {
            panic!("the SD-JWT and its TS12 document");
        };
        assert_eq!(
            (sd.as_str(), ts.as_str()),
            (siros_sdjwt::DOCUMENT, siros_ts12::DOCUMENT)
        );
        serde_json::from_slice::<Value>(body).expect("translated document")
    };
    let expected = translated(
        Resolved {
            type_metadata: Some(&resolved),
            ..Resolved::default()
        },
        0,
    );
    assert!(expected["transaction_data_types"]["urn:eudi:sca:account_access:1"].is_object());
    let mut source = for_inventory(record.clone());
    source.type_metadata = Some(metadata.clone());
    let mut inventory = Inventory::default();
    let now = Registrar::new(None, NOW.0 as i64).unwrap();
    let fetched = Documents::new(
        Keyed::empty(),
        Keyed::new(vec![Entry::new(
            siros_openid4vp::rows::HttpsUrl::parse(URL).unwrap(),
            br#"[{"path":["payload","description"],"display":[{"lang":"en","label":"Access"}]}]"#
                .to_vec(),
        )])
        .unwrap(),
    )
    .unwrap();
    for (docs, translated) in [(&fetched, &expected), (&Documents::default(), &reserving)] {
        inventory.update(&source, docs).unwrap();
        let held = inventory
            .get("sca")
            .unwrap()
            .forms(&now, |_| Ok(()))
            .unwrap();
        let document: Value = serde_json::from_slice(&documents(&held.credential)[1].1).unwrap();
        assert_eq!(&document, translated);
    }
    for input in [
        Resolved {
            configuration: Some(&resolved),
            ..Resolved::default()
        },
        Resolved {
            response: Some(&resolved),
            ..Resolved::default()
        },
        Resolved {
            type_metadata: Some(&metadata),
            configuration: Some(&resolved),
            ..Resolved::default()
        },
        Resolved {
            configuration: Some(&metadata),
            response: Some(&resolved),
            ..Resolved::default()
        },
    ] {
        assert_eq!(translated(input, 0), expected);
    }
    // A source can narrow or replace the allowed set. Invalid definitions
    // reserve the credential even when a lower layer has usable definitions.
    for (response, refusals) in [
        (r#"{"category":"other","transaction_data_types":{}}"#, 0),
        (r#"{"transaction_data_types":null}"#, 1),
        (metadata.as_str(), 1),
    ] {
        let input = Resolved {
            configuration: Some(&resolved),
            response: Some(response),
            ..Resolved::default()
        };
        assert_eq!(translated(input, refusals), reserving);
    }
}

/// A bound credential whose holder key does not read registers as unusable, naming the key: the
/// engine would verify the host's signature under it after the End-User's consent. An mdoc's
/// device key with zero coordinates is no point of P-521 (RFC 9053 §7.1.1; SEC 1 §2.3.4).
#[test]
fn a_holder_key_off_its_curve_is_refused_at_registration() {
    let view = Node::parse(
        r#"{"type": "org.iso.18013.5.1.mDL", "metadata": {}, "values": {"org.iso.18013.5.1": {"given_name": "Jane"}}, "issuer_alg": -7, "device_alg": -36, "device_curve": "P-521"}"#,
    )
    .expect("a view");
    let issued = siros_testkit::issuer::issue_chained(&view, &chain()).expect("an mdoc");
    let stored = StoreCredential {
        store_id: "mdl".to_owned(),
        format: "mso_mdoc".to_owned(),
        data: URL_SAFE_NO_PAD.encode(issued),
        binding_kid: Some("key-mdl".to_owned()),
    };
    let trust = TrustStore::parse("[]").expect("the empty store");
    let registration = register(
        &stored,
        &Resolved::default(),
        Provisioned {
            trust: &trust,
            now: NOW,
        },
    );
    match registration {
        Some(Registration::Unusable(ProjectionError::HolderKey {
            credential,
            cause: engine_host_match::signature::Unverifiable::Key { .. },
        })) => assert_eq!(credential, "mdl"),
        other => panic!("the registration refuses the holder key: {other:?}"),
    }
}

#[test]
fn replacement_does_not_confuse_unknown_status_with_an_absent_declaration() {
    let issuer = "https://issuer.example";
    let uri = "https://issuer.example/list";
    let mut inventory = Inventory::default();
    for (status, expected) in [
        (
            Some(json!({"status_list":{"uri":uri,"idx":1}})),
            Some(StatusCheck::List {
                issuer: issuer.into(),
                uri: uri.into(),
                idx: 1,
            }),
        ),
        (
            Some(json!({"status_list":{"uri":uri,"idx":-1}})),
            Some(StatusCheck::Unknown),
        ),
        (Some(json!(null)), Some(StatusCheck::Unknown)),
        (None, None),
    ] {
        let mut payload = json!({"iss":issuer,"vct":"urn:example:pid"});
        if let Some(value) = status {
            payload["status"] = value;
        }
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"dc+sd-jwt"}"#);
        let payload = URL_SAFE_NO_PAD.encode(payload.to_string());
        let record = serde_json::from_value(json!({
            "id":"a", "format":"dc+sd-jwt", "data":format!("{header}.{payload}.AA~")
        }))
        .unwrap();
        inventory.update(&record, &Documents::default()).unwrap();
        assert_eq!(
            inventory.get("a").unwrap().status_check(),
            expected.as_ref()
        );
    }
}
