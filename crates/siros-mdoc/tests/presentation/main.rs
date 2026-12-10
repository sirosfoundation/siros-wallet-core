//! The mdoc presentation (OpenID4VP 1.0 B.2.5, ISO/IEC 18013-5 §8.3.2.1.2.2, §9.1.3), read as a
//! Verifier reads it: how the device authenticates, as the reference model's check_respond.py
//! states it; OpenID4VP B.2.6's handover examples through the SessionTranscript; the document
//! over seeded random credentials, options and members; and what the plug-in refuses to present.

use std::borrow::Cow;
use std::error::Error as _;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use sha2::{Digest, Sha256};
use siros_mdoc::issuer_signed::IssuedError;
use siros_mdoc::{Handover, Mdoc, SessionTranscript, Thumbprint, TranscriptError};
use siros_openid4vp::arrival::{DcApiProtocol, DcApiProtocols, Received};
use siros_openid4vp::authenticate::PrefixName;
use siros_openid4vp::cbor::{Item, Value, decode, encode};
use siros_openid4vp::host::Usable;
use siros_openid4vp::host::{CoreHost, FormatHost, Haip, Has, PresentError};
use siros_openid4vp::ids::Origin;
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::{Fault, JsonText, Member, MemberValue, Members};
use siros_openid4vp::request::{AgreeableKey, ContentEncryption, KeyAgreement};
use siros_openid4vp::session::Session;
use siros_testkit::TestChoice;
use siros_testkit::cose::cose_encrypt;
use siros_testkit::fixtures::{
    B26_KEY, B26_THUMBPRINT, Held, NONCE, ORIGIN, b26_metadata, parameters, present_option,
    unsigned,
};
use siros_testkit::issuer::issue;
use siros_testkit::probe::{
    Redirect, dc_api as probe_dc_api, read_phase_two, read_redirect_session, read_session,
    sealed_to_b26,
};
use siros_testkit::reading::{ModelHandover, ReadError, Rebuild, model_shape, model_value};

siros_testkit::test_host! {
    /// The core's modules and the device MAC's stand-in.
    #[derive(Default)]
    struct MdocHost {
        handles { platform: siros_testkit::TestPlatform => siros_openid4vp::host::Platform }
        zero_sized {
            siros_testkit::TestHaip => siros_openid4vp::host::Haip,
            siros_testkit::TestRequestDecryption => siros_openid4vp::host::RequestDecryption
        }
        optional {
            siros_mdoc::TestDeviceMac => siros_mdoc::DeviceMac
        }
        lacks {}
    }
}

mod as_written;
mod device_auth;

const P256: &str = r#"{"kty": "EC", "crv": "P-256", "kid": "reader-p256", "x": "AA", "y": "AQ", "use": "enc", "alg": "ECDH-ES"}"#;
const P384: &str = r#"{"kty": "EC", "crv": "P-384", "kid": "reader-p384", "x": "AA", "y": "AQ"}"#;

/// The presentation of a registration for a query object, with the Verifier's client metadata
/// and the members, over a session sealed to B.2.6's key when `sealed`: the JSON string B.2.5
/// names.
fn present(
    query: &str,
    client_metadata: &str,
    held: &Held,
    members: Vec<(Member, MemberValue)>,
    sealed: bool,
) -> Result<Node<'static>, Fault> {
    present_over(
        &MdocHost::default(),
        query,
        client_metadata,
        held,
        members,
        sealed,
    )
    .map_err(|failed| match failed {
        PresentError::Fault(fault) => fault,
        PresentError::Failed { reason } => panic!("{reason}"),
    })
}

/// [`present`] over a host.
fn present_over<H>(
    host: &H,
    query: &str,
    client_metadata: &str,
    held: &Held,
    members: Vec<(Member, MemberValue)>,
    sealed: bool,
) -> Result<Node<'static>, PresentError>
where
    H: CoreHost + Has<dyn Haip> + 'static,
    Mdoc: FormatHost<H>,
{
    let (client_metadata, choice) = if sealed {
        sealed_to_b26(client_metadata).expect("B.2.6's key")
    } else {
        (client_metadata.to_owned(), TestChoice::Plain)
    };
    let text = parameters(
        &format!(r#"{{"credentials": [{query}]}}"#),
        &format!(r#""client_metadata":{client_metadata}"#),
    );
    let received = unsigned(&text).expect("received");
    let held = held.clone();
    read_phase_two(
        &received,
        "mso_mdoc",
        probe_dc_api(choice),
        host,
        move |phase_two| {
            let format = Mdoc::new().expect("format");
            let parsed = FormatHost::<H>::answer(&format, phase_two.query, phase_two.context)
                .expect("query");
            let credential = held.credential().expect("credential");
            let presentation = present_option(
                parsed.as_ref(),
                Usable::checked(&credential),
                0,
                &Members::new(members).expect("members"),
                phase_two.session,
                phase_two.host,
                |ask| siros_testkit::TestHaip.sign(ask),
            )?;
            Ok(Node::parse(presentation.as_str())
                .expect("JSON")
                .into_owned())
        },
    )
    .expect("the flow reaches the format")
}

/// The registration of a view with its issued IssuerSigned.
fn issued(view: &str) -> Held {
    Held::new("c", "mso_mdoc", view)
        .with_issued()
        .expect("issued")
}

/// The registration of a view with the IssuerSigned issued for another view.
fn issued_for(view: &str, issued: &str) -> Held {
    let mut held = Held::new("c", "mso_mdoc", view);
    held.documents = vec![(
        "mso_mdoc".to_owned(),
        issue(&Node::parse(issued).expect("view")).expect("issued"),
    )];
    held
}

/// The DeviceResponse in the model's shape, its device authentication as the stand-in wrote it.
fn read(presentation: &Node<'_>) -> Node<'static> {
    model_shape(presentation, None).expect("a DeviceResponse")
}

const QUERY: &str =
    r#"{"id": "q", "format": "mso_mdoc", "meta": {"doctype_value": "org.example.card"}}"#;

fn view(device_alg: i64, device_curve: &str) -> String {
    format!(
        r#"{{"type": "org.example.card", "metadata": {{}}, "values": {{}}, "issuer_alg": -7, "issuer_curve": "P-256", "device_alg": {device_alg}, "device_curve": "{device_curve}"}}"#
    )
}

fn document(read: &Node<'_>) -> Node<'static> {
    read.get("documents")
        .and_then(Node::as_array)
        .and_then(|documents| documents.first())
        .cloned()
        .expect("document")
        .into_owned()
}

/// The document's device authentication: its mode, and the Verifier key a MAC was agreed with.
fn device_auth(read: &Node<'_>) -> (String, Option<String>) {
    let document = document(read);
    let auth = document
        .get("deviceSigned")
        .and_then(|signed| signed.get("deviceAuth"))
        .and_then(Node::as_object)
        .expect("deviceAuth");
    let [only] = auth.members() else {
        panic!("one device authentication");
    };
    let proof = only.value.as_str().expect("proof");
    let reader =
        (only.name == "deviceMac").then(|| proof.split(':').nth(2).expect("kid").to_owned());
    (only.name.to_string(), reader)
}

fn rebuild(handover: &ModelHandover) -> Rebuild<'_> {
    Rebuild {
        handover,
        credential: "c",
        device_alg: -7,
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

// OpenID4VP 1.0 B.2.6.1 and B.2.6.2's example values and hex, as the specification prints them.
const KA_NONCE: &str = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA";
const KA1: &str = "4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047";
const KA2: &str = "847818783530395f73616e5f646e733a6578616d706c652e636f6d782b6578633767
426b786a7831726463397564527276654b7653734a4971383061766c58654c486847
7771744158204283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6
bd669047781c68747470733a2f2f6578616d706c652e636f6d2f726573706f6e7365";
const KA3: &str = "82714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494c
efdd9d95240d254b046b11b68013722aad38ac";
const KA4: &str = "83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8e
ed494cefdd9d95240d254b046b11b68013722aad38ac";
const KA5: &str = "83f6f682764f70656e4944345650444341504948616e646f7665725820fbece366f4
212f9762c74cfdbf83b8c69e371d5d68cea09cb4c48ca6daab761a";

/// The transcript of a session B.2.6's examples bind.
fn b26_transcript(session: &Session<'_>) -> SessionTranscript {
    SessionTranscript::of(&Handover::of(session).expect("handover")).expect("transcript")
}

#[test]
fn the_session_transcript_reproduces_the_b_2_6_examples() {
    let key = Node::parse(B26_KEY).expect("jwk");
    let key = AgreeableKey::of(&key).expect("agreeable");
    assert_eq!(
        Thumbprint::of(&key)
            .expect("an EC key")
            .as_bytes()
            .as_slice(),
        unhex(KA1),
        "KA1"
    );
    let metadata = b26_metadata().expect("B.2.6's key");
    let choice = TestChoice::Key {
        place: 0,
        enc: ContentEncryption::A128GCM,
    };
    let redirect = read_redirect_session(
        Redirect {
            client_id: "x509_san_dns:example.com",
            response_uri: "https://example.com/response",
            nonce: KA_NONCE,
            client_metadata: metadata.get(),
        },
        siros_syntax::checked!(PrefixName, "x509_san_dns"),
        choice,
        b26_transcript,
    )
    .expect("the route of B.2.6.1's request");
    let Value::Array(items) = decode(redirect.as_bytes()).unwrap() else {
        panic!("an array")
    };
    // KA3: the handover; KA2: its hash is SHA-256 of B.2.6.1's OpenID4VPHandoverInfo.
    assert_eq!(encode(&items[2]).unwrap(), unhex(KA3), "KA3");
    let Value::Array(handover) = &items[2] else {
        panic!("an array")
    };
    assert_eq!(
        handover[1],
        Value::Bytes(Sha256::digest(unhex(KA2)).to_vec()),
        "KA2"
    );
    assert_eq!(redirect.as_bytes(), unhex(KA4), "KA4");
    let parameters = format!(
        r#"{{"response_type":"vp_token","response_mode":"dc_api","nonce":"{KA_NONCE}","client_metadata":{},"dcql_query":{{"credentials":[{{"id":"q","format":"mso_mdoc"}}]}}}}"#,
        metadata.get()
    );
    let received = Received::dc_api(
        DcApiProtocol::Unsigned.as_str(),
        &parameters,
        Origin::parse("https://example.com").unwrap(),
        &DcApiProtocols::ALL,
    )
    .unwrap();
    let dc_api = read_session(&received, probe_dc_api(choice), b26_transcript)
        .expect("the route of B.2.6.2's request");
    assert_eq!(dc_api.as_bytes(), unhex(KA5), "KA5");
}

/// A transcript a Verifier holds is one CBOR data item, an array of three (ISO/IEC 18013-5
/// §9.1.5.1): B.2.6.2's is accepted, and one fixture per rule is refused (RFC 8949 §3).
#[test]
fn a_held_transcript_is_one_array_of_three() {
    assert_eq!(
        SessionTranscript::decode(unhex(KA5))
            .ok()
            .map(|held| held.as_bytes().to_vec()),
        Some(unhex(KA5))
    );
    let mut trailing = unhex(KA5);
    trailing.push(0xf6);
    let refused = [
        (trailing, "cbor"),
        (vec![0x83, 0xf6, 0xf6], "cbor"),
        (vec![0x82, 0xf6, 0xf6], "items"),
        (vec![0xa0], "items"),
    ];
    for (bytes, rule) in refused {
        let got = match SessionTranscript::decode(bytes.clone()) {
            Err(TranscriptError::Cbor(_)) => "cbor",
            Err(TranscriptError::Items) => "items",
            Ok(_) => "accepted",
        };
        assert_eq!(got, rule, "{bytes:02x?}");
    }
}

/// RFC 8037 A.3: the thumbprint of an OKP key covers `crv`, `kty` and `x` alone.
#[test]
fn an_okp_thumbprint_follows_rfc_8037_a_3() {
    let key = Node::parse(
        r#"{"kty": "OKP", "crv": "Ed25519", "kid": "k", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
    )
    .expect("jwk");
    let key = AgreeableKey::of(&key).expect("agreeable");
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Thumbprint::of(&key).expect("an OKP key").as_bytes()),
        "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    );
}

#[test]
fn the_device_authenticates_the_rebuilt_device_authentication() {
    // A device signature and a device MAC, each read by a Verifier that rebuilds
    // DeviceAuthentication from the handover with B.2.6's thumbprint of the key the session is
    // sealed to; another thumbprint or nonce is refused.
    let members = || {
        vec![(
            Member::element("urn:paso:sca:1", "jti"),
            MemberValue::Text("it's".to_owned()),
        )]
    };
    let mac = r#"{"jwks":{"keys":[REPLACE]},"vp_formats_supported":{"mso_mdoc":{"deviceauth_alg_values":[-65537]}}}"#
        .replace("REPLACE", P256);
    let held = issued(&view(-7, "P-256"));
    for (metadata, expected) in [("{}", "deviceSignature"), (mac.as_str(), "deviceMac")] {
        let presentation = present(QUERY, metadata, &held, members(), true).expect("presentation");
        let handover = ModelHandover {
            origin: ORIGIN.to_owned(),
            nonce: NONCE.to_owned(),
            thumbprint: Some(unhex(B26_THUMBPRINT).try_into().unwrap()),
        };
        let read = model_shape(&presentation, Some(rebuild(&handover))).expect("covered");
        assert_eq!(device_auth(&read).0, expected);
        for wrong in [
            ModelHandover {
                thumbprint: None,
                ..handover.clone()
            },
            ModelHandover {
                nonce: format!("{NONCE}x"),
                ..handover.clone()
            },
        ] {
            assert!(matches!(
                model_shape(&presentation, Some(rebuild(&wrong))),
                Err(ReadError::Uncovered { .. })
            ));
        }
    }
}

/// A member's value as the model's shape writes it.
fn shown(value: &MemberValue) -> Node<'static> {
    match value {
        MemberValue::Text(text) => Node::String(text.clone().into()),
        MemberValue::Bytes(bytes) => {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            Node::parse(&format!(r#"{{"bstr": "{hex}"}}"#))
                .expect("bstr")
                .into_owned()
        }
        MemberValue::Json(json) => Node::parse(json.as_str()).expect("json").into_owned(),
        MemberValue::Cbor(item) => {
            model_value(&decode(item.as_bytes()).expect("item")).expect("shape")
        }
    }
}

/// Each (name space, element, value) of a read document's name spaces, in sorted order.
fn elements(document: &Node<'_>, signed: &str) -> Vec<(String, String, Node<'static>)> {
    let spaces = document
        .get(signed)
        .and_then(|s| s.get("nameSpaces"))
        .and_then(Node::as_object)
        .expect("name spaces");
    let mut out: Vec<(String, String, Node<'static>)> = spaces
        .members()
        .iter()
        .flat_map(|ns| {
            ns.value
                .as_object()
                .expect("elements")
                .members()
                .iter()
                .map(|el| {
                    (
                        ns.name.to_string(),
                        el.name.to_string(),
                        el.value.clone().into_owned(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    out.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    out
}

#[test]
fn the_document_holds_the_disclosed_elements_and_the_members() {
    let mut rng = ChaCha8Rng::seed_from_u64(1);
    let elements_held = [("ns1", "a"), ("ns1", "b"), ("ns2", "c"), ("ns3", "d")];
    for case in 0..200 {
        let mut held: Vec<(&str, &str, i64)> = Vec::new();
        for (ns, el) in elements_held {
            if rng.random_bool(0.7) {
                held.push((ns, el, rng.random_range(-5..5)));
            }
        }
        if held.is_empty() {
            held.push(("ns1", "a", rng.random_range(-5..5)));
        }
        let mut namespaces: Vec<(&str, Vec<String>)> = Vec::new();
        for (ns, el, value) in &held {
            let member = format!("\"{el}\": {value}");
            match namespaces.iter_mut().find(|(known, _)| known == ns) {
                Some((_, members)) => members.push(member),
                None => namespaces.push((ns, vec![member])),
            }
        }
        let values: Vec<String> = namespaces
            .iter()
            .map(|(ns, members)| format!("\"{ns}\": {{{}}}", members.join(", ")))
            .collect();
        // Phase 2 presents an option the credential answers: elements it holds.
        let asked: Vec<(&str, &str)> = held
            .iter()
            .map(|(ns, el, _)| (*ns, *el))
            .filter(|_| rng.random_bool(0.6))
            .collect();
        let asked = if asked.is_empty() {
            vec![(held[0].0, held[0].1)]
        } else {
            asked
        };
        let claims: Vec<String> = asked
            .iter()
            .map(|(ns, el)| format!(r#"{{"path": ["{ns}", "{el}"]}}"#))
            .collect();
        let query = format!(
            r#"{{"id": "q", "format": "mso_mdoc", "meta": {{"doctype_value": "t"}}, "claims": [{}]}}"#,
            claims.join(", ")
        );
        let members: Vec<(Member, MemberValue)> = (0..rng.random_range(0..3))
            .map(|k| {
                let value = match rng.random_range(0..4) {
                    0 => MemberValue::Text(format!("t{k}")),
                    1 => MemberValue::Bytes(vec![k as u8, 0xff]),
                    2 => {
                        MemberValue::Json(JsonText::parse(&format!(r#"[{k}, "x"]"#)).expect("json"))
                    }
                    _ => MemberValue::Cbor(
                        Item::parse(
                            cose_encrypt(
                                KeyAgreement::ECDH_ES,
                                ContentEncryption::A256GCM,
                                "k",
                                &[k as u8],
                            )
                            .expect("COSE_Encrypt"),
                        )
                        .expect("item"),
                    ),
                };
                (
                    Member::Element {
                        namespace: Cow::Borrowed(if k % 2 == 0 { "urn:paso:sca:1" } else { "dm" }),
                        element: Cow::Owned(format!("e{k}")),
                    },
                    value,
                )
            })
            .collect();
        let view = format!(
            r#"{{"type": "t", "metadata": {{}}, "values": {{{}}}, "issuer_alg": -7, "issuer_curve": "P-256", "device_alg": -7, "device_curve": "P-256"}}"#,
            values.join(", ")
        );
        let presentation =
            present(&query, "{}", &issued(&view), members.clone(), false).expect("presentation");
        let read = read(&presentation);
        assert_eq!(read.get("version").and_then(Node::as_str), Some("1.0"));
        let document = document(&read);
        assert_eq!(document.get("docType").and_then(Node::as_str), Some("t"));
        // The issuer-signed name spaces: the asked elements the credential holds.
        let mut want: Vec<(String, String, Node<'static>)> = Vec::new();
        for (ns, el) in &asked {
            if let Some((_, _, value)) = held.iter().find(|(n, e, _)| n == ns && e == el) {
                want.push((
                    (*ns).to_owned(),
                    (*el).to_owned(),
                    Node::integer(i128::from(*value)),
                ));
            }
        }
        want.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        assert_eq!(elements(&document, "issuerSigned"), want, "case {case}");
        // The device-signed name spaces: the members, a byte string as {"bstr": hex}.
        let mut expected: Vec<(String, String, Node<'static>)> = members
            .iter()
            .map(|(member, value)| {
                let Member::Element { namespace, element } = member else {
                    panic!("an element");
                };
                (namespace.to_string(), element.to_string(), shown(value))
            })
            .collect();
        expected.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        assert_eq!(elements(&document, "deviceSigned"), expected, "case {case}");
    }
}

/// The nym_auth rulebook, "Non-disclosure": "A Wallet Unit MAY present the other data elements of
/// an item-layout credential of another docType in that credential's own format." A PID that
/// carries `bsc` and `psc` presents the element a query asks for, and no element of
/// `eu.nym_auth.v1`.
#[test]
fn an_item_layout_pid_presents_its_other_elements() {
    let pid = r#"{"type": "eu.europa.ec.eudi.pid.1", "metadata": {}, "values": {"eu.europa.ec.eudi.pid.1": {"given_name": "Jane", "family_name": "Doe"}, "eu.nym_auth.v1": {"bsc": "commitment", "psc": "commitment"}}, "issuer_alg": -7, "issuer_curve": "P-256", "device_alg": -7, "device_curve": "P-256"}"#;
    let query = r#"{"id": "q", "format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"}, "claims": [{"path": ["eu.europa.ec.eudi.pid.1", "given_name"]}]}"#;
    let presentation =
        present(query, "{}", &issued(pid), Vec::new(), false).expect("the PID presents");
    let document = document(&read(&presentation));
    assert_eq!(
        elements(&document, "issuerSigned"),
        [(
            "eu.europa.ec.eudi.pid.1".to_owned(),
            "given_name".to_owned(),
            Node::String("Jane".into())
        )]
    );
}

/// The stored IssuerSigned's refusal behind a fault.
fn issued_error(fault: &Fault) -> Option<&IssuedError> {
    fault.source()?.downcast_ref::<IssuedError>()
}

#[test]
fn what_cannot_be_presented_is_a_fault() {
    let good = view(-7, "P-256");
    let text = |value: &str| MemberValue::Text(value.to_owned());
    let refused = |held: &Held, members| present(QUERY, "{}", held, members, false).err();
    // Each fixture beside the one it changes, which presents.
    assert!(refused(&issued(&good), Vec::new()).is_none());
    // The device key's algorithm is a signature algorithm (RFC 9053 §2.1, §2.2; -25 is
    // ECDH-ES + HKDF-256, §6.3.1) its curve makes (X25519: ECDH only, §7.1), its curve one of
    // Table 22.
    for tampered in [
        good.replace("\"device_alg\": -7", "\"device_alg\": \"ES256\""),
        good.replace("\"device_alg\": -7", "\"device_alg\": 12345"),
        good.replace("\"device_alg\": -7", "\"device_alg\": -25"),
        good.replace(
            "\"device_curve\": \"P-256\"",
            "\"device_curve\": \"X25519\"",
        ),
        good.replace("\"device_curve\": \"P-256\"", "\"device_curve\": \"P-999\""),
    ] {
        assert!(
            refused(&issued_for(&tampered, &good), Vec::new()).is_some(),
            "{tampered}"
        );
    }
    // DeviceSigned holds data elements.
    assert!(refused(&issued(&good), vec![(Member::claim("jti"), text("j"))]).is_some());
    // The registration holds the IssuerSigned the MSO's docType comes from.
    assert!(refused(&Held::new("c", "mso_mdoc", good.as_str()), Vec::new()).is_some());
    // An element the issuer left out, and an issued value other than the view's.
    let with = |values: &str| good.replace("\"values\": {}", &format!("\"values\": {values}"));
    let claimed = r#"{"id": "q", "format": "mso_mdoc", "meta": {"doctype_value": "org.example.card"}, "claims": [{"path": ["ns", "a"]}]}"#;
    let shown = with(r#"{"ns": {"a": 1}}"#);
    assert!(present(claimed, "{}", &issued(&shown), Vec::new(), false).is_ok());
    let held = issued_for(&shown, &with(r#"{"ns": {"b": 1}}"#));
    let fault = present(claimed, "{}", &held, Vec::new(), false).expect_err("not issued");
    assert!(matches!(
        issued_error(&fault),
        Some(IssuedError::Missing { .. })
    ));
    let held = issued_for(&shown, &with(r#"{"ns": {"a": 2}}"#));
    let fault = present(claimed, "{}", &held, Vec::new(), false).expect_err("another value");
    assert!(matches!(
        issued_error(&fault),
        Some(IssuedError::Differs { .. })
    ));
}
