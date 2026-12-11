//! The host's signature is checked under the holder key before phase 2 reads it, as `main` checked
//! it (siros-presentation's `Sign::verified`, a426d3fc). The rows cover both forms of a holder key:
//! an SD-JWT VC's `cnf.jwk` (RFC 7800 §3.2) and an mdoc's `deviceKey` (ISO/IEC 18013-5 §9.1.2.4).
//! Each row's key and signatures come from its algorithm's crate. An honest keystore's
//! presentation leaves. A keystore that signs another input ends the flow with an error, and
//! nothing leaves.

mod common;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{
    context, link, ok, payload, pid_query, signed_object, start, verifier_key, wallet, wallet_of,
    Acts, Http, Legacy, Log, Signer, Sink, Trust, WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use engine_ports::WalletResult;
use serde_json::{json, Value};
use siros_openid4vp::cbor::Value as Cbor;
use siros_openid4vp::json::Node;
use siros_testkit::fixtures::Held;

/// A holder key a row makes: its public half, and the keystore that signs with it.
struct Key {
    public: Public,
    signs: Signer,
}

/// A public key's parts, as both forms write them.
enum Public {
    /// A Weierstrass curve's coordinates: the curve's JOSE and COSE names, `x` and `y`.
    Ec {
        jose: &'static str,
        cose: i64,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    /// An Edwards curve's public key: the curve's JOSE and COSE names, and `x`.
    Okp {
        jose: &'static str,
        cose: i64,
        x: Vec<u8>,
    },
}

impl Public {
    /// The key as a JWK (RFC 7518 §6.2.1; RFC 8037 §2).
    fn jwk(&self) -> Value {
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        match self {
            Self::Ec { jose, x, y, .. } => {
                json!({"kty": "EC", "crv": jose, "x": b64(x), "y": b64(y)})
            }
            Self::Okp { jose, x, .. } => json!({"kty": "OKP", "crv": jose, "x": b64(x)}),
        }
    }

    /// The key as a `COSE_Key` (RFC 9053 §7.1, §7.2), signing under `alg`.
    fn cose(&self, alg: i64) -> Cbor {
        let int = |value: i64| Cbor::Integer(value.into());
        let mut key = match self {
            Self::Ec { cose, x, y, .. } => vec![
                (int(1), int(2)),
                (int(-1), int(*cose)),
                (int(-2), Cbor::Bytes(x.clone())),
                (int(-3), Cbor::Bytes(y.clone())),
            ],
            Self::Okp { cose, x, .. } => vec![
                (int(1), int(1)),
                (int(-1), int(*cose)),
                (int(-2), Cbor::Bytes(x.clone())),
            ],
        };
        key.push((int(3), int(alg)));
        Cbor::Map(key)
    }

    /// The curve the registration's view names.
    fn curve(&self) -> &'static str {
        match self {
            Self::Ec { jose, .. } | Self::Okp { jose, .. } => jose,
        }
    }
}

/// An Ed25519 key from ed25519-dalek.
fn ed25519() -> Key {
    use ed25519_dalek::Signer as _;
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    Key {
        public: Public::Okp {
            jose: "Ed25519",
            cose: 6,
            x: key.verifying_key().to_bytes().to_vec(),
        },
        signs: Arc::new(move |input: &[u8]| key.sign(input).to_bytes().to_vec()),
    }
}

/// A P-384 key from p384, its signatures R ‖ S over SHA-384 (RFC 9864 §2.1's ESP384).
fn p384() -> Key {
    use p384::ecdsa::signature::Signer as _;
    let mut scalar = [0; 48];
    scalar[47] = 42;
    let key = p384::ecdsa::SigningKey::from_slice(&scalar).expect("a scalar");
    let point = key.verifying_key().to_sec1_point(false);
    let (x, y) = (&point.as_bytes()[1..=48], &point.as_bytes()[49..]);
    Key {
        public: Public::Ec {
            jose: "P-384",
            cose: 2,
            x: x.to_vec(),
            y: y.to_vec(),
        },
        signs: Arc::new(move |input: &[u8]| {
            let signature: p384::ecdsa::Signature = key.sign(input);
            signature.to_bytes().to_vec()
        }),
    }
}

/// The credential a row holds, bound to its key.
enum Format {
    /// An SD-JWT VC whose `cnf.jwk` is the key, its Key Binding JWT under `alg`.
    SdJwt,
    /// An mdoc whose `deviceKey` is the key, stating the COSE identifier it signs under (RFC 9052
    /// §7.1).
    Mdoc { signs: i64 },
}

/// The query of the mdoc rows: the mDL's given name.
fn mdl_query() -> Value {
    json!({"credentials": [{"id": "mdl", "format": "mso_mdoc",
        "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
        "claims": [{"path": ["org.iso.18013.5.1", "given_name"]}]}]})
}

/// The credential of a row, and the query that asks it.
fn held(format: &Format, alg: &str, key: &Key) -> (Held, Value) {
    let curve = key.public.curve();
    match format {
        Format::SdJwt => {
            let view = format!(
                r#"{{"type": "urn:eudi:pid:1", "metadata": {{}}, "values": {{"given_name": "Erika"}}, "alg": "ES256", "curve": "P-256", "key_alg": "{alg}", "key_curve": "{curve}"}}"#
            );
            let node = Node::parse(&view).expect("the view");
            let issued = siros_testkit::sd_jwt_issuer::issue_bound(
                &node,
                &Node::parse(&key.public.jwk().to_string()).expect("the JWK"),
            )
            .expect("the issued SD-JWT");
            let mut held = Held::new("pid", "dc+sd-jwt", view);
            held.documents
                .push(("dc+sd-jwt".to_owned(), issued.into_bytes()));
            (held, pid_query())
        }
        Format::Mdoc { signs } => {
            let view = format!(
                r#"{{"type": "org.iso.18013.5.1.mDL", "metadata": {{}}, "values": {{"org.iso.18013.5.1": {{"given_name": "Erika"}}}}, "issuer_alg": -7, "device_alg": {signs}, "device_curve": "{curve}"}}"#
            );
            let node = Node::parse(&view).expect("the view");
            let issued = siros_testkit::issuer::issue_bound(&node, &key.public.cose(*signs))
                .expect("the issued mdoc");
            let mut held = Held::new("mdl", "mso_mdoc", view);
            held.documents
                .push((siros_mdoc::issuer_signed::DOCUMENT.to_owned(), issued));
            (held, mdl_query())
        }
    }
}

/// The row's presentation on the core path over a host that signs with the row's key, or forges
/// when `forges` holds: the forms the Verifier received, and the completion or the flow's error.
async fn presented(
    wallet: WalletResult,
    query: &Value,
    signs: &Signer,
    forges: bool,
) -> (Vec<Vec<(String, String)>>, Result<Value, String>) {
    let log = Arc::new(Log::default());
    let object = signed_object(&payload(SAN, "direct_post", &verifier_key(), query, ""));
    let http = Arc::new(Http::new(
        Arc::clone(&log),
        vec![
            (
                REQUEST_URI.to_owned(),
                ok("application/oauth-authz-req+jwt", object),
            ),
            (RESPONSE_URI.to_owned(), ok("application/json", "{}")),
        ],
    ));
    let host =
        WalletHost::new(Arc::clone(&log), Some(wallet), Acts::Return).signing(Arc::clone(signs));
    let host = Arc::new(if forges { host.forging() } else { host });
    let sink = Arc::new(Sink::default());
    let legacy = Arc::new(Legacy::default());
    let ctx = context(host, Arc::clone(&http), Arc::clone(&sink));
    let ended = common::flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::clone(&legacy),
    )
    .start_flow(&ctx, &start(json!(link(SAN))))
    .await;
    assert_eq!(*legacy.starts.lock().expect("starts"), 0, "the core path");
    let outcome = match ended {
        Ok(_) => sink
            .completion()
            .ok_or_else(|| format!("no completion: {:?}", log.lines())),
        Err(error) => Err(format!("{error:?}")),
    };
    (http.posted(), outcome)
}

/// One holder algorithm beyond `main`'s ES256 and ES384 per format: EdDSA on an SD-JWT VC's
/// `cnf.jwk` (RFC 8037 §3.1), and ESP384 on an mdoc's `deviceKey` (RFC 9864 §2.1). siros-sdjwt's
/// `key_alg` and siros-mdoc's algorithm name reach the engine's check through the registration.
/// engine-host-match's `signature` rows cover each other algorithm and curve.
#[tokio::test]
async fn the_holder_signature_verifies_and_a_forged_one_ends_the_flow_with_nothing_posted() {
    let rows = [
        ("SD-JWT EdDSA, Ed25519", Format::SdJwt, "EdDSA", ed25519()),
        ("mdoc ESP384", Format::Mdoc { signs: -51 }, "ESP384", p384()),
    ];
    let mut failed = Vec::new();
    for (row, format, alg, key) in rows {
        let (held, query) = held(&format, alg, &key);
        let (posted, outcome) = presented(
            wallet(std::slice::from_ref(&held)),
            &query,
            &key.signs,
            false,
        )
        .await;
        let honest = outcome.map(|completion| completion["presented"].clone());
        if honest != Ok(json!(true)) || posted.len() != 1 {
            failed.push(format!(
                "{row}, honest: {honest:?}, {} posted",
                posted.len()
            ));
        }

        let (posted, outcome) = presented(
            wallet(std::slice::from_ref(&held)),
            &query,
            &key.signs,
            true,
        )
        .await;
        let ends = outcome
            .err()
            .is_some_and(|error| error.contains("does not verify under the holder key"));
        if !ends || !posted.is_empty() {
            failed.push(format!(
                "{row}, forged: the check ends the flow: {ends}, {} posted",
                posted.len()
            ));
        }
    }
    assert!(failed.is_empty(), "failing rows: {failed:#?}");
}

/// An item-layout mDL, its `eu.nym_auth.v1` namespace holding `bsc` and `psc`, bound to an
/// Ed25519 device key. Its `zkp_req` form asks ES256 under that key, which the nym_auth rulebook
/// requires on P-256 ("Item layout"). engine-host-match leaves that form out and reports it. The
/// credential registers under `mso_mdoc`, and the `given_name` query presents it with an EdDSA
/// device signature.
#[tokio::test]
async fn an_item_layout_credential_whose_device_key_signs_no_es256_presents_as_mso_mdoc() {
    let key = ed25519();
    let view = r#"{"type": "org.iso.18013.5.1.mDL", "metadata": {}, "values": {"org.iso.18013.5.1": {"given_name": "Erika"}, "eu.nym_auth.v1": {"bsc": "AAAAAAAAAAAAAAAAAAAAAA", "psc": "AAAAAAAAAAAAAAAAAAAAAA"}}, "issuer_alg": -7, "device_alg": -8, "device_curve": "Ed25519"}"#;
    let leaf = siros_testkit::x509::Leaf {
        subject: "SIROS test issuer",
        point: siros_testkit::x509::point(&[7; 32]).expect("a P-256 scalar"),
        dns: &[],
        uris: &[],
    };
    let chain = [
        siros_testkit::x509::certificate(&leaf).expect("the leaf"),
        siros_testkit::x509::ca_root().expect("the root"),
    ];
    let issued = siros_testkit::issuer::issue_bound_chained(
        &Node::parse(view).expect("the view"),
        &key.public.cose(-8),
        &chain,
    )
    .expect("the issued mdoc");
    let trust = siros_trust::TrustStore::parse("[]").expect("the empty store");
    let registration = engine_host_match::register(
        &engine_host_match::StoreCredential {
            store_id: "mdl".to_owned(),
            format: "mso_mdoc".to_owned(),
            data: URL_SAFE_NO_PAD.encode(issued),
            binding_kid: Some("mdl".to_owned()),
        },
        &engine_host_match::Resolved::default(),
        engine_host_match::Provisioned {
            trust: &trust,
            now: siros_openid4vp::host::Timestamp(
                u64::try_from(common::NOW).expect("after the epoch"),
            ),
        },
    );
    let Some(engine_host_match::Registration::Registered(mut forms)) = registration else {
        panic!("the mDL registers: {registration:?}");
    };
    let refused = std::mem::take(&mut forms.refused);
    assert!(
        matches!(
            refused.as_slice(),
            [engine_host_match::RefusedForm::ZkpReq { credential, .. }] if credential == "mdl"
        ),
        "the zkp_req form is reported: {refused:?}"
    );
    let registered: Vec<_> = forms.into_iter().collect();
    let formats: Vec<&str> = registered.iter().map(|form| form.format.as_str()).collect();
    assert_eq!(formats, ["mso_mdoc"], "the mso_mdoc form alone");

    let (posted, outcome) = presented(wallet_of(registered), &mdl_query(), &key.signs, false).await;
    assert_eq!(
        outcome.map(|completion| completion["presented"].clone()),
        Ok(json!(true)),
        "the given_name query presents the mDL"
    );
    assert_eq!(posted.len(), 1, "the presentation leaves");
}
