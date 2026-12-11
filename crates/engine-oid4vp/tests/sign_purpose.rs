//! Each sign ask names what its bytes are (engine-ports' `SignPurpose`), so a key store can refuse
//! anything else. One row per kind of signed artifact, over the engine's four call sites: the
//! OpenID4VCI key proof, the RFC 7523 client assertion, the DPoP proof, and the standard flow's
//! presentations of an SD-JWT VC, an mdoc and a `zkp_req` query. Each row's one ask names the
//! row's purpose, and its bytes have the structure that the purpose's specification defines:
//! - a JWS Signing Input (RFC 7515 §5.1): two base64url JSON objects, the header's `alg` the ask's
//!   and its `typ` the specification's;
//! - a COSE `Sig_structure` (RFC 9052 §4.4) `["Signature1", protected, h'', payload]` whose
//!   payload is DeviceAuthenticationBytes (ISO/IEC 18013-5 §9.1.3.4, §9.1.3.6), its doctype the
//!   credential's. The `zkp_req` statement's is under ES256 with no device-signed element
//!   (nym_auth rulebook, "Binding").

mod common;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::zkp::{nym_host, run};
use common::{
    context, link, ok, payload, pid, pid_query, signed_object, start, verifier_key, wallet, Acts,
    Http, Legacy, Log, Sink, Trust, WalletHost, NOW, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_core::runtime::FlowHandler;
use engine_ports::{SignParams, SignPurpose};
use serde_json::{json, Value};
use siros_openid4vp::cbor::{decode, Value as Cbor};
use siros_testkit::fixtures::Held;
use siros_zkp_catalogues::testing::v07::vectors;
use siros_zkp_catalogues::testing::TestProver;
use siros_zkp_catalogues::wire::ProofAnswer;

/// The mDL's doctype (ISO/IEC 18013-5 §7.1).
const MDL: &str = "org.iso.18013.5.1.mDL";

/// The call site a row drives.
enum Site {
    KeyProof,
    ClientAssertion,
    DpopProof,
    SdJwt,
    Mdoc,
    ZkpReq,
}

/// The structure a purpose's specification gives its bytes.
enum Structure {
    /// A JWS Signing Input whose header's `typ` is this.
    Jws(&'static str),
    /// The `Sig_structure` of DeviceAuthenticationBytes of `doctype`. `statement` holds for the
    /// `zkp_req` statement: ES256 (-7), and an empty `DeviceNameSpaces`.
    DeviceAuthentication { doctype: String, statement: bool },
}

/// The test credential issuer and its credential endpoint.
const ISSUER: &str = "https://issuer.example";
const CREDENTIAL: &str = "https://issuer.example/credential";
const TOKEN: &str = "https://issuer.example/token";

/// The sign asks the host saw.
fn signed(host: &WalletHost) -> Vec<SignParams> {
    host.signed.lock().expect("the sign asks").clone()
}

/// The host of the issuance rows: it holds no wallet.
fn issuing(log: &Arc<Log>) -> WalletHost {
    WalletHost::new(Arc::clone(log), None, Acts::Return)
}

/// The Rng port: every byte 7.
struct Sevens;

impl engine_ports::Rng for Sevens {
    fn fill(&self, buf: &mut [u8]) -> bool {
        buf.fill(7);
        true
    }
}

/// The sign asks of a standard flow that presents `held` for `query`.
async fn presented(log: Arc<Log>, held: Held, query: &Value) -> Vec<SignParams> {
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
    let host = Arc::new(WalletHost::new(
        Arc::clone(&log),
        Some(wallet(&[held])),
        Acts::Return,
    ));
    let legacy = Arc::new(Legacy::default());
    let ctx = context(Arc::clone(&host), http, Arc::new(Sink::default()));
    common::flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::clone(&legacy),
    )
    .start_flow(&ctx, &start(json!(link(SAN))))
    .await
    .expect("the flow completes");
    assert_eq!(*legacy.starts.lock().expect("starts"), 0, "the core path");
    signed(&host)
}

/// The sign asks of the call site `site`.
async fn asked(site: &Site) -> Vec<SignParams> {
    let log = Arc::new(Log::default());
    match site {
        Site::KeyProof => {
            let host = issuing(&log);
            let http = Http::new(
                Arc::clone(&log),
                vec![(
                    CREDENTIAL.to_owned(),
                    ok(
                        "application/json",
                        r#"{"credentials":[{"credential":"eyJhbGciOiJFUzI1NiJ9.e30.c2ln"}]}"#,
                    ),
                )],
            );
            let metadata: engine_core::oid4vci::types::IssuerMetadata =
                serde_json::from_value(json!({
                    "credential_issuer": ISSUER,
                    "credential_endpoint": CREDENTIAL,
                    "credential_configurations_supported": {"pid": {
                        "format": "dc+sd-jwt",
                        "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}}
                    }}
                }))
                .expect("the metadata parses");
            let token: engine_core::oid4vci::token::TokenResponse =
                serde_json::from_value(json!({"access_token": "at-1", "token_type": "Bearer"}))
                    .expect("the token parses");
            engine_core::oid4vci::credential::request_credential(
                &http,
                &host,
                &metadata,
                &token,
                "pid",
                "flow-1",
                None,
                Some("n-1"),
            )
            .await
            .expect("the credential");
            signed(&host)
        }
        Site::ClientAssertion => {
            let host = issuing(&log);
            let http = Http::new(
                Arc::clone(&log),
                vec![(
                    TOKEN.to_owned(),
                    ok(
                        "application/json",
                        r#"{"access_token":"at-1","token_type":"Bearer"}"#,
                    ),
                )],
            );
            let server = engine_core::oid4vci::types::AsMetadata {
                issuer: ISSUER.to_owned(),
                token_endpoint: TOKEN.to_owned(),
                authorization_endpoint: String::new(),
                par_endpoint: String::new(),
                require_par: false,
                token_endpoint_auth_methods: vec!["private_key_jwt".to_owned()],
                challenge_endpoint: String::new(),
                code_challenge_methods: None,
                grant_types: Vec::new(),
                authorization_response_iss_supported: None,
                dpop_signing_alg_values_supported: None,
            };
            let exchange = engine_core::oid4vci::token::TokenExchangeContext {
                flow_id: "flow-1",
                dpop_key_id: None,
                client_key_kid: None,
                client_key_alg: engine_core::oid4vci::key_algorithm::KeyAlgorithm::Es256,
                client_id: "client-1",
                dpop: None,
                rng: &Sevens,
                now_unix: NOW,
            };
            engine_core::oid4vci::token::exchange_pre_authorized_code(
                &http, &host, &server, "code-1", false, &exchange,
            )
            .await
            .expect("the token");
            signed(&host)
        }
        Site::DpopProof => {
            let host = issuing(&log);
            // RFC 7517 Appendix A.1's P-256 key.
            let jwk = json!({"kty": "EC", "crv": "P-256",
                "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"});
            engine_core::oid4vci::dpop::create_dpop_proof(
                &host, "POST", TOKEN, None, None, &jwk, NOW,
            )
            .await
            .expect("the DPoP proof");
            signed(&host)
        }
        Site::SdJwt => presented(log, pid("1990-01-01"), &pid_query()).await,
        Site::Mdoc => {
            let view = format!(
                r#"{{"type": "{MDL}", "metadata": {{}}, "values": {{"org.iso.18013.5.1": {{"given_name": "Erika"}}}}, "issuer_alg": -7, "device_alg": -7, "device_curve": "P-256"}}"#
            );
            let held = Held::new("mdl", "mso_mdoc", view)
                .with_issued()
                .expect("the issued mdoc");
            let query = json!({"credentials": [{"id": "mdl", "format": "mso_mdoc",
                "meta": {"doctype_value": MDL},
                "claims": [{"path": ["org.iso.18013.5.1", "given_name"]}]}]});
            presented(log, held, &query).await
        }
        Site::ZkpReq => {
            let [vector, ..] = vectors();
            let prove: common::Prove = Box::new(|job| {
                ProofAnswer::of(job, &TestProver { fail: None })
                    .encode()
                    .expect("the answer encodes")
            });
            let host = nym_host(&log, &vector, Some(prove));
            signed(&run(log, host, &vector).await.host)
        }
    }
}

/// The header of a JWS Signing Input (RFC 7515 §5.1): two base64url JSON objects joined by `.`.
fn jws_header(to_sign: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(to_sign).map_err(|_| "not UTF-8".to_owned())?;
    let segments: Vec<&str> = text.split('.').collect();
    let [header, payload] = segments.as_slice() else {
        return Err(format!("{} segments", segments.len()));
    };
    let object = |segment: &str| {
        URL_SAFE_NO_PAD
            .decode(segment)
            .ok()
            .and_then(|json| serde_json::from_slice::<Value>(&json).ok())
            .filter(Value::is_object)
            .ok_or_else(|| format!("{segment} is no base64url JSON object"))
    };
    object(payload)?;
    object(header)
}

/// The byte string `item` holds.
fn bytes(item: &Cbor) -> Result<&[u8], String> {
    item.as_bytes()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("{item:?} is no byte string"))
}

/// The item that tag 24 wraps in `item` (RFC 8949 §3.4.5.1): the CBOR its byte string encodes.
fn embedded(item: &Cbor) -> Result<Cbor, String> {
    match item {
        Cbor::Tag(24, inner) => decode(bytes(inner)?).map_err(|e| e.to_string()),
        other => Err(format!("{other:?} is no tag 24")),
    }
}

/// The COSE algorithm, the doctype and the DeviceNameSpaces of a `Sig_structure` of
/// DeviceAuthenticationBytes (RFC 9052 §4.4; ISO/IEC 18013-5 §9.1.3.4, §9.1.3.6).
fn device_authentication(to_sign: &[u8]) -> Result<(i128, String, Cbor), String> {
    let structure = decode(to_sign).map_err(|e| e.to_string())?;
    let Some([context, protected, aad, payload]) = structure.as_array().map(Vec::as_slice) else {
        return Err(format!("{structure:?} is no array of four"));
    };
    if context.as_text() != Some("Signature1") {
        return Err(format!("the context {context:?}"));
    }
    if !bytes(aad)?.is_empty() {
        return Err("external_aad is not empty".to_owned());
    }
    let protected = decode(bytes(protected)?).map_err(|e| e.to_string())?;
    let algorithm = protected
        .as_map()
        .and_then(|map| {
            map.iter()
                .find(|(label, _)| label.as_integer() == Some(1.into()))
        })
        .and_then(|(_, alg)| alg.as_integer())
        .map(i128::from)
        .ok_or_else(|| format!("{protected:?} names no algorithm under label 1"))?;
    let authentication = embedded(&decode(bytes(payload)?).map_err(|e| e.to_string())?)?;
    let Some([name, _transcript, doctype, namespaces]) =
        authentication.as_array().map(Vec::as_slice)
    else {
        return Err(format!("{authentication:?} is no array of four"));
    };
    if name.as_text() != Some("DeviceAuthentication") {
        return Err(format!("the name {name:?}"));
    }
    let doctype = doctype
        .as_text()
        .ok_or_else(|| format!("the doctype {doctype:?}"))?
        .to_owned();
    Ok((algorithm, doctype, embedded(namespaces)?))
}

/// Whether `ask`'s bytes have the structure `structure`.
fn holds(ask: &SignParams, structure: &Structure) -> Result<(), String> {
    match structure {
        Structure::Jws(typ) => {
            let header = jws_header(&ask.to_sign)?;
            if header["alg"] != json!(ask.algorithm) || header["typ"] != json!(typ) {
                return Err(format!("the header {header}"));
            }
            Ok(())
        }
        Structure::DeviceAuthentication { doctype, statement } => {
            let (algorithm, signed, namespaces) = device_authentication(&ask.to_sign)?;
            // RFC 9053 §2.1: ES256 is -7.
            let es256 = ask.algorithm == "ES256" && algorithm == -7;
            let empty = namespaces.as_map().is_some_and(Vec::is_empty);
            if !es256 || signed != *doctype || (*statement && !empty) {
                return Err(format!("{algorithm}, {signed}, {namespaces:?}"));
            }
            Ok(())
        }
    }
}

#[tokio::test]
async fn each_sign_ask_names_its_purpose_and_its_bytes_have_the_purposes_structure() {
    let [vector, ..] = vectors();
    let rows = [
        (
            Site::KeyProof,
            SignPurpose::KeyProof,
            Structure::Jws("openid4vci-proof+jwt"),
        ),
        (
            Site::ClientAssertion,
            SignPurpose::ClientAssertion,
            Structure::Jws("JWT"),
        ),
        (
            Site::DpopProof,
            SignPurpose::DpopProof,
            Structure::Jws("dpop+jwt"),
        ),
        (
            Site::SdJwt,
            SignPurpose::SdJwtKeyBinding,
            Structure::Jws("kb+jwt"),
        ),
        (
            Site::Mdoc,
            SignPurpose::MdocDeviceAuthentication,
            Structure::DeviceAuthentication {
                doctype: MDL.to_owned(),
                statement: false,
            },
        ),
        (
            Site::ZkpReq,
            SignPurpose::ZkpStatement,
            Structure::DeviceAuthentication {
                doctype: vector.doc_type().to_owned(),
                statement: true,
            },
        ),
    ];
    let mut failed = Vec::new();
    for (site, purpose, structure) in &rows {
        let asks = asked(site).await;
        let [ask] = asks.as_slice() else {
            failed.push(format!("{purpose:?}: {} asks", asks.len()));
            continue;
        };
        if ask.purpose != *purpose {
            failed.push(format!("{purpose:?}: the ask names {:?}", ask.purpose));
        }
        if let Err(why) = holds(ask, structure) {
            failed.push(format!("{purpose:?}: {why}"));
        }
    }
    assert!(failed.is_empty(), "failing rows: {failed:#?}");
}
