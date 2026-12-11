//! T3, no downgrade: each rule of the width list restarts the flow on `main`'s path, a counting
//! stand-in here, before the core path sent the Verifier anything or asked the End-User. One
//! request per class of final rule never reaches `main`'s path. The oracle is the width list
//! (design §10.4) and the rules' specification sentences.
//!
//! Each form of a flow's start takes the path that reads it. The oracle is `main`'s flow, which
//! reads every form: a link, a DC API request, and the link's query members as an object.

mod common;

use std::sync::Arc;

use common::{
    context, flow, leaf, link, ok, payload, pid, pid_query, signed_object, start, wallet, Acts,
    Http, Legacy, Log, Sink, Trust, WalletHost, NONCE, REQUEST_URI, RESPONSE_URI, SAN, STATE,
};
use engine_core::runtime::FlowHandler;
use engine_ports::HttpResponse;
use serde_json::{json, Value};
use siros_testkit::jose::{compact_jws, P256Scalar, VERIFIER_SECRET};
use siros_testkit::x509::{header, x5c};

/// An answer key the JWE modes' key rule accepts (HAIP §5).
fn p256_key() -> Value {
    common::verifier_key()
}

/// What a row's flow left: `main`'s starts, the log, the completion.
struct Ran {
    legacy: usize,
    log: Vec<String>,
    completion: Value,
}

/// The flow of the start `params`, its `request_uri` answered by `object`.
async fn run(params: Value, object: Option<HttpResponse>) -> Ran {
    let log = Arc::new(Log::default());
    let mut answers = vec![(RESPONSE_URI.to_owned(), ok("application/json", "{}"))];
    if let Some(object) = object {
        answers.push((REQUEST_URI.to_owned(), object));
    }
    let http = Arc::new(Http::new(Arc::clone(&log), answers));
    let host = Arc::new(WalletHost::new(
        Arc::clone(&log),
        Some(wallet(&[pid("1990-01-01")])),
        Acts::Dismiss,
    ));
    let legacy = Arc::new(Legacy::default());
    let sink = Arc::new(Sink::default());
    let ctx = context(host, http, Arc::clone(&sink));
    flow(
        Arc::new(Trust::permitting(Arc::clone(&log))),
        Arc::clone(&legacy),
    )
    .start_flow(&ctx, &start(params))
    .await
    .expect("the flow ends");
    let legacy = *legacy.starts.lock().expect("starts");
    Ran {
        legacy,
        log: log.lines(),
        completion: sink.completion().unwrap_or(Value::Null),
    }
}

/// A signed Request Object by URI.
fn jwt(object: String) -> Option<HttpResponse> {
    Some(ok("application/oauth-authz-req+jwt", object))
}

/// The signed request's payload in `mode` with `key` and `extra` members.
fn signed(mode: &str, key: &Value, extra: &str) -> Option<HttpResponse> {
    jwt(signed_object(&payload(SAN, mode, key, &pid_query(), extra)))
}

#[tokio::test]
async fn each_width_rule_restarts_on_mains_path_before_the_core_sends_or_asks() {
    let parameters = format!(
        "openid4vp://?client_id={}&response_type=vp_token&nonce={NONCE}&response_uri={}&response_mode=direct_post.jwt&dcql_query=%7B%7D",
        SAN.replace(':', "%3A"),
        RESPONSE_URI.replace(':', "%3A").replace('/', "%2F")
    );
    let by_value = format!(
        "openid4vp://?client_id={}&request={}",
        SAN.replace(':', "%3A"),
        signed_object(&payload(
            SAN,
            "direct_post.jwt",
            &p256_key(),
            &pid_query(),
            ""
        ))
    );
    let unsigned_payload = payload(SAN, "direct_post.jwt", &p256_key(), &pid_query(), "");
    let alg_none = format!(
        "eyJhbGciOiJub25lIiwidHlwIjoib2F1dGgtYXV0aHotcmVxK2p3dCJ9.{}.",
        base64_url(&unsigned_payload)
    );
    let federation = "openid_federation:https://client.example.org";
    let without_endpoint = format!(
        r#"{{"client_id":"{SAN}","response_type":"vp_token","response_mode":"direct_post.jwt","nonce":"{NONCE}","state":"{STATE}","client_metadata":{{"jwks":{{"keys":[{}]}}}},"dcql_query":{}}}"#,
        p256_key(),
        pid_query()
    );
    let rsa = json!({"kty": "RSA", "kid": "1", "alg": "RSA-OAEP-256", "use": "enc",
        "n": "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw",
        "e": "AQAB"});
    let es384 = signed_under(
        "ES384",
        &rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("a P-384 key"),
        Some(48),
        &payload(SAN, "direct_post.jwt", &p256_key(), &pid_query(), ""),
    );
    // `owf_payment_initiation` (decision O8), `main`'s fixture's payload: PaSO's rules narrow it
    // on the core path.
    let owf = |entry: &str| format!(r#","transaction_data":["{}"]"#, base64_url(entry));
    let payment = r#""transaction_id":"tx-0002","payee":{"name":"Example Shop AB","id":"SE1234567890"},"currency":"EUR","amount":49.99"#;
    let fifth_member = owf(&format!(
        r#"{{"type":"owf_payment_initiation","credential_ids":["pid"],"payload":{{{payment}}},"metadata_hint":"x"}}"#
    ));
    let uncovered = owf(&format!(
        r#"{{"type":"owf_payment_initiation","credential_ids":["pid"],"payload":{{{payment},"merchant_ref":"m-1"}}}}"#
    ));
    let unsigned_owf = json!({
        "origin": "https://client.example.org",
        "protocol": "openid4vp-v1-unsigned",
        "data": {
            "response_type": "vp_token",
            "response_mode": "dc_api",
            "nonce": NONCE,
            "dcql_query": pid_query(),
            "transaction_data": [base64_url(&format!(
                r#"{{"type":"owf_payment_initiation","credential_ids":["pid"],"payload":{{{payment}}}}}"#
            ))],
        },
    });
    // TS12 (TS12 §3.1; CS-12 §8.1): a TS12 entry of `main`'s fixtures, as received.
    let sca = |hashes_alg: &str| {
        format!(
            r#"{{"type":"urn:eudi:sca:payment:1","credential_ids":["pid"],"transaction_data_hashes_alg":{hashes_alg},"payload":{{{payment}}}}}"#
        )
    };
    let unsigned_ts12 = json!({
        "origin": "https://client.example.org",
        "protocol": "openid4vp-v1-unsigned",
        "data": {
            "response_type": "vp_token",
            "response_mode": "dc_api",
            "nonce": NONCE,
            "dcql_query": pid_query(),
            "transaction_data": [base64_url(&sca(r#"["sha-256"]"#))],
        },
    });
    let string_alg = owf(&sca(r#""sha-256""#));
    // C3: one `owf_payment_initiation` entry names two queries, both required.
    let two_queries = json!({"credentials": [
        pid_query()["credentials"][0].clone(),
        {"id": "card", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:example:card:1"]},
            "claims": [{"path": ["given_name"]}]},
    ]});
    let two_ids = owf(&format!(
        r#"{{"type":"owf_payment_initiation","credential_ids":["pid","card"],"payload":{{{payment}}}}}"#
    ));
    // C4: an `owf_payment_initiation` entry and a TS12 entry name one query.
    let two_profiles = format!(
        r#","transaction_data":["{}","{}"]"#,
        base64_url(&format!(
            r#"{{"type":"owf_payment_initiation","credential_ids":["pid"],"payload":{{{payment}}}}}"#
        )),
        base64_url(&sca(r#"["sha-256"]"#))
    );
    let rows: [(&str, Value, Option<HttpResponse>); 16] = [
        ("U18: parameters by value", json!(parameters), None),
        ("U19: request by value", json!(by_value), None),
        (
            "U10: an unsigned Request Object",
            json!(link(SAN)),
            Some(ok("application/json", unsigned_payload.clone())),
        ),
        ("U10: alg none", json!(link(SAN)), jwt(alg_none)),
        (
            "A2: an unregistered prefix",
            json!(link(federation)),
            jwt(compact_jws(
                &VERIFIER_SECRET,
                r#"{"alg":"ES256","typ":"oauth-authz-req+jwt","kid":"k"}"#,
                &payload(federation, "direct_post.jwt", &p256_key(), &pid_query(), ""),
            )
            .expect("signs")),
        ),
        ("A7: ES384", json!(link(SAN)), jwt(es384)),
        (
            "A12: no response_uri",
            json!(link(SAN)),
            jwt(signed_object(&without_endpoint)),
        ),
        (
            "C5: fragment",
            json!(link(SAN)),
            signed("fragment", &p256_key(), ""),
        ),
        (
            "C7: no key the key rule accepts",
            json!(link(SAN)),
            signed("direct_post.jwt", &rsa, ""),
        ),
        (
            "O8: an unsigned owf_payment_initiation request (PaSO Core §3)",
            unsigned_owf,
            None,
        ),
        (
            "O8: an owf_payment_initiation entry's fifth member (PaSO Core §7.1)",
            json!(link(SAN)),
            signed("direct_post.jwt", &p256_key(), &fifth_member),
        ),
        (
            "O8: an owf_payment_initiation payload member outside TS12 §4.3.1 (PaSO Core §7.4.2)",
            json!(link(SAN)),
            signed("direct_post.jwt", &p256_key(), &uncovered),
        ),
        (
            "O8: an owf_payment_initiation entry naming two required queries (C3)",
            json!(link(SAN)),
            jwt(signed_object(&payload(
                SAN,
                "direct_post.jwt",
                &p256_key(),
                &two_queries,
                &two_ids,
            ))),
        ),
        (
            "O8: an owf_payment_initiation entry and a TS12 entry naming one query (C4)",
            json!(link(SAN)),
            signed("direct_post.jwt", &p256_key(), &two_profiles),
        ),
        (
            "TS12: an unsigned TS12 request (PaSO Core §3; TS12 §3.1)",
            unsigned_ts12,
            None,
        ),
        (
            "TS12: a string transaction_data_hashes_alg (CS-12 §8.1)",
            json!(link(SAN)),
            signed("direct_post.jwt", &p256_key(), &string_alg),
        ),
    ];
    for (row, params, object) in rows {
        let ran = run(params, object).await;
        assert_eq!(ran.legacy, 1, "{row}: {:?} {:?}", ran.log, ran.completion);
        let acted = ran.log.iter().any(|line| {
            line.starts_with("http POST") || (line.starts_with("ask") && line != "ask wallet")
        });
        assert!(!acted, "{row}: {:?}", ran.log);
    }
}

#[tokio::test]
async fn no_final_rule_reaches_mains_path() {
    let other = P256Scalar::new([7; 32]).expect("a scalar");
    let base = payload(SAN, "direct_post.jwt", &p256_key(), &pid_query(), "");
    let typ_jwt = compact_jws(
        &VERIFIER_SECRET,
        &header(&x5c(&leaf()).expect("the chain")).replace("oauth-authz-req+jwt", "JWT"),
        &base,
    )
    .expect("signs");
    let mismatch = payload(
        "x509_san_dns:other.example.org",
        "direct_post.jwt",
        &p256_key(),
        &pid_query(),
        "",
    );
    let forged =
        compact_jws(&other, &header(&x5c(&leaf()).expect("the chain")), &base).expect("signs");
    let no_nonce = base.replace(&format!(r#""nonce":"{NONCE}","#), "");
    let unknown_type = format!(
        r#","transaction_data":["{}"]"#,
        base64_url(r#"{"type":"urn:example:unknown:1","credential_ids":["pid"]}"#)
    );
    let rows: [(&str, Option<HttpResponse>); 6] = [
        ("U12: typ JWT", jwt(typ_jwt)),
        ("U14: client_id mismatch", jwt(signed_object(&mismatch))),
        ("A8: another key", jwt(forged)),
        (
            "A9: expired",
            signed("direct_post.jwt", &p256_key(), r#","exp":1000"#),
        ),
        ("N1: no nonce", jwt(signed_object(&no_nonce))),
        (
            "C1: a transaction type no profile answers",
            signed("direct_post.jwt", &p256_key(), &unknown_type),
        ),
    ];
    for (row, object) in rows {
        let ran = run(json!(link(SAN)), object).await;
        assert_eq!(ran.legacy, 0, "{row}: {:?}", ran.log);
        assert_eq!(
            ran.completion["refused"],
            json!(true),
            "{row}: {:?}",
            ran.completion
        );
    }
}

/// base64url without padding (RFC 4648 §5).
fn base64_url(text: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text)
}

/// Catches a start form that neither path serves. `main`'s flow reads the link's query members as
/// an object; SDK apps start every presentation so. The core path reads those that name a
/// `request_uri` and a `client_id` as it reads the link (RFC 9101 §5.2), and those of a
/// `redirect_uri` Client Identifier by value (§5.9.3). It restarts the others on `main`'s path
/// before it sends or asks anything.
#[tokio::test]
async fn each_start_form_takes_the_path_that_reads_it() {
    let object = || signed("direct_post", &p256_key(), "");
    let dc_api = json!({
        "origin": "https://client.example.org",
        "protocol": "openid4vp-v1-unsigned",
        "data": {
            "response_type": "vp_token",
            "response_mode": "dc_api",
            "nonce": NONCE,
            "dcql_query": pid_query(),
        },
    });
    let by_value = json!({
        "client_id": SAN,
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "nonce": NONCE,
        "response_uri": RESPONSE_URI,
        "state": STATE,
        "dcql_query": pid_query().to_string(),
    });
    let request = signed_object(&payload(SAN, "direct_post", &p256_key(), &pid_query(), ""));
    // OpenID4VP 1.0 §5.9.3's request by value, which the core path reads.
    let redirect_uri = json!({
        "client_id": format!("redirect_uri:{RESPONSE_URI}"),
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "nonce": NONCE,
        "state": STATE,
        "dcql_query": pid_query().to_string(),
    });
    // (row, start, the core path presents)
    let rows: [(&str, Value, bool); 9] = [
        ("the link", json!(link(SAN)), true),
        ("redirect_uri parameters by value", redirect_uri, true),
        (
            "the link's members",
            json!({"client_id": SAN, "request_uri": REQUEST_URI}),
            true,
        ),
        (
            "the link's members, request_uri_method get",
            json!({"client_id": SAN, "request_uri": REQUEST_URI, "request_uri_method": "get"}),
            true,
        ),
        ("a DC API request", dc_api, true),
        (
            "a bare request_uri",
            json!({"request_uri": REQUEST_URI}),
            false,
        ),
        ("parameters by value", by_value, false),
        (
            "request by value",
            json!({"client_id": SAN, "request": request}),
            false,
        ),
        (
            "a member that is no string",
            json!({"client_id": SAN, "request_uri": REQUEST_URI, "max_age": 60}),
            false,
        ),
    ];
    for (row, params, core) in rows {
        let ran = run(params, object()).await;
        if core {
            assert_eq!(ran.legacy, 0, "{row}: {:?}", ran.log);
            assert_eq!(
                ran.completion["presented"],
                json!(true),
                "{row}: {:?} {:?}",
                ran.log,
                ran.completion
            );
        } else {
            assert_eq!(ran.legacy, 1, "{row}: {:?} {:?}", ran.log, ran.completion);
            let acted = ran.log.iter().any(|line| {
                line.starts_with("http") || (line.starts_with("ask") && line != "ask wallet")
            });
            assert!(!acted, "{row}: {:?}", ran.log);
        }
    }
}

/// A Verifier leaf for `client.example.org` on the key `pair`, self-signed, as `x5c` holds it.
fn leaf_of(pair: &rcgen::KeyPair) -> String {
    use base64::Engine;
    let certificate = rcgen::CertificateParams::new(vec![common::DNS.to_owned()])
        .expect("the parameters")
        .self_signed(pair)
        .expect("the leaf");
    base64::engine::general_purpose::STANDARD.encode(certificate.der())
}

/// The fixed-width `r ‖ s` of an ECDSA signature in DER (RFC 3279 §2.2.3), as JOSE writes it
/// (RFC 7518 §3.4).
fn fixed(der: &[u8], width: usize) -> Vec<u8> {
    let integer = |at: usize| -> (Vec<u8>, usize) {
        assert_eq!(der[at], 0x02, "an INTEGER");
        let length = usize::from(der[at + 1]);
        let value = &der[at + 2..at + 2 + length];
        let value = value.strip_prefix(&[0]).unwrap_or(value);
        let mut padded = vec![0; width - value.len()];
        padded.extend_from_slice(value);
        (padded, at + 2 + length)
    };
    assert_eq!(der[0], 0x30, "a SEQUENCE");
    let (r, next) = integer(2);
    let (s, _) = integer(next);
    [r, s].concat()
}

/// The Request Object of `payload`, signed under `alg` by `pair`, its leaf in `x5c`; `width` is
/// an ECDSA coordinate's octets, `None` for EdDSA.
fn signed_under(alg: &str, pair: &rcgen::KeyPair, width: Option<usize>, payload: &str) -> String {
    use rcgen::SigningKey as _;
    let header = json!({"alg": alg, "typ": "oauth-authz-req+jwt", "x5c": [leaf_of(pair)]});
    let input = format!(
        "{}.{}",
        base64_url(&header.to_string()),
        base64_url(payload)
    );
    let signature = pair.sign(input.as_bytes()).expect("signs");
    let signature = width.map_or(signature.clone(), |width| fixed(&signature, width));
    use base64::Engine;
    format!(
        "{input}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature)
    )
}

/// Catches a Request Object `main` presented that the core path refuses finally: one signed under
/// an `alg` outside HAIP's ES256 (HAIP §7). `main` verified ES384 Request Objects (5212b846), and
/// its path verifies every asymmetric JOSE `alg` under the key the prefix binds; the restart
/// keeps them. An `alg` neither path verifies stays final.
#[tokio::test]
async fn a_request_signed_outside_haip_presents_on_mains_path() {
    let payload = payload(SAN, "direct_post", &p256_key(), &pid_query(), "");
    let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("a P-384 key");
    let ed25519 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("an Ed25519 key");
    let p256 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a P-256 key");
    // (row, the Request Object, main's path presents it)
    let rows = [
        (
            "ES384 under a P-384 leaf",
            signed_under("ES384", &p384, Some(48), &payload),
            true,
        ),
        (
            "EdDSA under an Ed25519 leaf",
            signed_under("EdDSA", &ed25519, None, &payload),
            true,
        ),
        (
            "HS256, which neither path verifies",
            signed_under("HS256", &p256, Some(32), &payload),
            false,
        ),
    ];
    for (row, object, presents) in rows {
        let log = Arc::new(Log::default());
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
        let mut host = WalletHost::new(
            Arc::clone(&log),
            Some(wallet(&[pid("1990-01-01")])),
            Acts::Return,
        );
        host.legacy_birthdate = Some("1990-01-01".to_owned());
        let sink = Arc::new(Sink::default());
        let ctx = context(Arc::new(host), Arc::clone(&http), Arc::clone(&sink));
        engine_oid4vp::Oid4vpFlow::new(Some(Arc::new(Trust::permitting(Arc::clone(&log)))))
            .start_flow(&ctx, &start(json!(link(SAN))))
            .await
            .unwrap_or_else(|e| panic!("{row}: {e:?} {:?}", log.lines()));
        let completion = sink.completion().unwrap_or(Value::Null);
        let lines = log.lines();
        if presents {
            assert_eq!(
                completion["presented"],
                json!(true),
                "{row}: {completion} {lines:?}"
            );
            assert!(
                lines.contains(&"ask vp".to_owned()),
                "{row}: main's path: {lines:?}"
            );
            let posted = http.posted();
            let [form] = posted.as_slice() else {
                panic!("{row}: one answer, got {posted:?}")
            };
            assert!(
                form.iter().any(|(name, _)| name == "vp_token"),
                "{row}: {form:?}"
            );
        } else {
            // A7's code (RFC 9101 §6.2): the request object is invalid.
            assert_eq!(
                completion["reason"],
                json!("invalid_request_object"),
                "{row}: {completion}"
            );
            assert!(
                !lines.contains(&"match".to_owned()),
                "{row}: final: {lines:?}"
            );
        }
    }
}
