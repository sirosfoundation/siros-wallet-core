//! Wallet scenarios paired with engine-vectors 2506353. That schema lacks
//! core_consent, authentication and act. Run these separately through the
//! WMP peer, using issued test credentials and actual holder signatures.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use engine_conformance::{
    runner::{run_vector, Verdict},
    script::{Step, VectorFile, VectorKind},
};
use serde_json::{json, Value};
use siros_testkit::{
    fixtures::{Held, B26_KEY, NONCE, ORIGIN},
    holder,
    jose::{compact_jws, sign, VERIFIER_SECRET},
    render::Language,
    x509::{certificate, header, point, x509_hash, x5c, Leaf},
};

const NOW: u64 = 1_785_000_000;
const REQUEST: &str = "https://verifier.example/request";
const RESPONSE: &str = "https://verifier.example/response";
const RETURN: &str = "https://verifier.example/done";
const SAN: &str = "x509_san_dns:verifier.example";
const MDL: &str = "org.iso.18013.5.1.mDL";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Two,
    Mdoc,
    Decline,
    Encrypted,
    NoKey,
    Hash,
    WrongHash,
    Browser,
    Unmet,
    Origin,
    ResponseUri,
    Multi,
    BadFirst,
}
use Case::*;

const REPLACEMENTS: &[(&str, Case)] = &[
    ("vp.presentation.basic.001", Two),
    ("vp.oidf.mdoc.basic.001", Mdoc),
    ("vp.decline.plain-post.001", Decline),
    ("vp.jarm.enc-default.001", Encrypted),
    ("vp.jarm.refusal-not-sent.001", NoKey),
    ("vp.oidf.x509-hash.basic.001", Hash),
    ("vp.oidf.x509-hash.mismatch.001", WrongHash),
    ("vp.oidf.dcapi.basic.001", Browser),
    ("vp.oidf.dcapi.access-denied.001", Unmet),
    ("vp.oidf.dcapi.origin-mismatch.001", Origin),
    ("vp.oidf.dcapi.response-uri-refused.001", ResponseUri),
    ("vp.oidf.dcapi.multisigned.basic.001", Multi),
    ("vp.oidf.dcapi.multisigned.one-invalid.001", BadFirst),
];

pub(super) fn replaced(id: &str) -> bool {
    REPLACEMENTS.iter().any(|(source, _)| *source == id)
}

fn wallet_and_query(case: Case) -> (Value, Value, Vec<&'static str>) {
    let ids = match case {
        Two => vec!["pid", "degree"],
        Mdoc => vec!["mdl"],
        _ => vec!["pid"],
    };
    let mut credentials = vec![];
    let mut queries = vec![];
    for &id in &ids {
        let (format, view, meta, path) = if id == "mdl" {
            (
                "mso_mdoc",
                json!({"type":MDL,"metadata":{},"values":{"org.iso.18013.5.1":{"given_name":"Erika"}},"issuer_alg":-7,"device_alg":-7,"device_curve":"P-256"}),
                json!({"doctype_value":MDL}),
                json!(["org.iso.18013.5.1", "given_name"]),
            )
        } else {
            let vct = format!("urn:eudi:{id}:1");
            (
                "dc+sd-jwt",
                json!({"type":vct,"metadata":{},"values":{"given_name":"Erika"},"alg":"ES256","curve":"P-256","key_alg":"ES256","key_curve":"P-256"}),
                json!({"vct_values":[vct]}),
                json!(["given_name"]),
            )
        };
        queries.push(json!({"id":format!("{id}-query"),"format":format,"meta":meta,"claims":[{"path":path}]}));
        if case != Unmet {
            let held = Held::new(id, format, view.to_string())
                .with_issued()
                .expect("issued credential");
            let documents: Vec<_> = held
                .documents
                .iter()
                .map(|(key, data)| json!({"key":key,"content":B64.encode(data)}))
                .collect();
            credentials.push(json!({"id":id,"format":format,"view":held.view,"bound":true,"usable":true,"documents":documents}));
        }
    }
    (
        json!({"credentials":credentials,"wording":{"locales":["en"],"sources":Language::English.sources()}}),
        json!({"credentials":queries}),
        ids,
    )
}

// OpenID4VP Appendix A.3.2.2 puts client_id in each protected header.
// With one invalid signature the second identifier must authenticate.
fn multi(payload: &Value, mut header: Value, hash: &str, damage: bool) -> Value {
    let payload = B64.encode(payload.to_string());
    let mut signatures = vec![];
    for id in [SAN, hash] {
        header["client_id"] = json!(id);
        let protected = B64.encode(header.to_string());
        let signed_payload = if damage && id == SAN {
            "wrong"
        } else {
            &payload
        };
        let signature =
            sign(&VERIFIER_SECRET, &format!("{protected}.{signed_payload}")).expect("sign");
        signatures.push(json!({"protected":protected,"signature":signature}));
    }
    json!({"payload":payload,"signatures":signatures})
}

fn progress(step: &str) -> Value {
    json!({"wmp_out":{"expect":{"method":"wmp.flow.progress","params":{"flow_id":"test-vp","step":step}}}})
}

fn ask(kind: &str, inputs: Value, answer: Value) -> Value {
    json!({"host_ask":{"expect":{"kind":kind,"inputs":inputs},"answer":{"value":answer}}})
}

fn choose(ask: &Value) -> Result<Value, String> {
    let slots = ask["consents"]["plans"][0]["slots"]
        .as_array()
        .ok_or("missing slots")?;
    let ids: Vec<_> = slots
        .iter()
        .map(|slot| {
            assert_eq!(slot["selected"], json!([0]), "one record per query");
            &slot["options"][0]["id"]
        })
        .collect();
    Ok(json!({"ids":ids}))
}

fn signature(ask: &Value) -> Result<Value, String> {
    let bytes: Vec<u8> =
        serde_json::from_value(ask["to_sign"].clone()).map_err(|error| error.to_string())?;
    if ask["purpose"] == "sd_jwt_key_binding" {
        let text = std::str::from_utf8(&bytes).unwrap();
        let claims: Value =
            serde_json::from_slice(&B64.decode(text.split_once('.').unwrap().1).unwrap()).unwrap();
        assert_eq!(claims["nonce"], NONCE);
    }
    let bytes = holder::sign("ES256", &bytes).map_err(|error| error.to_string())?;
    Ok(json!({"signature":bytes}))
}

fn request(case: Case, dcql: Value, browser: bool) -> (Vec<Value>, String) {
    let leaf = certificate(&Leaf {
        subject: "verifier.example",
        point: point(VERIFIER_SECRET.octets()).unwrap(),
        dns: &["verifier.example"],
        uris: &[],
    })
    .unwrap();
    let hash = x509_hash(&leaf);
    let header = header(&x5c(&leaf).unwrap());
    let mode = if browser {
        "dc_api"
    } else if matches!(case, NoKey | Encrypted) {
        "direct_post.jwt"
    } else {
        "direct_post"
    };
    let mut payload =
        json!({"response_type":"vp_token","response_mode":mode,"dcql_query":dcql,"nonce":NONCE});
    let mut script = vec![];
    let mut start = |params: Value| {
        script.push(json!({"wmp_in":{"method":"wmp.flow.start","params":{"flow_type":"oid4vp","flow_id":"test-vp","params":params}}}))
    };
    let verifier = match case {
        Hash | BadFirst => &hash,
        Browser | Unmet | ResponseUri => ORIGIN,
        _ => SAN,
    };
    if browser {
        let data = match case {
            Multi | BadFirst => {
                payload["expected_origins"] = json!([ORIGIN]);
                multi(
                    &payload,
                    serde_json::from_str(&header).unwrap(),
                    &hash,
                    case == BadFirst,
                )
            }
            Origin => {
                payload["expected_origins"] = json!(["https://other.example"]);
                payload["client_id"] = json!(SAN);
                json!({"request":compact_jws(&VERIFIER_SECRET,&header,&payload.to_string()).unwrap()})
            }
            // The pin expected rejection. OpenID4VP 1.0 Appendix A.2
            // ignores this parameter. The browser alone gets the response.
            ResponseUri => {
                payload["response_uri"] = json!(RESPONSE);
                payload
            }
            _ => payload,
        };
        let protocol = match case {
            Multi | BadFirst => "openid4vp-v1-multisigned",
            Origin => "openid4vp-v1-signed",
            _ => "openid4vp-v1-unsigned",
        };
        start(json!({"origin":ORIGIN,"protocol":protocol,"data":data}));
    } else {
        let client = if case == WrongHash {
            x509_hash(b"other leaf")
        } else {
            verifier.to_owned()
        };
        payload["client_id"] = json!(client);
        payload["state"] = json!("state");
        payload["response_uri"] = json!(RESPONSE);
        if case == Encrypted {
            let key: Value = serde_json::from_str(B26_KEY).unwrap();
            payload["client_metadata"] = json!({"jwks":{"keys":[key]}});
        }
        let signed = compact_jws(&VERIFIER_SECRET, &header, &payload.to_string()).unwrap();
        start(json!({"client_id":client,"request_uri":REQUEST}));
        script.push(json!({"http_out":{"expect":{"method":"GET","url":REQUEST,"purpose":"RequestObject","redirects":"None"},
            "reply":{"status":200,"content_type":"application/oauth-authz-req+jwt","body":signed}}}));
    }
    (script, verifier.to_owned())
}

fn wallet_effects(script: &mut Vec<Value>, case: Case, ids: &[&str], browser: bool) -> Value {
    // Refusals must bypass signing, even if an unexpected host call would fail.
    if matches!(case, Decline | Origin | WrongHash | Unmet | NoKey) {
        for kind in ["authentication", "sign"] {
            script.push(json!({"host_ask":{"expect":{"kind":kind},"no_ask":true}}));
        }
    }
    if case == Decline {
        script.push(ask(
            "core_consent",
            json!({"flow_id":"test-vp"}),
            json!({"declined":true}),
        ));
        return json!({"declined":true});
    }
    if matches!(case, Origin | WrongHash | Unmet | NoKey) {
        script.push(json!({"host_ask":{"expect":{"kind":"core_consent"},"no_ask":true}}));
        if case == WrongHash {
            script.push(ask(
                "act",
                json!({"recipient":{"kind":"unverified","host":"verifier.example"}}),
                json!({"act":"dismiss"}),
            ));
            return json!({"refused":true,"dismissed":true,"rule":"err.openid4vp.authenticate.a5"});
        }
        let error = if case == Unmet {
            "access_denied"
        } else {
            "invalid_request"
        };
        script.push(ask("act", json!({"error":error}), json!({"act":"return"})));
        return match case {
            Unmet => json!({"refused":true,"dc_api_response":{"error":error}}),
            Origin => {
                json!({"refused":true,"rule":"err.openid4vp.rules.c8","dc_api_response":{"error":error}})
            }
            _ => json!({"refused":true,"reason":error}),
        };
    }
    script.push(ask(
        "core_consent",
        json!({"flow_id":"test-vp"}),
        Value::Null,
    ));
    script.push(ask(
        "authentication",
        json!({"need":"presence"}),
        json!({"completed_at":NOW,"factors":[{"category":"possession","holder":"software"}]}),
    ));
    for &id in ids {
        let purpose = if id == "mdl" {
            "mdoc_device_authentication"
        } else {
            "sd_jwt_key_binding"
        };
        script.push(ask(
            "sign",
            json!({"key_id":id,"purpose":purpose,"algorithm":"ES256"}),
            Value::Null,
        ));
    }
    let mut result = json!({"presented":true,"credential_ids":ids});
    if browser {
        result["dc_api_response"] = json!({"vp_token":{"pid-query":["ey*"]}});
    }
    result
}

fn post(script: &mut Vec<Value>, case: Case, redirect: bool) {
    // OpenID4VP §§8.2, 8.3.1. Without an encryption key the error still
    // returns in a plain form after the user's act.
    let form = match case {
        NoKey => json!({"error":"invalid_request","state":"state"}),
        Decline => json!({"error":"access_denied","state":"state"}),
        Encrypted => {
            json!({"response":{"$jwe_header":{"alg":"ECDH-ES","enc":"A128GCM","kid":"1"}}})
        }
        Mdoc => json!({"state":"state","vp_token":r#"{"mdl-query":["*"#}),
        Hash => json!({"state":"state","vp_token":r#"{"pid-query":["ey*"#}),
        _ => json!({"state":"state","vp_token":"{*"}),
    };
    let body = if redirect {
        json!({"redirect_uri":RETURN})
    } else {
        json!({})
    };
    script.push(json!({"http_out":{
        "expect":{"method":"POST","url":RESPONSE,"purpose":"DirectPost","form":form,"redirects":"None"},
        "reply":{"status":200,"body":body}
    }}));
    if redirect {
        script.push(ask("open_authorization", json!({"url":RETURN}), json!({})));
    }
}

fn scenario(source: &str, case: Case) -> VectorFile {
    let (wallet, dcql, ids) = wallet_and_query(case);
    let browser = matches!(
        case,
        Browser | Unmet | Origin | ResponseUri | Multi | BadFirst
    );
    let redirect = matches!(case, Two | Hash | Mdoc);
    let (mut script, verifier) = request(case, dcql, browser);
    let result = wallet_effects(&mut script, case, &ids, browser);
    if !browser && case != WrongHash {
        post(&mut script, case, redirect);
    }
    script.push(progress("parsing_request"));
    script.push(progress("request_parsed"));
    if case != WrongHash {
        script.push(progress("evaluating_verifier_trust"));
        let mut trust = progress("trust_evaluated");
        trust["wmp_out"]["expect"]["params"]["payload"] =
            json!({"trusted":true,"verifier":verifier});
        script.push(trust);
        match case {
            Origin | Unmet | NoKey => script.push(progress("no_matching_credential")),
            Decline => (),
            _ => script.push(progress("credential_selection")),
        }
        if !browser {
            script.push(progress("submitting_response"));
        } else if !matches!(case, Unmet | Origin) {
            script.push(progress("response_returned"));
        }
        if redirect {
            script.push(progress("redirect_opened"));
        }
    }
    script.push(json!({"wmp_out":{"expect":{"method":"wmp.flow.complete","params":{"flow_id":"test-vp","result":result}}}}));
    let setup = json!({"wallet":wallet,"pdp":{"trusted":true},"time":NOW,"entropy_seed":42});
    let mut vector: VectorFile = serde_json::from_value(super::transcript_document(
        &format!("wallet.{source}"),
        "spec",
        setup,
        json!(script),
    ))
    .unwrap();
    let VectorKind::Transcript { script } = &mut vector.kind else {
        panic!("transcript")
    };
    for step in script {
        if let Step::HostAsk { host_ask } = step {
            if let Some(answer) = host_ask
                .answer
                .as_mut()
                .filter(|answer| answer.value.is_none())
            {
                answer.compute = Some(match host_ask.expect.kind.as_str() {
                    "sign" => signature,
                    "core_consent" => choose,
                    other => panic!("no generated answer to {other}"),
                });
            }
        }
    }
    vector
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_presentations() {
    let mut failures = vec![];
    for &(source, case) in REPLACEMENTS {
        let verdict = run_vector(&scenario(source, case));
        if verdict != Verdict::Pass {
            failures.push(format!("{source}: {verdict:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
