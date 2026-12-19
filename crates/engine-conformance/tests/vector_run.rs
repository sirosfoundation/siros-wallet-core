//! The runner's own proof: a full vector, schema-validated and run
//! against the real engine — the pre-authorized OID4VCI issuance, end
//! to end, with the world asserting every fetch and every host ask.

mod presentation;

use engine_conformance::runner::{run_vector, Verdict};
use engine_conformance::script::{Capability, VectorFile, VectorKind};
use engine_conformance::{load_from, repository, repository_dir, schema_path};

/// A minimal valid generator block (the schema requires the repo, the
/// full commit and the date).
fn generator() -> engine_conformance::script::Generator {
    engine_conformance::script::Generator {
        repo: "sirosfoundation/engine-vectors".to_owned(),
        commit: "0000000000000000000000000000000000000000".to_owned(),
        date: "2026-11-03".to_owned(),
    }
}

/// The transcript vector over `setup` and `script` ([`parsed`]).
fn vector(
    id: &str,
    provenance: &str,
    setup: serde_json::Value,
    script: serde_json::Value,
) -> VectorFile {
    parsed(transcript_document(id, provenance, setup, script))
}

/// A transcript vector document over `setup` and `script`.
fn transcript_document(
    id: &str,
    provenance: &str,
    setup: serde_json::Value,
    script: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "description": "the runner self-test",
        "provenance": provenance,
        "generator": {
            "repo": "sirosfoundation/engine-vectors",
            "commit": "0000000000000000000000000000000000000000",
            "date": "2026-11-03"
        },
        "spec_refs": ["the runner self-test"],
        "setup": setup,
        "script": script,
    })
}

/// The vector of a JSON document, validated against the real schema
/// first — the same gate load() applies to the files.
fn parsed(document: serde_json::Value) -> VectorFile {
    // The real schema must accept the document before it runs: the
    // self-test validates the validator too.
    let schema_text = std::fs::read_to_string(schema_path())
        .unwrap_or_else(|err| panic!("read the schema: {err}"));
    let schema: serde_json::Value =
        serde_json::from_str(&schema_text).unwrap_or_else(|err| panic!("parse the schema: {err}"));
    engine_conformance::schema::validate(&schema, &document)
        .unwrap_or_else(|errors| panic!("the self-test vector fails the schema: {errors:?}"));

    serde_json::from_value(document).unwrap_or_else(|err| panic!("deserialize the vector: {err}"))
}

/// The pre-authorized OID4VCI transcript: the offer, the issuer
/// metadata, the AS metadata, the token exchange, the proof signing,
/// the credential request, the notification, and the completion.
fn preauth_setup() -> serde_json::Value {
    serde_json::json!({
        "time": 1_700_000_000,
        "entropy_seed": 42,
        "pdp": { "trusted": true, "decision": "self-test" }
    })
}

fn preauth_script() -> serde_json::Value {
    serde_json::json!([
        {
            "wmp_in": {
                "method": "wmp.flow.start",
                "params": {
                    "flow_id": "flow-selftest-1",
                    "flow_type": "oid4vci",
                    "params": {
                        "credential_issuer": "https://issuer.example",
                        "credential_configuration_ids": ["UniversityDegree"],
                        "grants": {
                            "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                                "pre-authorized_code": "preauth-code-1"
                            }
                        }
                    }
                }
            }
        },
        {
            "http_out": {
                "expect": {
                    "method": "GET",
                    "url": "https://issuer.example/.well-known/openid-credential-issuer",
                    "purpose": "IssuerMetadata"
                },
                "reply": {
                    "status": 200,
                    "content_type": "application/json",
                    "body": {
                        "credential_issuer": "https://issuer.example",
                        "authorization_servers": ["https://as.example"],
                        "credential_configurations_supported": {
                            "UniversityDegree": { "scope": "openid", "format": "dc+sd-jwt" }
                        }
                    }
                }
            }
        },
        {
            "http_out": {
                "expect": {
                    "method": "GET",
                    "url": "https://as.example/.well-known/oauth-authorization-server",
                    "purpose": "AsMetadata"
                },
                "reply": {
                    "status": 200,
                    "body": {
                        "issuer": "https://as.example",
                        "token_endpoint": "https://as.example/token"
                    }
                }
            }
        },
        {
            "http_out": {
                "expect": {
                    "method": "POST",
                    "url": "https://as.example/token",
                    "purpose": "Token",
                    "form": {
                        "grant_type": "urn:ietf:params:oauth:grant-type:pre-authorized_code",
                        "pre-authorized_code": "preauth-code-1"
                    }
                },
                "reply": {
                    "status": 200,
                    "body": {
                        "access_token": "at-selftest-1",
                        "token_type": "Bearer",
                        "c_nonce": "nonce-selftest-1"
                    }
                }
            }
        },
        {
            "host_ask": {
                "expect": { "kind": "sign" },
                "answer": { "value": { "signature": [1, 2, 3, 4] } }
            }
        },
        {
            "http_out": {
                "expect": {
                    "method": "POST",
                    "url": "https://issuer.example/credential",
                    "purpose": "Credential",
                    "json": {
                        "credential_configuration_id": "UniversityDegree"
                    }
                },
                "reply": {
                    "status": 200,
                    "body": {
                        "credential": "credential-jwt-selftest-1",
                        "notification_id": "notif-selftest-1"
                    }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": { "flow_id": "flow-selftest-1", "step": "parsing_offer" }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": {
                        "flow_id": "flow-selftest-1",
                        "step": "offer_parsed",
                        "payload": {
                            "credential_issuer": "https://issuer.example",
                            "credential_configuration_ids": ["UniversityDegree"]
                        }
                    }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": { "flow_id": "flow-selftest-1", "step": "fetching_metadata" }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": { "flow_id": "flow-selftest-1", "step": "metadata_fetched" }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": { "flow_id": "flow-selftest-1", "step": "as_discovered" }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": { "flow_id": "flow-selftest-1", "step": "evaluating_trust" }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": { "flow_id": "flow-selftest-1", "step": "trust_evaluated" }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": { "flow_id": "flow-selftest-1", "step": "exchanging_token" }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": { "flow_id": "flow-selftest-1", "step": "token_obtained" }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": { "flow_id": "flow-selftest-1", "step": "requesting_credential" }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.progress",
                    "params": { "flow_id": "flow-selftest-1", "step": "credential_received" }
                }
            }
        },
        {
            "wmp_out": {
                "expect": {
                    "method": "wmp.flow.complete",
                    "params": {
                        "flow_id": "flow-selftest-1",
                        "result": { "credential": "credential-jwt-selftest-1" }
                    }
                }
            }
        }
    ])
}

#[test]
fn the_pre_authorized_flow_runs_end_to_end() {
    // The runner drives the real engine — the runtime, both flow
    // families, the session service — through the whole transcript.
    let vector = vector(
        "selftest.vci.preauth.001",
        "spec",
        preauth_setup(),
        preauth_script(),
    );
    // The multi-threaded runtime: the flow methods bridge through
    // block_in_place, which the current-thread runtime forbids.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|err| panic!("build the tokio runtime: {err}"));
    let verdict = runtime.block_on(async { run_vector(&vector) });
    assert_eq!(
        verdict,
        Verdict::Pass,
        "the pre-authorized transcript must pass against the real engine"
    );
}

#[test]
fn a_mismatched_expectation_fails_with_the_difference() {
    // The token endpoint answers a different grant than the vector
    // expects: the world fails the vector with the difference.
    let mut steps = preauth_script().as_array().unwrap().clone();
    steps[3]["http_out"]["expect"]["form"]["pre-authorized_code"] =
        serde_json::json!("a-different-code");
    let script = serde_json::Value::Array(steps);

    let vector = vector(
        "selftest.vci.preauth.mismatch",
        "spec",
        preauth_setup(),
        script,
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|err| panic!("build the tokio runtime: {err}"));
    let verdict = runtime.block_on(async { run_vector(&vector) });
    match verdict {
        Verdict::Fail(reason) => {
            assert!(
                reason.contains("pre-authorized_code"),
                "the failure names the member that differed: {reason}"
            );
        }
        other => panic!("the mismatch must fail, got {other:?}"),
    }
}

#[test]
fn an_unexpected_fetch_fails_the_vector() {
    // The script ends after the AS metadata: the token exchange the
    // engine makes has no http_out step, which fails the vector.
    let mut steps = preauth_script().as_array().unwrap().clone();
    steps.truncate(3);
    let script = serde_json::Value::Array(steps);

    let vector = vector(
        "selftest.vci.preauth.short",
        "spec",
        preauth_setup(),
        script,
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|err| panic!("build the tokio runtime: {err}"));
    let verdict = runtime.block_on(async { run_vector(&vector) });
    match verdict {
        Verdict::Fail(reason) => {
            assert!(
                reason.contains("unexpected HTTP request")
                    || reason.contains("was not satisfied")
                    || reason.contains("was never satisfied"),
                "the failure names the unscripted fetch: {reason}"
            );
        }
        other => panic!("the truncated script must fail, got {other:?}"),
    }
}

/// Runs a vector on the multi-threaded runtime the flow bridge needs.
fn run(vector: &VectorFile) -> Verdict {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|err| panic!("build the tokio runtime: {err}"));
    runtime.block_on(async { run_vector(vector) })
}

fn capabilities(names: &[&str]) -> Vec<Capability> {
    names.iter().map(|name| Capability::new(*name)).collect()
}

#[test]
fn a_vector_requiring_an_unsupported_capability_is_not_run() {
    // The runner contract: a runner skips, and reports, a vector whose
    // `requires` it cannot satisfy, naming what it lacks. The script is
    // the passing pre-authorized transcript, so a runner that ignored
    // `requires` would return Pass here.
    let mut vector = vector(
        "selftest.requires.es384.001",
        "spec",
        preauth_setup(),
        preauth_script(),
    );
    vector.requires = capabilities(&["alg:ES384", "alg:ES256", "crv:P-384"]);
    assert_eq!(
        run(&vector),
        Verdict::Unsupported(vec!["alg:ES384".to_owned(), "crv:P-384".to_owned()])
    );
}

#[test]
fn a_vector_requiring_only_supported_capabilities_runs() {
    // ES256 over P-256 is what the engine signs the transcript's proof
    // with; requiring it must not skip the vector.
    let mut vector = vector(
        "selftest.requires.es256.001",
        "spec",
        preauth_setup(),
        preauth_script(),
    );
    vector.requires = capabilities(&["alg:ES256", "alg:ESP256", "crv:P-256"]);
    assert_eq!(run(&vector), Verdict::Pass);
}

/// How the runner refuses a tampered vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The vector fails.
    Fail,
    /// The vector names a state the runner does not build, so it does not run.
    NotRun,
}

/// A JSON-RPC vector document: `setup`, the request `input` and the `expected_error` response.
fn rpc_document(
    id: &str,
    setup: serde_json::Value,
    input: serde_json::Value,
    expected_error: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "description": "the runner self-test",
        "provenance": "spec",
        "generator": {
            "repo": "sirosfoundation/wmp",
            "commit": "0000000000000000000000000000000000000000",
            "date": "2026-11-03"
        },
        "setup": setup,
        "input": input,
        "expected_error": expected_error,
    })
}

/// The vectors repository's `error-invitation-consumed`: a create that names a consumed nonce
/// is refused as consumed.
fn invitation_document() -> serde_json::Value {
    rpc_document(
        "selftest.rpc.invitation",
        serde_json::json!({
            "time": 1_700_000_000,
            "invitation_store": {
                "inv-7f3a9b2c4e5d6f1a": {"state": "consumed", "expires_at": 1_700_003_600}
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "msg-inv-001",
            "method": "wmp.session.create",
            "params": {
                "wmp": {"version": "0.1", "sender": "did:key:z6MkpTHR8VNs5zAqHJirMbFdV"},
                "participants": ["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"],
                "invitation_nonce": "inv-7f3a9b2c4e5d6f1a",
                "security": {"mode": "tls"}
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "msg-inv-001",
            "error": {
                "code": -31002,
                "message": "Not authorized",
                "data": {"reason": "invitation_consumed"}
            }
        }),
    )
}

/// The vectors repository's `error-deliver-sender-not-principal`: a deliver whose sender is not
/// the session's principal is refused.
fn session_document() -> serde_json::Value {
    rpc_document(
        "selftest.rpc.session",
        serde_json::json!({
            "time": 1_700_000_000,
            "session": {
                "ses-a1b2c3d4": {
                    "version": "0.1",
                    "security": {"mode": "tls"},
                    "principal": "x509:san:dns:alice.example.com",
                    "participants": [
                        "x509:san:dns:alice.example.com",
                        "x509:san:dns:bob.example.com"
                    ],
                    "capabilities_negotiated": ["messaging"]
                }
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "msg-snd-001",
            "method": "wmp.message.deliver",
            "params": {
                "wmp": {
                    "version": "0.1",
                    "session_id": "ses-a1b2c3d4",
                    "sender": "x509:san:dns:mallory.example.com"
                },
                "to": ["x509:san:dns:bob.example.com"],
                "content_type": "text/plain",
                "body": "Hello"
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": "msg-snd-001",
            "error": {"code": -31002, "message": "Not authorized"}
        }),
    )
}

/// The passing pre-authorized transcript as a vector document.
fn preauth_document() -> serde_json::Value {
    transcript_document(
        "selftest.vci.preauth.malformed",
        "spec",
        preauth_setup(),
        preauth_script(),
    )
}

/// The JSON object under `pointer` in a document.
fn object<'d>(
    document: &'d mut serde_json::Value,
    pointer: &str,
) -> &'d mut serde_json::Map<String, serde_json::Value> {
    document
        .pointer_mut(pointer)
        .and_then(serde_json::Value::as_object_mut)
        .unwrap_or_else(|| panic!("the document holds no object at {pointer}"))
}

/// A malformed vector cannot pass. Each row tampers a passing vector, and the runner refuses it
/// for the row's cause.
#[test]
fn a_malformed_vector_cannot_pass() {
    type Base = fn() -> serde_json::Value;
    type Tamper = fn(&mut serde_json::Value);
    for base in [invitation_document as Base, session_document] {
        assert_eq!(run(&parsed(base())), Verdict::Pass, "the untampered base");
    }
    let rows: [(&str, Base, Tamper, Refusal, &str); 14] = [
        (
            "setup.time absent",
            preauth_document,
            |document| {
                object(document, "/setup").remove("time");
            },
            Refusal::Fail,
            "setup.time is absent",
        ),
        (
            "setup.entropy_seed no integer",
            preauth_document,
            |document| document["setup"]["entropy_seed"] = serde_json::json!("42"),
            Refusal::Fail,
            "setup.entropy_seed is \"42\"",
        ),
        (
            "setup.pdp absent",
            preauth_document,
            |document| {
                object(document, "/setup").remove("pdp");
            },
            Refusal::Fail,
            "setup.pdp is absent",
        ),
        (
            "a setup member the runner does not build",
            preauth_document,
            |document| document["setup"]["flows"] = serde_json::json!({}),
            Refusal::NotRun,
            "setup.flows: the runner does not build it",
        ),
        (
            "a header the request lacks, expected by a wildcard",
            preauth_document,
            |document| {
                document["script"][1]["http_out"]["expect"]["headers"] =
                    serde_json::json!({"x-absent": "*"})
            },
            Refusal::Fail,
            ".x-absent: expected \"*\", found nothing (the member is absent)",
        ),
        (
            "an error_code without must_refuse",
            preauth_document,
            |document| document["script"][6]["wmp_out"]["error_code"] = serde_json::json!(-31006),
            Refusal::Fail,
            "step 6 (wmp_out): error_code -31006 without must_refuse",
        ),
        (
            "a reference to a binding no step captured",
            preauth_document,
            |document| {
                document["script"][0]["wmp_in"]["params"]["params"]["tx_code"] =
                    serde_json::json!("$.never.bound")
            },
            Refusal::Fail,
            "step 0 (wmp_in): params name the binding $.never.bound",
        ),
        (
            "a signature that the transcript forbids",
            preauth_document,
            |document| document["script"][4]["host_ask"]["no_ask"] = serde_json::json!(true),
            Refusal::Fail,
            "forbidden host ask: sign",
        ),
        (
            "a signature byte out of range",
            preauth_document,
            |document| {
                document["script"][4]["host_ask"]["answer"]["value"] =
                    serde_json::json!({"signature": [1, 2, 300]})
            },
            Refusal::Fail,
            "the scripted sign answer is not its shape",
        ),
        (
            "a sign ask the script does not answer",
            preauth_document,
            |document| {
                document["script"]
                    .as_array_mut()
                    .unwrap_or_else(|| panic!("the transcript holds a script"))
                    .remove(4);
            },
            Refusal::Fail,
            "step 4 was not satisfied before the next wmp step: the engine never made the request",
        ),
        (
            "an invitation record without expires_at",
            invitation_document,
            |document| {
                object(document, "/setup/invitation_store/inv-7f3a9b2c4e5d6f1a")
                    .remove("expires_at");
            },
            Refusal::Fail,
            "setup.invitation_store.inv-7f3a9b2c4e5d6f1a: missing field `expires_at`",
        ),
        (
            "a client certificate that is a number",
            invitation_document,
            |document| {
                document["setup"]["transport"] = serde_json::json!({"client_certificate": 5})
            },
            Refusal::Fail,
            "setup.transport.client_certificate is 5, neither a principal nor null",
        ),
        (
            "a session participant that is a number",
            session_document,
            |document| {
                document["setup"]["session"]["ses-a1b2c3d4"]["participants"] =
                    serde_json::json!(["x509:san:dns:alice.example.com", 7])
            },
            Refusal::Fail,
            "setup.session.ses-a1b2c3d4: invalid type: number, expected a string",
        ),
        (
            "a session of a version the engine does not speak",
            session_document,
            |document| {
                document["setup"]["session"]["ses-a1b2c3d4"]["version"] = serde_json::json!("0.2")
            },
            Refusal::NotRun,
            "setup.session.ses-a1b2c3d4.version 0.2: the engine speaks 0.1",
        ),
    ];
    for (name, base, tamper, refusal, cause) in rows {
        let mut document = base();
        tamper(&mut document);
        let (actual, reason) = match run(&parsed(document)) {
            Verdict::Fail(reason) => (Refusal::Fail, reason),
            Verdict::Unsupported(missing) => (Refusal::NotRun, missing.join("; ")),
            other => panic!("{name}: the runner gave {other:?}"),
        };
        assert_eq!(actual, refusal, "{name}: {reason}");
        assert!(
            reason.contains(cause),
            "{name}: {reason:?} names no {cause:?}"
        );
    }
}

/// A go-observed vector gates only before its `review_by` (the vectors
/// repository's README, provenance rule 3). Past the date without a
/// `review_reason` it skips, and without a date it fails.
#[test]
fn a_go_observed_vector_gates_only_before_its_review_date() {
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_else(|err| panic!("the clock reads before the epoch: {err}"))
        .as_secs()
        / 86_400;
    let yesterday = unix_to_date(((today - 1) * 86_400) as i64);
    type Reason = fn(&Verdict) -> Option<&String>;
    let skip: Reason = |verdict| match verdict {
        Verdict::Skip(reason) => Some(reason),
        _ => None,
    };
    let fail: Reason = |verdict| match verdict {
        Verdict::Fail(reason) => Some(reason),
        _ => None,
    };
    // The review date, the verdict, and what its reason names.
    let rows: [(Option<String>, Reason, &str); 3] = [
        (Some(yesterday), skip, "past its review_by"),
        (None, fail, "without review_by"),
        (Some("2026-02-30".to_owned()), fail, "is not a date"),
    ];
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|err| panic!("build the tokio runtime: {err}"));
    for (review_by, reason_of, named) in rows {
        let vector = VectorFile {
            id: "selftest.sunset.001".to_owned(),
            description: "the sunset".to_owned(),
            provenance: "go-observed".to_owned(),
            generator: generator(),
            review_by: review_by.clone(),
            review_reason: None,
            spec_refs: None,
            known_divergence: None,
            requires: vec![],
            config: None,
            setup: Some(preauth_setup()),
            kind: VectorKind::Transcript { script: vec![] },
            notes: None,
        };
        let verdict = runtime.block_on(async { run_vector(&vector) });
        let reason = reason_of(&verdict)
            .unwrap_or_else(|| panic!("review_by {review_by:?}: the wrong verdict {verdict:?}"));
        assert!(
            reason.contains(named),
            "review_by {review_by:?}: the reason names {named:?}: {reason}"
        );
    }
}

/// YYYY-MM-DD for a unix timestamp.
fn unix_to_date(timestamp: i64) -> String {
    let days = timestamp.div_euclid(86_400);
    // The civil-from-days algorithm (Howard Hinnant).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// The vectors repository, when it is present. Without one at
/// [`repository_dir`] the repository's vectors do not run, and a line on
/// stderr says so past the test harness's capture.
fn present_repository() -> Option<std::path::PathBuf> {
    use std::io::Write;
    let located = repository().unwrap_or_else(|reason| panic!("locate the vectors: {reason}"));
    if located.is_none() {
        writeln!(
            std::io::stderr(),
            "engine-vectors: no repository at {}; its vectors do not run",
            repository_dir().display()
        )
        .unwrap_or_else(|err| panic!("write to stderr: {err}"));
    }
    located
}

/// No vector is silently left out: each entry of the vectors directory
/// that is no readable `.json` vector fails the load, and the error names
/// the entry and its cause.
#[test]
fn an_entry_that_is_no_readable_vector_fails_the_load() {
    type Make = fn(&std::path::Path) -> std::io::Result<()>;
    // The entry, how the fixture makes it, and the cause the error names.
    let rows: [(&str, Make, &str); 2] = [
        (
            "unreadable.json",
            |path| std::fs::create_dir(path),
            "os error",
        ),
        (
            "notes.md",
            |path| std::fs::write(path, "{}"),
            "no .json vector",
        ),
    ];
    for (index, (name, make, cause)) in rows.into_iter().enumerate() {
        let repository = std::env::temp_dir().join(format!(
            "engine-conformance-load-{}-{index}",
            std::process::id()
        ));
        let vectors = repository.join("vectors");
        std::fs::create_dir_all(&vectors).unwrap_or_else(|err| panic!("make the fixture: {err}"));
        std::fs::write(repository.join("vector-schema.json"), "{}")
            .unwrap_or_else(|err| panic!("write the fixture's schema: {err}"));
        make(&vectors.join(name)).unwrap_or_else(|err| panic!("make the entry {name}: {err}"));
        let loaded = load_from(&repository);
        std::fs::remove_dir_all(&repository)
            .unwrap_or_else(|err| panic!("remove the fixture: {err}"));
        let reason = loaded.expect_err("the entry fails the load");
        assert!(
            reason.contains(name) && reason.contains(cause),
            "the error names the entry {name} and the cause {cause:?}: {reason}"
        );
    }
}

#[test]
fn the_repository_vectors_run_on_the_wallet_engine() {
    // The repository's scenario files, loaded and run through the same
    // path CI uses.
    let Some(repository) = present_repository() else {
        return;
    };
    let vectors = match load_from(&repository) {
        Ok(vectors) => vectors,
        Err(reason) => panic!("the vectors repository must load: {reason}"),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|err| panic!("build the tokio runtime: {err}"));
    let mut report = engine_conformance::runner::Report::default();
    let mut problems = Vec::new();
    for vector in &vectors {
        let verdict = runtime.block_on(async { run_vector(vector) });
        match &verdict {
            Verdict::Pass => {}
            // The pinned schema predates setup.wallet. Each such row
            // has a separately gated wallet equivalent.
            Verdict::Unsupported(missing)
                if presentation::replaced(&vector.id)
                    && missing.len() == 1
                    && vector
                        .setup
                        .as_ref()
                        .is_some_and(|setup| setup.get("wallet").is_none()) => {}
            Verdict::Unsupported(_)
                if !engine_conformance::capabilities::missing(&vector.requires).is_empty() => {}
            // A live select_credentials action belongs to the remote
            // server. Only this one RPC fixture still needs that state.
            Verdict::Unsupported(missing)
                if vector.id == "flow-select-credentials-refused-selection-handle"
                    && missing.len() == 1
                    && vector
                        .setup
                        .as_ref()
                        .is_some_and(|setup| setup.get("flows").is_some()) => {}
            other => problems.push(format!(
                "the repository vector {} must pass, got {other:?}",
                vector.id
            )),
        }
        report.record(&vector.id, &vector.provenance, verdict);
    }
    // The summary first, written past the test harness's capture, so
    // every run (a failing one too) shows how many vectors did not run
    // and why.
    use std::io::Write;
    writeln!(std::io::stderr(), "{}", report.summary())
        .unwrap_or_else(|err| panic!("write the summary to stderr: {err}"));
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
