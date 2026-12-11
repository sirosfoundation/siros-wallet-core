//! The runner's own proof: a full vector, schema-validated and run
//! against the real engine — the pre-authorized OID4VCI issuance, end
//! to end, with the world asserting every fetch and every host ask.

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

/// Builds a vector from its JSON document, validated against the real
/// schema first — the same gate load() applies to the files.
fn vector(
    id: &str,
    provenance: &str,
    setup: serde_json::Value,
    script: serde_json::Value,
) -> VectorFile {
    let document = serde_json::json!({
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
    });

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
fn the_repository_vector_runs() {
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
            // A capability skip is only possible for a vector that
            // declares `requires`; every other vector must pass, as
            // before the gate existed.
            Verdict::Unsupported(_) if !vector.requires.is_empty() => {}
            // The runner contract's own sentence (§The JSON-RPC
            // vectors): "A runner that cannot build a state a vector
            // names does not run the vector and reports it as not run,
            // naming what it lacks." A named reason is a legal verdict
            // for a requires-nothing vector too — the rpc runner's
            // `setup.flows` seeding is the case today.
            Verdict::Unsupported(missing) if !missing.is_empty() => {}
            Verdict::Unsupported(_) => problems.push(format!(
                "the repository vector {} was not run although it requires nothing",
                vector.id
            )),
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
