//! The PDP client's fail-closed contract (issue #290): a decision
//! rides only a 200 — "a successful request that results in a deny is
//! indicated by a 200 OK status code with a `{"decision": false}`
//! payload", and "HTTPS errors ... are unrelated to the outcome of an
//! authorization decision" (AuthZEN 1.0 §10.1.2) — so the body a
//! non-2xx carries is never parsed for a decision, and an unreachable
//! PDP denies like a refusal.
//!
//! The mock endpoint is a raw TCP socket serving one canned HTTP
//! response — the pattern engine-adapter-server's `pdp_contract` tests
//! use against the same AuthZEN wire.

use wmp_member::authzen::{AuthZenEntity, AuthZenRequest, Decision, SpocpPdp};

/// Where the head of an HTTP message ends, if it has arrived whole.
fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

/// Serves one canned HTTP response on a local port, forever: every
/// connection is drained to its request body and answered with the
/// given status line and body, whatever it asked.
async fn pdp_answering(status_line: &'static str, answer: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..n]);
                    if let Some(at) = find_head_end(&buffer) {
                        break at;
                    }
                };
                let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
                let content_length = head
                    .lines()
                    .find_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        lower
                            .strip_prefix("content-length:")
                            .and_then(|value| value.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                let mut request = buffer[head_end..].to_vec();
                while request.len() < content_length {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..n]);
                }
                let response = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{answer}",
                    answer.len(),
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

/// The join decision's request shape, as the surface sends it.
fn join_request() -> AuthZenRequest {
    AuthZenRequest {
        subject: AuthZenEntity {
            kind: "member",
            id: "member-1".to_owned(),
            properties: None,
        },
        resource: AuthZenEntity {
            kind: "wmp_group",
            id: "group-1".to_owned(),
            properties: None,
        },
        action: "join",
        context: serde_json::json!({}),
    }
}

/// The healthy contract still holds: a 200 whose body carries
/// `{"decision": true}` allows (AuthZEN 1.0 §5.5 — the decision is the
/// 200's payload) — the fail-closed tightening must not refuse the
/// allow the PDP actually granted.
#[tokio::test(flavor = "multi_thread")]
async fn a_200_decision_true_allows() {
    let url = pdp_answering("200 OK", r#"{"decision": true}"#).await;
    let pdp = SpocpPdp::new(&url, false).expect("the loopback PDP builds");
    assert_eq!(pdp.evaluate(&join_request()).await, Decision::Allow);
}

/// Issue #290: a non-2xx is an evaluation failure, never a decision —
/// a 4xx body quoting `"decision": true` is an error document, and
/// reading it as an allow joined a member the PDP refused to answer.
/// The status is the contract; the body behind it is never parsed.
#[tokio::test(flavor = "multi_thread")]
async fn a_4xx_body_claiming_allow_is_refused() {
    let url = pdp_answering("403 Forbidden", r#"{"decision": true}"#).await;
    let pdp = SpocpPdp::new(&url, false).expect("the loopback PDP builds");
    assert_eq!(pdp.evaluate(&join_request()).await, Decision::Deny);
}

/// A PDP outage is a closed door: no endpoint answering at all denies
/// like a refusal — the callers treat [`Decision::Deny`] as the join's
/// refusal, never as a fallback allow.
#[tokio::test(flavor = "multi_thread")]
async fn a_pdp_outage_denies() {
    // A port that has no listener: bind one, read its address, let it
    // go — connecting to it answers refused.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let pdp = SpocpPdp::new(&format!("http://{addr}"), false).expect("the URL parses");
    assert_eq!(pdp.evaluate(&join_request()).await, Decision::Deny);
}
