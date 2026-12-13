//! Outbound HTTP network policy: RFC 3986 URL restrictions, RFC 1918/6890
//! destination refusal, redirect execution, and streamed response limits.

use engine_adapter_server::config::Config;
use engine_adapter_server::ports::ServerHttpClient;
use engine_ports::{HttpClient, HttpError, HttpRequest, RedirectPolicy};

fn request(url: &str, redirects: RedirectPolicy) -> HttpRequest {
    HttpRequest {
        method: "GET".to_owned(),
        url: url.to_owned(),
        headers: Vec::new(),
        body: Vec::new(),
        purpose: engine_ports::FetchPurpose::IssuerMetadata,
        max_response_bytes: 1024,
        redirects,
        allow_plaintext: true,
        timeout_ms: 10_000,
    }
}

/// A URL is not authority to reach the server's internal network. Literal
/// loopback, RFC 1918, metadata/link-local, IPv4-mapped and userinfo forms all
/// refuse before a connection is attempted.
#[tokio::test]
async fn private_and_unsafe_destinations_refuse() {
    let client = ServerHttpClient::new(&Config {
        allow_plaintext: true,
        ..Config::default()
    });
    for url in [
        "http://127.0.0.1:8080/internal",
        "http://10.0.0.8/internal",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/internal",
        "http://[::ffff:127.0.0.1]/internal",
        "http://user:password@example.com/metadata",
        "file:///etc/passwd",
    ] {
        let outcome = client.send(request(url, RedirectPolicy::None)).await;
        assert!(
            matches!(outcome, Err(HttpError::Refused)),
            "{url} must refuse by policy, got {outcome:?}"
        );
    }
}

/// `RedirectPolicy::None` returns the first 3xx response rather than letting
/// reqwest's default policy follow it to another destination.
#[cfg(feature = "test-utils")]
#[tokio::test(flavor = "multi_thread")]
async fn zero_redirects_are_enforced() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let hits = server_hits.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 2048];
                let _ = socket.read(&mut buffer).await;
                hits.fetch_add(1, Ordering::SeqCst);
                let response =
                    "HTTP/1.1 302 Found\r\nlocation: /second\r\ncontent-length: 0\r\n\r\n";
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });

    let client = ServerHttpClient::new(&Config {
        allow_plaintext: true,
        dev_no_as_trust_raw_bearer: true,
        ..Config::default()
    });
    let response = client
        .send(request(
            &format!("http://{address}/first"),
            RedirectPolicy::None,
        ))
        .await
        .expect("the first response is returned");
    assert_eq!(response.status, 302);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "no redirect hop ran");
}

/// A server that keeps streaming after the first chunk cannot force the
/// client to buffer until EOF: crossing the byte budget refuses and drops the
/// response immediately.
#[cfg(feature = "test-utils")]
#[tokio::test(flavor = "multi_thread")]
async fn response_streaming_stops_at_the_declared_cap() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buffer = [0u8; 2048];
        let _ = socket.read(&mut buffer).await;
        let head = "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\n\r\n";
        if socket.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        if socket.write_all(&[b'x'; 128]).await.is_err() {
            return;
        }
        // An unbounded bytes().await would wait for this EOF. The bounded
        // reader has already refused and closed the socket before it arrives.
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        let _ = socket.write_all(&[b'y'; 128]).await;
    });

    let client = ServerHttpClient::new(&Config {
        allow_plaintext: true,
        dev_no_as_trust_raw_bearer: true,
        ..Config::default()
    });
    let mut request = request(&format!("http://{address}/stream"), RedirectPolicy::None);
    request.max_response_bytes = 16;
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(2), client.send(request))
        .await
        .expect("the cap refuses before the remote EOF");
    assert!(matches!(outcome, Err(HttpError::Refused)), "{outcome:?}");
}
