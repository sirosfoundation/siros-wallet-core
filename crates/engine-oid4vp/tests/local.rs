//! Local authorization is a one-use grant scoped to the unlocked wallet.
mod common;

use std::sync::Arc;

use common::{context, ok, Acts, Http, Log, Sink, WalletHost};
use engine_core::memory::InMemoryKv;
use engine_oid4vp::local::{IssuanceOutcome, IssueOffer, LocalError, LocalWallet};
use serde_json::json;

const CALLBACK: &str = "https://wallet.example/cb?fixed=1";

fn offer() -> IssueOffer {
    let offer = json!({
        "credential_issuer": "https://issuer.example",
        "credential_configuration_ids": ["degree"],
        "grants": {"authorization_code": {"issuer_state": "session"}}
    });
    let params =
        serde_urlencoded::to_string([("credential_offer", offer.to_string())]).expect("offer");
    IssueOffer::new(format!("openid-credential-offer:?{params}"))
        .with_authorization(CALLBACK.into(), Some("wallet".into()))
        .with_configuration("degree".into())
}

fn fixture() -> (Arc<WalletHost>, Arc<engine_core::Ports>) {
    let log = Arc::new(Log::default());
    let mut host = WalletHost::new(log.clone(), None, Acts::Return);
    host.receipts = Some(Default::default());
    let host = Arc::new(host);
    let response = |url: &str, body: serde_json::Value| {
        (url.to_owned(), ok("application/json", body.to_string()))
    };
    let http = Arc::new(Http::new(
        log,
        vec![
            response(
                "https://issuer.example/.well-known/openid-credential-issuer",
                json!({
                    "credential_issuer": "https://issuer.example",
                    "authorization_servers": ["https://as.example"],
                    "credential_configurations_supported": {
                        "degree": { "scope": "openid credential", "format": "sd_jwt" }
                    }
                }),
            ),
            response(
                "https://as.example/.well-known/oauth-authorization-server",
                json!({
                    "issuer": "https://as.example",
                    "authorization_endpoint": "https://as.example/authorize",
                    "token_endpoint": "https://as.example/token",
                    "authorization_response_iss_parameter_supported": true
                }),
            ),
            response(
                "https://as.example/token",
                json!({
                    "access_token": "private-token", "token_type": "Bearer", "expires_in": 3600,
                    "c_nonce": "nonce", "refresh_token": "private-refresh"
                }),
            ),
            response(
                "https://issuer.example/credential",
                json!({"credential": "private-credential"}),
            ),
        ],
    ));
    let mut ports = context(host.clone(), http, Arc::new(Sink::default())).ports;
    Arc::make_mut(&mut ports).kv = Arc::new(InMemoryKv::new(ports.clock.clone()));
    (host, ports)
}

async fn handoff(wallet: &LocalWallet, host: &WalletHost) -> String {
    let result = wallet.issue(offer()).await.expect("handoff");
    assert!(matches!(result, IssuanceOutcome::AuthorizationRequired));
    let opened = host.opened.lock().expect("opened");
    let (_, query) = opened[0].split_once('?').expect("authorize");
    #[derive(serde::Deserialize)]
    struct Authorization {
        state: String,
    }
    let params: Authorization = serde_urlencoded::from_str(query).expect("parameters");
    format!(
        "{CALLBACK}&code=authorization&state={}&iss=https%3A%2F%2Fas.example",
        params.state
    )
}

#[tokio::test]
async fn only_the_owning_wallet_can_resume_the_exact_redirect_once() {
    let (host, ports) = fixture();
    let wallet = |account: &str| LocalWallet::new(ports.clone(), account.into()).expect("wallet");
    let redirect = handoff(&wallet("original"), &host).await;
    assert!(matches!(
        wallet("other").resume(&redirect).await,
        Err(LocalError::Redirect)
    ));
    let restored = wallet("original");
    for invalid in [
        redirect.replace("fixed=1", "fixed=2"),
        format!("{redirect}&state=duplicate"),
    ] {
        assert!(matches!(
            restored.resume(&invalid).await,
            Err(LocalError::Redirect)
        ));
    }
    let outcome = restored.resume(&redirect).await.expect("redeem");
    assert!(matches!(outcome, IssuanceOutcome::Issued { .. }));
    assert!(!serde_json::to_string(&outcome)
        .expect("summary")
        .contains("private-"));
    assert!(matches!(
        restored.resume(&redirect).await,
        Err(LocalError::Redirect)
    ));
    let receipts = host
        .receipts
        .as_ref()
        .expect("store")
        .lock()
        .expect("store");
    assert_eq!(receipts.len(), 1);
    // The authorization redirect resumes exactly the offer already reviewed.
    assert_eq!(host.posts_at_ask.lock().unwrap().len(), 1);
    assert_eq!(
        receipts[0].batches[0].credentials[0].data,
        "private-credential"
    );
}

#[tokio::test]
async fn even_a_preselected_offer_needs_approval_before_authorization() {
    for refusal in [common::Fails::Declined, common::Fails::Unsupported] {
        let (host, mut ports) = fixture();
        let mut refusing =
            WalletHost::new(host.log.clone(), None, Acts::Return).failing("issuance", refusal);
        refusing.receipts = Some(Default::default());
        let refusing = Arc::new(refusing);
        Arc::make_mut(&mut ports).host = refusing.clone();
        let wallet = LocalWallet::new(ports, "account".into()).unwrap();
        let result = wallet.issue(offer()).await;
        match refusal {
            common::Fails::Declined => assert!(matches!(result, Ok(IssuanceOutcome::Cancelled))),
            common::Fails::Unsupported => assert!(matches!(result, Err(LocalError::Issuance))),
        }
        assert!(refusing.opened.lock().unwrap().is_empty());
        assert!(!host
            .log
            .lines()
            .iter()
            .any(|entry| entry.starts_with("http POST")));
    }
}

#[tokio::test]
async fn cancellation_removes_the_pending_browser_grant() {
    let (host, ports) = fixture();
    let wallet = LocalWallet::new(ports, "account".into()).expect("wallet");
    let redirect = handoff(&wallet, &host).await;
    assert!(wallet.cancel().await.expect("cancel"));
    assert!(matches!(
        wallet.resume(&redirect).await,
        Err(LocalError::Redirect)
    ));
    assert!(host.signed.lock().expect("keys").is_empty());
}

#[tokio::test]
async fn cancelling_during_a_request_stops_the_flow_and_releases_the_wallet() {
    use engine_oid4vp::{local::PresentationOutcome, LocalPresentation};
    use engine_ports::{HttpClient, HttpError, HttpRequest, HttpResponse};
    use std::{future::Future, pin::pin, task::Context};

    struct Waiting;
    #[async_trait::async_trait]
    impl HttpClient for Waiting {
        async fn send(&self, _: HttpRequest) -> Result<HttpResponse, HttpError> {
            std::future::pending().await
        }
    }

    let (host, mut ports) = fixture();
    Arc::make_mut(&mut ports).http = Arc::new(Waiting);
    Arc::make_mut(&mut ports).host = Arc::new(WalletHost::new(
        host.log.clone(),
        Some(common::wallet(&[common::pid("1990-01-01")])),
        Acts::Return,
    ));
    let wallet = LocalWallet::new(ports, "account".into()).expect("wallet");
    assert!(matches!(
        wallet.issue(offer()).await,
        Err(LocalError::ReceiptUnavailable)
    ));
    let request = || LocalPresentation::uri(common::link(common::SAN));
    let mut pending = pin!(wallet.present(request()));
    let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
    assert!(pending.as_mut().poll(&mut cx).is_pending());
    assert!(matches!(
        wallet.present(request()).await,
        Err(LocalError::Busy)
    ));
    assert!(wallet.cancel().await.expect("cancel"));
    assert!(matches!(
        pending.await,
        Ok(PresentationOutcome::Cancelled { .. })
    ));
    assert!(!wallet.cancel().await.expect("already ended"));
}
