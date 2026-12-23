//! In-process WMP transport. Only the orchestrator has a route to the verifier.
use super::{
    context, link, ok, start, Acts, Http, Log, Sink, WalletHost, REQUEST_URI, RESPONSE_URI, SAN,
};
use engine_oid4vp::{
    local::{
        LocalError, LocalWallet, PresentationChannel, PresentationOutcome, Prompt, RemoteReceipt,
    },
    orchestrate, RemoteAnswer, RemoteRequest, RemoteWallet,
};
use parking_lot::Mutex;
use serde_json::{json, value::to_raw_value, Value};
use std::sync::Arc;
use wmp_core::{handler::HandlerError, session::Session};

pub type Change = fn(&mut Prompt, &mut Prompt);

struct Peer<'a> {
    wallet: LocalWallet,
    host: &'a WalletHost,
    sink: Arc<Sink>,
    query: &'a str,
    change: Option<Change>,
}

struct Channel<'a> {
    host: &'a WalletHost,
    query: &'a str,
    matching: Mutex<Option<Prompt>>,
    signing: Mutex<Option<Prompt>>,
    submitted: Mutex<Option<Value>>,
}

#[async_trait::async_trait]
impl PresentationChannel for Channel<'_> {
    async fn start(&self, uri: &str) -> Result<Prompt, LocalError> {
        assert_eq!(uri, link(SAN));
        Ok(self.matching.lock().take().expect("only one start"))
    }

    async fn matched(&self) -> Result<(), LocalError> {
        assert!(self.host.consents.lock().unwrap().is_empty());
        Ok(())
    }

    async fn unmatched(&self) -> Result<(), LocalError> {
        Ok(())
    }

    async fn decline(&self) -> Result<Option<String>, LocalError> {
        Ok(None)
    }

    async fn select(&self, params: Value) -> Result<Prompt, LocalError> {
        assert_eq!(self.host.consents.lock().unwrap().len(), 1);
        assert!(self.host.signed.lock().unwrap().is_empty());
        assert_eq!(
            params,
            json!({"consent":true, "selections":[{"query_id":self.query}]})
        );
        Ok(self.signing.lock().take().expect("only one selection"))
    }

    async fn submit(&self, result: Value) -> Result<RemoteReceipt, LocalError> {
        assert!(self.submitted.lock().replace(result).is_none());
        Ok(RemoteReceipt::default())
    }
}

#[async_trait::async_trait]
impl RemoteWallet for Peer<'_> {
    async fn present<'a>(
        &self,
        ctx: &engine_core::runtime::FlowContext,
        request: RemoteRequest<'a>,
    ) -> Result<RemoteAnswer<'a>, HandlerError> {
        let prompt = |params: &Value| Prompt {
            session_id: ctx.session.as_ref().unwrap().id.clone(),
            flow_id: ctx.flow_id.clone(),
            trust: self.sink.progress("trust_evaluated")[0]["payload"].clone(),
            params: params.clone(),
        };
        let mut matching = prompt(request.match_params());
        // Script the only permitted exchange. select() checks the exact action before
        // releasing the corresponding sign prompt to the wallet.
        let approved = crate::approval::approve(request, self.query);
        let mut signing = prompt(approved.sign_params());
        if let Some(change) = self.change {
            change(&mut matching, &mut signing);
        }
        let channel = Channel {
            host: self.host,
            query: self.query,
            matching: Mutex::new(Some(matching)),
            signing: Mutex::new(Some(signing)),
            submitted: Mutex::default(),
        };
        let result = self.wallet.present_remote(link(SAN), &channel).await;
        let submitted = channel.submitted.into_inner();
        if self.change.is_some() {
            assert!(!matches!(result, Ok(PresentationOutcome::Presented { .. })));
            assert!(submitted.is_none());
            return Ok(RemoteAnswer::Unmet);
        }
        assert!(matches!(
            result.unwrap(),
            PresentationOutcome::Presented { .. }
        ));
        Ok(approved.signed(&to_raw_value(&submitted.expect("one submission")).unwrap()))
    }
}

/// Drive the server with a signed transaction. A changed prompt must stop before key access.
pub async fn run(
    wallet: engine_ports::WalletResult,
    object: String,
    query: &str,
    change: Option<Change>,
) -> Vec<Vec<(String, String)>> {
    let log = Arc::new(Log::default());
    let host = Arc::new(WalletHost::new(log.clone(), Some(wallet), Acts::Dismiss));
    let local = Arc::new(Http::new(log.clone(), vec![]));
    let ports = context(host.clone(), local.clone(), Arc::default()).ports;
    let request = ok("application/oauth-authz-req+jwt", object);
    let response = ok("application/json", "{}");
    let answers = vec![
        (REQUEST_URI.into(), request),
        (RESPONSE_URI.into(), response),
    ];
    let http = Arc::new(Http::new(log.clone(), answers));
    let peer = Peer {
        host: &host,
        wallet: LocalWallet::new(ports, "account".into()).unwrap(),
        sink: Arc::default(),
        query,
        change,
    };
    let server = Arc::new(WalletHost::new(log, None, Acts::Dismiss));
    let mut ctx = context(server, http.clone(), peer.sink.clone());
    ctx.session = Some(Session {
        id: "session".into(),
        capabilities: serde_json::from_value(json!({
            "oid4vp": {}, "transaction_data":{"versions":[1]},
            "org.siros.wallet.presentation":{"versions":[1]}
        }))
        .unwrap(),
        ..Session::default()
    });
    orchestrate(&ctx, &start(json!({"request_uri":link(SAN)})), &peer)
        .await
        .unwrap();
    assert!(local.requests.lock().unwrap().is_empty());
    let expected = usize::from(change.is_none());
    assert_eq!(host.signed.lock().unwrap().len(), expected);
    let posts = http.posted();
    assert_eq!(http.requests.lock().unwrap().len(), 1 + posts.len());
    assert_eq!(posts.len(), expected);
    posts
}
