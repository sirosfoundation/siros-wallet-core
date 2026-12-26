//! One WMP transport per presentation. The wallet verifies every prompt in Rust.

use engine_oid4vp::local::{LocalError, PresentationChannel, Prompt, RemoteReceipt};
use js_sys::Function;
use serde_json::Value;
use wasm_bindgen::JsValue;

use super::{JsHost, Reader};

pub(crate) struct Channel {
    start: Function,
    matched: Function,
    unmatched: Function,
    decline: Function,
    select: Function,
    submit: Function,
    cancel: Function,
}

impl Channel {
    // Bind all callbacks before opening a session or consuming the verifier's request URI.
    pub(crate) fn new(owner: &JsValue) -> Result<Self, JsValue> {
        let bind = |name| crate::required(owner, name).map(|method| method.bind0(owner));
        Ok(Self {
            start: bind("start")?,
            matched: bind("matched")?,
            unmatched: bind("unmatched")?,
            decline: bind("decline")?,
            select: bind("select")?,
            submit: bind("submit")?,
            cancel: bind("cancel")?,
        })
    }

    pub(crate) async fn cancel(&self) {
        let _ = signal(&self.cancel).await;
    }
}

async fn signal(method: &Function) -> Result<(), LocalError> {
    JsHost::call(method, &())
        .await
        .map_err(|_| LocalError::Presentation)
}

async fn request<T: serde::de::DeserializeOwned + Send + 'static>(
    method: &Function,
    value: &impl serde::Serialize,
) -> Result<T, LocalError> {
    JsHost::call_with(method, value, Reader::Json)
        .await
        .map_err(|_| LocalError::Presentation)
}

#[async_trait::async_trait]
impl PresentationChannel for Channel {
    async fn start(&self, link: &str) -> Result<Prompt, LocalError> {
        request(&self.start, &link).await
    }

    async fn matched(&self) -> Result<(), LocalError> {
        signal(&self.matched).await
    }

    async fn unmatched(&self) -> Result<(), LocalError> {
        signal(&self.unmatched).await
    }

    async fn decline(&self) -> Result<Option<String>, LocalError> {
        JsHost::call(&self.decline, &())
            .await
            .map_err(|_| LocalError::Presentation)
    }

    async fn select(&self, params: Value) -> Result<Prompt, LocalError> {
        request(&self.select, &params).await
    }

    async fn submit(&self, result: Value) -> Result<RemoteReceipt, LocalError> {
        request(&self.submit, &result).await
    }
}
