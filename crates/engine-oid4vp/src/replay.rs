//! The Request Object fetches the core path made, replayed to `main`'s flow when the dispatcher
//! restarts a flow on it: a Verifier may serve its `request_uri` once, and the restart reads the
//! response the core path already received.

use std::sync::Arc;

use engine_ports::{HttpClient, HttpError, HttpRequest, HttpResponse};
use parking_lot::Mutex;

/// A fetch the core path made: its method, its URL and the response.
#[derive(Debug, Clone)]
pub(crate) struct Fetched {
    method: String,
    url: String,
    response: HttpResponse,
}

impl Fetched {
    /// The exchange of `request` and `response`.
    pub(crate) fn of(request: &HttpRequest, response: &HttpResponse) -> Self {
        Self {
            method: request.method.clone(),
            url: request.url.clone(),
            response: response.clone(),
        }
    }
}

/// The engine's HTTP port, which answers each request of a recorded method and URL once with the
/// recorded response, and sends every other request.
pub(crate) struct Replaying {
    port: Arc<dyn HttpClient>,
    fetched: Mutex<Vec<Fetched>>,
}

impl Replaying {
    /// The port over `port`, with the fetches to replay.
    pub(crate) fn new(port: Arc<dyn HttpClient>, fetched: Vec<Fetched>) -> Self {
        Self {
            port,
            fetched: Mutex::new(fetched),
        }
    }
}

#[async_trait::async_trait]
impl HttpClient for Replaying {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let replayed = {
            let mut fetched = self.fetched.lock();
            let (matching, kept): (Vec<_>, Vec<_>) =
                std::mem::take(&mut *fetched).into_iter().partition(|each| {
                    each.method.eq_ignore_ascii_case(&request.method) && each.url == request.url
                });
            let mut matching = matching.into_iter();
            let first = matching.next();
            *fetched = kept.into_iter().chain(matching).collect();
            first
        };
        match replayed {
            Some(each) => Ok(each.response),
            None => self.port.send(request).await,
        }
    }
}
