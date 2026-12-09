//! The browser's circuit sources: the page's mirrors over `fetch`, and a Cache Storage cache as
//! the store.
//!
//! An app may obtain an artifact from any source: built in, local storage or a web location.
//! It checks the size and the SHA-256 against the pin before use, and refuses an artifact that
//! does not match (`systems/longfellow-nym_auth-0.7-item.md`, Section 8). [`obtain_prover`]
//! obtains a system's artifact through `Sources`: the cache first, then each mirror in order.
//! A cached copy that fails the pin is evicted, and a mirror's copy that passes is kept. Only
//! the `Pinned` file reaches the system's loader.

use std::future::Future;
use std::pin::Pin;

use js_sys::{Promise, Reflect, Uint8Array};
use serde::Deserialize;
use siros_zkp_catalogues::artifact::{
    ArtifactPin, CircuitSource, CircuitStore, Pinned, Sources, Unobtained,
};
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_req::SystemId;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    Cache, CacheStorage, ReadableStreamDefaultReader, ReadableStreamReadResult, Response,
};

use crate::{from_js, host, host_detail, SystemProver};

#[wasm_bindgen]
extern "C" {
    /// The global `fetch` of a window, a worker or Node.
    #[wasm_bindgen(js_name = fetch, catch)]
    fn global_fetch(url: &str) -> Result<Promise, JsValue>;
}

/// A source's pending answer.
type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, Unobtained>> + 'a>>;

/// A JavaScript failure while `doing`, as a source's failure.
fn failed(doing: &str, e: &JsValue) -> Unobtained {
    Unobtained::Failed(format!("{doing}: {e:?}"))
}

/// The body of `response`, refused once it holds more bytes than `limit`.
async fn body(response: &Response, limit: usize) -> Result<Vec<u8>, Unobtained> {
    let Some(stream) = response.body() else {
        return Ok(Vec::new());
    };
    let reader = ReadableStreamDefaultReader::new(&stream).map_err(|e| failed("read", &e))?;
    let mut bytes = Vec::with_capacity(limit);
    loop {
        let read: ReadableStreamReadResult = JsFuture::from(reader.read())
            .await
            .map_err(|e| failed("read", &e))?
            .unchecked_into();
        if read.get_done() == Some(true) {
            return Ok(bytes);
        }
        let chunk: Uint8Array = read
            .get_value()
            .dyn_into()
            .map_err(|e| failed("read a chunk", &e))?;
        bytes.extend(chunk.to_vec());
        if bytes.len() > limit {
            JsFuture::from(reader.cancel())
                .await
                .map_err(|e| failed("cancel", &e))?;
            return Err(Unobtained::Size { len: bytes.len() });
        }
    }
}

/// A web location of the circuit artifacts.
pub(crate) enum Mirror {
    /// A base URL ending in `/`: each file sits under it by its pin's name.
    Base(String),
    /// The URL of one system's file, under any name.
    File(String),
}

impl Mirror {
    /// The mirror at `base`, a URL ending in `/`.
    fn base(base: String) -> Result<Self, JsValue> {
        if base.ends_with('/') {
            Ok(Self::Base(base))
        } else {
            Err(host("mirror_base"))
        }
    }

    /// The URL of `pin`'s file.
    fn url(&self, pin: &ArtifactPin) -> String {
        match self {
            Self::Base(base) => format!("{base}{}", pin.name),
            Self::File(url) => url.clone(),
        }
    }
}

/// The file at `url`, refused once it holds more bytes than `limit`. A `404` holds no file.
async fn fetched(url: String, limit: usize) -> Result<Vec<u8>, Unobtained> {
    let doing = format!("fetch {url}");
    let promise = global_fetch(&url).map_err(|e| failed(&doing, &e))?;
    let response: Response = JsFuture::from(promise)
        .await
        .map_err(|e| failed(&doing, &e))?
        .dyn_into()
        .map_err(|e| failed(&doing, &e))?;
    match response.status() {
        404 => Err(Unobtained::Absent),
        _ if response.ok() => body(&response, limit).await,
        status => Err(Unobtained::Failed(format!("{doing}: status {status}"))),
    }
}

impl CircuitSource for Mirror {
    type Obtained<'a> = Answer<'a, Vec<u8>>;

    fn obtain<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Obtained<'a> {
        Box::pin(fetched(self.url(pin), pin.len))
    }
}

/// A Cache Storage cache: each file under its pin's name, a URL relative to the page.
pub(crate) struct Cached(Cache);

impl Cached {
    /// The cache `name` of the global `caches`.
    async fn open(name: &str) -> Result<Self, JsValue> {
        let unavailable = |e: JsValue| host_detail("cache_unavailable", format!("{e:?}"));
        let caches: CacheStorage = Reflect::get(&js_sys::global(), &JsValue::from_str("caches"))
            .map_err(unavailable)?
            .dyn_into()
            .map_err(unavailable)?;
        let cache: Cache = JsFuture::from(caches.open(name))
            .await
            .map_err(unavailable)?
            .dyn_into()
            .map_err(unavailable)?;
        Ok(Self(cache))
    }
}

impl CircuitSource for Cached {
    type Obtained<'a> = Answer<'a, Vec<u8>>;

    fn obtain<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Obtained<'a> {
        Box::pin(async move {
            let doing = format!("match {}", pin.name);
            let found = JsFuture::from(self.0.match_with_str(pin.name))
                .await
                .map_err(|e| failed(&doing, &e))?;
            if found.is_undefined() {
                return Err(Unobtained::Absent);
            }
            let response: Response = found.dyn_into().map_err(|e| failed(&doing, &e))?;
            body(&response, pin.len).await
        })
    }
}

impl CircuitStore for Cached {
    type Kept<'a> = Answer<'a, ()>;
    type Evicted<'a> = Answer<'a, ()>;

    fn keep<'a>(&'a self, pinned: &'a Pinned) -> Self::Kept<'a> {
        Box::pin(async move {
            let doing = format!("put {}", pinned.pin().name);
            let bytes = Uint8Array::from(pinned.bytes());
            let response = Response::new_with_opt_buffer_source(Some(&bytes))
                .map_err(|e| failed(&doing, &e))?;
            JsFuture::from(self.0.put_with_str(pinned.pin().name, &response))
                .await
                .map_err(|e| failed(&doing, &e))?;
            Ok(())
        })
    }

    fn evict<'a>(&'a self, pin: &'static ArtifactPin) -> Self::Evicted<'a> {
        Box::pin(async move {
            // `delete` answers whether the cache held the file: either way it holds none now.
            JsFuture::from(self.0.delete_with_str(pin.name))
                .await
                .map_err(|e| failed(&format!("delete {}", pin.name), &e))?;
            Ok(())
        })
    }
}

/// The `obtainProver` call's input.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JsObtainInput {
    /// The system identifier.
    system: String,
    /// The Cache Storage cache that keeps the artifacts. Absent: no store.
    cache: Option<String>,
    /// The URL of this system's file, tried first of the web locations.
    url: Option<String>,
    /// The mirrors' base URLs, each ending in `/`, tried in order after `url`.
    #[serde(default)]
    mirrors: Vec<String>,
}

/// Obtains a system's circuit artifact and loads its prover. The input is `{system, cache?,
/// url?, mirrors?}`: the cache's copy comes first, then `url`, then each mirror. Pass the
/// answer to [`crate::ZkpProvers::add`].
///
/// # Errors
///
/// Throws `{kind: "host"}` with:
///
/// - `unknown_system`, `mirror_base` or `cache_unavailable` for the input;
/// - the code of `Unobtained` when no source gives the pinned file, with its `detail`;
/// - the loader's code for a pinned file it refuses.
#[wasm_bindgen(js_name = obtainProver)]
pub async fn obtain_prover(input: JsValue) -> Result<SystemProver, JsValue> {
    let input: JsObtainInput = from_js(input, "obtain_input")?;
    let system = NymAuthSystem::from_id(&SystemId::new(&input.system))
        .ok_or_else(|| host("unknown_system"))?;
    let mirrors = input
        .url
        .into_iter()
        .map(|url| Ok(Mirror::File(url)))
        .chain(input.mirrors.into_iter().map(Mirror::base))
        .collect::<Result<Vec<_>, JsValue>>()?;
    let stored = match input.cache {
        Some(name) => Some(Cached::open(&name).await?),
        None => None,
    };
    let pinned = Sources::new(stored, mirrors)
        .obtain(&system.circuit_artifact().compressed)
        .await
        .map_err(|e| {
            let code = e.code();
            match e {
                Unobtained::Failed(reason) => host_detail(code, reason),
                _ => host(code),
            }
        })?;
    SystemProver::load(system, &pinned)
}
