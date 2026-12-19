//! Account-local search in a window or worker. It needs no network, signing or proof callbacks.

use engine_host_match::{Change, Documents, Inventory, StatusCheck};
use engine_oid4vp::matcher::{Availability, Matches, Settings, Snapshot};
use engine_oid4vp::status::StatusBatch;
use engine_ports::{Clock, StoredCredential};
use serde::Deserialize;
use wasm_bindgen::prelude::*;

use crate::ports::{from_js_value, to_js_value, JsClock, JsFetchHttp, JsPdp};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fetched {
    key: String,
    text: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Metadata {
    types: Vec<Fetched>,
    transactions: Vec<Fetched>,
}

fn documents(value: &JsValue) -> Result<Documents, JsValue> {
    if value.is_undefined() {
        return Ok(Documents::default());
    }
    let metadata: Metadata = from_js_value(value)?;
    let bytes = |records: Vec<Fetched>| {
        records
            .into_iter()
            .map(|record| (record.key, record.text.into_bytes()))
    };
    Documents::from_bytes(bytes(metadata.types), bytes(metadata.transactions))
        .map_err(JsValue::from)
}

#[derive(Deserialize)]
struct Instance {
    id: String,
    #[serde(flatten)]
    status: Availability,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LiveWallet {
    instances: Vec<Instance>,
    #[serde(default)]
    settings: Settings,
}

fn error(e: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

/// One unlocked account's registration cache. Free it on lock or account switch.
#[wasm_bindgen]
#[derive(Default)]
pub struct WalletMatcher(Inventory);

/// Create an empty, standalone matcher.
#[wasm_bindgen(js_name = createMatcher)]
pub fn create_matcher() -> WalletMatcher {
    WalletMatcher::default()
}

impl WalletMatcher {
    fn snapshot(&self, current: &JsValue) -> Result<Snapshot, JsValue> {
        let wallet: LiveWallet = from_js_value(current)?;
        let status = wallet
            .instances
            .into_iter()
            .map(|entry| (entry.id, entry.status));
        Snapshot::from_status(&self.0, JsClock.now_unix(), wallet.settings, status).map_err(error)
    }
}

fn results(matches: &Matches) -> Result<JsValue, JsValue> {
    to_js_value(matches).map_err(JsValue::from)
}

#[wasm_bindgen]
impl WalletMatcher {
    /// Reconcile the whole account, retaining unchanged registrations.
    ///
    /// # Errors
    /// Malformed metadata, empty or duplicate IDs.
    pub fn register(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "StoredCredential[]")] credentials: JsValue,
        #[wasm_bindgen(unchecked_optional_param_type = "MatchDocuments")] metadata: JsValue,
    ) -> Result<(), JsValue> {
        let records: Vec<StoredCredential> = from_js_value(&credentials)?;
        self.0
            .replace(&records, &documents(&metadata)?)
            .map_err(error)
    }

    /// Insert or replace one instance. Returns whether the registration changed.
    ///
    /// # Errors
    /// Malformed metadata or empty ID.
    pub fn update(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "StoredCredential")] credential: JsValue,
        #[wasm_bindgen(unchecked_optional_param_type = "MatchDocuments")] metadata: JsValue,
    ) -> Result<bool, JsValue> {
        let record = from_js_value(&credential)?;
        self.0
            .update(&record, &documents(&metadata)?)
            .map(|update| update != Change::Unchanged)
            .map_err(error)
    }

    /// Remove one instance.
    pub fn remove(&mut self, id: &str) -> bool {
        self.0.remove(id)
    }

    /// Return the per-instance checks required by this inventory. A missing list means
    /// unknown status. Never use these unverified declarations to authorize a fetch.
    ///
    /// # Errors
    /// The host could not read the status descriptors.
    #[wasm_bindgen(js_name = statusChecks, unchecked_return_type = "StatusCheck[]")]
    pub fn status_checks(&self) -> Result<JsValue, JsValue> {
        let checks = self.0.records().filter_map(|record| {
            let id = record.id();
            Some(match record.status_check()? {
                StatusCheck::List { issuer, uri, idx } if *idx < (1_u64 << 53) => {
                    serde_json::json!({ "id": id, "list": { "issuer": issuer, "uri": uri, "idx": idx } })
                }
                _ => serde_json::json!({ "id": id }),
            })
        }).collect::<Vec<_>>();
        to_js_value(&checks).map_err(JsValue::from)
    }

    /// Refresh signed status for the provided wallet IDs and their issuers at
    /// issuance. The browser supplies its normal fetch and trust callbacks.
    /// Keep observations scoped to the unchanged registrations of one operation.
    ///
    /// # Errors
    /// Invalid inputs or missing callbacks. Unknown status has no observation.
    #[wasm_bindgen(js_name = resolveStatus, unchecked_return_type = "Promise<StatusObservation[]>")]
    pub fn resolve_status(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Readonly<Record<string, string>>")] issuers: JsValue,
        #[wasm_bindgen(unchecked_param_type = "Pick<WasmEngineConfig, 'fetch' | 'pdp'>")]
        network: JsValue,
    ) -> Result<js_sys::Promise, JsValue> {
        let batch = StatusBatch::prepare(&self.0, from_js_value(&issuers)?, JsClock.now_unix());
        let http = JsFetchHttp::new(crate::required(&network, "fetch")?);
        let trust = crate::member(&network, "pdp")?;
        let pdp = JsPdp::new(crate::required(&trust, "evaluate")?, None);
        // Release the borrow of the matcher before yielding to the host. A lock
        // or account change can now free it while a request is outstanding.
        Ok(wasm_bindgen_futures::future_to_promise(async move {
            to_js_value(&batch.resolve(&http, &pdp, &JsClock).await).map_err(JsValue::from)
        }))
    }

    /// Search a DCQL query supplied as an object or its original JSON text.
    ///
    /// # Errors
    /// Invalid request or wallet state.
    #[wasm_bindgen(js_name = match, unchecked_return_type = "WalletMatches")]
    pub fn match_dcql(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string | DcqlQuery")] query: JsValue,
        #[wasm_bindgen(unchecked_param_type = "LiveWallet")] current: JsValue,
    ) -> Result<JsValue, JsValue> {
        let text = match query.as_string() {
            Some(original) => original,
            None => String::from(js_sys::JSON::stringify(&query)?),
        };
        results(&self.snapshot(&current)?.dcql(&text).map_err(error)?)
    }

    /// Search a complete DC API request with transaction data and metadata.
    ///
    /// # Errors
    /// Invalid request, origin or wallet state.
    #[wasm_bindgen(js_name = matchDcApi, unchecked_return_type = "WalletMatches")]
    pub fn match_dc_api(
        &self,
        protocol: &str,
        data: &str,
        origin: &str,
        #[wasm_bindgen(unchecked_param_type = "LiveWallet")] current: JsValue,
    ) -> Result<JsValue, JsValue> {
        results(
            &self
                .snapshot(&current)?
                .dc_api(protocol, data, origin)
                .map_err(error)?,
        )
    }

    /// Read current registrations inside the presenter's wallet callback.
    ///
    /// # Errors
    /// Invalid wallet state.
    #[wasm_bindgen(unchecked_return_type = "WalletResult")]
    pub fn read(
        &self,
        #[wasm_bindgen(unchecked_param_type = "LiveWallet")] current: JsValue,
    ) -> Result<JsValue, JsValue> {
        to_js_value(&self.snapshot(&current)?.into_wallet()).map_err(JsValue::from)
    }
}
