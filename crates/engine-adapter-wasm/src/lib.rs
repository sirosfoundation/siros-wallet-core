//! Wallet operations for a browser window or worker. Use [`WasmEngine::wallet`] with
//! a local account, or [`WasmEngine::request`] for the WMP adapter. Both use the same
//! callbacks for HTTP, storage, trust, user interaction and device keys. Only WMP
//! sends JSON-RPC notifications to the page.

#![deny(missing_docs)]
#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

pub mod authzen;
pub mod dispatch;
pub mod local;
pub mod matcher;
pub mod mini;
pub mod policy;
pub mod ports;
pub mod register;

use wasm_bindgen::prelude::*;

use dispatch::Dispatcher;
use ports::{JsClock, JsFetchHttp, JsKeyValue, JsPdp, JsRng, NoTelemetry, PageNow};

/// The TypeScript declarations of the config, its callbacks' asks and answers, and
/// `registerCredential`'s credential, in engine-ports' serde shapes. tests/typings.rs checks
/// them against those shapes.
#[wasm_bindgen(typescript_custom_section)]
const ENGINE_TYPES: &'static str = include_str!("engine.d.ts");

/// The in-browser engine.
///
/// The config object carries every callback. The package's TypeScript declarations
/// (`WasmEngineConfig` and the types it names) give each member's shape:
///
/// - `network`: a reusable `WalletNetwork` providing `fetch` and `pdp`. Supply these together
///   here or directly on the config. Mixing the two forms is an error.
/// - `fetch(request) -> Promise<{status, headers, body}>`: the engine's HTTP. The request is
///   `{method, url, headers, body, purpose, max_response_bytes, redirects, allow_plaintext,
///   timeout_ms}`. `purpose` names a `FetchPurpose` variant, such as `"RequestObject"`.
///   `redirects` is `"none"`, or `"max:N"` for at most N hops. The request's and the answer's
///   headers are flat `[name, value, ...]` arrays, and each body is an array of bytes.
/// - `host`: the wallet callbacks, each `(params) -> Promise<answer>` in engine-ports'
///   serde shapes. Provide `sign` plus the callbacks your flows require, including
///   `txCode`, `openAuthorization`, `dpopProof` and `attestation` for issuance.
///   - `signingKey` (`{flow_id, key_id?, fresh, algorithm} -> Promise<{jwk}>`): the public JWK,
///     with its `kid`, for the proof headers; `fresh` asks for a new key, the batch rule;
///   - `responseEncryptionKey` and `decryptCredentialResponse`: the client-held response
///     encryption key of OpenID4VCI;
///   - `credentialSelection` (`{flow_id, available} -> Promise<{credential_configuration_ids}>`):
///     the End-User's subset of the offered configurations under the `user_selects` policy;
///   - `keyAttestation` (`{flow_id, credential_configuration_id, credential_issuer, nonce?,
///     count, algorithm, key_attestations_required?, auxiliary_data?} ->
///     Promise<{key_attestation}>`): the Key Attestation of `count` fresh WSCD keys for an
///     `attestation` key proof, asked when the flow start's `proof_types` prefers it;
///   - `holderCommitment` (`{flow_id, credential_configuration_id, holder_commitments,
///     credential_type, credential_issuer} -> Promise<{psc}>`): the SIROS `psc`;
///   - `receiveIssuance` (local protected storage of all issued instances before completion).
///   - `auxiliaryData` (`{flow_id, credential_configuration_id, credential_issuer,
///     credential_type, entries} -> Promise<{values: [{entry, value}]}>`): the values of the
///     `to_issuer` auxiliary data;
///   - the presentation core's asks `wallet`, `review`, `authentication` and `act`, all four
///     or none. Without them `oid4vp` returns `-31006` with the reason
///     `request_wallet unavailable`. Issuance remains available.
///   - `seed(credentialId)` loads the 16-byte secret after approval. `prove(job)` hands
///     opaque bytes to the worker. Both callbacks return a Promise of Uint8Array. Supply
///     both alongside the four presentation callbacks to enable proofs.
///
///   A partial set fails the construction, naming the members it lacks.
///
///   A callback rejects with an object whose `declined` member is `true` for the End-User's
///   decline or cancellation (engine-ports' `HostError::Declined`); any other rejection fails
///   the ask. A page registers each held credential for `wallet` with `registerCredential`.
/// - `pdp`: `{evaluate(request) -> Promise<{trusted, decision?, context?}>}`, and the optional
///   `resolve({uri, resource_type}) -> Promise<{metadata}>`: the DID document of a
///   DID-identified Verifier, as the trust proxy's `/v1/resolve` answers it. Without `resolve`, a
///   DID-identified Verifier's request is refused.
/// - `kv` (optional): `{get, put, del}`, the flow stash and the WMP sessions' records.
///   `put(key, value, ttlSecs)` gives each entry's time to live. After a page reload,
///   `wmp.session.resume` with the session's id and resumption token restores the session, and an
///   authorization-code flow of that session resumes with `wmp.flow.action`. A new session's
///   `wmp.flow.action` completes the flow too: the answer's `state` moves the flow into that
///   session. The page's sessions share one owner. Without `kv` both live in memory and end with
///   the page.
/// - `onNotification` (optional): `(message) -> void`, each `wmp.flow.progress` and
///   `wmp.flow.complete` as JSON-RPC text. The flows' progress reaches the page here alone.
///   Without it, the engine drops them. A failed flow rejects its `wmp.flow.start` or
///   `wmp.flow.action` call with the JSON-RPC error `{code, message, data?}`.
/// - `wording` (optional, with the mini host): `{locales, sources}`, the wording of the
///   presentation core's screens. The mini host gives its wallet to the core path only with it.
/// - `now` (optional): `() -> unix seconds`, for a fixed clock in tests. Each request reads it
///   once, at its start. The WMP sessions and the flows read that time. A call that throws or
///   answers no finite number fails the request with `-32603`. Without `now`, each request reads
///   `Date.now` for the sessions, and the flows read `Date.now` themselves.
/// - `policy` (optional): the deployment policies, each a setting of the Go engine
///   ([`policy`]). An absent member keeps its default; an unknown member or value fails the
///   construction.
///
/// A member that is `undefined` or `null` is absent. A present member of another type than its
/// declaration's, such as a callback that is no function, fails the construction.
#[wasm_bindgen]
pub struct WasmEngine {
    dispatcher: Dispatcher,
    mini_public_jwk: Option<serde_json::Value>,
}

#[wasm_bindgen]
impl WasmEngine {
    /// Builds the engine over the page's callbacks.
    #[wasm_bindgen(constructor)]
    pub fn new(
        #[wasm_bindgen(unchecked_param_type = "WasmEngineConfig")] config: JsValue,
    ) -> Result<WasmEngine, JsValue> {
        let network = member(&config, "network")?;
        let (http, pdp) = if network.is_undefined() {
            network_ports(&config)?
        } else {
            if !member(&config, "fetch")?.is_undefined() || !member(&config, "pdp")?.is_undefined()
            {
                return Err(JsValue::from_str(
                    "configure network or fetch and pdp, never both",
                ));
            }
            network_ports(&network)?
        };

        // The host: `{"host": "mini", "txCode": "…", "openAuthorization":
        // (url) => …}` selects the built-in conformance host (the device
        // key, auto-consent, the configured transaction code); anything
        // else is the page's own host object.
        let mut mini_public_jwk: Option<serde_json::Value> = None;
        let host: std::sync::Arc<dyn engine_ports::Host> = match member(&config, "host") {
            Ok(host) if host.is_string() && host.as_string().as_deref() == Some("mini") => {
                // An absent transaction code is the empty one.
                let tx_code = text(&config, "txCode")?.unwrap_or_default();
                let open_authorization = optional(&config, "openAuthorization")?;
                let client_key_jwk = text(&config, "clientKeyJwk")?;
                // The PID's signing key, when the harness carries one
                // (the HAIP profile's x5c-chained credential).
                let pid_signing_jwk = text(&config, "pidSigningJwk")?;
                let mini = mini::MiniHost::new(
                    tx_code,
                    client_key_jwk,
                    pid_signing_jwk,
                    open_authorization,
                )
                .map_err(|reason| JsValue::from_str(reason.as_str()))?;
                // The wording of the presentation core's screens, when the page gives it:
                // `{locales, sources}`. The mini host needs it to present.
                let wording = member(&config, "wording")?;
                let mini = if wording.is_undefined() || wording.is_null() {
                    mini
                } else {
                    let wording: engine_ports::Wording = serde_wasm_bindgen::from_value(wording)
                        .map_err(|err| {
                            JsValue::from_str(&format!(
                                "the wording is no {{locales, sources}}: {err}"
                            ))
                        })?;
                    mini.with_wording(wording)
                };
                mini_public_jwk = Some(mini.public_jwk());
                mini::arc(mini)
            }
            Ok(host) => std::sync::Arc::new(ports::JsHost {
                sign: required(&host, "sign")?,
                r#match: optional(&host, "match")?,
                consent: optional(&host, "consent")?,
                tx_code: optional(&host, "txCode")?,
                open_authorization: optional(&host, "openAuthorization")?,
                vp: optional(&host, "vp")?,
                dpop_proof: optional(&host, "dpopProof")?,
                attestation: optional(&host, "attestation")?,
                progress: optional(&host, "progress")?,
                signing_key: optional(&host, "signingKey")?,
                credential_selection: optional(&host, "credentialSelection")?,
                key_attestation: optional(&host, "keyAttestation")?,
                holder_commitment: optional(&host, "holderCommitment")?,
                auxiliary_data: optional(&host, "auxiliaryData")?,
                receive_issuance: optional(&host, "receiveIssuance")?,
                // Issue #59's client-held key callbacks, both optional
                // (absent → the legacy engine-held mode: this engine IS
                // the client in the browser).
                response_encryption_key: optional(&host, "responseEncryptionKey")?,
                decrypt_credential_response: optional(&host, "decryptCredentialResponse")?,
                presentation: ports::PresentationCallbacks {
                    core: core_asks(&host)?,
                },
            }),
            Err(err) => return Err(err),
        };

        // Each request reads the page's clock at its start, and a failed read answers -32603. With
        // the page's `now`, the flows read the request's time too.
        let (page_clock, clock): (dispatch::PageClock, std::sync::Arc<dyn engine_ports::Clock>) =
            match optional(&config, "now")? {
                Some(now) => {
                    let page_clock = dispatch::PageClock::new(move || {
                        let value = now
                            .call0(&JsValue::NULL)
                            .map_err(|err| format!("the page's now() threw: {err:?}"))?;
                        value.as_f64().and_then(unix_seconds).ok_or_else(|| {
                            format!("the page's now() answers no unix second: {value:?}")
                        })
                    });
                    let flows = std::sync::Arc::new(PageNow::new(page_clock.clone()));
                    (page_clock, flows)
                }
                None => (
                    dispatch::PageClock::new(|| {
                        unix_seconds(js_sys::Date::now() / 1000.0)
                            .ok_or_else(|| "Date.now() answers no unix second".to_owned())
                    }),
                    std::sync::Arc::new(JsClock),
                ),
            };

        // The kv member is an object of callbacks. A config without it
        // keeps the flow stash and the session records in memory.
        let kv = match present(&config, "kv")? {
            Some(kv) => page_kv(&kv, clock.clone())?,
            None => JsKeyValue::with_clock(clock.clone()),
        };

        let policy = member(&config, "policy")?;
        let policy: serde_json::Value = if policy.is_undefined() || policy.is_null() {
            serde_json::Value::Null
        } else {
            serde_wasm_bindgen::from_value(policy).map_err(|err| {
                JsValue::from_str(&format!("the engine config's policy is no object: {err}"))
            })?
        };
        let policy =
            policy::Policy::parse(&policy).map_err(|err| JsValue::from_str(&err.to_string()))?;

        let ports = std::sync::Arc::new(engine_core::Ports {
            http: std::sync::Arc::new(http),
            clock,
            rng: std::sync::Arc::new(JsRng),
            host,
            pdp: std::sync::Arc::new(pdp),
            kv: std::sync::Arc::new(kv),
            telemetry: std::sync::Arc::new(NoTelemetry),
            consent_check: policy.consent_check,
            registration_policy: policy.registration_policy,
            require_authorization_response_issuer: policy.require_authorization_response_issuer,
            metadata_type: policy.metadata_type,
            request_encryption: policy.request_encryption,
            issuance_selection: policy.issuance_selection,
            notifications: std::sync::Arc::new(
                engine_core::oid4vci::notification::NotificationContexts::default(),
            ),
        });

        let entropy: wmp_core::sessionservice::EntropyFn =
            std::sync::Arc::new(|bytes: &mut [u8]| js_rng_fill(bytes));

        // The flow notifications — `wmp.flow.progress` and `complete` —
        // forwarded to the page's `onNotification` callback as JSON text.
        // The flow results the resolved start answer alone never carries
        // (the Digital Credentials API response: OpenID4VP 1.0 §8.4) reach
        // the page this way. A config without the callback drops them.
        let outgoing = optional(&config, "onNotification")?.map(|sink| {
            std::sync::Arc::new(OutgoingTransport::new(sink))
                as std::sync::Arc<dyn wmp_core::transport::Transport>
        });
        let dispatcher = Dispatcher::new(ports, page_clock, entropy, outgoing)
            .map_err(|err| JsValue::from_str(&err))?;

        Ok(WasmEngine {
            dispatcher,
            mini_public_jwk,
        })
    }

    /// The mini host's device key, as a public JWK — for the OIDF plan's
    /// key registration and for verifying what the engine signed. `null`
    /// when the page supplied its own host.
    pub fn mini_public_jwk(&self) -> JsValue {
        self.mini_public_jwk
            .as_ref()
            .and_then(|jwk| serde_wasm_bindgen::to_value(jwk).ok())
            .unwrap_or(JsValue::NULL)
    }

    /// Handles one WMP method call: the method name and the params
    /// object exactly as the wire carries them. The Promise resolves
    /// with the method's result, or rejects with the JSON-RPC error
    /// object `{code, message, data?}`.
    #[wasm_bindgen(unchecked_return_type = "unknown")]
    pub async fn request(
        &self,
        method: String,
        #[wasm_bindgen(unchecked_param_type = "object")] params: JsValue,
    ) -> Result<JsValue, JsValue> {
        let params: serde_json::Value = serde_wasm_bindgen::from_value(params)
            .map_err(|err| rpc_error(wmp_core::error::ERR_INVALID_PARAMS, &err.to_string()))?;
        match self.dispatcher.request(&method, &params).await {
            // Through JSON text, not serde_wasm_bindgen's serializer:
            // it hands JS ES2015 Maps (the page reads properties) and
            // chokes on serde_json::Value's private Number type. The
            // JSON round-trip gives the page exactly the wire shape.
            Ok(result) => {
                let text = serde_json::to_string(&result).unwrap_or_default();
                js_sys::JSON::parse(&text).map_err(|_| {
                    rpc_error(wmp_core::error::ERR_INTERNAL_ERROR, "serialize the result")
                })
            }
            Err(err) => {
                // The whole RPC error — the data carries the flow's
                // reason, which the page's diagnostics need.
                let text = serde_json::to_string(&err.to_rpc()).unwrap_or_default();
                Err(js_sys::JSON::parse(&text)
                    .unwrap_or_else(|_| JsValue::from_str("flow refused")))
            }
        }
    }
}

/// Whole unix seconds from a JavaScript number. `None` for a value that is
/// not finite, or that lies outside `i64`.
fn unix_seconds(seconds: f64) -> Option<i64> {
    let whole = seconds.floor();
    // 2^63 as f64 is exact; every finite value below it converts exactly.
    let bound = 9_223_372_036_854_775_808.0_f64;
    (whole.is_finite() && whole >= -bound && whole < bound).then_some(whole as i64)
}

/// A JSON-RPC error object for the rejections — plain-object shaped
/// through the same JSON round-trip.
fn rpc_error(code: i32, message: &str) -> JsValue {
    let error = serde_json::json!({ "code": code, "message": message });
    let text = serde_json::to_string(&error).unwrap_or_default();
    js_sys::JSON::parse(&text).unwrap_or_else(|_| JsValue::from_str(message))
}

/// A required member of the config, of any type (the `host` and
/// `pdp` members are objects; their members are the functions).
fn member(object: &JsValue, name: &str) -> Result<JsValue, JsValue> {
    js_sys::Reflect::get(object, &JsValue::from_str(name))
        .map_err(|_| JsValue::from_str(&format!("the engine config is missing {name:?}")))
}

/// Bind each method to its owner so class-based clients keep their connection and state.
fn network_ports(network: &JsValue) -> Result<(JsFetchHttp, JsPdp), JsValue> {
    let fetch = required(network, "fetch")?.bind0(network);
    let pdp = member(network, "pdp")?;
    let evaluate = required(&pdp, "evaluate")?.bind0(&pdp);
    let resolve = optional(&pdp, "resolve")?.map(|f| f.bind0(&pdp));
    Ok((JsFetchHttp::new(fetch), JsPdp::new(evaluate, resolve)))
}

/// A required function member of the config.
fn required(object: &JsValue, name: &str) -> Result<js_sys::Function, JsValue> {
    optional(object, name)?
        .ok_or_else(|| JsValue::from_str(&format!("the engine config is missing {name:?}")))
}

/// An optional member of the config: `None` when it is `undefined` or `null`.
fn present(object: &JsValue, name: &str) -> Result<Option<JsValue>, JsValue> {
    let value = member(object, name)?;
    Ok((!value.is_undefined() && !value.is_null()).then_some(value))
}

/// An optional function member of the config. A member of another type is refused: a page whose
/// callback is misshapen must not run as one that gave none.
fn optional(object: &JsValue, name: &str) -> Result<Option<js_sys::Function>, JsValue> {
    present(object, name)?
        .map(|value| {
            value.dyn_into::<js_sys::Function>().map_err(|_| {
                JsValue::from_str(&format!("the engine config's {name:?} is no function"))
            })
        })
        .transpose()
}

/// The core path's asks of the host member: `wallet`, `review`, `authentication` and `act`,
/// all four or none, and `seed` and `prove` beside them, both or neither. The core path asks each
/// once the End-User acts, so a partial set fails a flow after the End-User consented; it fails
/// the construction instead, naming what is missing.
fn core_asks(host: &JsValue) -> Result<Option<ports::CoreAsks>, JsValue> {
    let refused = |given: &[(&str, bool)], wanting: &str| partial_set("host", given, wanting);
    let core = (
        optional(host, "wallet")?,
        optional(host, "review")?,
        optional(host, "authentication")?,
        optional(host, "act")?,
    );
    let status = match present(host, "status")? {
        Some(status) if core.0.is_some() => Some(ports::StatusAsks {
            candidates: required(&status, "candidates")?.bind0(&status),
            refresh: required(&status, "refresh")?.bind0(&status),
        }),
        Some(_) => return Err(JsValue::from_str("status requires a wallet")),
        None => None,
    };
    let zkp = match (optional(host, "seed")?, optional(host, "prove")?) {
        (Some(seed), Some(prove)) => {
            let ids = member(host, "proofSystems")?;
            let systems = if ids.is_undefined() {
                None
            } else {
                Some(
                    serde_wasm_bindgen::from_value::<Vec<String>>(ids).map_err(|_| {
                        JsValue::from_str("proofSystems requires an array of circuit IDs")
                    })?,
                )
            };
            Some(ports::ZkpAsks {
                seed,
                prove,
                systems,
            })
        }
        (None, None) => None,
        (seed, prove) => {
            return Err(refused(
                &[("seed", seed.is_some()), ("prove", prove.is_some())],
                "the zkp_req format asks both",
            ))
        }
    };
    match core {
        (Some(wallet), Some(review), Some(authentication), Some(act)) => {
            Ok(Some(ports::CoreAsks {
                wallet,
                status,
                review,
                authentication,
                act,
                zkp,
            }))
        }
        (None, None, None, None) if zkp.is_none() => Ok(None),
        (None, None, None, None) => Err(refused(
            &[
                ("seed", true),
                ("prove", true),
                ("wallet", false),
                ("review", false),
                ("authentication", false),
                ("act", false),
            ],
            "the zkp_req format runs on the core path",
        )),
        (wallet, review, authentication, act) => Err(refused(
            &[
                ("wallet", wallet.is_some()),
                ("review", review.is_some()),
                ("authentication", authentication.is_some()),
                ("act", act.is_some()),
            ],
            "the core path asks all four",
        )),
    }
}

/// The page's `kv`: `get`, `put` and `del` together, or none of them for the engine's memory. A
/// partial set is refused at construction, naming each member it lacks. It would keep the records
/// of the missing callbacks in memory alone: a `kv` without `del` restores a closed session after a
/// reload.
fn page_kv(
    kv: &JsValue,
    clock: std::sync::Arc<dyn engine_ports::Clock>,
) -> Result<JsKeyValue, JsValue> {
    match (
        optional(kv, "get")?,
        optional(kv, "put")?,
        optional(kv, "del")?,
    ) {
        (Some(get), Some(put), Some(del)) => Ok(JsKeyValue::Page { get, put, del }),
        (None, None, None) => Ok(JsKeyValue::with_clock(clock)),
        (get, put, del) => Err(partial_set(
            "kv",
            &[
                ("get", get.is_some()),
                ("put", put.is_some()),
                ("del", del.is_some()),
            ],
            "the stash persists through all three",
        )),
    }
}

/// The refusal of a callback set that `object` gives in part: the members it gives, the members
/// it lacks, and why the set goes together.
fn partial_set(object: &str, given: &[(&str, bool)], wanting: &str) -> JsValue {
    let named = |present: bool| -> Vec<&str> {
        given
            .iter()
            .filter(|(_, is)| *is == present)
            .map(|(name, _)| *name)
            .collect()
    };
    JsValue::from_str(&format!(
        "the engine config's {object} gives {:?} without {:?}: {wanting}",
        named(true),
        named(false)
    ))
}

/// An optional string member of the config. A member of another type is refused.
fn text(object: &JsValue, name: &str) -> Result<Option<String>, JsValue> {
    present(object, name)?
        .map(|value| {
            value.as_string().ok_or_else(|| {
                JsValue::from_str(&format!("the engine config's {name:?} is no string"))
            })
        })
        .transpose()
}

/// The peer-transport forwarder: the engine's flow notifications —
/// `wmp.flow.progress` and `wmp.flow.complete` — handed to the page's
/// `onNotification` callback as JSON text, so the page sees the flow
/// results the resolved `wmp.flow.start` answer alone never carries
/// (the Digital Credentials API response is one: OpenID4VP 1.0 §8.4's
/// data returns through the host, not an HTTP POST).
///
/// The read side refuses — the page never feeds peer messages back
/// through this surface; its requests go through [`WasmEngine::request`].
struct OutgoingTransport {
    /// The page's callback: `(jsonText) => void`.
    sink: js_sys::Function,
}

impl OutgoingTransport {
    /// The forwarder over the page's callback.
    fn new(sink: js_sys::Function) -> Self {
        Self { sink }
    }
}

impl wmp_core::transport::Transport for OutgoingTransport {
    fn read_message(&self) -> Result<Vec<u8>, wmp_core::transport::TransportError> {
        // Never read: the page's messages arrive through `request`.
        Err(wmp_core::transport::TransportError::Closed)
    }

    fn write_message(&self, data: &[u8]) -> Result<(), wmp_core::transport::TransportError> {
        let text = String::from_utf8_lossy(data).into_owned();
        let _ = self.sink.call1(&JsValue::NULL, &JsValue::from_str(&text));
        Ok(())
    }

    fn close(&self) -> Result<(), wmp_core::transport::TransportError> {
        Ok(())
    }
}

/// The crypto-backed fill for the SessionService's entropy hook.
fn js_rng_fill(bytes: &mut [u8]) -> bool {
    use engine_ports::Rng;
    JsRng.fill(bytes)
}
