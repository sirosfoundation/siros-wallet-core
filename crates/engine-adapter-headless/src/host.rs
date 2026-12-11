// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder's Host: the engine's asks answered by policy, the
//! store, and the WSCD — the design's "policy and an HSM in place of a
//! screen" (the headless design §4–§6, the first milestone).
//!
//! Every ask is fail-closed: no human answers, so an unconfigured or
//! unreachable decision is a refusal, never a silent yes.

use std::sync::Arc;

use siros_ts12::AmrMethod;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use engine_ports::{
    AttestationParams, AttestationResult, ConsentParams, ConsentResult, DpopProofParams,
    DpopProofResult, Host, HostError, MatchParams, MatchResult, SignParams, SignPurpose,
    SignResult, SigningKeyParams, SigningKeyResult, VpParams, VpResult, VpSelection,
};

use crate::policy::ConsentPolicy;
use crate::store::SealedStore;
use crate::wscd::Wscd;
use siros_wscd_manager::Algorithm;

/// The engine asks this host to sign with the named key; the WSCD signs,
/// the private key never leaves it.
pub struct HeadlessHost {
    store: Arc<SealedStore>,
    wscd: Arc<Wscd>,
    policy: Arc<ConsentPolicy>,
    /// The standing amr policy (EC TS12 v1.0.1 §3.6): the authentication
    /// factors the deployment's custody and policy posture actually back,
    /// which a TS12 presentation claims in its KB-JWT. The consent's PDP
    /// answers a boolean permit, never the factors (the headless design
    /// §4.1: policy answers what policy can), so the factors are the
    /// deployment's own declaration at load. `None` — unconfigured —
    /// refuses every TS12 presentation: a factor the holder cannot back
    /// is never claimed (fail-closed, the design's own rule).
    amr: Option<Amr>,
}

impl HeadlessHost {
    pub fn new(store: Arc<SealedStore>, wscd: Arc<Wscd>, policy: Arc<ConsentPolicy>) -> Self {
        Self::with_amr(store, wscd, policy, None)
    }

    /// The host whose TS12 presentations claim the standing factors
    /// `amr` (EC TS12 v1.0.1 §3.6: at least two authentication
    /// categories — [`parse_amr_factors`] refuses fewer, so a
    /// one-factor policy is a load error, never a runtime surprise).
    pub fn with_amr(
        store: Arc<SealedStore>,
        wscd: Arc<Wscd>,
        policy: Arc<ConsentPolicy>,
        amr: Option<Amr>,
    ) -> Self {
        Self {
            store,
            wscd,
            policy,
            amr,
        }
    }
}

/// Checks that `to_sign` is a JWS Signing Input (RFC 7515 §5.1):
/// `BASE64URL(header) '.' BASE64URL(payload)`, both JSON objects, and the header's `typ` and `alg`
/// are `typ` and `alg`.
fn jws_signing_input(to_sign: &[u8], typ: &str, alg: &str) -> Result<(), HostError> {
    let refused = |why: &str| {
        Err(HostError::Cannot(format!(
            "the {typ} sign ask's bytes: {why}"
        )))
    };
    let Ok(text) = std::str::from_utf8(to_sign) else {
        return refused("not UTF-8");
    };
    let Some((header, payload)) = text.split_once('.') else {
        return refused("no '.' separates the header and the payload");
    };
    let object = |segment: &str| {
        URL_SAFE_NO_PAD
            .decode(segment)
            .ok()
            .and_then(|json| serde_json::from_slice::<serde_json::Value>(&json).ok())
            .filter(serde_json::Value::is_object)
    };
    let Some(header) = object(header) else {
        return refused("the header is no base64url JSON object");
    };
    if object(payload).is_none() {
        return refused("the payload is no base64url JSON object");
    }
    if header.get("typ").and_then(serde_json::Value::as_str) != Some(typ) {
        return refused("the header's typ differs");
    }
    if header.get("alg").and_then(serde_json::Value::as_str) != Some(alg) {
        return refused("the header's alg is not the ask's algorithm");
    }
    Ok(())
}

#[async_trait::async_trait]
impl Host for HeadlessHost {
    fn progress(&self, flow_id: &str, step: &str, detail: Option<String>) {
        if let Some(detail) = detail {
            eprintln!("headless-holder: flow {flow_id} step {step}: {detail}");
        } else {
            eprintln!("headless-holder: flow {flow_id} step {step}");
        }
    }

    /// Signs an issuance's JWS: the key proof (OpenID4VCI 1.0 Appendix F.1) or the client
    /// assertion (RFC 7523 §2.2). The headless holder's presentations go through `request_vp`,
    /// which its presenter signs, so every other purpose is refused. The bytes must be the
    /// purpose's JWS Signing Input, whose header names the purpose's `typ` and the ask's `alg`.
    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError> {
        let typ = match params.purpose {
            SignPurpose::KeyProof => "openid4vci-proof+jwt",
            SignPurpose::ClientAssertion => "JWT",
            SignPurpose::DpopProof
            | SignPurpose::SdJwtKeyBinding
            | SignPurpose::MdocDeviceAuthentication
            | SignPurpose::ZkpStatement => {
                return Err(HostError::Cannot(format!(
                    "the headless holder signs no {:?}",
                    params.purpose
                )));
            }
        };
        jws_signing_input(&params.to_sign, typ, &params.algorithm)?;
        let kid = params.key_id.as_deref().unwrap_or_default();
        let signature = self
            .wscd
            .sign(kid, &params.to_sign)
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        Ok(SignResult { signature })
    }

    async fn request_signing_key(
        &self,
        params: SigningKeyParams,
    ) -> Result<SigningKeyResult, HostError> {
        // The key must be of the algorithm the engine asked for: another algorithm is refused,
        // never answered with a key of a different curve.
        let kid = params.key_id.as_deref().unwrap_or_default();
        let requested = Algorithm::from_name(&params.algorithm).ok_or_else(|| {
            HostError::Cannot(format!("unknown key algorithm {}", params.algorithm))
        })?;
        let held = self
            .wscd
            .key_algorithm(kid)
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        if held != requested {
            return Err(HostError::Cannot(format!(
                "the headless WSCD holds no {} key {kid} (it is {})",
                params.algorithm,
                held.as_str()
            )));
        }
        let jwk = self
            .wscd
            .public_jwk(kid)
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        Ok(SigningKeyResult { jwk })
    }

    async fn request_match(&self, params: MatchParams) -> Result<MatchResult, HostError> {
        // The store's own filter: format, then the query's vct_values (the
        // ebw-oid round's query names the vct; a full DCQL filter is the
        // matcher-integration follow-up).
        let records = self
            .store
            .list()
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        // The DCQL's FIRST credential query: the format, the id and the
        // vct_values live at credentials[0] (OpenID4VP 1.0 §6.1), not at
        // the document's top level — the top-level reads silently no-op'd
        // the vct filter and, worse, the selection never named the query's
        // id, so the engine's required-query check (§6.4.2) answered
        // no_matching_credential on EVERY DCQL present regardless of the
        // stored strings (the round's four refused runs, 2026-12-04 —
        // the query id was the constant, the store theories the
        // partials).
        let query = params.dcql_query.as_ref();
        let first = query
            .and_then(|q| q.get("credentials"))
            .and_then(|c| c.as_array())
            .and_then(|c| c.first());
        let query_id = first
            .and_then(|c| c.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned();
        let want_format = first
            .and_then(|c| c.get("format"))
            .and_then(|v| v.as_str())
            .unwrap_or("dc+sd-jwt");
        let vct_values: Vec<String> = first
            .and_then(|c| c.get("meta"))
            .and_then(|m| m.get("vct_values"))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let matched: Vec<_> = records
            .into_iter()
            .filter(|r| r.format == want_format)
            .filter(|r| vct_values.is_empty() || vct_values.contains(&r.credential_type))
            .collect();
        // The first match — the holder's own deterministic pick (the
        // design §4: no human chooses; the round's single-credential
        // store makes the choice trivially).
        let selection = match matched.into_iter().next() {
            Some(record) => vec![VpSelection {
                // §6.4.2: the answer names the query it satisfies — the
                // engine's required-query check reads exactly this.
                credential_query_id: query_id.clone(),
                credential_id: record.id,
                disclosed_claims: Vec::new(), // the vp step reads the query itself
            }],
            None => Vec::new(),
        };
        Ok(MatchResult {
            selections: selection,
        })
    }

    async fn request_consent(&self, params: ConsentParams) -> Result<ConsentResult, HostError> {
        // The policy decides — AuthZEN to the PDP, fail-closed on any
        // error or refusal (the design §5: SPOCP rules where a human
        // wallet asks its user).
        self.policy
            .decide_disclosure(
                params.flow_id.as_str(),
                params.purpose.as_str(),
                &params.requested_claims,
            )
            .await
    }

    async fn request_tx_code(&self, _flow_id: &str) -> Result<String, HostError> {
        // No human types a code; the deployment's secret source is the
        // follow-up. A flow that needs one refuses here, fail-closed.
        Err(HostError::Cannot(
            "the headless holder has no transaction code source".to_owned(),
        ))
    }

    async fn open_authorization(&self, _flow_id: &str, url: &str) -> Result<(), HostError> {
        // No browser. The authorization-code flow's user agent step is the
        // one leg the headless holder cannot walk — the machine grants
        // (pre-authorized, attestation) are the issuance leg's follow-up.
        Err(HostError::Cannot(format!(
            "the headless holder opens no browser (authorization url: {url})"
        )))
    }

    async fn request_vp(&self, params: VpParams) -> Result<VpResult, HostError> {
        crate::presenter::present(&self.store, &self.wscd, self.amr.as_ref(), &params).await
    }

    async fn request_dpop_proof(
        &self,
        _params: DpopProofParams,
    ) -> Result<DpopProofResult, HostError> {
        Err(HostError::Cannot(
            "the headless holder's client-held DPoP is a follow-up".to_owned(),
        ))
    }

    async fn request_attestation(
        &self,
        _params: AttestationParams,
    ) -> Result<AttestationResult, HostError> {
        Err(HostError::Cannot(
            "the headless holder's wallet-instance attestation is a follow-up".to_owned(),
        ))
    }
}

/// The standing amr policy (EC TS12 v1.0.1 §3.6): the methods the deployment's custody and
/// policy posture back, in the configured order, of two categories at least.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Amr(Vec<AmrMethod>);

impl Amr {
    /// The methods, in the configured order.
    #[must_use]
    pub fn factors(&self) -> &[AmrMethod] {
        &self.0
    }
}

/// The standing amr policy's configuration text (EC TS12 v1.0.1 §3.6):
/// comma-separated `category:method` pairs naming the factors the
/// deployment's custody and policy posture back —
/// `possession:key_in_remote_wscd,knowledge:pin_6_or_more_digits`. The
/// methods are §3.6's own registry, one `category:method` per factor.
///
/// The empty text is the unconfigured state ([`None`]): no TS12
/// presentation claims factors the holder cannot back. Any other text
/// parses at LOAD — an unknown category or method, or factors covering
/// fewer than §3.6's two categories, refuses the boot (the headless
/// design §4.4: a config error is a load error, never a runtime
/// surprise).
///
/// # Errors
///
/// The reason the text is no amr policy.
pub fn parse_amr_factors(text: &str) -> Result<Option<Amr>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let factors = text
        .split(',')
        .map(|factor| {
            let factor = factor.trim();
            let (category, method) = factor
                .split_once(':')
                .ok_or_else(|| format!("the amr factor {factor:?} is no `category:method` pair"))?;
            METHODS
                .into_iter()
                .find(|known| known.category().name() == category && known.name() == method)
                .ok_or_else(|| {
                    format!("{category:?}:{method:?} is no factor of EC TS12 v1.0.1 §3.6")
                })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let first = factors.first().map(|factor| factor.category());
    if !factors
        .iter()
        .any(|factor| Some(factor.category()) != first)
    {
        return Err(
            "the amr policy's factors cover fewer than two categories (EC TS12 v1.0.1 §3.6)"
                .to_owned(),
        );
    }
    Ok(Some(Amr(factors)))
}

/// EC TS12 v1.0.1 §3.6's 17 methods.
const METHODS: [AmrMethod; 17] = [
    AmrMethod::PinLessThan6Digits,
    AmrMethod::Pin6OrMoreDigits,
    AmrMethod::PassphraseLessThan8Chars,
    AmrMethod::Passphrase8To11Chars,
    AmrMethod::Passphrase12OrMoreChars,
    AmrMethod::Pattern,
    AmrMethod::OtherKnowledge,
    AmrMethod::KeyInRemoteWscd,
    AmrMethod::KeyInLocalExternalWscd,
    AmrMethod::KeyInLocalInternalWscd,
    AmrMethod::KeyInLocalNativeWscd,
    AmrMethod::OtherPossession,
    AmrMethod::FingerprintDevice,
    AmrMethod::FingerprintExternal,
    AmrMethod::FaceDevice,
    AmrMethod::FaceExternal,
    AmrMethod::OtherInherence,
];
