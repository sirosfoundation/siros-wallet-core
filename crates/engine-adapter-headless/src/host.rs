// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The headless holder's Host: the engine's asks answered by policy, the
//! store, and the WSCD — the design's "policy and an HSM in place of a
//! screen" (the headless design §4–§6, the first milestone).
//!
//! Every ask is fail-closed: no human answers, so an unconfigured or
//! unreachable decision is a refusal, never a silent yes.

use std::sync::Arc;

use siros_dcql::ClaimPath;
use siros_sdjwt::SdJwt;
use siros_sdjwt::{Audience, KbNonce, NumericDate};

use engine_ports::{
    AttestationParams, AttestationResult, ConsentParams, ConsentResult, DpopProofParams,
    DpopProofResult, Host, HostError, MatchParams, MatchResult, SignParams, SignResult,
    SigningKeyParams, SigningKeyResult, VpParams, VpResult, VpSelection,
};

use crate::policy::ConsentPolicy;
use crate::store::SealedStore;
use crate::wscd::Wscd;

/// The engine asks this host to sign with the named key; the WSCD signs,
/// the private key never leaves it.
pub struct HeadlessHost {
    store: Arc<SealedStore>,
    wscd: Arc<Wscd>,
    policy: Arc<ConsentPolicy>,
}

impl HeadlessHost {
    pub fn new(store: Arc<SealedStore>, wscd: Arc<Wscd>, policy: Arc<ConsentPolicy>) -> Self {
        Self {
            store,
            wscd,
            policy,
        }
    }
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

    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError> {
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
        let jwk = self
            .wscd
            .public_jwk(params.key_id.as_deref().unwrap_or_default())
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
            handle: None,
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
        // The VP for one selected SD-JWT credential: the disclosures the
        // query's claims select, then the KB-JWT (aud = the client_id,
        // nonce = the request's) signed by the WSCD-held binding key.
        let selection = params
            .selections
            .first()
            .ok_or_else(|| HostError::Cannot("the vp ask selected nothing".to_owned()))?;
        let record = self
            .store
            .get(&selection.credential_id)
            .map_err(|e| HostError::Cannot(e.to_string()))?
            .ok_or_else(|| {
                HostError::Cannot(format!(
                    "the selected credential {} is not in the store",
                    selection.credential_id
                ))
            })?;
        if record.format != "dc+sd-jwt" {
            return Err(HostError::Cannot(format!(
                "the headless presenter speaks dc+sd-jwt (got {})",
                record.format
            )));
        }
        let sd_jwt = SdJwt::parse(&record.credential)
            .map_err(|e| HostError::Cannot(format!("the stored credential does not parse: {e}")))?;

        // The claims the match read from the query: the selection's own
        // disclosed_claims list (each a full DCQL claim path, the same
        // shape the engine gave the match ask).
        let pointers: Vec<ClaimPath> = selection
            .disclosed_claims
            .iter()
            .filter_map(|p| serde_json::from_str::<serde_json::Value>(p).ok())
            .filter_map(|v| ClaimPath::parse(&v).ok())
            .collect();
        let presentation = sd_jwt
            .select(&pointers)
            .map_err(|e| HostError::Cannot(format!("the disclosure selection failed: {e}")))?;
        let iat = NumericDate::of(
            now().ok_or_else(|| HostError::Cannot("the clock is unreadable".to_owned()))?,
        )
        .map_err(|_| HostError::Cannot("the clock is before the epoch".to_owned()))?;
        let binding = presentation
            .key_binding(
                iat,
                &Audience::new(&params.audience),
                &KbNonce::new(&params.nonce),
                &[],
            )
            .map_err(|e| HostError::Cannot(format!("the key binding failed: {e}")))?;
        let signature = self
            .wscd
            .sign(&record.binding_kid, binding.signing_input())
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        let bytes: [u8; 64] = signature
            .try_into()
            .map_err(|_| HostError::Cannot("the KB signature is not 64 bytes".to_owned()))?;
        let sd_jwt_kb = binding.assemble(&siros_codec::signature::Es256Signature::new(bytes));
        Ok(VpResult {
            vp_token: sd_jwt_kb,
            refusal: None,
        })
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

fn now() -> Option<siros_codec::date::DateTime> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    siros_codec::date::DateTime::from_unix(secs)
}
