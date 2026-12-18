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
    Act, ActParams, ActResult, AttestationParams, AttestationResult, AuthenticationParams,
    AuthenticationResult, CoreConsentParams, CoreConsentResult, DisclosureContext,
    DisclosurePolicy, DpopProofParams, DpopProofResult, Host, HostError, SignParams, SignPurpose,
    SignResult, SigningKeyParams, SigningKeyResult, WalletParams, WalletResult, Wording,
};

pub use crate::consent::{Approvals, Proposal};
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
    /// TS12 §3.6 methods the deployment will accept as evidence.
    amr: Option<Amr>,
    wording: Wording,
    approvals: Approvals,
}

impl HeadlessHost {
    pub fn new(
        store: Arc<SealedStore>,
        wscd: Arc<Wscd>,
        policy: Arc<ConsentPolicy>,
        wording: Wording,
    ) -> Self {
        Self::with_amr(store, wscd, policy, None, wording)
    }

    /// Require the policy service to report the configured factors in order
    /// for each strong authentication (TS12 §3.6).
    pub fn with_amr(
        store: Arc<SealedStore>,
        wscd: Arc<Wscd>,
        policy: Arc<ConsentPolicy>,
        amr: Option<Amr>,
        wording: Wording,
    ) -> Self {
        Self {
            store,
            wscd,
            policy,
            amr,
            wording,
            approvals: Approvals::default(),
        }
    }
}

/// Checks that `to_sign` is a JWS Signing Input (RFC 7515 §5.1):
/// `BASE64URL(header) '.' BASE64URL(payload)`, both JSON objects, and the header's `typ` and `alg`
/// are `typ` and `alg`.
pub(crate) fn jws_signing_input(to_sign: &[u8], typ: &str, alg: &str) -> Result<(), HostError> {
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
impl DisclosurePolicy for HeadlessHost {
    async fn review_disclosure(
        &self,
        params: CoreConsentParams,
        context: DisclosureContext<'_>,
    ) -> Result<CoreConsentResult, HostError> {
        self.approvals
            .unambiguous(&params)?
            .by_policy(&self.policy, context, self.amr.as_ref())
            .await
    }
}

#[async_trait::async_trait]
impl Host for HeadlessHost {
    // WMP Core §6.2 scopes flow ids to a session. The runtime binds a host when
    // opening a flow context. Share custody and policy, isolate its approvals.
    fn for_session(&self, _session: &str) -> Option<Arc<dyn Host>> {
        Some(Arc::new(Self::with_amr(
            Arc::clone(&self.store),
            Arc::clone(&self.wscd),
            Arc::clone(&self.policy),
            self.amr.clone(),
            self.wording.clone(),
        )))
    }

    fn progress(&self, flow_id: &str, step: &str, detail: Option<String>) {
        if let Some(detail) = detail {
            eprintln!("headless-holder: flow {flow_id} step {step}: {detail}");
        } else {
            eprintln!("headless-holder: flow {flow_id} step {step}");
        }
    }

    /// An issuance names the WSCD key. A presentation names an approved credential,
    /// whose key is resolved only inside the wallet.
    async fn request_sign(&self, params: SignParams) -> Result<SignResult, HostError> {
        let typ = match params.purpose {
            SignPurpose::KeyProof => "openid4vci-proof+jwt",
            SignPurpose::ClientAssertion => "JWT",
            SignPurpose::SdJwtKeyBinding | SignPurpose::MdocDeviceAuthentication => {
                return self.approvals.sign(&self.store, &self.wscd, params).await;
            }
            SignPurpose::DpopProof | SignPurpose::ZkpStatement => {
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

    async fn request_wallet(&self, params: WalletParams) -> Result<WalletResult, HostError> {
        self.approvals
            .snapshot(params, &self.store, &self.wscd, None, self.wording.clone())
            .await
    }

    fn disclosure_policy(&self) -> Option<&dyn DisclosurePolicy> {
        Some(self)
    }

    async fn request_authentication(
        &self,
        params: AuthenticationParams,
    ) -> Result<AuthenticationResult, HostError> {
        self.approvals
            .authenticate(&self.store, &self.wscd, params)
            .await
    }

    async fn request_act(&self, _params: ActParams) -> Result<ActResult, HostError> {
        // There is no interactive return to a site in a headless deployment
        // (OpenID4VP §15.4.1, §15.9.2 and RFC 9700 §4.11.2).
        self.approvals.clear()?;
        Ok(ActResult { act: Act::Dismiss })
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
