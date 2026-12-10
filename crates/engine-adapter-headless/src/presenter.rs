// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The presentation the legacy port asks for (`Host::request_vp`): one stored SD-JWT VC, the
//! disclosures its selection's claims paths reach, and a Key Binding JWT the WSCD signs (RFC 9901
//! §4.3), with the transaction data the entry binds (wmp-openid4x §3.2.5; EC TS12 v1.0.1 §3.6).

use std::borrow::Cow;

use engine_ports::{HostError, SignRefusal, VpParams, VpResult, VpSelection};
use siros_openid4vp::claims::kit::ClaimsFormat as _;
use siros_openid4vp::claims::{Concrete, ConcretePath};
use siros_openid4vp::ids::QueryId;
use siros_openid4vp::json::Node;
use siros_openid4vp::request::Query;
use siros_sdjwt::{
    Audience, Binding, KbNonce, KbSignature, NumericDate, Presentation, SdJwt, SdJwtVc, SigningAlg,
};

use siros_wscd_manager::Algorithm;

use crate::host::Amr;
use crate::legacy::{self, Ts12Claims};
use crate::store::SealedStore;
use crate::wscd::Wscd;

/// The JWS algorithm a WSCD key signs a Key Binding JWT with, and the octets of its signature.
struct KbAlgorithm {
    /// The `alg` (RFC 7518 §3.1).
    name: &'static str,
    /// R and S, each the curve's size (RFC 7518 §3.4).
    octets: usize,
}

impl KbAlgorithm {
    /// The algorithm of a key the WSCD generated for `algorithm`. A key of an algorithm without
    /// a JWS mapping here is refused.
    fn of(algorithm: Algorithm) -> Result<Self, HostError> {
        match algorithm {
            Algorithm::ES256 => Ok(Self {
                name: "ES256",
                octets: 64,
            }),
            Algorithm::ES384 => Ok(Self {
                name: "ES384",
                octets: 96,
            }),
            other => Err(HostError::Cannot(format!(
                "the headless holder signs no {} holder JWT",
                other.as_str()
            ))),
        }
    }
}

/// The extra claims of a Key Binding JWT.
type Claims = Vec<(Cow<'static, str>, Node<'static>)>;

/// The SD-JWT+KB of the ask's first selection, or the transaction refusal.
///
/// A binding failure answers `UNSUPPORTED_TRANSACTION_DATA`: the engine answers the Verifier
/// `invalid_transaction_data` (wmp-openid4x §2.3, requirement 3), and the reason goes to stderr.
pub(crate) async fn present(
    store: &SealedStore,
    wscd: &Wscd,
    amr: Option<&Amr>,
    params: &VpParams,
) -> Result<VpResult, HostError> {
    let cannot = |what: &str, e: &dyn std::fmt::Display| HostError::Cannot(format!("{what}: {e}"));
    let selection = params
        .selections
        .first()
        .ok_or_else(|| HostError::Cannot("the vp ask selected nothing".to_owned()))?;
    let record = store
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
        .map_err(|e| cannot("the stored credential does not parse", &e))?;
    let presentation = disclose(&sd_jwt, selection)?;
    let extra = match transaction_claims(params, selection, amr) {
        Ok(claims) => claims,
        Err(reason) => {
            eprintln!("headless-holder: the transaction binding refused: {reason}");
            return Ok(VpResult {
                vp_token: String::new(),
                refusal: Some(SignRefusal::unsupported_transaction_data()),
            });
        }
    };
    let iat = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| HostError::Cannot("the clock is before the epoch".to_owned()))?;
    // The KB-JWT is signed in the binding key's own algorithm.
    let key_algorithm = wscd
        .key_algorithm(&record.binding_kid)
        .await
        .map_err(|e| HostError::Cannot(e.to_string()))?;
    let kb_algorithm = KbAlgorithm::of(key_algorithm)?;
    let alg = SigningAlg::parse(kb_algorithm.name).ok_or_else(|| {
        HostError::Cannot(format!("{} is no signing algorithm", kb_algorithm.name))
    })?;
    let binding = Binding {
        alg: &alg,
        iat: NumericDate(iat.as_secs()),
        aud: &Audience::new(&params.audience),
        nonce: &KbNonce::new(&params.nonce),
    };
    let key_binding = presentation
        .key_binding(binding, extra)
        .map_err(|e| cannot("the key binding failed", &e))?;
    let signature = wscd
        .sign(&record.binding_kid, key_binding.signing_input().as_bytes())
        .await
        .map_err(|e| HostError::Cannot(e.to_string()))?;
    if signature.len() != kb_algorithm.octets {
        return Err(HostError::Cannot(format!(
            "the KB signature holds {} octets; {} signs {} (RFC 7518 §3.4)",
            signature.len(),
            kb_algorithm.name,
            kb_algorithm.octets
        )));
    }
    let sd_jwt_kb = key_binding.assemble(KbSignature::new(&signature));
    Ok(VpResult {
        vp_token: sd_jwt_kb.as_str().to_owned(),
        refusal: None,
    })
}

/// The presentation disclosing what the selection's claims paths reach, each with its parents
/// and sub-claims (RFC 9901 §7.2; OpenID4VP 1.0 §7.1). A text that names no claims path, and a
/// path that selects nothing, are refused.
fn disclose(sd_jwt: &SdJwt, selection: &VpSelection) -> Result<Presentation, HostError> {
    let refused = |e: &dyn std::fmt::Display| {
        HostError::Cannot(format!("the disclosure selection failed: {e}"))
    };
    let format = SdJwtVc::new().map_err(|e| refused(&e))?;
    let values = sd_jwt.values();
    let mut paths: Vec<ConcretePath<'static>> = Vec::new();
    for text in &selection.disclosed_claims {
        let path = legacy::claim_path(text).map_err(|reason| refused(&reason))?;
        let selected = path
            .select_held(&values, |element| format.withheld(element))
            .map_err(|e| refused(&e))?;
        if selected.is_empty() {
            return Err(refused(&format!("{text} selects nothing")));
        }
        paths.extend(
            selected
                .into_iter()
                .map(|(path, _)| path.iter().map(Concrete::owned).collect()),
        );
    }
    sd_jwt.select(&paths).map_err(|e| refused(&e))
}

/// The Key Binding JWT claims of the entry the presented credential takes: the first, in the
/// Verifier's order, that names the presented query (PaSO Core §7.4.2). An ask without entries
/// binds none.
fn transaction_claims(
    params: &VpParams,
    selection: &VpSelection,
    amr: Option<&Amr>,
) -> Result<Claims, String> {
    if params.transaction_data.is_empty() {
        return Ok(Vec::new());
    }
    let no_query = || "the ask carries transaction data but no DCQL query to validate it against";
    let raw = params
        .dcql_query
        .as_ref()
        .and_then(|query| serde_json::value::to_raw_value(query).ok())
        .ok_or_else(no_query)?;
    let queries = Query::read_all(&raw).map_err(|e| format!("{}: {e}", no_query()))?;
    legacy::query_form(&queries)?;
    let presented = QueryId::parse(selection.credential_query_id.as_str()).map_err(|_| {
        format!(
            "the presented selection names no DCQL query id: {}",
            selection.credential_query_id
        )
    })?;
    let mut taken = None;
    for (at, raw) in params.transaction_data.iter().enumerate() {
        let entry = legacy::Entry::read(raw, &queries)
            .map_err(|refusal| format!("the entry at {at}: {refusal}"))?;
        if taken.is_none() && entry.names(&presented) {
            taken = Some(entry);
        }
    }
    let entry = taken.ok_or_else(|| {
        format!(
            "no served entry names the presented query {} — nothing to bind",
            selection.credential_query_id
        )
    })?;
    entry.claims(|| {
        let mut jti = [0u8; 16];
        jti_entropy(&mut jti).ok_or("the entropy source is unreadable")?;
        let response_mode = params
            .verified_request
            .as_ref()
            .and_then(|request| legacy::response_mode(&request.response_mode))
            .ok_or("the request's response_mode is absent or unknown (EC TS12 §3.6 requires it)")?;
        let amr = amr.ok_or(
            "no standing amr policy is configured — the holder claims no factor it cannot back",
        )?;
        Ok(Ts12Claims {
            jti,
            response_mode,
            amr: amr.factors(),
        })
    })
}

/// 16 fresh bytes from the operating system's entropy source: the `jti`, EC TS12 v1.0.1 §3.6's
/// fresh random Authentication Code (RFC 7519 §4.1.7). An unreadable source refuses the sign.
fn jti_entropy(bytes: &mut [u8; 16]) -> Option<()> {
    use std::io::Read as _;
    let mut file = std::fs::File::open("/dev/urandom").ok()?;
    file.read_exact(bytes).ok()
}
