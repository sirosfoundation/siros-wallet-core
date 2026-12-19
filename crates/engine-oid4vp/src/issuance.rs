// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Bind an issued batch to an approved configuration and local proof keys.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use engine_host_match::signature::SignatureCheck;
use engine_ports::{
    AvailableCredential, CertificateList, Clock, EvaluationEvidence, EvaluationRequest, HttpClient,
    Pdp, ProofKey,
};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use rustc_hash::{FxHashMap, FxHashSet};
use siros_mdoc::{
    stored::{DeviceKey, P256Key, SignatureAlgorithm, StoredMdoc, Validity},
    Thumbprint,
};
use siros_openid4vp::wallet::DerCertificate;
use siros_x509::{SanUri, X5c};

use crate::status::{discover, endpoint, trusted};

/// Match the issuer's copies to the keys actually used for their proofs.
/// The returned entries follow credential order. An unbound credential can
/// be accepted only when the wallet sent no keys. Any failure rejects the
/// whole batch before the host stores it.
pub async fn verify_issued(
    issuer: &str,
    configuration: &AvailableCredential,
    credentials: &[String],
    proof_keys: &[ProofKey],
    http: &dyn HttpClient,
    pdp: &dyn Pdp,
    clock: &dyn Clock,
) -> Option<Vec<Option<ProofKey>>> {
    if configuration.id.is_empty()
        || credentials.is_empty()
        || (!proof_keys.is_empty() && proof_keys.len() != credentials.len())
        || credentials.iter().collect::<FxHashSet<_>>().len() != credentials.len()
    {
        return None;
    }
    let mut keys = FxHashMap::default();
    let mut handles = FxHashSet::default();
    for key in proof_keys {
        if keys.insert(key.thumbprint.as_str(), key).is_some()
            || key
                .key_id
                .as_deref()
                .is_some_and(|id| id.is_empty() || !handles.insert(id))
        {
            return None;
        }
    }

    match configuration.format.as_str() {
        "dc+sd-jwt" | "vc+sd-jwt" if !configuration.vct.is_empty() => {
            let issuer_keys = discover(http, issuer).await?;
            let mut copies = Vec::with_capacity(credentials.len());
            let mut bindings = Vec::with_capacity(credentials.len());
            for data in credentials {
                let copy = issuer_keys.issued(data, issuer, &configuration.vct)?;
                bindings.push(match copy.thumbprint.as_deref() {
                    Some(digest) => Some(keys.remove(digest)?.clone()),
                    None if proof_keys.is_empty() => None,
                    None => return None,
                });
                copies.push(copy);
            }
            let mut authorized = FxHashSet::default();
            for copy in &copies {
                if authorized.insert(&copy.signer) && !trusted(pdp, issuer, &copy.signer).await {
                    return None;
                }
            }
            let now = u64::try_from(clock.now_unix()).ok()?;
            copies
                .iter()
                .all(|copy| copy.current(now))
                .then_some(bindings)
        }
        "mso_mdoc" if !keys.is_empty() && endpoint(issuer)?.query().is_none() => {
            let doc_type = configuration
                .doc_type
                .as_deref()
                .filter(|s| !s.is_empty())?;
            let san = SanUri::parse(issuer).ok()?;
            let mut bindings = Vec::with_capacity(credentials.len());
            let mut chains = FxHashSet::default();
            let mut periods = Vec::with_capacity(credentials.len());
            for data in credentials {
                let copy = Document::verify(data, &san, doc_type)?;
                bindings.push(Some(keys.remove(copy.holder.as_str())?.clone()));
                chains.insert(copy.chain);
                periods.push(copy.validity);
            }
            // The wallet's mdoc-issuer-auth policy validates the supplied DS chain
            // against its IACAs and authorizes this document type (ISO 18013-5 §9.1.2).
            for chain in chains {
                let request = EvaluationRequest {
                    subject: issuer.to_owned(),
                    evidence: EvaluationEvidence::X5c(CertificateList::new(chain)?),
                    resource_type: Some("mdoc-issuer-auth".into()),
                    context: serde_json::json!({ "doc_type": doc_type }),
                };
                if !pdp.evaluate(request).await.ok()?.trusted {
                    return None;
                }
            }
            let now = clock.now_unix();
            periods
                .iter()
                .all(|p| (p.valid_from().seconds()..p.valid_until().seconds()).contains(&now))
                .then_some(bindings)
        }
        _ => None,
    }
}

struct Document {
    holder: String,
    chain: Vec<String>,
    validity: Validity,
}

impl Document {
    // OpenID4VCI 1.0 Appendix A.2 delivers IssuerSigned. ISO 18013-5 §9.1.2.4–5
    // binds the item digests, docType, validity and device key to the signed MSO.
    fn verify(data: &str, issuer: &SanUri, doc_type: &str) -> Option<Self> {
        let doc = StoredMdoc::parse(data).ok()?;
        if doc.doc_type().as_str() != doc_type
            || URL_SAFE_NO_PAD.encode(doc.issuer_signed()) != data
        {
            return None;
        }
        let auth = doc.issuer_auth();
        let chain =
            X5c::from_der(auth.x5chain().certificates().map(DerCertificate::as_bytes)).ok()?;
        // A trusted signer for this type alone cannot identify a tenant. Require
        // the approved issuer URI in its subjectAltName (RFC 5280 §4.2.1.6).
        if !issuer.names(chain.leaf()).ok()? {
            return None;
        }
        // The MSO names when the document was signed. The DS certificate
        // must cover that instant, both bounds inclusive (RFC 5280 §4.1.2.5).
        let validity = *doc.mso().validity();
        let signed = u64::try_from(validity.signed().seconds()).ok()?;
        let period = chain.leaf().certificate().tbs_certificate().validity();
        if signed < period.not_before.to_unix_duration().as_secs()
            || signed > period.not_after.to_unix_duration().as_secs()
        {
            return None;
        }
        let algorithm = SignatureAlgorithm::parse(auth.algorithm().value())?;
        SignatureCheck::of_jwk(algorithm.name(), &chain.leaf().key().ok()?)
            .ok()?
            .verify(auth.sig_structure().as_bytes(), auth.signature().as_bytes())
            .ok()?;
        Some(Self {
            holder: holder_thumbprint(doc.mso().device_key())?,
            chain: chain
                .certificates()
                .map(|cert| cert.text().to_owned())
                .collect(),
            validity,
        })
    }
}

// The SDKs make ES256 proofs. Normalize either SEC 1 encoding of the device
// point before matching the proof JWK (RFC 9053 §7.1.1, RFC 7638 §3.2).
fn holder_thumbprint(key: &DeviceKey) -> Option<String> {
    if !matches!(
        key.algorithm()?,
        SignatureAlgorithm::Es256 | SignatureAlgorithm::Esp256
    ) {
        return None;
    }
    let point = match key.p256() {
        Some(point) => p256::PublicKey::from_sec1_bytes(&point.sec1()),
        None => p256::PublicKey::from_sec1_bytes(&key.p256_compressed()?.sec1()),
    }
    .ok()?;
    let xy = P256Key::from_sec1(point.to_sec1_point(false).as_bytes()).ok()?;
    let jwk = serde_json::json!({
        "kty": "EC", "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(xy.x()), "y": URL_SAFE_NO_PAD.encode(xy.y())
    });
    let thumbprint = Thumbprint::of_text(&jwk.to_string()).ok()?;
    Some(URL_SAFE_NO_PAD.encode(thumbprint.as_bytes()))
}
