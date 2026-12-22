// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Bind an issued batch to an approved configuration and local proof keys.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use engine_host_match::signature::SignatureCheck;
use engine_ports::{
    AvailableCredential, CertificateList, Clock, EvaluationEvidence, EvaluationRequest, HttpClient,
    IssuedBatch, IssuedInstance, Pdp, ProofKey, ProtectedMetadata,
};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;
use siros_mdoc::{
    stored::{DeviceKey, P256Key, SignatureAlgorithm, StoredMdoc, Validity},
    Thumbprint,
};
use siros_openid4vp::{claims::kit::without_secrets, json::Node, wallet::DerCertificate};
use siros_x509::{SanUri, X5c};

use crate::status::{discover, endpoint, trusted};

/// A verified local delivery for the encrypted wallet store. Keep the two
/// metadata sources separate for registration (OpenID4VCI §§8.3, 12.2.2).
#[derive(Serialize)]
pub struct VerifiedIssuanceBatch {
    /// Identifier from the approved offer.
    pub credential_configuration_id: String,
    /// Credential Format Identifier from that configuration.
    pub format: String,
    /// Sanitized configuration metadata as JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration: Option<String>,
    /// Sanitized response metadata as JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
    /// Every verified instance in issuer order.
    pub credentials: Vec<VerifiedInstance>,
}

/// Protected storage input for a single verified copy.
#[derive(Serialize)]
pub struct VerifiedInstance {
    /// Original issued bytes in the stored encoding.
    pub data: String,
    /// Holder key matched by thumbprint. Absent for an unbound credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Checked openings belonging to this copy. Never use as display metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auxiliary_data: Option<serde_json::Value>,
}

/// Associate V4 openings with their credentials before protected storage.
/// Shared entries apply to every copy (privatedata §5A), individual ones to
/// their enclosing credential (Credential Auxiliary Data §7). An unsupported,
/// plaintext, ambiguous or incomplete delivery rejects the entire batch.
pub fn checked_proof_openings(
    format: &str,
    mut credentials: Vec<IssuedInstance>,
    protected: ProtectedMetadata,
) -> Option<Vec<IssuedInstance>> {
    if credentials.is_empty() || protected.secret_seed.is_some() {
        return None;
    }
    let per_copy = credentials.iter().any(|copy| copy.auxiliary_data.is_some());
    if !per_copy && protected.auxiliary_data.is_none() {
        return Some(credentials);
    }
    if !protected.encrypted
        || format != "mso_mdoc"
        || (per_copy && protected.auxiliary_data.is_some())
    {
        return None;
    }
    for copy in &mut credentials {
        let entries = copy
            .auxiliary_data
            .as_ref()
            .or(protected.auxiliary_data.as_ref())?;
        engine_core::oid4vci::seeds::proof_seed(&copy.data, entries).ok()?;
        if !per_copy {
            copy.auxiliary_data.clone_from(&protected.auxiliary_data);
        }
    }
    Some(credentials)
}

/// Verify an engine receipt batch against the offer the wallet approved.
/// Use the proof keys from the local issuance callback (OpenID4VCI §8.2).
/// A bound credential requires a local handle so the store can address its
/// key. A failure returns no copies. The grant belongs to the whole receipt
/// and is stored separately from this result.
pub async fn verify_issuance_batch(
    issuer: &str,
    configuration: &AvailableCredential,
    batch: IssuedBatch,
    http: &dyn HttpClient,
    pdp: &dyn Pdp,
    clock: &dyn Clock,
) -> Option<VerifiedIssuanceBatch> {
    if configuration.id != batch.credential_configuration_id
        || configuration.format != batch.format
        || batch.proof_keys.iter().any(|key| key.key_id.is_none())
    {
        return None;
    }
    // Keep the receipt's secret-free metadata invariant across the host round trip.
    for source in batch.configuration.iter().chain(&batch.response) {
        let metadata = Node::parse(source).ok()?;
        if without_secrets(&metadata) != metadata {
            return None;
        }
    }
    let copies = checked_proof_openings(&batch.format, batch.credentials, batch.protected)?;
    let (data, openings): (Vec<_>, Vec<_>) = copies
        .into_iter()
        .map(|copy| (copy.data, copy.auxiliary_data))
        .unzip();
    let bindings = verify_issued(
        issuer,
        configuration,
        &data,
        &batch.proof_keys,
        http,
        pdp,
        clock,
    )
    .await?;
    let credentials = data
        .into_iter()
        .zip(openings)
        .zip(bindings)
        .map(|((data, auxiliary_data), key)| VerifiedInstance {
            data,
            key_id: key.and_then(|key| key.key_id),
            auxiliary_data,
        })
        .collect();
    Some(VerifiedIssuanceBatch {
        credential_configuration_id: batch.credential_configuration_id,
        format: batch.format,
        configuration: batch.configuration,
        response: batch.response,
        credentials,
    })
}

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
