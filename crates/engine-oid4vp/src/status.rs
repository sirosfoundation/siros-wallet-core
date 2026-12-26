// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Refresh the status of registered SD-JWT credentials. The caller supplies
//! authenticated issuer identities from issuance and the normal network and
//! trust ports. No network or signing dependency enters standalone matching.

use rustc_hash::FxHashMap;

use engine_host_match::status::{CredentialStatus, IssuerKeys, StatusQuery};
use engine_host_match::Inventory;
use engine_ports::{
    Clock, EvaluationEvidence, EvaluationRequest, FetchPurpose, HttpClient, HttpRequest, Pdp,
    RedirectPolicy,
};
use fluent_uri::Uri;
use serde::Serialize;
use siros_openid4vp::json::Node;

/// One fresh observation. An omitted reference has no authenticated result.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    /// Wallet-local credential ID.
    pub id: String,
    /// Status value of the credential at the signed index.
    pub status: CredentialStatus,
    /// Issued-at time of the list in Unix seconds.
    pub issued_at: u64,
    /// Earliest expiry or required refresh, in Unix seconds.
    pub expires_at: Option<u64>,
}

/// Capture the eligible revisions before calling out to the host. One refresh
/// covers all copies and types issued under each signing key.
pub struct StatusBatch(FxHashMap<String, Vec<(String, StatusQuery)>>);

impl StatusBatch {
    /// Pair each local ID with its independently stored issuer. Do not construct
    /// these pairs from the untrusted status declarations themselves.
    pub fn prepare(inventory: &Inventory, issuers: FxHashMap<String, String>, now: i64) -> Self {
        let mut batch = Self(FxHashMap::default());
        if let Ok(now) = u64::try_from(now) {
            for (id, issuer) in issuers {
                if let Some(query) = inventory
                    .get(&id)
                    .and_then(|r| r.status_query(&issuer, now))
                {
                    batch.0.entry(issuer).or_default().push((id, query));
                }
            }
        }
        batch
    }

    /// Check signatures and authorization before fetching a list. A failed
    /// source leaves just its own registrations without an observation.
    pub async fn resolve(
        self,
        http: &dyn HttpClient,
        pdp: &dyn Pdp,
        clock: &dyn Clock,
    ) -> Vec<Observation> {
        let mut result = Vec::new();
        for (issuer, queries) in self.0 {
            let Some(keys) = discover(http, &issuer).await else {
                continue;
            };
            let mut signers: FxHashMap<String, FxHashMap<String, Vec<_>>> = FxHashMap::default();
            for (id, query) in &queries {
                if let Some(reference) = query.authenticate(&keys) {
                    signers
                        .entry(reference.signer())
                        .or_default()
                        .entry(reference.uri().to_owned())
                        .or_default()
                        .push((id, reference));
                }
            }
            for (jwk, lists) in signers {
                if !trusted(pdp, &issuer, &jwk).await {
                    continue;
                }
                for (uri, entries) in lists {
                    let Some((_, first)) = entries.first() else {
                        continue;
                    };
                    let Some(token) = get(
                        http,
                        &uri,
                        FetchPurpose::StatusList,
                        "application/statuslist+jwt",
                    )
                    .await
                    else {
                        continue;
                    };
                    let Ok(now) = u64::try_from(clock.now_unix()) else {
                        continue;
                    };
                    let Some(list) = first.verify(&token, now) else {
                        continue;
                    };
                    for (id, entry) in entries {
                        if let Some(status) = list.lookup(&entry, now) {
                            result.push(Observation {
                                id: id.clone(),
                                status,
                                issued_at: list.issued_at(),
                                expires_at: list.expires_at(),
                            });
                        }
                    }
                }
            }
        }
        result
    }
}

pub(crate) async fn trusted(pdp: &dyn Pdp, issuer: &str, jwk: &str) -> bool {
    let Ok(key) = serde_json::from_str(jwk) else {
        return false;
    };
    pdp.evaluate(EvaluationRequest {
        subject: issuer.to_owned(),
        evidence: EvaluationEvidence::Jwk(key),
        resource_type: Some("credential-issuer".into()),
        context: serde_json::json!({}),
    })
    .await
    .is_ok_and(|verdict| verdict.trusted)
}

// SD-JWT VC, JWT VC Issuer Metadata. Insert the well-known suffix before
// the tenant path. An issuer declares exactly one source of signing keys.
pub(crate) async fn discover(http: &dyn HttpClient, issuer: &str) -> Option<IssuerKeys> {
    let identity = endpoint(issuer)?;
    if identity.query().is_some() {
        return None;
    }
    let authority = identity.authority()?.as_str();
    let path = identity.path().as_str().trim_end_matches('/');
    let location = format!("https://{authority}/.well-known/jwt-vc-issuer{path}");
    let metadata = get(
        http,
        &location,
        FetchPurpose::IssuerMetadata,
        "application/json",
    )
    .await?;
    let document = Node::parse(&metadata).ok()?;
    if document.get("issuer")?.as_str()? != issuer {
        return None;
    }
    let jwks = match (document.get("jwks"), document.get("jwks_uri")) {
        (Some(inline), None) => inline.written_compact(),
        (None, Some(uri)) => {
            get(
                http,
                uri.as_str()?,
                FetchPurpose::Jwks,
                "application/jwk-set+json",
            )
            .await?
        }
        _ => return None,
    };
    IssuerKeys::parse(&jwks)
}

pub(crate) fn endpoint(url: &str) -> Option<Uri<&str>> {
    let parsed = Uri::parse(url).ok()?;
    let host = parsed.authority()?;
    (parsed.scheme().as_str().eq_ignore_ascii_case("https")
        && !host.host().is_empty()
        && host.userinfo().is_none()
        && parsed.fragment().is_none())
    .then_some(parsed)
}

async fn get(
    http: &dyn HttpClient,
    url: &str,
    purpose: FetchPurpose,
    accept: &str,
) -> Option<String> {
    let list = purpose == FetchPurpose::StatusList;
    let limit = if list { 4 << 20 } else { 1 << 20 };
    let reply = http
        .send(HttpRequest {
            method: "GET".into(),
            url: endpoint(url)?.as_str().into(),
            headers: vec![("Accept".into(), accept.into())],
            body: Vec::new(),
            purpose,
            max_response_bytes: limit,
            redirects: RedirectPolicy::None,
            allow_plaintext: false,
            timeout_ms: 10_000,
        })
        .await
        .ok()?;
    if !(200..300).contains(&reply.status) || reply.body.len() > limit {
        return None;
    }
    let mut types = reply
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    let content = types.next()?.1.split(';').next()?.trim();
    if types.next().is_some()
        || !(content.eq_ignore_ascii_case(accept)
            || (purpose == FetchPurpose::Jwks && content.eq_ignore_ascii_case("application/json")))
    {
        return None;
    }
    String::from_utf8(reply.body).ok()
}
