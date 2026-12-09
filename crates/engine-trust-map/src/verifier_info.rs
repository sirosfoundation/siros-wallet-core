//! `verifier_info` (OpenID4VP 1.0 §5.1) as `main`'s engine reads it, for the PDP's context keys
//! (`main` `crates/engine-core/src/oid4vp/request.rs:885-1013`, `types.rs:177-211`). Each rule
//! refuses what `main` refuses.

use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use serde_json::Value;

use crate::Unread;

/// `main`'s base64url reading (`request.rs:1049-1077`): RFC 4648 §5's alphabet without padding,
/// the bits after the last whole octet ignored.
const BASE64URL: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// What `verifier_info` states for the PDP.
#[derive(Default)]
pub(crate) struct Stated {
    /// The compact JWS of the first `registration_cert` element: the WRPRC (ETSI TS 119 475)
    /// the PDP evaluates as `wrprc` (`types.rs:177-190`).
    pub(crate) wrprc: Option<String>,
    /// The `intendedUseIdentifier` of the first `registrar_dataset` element that names one (ETSI
    /// TS 119 472-2 §6.3.2.2), verbatim: the PDP matches it as `intended_use_id`
    /// (`types.rs:192-211`).
    pub(crate) intended_use_id: Option<Value>,
}

/// `verifier_info` read under `main`'s rules (`request.rs:900-955`): a non-empty array of
/// objects, each with a string `format` and an object or string `data`. `credential_ids`, when
/// present, is a non-empty array of strings naming Credential Queries of `query`. Each
/// `registration_cert` element's `data` is a readable compact JWS ([`registration_cert`]).
/// Without `verifier_info`, nothing.
pub(crate) fn read(verifier_info: Option<&Value>, query: Option<&Value>) -> Result<Stated, Unread> {
    let Some(verifier_info) = verifier_info else {
        return Ok(Stated::default());
    };
    let attestations = verifier_info
        .as_array()
        .ok_or(Unread::VerifierInfo("must be an array"))?;
    if attestations.is_empty() {
        return Err(Unread::VerifierInfo("must not be empty"));
    }
    let known: Vec<&str> = match query {
        Some(query) => credential_query_ids(query),
        None => Vec::new(),
    };
    let mut stated = Stated::default();
    for attestation in attestations {
        let object = attestation
            .as_object()
            .ok_or(Unread::VerifierInfo("elements must be objects"))?;
        let format = object
            .get("format")
            .and_then(Value::as_str)
            .ok_or(Unread::VerifierInfo("elements must carry a string format"))?;
        let data = object
            .get("data")
            .filter(|data| data.is_object() || data.is_string())
            .ok_or(Unread::VerifierInfo(
                "elements must carry a data object or string",
            ))?;
        if let Some(ids) = object.get("credential_ids") {
            let ids = ids
                .as_array()
                .filter(|ids| !ids.is_empty())
                .ok_or(Unread::VerifierInfo(
                    "credential_ids must be a non-empty array",
                ))?;
            for id in ids {
                let id = id
                    .as_str()
                    .ok_or(Unread::VerifierInfo("credential_ids must hold strings"))?;
                if !known.contains(&id) {
                    return Err(Unread::VerifierInfo(
                        "credential_ids must name the request's Credential Queries",
                    ));
                }
            }
        }
        match format {
            "registration_cert" => {
                let jws = registration_cert(data)?;
                if stated.wrprc.is_none() {
                    stated.wrprc = Some(jws);
                }
            }
            "registrar_dataset" if stated.intended_use_id.is_none() => {
                stated.intended_use_id = data.get("intendedUseIdentifier").cloned();
            }
            _ => {}
        }
    }
    Ok(stated)
}

/// The compact JWS of a `registration_cert` element's `data` (ETSI TS 119 472-2 RO-16;
/// `request.rs:957-1001`). `data` is a string: the compact JWS itself, which holds `.`, or its
/// base64url encoding. The JWS is three non-empty base64url segments (RFC 7515 §7.1). The PDP
/// verifies the certificate itself.
fn registration_cert(data: &Value) -> Result<String, Unread> {
    let encoded = data.as_str().ok_or(Unread::VerifierInfo(
        "registration_cert data must carry the serialized certificate (RO-16)",
    ))?;
    let jws = if encoded.contains('.') {
        encoded.to_owned()
    } else {
        let decoded = BASE64URL.decode(encoded).map_err(|_| {
            Unread::VerifierInfo("registration_cert data does not base64url-decode (RO-16)")
        })?;
        String::from_utf8(decoded).map_err(|_| {
            Unread::VerifierInfo("registration_cert data is not the encoding of a compact JWS")
        })?
    };
    let segments: Vec<&str> = jws.split('.').collect();
    let readable = segments.len() == 3
        && segments
            .iter()
            .all(|segment| !segment.is_empty() && BASE64URL.decode(segment).is_ok());
    if readable {
        Ok(jws)
    } else {
        Err(Unread::VerifierInfo(
            "registration_cert data is not a compact JWS (RFC 7515 §7.1)",
        ))
    }
}

/// The ids of a DCQL query's Credential Queries (OpenID4VP 1.0 §6.1; `request.rs:1005-1013`).
fn credential_query_ids(query: &Value) -> Vec<&str> {
    query
        .get("credentials")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|credential| credential.get("id").and_then(Value::as_str))
        .collect()
}
