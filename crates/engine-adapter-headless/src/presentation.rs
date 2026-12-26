// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Local wallet operations shared by the headless and interactive holders.
//! The core prepares the selections, disclosures, and signing inputs.

use engine_host_match::{
    Binding, Documents, Inventory, Record, RecordRevision, Registrar, Unavailable,
};
use engine_ports::{
    HostError, RegisteredCredential, SignParams, SignPurpose, SignResult, StoredCredential,
    WalletResult, Wording,
};
use rustc_hash::FxHashMap;
use siros_openid4vp::cbor::{decode, Value};
use siros_wscd_manager::{Algorithm, KeyInfo};

use crate::host::jws_signing_input;
use crate::store::SealedStore;
use crate::wscd::Wscd;

pub(crate) fn now() -> Result<u64, HostError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|e| HostError::Cannot(e.to_string()))
}

/// Only a form returned by this wallet can be approved. The sealed record
/// revision includes the credential bytes, metadata and binding key handle.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Signer {
    revision: RecordRevision,
    format: String,
    kid: String,
    algorithm: Algorithm,
}

fn eligible(
    record: Record<'_>,
    registrar: &Registrar,
    keys: &[KeyInfo],
) -> Option<(RegisteredCredential, Signer)> {
    let mut held = None;
    let forms = record
        .forms(registrar, |binding| {
            let Binding::Signature { key_id, algorithm } = binding else {
                return Err(Unavailable::KeyUnavailable);
            };
            held = keys.iter().find(|key| {
                key.kid.0 == key_id && Algorithm::from_name(algorithm) == Some(key.algorithm)
            });
            held.ok_or(Unavailable::KeyUnavailable).map(|_| ())
        })
        .ok()?;
    let key = held?;
    let form = forms.credential;
    if !matches!(form.format.as_str(), "dc+sd-jwt" | "mso_mdoc") {
        return None;
    }
    let signer = Signer {
        revision: record.revision(),
        format: form.format.clone(),
        kid: key.kid.0.clone(),
        algorithm: key.algorithm,
    };
    Some((form, signer))
}

fn records(store: &SealedStore) -> Result<Vec<StoredCredential>, HostError> {
    let records = store.list().map_err(|e| HostError::Cannot(e.to_string()))?;
    Ok(records
        .into_iter()
        .map(|record| StoredCredential {
            id: record.id,
            format: record.format,
            data: record.credential,
            key_id: Some(record.binding_kid),
            type_metadata: record.metadata.type_metadata,
            extends: record.metadata.extends,
            issuer_display: record.metadata.issuer_display,
            configuration: record.metadata.configuration,
            response: record.metadata.response,
        })
        .collect())
}

fn registrar(trust: Option<&str>) -> Result<Registrar, HostError> {
    let at = i64::try_from(now()?).map_err(|e| HostError::Cannot(e.to_string()))?;
    Registrar::new(trust, at).map_err(|e| HostError::Cannot(e.to_string()))
}

#[derive(Default)]
pub(crate) struct LocalWallet {
    inventory: Inventory,
    offered: FxHashMap<String, Signer>,
    trust: Option<String>,
}

impl LocalWallet {
    pub(crate) fn snapshot(
        &mut self,
        store: &SealedStore,
        keys: &[KeyInfo],
        trust: Option<&str>,
        wording: Wording,
    ) -> Result<WalletResult, HostError> {
        self.offered.clear();
        let registrar = registrar(trust)?;
        self.inventory
            .replace(&records(store)?, &Documents::default())
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        let mut credentials = Vec::new();
        for record in self.inventory.records() {
            if let Some((form, signer)) = eligible(record, &registrar, keys) {
                self.offered.insert(form.id.clone(), signer);
                credentials.push(form);
            }
        }
        self.trust = trust.map(str::to_owned);
        Ok(WalletResult {
            credentials,
            wording,
            issuer_trust_store: self.trust.clone(),
            paso: None,
        })
    }

    pub(crate) fn signer(&self, id: &str, format: &str) -> Option<&Signer> {
        self.offered.get(id).filter(|s| s.format == format)
    }

    /// Check every approved slot against one live store read without reparsing credentials.
    pub(crate) fn recheck<'a>(
        &self,
        store: &SealedStore,
        keys: &[KeyInfo],
        choices: impl Iterator<Item = (&'a str, &'a Signer)>,
    ) -> Result<(), HostError> {
        let live = records(store)?;
        let registrar = registrar(self.trust.as_deref())?;
        for (id, signer) in choices {
            let mut matching = live.iter().filter(|r| r.id == id);
            let input = matching.next().ok_or(HostError::Declined)?;
            if matching.next().is_some()
                || !signer.revision.matches(input, &Documents::default())
                || self
                    .inventory
                    .get(id)
                    .and_then(|record| eligible(record, &registrar, keys))
                    .is_none_or(|(_, current)| &current != signer)
            {
                return Err(HostError::Declined);
            }
        }
        Ok(())
    }
}

/// Check the WSCD's purpose boundary for ISO/IEC 18013-5 §9.1.3.6. RFC 9052 §4.4's
/// Sig_structure signs the tagged DeviceAuthenticationBytes with empty external AAD.
fn device_signing_input(bytes: &[u8], algorithm: Algorithm, expected_type: &str) -> Option<()> {
    let number = match algorithm {
        Algorithm::ES256 => -7,
        Algorithm::ES384 => -35,
        _ => return None,
    };
    let input = decode(bytes).ok()?;
    let [Value::Text(context), Value::Bytes(protected), Value::Bytes(aad), Value::Bytes(payload)] =
        input.as_array()?.as_slice()
    else {
        return None;
    };
    if context != "Signature1"
        || !aad.is_empty()
        || decode(protected).ok()? != Value::Map(vec![(Value::from(1), Value::from(number))])
    {
        return None;
    }
    let Value::Tag(24, tagged) = decode(payload).ok()? else {
        return None;
    };
    let data = decode(tagged.as_bytes()?).ok()?;
    let [Value::Text(kind), Value::Array(_), Value::Text(doc_type), Value::Tag(24, namespaces)] =
        data.as_array()?.as_slice()
    else {
        return None;
    };
    (kind == "DeviceAuthentication"
        && doc_type == expected_type
        && decode(namespaces.as_bytes()?).ok()?.is_map())
    .then_some(())
}

/// Sign a core-prepared presentation with the selected credential's WSCD key. The engine
/// checks the signature under the credential's actual holder key before assembly.
pub(crate) async fn sign(
    signer: &Signer,
    kind: &str,
    wscd: &Wscd,
    params: SignParams,
) -> Result<SignResult, HostError> {
    let algorithm = signer.algorithm;
    if Algorithm::from_name(&params.algorithm) != Some(algorithm) {
        return Err(HostError::Cannot(
            "credential key algorithm mismatch".into(),
        ));
    }
    match (params.purpose, signer.format.as_str()) {
        (SignPurpose::SdJwtKeyBinding, "dc+sd-jwt" | "vc+sd-jwt") => {
            jws_signing_input(&params.to_sign, "kb+jwt", &params.algorithm)?;
        }
        (SignPurpose::MdocDeviceAuthentication, "mso_mdoc") => {
            device_signing_input(&params.to_sign, algorithm, kind).ok_or_else(|| {
                HostError::Cannot("invalid DeviceAuthentication signing input".into())
            })?;
        }
        _ => {
            return Err(HostError::Cannot(
                "unexpected credential signing purpose".into(),
            ))
        }
    }
    let signature = wscd
        .sign(&signer.kid, &params.to_sign)
        .await
        .map_err(|e| HostError::Cannot(e.to_string()))?;
    Ok(SignResult { signature })
}
