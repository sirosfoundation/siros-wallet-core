// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Android discovery inputs. The wallet keeps the reference-to-instance mapping private.

use siros_picker::{Format, Group, Reference, SelectionHint};

use crate::local::{PickerSelection, PickerSlot, PresentationRequest, WalletError};
use crate::SdkError;
use serde::Deserialize;
use serde_json::value::RawValue;

/// The stored credential format. Proof availability is resolved inside the wallet.
#[derive(uniffi::Enum)]
pub enum PickerFormat {
    /// ISO mdoc.
    Mdoc,
    /// SD-JWT VC.
    SdJwt,
}

/// Localized text from the public credential catalogue.
#[derive(uniffi::Record)]
pub struct PickerField {
    /// JSON-encoded DCQL path.
    pub path: String,
    /// Public wording if available in the picker language.
    pub label: Option<String>,
}

/// Credential shape computed by the unlocked wallet. No claim values or proof inputs.
#[derive(uniffi::Record)]
pub struct PickerShape {
    /// True if the ordinary form can be presented.
    pub ordinary: bool,
    /// Installed proof systems supported by this card.
    pub systems: Vec<String>,
}

/// Static branding shared by a type and issuer in the current locale. Use only a
/// trusted catalogue and generic or issuer icons, never individualized cards.
#[derive(uniffi::Record)]
pub struct PickerGroup {
    /// The stored format.
    pub format: PickerFormat,
    /// The docType or VCT and its known ancestors.
    pub types: Vec<String>,
    /// Static localized label for this credential type.
    pub title: String,
    /// Static issuer label, if available.
    pub issuer: Option<String>,
    /// Shared issuer or wallet icon.
    pub icon: Vec<u8>,
    /// One local reference per selectable instance.
    pub references: Vec<String>,
    /// Available paths with optional public labels. Never include a value.
    pub claim_labels: Vec<PickerField>,
    /// Omitted for legacy registrations.
    pub shape: Option<PickerShape>,
}

/// Generate once per instance. Retire on replacement, removal or account switch.
///
/// # Errors
///
/// The OS random source is unavailable.
#[uniffi::export]
pub fn new_picker_reference() -> Result<String, SdkError> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| SdkError::Internal)?;
    Ok(Reference::new(bytes).token())
}

// nym_auth system rulebooks §2. An age-only circuit has one assertion.
// A pseudonym circuit may include an age assertion in the same proof.
fn capability(id: &str) -> Option<siros_picker::ProofSystem> {
    use siros_zkp_catalogues::{catalogue::Prf, system::NymAuthSystem};
    let system = NymAuthSystem::ALL
        .into_iter()
        .find(|s| s.id().as_str() == id)?;
    let prf = system.prf().map(|p| {
        match p {
            Prf::Aes128 => "aes-128",
            Prf::Sha256 => "sha-256",
            Prf::HashdhBls12381G1 => "hashdh-bls12381g1",
        }
        .to_owned()
    });
    let options = if system.age_only() {
        vec![vec!["age_check".into()]]
    } else {
        vec![
            vec!["pseudonym".into()],
            vec!["age_check".into(), "pseudonym".into()],
        ]
    };
    Some(siros_picker::ProofSystem {
        id: id.into(),
        backends: system.backends().iter().map(ToString::to_string).collect(),
        options,
        prf,
    })
}

/// Encode the registry using the active locale’s zkp.mf2. Only resolved labels
/// enter the snapshot. Empty output means clear the registry.
///
/// # Errors
///
/// Invalid groups, duplicate or malformed references, or a snapshot exceeding its bounds.
#[uniffi::export]
pub fn encode_picker(
    groups: Vec<PickerGroup>,
    proof_wording: String,
    review: String,
) -> Result<Vec<u8>, SdkError> {
    use siros_zkp_catalogues::plugin::CardText;
    let invalid = || SdkError::Cannot("picker.invalid_wording".into());
    let context = siros_i18n::Builder::default()
        .build()
        .module(&proof_wording)
        .map_err(|_| invalid())?;
    let label = |message: CardText| {
        context
            .resolve(&message)
            .map(|t| t.to_string())
            .map_err(|_| invalid())
    };
    let labels = siros_picker::PickerLabels {
        title: label(CardText::Title)?,
        pseudonym: label(CardText::Pseudonym)?,
        age: label(CardText::Age)?,
        review,
    };
    let inputs = groups
        .iter()
        .map(|group| {
            let types: Vec<_> = group.types.iter().map(String::as_str).collect();
            let refs = group
                .references
                .iter()
                .map(|id| Reference::from_token(id))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| SdkError::Cannot("picker.invalid_reference".into()))?;
            Ok((group, types, refs))
        })
        .collect::<Result<Vec<_>, SdkError>>()?;
    let cards: Vec<_> = inputs
        .iter()
        .map(|(group, types, references)| Group {
            format: match group.format {
                PickerFormat::Mdoc => Format::Mdoc,
                PickerFormat::SdJwt => Format::SdJwt,
            },
            types,
            fields: group
                .claim_labels
                .iter()
                .map(|f| (f.path.clone(), f.label.clone()))
                .collect(),
            shape: group.shape.as_ref().map(|s| siros_picker::Shape {
                ordinary: s.ordinary,
                systems: s.systems.iter().filter_map(|id| capability(id)).collect(),
            }),
            title: &group.title,
            issuer: group.issuer.as_deref(),
            icon: &group.icon,
            references,
        })
        .collect();
    siros_picker::encode_localized(&cards, Some(labels))
        .map_err(|error| SdkError::Cannot(error.to_string()))
}

/// A returned Android entry, after resolving its reference against the unlocked account.
#[derive(uniffi::Record)]
pub struct ResolvedEntry {
    /// The live wallet instance, never an ID supplied by the verifier.
    pub credential_id: String,
    /// Untrusted per-entry routing hint, exactly as received from Android.
    pub metadata: String,
}

#[derive(Deserialize)]
struct Requests<'a> {
    #[serde(borrow)]
    requests: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
struct Request<'a> {
    protocol: String,
    #[serde(borrow)]
    data: &'a RawValue,
}

/// Route an Android selection to one original DC API invocation. Preserve the exact data
/// bytes for request binding. Only the wallet may determine feasibility and obtain consent.
///
/// # Errors
///
/// Missing, mixed or reordered hints and unresolvable request indices stop the operation.
#[uniffi::export]
pub fn picker_request(
    envelope: String,
    verified_origin: String,
    set_id: String,
    entries: Vec<ResolvedEntry>,
) -> Result<PresentationRequest, WalletError> {
    let set = set_id
        .parse::<usize>()
        .map_err(|_| WalletError::InvalidSelection)?;
    let mut hints = entries.into_iter().enumerate().map(|(slot, entry)| {
        let hint =
            SelectionHint::from_metadata(&entry.metadata).ok_or(WalletError::InvalidSelection)?;
        if hint.set != set || hint.slot != slot || entry.credential_id.is_empty() {
            return Err(WalletError::InvalidSelection);
        }
        Ok((hint, entry.credential_id))
    });
    let (first, credential_id) = hints.next().ok_or(WalletError::InvalidSelection)??;
    let selection = if first.wallet_only {
        if hints.next().is_some() {
            return Err(WalletError::InvalidSelection);
        }
        PickerSelection::Wallet
    } else {
        let mut slots = vec![PickerSlot {
            query_index: first.query,
            credential_id,
        }];
        for entry in hints {
            let (hint, credential_id) = entry?;
            if hint.wallet_only || hint.request != first.request {
                return Err(WalletError::InvalidSelection);
            }
            slots.push(PickerSlot {
                query_index: hint.query,
                credential_id,
            });
        }
        PickerSelection::Entries { slots }
    };
    let envelope: Requests<'_> =
        serde_json::from_str(&envelope).map_err(|_| WalletError::InvalidRequest)?;
    let raw = envelope
        .requests
        .get(first.request)
        .ok_or(WalletError::InvalidSelection)?;
    let request: Request<'_> =
        serde_json::from_str(raw.get()).map_err(|_| WalletError::InvalidRequest)?;
    Ok(PresentationRequest::DcApi {
        protocol: request.protocol,
        data: request.data.get().to_owned(),
        verified_origin,
        selection,
    })
}
