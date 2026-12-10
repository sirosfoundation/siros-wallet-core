//! Credential Auxiliary Data v0.1 (nym_auth_rulebook PR #12) — the
//! advertisement the engine reads, the usability verdict it takes from
//! one configuration, and the refusals it answers with.
//!
//! **The engine never handles a secret value** (v0.1 §8.4): an issuer
//! delivers a Secret Value in an encrypted response the client decrypts.
//! `auxiliary_data` is the one `credential_metadata` member that carries
//! Secret Values; the engine decides from the advertisement alone whether
//! the response MUST be encrypted (§7.1).
//!
//! The members of `credential_metadata` the engine does not know are
//! ordinary unknown members, ignored.
//!
//! The engine reads two versions of the advertisement. v0.1 defines the
//! `hash_commitment` type. The nym_auth rulebook's current text
//! (`openid-4-verifiable-credential-issuance-auxiliary-data.md`) defines the
//! `commitment` type, with its `sha-256` and `aes-128` algorithms and its
//! `value_digest` location, and the `claim_value` type. In that text an entry
//! of either list may be `required`, a response's entries sit in each object
//! of `credentials` (§7), and the wallet sends a `to_issuer` entry with its
//! value (§6). The host gives each value, and checks each opening it receives
//! (§7.1) before it stores the credential.

use serde_json::Value;

use crate::claims_path::{ClaimsPath, ClaimsPathError};
use crate::oid4vci::types::CredentialFormat;

/// The one `credential_metadata` member that carries Credential Auxiliary
/// Data in a response. It MUST NOT appear in issuer metadata (§7).
pub const AUXILIARY_DATA_MEMBER: &str = "auxiliary_data";

/// v0.1's Auxiliary Data Type. Its response entries carry a Secret Value
/// (an opening).
const AUX_TYPE_HASH_COMMITMENT: &str = "hash_commitment";

/// The current text's commitment type (§4.1). Its response entries carry an
/// `opening`, a Secret Value, and the wallet's entries carry a `commitment`.
const AUX_TYPE_COMMITMENT: &str = "commitment";

/// The current text's claim-value type (§4.2): the wallet's entries carry a
/// `value` for a claim.
const AUX_TYPE_CLAIM_VALUE: &str = "claim_value";

/// The credential types whose `aes-128` commitments the wallet opens: it
/// knows their constant blocks (§4.1.2). nym_auth's `mso_mdoc` form, whose
/// `bsc` and `psc` are `aes-128` commitments (nym_auth rulebook, "Issuance of
/// the seeds"); siros-zkp-catalogues' `seed_opens` checks the opening.
const AES_128_TYPES: &[&str] = &["eu.europa.ec.eudi.nym_auth.1"];

/// The hash functions a `hash_commitment` entry may declare (§4.1).
const SUPPORTED_ALGS: &[&str] = &["sha-256"];

/// The encodings a `hash_commitment` entry's claim at `path` may use
/// (§4.1): absent, `base64url`, `base64`, or `hex`.
const SUPPORTED_ENCODINGS: &[&str] = &["base64url", "base64", "hex"];

/// What the engine takes from one credential configuration's secret
/// delivery advertisement: parsed once, consulted at the selection (the
/// refusal), the proof ask, and the response check.
#[derive(Debug, Clone, Default)]
pub struct SecretDelivery {
    /// The issuer delivers Secret Values to the wallet (any `to_wallet`
    /// `hash_commitment`), so the credential response MUST be encrypted
    /// (§7.1).
    pub require_encryption: bool,
    /// The advertised `to_issuer` entries the wallet sends, verbatim, for
    /// the host to place in its key proofs: each `hash_commitment` entry
    /// it recognises, and each optional entry of another type.
    pub to_issuer: Vec<Value>,
    /// Why the wallet does not recognise each optional `to_issuer`
    /// `hash_commitment` entry it leaves out of `to_issuer`: it MUST NOT
    /// send them (§4.1).
    pub to_issuer_left_out: Vec<Unrecognised>,
    /// At least one `to_issuer` entry is of a type the engine knows, so
    /// the wallet needs the credential type to derive a commitment from.
    pub to_issuer_recognised: bool,
    /// The advertised `to_wallet` entries, verbatim, so the client can
    /// check what it receives and refuse a response that lacks one
    /// (§7.2).
    pub to_wallet: Vec<Value>,
    /// Why the wallet must not request the credential, when it must not
    /// (§§4.1, 5): the reason of the first entry that forbids it.
    pub unusable: Option<UnsupportedReason>,
    /// A `to_issuer` entry is `required`, so a key proof that can carry
    /// auxiliary data is needed.
    pub required_to_issuer: bool,
    /// The current text's `to_issuer` entries the wallet recognises: it sends
    /// each with the value the host gives (§6).
    pub issuer_values: Vec<IssuerValue>,
    /// The current text's `to_wallet` `commitment` entries the wallet
    /// recognises, verbatim: each response object of `credentials` must
    /// carry one at the same location, with its `opening` (§7.1).
    pub wallet_commitments: Vec<Value>,
}

/// A `to_issuer` entry the wallet sends with its value (§6).
#[derive(Debug, Clone, PartialEq)]
pub struct IssuerValue {
    /// The entry as advertised.
    pub entry: Value,
    /// The value it takes.
    pub kind: ValueKind,
    /// The wallet MUST send it (§5).
    pub required: bool,
}

/// The value a sent entry carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    /// A `commitment` entry's `commitment` (§4.1), base64url: 32 bytes for
    /// `sha-256`, whole 16-byte blocks for `aes-128`.
    Commitment(CommitmentAlg),
    /// A `claim_value` entry's `value` (§4.2). It MUST NOT travel in a Key
    /// Attestation.
    ClaimValue,
}

/// A commitment function the wallet recognises (§4.1.1, §4.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitmentAlg {
    /// The commitment is SHA-256 of the opening.
    Sha256,
    /// The commitment encrypts a type's message under the 16-byte opening.
    Aes128,
}

/// Why a credential configuration's secret delivery could not be read.
/// The text never carries the offending content.
#[derive(Debug, thiserror::Error)]
pub enum SecretDeliveryError {
    /// The `auxiliary_data_supported` advertisement is malformed (§5):
    /// not an object, neither `to_wallet` nor `to_issuer`, a non-empty
    /// array rule broken, a duplicate (type, path), a `hash_commitment`
    /// entry without a string `alg` or without a `path`, a value where
    /// metadata belongs, or a `required` in the wrong place or shape.
    #[error("oid4vci: the issuer metadata secret delivery advertisement is malformed: {0}")]
    MalformedAdvertisement(String),
    /// A `hash_commitment` entry's `path` is no claims path pointer into
    /// a Credential of the configuration's format (§4.1, OpenID4VCI 1.0
    /// Appendix C).
    #[error(
        "oid4vci: the issuer metadata secret delivery advertisement is malformed: \
         {list} has a hash_commitment entry whose path is no claims path pointer: {error}"
    )]
    MalformedClaimsPath {
        /// The entries list: `to_wallet` or `to_issuer`.
        list: &'static str,
        /// Why the path is no claims path pointer.
        error: ClaimsPathError,
    },
    /// `auxiliary_data` MUST NOT appear in issuer metadata (§7).
    #[error("oid4vci: the issuer metadata secret delivery advertisement is malformed: {0}")]
    AuxiliaryDataInIssuerMetadata(String),
}

impl SecretDeliveryError {
    /// The stable reason, without content.
    #[must_use]
    pub fn reason(&self) -> String {
        self.to_string()
    }
}

/// Reads one credential configuration's secret delivery advertisement
/// (`secretDeliveryOf`): the `auxiliary_data_supported` member, and the
/// §7 rule that `auxiliary_data` MUST NOT appear in the issuer's
/// `credential_metadata`. An absent advertisement is the zero value; a
/// malformed one fails closed.
pub fn secret_delivery_of(configuration: &Value) -> Result<SecretDelivery, SecretDeliveryError> {
    let mut delivery = SecretDelivery::default();

    // §7: auxiliary_data MUST NOT appear in the issuer's
    // credential_metadata (it carries Secret Values; the issuer metadata
    // is an advertisement, not a delivery).
    let credential_metadata = configuration.get("credential_metadata");
    if let Some(metadata) = credential_metadata.filter(|v| v.is_object()) {
        if metadata.get(AUXILIARY_DATA_MEMBER).is_some() {
            return Err(SecretDeliveryError::AuxiliaryDataInIssuerMetadata(
                "auxiliary_data in credential_metadata".to_owned(),
            ));
        }
    }

    let advertisement = match configuration.get("auxiliary_data_supported") {
        Some(value) if !value.is_null() => value,
        _ => return Ok(delivery),
    };

    // §5: an object with at least one of to_wallet and to_issuer.
    let Some(advertisement) = advertisement.as_object() else {
        return Err(SecretDeliveryError::MalformedAdvertisement(
            "auxiliary_data_supported is not an object".to_owned(),
        ));
    };
    let to_wallet = advertisement.get("to_wallet");
    let to_issuer = advertisement.get("to_issuer");
    if to_wallet.is_none() && to_issuer.is_none() {
        return Err(SecretDeliveryError::MalformedAdvertisement(
            "auxiliary_data_supported has neither to_wallet nor to_issuer".to_owned(),
        ));
    }
    // The format decides how an entry's claims path pointer reads
    // (OpenID4VCI 1.0 Appendix C), and the type which aes-128 commitments
    // the wallet opens (§4.1.2).
    let shape = Shape {
        format: configuration
            .get("format")
            .and_then(Value::as_str)
            .and_then(CredentialFormat::from_identifier),
        credential_type: configuration
            .get("doctype")
            .or_else(|| configuration.get("vct"))
            .and_then(Value::as_str),
    };

    if let Some(to_wallet) = to_wallet {
        let entries = parse_aux_entries(to_wallet, "to_wallet", &shape)?;
        for entry in &entries {
            let refusal = match &entry.kind {
                // §7.1: a to_wallet commitment entry carries a Secret Value
                // (its opening), so the response must be encrypted.
                EntryKind::HashCommitment { recognition, .. } => {
                    delivery.require_encryption = true;
                    // v0.1 §4.1: every to_wallet entry of a type the wallet
                    // knows must be one it can check.
                    recognition.reason().map(UnsupportedReason::ToWallet)
                }
                EntryKind::Commitment { alg, .. } => {
                    delivery.require_encryption = true;
                    match alg {
                        Ok(_) => {
                            delivery.wallet_commitments.push(entry.value.clone());
                            None
                        }
                        // §4.1: an entry whose alg the wallet does not recognise
                        // is one of an unrecognised type; §5: a required one
                        // forbids the request.
                        Err(why) => entry.required.then_some(UnsupportedReason::ToWallet(*why)),
                    }
                }
                // §5: the wallet MUST recognise a required entry's type.
                EntryKind::OtherType => entry
                    .required
                    .then_some(UnsupportedReason::RequiredToWalletOfOtherType),
                // §4.2: only the wallet sends claim values; the parse refused one here.
                EntryKind::ClaimValue => None,
            };
            delivery.unusable = delivery.unusable.or(refusal);
        }
        delivery.to_wallet = entries.iter().map(|entry| entry.value.clone()).collect();
    }

    if let Some(to_issuer) = to_issuer {
        for entry in parse_aux_entries(to_issuer, "to_issuer", &shape)? {
            let refusal = match (&entry.kind, entry.required) {
                // The wallet sends it, and needs the credential type to
                // derive its commitment.
                (EntryKind::HashCommitment { recognition, .. }, required) => {
                    match (recognition.reason(), required) {
                        (None, required) => {
                            delivery.to_issuer_recognised = true;
                            delivery.required_to_issuer = delivery.required_to_issuer || required;
                            delivery.to_issuer.push(entry.value.clone());
                            None
                        }
                        // §4.1: MUST NOT be sent; required, the credential MUST NOT
                        // be requested either.
                        (Some(why), true) => Some(UnsupportedReason::RequiredToIssuer(why)),
                        (Some(why), false) => {
                            delivery.to_issuer_left_out.push(why);
                            None
                        }
                    }
                }
                // §6: the wallet sends the entry with the commitment the host
                // computes, or with the claim's value.
                (EntryKind::Commitment { alg: Ok(alg), .. }, required) => {
                    delivery.to_issuer_recognised = true;
                    delivery.required_to_issuer = delivery.required_to_issuer || required;
                    delivery.issuer_values.push(IssuerValue {
                        entry: entry.value.clone(),
                        kind: ValueKind::Commitment(*alg),
                        required,
                    });
                    None
                }
                (EntryKind::Commitment { alg: Err(why), .. }, true) => {
                    Some(UnsupportedReason::RequiredToIssuer(*why))
                }
                (EntryKind::Commitment { alg: Err(why), .. }, false) => {
                    delivery.to_issuer_left_out.push(*why);
                    None
                }
                (EntryKind::ClaimValue, required) => {
                    delivery.to_issuer_recognised = true;
                    delivery.required_to_issuer = delivery.required_to_issuer || required;
                    delivery.issuer_values.push(IssuerValue {
                        entry: entry.value.clone(),
                        kind: ValueKind::ClaimValue,
                        required,
                    });
                    None
                }
                // §5: the wallet MUST recognise a required entry's type
                // before it requests the credential.
                (EntryKind::OtherType, true) => {
                    Some(UnsupportedReason::RequiredToIssuerOfOtherType)
                }
                // §3: the wallet ignores it; it rides verbatim, for the
                // host.
                (EntryKind::OtherType, false) => {
                    delivery.to_issuer.push(entry.value.clone());
                    None
                }
            };
            delivery.unusable = delivery.unusable.or(refusal);
        }
    }

    Ok(delivery)
}

/// Whether the wallet may request the credential (the `usable` verdict,
/// §§4.1, 5): every `to_wallet` `hash_commitment` entry and every
/// `required` `to_issuer` entry is one it recognises, and a `required`
/// `to_issuer` entry has a key proof type to ride (the configuration
/// must declare a `jwt` or `attestation` proof — the two the engine can
/// inspect for auxiliary data).
pub fn usable(delivery: &SecretDelivery, configuration: &Value) -> Result<(), AuxUnsupported> {
    if let Some(reason) = delivery.unusable {
        return Err(AuxUnsupported { reason });
    }
    if delivery.required_to_issuer && !carries_auxiliary_data(configuration) {
        return Err(AuxUnsupported {
            reason: UnsupportedReason::NoCarrierProof,
        });
    }
    Ok(())
}

/// Why the wallet must not request the credential: the
/// `AUXILIARY_DATA_UNSUPPORTED` refusal (the Go
/// `errAuxiliaryDataUnsupported`), answered at the selection — before
/// any authorization or request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the credential configuration needs auxiliary data this wallet cannot handle: {reason}")]
pub struct AuxUnsupported {
    /// The reason, without content.
    pub reason: UnsupportedReason,
}

/// Why the wallet must not request the credential (§§4.1, 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UnsupportedReason {
    /// A `to_wallet` `hash_commitment` entry the wallet does not
    /// recognise, so it cannot check the entry it receives (§4.1).
    #[error("a to_wallet entry has {0}")]
    ToWallet(Unrecognised),
    /// A required `to_issuer` `hash_commitment` entry the wallet does not
    /// recognise (§§4.1, 5).
    #[error("a required to_issuer entry has {0}")]
    RequiredToIssuer(Unrecognised),
    /// A required `to_issuer` entry of a type the wallet does not
    /// recognise (§5).
    #[error("a required to_issuer entry is of a type this wallet does not recognise")]
    RequiredToIssuerOfOtherType,
    /// A required `to_wallet` entry of a type the wallet does not
    /// recognise (§5).
    #[error("a required to_wallet entry is of a type this wallet does not recognise")]
    RequiredToWalletOfOtherType,
    /// A required `to_issuer` entry, and no `jwt` or `attestation` key
    /// proof to carry it.
    #[error("a required to_issuer entry needs a jwt or attestation key proof")]
    NoCarrierProof,
}

/// Why the wallet does not recognise a `hash_commitment` entry (§4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unrecognised {
    /// The configuration's `format` is absent or outside OpenID4VCI 1.0
    /// Appendix A, so Appendix C gives the entry's `path` no semantics.
    #[error("a path in a credential format this wallet does not recognise")]
    Format,
    /// An `alg` the wallet does not support (§4.1 defines `sha-256`).
    #[error("an alg this wallet does not recognise")]
    Alg,
    /// An `encoding` the wallet does not support (§4.1 defines
    /// `base64url`, `base64` and `hex`).
    #[error("an encoding this wallet does not recognise")]
    Encoding,
}

/// The configuration declares a key proof type in which the wallet can
/// place auxiliary_data and the engine can inspect it (the `jwt` or
/// `attestation` of `proof_types_supported`).
pub fn carries_auxiliary_data(configuration: &Value) -> bool {
    configuration
        .get("proof_types_supported")
        .and_then(Value::as_object)
        .is_some_and(|proofs| proofs.contains_key("jwt") || proofs.contains_key("attestation"))
}

/// Whether a response-level `credential_metadata` object carries the
/// `auxiliary_data` member (§7.1's check: a PLAIN response carrying it
/// travelled a Secret Value unencrypted — the flow refuses, nothing
/// logged).
pub fn has_auxiliary_data_member(credential_metadata: &Value) -> bool {
    credential_metadata
        .as_object()
        .is_some_and(|object| object.contains_key(AUXILIARY_DATA_MEMBER))
}

/// Why the host's values of the `to_issuer` entries are refused. The text
/// never carries a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuxValueError {
    /// A value names an entry the engine did not ask.
    #[error("a to_issuer auxiliary_data value names an entry that was not asked")]
    Unasked,
    /// Two values name one entry.
    #[error("two to_issuer auxiliary_data values name one entry")]
    Twice,
    /// A `required` entry has no value (§5: the wallet MUST send it).
    #[error("a required to_issuer auxiliary_data entry has no value")]
    RequiredMissing,
    /// A `commitment` value is no canonical base64url of the length its `alg`
    /// gives: 32 bytes for `sha-256`, whole 16-byte blocks for `aes-128`
    /// (§4.1).
    #[error("a to_issuer commitment is no base64url commitment of its alg's length")]
    Commitment,
}

/// The `to_issuer` entries the wallet sends (§6): each advertised entry the
/// host gave a value, without its `required`, with its `commitment` or its
/// `value` (§4.1, §4.2), in the advertisement's order. The issuer accepts an
/// entry that matches an advertised one in every other parameter (§6.5).
///
/// # Errors
///
/// [`AuxValueError`] for a value of no asked entry, two values of one, a
/// required entry without one, or a malformed commitment.
pub fn sent_entries(
    asked: &[IssuerValue],
    values: &[engine_ports::AuxiliaryDataValue],
) -> Result<Vec<Value>, AuxValueError> {
    for (at, value) in values.iter().enumerate() {
        if !asked.iter().any(|asked| asked.entry == value.entry) {
            return Err(AuxValueError::Unasked);
        }
        if values
            .iter()
            .take(at)
            .any(|earlier| earlier.entry == value.entry)
        {
            return Err(AuxValueError::Twice);
        }
    }
    let mut sent = Vec::with_capacity(values.len());
    for asked in asked {
        let Some(value) = values.iter().find(|value| value.entry == asked.entry) else {
            if asked.required {
                return Err(AuxValueError::RequiredMissing);
            }
            continue;
        };
        let (member, value) = match asked.kind {
            ValueKind::Commitment(alg) => ("commitment", commitment_value(alg, &value.value)?),
            ValueKind::ClaimValue => ("value", value.value.clone()),
        };
        let mut entry = asked.entry.clone();
        if let Some(object) = entry.as_object_mut() {
            object.remove("required");
            object.insert(member.to_owned(), value);
        }
        sent.push(entry);
    }
    Ok(sent)
}

/// A commitment's base64url text: canonical, and of `alg`'s length.
fn commitment_value(alg: CommitmentAlg, value: &Value) -> Result<Value, AuxValueError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let text = value.as_str().ok_or(AuxValueError::Commitment)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| AuxValueError::Commitment)?;
    let length_ok = match alg {
        CommitmentAlg::Sha256 => bytes.len() == 32,
        CommitmentAlg::Aes128 => !bytes.is_empty() && bytes.len() % 16 == 0,
    };
    if !length_ok || URL_SAFE_NO_PAD.encode(&bytes) != text {
        return Err(AuxValueError::Commitment);
    }
    Ok(Value::String(text.to_owned()))
}

// ─── The entry parse (§5) ───────────────────────────────────────────────────

/// What of the configuration an entry's reading depends on.
struct Shape<'c> {
    /// The credential format, when Appendix A of OpenID4VCI 1.0 defines it.
    format: Option<CredentialFormat>,
    /// The configuration's `doctype`, else its `vct`.
    credential_type: Option<&'c str>,
}

/// One advertised entry, parsed.
#[derive(Debug)]
struct AuxEntry<'a> {
    /// The entry as advertised, for the host and the client.
    value: &'a Value,
    /// The entry's `required` (§5).
    required: bool,
    /// What the entry is to the wallet.
    kind: EntryKind,
}

/// What an advertised entry is to the wallet (§§3, 4).
#[derive(Debug)]
enum EntryKind {
    /// v0.1's `hash_commitment` entry.
    HashCommitment {
        /// Its location: with its type, the duplicate key.
        location: Location,
        /// Whether the wallet can check and send it.
        recognition: Recognition,
    },
    /// A `commitment` entry (§4.1).
    Commitment {
        /// Its location.
        location: Location,
        /// Its commitment function, when the wallet recognises the entry.
        alg: Result<CommitmentAlg, Unrecognised>,
    },
    /// A `claim_value` entry (§4.2), which the wallet alone sends.
    ClaimValue,
    /// An entry of a type the wallet does not recognise (§3).
    OtherType,
}

/// An entry's location in the credential (§4.1).
#[derive(Debug, PartialEq)]
enum Location {
    /// The claim a claims path pointer selects (OpenID4VCI 1.0 Appendix C).
    Path(ClaimsPath),
    /// An mdoc's value digest of `digestID` `digest_id` in `namespace`.
    ValueDigest { namespace: String, digest_id: u64 },
}

/// Whether the wallet recognises a `hash_commitment` entry (§4.1).
#[derive(Debug, Clone, Copy)]
enum Recognition {
    /// It recognises the entry's credential format, `alg` and `encoding`:
    /// it can check the entry and send it.
    Recognised,
    /// It does not, for this reason.
    Unrecognised(Unrecognised),
}

impl Recognition {
    /// Why the wallet does not recognise the entry; `None` when it does.
    fn reason(self) -> Option<Unrecognised> {
        match self {
            Self::Recognised => None,
            Self::Unrecognised(why) => Some(why),
        }
    }
}

/// Parses one entries list (§5): a non-empty array of entry objects, no
/// two of the types the wallet knows at one location. `shape` is what of
/// the configuration the entries read.
fn parse_aux_entries<'a>(
    raw: &'a Value,
    list: &'static str,
    shape: &Shape<'_>,
) -> Result<Vec<AuxEntry<'a>>, SecretDeliveryError> {
    let malformed =
        |why: &str| SecretDeliveryError::MalformedAdvertisement(format!("{list} {why}"));
    let Some(entries) = raw.as_array().filter(|entries| !entries.is_empty()) else {
        return Err(malformed("is not a non-empty array"));
    };
    let parsed = entries
        .iter()
        .map(|entry| parse_aux_entry(entry, list, shape))
        .collect::<Result<Vec<_>, _>>()?;

    // The duplicate key: the location, of each type the wallet knows (§3,
    // §5: "No two of its entries name the same location").
    let locations: Vec<&Location> = parsed
        .iter()
        .filter_map(|entry| match &entry.kind {
            EntryKind::HashCommitment { location, .. } | EntryKind::Commitment { location, .. } => {
                Some(location)
            }
            EntryKind::ClaimValue | EntryKind::OtherType => None,
        })
        .collect();
    let duplicate = locations
        .iter()
        .enumerate()
        .any(|(at, location)| locations.iter().take(at).any(|earlier| earlier == location));
    if duplicate {
        return Err(malformed("has two entries of the same type and path"));
    }
    Ok(parsed)
}

/// Parses one entry (§5): an object with a string `type`, and a boolean
/// `required` when it carries one. A `hash_commitment` or `commitment`
/// entry needs a string `alg` and a location, and carries no `opening` or
/// `commitment` at any depth (values, never metadata). A `claim_value`
/// entry needs a path, carries no `value`, and appears in `to_issuer` alone.
fn parse_aux_entry<'a>(
    entry: &'a Value,
    list: &'static str,
    shape: &Shape<'_>,
) -> Result<AuxEntry<'a>, SecretDeliveryError> {
    let malformed =
        |why: &str| SecretDeliveryError::MalformedAdvertisement(format!("{list} {why}"));
    let Some(object) = entry.as_object() else {
        return Err(malformed("has an entry that is not an object"));
    };
    let Some(typ) = object.get("type").and_then(Value::as_str) else {
        return Err(malformed(
            "has an entry that is not an object with a string type",
        ));
    };

    // required: a boolean, in either list (§5).
    let required = match object.get("required") {
        Some(value) => value
            .as_bool()
            .ok_or_else(|| malformed("has a required member that is not a boolean"))?,
        None => false,
    };

    let kind = match typ {
        AUX_TYPE_HASH_COMMITMENT => hash_commitment(object, list, shape)?,
        AUX_TYPE_COMMITMENT => commitment(object, list, shape)?,
        AUX_TYPE_CLAIM_VALUE => {
            if list != "to_issuer" {
                return Err(malformed("has a claim_value entry"));
            }
            if object.contains_key("value") {
                return Err(malformed("has an entry carrying a value"));
            }
            let path = object
                .get("path")
                .ok_or_else(|| malformed("has a claim_value entry without a path"))?;
            ClaimsPath::parse(path, shape.format)
                .map_err(|error| SecretDeliveryError::MalformedClaimsPath { list, error })?;
            EntryKind::ClaimValue
        }
        // §3: a recipient ignores an entry of an unrecognised type — its
        // own parameters are its own. Only required was read.
        _ => EntryKind::OtherType,
    };
    Ok(AuxEntry {
        value: entry,
        required,
        kind,
    })
}

/// v0.1's `hash_commitment` entry: a string `alg`, a `path`, and an optional
/// `encoding`; its credential format, `alg` and `encoding` decide whether
/// the wallet recognises it.
fn hash_commitment(
    object: &serde_json::Map<String, Value>,
    list: &'static str,
    shape: &Shape<'_>,
) -> Result<EntryKind, SecretDeliveryError> {
    let malformed =
        |why: &str| SecretDeliveryError::MalformedAdvertisement(format!("{list} {why}"));
    let alg = valueless_alg(object, list)?;
    // ... and a claims path pointer (§4.1), parsed here, where it enters,
    // by the semantics of the credential's format, or by Appendix C's
    // grammar alone for a format Appendix A does not define (OpenID4VCI
    // 1.0 Appendices A and C).
    let Some(path) = object.get("path") else {
        return Err(malformed("has a hash_commitment entry without a path"));
    };
    let path = ClaimsPath::parse(path, shape.format)
        .map_err(|error| SecretDeliveryError::MalformedClaimsPath { list, error })?;

    // The encoding: absent, or one the spec defines.
    let encoding_ok = match object.get("encoding") {
        None => true,
        Some(value) => value
            .as_str()
            .is_some_and(|encoding| SUPPORTED_ENCODINGS.contains(&encoding)),
    };
    let recognition = if shape.format.is_none() {
        Recognition::Unrecognised(Unrecognised::Format)
    } else if !SUPPORTED_ALGS.contains(&alg) {
        Recognition::Unrecognised(Unrecognised::Alg)
    } else if !encoding_ok {
        Recognition::Unrecognised(Unrecognised::Encoding)
    } else {
        Recognition::Recognised
    };
    Ok(EntryKind::HashCommitment {
        location: Location::Path(path),
        recognition,
    })
}

/// The current text's `commitment` entry (§4.1): a string `alg`, and
/// exactly one of `path` and `value_digest`. The wallet recognises it when
/// it reads the location in the credential's format, and the `alg`:
/// `sha-256`, or `aes-128` for a type whose constant blocks it knows.
fn commitment(
    object: &serde_json::Map<String, Value>,
    list: &'static str,
    shape: &Shape<'_>,
) -> Result<EntryKind, SecretDeliveryError> {
    let malformed =
        |why: &str| SecretDeliveryError::MalformedAdvertisement(format!("{list} {why}"));
    let alg = valueless_alg(object, list)?;
    let location = match (object.get("path"), object.get("value_digest")) {
        (Some(path), None) => Location::Path(
            ClaimsPath::parse(path, shape.format)
                .map_err(|error| SecretDeliveryError::MalformedClaimsPath { list, error })?,
        ),
        (None, Some(digest)) => {
            let digest = digest
                .as_object()
                .filter(|digest| digest.len() == 2)
                .ok_or_else(|| {
                    malformed("has a value_digest that is not {namespace, digest_id}")
                })?;
            match (
                digest.get("namespace").and_then(Value::as_str),
                digest.get("digest_id").and_then(Value::as_u64),
            ) {
                (Some(namespace), Some(digest_id)) => Location::ValueDigest {
                    namespace: namespace.to_owned(),
                    digest_id,
                },
                _ => {
                    return Err(malformed(
                        "has a value_digest that is not {namespace, digest_id}",
                    ))
                }
            }
        }
        _ => {
            return Err(malformed(
                "has a commitment entry without exactly one of path and value_digest",
            ))
        }
    };
    let readable = match (&location, shape.format) {
        (_, None) => false,
        (Location::ValueDigest { .. }, Some(format)) => format == CredentialFormat::MsoMdoc,
        (Location::Path(_), Some(_)) => true,
    };
    let alg = if !readable {
        Err(Unrecognised::Format)
    } else {
        match alg {
            "sha-256" => Ok(CommitmentAlg::Sha256),
            "aes-128"
                if shape
                    .credential_type
                    .is_some_and(|known| AES_128_TYPES.contains(&known)) =>
            {
                Ok(CommitmentAlg::Aes128)
            }
            _ => Err(Unrecognised::Alg),
        }
    };
    Ok(EntryKind::Commitment { location, alg })
}

/// A commitment entry's string `alg`, the entry carrying no `opening` or
/// `commitment` at any depth (§4.1: values, never metadata — the engine
/// must never even hold one).
fn valueless_alg<'o>(
    object: &'o serde_json::Map<String, Value>,
    list: &'static str,
) -> Result<&'o str, SecretDeliveryError> {
    let malformed =
        |why: &str| SecretDeliveryError::MalformedAdvertisement(format!("{list} {why}"));
    let values = object
        .values()
        .any(|value| contains_member(value, "opening") || contains_member(value, "commitment"));
    if values || object.contains_key("opening") || object.contains_key("commitment") {
        return Err(malformed(
            "has an entry carrying an opening or a commitment",
        ));
    }
    object
        .get("alg")
        .and_then(Value::as_str)
        .filter(|alg| !alg.is_empty())
        .ok_or_else(|| {
            malformed(&format!(
                "has a {} entry without a string alg",
                object
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
            ))
        })
}

/// Whether any member of the JSON object tree carries `name`.
fn contains_member(value: &Value, name: &str) -> bool {
    match value {
        Value::Object(object) => {
            object.contains_key(name) || object.values().any(|v| contains_member(v, name))
        }
        Value::Array(items) => items.iter().any(|item| contains_member(item, name)),
        _ => false,
    }
}
