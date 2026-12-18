//! The nym_auth seeds a Credential Response or a Deferred Credential Response delivers, each
//! checked against its credential before the completion hands it to the host.
//! privatedata-spec 5A.2: "The wallet MUST verify the commitment (below) before storing the seed.
//! A mismatch is a failed issuance." Credential Auxiliary Data §4.1: "The Wallet MUST check the
//! opening against the commitment that the entry's location holds in the Credential the entry
//! accompanies."
//!
//! A seed is an opening at one of nym_auth's seed locations, which siros-zkp-catalogues'
//! [`SeedLocation`] names:
//! - the `opening` of a `commitment` entry, or of v0.1's `hash_commitment`, whose `alg` and
//!   location name one. The entry sits in the response's own `auxiliary_data`, in an object of
//!   `credentials` (§7), or in the response's `credential_metadata` (privatedata-spec 5A.1);
//! - each value of the legacy `org.siros.secret_seed` (privatedata-spec 2.5, §5A.1). It applies
//!   to every credential of the response, and each credential with a nym_auth attestation
//!   commits to it (§5A.2).
//!
//! The engine passes every other entry through: the host recognises its type and checks its
//! opening (Credential Auxiliary Data §3: "A Wallet MUST ignore entries of an unrecognized
//! `type`").

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use siros_mdoc::stored::StoredMdoc;
use siros_zkp_catalogues::attestation::{SeedCheckError, SeedLocation};
use siros_zkp_catalogues::catalogue::MDOC_DOCTYPE;
use zeroize::Zeroizing;

use super::auxiliary::AUXILIARY_DATA_MEMBER;
use super::credential::CredentialResponse;
use super::privatedata::{valid_seed_namespace, SECRET_SEED_MEMBER};

/// At most 8 seeds in an `org.siros.secret_seed` member (privatedata-spec 2.5, §5A.1).
const MAX_LEGACY_SEEDS: usize = 8;

/// Why a delivered seed is refused. The text never carries a seed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SeedError {
    /// An entry at a seed location accompanies no credential.
    #[error("oid4vci: a delivered seed accompanies no credential")]
    NoCredential,
    /// The credential a seed belongs to is no mdoc.
    #[error("oid4vci: the credential a delivered seed belongs to is no mdoc: {0}")]
    Credential(String),
    /// `auxiliary_data` is no array (§7), or `org.siros.secret_seed` no object of 1 to 8 seeds
    /// (privatedata-spec 2.5, §5A.1).
    #[error("oid4vci: the response's {0} is malformed")]
    Malformed(&'static str),
    /// An `opening` is no base64url, or a legacy seed no 32 lowercase hexadecimal characters.
    #[error("oid4vci: a delivered seed is no {0}")]
    Encoding(&'static str),
    /// The check cannot judge the seed against its credential.
    #[error("oid4vci: a delivered seed cannot be checked against its credential: {0}")]
    Unjudged(#[source] SeedCheckError),
    /// The seed opens no commitment of its credential.
    #[error("oid4vci: a delivered seed opens no commitment of its credential")]
    Mismatch,
}

/// Checks every seed `response` delivers against the credential it belongs to.
///
/// # Errors
///
/// [`SeedError`] for a seed that opens no commitment of its credential, one the check cannot
/// judge, or a malformed delivery.
pub(super) fn check(response: &CredentialResponse) -> Result<(), SeedError> {
    // The response-level `credential_metadata` applies to every credential of the response
    // (privatedata-spec 5A.1).
    let metadata = response.credential_metadata.as_ref();
    let shared = metadata.and_then(|metadata| metadata.get(AUXILIARY_DATA_MEMBER));
    let legacy = metadata.and_then(|metadata| metadata.get(SECRET_SEED_MEMBER));
    // Each credential with its own entries: the response's (the single-credential shape, or the
    // first object's of `credentials`), and each object's.
    let held = std::iter::once((
        response.credential.as_deref(),
        response.auxiliary_data.as_ref(),
    ))
    .chain(
        response
            .credentials
            .iter()
            .map(|entry| (entry.credential.as_deref(), entry.auxiliary_data.as_ref())),
    );
    for (credential, own) in held {
        let mut credential = Held::new(credential);
        for entries in [own, shared].into_iter().flatten() {
            check_entries(&mut credential, entries)?;
        }
        if let Some(legacy) = legacy {
            check_legacy(&mut credential, legacy)?;
        }
    }
    Ok(())
}

/// Open a V4 credential's protected `auxiliary_data` for one proof. A wallet that
/// supports only nym_auth seed delivery must not drop or guess between entries.
/// The issuer-known seed opens BSC (or SSC), never the holder's PSC.
///
/// # Errors
/// Missing, ambiguous, unsupported or mismatched openings fail before use.
pub fn proof_seed(credential: &str, entries: &Value) -> Result<Zeroizing<[u8; 16]>, SeedError> {
    let bad = SeedError::Malformed(AUXILIARY_DATA_MEMBER);
    let Some([entry]) = entries.as_array().map(Vec::as_slice) else {
        return Err(bad);
    };
    let mut held = Held::new(Some(credential));
    let mdoc = held.mdoc()?;
    let expected = SeedLocation::of_secret_seed(mdoc).ok_or(SeedError::Mismatch)?;
    let alg = commitment_alg(entry).ok_or(bad.clone())?;
    if location(entry, alg, mdoc.doc_type().as_str()) != Some(expected) {
        return Err(SeedError::Mismatch);
    }
    let encoded = entry.get("opening").and_then(Value::as_str).ok_or(bad)?;
    let mut seed = Zeroizing::new([0_u8; 16]);
    if URL_SAFE_NO_PAD.decode_slice(encoded, seed.as_mut()) != Ok(seed.len()) {
        return Err(SeedError::Encoding("16-byte base64url opening"));
    }
    judge(expected.opens(mdoc, seed.as_ref()))?;
    Ok(seed)
}

fn commitment_alg(entry: &Value) -> Option<&str> {
    match entry.get("type")?.as_str()? {
        "commitment" | "hash_commitment" => entry.get("alg")?.as_str(),
        _ => None,
    }
}

/// The entries' seeds: each `opening` at a seed location opens its commitment.
fn check_entries(credential: &mut Held<'_>, entries: &Value) -> Result<(), SeedError> {
    let entries = entries
        .as_array()
        .ok_or(SeedError::Malformed(AUXILIARY_DATA_MEMBER))?;
    for entry in entries {
        // An entry without an opening delivers no seed, and an entry of another type is the
        // host's to recognise (§3).
        let Some(opening) = entry.get("opening").and_then(Value::as_str) else {
            continue;
        };
        let Some(alg) = commitment_alg(entry) else {
            continue;
        };
        // nym_auth's own `docType` holds every seed location. A credential that is no mdoc
        // has no `docType`: an entry that names a seed location there refuses below, when its
        // commitment is read.
        let doc_type = match credential.mdoc() {
            Ok(mdoc) => mdoc.doc_type().as_str().to_owned(),
            Err(_) => MDOC_DOCTYPE.to_owned(),
        };
        let Some(location) = location(entry, alg, &doc_type) else {
            continue;
        };
        let opening = URL_SAFE_NO_PAD
            .decode(opening)
            .map(Zeroizing::new)
            .map_err(|_| SeedError::Encoding("base64url opening"))?;
        judge(location.opens(credential.mdoc()?, &opening))?;
    }
    Ok(())
}

/// The legacy `org.siros.secret_seed`'s seeds: each opens the commitment of a credential with a
/// nym_auth attestation (privatedata-spec 2.5, §5A.2). A credential without one makes no
/// commitment to them: "Seeds of other namespaces are stored as received and are verified only
/// if a commitment for them exists."
fn check_legacy(credential: &mut Held<'_>, legacy: &Value) -> Result<(), SeedError> {
    // §5A.2: "A malformed `org.siros.secret_seed` member (Section 5A.1) is a failed issuance."
    let seeds = legacy
        .as_object()
        .filter(|seeds| (1..=MAX_LEGACY_SEEDS).contains(&seeds.len()))
        .filter(|seeds| seeds.keys().all(|name| valid_seed_namespace(name)))
        .ok_or(SeedError::Malformed(SECRET_SEED_MEMBER))?
        .values()
        .map(|seed| {
            seed.as_str()
                .and_then(lower_hex_16)
                .ok_or(SeedError::Encoding("32 lowercase hexadecimal characters"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let Some(location) = credential.secret_seed_location() else {
        return Ok(());
    };
    for seed in seeds {
        judge(location.opens(credential.mdoc()?, &seed))?;
    }
    Ok(())
}

/// The seed location an entry names in a credential of `doc_type`; `None` for another location.
fn location(entry: &Value, alg: &str, doc_type: &str) -> Option<SeedLocation> {
    match (entry.get("path"), entry.get("value_digest")) {
        (Some(path), None) => match path.as_array().map(Vec::as_slice) {
            Some([Value::String(namespace), Value::String(element)]) => {
                SeedLocation::of_element(doc_type, alg, namespace, element)
            }
            _ => None,
        },
        (None, Some(digest)) => match (
            digest.get("namespace").and_then(Value::as_str),
            digest.get("digest_id").and_then(Value::as_u64),
        ) {
            (Some(namespace), Some(digest_id)) => {
                SeedLocation::of_value_digest(doc_type, alg, namespace, digest_id)
            }
            _ => None,
        },
        _ => None,
    }
}

/// The check's verdict as the issuance's.
fn judge(verdict: Result<bool, SeedCheckError>) -> Result<(), SeedError> {
    match verdict {
        Ok(true) => Ok(()),
        Ok(false) => Err(SeedError::Mismatch),
        Err(why) => Err(SeedError::Unjudged(why)),
    }
}

/// The 16 bytes of 32 lowercase hexadecimal characters (privatedata-spec 2.5, §5A.1).
fn lower_hex_16(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if pairs.len() != 16 || !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[high, low]| Some(digit(*high)? << 4 | digit(*low)?))
        .collect()
}

/// A credential a seed belongs to, its mdoc read once.
struct Held<'c> {
    text: Option<&'c str>,
    mdoc: Option<Result<StoredMdoc, String>>,
}

impl<'c> Held<'c> {
    fn new(text: Option<&'c str>) -> Self {
        Self { text, mdoc: None }
    }

    /// The credential as an mdoc, which a seed location's commitment needs.
    fn mdoc(&mut self) -> Result<&StoredMdoc, SeedError> {
        let text = self.text.ok_or(SeedError::NoCredential)?;
        self.mdoc
            .get_or_insert_with(|| StoredMdoc::parse(text).map_err(|e| e.code().to_owned()))
            .as_ref()
            .map_err(|code| SeedError::Credential(code.clone()))
    }

    /// The location of the commitment the issuer-known `secret_seed` opens; `None` for a
    /// credential that holds no nym_auth attestation, an mdoc or not.
    fn secret_seed_location(&mut self) -> Option<SeedLocation> {
        match self.mdoc() {
            Ok(mdoc) => SeedLocation::of_secret_seed(mdoc),
            Err(_) => None,
        }
    }
}
