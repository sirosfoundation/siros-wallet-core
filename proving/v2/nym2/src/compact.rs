//! Compact-only witness packing, using the fixed 375-byte issuer message.
//! The first two blocks are constant and are absorbed into the circuit IV.
use super::{bytes, nym, sha256msg, unpack, AgeStatement, Statement};

pub const COMPACT_PIN: &[u8; 32] = include_bytes!("../artifacts/compact/pin.bin");

pub const COMPACT_AGE_PIN: &[u8; 32] = include_bytes!("../artifacts/compact-age/pin.bin");

/// Fixed-layout private inputs. The SSC is opened directly in the issuer
/// message. Its second signed commitment is hashed as opaque bytes.
pub struct CompactSecrets<'a> {
    pub signed: &'a [u8],
    pub seed: [u8; 16],
    pub birth: [u8; 10],
    pub device_y: [u8; 32],
    pub issuer_sig: [u8; 64],
    pub device_sig: [u8; 64],
    /// 360 bytes for age-only or 680 bytes when a pseudonym is requested.
    pub inverses: &'a [u8],
}

impl CompactSecrets<'_> {
    fn encode(&self, advice_len: usize) -> Result<(nym::Private, Vec<bool>), String> {
        let s = self.signed;
        if s.len() != 375 || self.inverses.len() != advice_len {
            return Err("unsupported compact input length".into());
        }
        let mut device = [0u8; 64];
        device[..32].copy_from_slice(&s[233..265]);
        device[32..].copy_from_slice(&self.device_y);
        let (msg, trace) = sha256msg::given_and_derived(s, 6)?;
        let digest: [u8; 32] =
            std::array::from_fn(|i| msg.expected_hash[i / 4].to_be_bytes()[i % 4]);
        let mut w = Vec::with_capacity(40000);
        for n in [&digest[..], &device[..32], &device[32..]] {
            for b in n.iter().rev() {
                bytes(&mut w, std::slice::from_ref(b));
            }
        }
        for field in [
            &s[133..165],
            &s[168..200],
            &s[290..310],
            &s[322..342],
            &s[355..375],
            &self.seed,
            &self.birth,
            self.inverses,
        ] {
            bytes(&mut w, field);
        }
        for block in trace.sha_derived.iter().skip(2) {
            block.for_each(|v| bytes(&mut w, &v.to_le_bytes()));
        }
        Ok((
            nym::Private {
                device,
                issuer_sig: self.issuer_sig,
                device_sig: self.device_sig,
                digest,
            },
            w,
        ))
    }
}

pub fn prove_compact(
    archive: &[u8],
    public: &Statement,
    private: &CompactSecrets<'_>,
) -> Result<Vec<u8>, String> {
    let raw = unpack(archive, COMPACT_PIN)?;
    let public = public.public()?;
    let (private, witness) = private.encode(680)?;
    nym::prove(&raw, &public, &private, witness)
}

pub fn verify_compact(archive: &[u8], public: &Statement, proof: &[u8]) -> Result<(), String> {
    nym::verify(&unpack(archive, COMPACT_PIN)?, &public.public()?, proof)
}

/// Prove only the inclusive birth-date bounds on the fixed-layout SSC.
pub fn prove_compact_age(
    archive: &[u8],
    public: &AgeStatement,
    private: &CompactSecrets<'_>,
) -> Result<Vec<u8>, String> {
    let raw = unpack(archive, COMPACT_AGE_PIN)?;
    let public = public.public()?;
    let (private, witness) = private.encode(360)?;
    nym::prove(&raw, &public, &private, witness)
}

/// Verify a fixed-layout age-only proof with no pseudonym.
pub fn verify_compact_age(
    archive: &[u8],
    public: &AgeStatement,
    proof: &[u8],
) -> Result<(), String> {
    nym::verify(&unpack(archive, COMPACT_AGE_PIN)?, &public.public()?, proof)
}
