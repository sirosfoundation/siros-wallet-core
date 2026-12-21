//! Experimental nym_auth 0.7. Age-only proves a bsc opening. The two-item
//! pseudonym profile additionally authenticates psc. No general disclosure API.
//! The wallet resolves the issuer, session, clock and policy. Private positions,
//! lengths, openings and signatures never appear in the public statement.
use longfellow_zk::{circuits::sha256msg, mdoc::v2::nym};
use sha2::{Digest, Sha256};

/// Pinned compressed circuit archive. A new compilation must be explicitly adopted.
pub const PIN: &[u8; 32] = include_bytes!("../artifacts/pin.bin");
/// Compressed archive digest for the age-only item profile.
pub const AGE_PIN: &[u8; 32] = include_bytes!("../artifacts/age/pin.bin");
/// The signed Sig_structure and two IssuerSignedItemBytes, with SHA padding.
pub const CAPS: [usize; 3] = [16, 3, 3];

#[derive(Clone)]
pub struct Statement {
    /// Trusted P-256 issuer key in big-endian x || y form.
    pub issuer: [u8; 64],
    /// Session-bound device signature digest.
    pub e2: [u8; 32],
    /// ASCII digits YYYYMMDDhhmmss, then inclusive YYYYMMDD bounds.
    pub time: [u8; 14],
    pub earliest: [u8; 8],
    pub cutoff: [u8; 8],
    /// Domain-separated pseudonym input computed by the catalogue.
    pub h: [u8; 32],
    pub pseudonym: [u8; 32],
}

/// Every public input for age-only verification. The bounds are inclusive.
/// The caller derives them from the verifier's original request and proof time.
#[derive(Clone)]
pub struct AgeStatement {
    pub issuer: [u8; 64],
    pub e2: [u8; 32],
    pub time: [u8; 14],
    pub earliest: [u8; 8],
    pub cutoff: [u8; 8],
}

/// The single-item witness. No second digest or PSC item is needed.
#[derive(Clone)]
pub struct AgeSecrets<'a> {
    pub signed: &'a [u8],
    pub bsc: &'a [u8],
    /// Private offsets p_db, p_x, p_f, p_u, p_ib, p_vb.
    pub positions: [usize; 6],
    pub seed: [u8; 16],
    pub birth: [u8; 10],
    pub device_y: [u8; 32],
    pub issuer_sig: [u8; 64],
    pub device_sig: [u8; 64],
    /// Key schedule and two blocks of the SSC opening, exactly 360 bytes.
    pub inverses: &'a [u8],
}

#[derive(Clone)]
pub struct Secrets<'a> {
    pub signed: &'a [u8],
    /// Complete encoded items, including CBOR framing and salt.
    pub bsc: &'a [u8],
    pub psc: &'a [u8],
    /// Private offsets p_db, p_dp, p_x, p_f, p_u, p_ib, p_vb, p_ip.
    pub positions: [usize; 8],
    pub seed: [u8; 16],
    pub birth: [u8; 10],
    pub device_y: [u8; 32],
    pub issuer_sig: [u8; 64],
    pub device_sig: [u8; 64],
    /// The AES S-box inverse bytes from the wallet's four-block AES computation.
    pub inverses: &'a [u8],
}

fn bytes(out: &mut Vec<bool>, data: &[u8]) {
    out.extend(
        data.iter()
            .flat_map(|b| (0..8).map(move |j| b >> j & 1 != 0)),
    );
}

impl Statement {
    fn public(&self) -> Result<nym::Public, String> {
        let mut public = AgeStatement {
            issuer: self.issuer,
            e2: self.e2,
            time: self.time,
            earliest: self.earliest,
            cutoff: self.cutoff,
        }
        .public()?;
        bytes(&mut public.hash, &self.h);
        bytes(&mut public.hash, &self.pseudonym);
        Ok(public)
    }
}

impl AgeStatement {
    fn public(&self) -> Result<nym::Public, String> {
        if !self
            .time
            .iter()
            .chain(&self.earliest)
            .chain(&self.cutoff)
            .all(u8::is_ascii_digit)
            || self.earliest > self.cutoff
        {
            return Err("invalid public date bounds".into());
        }
        let mut hash = Vec::with_capacity(30 * 8);
        for b in [&self.time[..], &self.earliest, &self.cutoff] {
            bytes(&mut hash, b);
        }
        Ok(nym::Public {
            issuer: self.issuer,
            e2: self.e2,
            hash,
        })
    }
}

fn read<const N: usize>(src: &[u8], off: usize) -> Result<[u8; N], String> {
    src.get(off..)
        .and_then(|b| b.get(..N))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| "item position out of bounds".into())
}

impl Secrets<'_> {
    fn encode(&self) -> Result<(nym::Private, Vec<bool>), String> {
        let [db, dp, x, from, until, id_b, value, id_p] = self.positions;
        AgeSecrets {
            signed: self.signed,
            bsc: self.bsc,
            positions: [db, x, from, until, id_b, value],
            seed: self.seed,
            birth: self.birth,
            device_y: self.device_y,
            issuer_sig: self.issuer_sig,
            device_sig: self.device_sig,
            inverses: self.inverses,
        }
        .encode(Some(Psc {
            bytes: self.psc,
            digest_at: dp,
            name_at: id_p,
        }))
    }
}

struct Psc<'a> {
    bytes: &'a [u8],
    digest_at: usize,
    name_at: usize,
}

impl AgeSecrets<'_> {
    fn encode(&self, psc: Option<Psc<'_>>) -> Result<(nym::Private, Vec<bool>), String> {
        let [db, x, from, until, id_b, value] = self.positions;
        let mut messages = vec![self.signed, self.bsc];
        let positions = if let Some(p) = psc {
            messages.push(p.bytes);
            vec![db, p.digest_at, x, from, until, id_b, value, p.name_at]
        } else {
            self.positions.to_vec()
        };
        let advice_len = if messages.len() == 2 { 360 } else { 680 };
        if messages.iter().zip(CAPS).any(|(m, n)| m.len() > n * 64 - 9)
            || self.inverses.len() != advice_len
        {
            return Err("unsupported item input length".into());
        }
        let mut device = [0u8; 64];
        device[..32].copy_from_slice(&read::<32>(self.signed, x)?);
        device[32..].copy_from_slice(&self.device_y);
        let bsc = read::<32>(self.bsc, value)?;
        let dates = [
            read::<20>(self.signed, from)?,
            read::<20>(self.signed, until)?,
        ];
        let mut hashes = Vec::new();
        for (msg, n) in messages.iter().zip(CAPS) {
            let (given, trace) = sha256msg::given_and_derived(msg, n)?;
            let digest: [u8; 32] =
                std::array::from_fn(|i| given.expected_hash[i / 4].to_be_bytes()[i % 4]);
            hashes.push((given, trace, digest));
        }
        let digest = hashes[0].2;
        let mut w = Vec::with_capacity(150_000);
        // Longfellow's split ECDSA witness stores these integers LSB first.
        for n in [&digest[..], &device[..32], &device[32..]] {
            for b in n.iter().rev() {
                bytes(&mut w, std::slice::from_ref(b));
            }
        }
        for (msg, _, _) in &hashes {
            bytes(&mut w, &msg.padded_preimage);
        }
        for m in messages {
            bytes(&mut w, &(m.len() as u16).to_le_bytes());
        }
        for p in positions {
            bytes(
                &mut w,
                &u16::try_from(p)
                    .map_err(|_| "invalid offset")?
                    .to_le_bytes(),
            );
        }
        for (_, _, digest) in hashes.iter().skip(1) {
            bytes(&mut w, digest);
        }
        for field in [
            &bsc[..],
            &dates[0],
            &dates[1],
            &self.seed,
            &self.birth,
            self.inverses,
        ] {
            bytes(&mut w, field);
        }
        for (msg, trace, _) in &hashes {
            bytes(&mut w, &[msg.nblocks as u8]);
            trace.for_each(|v| bytes(&mut w, &v.to_le_bytes()));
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

/// Check the compressed digest before decompressing untrusted network bytes.
fn unpack(archive: &[u8], pin: &[u8; 32]) -> Result<Vec<u8>, String> {
    if <[u8; 32]>::from(Sha256::digest(archive)) != *pin {
        return Err("untrusted nym2 circuit".into());
    }
    // The compressed pin authenticates the frame length. Keep the safety limit
    // separate from the allocation, since bulk::decompress reserves its argument.
    let len = zstd::zstd_safe::get_frame_content_size(archive)
        .ok()
        .flatten()
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n <= 16 * 1024 * 1024)
        .ok_or("invalid circuit")?;
    zstd::bulk::decompress(archive, len).map_err(|_| "invalid circuit".into())
}

/// Produce one proof of pseudonym, validity, date bounds, and device binding.
pub fn prove(archive: &[u8], public: &Statement, private: &Secrets<'_>) -> Result<Vec<u8>, String> {
    let raw = unpack(archive, PIN)?;
    let public = public.public()?;
    let (private, witness) = private.encode()?;
    nym::prove(raw, &public, &private, witness)
}

/// Use public values derived independently from the verifier's request and trust policy.
pub fn verify(archive: &[u8], public: &Statement, proof: &[u8]) -> Result<(), String> {
    nym::verify(unpack(archive, PIN)?, &public.public()?, proof)
}

/// Prove the date bounds using only the private SSC opening in the bsc item.
pub fn prove_age(
    archive: &[u8],
    public: &AgeStatement,
    private: &AgeSecrets<'_>,
) -> Result<Vec<u8>, String> {
    let raw = unpack(archive, AGE_PIN)?;
    let public = public.public()?;
    let (private, witness) = private.encode(None)?;
    nym::prove(raw, &public, &private, witness)
}

/// Check the date bounds without a pseudonym input or output.
pub fn verify_age(archive: &[u8], public: &AgeStatement, proof: &[u8]) -> Result<(), String> {
    nym::verify(unpack(archive, AGE_PIN)?, &public.public()?, proof)
}

mod compact;
pub use compact::{
    prove_compact, prove_compact_age, verify_compact, verify_compact_age, CompactSecrets,
    COMPACT_AGE_PIN, COMPACT_PIN,
};
