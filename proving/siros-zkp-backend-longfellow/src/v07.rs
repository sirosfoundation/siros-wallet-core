//! `urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd`, the
//! decoy-digest system of `systems/longfellow-nym_auth-0.7.md`, on `longfellow-libzk-v1`: its
//! artifact and the two circuits it holds.
//!
//! [`Circuits::load`] reads both circuits from the pinned archive. It checks the decompressed
//! archive against its pin, each entry against the system file's table (Section 8), and each
//! circuit's id, which the circuit reader recomputes. [`V07Prover`] and [`V07Verifier`] compose
//! them as `longfellow-libzk-v1` defines, with Section 3's parameters. Their input vectors come
//! from the witness program of [`crate::witness::decoy`] (Section 7).

use core_algebra::proto::GF2_16_BASIS_V1;
use core_proto::circuit::{Circuit, FieldID};
use core_proto::reader::CircuitReader;
use runtime_algebra::fp2::Fp2Field;
use runtime_algebra::gf2_128::Gf2_128Field;
use runtime_algebra::lch14_reed_solomon::Lch14InterpolatorFactory;
use runtime_algebra::p256::{P256Field, P256Subfield};
use runtime_algebra::reed_solomon::FftInterpolatorFactory;
use runtime_algebra::subfield::BinarySubfield;
use runtime_algebra::SupportsFFT as _;
use runtime_ligero::param::LigeroConfig;
use runtime_proto::ZkProof as CircuitProof;
use runtime_random::secure::SecureRandomEngine;
use runtime_random::{RandomEngine as _, Transcript};
use runtime_zk::common::ZkContext;
use runtime_zk::{ZkProver, ZkVerifier};
use siros_zkp_catalogues::artifact::{ArtifactPin, Pinned, Unobtained};
use siros_zkp_catalogues::attestation::Opening;
use siros_zkp_catalogues::prover::{
    ProofFailure, ProofJob, ProofOutput, ProofVerifier, Prover, ProverFailure, Statement,
};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::{NymAuthSystem, V07_ARTIFACT};
use siros_zkp_catalogues::verifier_id::{pseudonym_aes128, PseudonymValue};
use siros_zkp_req::ZkProof;

use crate::lfa2::{Archive, ArchiveError, HeaderError, Lfc2Header};
use crate::witness::decoy::{DecoyCredential, DecoyStatement, DecoyWitness};
use crate::witness::mac::{Challenge, MacKeys, Tags, LINKED};
use crate::witness::CircuitFields;

/// The LFC2 field id of GF(2^128).
pub const GF2_128: u64 = 4;
/// The LFC2 field id of P-256's base field.
pub const P256: u64 = 1;

/// The archive header and entry table of Section 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchivePin {
    /// The creation time.
    pub created_at: &'static str,
    /// The author.
    pub author: &'static str,
    /// The generator.
    pub generator: &'static str,
    /// The SHA-256 of the entries' circuit ids.
    pub combined_id: [u8; 32],
    /// The entries, in archive order: `hash`, then `sig`.
    pub entries: [EntryPin; 2],
}

/// One entry of Section 8's table: where the circuit lies, and what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryPin {
    /// The offset of the LFC2 circuit in the decompressed archive.
    pub offset: usize,
    /// The LFC2 field id.
    pub field: u64,
    /// The circuit id.
    pub circuit_id: [u8; 32],
    /// The LFC2 circuit: its entry name, length and SHA-256.
    pub lfc2: ArtifactPin,
    /// The inputs, the constant 1 included.
    pub inputs: u64,
    /// The public inputs, the constant 1 included.
    pub public_inputs: u64,
    /// The subfield boundary.
    pub subfield_boundary: u64,
    /// The layers.
    pub layers: u64,
}

/// `systems/longfellow-nym_auth-0.7.md`, Section 8.
pub static ARCHIVE: ArchivePin = ArchivePin {
    created_at: "2026-11-02T00:00:00Z",
    author: "SIROS Foundation",
    generator: "nym-auth-zk-v07 circuits v1",
    combined_id: [
        0x77, 0x48, 0x18, 0x99, 0xad, 0x14, 0x3c, 0xff, 0x93, 0xee, 0xca, 0x2e, 0x6f, 0x4c, 0xb7,
        0x78, 0x79, 0xed, 0x8e, 0xc4, 0x44, 0x05, 0x0b, 0xd8, 0x71, 0x9f, 0x4c, 0x91, 0x9f, 0x63,
        0xeb, 0x10,
    ],
    entries: [
        EntryPin {
            offset: 489,
            field: GF2_128,
            circuit_id: [
                0x18, 0xd5, 0x04, 0xfe, 0x83, 0x93, 0xd4, 0xeb, 0x3f, 0xd8, 0xf5, 0x52, 0x86, 0x81,
                0xf9, 0x4a, 0xe5, 0xfe, 0xab, 0xf8, 0x8e, 0x36, 0xea, 0xb9, 0xee, 0x3c, 0x30, 0x24,
                0x7e, 0xe0, 0xb0, 0x73,
            ],
            lfc2: ArtifactPin {
                name: "hash",
                len: 489_438,
                sha256: [
                    0x23, 0x8c, 0x78, 0xa3, 0xbe, 0xe8, 0x7b, 0xd5, 0xec, 0xe3, 0xeb, 0x53, 0xca,
                    0x53, 0x9c, 0x34, 0x44, 0xdf, 0xee, 0x7e, 0x0f, 0x5b, 0xcc, 0xe6, 0x46, 0xa0,
                    0x47, 0xf4, 0x47, 0xee, 0xbb, 0x4c,
                ],
            },
            inputs: 9_183,
            public_inputs: 267,
            subfield_boundary: 9_175,
            layers: 16,
        },
        EntryPin {
            offset: 489_927,
            field: P256,
            circuit_id: [
                0x55, 0xcd, 0x9b, 0x6e, 0x51, 0x5d, 0xf8, 0x3d, 0x21, 0x54, 0x09, 0x81, 0x86, 0x55,
                0xda, 0xcc, 0x78, 0xe4, 0x52, 0x0f, 0x78, 0x95, 0xe7, 0x58, 0x10, 0x80, 0x54, 0xa5,
                0x7f, 0x11, 0xa3, 0x44,
            ],
            lfc2: ArtifactPin {
                name: "sig",
                len: 74_805,
                sha256: [
                    0xdf, 0x01, 0x50, 0x50, 0x4f, 0x77, 0x75, 0x8f, 0x18, 0xac, 0xe2, 0x79, 0x0c,
                    0x9a, 0xba, 0xb2, 0xe4, 0x52, 0xb4, 0x80, 0x61, 0x8c, 0xd0, 0x6f, 0x7d, 0x71,
                    0x05, 0x9c, 0x5a, 0x64, 0x50, 0x0f,
                ],
            },
            inputs: 4_508,
            public_inputs: 899,
            subfield_boundary: 4_508,
            layers: 9,
        },
    ],
};

/// What of an archive differs from Section 8's table.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArchiveMismatch {
    /// The creation time, the author or the generator.
    #[error("the archive header differs")]
    Header,
    /// The combined id.
    #[error("the combined id differs")]
    CombinedId,
    /// The archive holds another number of entries.
    #[error("the archive holds {0} entries")]
    Entries(usize),
    /// The entry at this position has another name.
    #[error("entry {0} has another name")]
    Name(usize),
    /// The entry lies at another offset.
    #[error("entry {0} lies at another offset")]
    Offset(usize),
    /// The archive states another circuit id for the entry.
    #[error("the archive states another circuit id for entry {0}")]
    StatedId(usize),
    /// The entry's LFC2 bytes are not the pinned circuit.
    #[error("entry {0} is not the pinned circuit")]
    Circuit(usize, #[source] Unobtained),
    /// The entry has no LFC2 header.
    #[error("entry {0} has no LFC2 header")]
    Lfc2(usize, #[source] HeaderError),
    /// The entry's LFC2 header states another field, size or depth.
    #[error("the LFC2 header of entry {0} differs")]
    Geometry(usize),
}

impl ArchivePin {
    /// Checks `archive` against the table.
    ///
    /// # Errors
    ///
    /// [`ArchiveMismatch`]: the first field that differs.
    pub fn check(&self, archive: &Archive<'_>) -> Result<(), ArchiveMismatch> {
        if (archive.created_at, archive.author, archive.generator)
            != (self.created_at, self.author, self.generator)
        {
            return Err(ArchiveMismatch::Header);
        }
        if archive.combined_id != self.combined_id {
            return Err(ArchiveMismatch::CombinedId);
        }
        if archive.entries.len() != self.entries.len() {
            return Err(ArchiveMismatch::Entries(archive.entries.len()));
        }
        for (index, (entry, pin)) in archive.entries.iter().zip(&self.entries).enumerate() {
            if entry.name != pin.lfc2.name {
                return Err(ArchiveMismatch::Name(index));
            }
            if entry.offset != pin.offset {
                return Err(ArchiveMismatch::Offset(index));
            }
            if entry.circuit_id != pin.circuit_id {
                return Err(ArchiveMismatch::StatedId(index));
            }
            pin.lfc2
                .check(entry.lfc2)
                .map_err(|e| ArchiveMismatch::Circuit(index, e))?;
            let header =
                Lfc2Header::read(entry.lfc2).map_err(|e| ArchiveMismatch::Lfc2(index, e))?;
            let stated = (
                header.field,
                header.inputs,
                header.public_inputs,
                header.subfield_boundary,
                header.layers,
            );
            let pinned = (
                pin.field,
                pin.inputs,
                pin.public_inputs,
                pin.subfield_boundary,
                pin.layers,
            );
            if stated != pinned {
                return Err(ArchiveMismatch::Geometry(index));
            }
        }
        Ok(())
    }
}

/// Why the circuits were not loaded.
#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    /// The file matches another pin than this system's.
    #[error("not the pinned {} ({} bytes)", .0.name, .0.len)]
    Pin(ArtifactPin),
    /// The pinned file does not decompress within its content's length.
    #[error("the archive does not decompress")]
    Decompress(#[source] std::io::Error),
    /// The decompressed archive is not the pinned content.
    #[error("the decompressed archive is not the pinned content")]
    Content(#[source] Unobtained),
    /// The content is no LFA2 archive.
    #[error("the content is no LFA2 archive")]
    Archive(#[source] ArchiveError),
    /// The archive differs from Section 8's table.
    #[error("the archive differs from the system rulebook's table")]
    Table(#[source] ArchiveMismatch),
    /// The circuit reader refused an entry, or recomputed another id: its message.
    #[error("the circuit reader refused {name}: {reason}")]
    Circuit {
        /// The entry.
        name: &'static str,
        /// The reader's message.
        reason: String,
    },
}

/// The two circuits of the system.
pub struct Circuits {
    /// `hash`, over GF(2^128).
    pub hash: Circuit<Gf2_128Field>,
    /// `sig`, over P-256's base field.
    pub sig: Circuit<P256Field>,
}

impl Circuits {
    /// Reads both circuits from the pinned `nym_auth_mdoc_v07.lfa2.zst`.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the first check the file fails.
    pub fn load(archive: &Pinned) -> Result<Self, ArtifactError> {
        if *archive.pin() != V07_ARTIFACT.compressed {
            return Err(ArtifactError::Pin(V07_ARTIFACT.compressed));
        }
        let content = zstd::bulk::decompress(archive.bytes(), V07_ARTIFACT.content.len)
            .map_err(ArtifactError::Decompress)?;
        V07_ARTIFACT
            .content
            .check(&content)
            .map_err(ArtifactError::Content)?;
        let read = Archive::read(&content).map_err(ArtifactError::Archive)?;
        ARCHIVE.check(&read).map_err(ArtifactError::Table)?;
        let [hash_pin, sig_pin] = &ARCHIVE.entries;
        let [hash_entry, sig_entry] = read.entries.as_slice() else {
            return Err(ArtifactError::Table(ArchiveMismatch::Entries(
                read.entries.len(),
            )));
        };
        let gf2 = Gf2_128Field::new();
        let hash = circuit(
            &CircuitReader::new(&gf2, FieldID::Gf2_128),
            hash_entry.lfc2,
            hash_pin,
        )?;
        let p256 = P256Field::new();
        let sig = circuit(
            &CircuitReader::new(&p256, FieldID::P256),
            sig_entry.lfc2,
            sig_pin,
        )?;
        Ok(Self { hash, sig })
    }
}

/// The circuit of `lfc2`, its id recomputed by the reader and equal to the pin's.
fn circuit<F: core_algebra::SerializableField>(
    reader: &CircuitReader<'_, F>,
    lfc2: &[u8],
    pin: &EntryPin,
) -> Result<Circuit<F>, ArtifactError> {
    let refused = |reason: String| ArtifactError::Circuit {
        name: pin.lfc2.name,
        reason,
    };
    let (circuit, rest) = reader.from_bytes(lfc2, true).map_err(refused)?;
    if !rest.is_empty() {
        return Err(refused(format!("{} bytes follow the circuit", rest.len())));
    }
    if circuit.id != pin.circuit_id {
        return Err(refused("the recomputed id differs".to_owned()));
    }
    Ok(circuit)
}

/// The Ligero parameters of the hash circuit (Section 3).
const HASH_LIGERO: LigeroConfig = LigeroConfig {
    rateinv: 7,
    nreq: 132,
    block_enc: 2_555,
};

/// The Ligero parameters of the signature circuit (Section 3).
const SIG_LIGERO: LigeroConfig = LigeroConfig {
    rateinv: 7,
    nreq: 132,
    block_enc: 4_031,
};

/// The transcript seed's 31 ASCII bytes, which e2 follows (Section 3).
const TRANSCRIPT: &[u8; 31] = b"nym_auth/v1/mdoc-v07/longfellow";

/// `longfellow-libzk-v1`, "Transcript": the Verifier rejects a `zk_proof` over 1 MiB before
/// reading it.
const MAX_ZK_PROOF: usize = 1 << 20;

/// Whether the statement is one of this system on this backend.
fn serves(statement: &Statement<NymAuthSystem>) -> bool {
    statement.system == NymAuthSystem::LongfellowV07
        && NymAuthSystem::LongfellowV07.runs_on(&statement.proof_backend)
}

/// The fields of both circuits and the hash circuit's commitment subfield (`longfellow-libzk-v1`,
/// "Field contexts").
struct Fields {
    circuit: CircuitFields,
    hash_subfield: BinarySubfield,
}

impl Fields {
    fn new() -> Self {
        Self {
            circuit: CircuitFields::new(),
            hash_subfield: BinarySubfield::new(&GF2_16_BASIS_V1),
        }
    }

    fn gf2(&self) -> &Gf2_128Field {
        self.circuit.gf2()
    }

    fn p256(&self) -> &P256Field {
        self.circuit.p256()
    }
}

/// The transcript, seeded with Section 3's 31 bytes and e2.
fn transcript(e2: &[u8; 32]) -> Transcript {
    let mut seed = TRANSCRIPT.to_vec();
    seed.extend_from_slice(e2);
    Transcript::new(&seed)
}

/// The challenge c: the transcript's next 16 bytes, a GF(2^128) element little-endian.
fn challenge(transcript: &mut Transcript) -> Option<Challenge> {
    <[u8; 16]>::try_from(transcript.bytes(16))
        .ok()
        .map(Challenge::from_le_bytes)
}

/// The prover of the system.
pub struct V07Prover {
    hash: ZkProver<2, Gf2_128Field>,
    sig: ZkProver<4, P256Field>,
}

impl V07Prover {
    /// Loads the prover from the pinned `nym_auth_mdoc_v07.lfa2.zst`.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the first check the file fails ([`Circuits::load`]).
    pub fn load(archive: &Pinned) -> Result<Self, ArtifactError> {
        let circuits = Circuits::load(archive)?;
        Ok(Self {
            hash: ZkProver::new(circuits.hash, HASH_LIGERO),
            sig: ZkProver::new(circuits.sig, SIG_LIGERO),
        })
    }
}

/// The private inputs of one circuit: their count is the circuit's inputs less its public
/// inputs, which the runtime asserts.
fn private_count<F: core_algebra::SerializableField>(circuit: &Circuit<F>) -> usize {
    circuit.raw.ninput.saturating_sub(circuit.raw.npublic_input)
}

impl Prover<NymAuthRulebook> for V07Prover {
    /// Section 7: the tests of step 1, the input vectors of step 2 from
    /// [`crate::witness::decoy`], and the proof of step 3: both commitments on one transcript,
    /// the challenge, the tags, then both proofs. `zk_proof` is t_1 ‖ … ‖ t_4 ‖ π_1 ‖ π_2.
    ///
    /// A credential outside the form of Section 2 gives [`ProverFailure::CredentialForm`]. Every
    /// other failure gives [`ProverFailure::Failed`].
    fn prove(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let statement = job.statement();
        if !serves(statement) {
            return Err(ProverFailure::Unavailable);
        }
        let Opening::Bsc(birth_date) = job.opening() else {
            return Err(ProverFailure::CredentialForm);
        };
        let publics = DecoyStatement::new(statement).map_err(|_| ProverFailure::Failed)?;
        let credential = DecoyCredential::read(job.issuer_signed())
            .map_err(|_| ProverFailure::CredentialForm)?;
        let device_signature = <[u8; 64]>::try_from(job.device_signature().as_bytes())
            .map_err(|_| ProverFailure::Failed)?;
        let fields = Fields::new();
        let witness = DecoyWitness::check(
            &fields.circuit,
            &publics,
            &credential,
            job.secret_seed(),
            birth_date.as_bytes(),
            &device_signature,
        )
        .map_err(|_| ProverFailure::Failed)?;
        // `ProofOutput`: the pseudonym equals the catalogue's value.
        let pseudonym = *witness.pseudonym();
        if pseudonym_aes128(job.secret_seed(), publics.aes_block()).as_bytes() != &pseudonym {
            return Err(ProverFailure::Failed);
        }

        let mut rng = SecureRandomEngine::new();
        let mut keys = [[0; 16]; LINKED];
        for key in &mut keys {
            *key = <[u8; 16]>::try_from(rng.bytes(16)).map_err(|_| ProverFailure::Failed)?;
        }
        let keys = MacKeys::from_le_bytes(keys);
        let hash_private = witness.hash_private(fields.gf2(), &keys);
        let sig_private = witness.sig_private(fields.p256(), &keys);
        if hash_private.len() != private_count(&self.hash.circuit)
            || sig_private.len() != private_count(&self.sig.circuit)
        {
            return Err(ProverFailure::Failed);
        }

        let hash_interpolator = Lch14InterpolatorFactory::new(fields.gf2(), &fields.hash_subfield);
        let hash_context = ZkContext {
            f: fields.gf2(),
            make_interpolator: &hash_interpolator,
        };
        let p256_2 = Fp2Field::new(fields.p256());
        let sig_interpolator = FftInterpolatorFactory::new(
            fields.p256(),
            &p256_2,
            p256_2.omega(),
            p256_2.omega_order(),
        );
        let sig_context = ZkContext {
            f: fields.p256(),
            make_interpolator: &sig_interpolator,
        };
        let sig_subfield = P256Subfield::new(fields.p256());

        let mut transcript = transcript(publics.e2());
        let (hash_commitment, hash_geometry) = self.hash.commit(
            &hash_private,
            &hash_context,
            &mut transcript,
            &mut rng,
            &fields.hash_subfield,
        );
        let (sig_commitment, sig_geometry) = self.sig.commit(
            &sig_private,
            &sig_context,
            &mut transcript,
            &mut rng,
            &sig_subfield,
        );
        let c = challenge(&mut transcript).ok_or(ProverFailure::Failed)?;
        let tags = keys.tags(fields.gf2(), witness.linked(), &c);
        let hash_public = publics.hash_public(fields.gf2(), &pseudonym, &c, &tags);
        let sig_public = publics
            .sig_public(fields.p256(), &c, &tags)
            .map_err(|_| ProverFailure::Failed)?;
        if hash_public.len() != self.hash.circuit.raw.npublic_input
            || sig_public.len() != self.sig.circuit.raw.npublic_input
        {
            return Err(ProverFailure::Failed);
        }
        let hash_proof = self
            .hash
            .prove(
                hash_public,
                hash_private,
                &hash_commitment,
                &mut transcript,
                &hash_context,
            )
            .map_err(|_| ProverFailure::Failed)?;
        let sig_proof = self
            .sig
            .prove(
                sig_public,
                sig_private,
                &sig_commitment,
                &mut transcript,
                &sig_context,
            )
            .map_err(|_| ProverFailure::Failed)?;

        let mut zk_proof = tags.to_le_bytes().to_vec();
        hash_proof
            .write_to_buf(
                &mut zk_proof,
                &hash_geometry,
                fields.gf2(),
                &fields.hash_subfield,
            )
            .map_err(|_| ProverFailure::Failed)?;
        sig_proof
            .write_to_buf(&mut zk_proof, &sig_geometry, fields.p256(), &sig_subfield)
            .map_err(|_| ProverFailure::Failed)?;
        Ok(ProofOutput {
            zk_proof: ZkProof::new(zk_proof),
            pseudonym: PseudonymValue::new(pseudonym),
        })
    }
}

/// The verifier of the system.
pub struct V07Verifier {
    hash: ZkVerifier<2, Gf2_128Field>,
    sig: ZkVerifier<4, P256Field>,
}

impl V07Verifier {
    /// Loads the verifier from the pinned `nym_auth_mdoc_v07.lfa2.zst`.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the first check the file fails ([`Circuits::load`]).
    pub fn load(archive: &Pinned) -> Result<Self, ArtifactError> {
        let circuits = Circuits::load(archive)?;
        Ok(Self {
            hash: ZkVerifier::new(circuits.hash, HASH_LIGERO),
            sig: ZkVerifier::new(circuits.sig, SIG_LIGERO),
        })
    }
}

impl ProofVerifier<NymAuthSystem> for V07Verifier {
    /// `longfellow-libzk-v1`, "Transcript": the Verifier reads the four tags and both proofs,
    /// rejects leftover bytes, replays both commitments, derives c, and verifies both proofs
    /// on the public inputs of Section 4.
    fn verify(
        &self,
        statement: &Statement<NymAuthSystem>,
        pseudonym: &PseudonymValue,
        zk_proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        if !serves(statement) {
            return Err(ProofFailure::Internal);
        }
        let bytes = zk_proof.as_bytes();
        if bytes.len() > MAX_ZK_PROOF {
            return Err(ProofFailure::Encoding);
        }
        let publics = DecoyStatement::new(statement).map_err(|_| ProofFailure::Internal)?;
        let (tag_bytes, mut rest) = bytes
            .split_first_chunk::<{ 16 * LINKED }>()
            .ok_or(ProofFailure::Encoding)?;
        let tags = Tags::from_le_bytes(tag_bytes);

        let fields = Fields::new();
        let hash_interpolator = Lch14InterpolatorFactory::new(fields.gf2(), &fields.hash_subfield);
        let hash_context = ZkContext {
            f: fields.gf2(),
            make_interpolator: &hash_interpolator,
        };
        let p256_2 = Fp2Field::new(fields.p256());
        let sig_interpolator = FftInterpolatorFactory::new(
            fields.p256(),
            &p256_2,
            p256_2.omega(),
            p256_2.omega_order(),
        );
        let sig_context = ZkContext {
            f: fields.p256(),
            make_interpolator: &sig_interpolator,
        };
        let sig_subfield = P256Subfield::new(fields.p256());

        let hash_proof = CircuitProof::read(
            &mut rest,
            &self.hash.geometry(&hash_context),
            fields.gf2(),
            &fields.hash_subfield,
        )
        .map_err(|_| ProofFailure::Encoding)?;
        let sig_proof = CircuitProof::read(
            &mut rest,
            &self.sig.geometry(&sig_context),
            fields.p256(),
            &sig_subfield,
        )
        .map_err(|_| ProofFailure::Encoding)?;
        if !rest.is_empty() {
            return Err(ProofFailure::Encoding);
        }

        let mut transcript = transcript(publics.e2());
        self.hash
            .recv_commitment(&hash_proof, &mut transcript, &hash_context);
        self.sig
            .recv_commitment(&sig_proof, &mut transcript, &sig_context);
        let c = challenge(&mut transcript).ok_or(ProofFailure::Internal)?;
        let hash_public = publics.hash_public(fields.gf2(), pseudonym.as_bytes(), &c, &tags);
        let sig_public = publics
            .sig_public(fields.p256(), &c, &tags)
            .map_err(|_| ProofFailure::Internal)?;
        self.hash
            .verify(hash_public, &hash_proof, &mut transcript, &hash_context)
            .map_err(|_| ProofFailure::Invalid)?;
        self.sig
            .verify(sig_public, &sig_proof, &mut transcript, &sig_context)
            .map_err(|_| ProofFailure::Invalid)
    }
}
