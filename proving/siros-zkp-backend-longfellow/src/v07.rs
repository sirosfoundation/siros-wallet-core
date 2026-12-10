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
use siros_zkp_catalogues::artifact::{ArtifactPin, EntryPin, Pinned, Unobtained};
use siros_zkp_catalogues::attestation::Opening;
use siros_zkp_catalogues::prover::{
    ProofFailure, ProofJob, ProofOutput, ProofVerifier, Prover, ProverFailure, Statement,
};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::{NymAuthSystem, V07_ARCHIVE, V07_ARTIFACT};
use siros_zkp_catalogues::verifier_id::{pseudonym_aes128, PseudonymValue};
use siros_zkp_req::ZkProof;

use crate::lfa2::{Archive, ArchiveError, ArchiveMismatch};
use crate::witness::decoy::{DecoyCredential, DecoyWitness};
use crate::witness::mac::{Challenge, MacKeys, Tags, LINKED};
use crate::witness::statement::V07Statement;
use crate::witness::CircuitFields;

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
        read.check(&V07_ARCHIVE).map_err(ArtifactError::Table)?;
        let [hash_pin, sig_pin] = &V07_ARCHIVE.entries;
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
        let publics = V07Statement::new(statement).map_err(|_| ProverFailure::Failed)?;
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
        let publics = V07Statement::new(statement).map_err(|_| ProofFailure::Internal)?;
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
