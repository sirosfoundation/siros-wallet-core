//! nym_auth 0.7's systems on `longfellow-libzk-v1`: their artifacts, the two circuits each
//! archive holds, and the composition of both circuits on one transcript.
//!
//! - `urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd`, the
//!   decoy-digest system of `systems/longfellow-nym_auth-0.7.md`: [`V07Prover`] and
//!   [`V07Verifier`], over the witness program of [`crate::witness::decoy`].
//! - `urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173`, the
//!   item-layout system of `systems/longfellow-nym_auth-0.7-item.md`: [`V07ItemProver`] and
//!   [`V07ItemVerifier`], over the witness program of [`crate::witness::item`].
//!
//! [`Circuits::load`] reads both circuits from a pinned archive. It checks the decompressed
//! archive against its pin, each entry against the system rulebook's table (Section 8), and each
//! circuit's id, which the circuit reader recomputes. The provers and verifiers compose the
//! circuits as `longfellow-libzk-v1` defines, with Section 3's parameters. Both systems share
//! the signature circuit and the public slots of Section 4.

use core_algebra::proto::GF2_16_BASIS_V1;
use core_proto::circuit::{Circuit, FieldID};
use core_proto::reader::CircuitReader;
use runtime_algebra::fp2::Fp2Field;
use runtime_algebra::gf2_128::Gf2_128Field;
use runtime_algebra::lch14_reed_solomon::Lch14InterpolatorFactory;
use runtime_algebra::p256::{P256Field, P256Subfield};
use runtime_algebra::reed_solomon::FftInterpolatorFactory;
use runtime_algebra::subfield::BinarySubfield;
use runtime_algebra::subfield::Subfield as _;
use runtime_algebra::SupportsFFT as _;
use runtime_ligero::param::LigeroConfig;
use runtime_proto::{ZkProof as CircuitProof, ZkProofGeometry};
use runtime_random::secure::SecureRandomEngine;
use runtime_random::{RandomEngine as _, Transcript};
use runtime_zk::common::ZkContext;
use runtime_zk::{ZkProver, ZkVerifier};
use siros_zkp_catalogues::artifact::{ArchivePin, ArtifactPin, EntryPin, Pinned, Unobtained};
use siros_zkp_catalogues::attestation::Opening;
use siros_zkp_catalogues::layout::Attested;
use siros_zkp_catalogues::prover::{
    ProofFailure, ProofJob, ProofOutput, ProofVerifier, Prover, ProverFailure, Statement,
};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::{NymAuthSystem, V07_ARCHIVE, V07_ITEM_ARCHIVE};
use siros_zkp_catalogues::verifier_id::{pseudonym_aes128, PseudonymValue};
use siros_zkp_req::ZkProof;

use crate::lfa2::{Archive, ArchiveError, ArchiveMismatch};
use crate::witness::decoy::{DecoyCredential, DecoyWitness};
use crate::witness::item::{ItemParts, ItemWitness, Positions, WitnessError};
use crate::witness::mac::{Challenge, LinkedValues, MacKeys, Tags, LINKED};
use crate::witness::statement::V07Statement;
use crate::witness::{CircuitFields, HashInput, SignatureInput};

/// A system of nym_auth 0.7 on `longfellow-libzk-v1`, by the layout it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum V07Layout {
    /// `systems/longfellow-nym_auth-0.7.md`.
    DecoyDigest,
    /// `systems/longfellow-nym_auth-0.7-item.md`.
    Item,
}

impl V07Layout {
    /// The system.
    #[must_use]
    pub fn system(self) -> NymAuthSystem {
        match self {
            Self::DecoyDigest => NymAuthSystem::LongfellowV07,
            Self::Item => NymAuthSystem::LongfellowV07Item,
        }
    }

    /// The table of the system's archive (Section 8).
    #[must_use]
    pub fn archive(self) -> &'static ArchivePin {
        match self {
            Self::DecoyDigest => &V07_ARCHIVE,
            Self::Item => &V07_ITEM_ARCHIVE,
        }
    }

    /// The Ligero parameters of the hash circuit (Section 3): `rateinv` 7, `nreq` 132, and
    /// `block_enc` 2,555 for the decoy-digest circuit and 8,189 for the item circuit.
    fn hash_ligero(self) -> LigeroConfig {
        let block_enc = match self {
            Self::DecoyDigest => 2_555,
            Self::Item => 8_189,
        };
        LigeroConfig {
            rateinv: 7,
            nreq: 132,
            block_enc,
        }
    }

    /// The Ligero parameters of the signature circuit (Section 3).
    fn sig_ligero(self) -> LigeroConfig {
        LigeroConfig {
            rateinv: 7,
            nreq: 132,
            block_enc: 4_031,
        }
    }

    /// The transcript seed's ASCII bytes, which e2 follows (Section 3).
    fn transcript(self) -> &'static [u8] {
        match self {
            Self::DecoyDigest => b"nym_auth/v1/mdoc-v07/longfellow",
            Self::Item => b"nym_auth/v1/mdoc-v07-item/longfellow",
        }
    }

    /// Whether the statement is one of this system on this backend.
    fn serves(self, statement: &Statement<NymAuthSystem>) -> bool {
        statement.system() == self.system() && self.system().runs_on(statement.proof_backend())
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

/// The two circuits of a system.
pub struct Circuits {
    /// `hash`, over GF(2^128).
    pub hash: Circuit<Gf2_128Field>,
    /// `sig`, over P-256's base field.
    pub sig: Circuit<P256Field>,
}

impl Circuits {
    /// Reads both circuits of `layout`'s system from its pinned archive.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the first check the file fails.
    pub fn load(layout: V07Layout, archive: &Pinned) -> Result<Self, ArtifactError> {
        let artifact = layout.system().circuit_artifact();
        if *archive.pin() != artifact.compressed {
            return Err(ArtifactError::Pin(artifact.compressed));
        }
        let content = zstd::bulk::decompress(archive.bytes(), artifact.content.len)
            .map_err(ArtifactError::Decompress)?;
        artifact
            .content
            .check(&content)
            .map_err(ArtifactError::Content)?;
        let read = Archive::read(&content).map_err(ArtifactError::Archive)?;
        let table = layout.archive();
        read.check(table).map_err(ArtifactError::Table)?;
        let [hash_pin, sig_pin] = &table.entries;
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

/// `longfellow-libzk-v1`, "Transcript": the Verifier rejects a `zk_proof` over 1 MiB before
/// reading it.
const MAX_ZK_PROOF: usize = 1 << 20;

/// The private values of one proof, the MAC keys aside: what a witness program gives the
/// composition (Section 7).
pub trait PrivateInputs {
    /// The hash circuit's private inputs under `keys`.
    fn hash_private(&self, field: &Gf2_128Field, keys: &MacKeys) -> Vec<HashInput>;
    /// The signature circuit's private inputs under `keys`.
    fn sig_private(&self, field: &P256Field, keys: &MacKeys) -> Vec<SignatureInput>;
    /// m_1 … m_4 (Section 3).
    fn linked(&self) -> &LinkedValues;
    /// The pseudonym, a public input of the hash circuit (Section 4).
    fn pseudonym(&self) -> &[u8; 32];
}

impl PrivateInputs for DecoyWitness {
    fn hash_private(&self, field: &Gf2_128Field, keys: &MacKeys) -> Vec<HashInput> {
        DecoyWitness::hash_private(self, field, keys)
    }

    fn sig_private(&self, field: &P256Field, keys: &MacKeys) -> Vec<SignatureInput> {
        DecoyWitness::sig_private(self, field, keys)
    }

    fn linked(&self) -> &LinkedValues {
        DecoyWitness::linked(self)
    }

    fn pseudonym(&self) -> &[u8; 32] {
        DecoyWitness::pseudonym(self)
    }
}

impl PrivateInputs for ItemWitness {
    fn hash_private(&self, field: &Gf2_128Field, keys: &MacKeys) -> Vec<HashInput> {
        ItemWitness::hash_private(self, field, keys)
    }

    fn sig_private(&self, field: &P256Field, keys: &MacKeys) -> Vec<SignatureInput> {
        ItemWitness::sig_private(self, field, keys)
    }

    fn linked(&self) -> &LinkedValues {
        ItemWitness::linked(self)
    }

    fn pseudonym(&self) -> &[u8; 32] {
        ItemWitness::pseudonym(self)
    }
}

/// A circuit of a system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CircuitName {
    /// The hash circuit, over GF(2^128).
    Hash,
    /// The signature circuit, over P-256's base field.
    Signature,
}

/// Why the composition made no proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProveError {
    /// The CSPRNG gave no MAC key.
    #[error("no MAC key")]
    Keys,
    /// An input vector has another length than its circuit takes.
    #[error("the {0:?} circuit's inputs have another length")]
    Length(CircuitName),
    /// The transcript gave no challenge.
    #[error("no challenge")]
    Challenge,
    /// The field refused a coordinate of the issuer key.
    #[error("the issuer key's coordinates")]
    IssuerKey,
    /// The witness does not satisfy the circuit: an output is not zero, or a gate's constraint
    /// fails (`longfellow-libzk-v1`, "Proof generation").
    #[error("the witness does not satisfy the {0:?} circuit")]
    Unsatisfied(CircuitName),
    /// The proof does not encode.
    #[error("the {0:?} circuit's proof does not encode")]
    Encoding(CircuitName),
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

/// The transcript, seeded with Section 3's bytes and e2.
fn transcript(layout: V07Layout, e2: &[u8; 32]) -> Transcript {
    let mut seed = layout.transcript().to_vec();
    seed.extend_from_slice(e2);
    Transcript::new(&seed)
}

/// The challenge c: the transcript's next 16 bytes, a GF(2^128) element little-endian.
fn challenge(transcript: &mut Transcript) -> Option<Challenge> {
    <[u8; 16]>::try_from(transcript.bytes(16))
        .ok()
        .map(Challenge::from_le_bytes)
}

/// The private inputs of one circuit: their count is the circuit's inputs less its public
/// inputs, which the runtime asserts. `None` for a circuit of more public inputs than inputs.
fn private_count<F: core_algebra::SerializableField>(circuit: &Circuit<F>) -> Option<usize> {
    circuit.raw.ninput.checked_sub(circuit.raw.npublic_input)
}

/// The provers of a system's two circuits.
struct Composer {
    layout: V07Layout,
    hash: ZkProver<2, Gf2_128Field>,
    sig: ZkProver<4, P256Field>,
}

impl Composer {
    fn load(layout: V07Layout, archive: &Pinned) -> Result<Self, ArtifactError> {
        let circuits = Circuits::load(layout, archive)?;
        Ok(Self {
            layout,
            hash: ZkProver::new(circuits.hash, layout.hash_ligero()),
            sig: ZkProver::new(circuits.sig, layout.sig_ligero()),
        })
    }

    /// `longfellow-libzk-v1`, "Transcript": both commitments on one transcript, the challenge,
    /// the tags, then both proofs. `zk_proof` is t_1 ‖ … ‖ t_4 ‖ π_1 ‖ π_2 (Section 3).
    fn prove(
        &self,
        publics: &V07Statement,
        witness: &dyn PrivateInputs,
    ) -> Result<ZkProof, ProveError> {
        let fields = Fields::new();
        let mut rng = SecureRandomEngine::new();
        let mut keys = [[0; 16]; LINKED];
        for key in &mut keys {
            *key = <[u8; 16]>::try_from(rng.bytes(16)).map_err(|_| ProveError::Keys)?;
        }
        let keys = MacKeys::from_le_bytes(keys);
        let hash_private = witness.hash_private(fields.gf2(), &keys);
        let sig_private = witness.sig_private(fields.p256(), &keys);
        if Some(hash_private.len()) != private_count(&self.hash.circuit) {
            return Err(ProveError::Length(CircuitName::Hash));
        }
        if Some(sig_private.len()) != private_count(&self.sig.circuit) {
            return Err(ProveError::Length(CircuitName::Signature));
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

        let mut transcript = transcript(self.layout, publics.e2());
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
        let c = challenge(&mut transcript).ok_or(ProveError::Challenge)?;
        let tags = keys.tags(fields.gf2(), witness.linked(), &c);
        let hash_public = publics.hash_public(fields.gf2(), witness.pseudonym(), &c, &tags);
        let sig_public = publics
            .sig_public(fields.p256(), &c, &tags)
            .map_err(|_| ProveError::IssuerKey)?;
        if hash_public.len() != self.hash.circuit.raw.npublic_input {
            return Err(ProveError::Length(CircuitName::Hash));
        }
        if sig_public.len() != self.sig.circuit.raw.npublic_input {
            return Err(ProveError::Length(CircuitName::Signature));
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
            .map_err(|_| ProveError::Unsatisfied(CircuitName::Hash))?;
        let sig_proof = self
            .sig
            .prove(
                sig_public,
                sig_private,
                &sig_commitment,
                &mut transcript,
                &sig_context,
            )
            .map_err(|_| ProveError::Unsatisfied(CircuitName::Signature))?;

        let mut zk_proof = tags.to_le_bytes().to_vec();
        hash_proof
            .write_to_buf(
                &mut zk_proof,
                &hash_geometry,
                fields.gf2(),
                &fields.hash_subfield,
            )
            .map_err(|_| ProveError::Encoding(CircuitName::Hash))?;
        sig_proof
            .write_to_buf(&mut zk_proof, &sig_geometry, fields.p256(), &sig_subfield)
            .map_err(|_| ProveError::Encoding(CircuitName::Signature))?;
        Ok(ZkProof::new(zk_proof))
    }
}

/// The verifiers of a system's two circuits, and the geometry of each circuit's proof.
struct Checker {
    layout: V07Layout,
    hash: ZkVerifier<2, Gf2_128Field>,
    sig: ZkVerifier<4, P256Field>,
    hash_geometry: ZkProofGeometry,
    sig_geometry: ZkProofGeometry,
}

/// A `zk_proof`, read: the tags and both circuits' proofs.
struct Parsed {
    tags: Tags,
    hash: CircuitProof<2, Gf2_128Field>,
    sig: CircuitProof<4, P256Field>,
}

/// What of a `zk_proof`'s length the transcript chooses (`longfellow-libzk-v1`, "Proof format").
/// Each circuit's Ligero proof opens `nreq` columns at positions the transcript draws, and its
/// Merkle multi-proof holds one 32-byte node per sibling the opened columns do not give. The
/// rest of the proof has the same length for every witness of the circuits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProofShape {
    /// The Merkle nodes of the hash circuit's proof, then of the signature circuit's.
    pub merkle_nodes: [usize; 2],
    /// The opened entries encoded in the commitment's subfield, in each circuit's proof.
    pub subfield_entries: [usize; 2],
}

impl ProofShape {
    /// The bytes of one Merkle node.
    pub const NODE: usize = 32;

    /// The proof's length less its Merkle nodes; `None` for a proof shorter than its nodes.
    #[must_use]
    pub fn fixed_len(&self, zk_proof: &ZkProof) -> Option<usize> {
        let [hash, sig] = self.merkle_nodes;
        let nodes = Self::NODE.checked_mul(hash.checked_add(sig)?)?;
        zk_proof.as_bytes().len().checked_sub(nodes)
    }
}

impl Checker {
    fn load(layout: V07Layout, archive: &Pinned) -> Result<Self, ArtifactError> {
        let circuits = Circuits::load(layout, archive)?;
        let hash = ZkVerifier::new(circuits.hash, layout.hash_ligero());
        let sig = ZkVerifier::new(circuits.sig, layout.sig_ligero());
        let fields = Fields::new();
        let hash_interpolator = Lch14InterpolatorFactory::new(fields.gf2(), &fields.hash_subfield);
        let p256_2 = Fp2Field::new(fields.p256());
        let sig_interpolator = FftInterpolatorFactory::new(
            fields.p256(),
            &p256_2,
            p256_2.omega(),
            p256_2.omega_order(),
        );
        let hash_geometry = hash.geometry(&ZkContext {
            f: fields.gf2(),
            make_interpolator: &hash_interpolator,
        });
        let sig_geometry = sig.geometry(&ZkContext {
            f: fields.p256(),
            make_interpolator: &sig_interpolator,
        });
        Ok(Self {
            layout,
            hash,
            sig,
            hash_geometry,
            sig_geometry,
        })
    }

    /// `longfellow-libzk-v1`, "Proof format": the four tags, then both proofs, and no byte
    /// after them. The Verifier rejects a `zk_proof` over 1 MiB before reading it.
    fn read(&self, fields: &Fields, zk_proof: &ZkProof) -> Result<Parsed, ProofFailure> {
        let bytes = zk_proof.as_bytes();
        if bytes.len() > MAX_ZK_PROOF {
            return Err(ProofFailure::Encoding);
        }
        let (tag_bytes, mut rest) = bytes
            .split_first_chunk::<{ 16 * LINKED }>()
            .ok_or(ProofFailure::Encoding)?;
        let hash = CircuitProof::read(
            &mut rest,
            &self.hash_geometry,
            fields.gf2(),
            &fields.hash_subfield,
        )
        .map_err(|_| ProofFailure::Encoding)?;
        let sig = CircuitProof::read(
            &mut rest,
            &self.sig_geometry,
            fields.p256(),
            &P256Subfield::new(fields.p256()),
        )
        .map_err(|_| ProofFailure::Encoding)?;
        if !rest.is_empty() {
            return Err(ProofFailure::Encoding);
        }
        Ok(Parsed {
            tags: Tags::from_le_bytes(tag_bytes),
            hash,
            sig,
        })
    }

    /// `longfellow-libzk-v1`, "Transcript": the Verifier reads `zk_proof`, replays both
    /// commitments, derives c, and verifies both proofs on the public inputs of Section 4.
    fn verify(
        &self,
        publics: &V07Statement,
        pseudonym: &PseudonymValue,
        zk_proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        let fields = Fields::new();
        let parsed = self.read(&fields, zk_proof)?;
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

        let mut transcript = transcript(self.layout, publics.e2());
        self.hash
            .recv_commitment(&parsed.hash, &mut transcript, &hash_context);
        self.sig
            .recv_commitment(&parsed.sig, &mut transcript, &sig_context);
        let c = challenge(&mut transcript).ok_or(ProofFailure::Internal)?;
        let hash_public = publics.hash_public(fields.gf2(), pseudonym.as_bytes(), &c, &parsed.tags);
        let sig_public = publics
            .sig_public(fields.p256(), &c, &parsed.tags)
            .map_err(|_| ProofFailure::Internal)?;
        self.hash
            .verify(hash_public, &parsed.hash, &mut transcript, &hash_context)
            .map_err(|_| ProofFailure::Invalid)?;
        self.sig
            .verify(sig_public, &parsed.sig, &mut transcript, &sig_context)
            .map_err(|_| ProofFailure::Invalid)
    }

    /// The shape of `zk_proof`.
    fn shape(&self, zk_proof: &ZkProof) -> Result<ProofShape, ProofFailure> {
        let fields = Fields::new();
        let parsed = self.read(&fields, zk_proof)?;
        let sig_subfield = P256Subfield::new(fields.p256());
        let in_subfield = |entries: &[HashInput]| {
            entries
                .iter()
                .filter(|entry| fields.hash_subfield.contains(entry))
                .count()
        };
        Ok(ProofShape {
            merkle_nodes: [
                parsed.hash.com_proof.merkle.path.len(),
                parsed.sig.com_proof.merkle.path.len(),
            ],
            subfield_entries: [
                in_subfield(&parsed.hash.com_proof.req),
                parsed
                    .sig
                    .com_proof
                    .req
                    .iter()
                    .filter(|entry| sig_subfield.contains(entry))
                    .count(),
            ],
        })
    }
}

/// The proof output of `zk_proof` with the witness's pseudonym, which must equal the
/// catalogue's value for the job (`ProofOutput`).
pub(crate) fn output(
    job: &ProofJob<NymAuthRulebook>,
    publics: &V07Statement,
    pseudonym: [u8; 32],
    zk_proof: ZkProof,
) -> Result<ProofOutput, ProverFailure> {
    if pseudonym_aes128(job.secret_seed(), publics.aes_block()).as_bytes() != &pseudonym {
        return Err(ProverFailure::Failed);
    }
    Ok(ProofOutput {
        zk_proof,
        pseudonym: Some(PseudonymValue::new(pseudonym)),
    })
}

/// The prover of the decoy-digest system.
pub struct V07Prover(Composer);

impl V07Prover {
    /// Loads the prover from the pinned `nym_auth_mdoc_v07.lfa2.zst`.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the first check the file fails ([`Circuits::load`]).
    pub fn load(archive: &Pinned) -> Result<Self, ArtifactError> {
        Composer::load(V07Layout::DecoyDigest, archive).map(Self)
    }
}

impl Prover<NymAuthRulebook> for V07Prover {
    /// Section 7: the tests of step 1, the input vectors of step 2 from
    /// [`crate::witness::decoy`], and the proof of step 3.
    ///
    /// A credential outside the form of Section 2 gives [`ProverFailure::CredentialForm`]. Every
    /// other failure gives [`ProverFailure::Failed`].
    fn prove(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let statement = job.statement();
        if !V07Layout::DecoyDigest.serves(statement) {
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
        let witness = DecoyWitness::check(
            &CircuitFields::new(),
            &publics,
            &credential,
            job.secret_seed(),
            birth_date.as_bytes(),
            &device_signature,
        )
        .map_err(|_| ProverFailure::Failed)?;
        let zk_proof = self
            .0
            .prove(&publics, &witness)
            .map_err(|_| ProverFailure::Failed)?;
        output(job, &publics, *witness.pseudonym(), zk_proof)
    }
}

/// The verifier of the decoy-digest system.
pub struct V07Verifier(Checker);

impl V07Verifier {
    /// Loads the verifier from the pinned `nym_auth_mdoc_v07.lfa2.zst`.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the first check the file fails ([`Circuits::load`]).
    pub fn load(archive: &Pinned) -> Result<Self, ArtifactError> {
        Checker::load(V07Layout::DecoyDigest, archive).map(Self)
    }
}

impl ProofVerifier<NymAuthSystem> for V07Verifier {
    fn verify(
        &self,
        statement: &Statement<NymAuthSystem>,
        pseudonym: &PseudonymValue,
        zk_proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        if !V07Layout::DecoyDigest.serves(statement) {
            return Err(ProofFailure::Internal);
        }
        let publics = V07Statement::new(statement).map_err(|_| ProofFailure::Internal)?;
        self.0.verify(&publics, pseudonym, zk_proof)
    }
}

/// The prover of the item-layout system.
pub struct V07ItemProver(Composer);

impl V07ItemProver {
    /// Loads the prover from the pinned `nym_auth_mdoc_v07_item.lfa2.zst`.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the first check the file fails ([`Circuits::load`]).
    pub fn load(archive: &Pinned) -> Result<Self, ArtifactError> {
        Composer::load(V07Layout::Item, archive).map(Self)
    }

    /// The proof of `witness` under `publics`: the composition of Section 3 alone, for a
    /// witness of [`ItemWitness::build`].
    ///
    /// # Errors
    ///
    /// [`ProveError`]: why no proof was made. A witness the circuits refuse gives
    /// [`ProveError::Unsatisfied`].
    pub fn prove_witness(
        &self,
        publics: &V07Statement,
        witness: &dyn PrivateInputs,
    ) -> Result<ZkProof, ProveError> {
        self.0.prove(publics, witness)
    }
}

impl Prover<NymAuthRulebook> for V07ItemProver {
    /// Section 7: the tests of step 1 on the item-layout credential the job carries, the input
    /// vectors of Section 7.1 from [`crate::witness::item`], and the proof.
    ///
    /// A credential outside the form of Section 2 gives [`ProverFailure::CredentialForm`]. Every
    /// other failure gives [`ProverFailure::Failed`].
    fn prove(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let statement = job.statement();
        if !V07Layout::Item.serves(statement) {
            return Err(ProverFailure::Unavailable);
        }
        let (Attested::Item(item), Opening::Bsc(birth_date)) = (job.attestation(), job.opening())
        else {
            return Err(ProverFailure::CredentialForm);
        };
        let publics = V07Statement::new(statement).map_err(|_| ProverFailure::Failed)?;
        let fixed = |bytes: &[u8]| <[u8; 64]>::try_from(bytes).map_err(|_| ProverFailure::Failed);
        let issuer_signature = fixed(item.issuer_signature().as_bytes())?;
        let device_signature = fixed(job.device_signature().as_bytes())?;
        let device_y = item
            .device_key()
            .as_ec()
            .and_then(|key| <[u8; 32]>::try_from(key.y()).ok())
            .ok_or(ProverFailure::CredentialForm)?;
        let recorded = item.positions();
        let parts = ItemParts {
            sig_structure: item.sig_structure(),
            bsc_item: item.bsc_item(),
            psc_item: item.psc_item().ok_or(ProverFailure::CredentialForm)?,
            positions: Positions {
                bsc_digest: recorded.bsc_digest(),
                psc_digest: recorded.psc_digest().ok_or(ProverFailure::CredentialForm)?,
                device_key_x: recorded.device_key_x(),
                valid_from: recorded.valid_from(),
                valid_until: recorded.valid_until(),
                bsc_identifier: recorded.bsc_identifier(),
                bsc_value: recorded.bsc_value(),
                psc_identifier: recorded
                    .psc_identifier()
                    .ok_or(ProverFailure::CredentialForm)?,
            },
            secret_seed: job.secret_seed(),
            birth_date: birth_date.as_bytes(),
            device_y: &device_y,
            issuer_signature: &issuer_signature,
            device_signature: &device_signature,
        };
        let witness =
            ItemWitness::check(&CircuitFields::new(), &publics, &parts).map_err(|e| match e {
                WitnessError::CredentialForm => ProverFailure::CredentialForm,
                _ => ProverFailure::Failed,
            })?;
        let zk_proof = self
            .0
            .prove(&publics, &witness)
            .map_err(|_| ProverFailure::Failed)?;
        output(job, &publics, *witness.pseudonym(), zk_proof)
    }
}

/// The verifier of the item-layout system.
pub struct V07ItemVerifier(Checker);

impl V07ItemVerifier {
    /// Loads the verifier from the pinned `nym_auth_mdoc_v07_item.lfa2.zst`.
    ///
    /// # Errors
    ///
    /// [`ArtifactError`]: the first check the file fails ([`Circuits::load`]).
    pub fn load(archive: &Pinned) -> Result<Self, ArtifactError> {
        Checker::load(V07Layout::Item, archive).map(Self)
    }

    /// Verifies `zk_proof` and `pseudonym` against `publics`: the Verifier's checks of
    /// `longfellow-libzk-v1` alone.
    ///
    /// # Errors
    ///
    /// [`ProofFailure`]: `zk_proof` does not encode, or a circuit's proof fails.
    pub fn verify_statement(
        &self,
        publics: &V07Statement,
        pseudonym: &PseudonymValue,
        zk_proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        self.0.verify(publics, pseudonym, zk_proof)
    }

    /// The shape of `zk_proof`: what of its length the transcript chooses.
    ///
    /// # Errors
    ///
    /// [`ProofFailure::Encoding`]: `zk_proof` breaks the format of `longfellow-libzk-v1`.
    pub fn shape(&self, zk_proof: &ZkProof) -> Result<ProofShape, ProofFailure> {
        self.0.shape(zk_proof)
    }
}

impl ProofVerifier<NymAuthSystem> for V07ItemVerifier {
    fn verify(
        &self,
        statement: &Statement<NymAuthSystem>,
        pseudonym: &PseudonymValue,
        zk_proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        if !V07Layout::Item.serves(statement) {
            return Err(ProofFailure::Internal);
        }
        let publics = V07Statement::new(statement).map_err(|_| ProofFailure::Internal)?;
        self.0.verify(&publics, pseudonym, zk_proof)
    }
}
