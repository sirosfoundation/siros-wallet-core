//! Experimental nym_auth 0.7 on Longfellow v2. Each system has one
//! pinned archive shared by its prover and verifier. See the nym2 kit's
//! README for the private input layouts and issuer assumptions.

use p256::PublicKey;
use sha2::{Digest, Sha256};
use siros_zkp_catalogues::{
    artifact::Pinned,
    attestation::Opening,
    layout::Attested,
    prover::{
        ProofFailure, ProofJob, ProofOutput, ProofVerifier, Prover, ProverFailure, Statement,
    },
    rulebook::NymAuthRulebook,
    system::NymAuthSystem,
    verifier_id::PseudonymValue,
};
use siros_zkp_req::ZkProof;

pub use crate::v07::ArtifactError;
use crate::v07::{output, MAX_ZK_PROOF};
use crate::witness::{
    decoy::{self, DecoyCredential},
    item::{ItemParts, ItemWitness, WitnessError},
    opening::{opening_trace, verifies},
    statement::{age_statement, V07Statement},
};

/// Prove a fixed-layout pseudonym, optionally with age bounds.
pub type V07Prover = Backend<false, false>;
/// Verify a fixed-layout pseudonym.
pub type V07Verifier = V07Prover;
/// Prove an item-layout pseudonym, optionally with age bounds.
pub type V07ItemProver = Backend<true, false>;
/// Verify an item-layout pseudonym.
pub type V07ItemVerifier = V07ItemProver;
/// Prove age alone on a fixed-layout mdoc.
pub type V07AgeProver = Backend<false, true>;
/// Verify age alone on a fixed-layout mdoc.
pub type V07AgeVerifier = V07AgeProver;
/// Prove age alone on an mdoc with a bsc item.
pub type V07ItemAgeProver = Backend<true, true>;
/// Verify age alone on an mdoc with a bsc item.
pub type V07ItemAgeVerifier = V07ItemAgeProver;

/// A v2 system bound to one credential layout and one kind of result.
pub struct Backend<const ITEM: bool, const AGE_ONLY: bool>(Pinned);

impl<const ITEM: bool, const AGE_ONLY: bool> Backend<ITEM, AGE_ONLY> {
    const PROFILE: (NymAuthSystem, &'static [u8; 32]) = match (ITEM, AGE_ONLY) {
        (false, false) => (NymAuthSystem::LongfellowV2, nym2::COMPACT_PIN),
        (true, false) => (NymAuthSystem::LongfellowV2Item, nym2::PIN),
        (false, true) => (NymAuthSystem::LongfellowV2Age, nym2::COMPACT_AGE_PIN),
        (true, true) => (NymAuthSystem::LongfellowV2ItemAge, nym2::AGE_PIN),
    };

    /// Bind the archive to both the advertised system and the proof library's pin.
    ///
    /// # Errors
    ///
    /// [`ArtifactError::Pin`] if the pins disagree (`zkp_req`, Section 4.3).
    pub fn load(archive: &Pinned) -> Result<Self, ArtifactError> {
        let (system, digest) = Self::PROFILE;
        let pin = system.circuit_artifact().compressed;
        if *archive.pin() != pin || &pin.sha256 != digest {
            return Err(ArtifactError::Pin(pin));
        }
        Ok(Self(archive.clone()))
    }

    fn serves(statement: &Statement<NymAuthSystem>) -> bool {
        statement.system == Self::PROFILE.0 && statement.system.runs_on(&statement.proof_backend)
    }

    fn prove_fixed(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let (Attested::Decoy(mdoc), Opening::Bsc(birth_date)) = (job.attestation(), job.opening())
        else {
            return Err(ProverFailure::CredentialForm);
        };
        let publics = V07Statement::new(job.statement()).map_err(|_| ProverFailure::Failed)?;
        let credential = DecoyCredential::read(job.issuer_signed())
            .map_err(|_| ProverFailure::CredentialForm)?;
        let device_signature = <[u8; 64]>::try_from(job.device_signature().as_bytes())
            .map_err(|_| ProverFailure::Failed)?;
        let checked = decoy::preflight(
            &publics,
            &credential,
            job.secret_seed(),
            birth_date.as_bytes(),
            &device_signature,
        )
        .map_err(|_| ProverFailure::Failed)?;
        let pseudonym = checked.aes.pseudonym;
        let public = publics
            .joint(pseudonym)
            .map_err(|_| ProverFailure::Failed)?;
        let private = nym2::CompactSecrets {
            signed: credential.sig_structure(),
            seed: *job.secret_seed(),
            birth: *birth_date.as_bytes(),
            device_y: mdoc
                .device_key()
                .as_ec()
                .and_then(|key| <[u8; 32]>::try_from(key.y()).ok())
                .ok_or(ProverFailure::CredentialForm)?,
            issuer_sig: *credential.issuer_signature(),
            device_sig: device_signature,
            inverses: checked.sboxes.as_bytes(),
        };
        let proof = nym2::prove_compact(self.0.bytes(), &public, &private)
            .map_err(|_| ProverFailure::Failed)?;
        output(job, &publics, pseudonym, ZkProof::new(proof))
    }

    fn prove_item(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let publics = V07Statement::new(job.statement()).map_err(|_| ProverFailure::Failed)?;
        let parts = ItemParts::of_job(job)?;
        let [signed_blocks, _, _] = nym2::CAPS;
        let (pseudonym, trace) =
            ItemWitness::preflight(&publics, &parts, signed_blocks).map_err(|e| match e {
                WitnessError::CredentialForm => ProverFailure::CredentialForm,
                _ => ProverFailure::Failed,
            })?;
        let public = publics
            .joint(pseudonym)
            .map_err(|_| ProverFailure::Failed)?;
        let p = parts.positions;
        let private = nym2::Secrets {
            signed: parts.sig_structure,
            bsc: parts.bsc_item,
            psc: parts.psc_item,
            positions: [
                p.bsc_digest,
                p.psc_digest,
                p.device_key_x,
                p.valid_from,
                p.valid_until,
                p.bsc_identifier,
                p.bsc_value,
                p.psc_identifier,
            ],
            seed: *parts.secret_seed,
            birth: *parts.birth_date,
            device_y: *parts.device_y,
            issuer_sig: *parts.issuer_signature,
            device_sig: *parts.device_signature,
            inverses: trace.as_bytes(),
        };
        let proof =
            nym2::prove(self.0.bytes(), &public, &private).map_err(|_| ProverFailure::Failed)?;
        output(job, &publics, pseudonym, ZkProof::new(proof))
    }

    // The signed bsc alone is sufficient for the kit's age-only relation.
    // The proof carries neither a pseudonym input nor an identifier result.
    fn prove_age(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let statement = job.statement();
        let public = age_statement(statement).map_err(|_| ProverFailure::Failed)?;
        let credential = job.attestation();
        let Opening::Bsc(birth) = job.opening() else {
            return Err(ProverFailure::CredentialForm);
        };
        let bsc = match credential {
            Attested::Item(mdoc) if ITEM => mdoc.bsc(),
            Attested::Decoy(mdoc) if !ITEM => {
                // Check the entire fixed form, including its constant SHA-256 prefix.
                DecoyCredential::read(job.issuer_signed())
                    .map_err(|_| ProverFailure::CredentialForm)?;
                mdoc.bsc()
            }
            _ => return Err(ProverFailure::CredentialForm),
        };
        if !credential.valid_at(statement.proof_time)
            || statement.earliest.is_some_and(|date| birth.date() < date)
            || statement.cutoff.is_some_and(|date| birth.date() > date)
        {
            return Err(ProverFailure::Failed);
        }

        let seed = job.secret_seed();
        let trace = opening_trace(seed, birth.as_bytes(), bsc).ok_or(ProverFailure::Failed)?;
        let device = credential
            .device_key()
            .as_ec()
            .ok_or(ProverFailure::CredentialForm)?;
        let device_y = device
            .y()
            .try_into()
            .map_err(|_| ProverFailure::CredentialForm)?;
        let signed = credential.sig_structure();
        let issuer_sig = credential
            .issuer_signature()
            .as_bytes()
            .try_into()
            .map_err(|_| ProverFailure::CredentialForm)?;
        let device_sig = job
            .device_signature()
            .as_bytes()
            .try_into()
            .map_err(|_| ProverFailure::Failed)?;
        let issuer_key = PublicKey::from_sec1_bytes(&statement.issuer.key().sec1())
            .map_err(|_| ProverFailure::CredentialForm)?;
        let device_key = PublicKey::from_sec1_bytes(&device.sec1())
            .map_err(|_| ProverFailure::CredentialForm)?;
        if !verifies(&issuer_key, &Sha256::digest(signed).into(), &issuer_sig)
            || !verifies(&device_key, &public.e2, &device_sig)
        {
            return Err(ProverFailure::Failed);
        }

        let proof = if let Attested::Item(mdoc) = credential {
            let positions = mdoc.positions();
            let private = nym2::AgeSecrets {
                signed,
                bsc: mdoc.bsc_item(),
                positions: [
                    positions.bsc_digest(),
                    positions.device_key_x(),
                    positions.valid_from(),
                    positions.valid_until(),
                    positions.bsc_identifier(),
                    positions.bsc_value(),
                ],
                seed: *seed,
                birth: *birth.as_bytes(),
                device_y,
                issuer_sig,
                device_sig,
                inverses: trace.as_bytes(),
            };
            nym2::prove_age(self.0.bytes(), &public, &private)
        } else {
            let private = nym2::CompactSecrets {
                signed,
                seed: *seed,
                birth: *birth.as_bytes(),
                device_y,
                issuer_sig,
                device_sig,
                inverses: trace.as_bytes(),
            };
            nym2::prove_compact_age(self.0.bytes(), &public, &private)
        }
        .map_err(|_| ProverFailure::Failed)?;
        Ok(ProofOutput {
            zk_proof: ZkProof::new(proof),
            pseudonym: None,
        })
    }

    fn proof<'a>(
        statement: &Statement<NymAuthSystem>,
        proof: &'a ZkProof,
        age_only: bool,
    ) -> Result<&'a [u8], ProofFailure> {
        if age_only != AGE_ONLY || !Self::serves(statement) {
            return Err(ProofFailure::PublicInput);
        }
        let bytes = proof.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_ZK_PROOF {
            return Err(ProofFailure::Encoding);
        }
        Ok(bytes)
    }
}

impl<const ITEM: bool, const AGE_ONLY: bool> Prover<NymAuthRulebook> for Backend<ITEM, AGE_ONLY> {
    fn prove(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        if !Self::serves(job.statement()) {
            return Err(ProverFailure::Unavailable);
        }
        if AGE_ONLY {
            self.prove_age(job)
        } else if ITEM {
            self.prove_item(job)
        } else {
            self.prove_fixed(job)
        }
    }
}

impl<const ITEM: bool, const AGE_ONLY: bool> ProofVerifier<NymAuthSystem>
    for Backend<ITEM, AGE_ONLY>
{
    fn verify(
        &self,
        statement: &Statement<NymAuthSystem>,
        pseudonym: &PseudonymValue,
        zk_proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        let bytes = Self::proof(statement, zk_proof, false)?;
        let public = V07Statement::new(statement)
            .and_then(|values| values.joint(*pseudonym.as_bytes()))
            .map_err(|_| ProofFailure::Internal)?;
        if ITEM {
            nym2::verify(self.0.bytes(), &public, bytes)
        } else {
            nym2::verify_compact(self.0.bytes(), &public, bytes)
        }
        .map_err(|_| ProofFailure::Invalid)
    }

    fn verify_age(
        &self,
        statement: &Statement<NymAuthSystem>,
        zk_proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        let bytes = Self::proof(statement, zk_proof, true)?;
        let public = age_statement(statement).map_err(|_| ProofFailure::PublicInput)?;
        if ITEM {
            nym2::verify_age(self.0.bytes(), &public, bytes)
        } else {
            nym2::verify_compact_age(self.0.bytes(), &public, bytes)
        }
        .map_err(|_| ProofFailure::Invalid)
    }
}
