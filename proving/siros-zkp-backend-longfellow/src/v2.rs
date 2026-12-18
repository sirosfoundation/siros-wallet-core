//! Experimental Longfellow v2. Each instance serves exactly one pinned archive.

use p256::PublicKey;
use sha2::{Digest, Sha256};
use siros_zkp_catalogues::artifact::Pinned;
use siros_zkp_catalogues::attestation::Opening;
use siros_zkp_catalogues::layout::Attested;
use siros_zkp_catalogues::prover::{
    ProofFailure, ProofJob, ProofOutput, ProofVerifier, Prover, ProverFailure, Statement,
};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::NymAuthSystem::{
    self, LongfellowV2Compact, LongfellowV2CompactAge, LongfellowV2Item, LongfellowV2ItemAge,
};
use siros_zkp_catalogues::verifier_id::PseudonymValue;
use siros_zkp_req::ZkProof;

use crate::v07::{output, ArtifactError};
use crate::witness::{
    decoy::{self, DecoyCredential},
    item::{ItemParts, ItemWitness, Positions, WitnessError},
    opening::{opening_trace, verifies},
    statement::{age_statement, V07Statement},
};

/// A prover and verifier sharing the same system and compressed LFC3 archive.
pub struct V2 {
    system: NymAuthSystem,
    archive: Pinned,
}

impl V2 {
    /// Select a supported circuit and check both the catalogue and runtime pins.
    ///
    /// # Errors
    ///
    /// The archive or system does not match the v2 runtime.
    pub fn load(system: NymAuthSystem, archive: Pinned) -> Result<Self, ArtifactError> {
        let pin = system.circuit_artifact().compressed;
        let digest = match system {
            LongfellowV2Compact => nym2::COMPACT_PIN,
            LongfellowV2Item => nym2::PIN,
            LongfellowV2CompactAge => nym2::COMPACT_AGE_PIN,
            LongfellowV2ItemAge => nym2::AGE_PIN,
            _ => return Err(ArtifactError::Pin(pin)),
        };
        if *archive.pin() != pin || &pin.sha256 != digest {
            return Err(ArtifactError::Pin(pin));
        }
        Ok(Self { system, archive })
    }

    fn serves(&self, statement: &Statement<NymAuthSystem>) -> bool {
        statement.system() == self.system && self.system.runs_on(statement.proof_backend())
    }

    fn compact(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let statement = job.statement();
        let (Attested::Decoy(mdoc), Opening::Bsc(birth_date)) = (job.attestation(), job.opening())
        else {
            return Err(ProverFailure::CredentialForm);
        };
        let publics = V07Statement::new(statement).map_err(|_| ProverFailure::Failed)?;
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
        let proof = nym2::prove_compact(self.archive.bytes(), &public, &private)
            .map_err(|_| ProverFailure::Failed)?;
        output(job, &publics, pseudonym, ZkProof::new(proof))
    }

    fn item(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let statement = job.statement();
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
            device_y,
            issuer_sig: issuer_signature,
            device_sig: device_signature,
            inverses: trace.as_bytes(),
        };
        let proof = nym2::prove(self.archive.bytes(), &public, &private)
            .map_err(|_| ProverFailure::Failed)?;
        output(job, &publics, pseudonym, ZkProof::new(proof))
    }

    fn age(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        let statement = job.statement();
        let public = age_statement(statement).map_err(|_| ProverFailure::Failed)?;
        let credential = job.attestation();
        let Opening::Bsc(birth) = job.opening() else {
            return Err(ProverFailure::CredentialForm);
        };
        let bsc = match credential {
            Attested::Item(mdoc) if self.system == LongfellowV2ItemAge => mdoc.bsc(),
            Attested::Decoy(mdoc) if self.system == LongfellowV2CompactAge => {
                // Check the entire fixed form, including its constant SHA-256 prefix.
                DecoyCredential::read(job.issuer_signed())
                    .map_err(|_| ProverFailure::CredentialForm)?;
                mdoc.bsc()
            }
            _ => return Err(ProverFailure::CredentialForm),
        };
        if !credential.valid_at(statement.proof_time())
            || statement.earliest().is_some_and(|date| birth.date() < date)
            || statement.cutoff().is_some_and(|date| birth.date() > date)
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
        let issuer_key = PublicKey::from_sec1_bytes(&statement.issuer().key().sec1())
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
            nym2::prove_age(self.archive.bytes(), &public, &private)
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
            nym2::prove_compact_age(self.archive.bytes(), &public, &private)
        }
        .map_err(|_| ProverFailure::Failed)?;
        Ok(ProofOutput {
            zk_proof: ZkProof::new(proof),
            pseudonym: None,
        })
    }

    fn check(
        &self,
        statement: &Statement<NymAuthSystem>,
        proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        if !self.serves(statement) {
            return Err(ProofFailure::PublicInput);
        }
        if proof.as_bytes().is_empty() || !self.system.admits_zk_proof(proof) {
            return Err(ProofFailure::Encoding);
        }
        Ok(())
    }
}

impl Prover<NymAuthRulebook> for V2 {
    fn prove(&self, job: &ProofJob<NymAuthRulebook>) -> Result<ProofOutput, ProverFailure> {
        if !self.serves(job.statement()) {
            return Err(ProverFailure::Unavailable);
        }
        match self.system {
            LongfellowV2Compact => self.compact(job),
            LongfellowV2Item => self.item(job),
            LongfellowV2CompactAge | LongfellowV2ItemAge => self.age(job),
            _ => Err(ProverFailure::Unavailable),
        }
    }
}

impl ProofVerifier<NymAuthSystem> for V2 {
    fn verify(
        &self,
        statement: &Statement<NymAuthSystem>,
        pseudonym: &PseudonymValue,
        proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        self.check(statement, proof)?;
        let public = V07Statement::new(statement)
            .and_then(|values| values.joint(*pseudonym.as_bytes()))
            .map_err(|_| ProofFailure::PublicInput)?;
        let verify = match self.system {
            LongfellowV2Compact => nym2::verify_compact,
            LongfellowV2Item => nym2::verify,
            _ => return Err(ProofFailure::PublicInput),
        };
        verify(self.archive.bytes(), &public, proof.as_bytes()).map_err(|_| ProofFailure::Invalid)
    }

    fn verify_age(
        &self,
        statement: &Statement<NymAuthSystem>,
        proof: &ZkProof,
    ) -> Result<(), ProofFailure> {
        self.check(statement, proof)?;
        let public = age_statement(statement).map_err(|_| ProofFailure::PublicInput)?;
        let verify = match self.system {
            LongfellowV2CompactAge => nym2::verify_compact_age,
            LongfellowV2ItemAge => nym2::verify_age,
            _ => return Err(ProofFailure::PublicInput),
        };
        verify(self.archive.bytes(), &public, proof.as_bytes()).map_err(|_| ProofFailure::Invalid)
    }
}
