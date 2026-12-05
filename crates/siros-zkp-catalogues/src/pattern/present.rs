//! The presentation flow: the statement of an answer in the session (the derivation
//! closures' values), the data the device key signs, the prover's job and the assembled
//! presentation (system rulebooks, Section 7; `zkp_req`, Section 4) — the last phases of
//! the standard pattern (derivation → proof).
//!
//! The pattern builds the statement from the flow's own parts and the rulebook's
//! derivations ([`Rulebook::verifier_input`], [`Rulebook::pseudonym_value`]); the
//! [`Rulebook::job`] closure assembles the prover interface's job from the rulebook's
//! witness instances. The prover itself stays outside (a host implements
//! [`NymAuthProver`]).

use std::fmt;

use siros_codec::cbor::Value as Cbor;
use siros_codec::signature::Es256Signature;
use siros_dcql::DocType;
use siros_mdoc::{device_signing_input, es256_verifies, DeviceNameSpaces, SessionTranscript};
use siros_zkp_req::{
    PairRefusal, ProofEnvelope, QueryOption, ReqSetIndex, ResultKey, ZkpPresentation,
};

use crate::age::Unencodable;
use crate::outcome::{CredentialCode, ZkpError};
use crate::presenter::{ProveError, Session};
use crate::prover::{NymAuthProver, ProofJob, ProofOutput, ProverFailure, Statement};
use crate::system::{NymAuthSystem, Unsupported};
use crate::verifier_id::PseudonymValue;

use super::answer::Answer;
use super::grammar::Query;
use super::systems::SystemSpec;
use super::witness::{Opened, Usable};
use super::Rulebook;

/// A presentation ready for the device signature, then for the prover: the statement the
/// derivation closures give, the data the device key signs, and the results.
pub struct Prepared<R: Rulebook + ?Sized> {
    statement: Statement,
    attestation: Usable<R>,
    seed: Opened,
    data_to_sign: siros_mdoc::SigStructure,
    req_set: Option<ReqSetIndex>,
    results: Vec<(ResultKey, Cbor)>,
    pseudonym: PseudonymValue,
    spec: &'static SystemSpec<R::System>,
}

impl<R: Rulebook + ?Sized> fmt::Debug for Prepared<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prepared")
            .field("statement", &self.statement)
            .field("req_set", &self.req_set)
            .finish_non_exhaustive()
    }
}

impl<R: Rulebook + ?Sized> Prepared<R> {
    /// The statement of `answer` in `session` — the standard pattern's composition: the
    /// transcript of the session's `Handover`, the device signing input of the rulebook's
    /// doctype, E and C of the pair's bounds, and the rulebook's `verifier_input` and
    /// pseudonym derivations (system rulebooks, Section 7).
    ///
    /// # Errors
    ///
    /// [`ProveError::NotUsable`] for an `age_check` bound the system does not encode.
    pub fn in_session(answer: Answer<'_, R>, session: &Session) -> Result<Self, ProveError>
    where
        R: Rulebook<System = NymAuthSystem>,
    {
        let (pair, attestation, seed) = answer.into_parts();
        let pseudonym_item = pair.pseudonym();
        let session_transcript = SessionTranscript::new(session.handover.session_transcript());
        let data_to_sign = device_signing_input(
            &session_transcript,
            &DocType::new(R::DOCTYPE),
            &DeviceNameSpaces::empty(),
        );
        let (earliest, cutoff) = pair.bounds().dates().map_err(|Unencodable| {
            ProveError::NotUsable(PairRefusal::Unsupported(Unsupported::AgeBounds))
        })?;
        let verifier_input = R::verifier_input(pseudonym_item.pseudonym, &session.verifier_id);
        let statement = Statement {
            system: pair.spec().tag,
            proof_backend: pair.backend().clone(),
            issuer: attestation.tested().signer().clone(),
            proof_time: attestation.tested().proof_time(),
            earliest,
            cutoff,
            verifier_input,
            session_transcript,
            challenge_digest: data_to_sign.digest(),
        };
        let pseudonym = R::pseudonym_value(
            pseudonym_item.pseudonym,
            seed.secret_seed(),
            &verifier_input,
        );
        let option = pair.option();
        let results = results(option.query(), option.option(), &pseudonym);
        Ok(Self {
            statement,
            spec: pair.spec(),
            attestation,
            seed,
            data_to_sign,
            req_set: option.option().req_set(),
            results,
            pseudonym,
        })
    }

    /// The data the device key signs with ES256: the COSE `Sig_structure` of Section 5.
    #[must_use]
    pub fn data_to_sign(&self) -> &siros_mdoc::SigStructure {
        &self.data_to_sign
    }

    /// The statement the proof establishes.
    #[must_use]
    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    /// The pseudonym the derivation gives for the session.
    #[must_use]
    pub fn pseudonym(&self) -> &PseudonymValue {
        &self.pseudonym
    }

    /// The prover's job, once the device signature verifies under the MSO's device key. The
    /// rulebook's [`Rulebook::job`] closure assembles its witness instances — the usable
    /// attestation and the opened seed — into the job the prover interface carries.
    ///
    /// # Errors
    ///
    /// `device_binding` for a signature that does not verify.
    pub fn job(&self, device_signature: &Es256Signature) -> Result<ProofJob, ProveError> {
        let device_key = self.attestation.tested().parts().device_key;
        if !es256_verifies(&device_key, self.data_to_sign.as_bytes(), device_signature) {
            return Err(ProveError::Rejected(vec![ZkpError::Credential(
                CredentialCode::DeviceBinding,
            )]));
        }
        Ok(R::job(
            self.attestation.tested().attestation(),
            self.attestation.tested().signer(),
            self.attestation.tested().proof_time(),
            self.attestation.issuer(),
            self.seed.secret_seed(),
            self.statement.clone(),
            *device_signature,
        ))
    }

    /// The presentation of the prover's output (`zkp_req`, Section 4, and the proof
    /// backends' `Proof`).
    ///
    /// # Errors
    ///
    /// [`ProveError::PseudonymMismatch`] when the prover's pseudonym is not the derivation's,
    /// and [`ProveError::ZkProofLength`] for a `zk_proof` the backend would refuse.
    pub fn assemble(&self, output: &ProofOutput) -> Result<ZkpPresentation, ProveError> {
        if output.pseudonym != self.pseudonym {
            return Err(ProveError::PseudonymMismatch);
        }
        if !self.spec.admits_zk_proof(&output.zk_proof) {
            return Err(ProveError::ZkProofLength);
        }
        let envelope = ProofEnvelope {
            inputs: vec![
                (
                    R::issuer_key_set(),
                    Cbor::Array(vec![Cbor::Bytes(
                        self.statement.issuer.certificate().der().to_vec(),
                    )]),
                ),
                (
                    R::proof_time_input(),
                    Cbor::Tag(
                        0,
                        Box::new(Cbor::Text(self.statement.proof_time.to_string())),
                    ),
                ),
            ],
            zk_proof: output.zk_proof.clone(),
        };
        Ok(ZkpPresentation {
            system_id: self.statement.system.id(),
            proof_backend: self.statement.proof_backend.clone(),
            req_set: self.req_set,
            proof: envelope.encode(),
            results: self.results.clone(),
        })
    }

    /// The job, the prover and `assemble`, for a host that links a prover.
    ///
    /// # Errors
    ///
    /// [`ProveError`]: the device signature, the prover's failure, or its output.
    pub fn prove(
        &self,
        device_signature: &Es256Signature,
        prover: &dyn NymAuthProver,
    ) -> Result<ZkpPresentation, ProveError> {
        let job = self.job(device_signature)?;
        let output = prover.prove(&job).map_err(|failure| match failure {
            ProverFailure::CredentialForm => {
                ProveError::Rejected(vec![ZkpError::Credential(CredentialCode::CredentialForm)])
            }
            ProverFailure::Cancelled | ProverFailure::Unavailable | ProverFailure::Failed => {
                ProveError::Prover(failure)
            }
        })?;
        self.assemble(&output)
    }
}

/// `results`: the pseudonym under its handle, `true` under the handle of a function without
/// a result (`zkp_req`, Section 3).
fn results<R: Rulebook + ?Sized>(
    query: &Query<R>,
    option: &QueryOption,
    pseudonym: &PseudonymValue,
) -> Vec<(ResultKey, Cbor)> {
    query
        .option_items(option)
        .filter_map(|(_, item)| {
            let value = match item {
                super::grammar::Item::Pseudonym { .. } => {
                    Cbor::Bytes(pseudonym.as_bytes().to_vec())
                }
                super::grammar::Item::AgeCheck { .. } => Cbor::Bool(true),
            };
            item.ret().map(|handle| (ResultKey::from(handle), value))
        })
        .collect()
}
