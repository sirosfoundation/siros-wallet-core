//! The presentation flow: the statement of an answer in the session (the derivation
//! closures' values), the data the device key signs, the prover's job and the assembled
//! presentation (system rulebooks, Section 7; `zkp_req`, Section 4) — the last phases of
//! the standard pattern (derivation → proof).
//!
//! The pattern builds the statement from the flow's own parts and the rulebook's
//! derivations ([`Rulebook::verifier_input`], [`Rulebook::pseudonym_value`]); the
//! [`Rulebook::job`] closure assembles the prover interface's job from the rulebook's
//! witness instances. The prover itself stays outside (a host implements
//! [`Prover`] for the rulebook).

use std::fmt;

use crate::signature::Signature;
use siros_mdoc::stored::DocType;
use siros_openid4vp::cbor::Value as Cbor;
use siros_zkp_req::{ReqSetIndex, ResultKey, ZkpPresentation};

use crate::presenter::{check_device, option_results, ProveError, Session};
use crate::prover::{ProofJob, ProofOutput, Prover, Statement};
use crate::verifier_id::PseudonymValue;

use super::answer::Answer;
use super::systems::SystemSpec;
use super::witness::{Opened, Usable};
use super::Rulebook;

/// A presentation ready for the device signature, then for the prover: the statement the
/// derivation closures give, the data the device key signs, and the results.
pub struct Prepared<R: Rulebook + ?Sized> {
    statement: Statement<R::System>,
    attestation: Usable<R>,
    seed: Opened,
    data_to_sign: siros_mdoc::stored::SigStructure,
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
    pub fn in_session(answer: Answer<'_, R>, session: &Session) -> Result<Self, ProveError> {
        let (pair, attestation, seed) = answer.into_parts();
        let pseudonym_item = pair.pseudonym();
        let verifier_input = R::verifier_input(pseudonym_item.pseudonym, &session.verifier_id);
        let (statement, data_to_sign) = Statement::for_mdoc(
            (pair.spec().tag, pair.backend()),
            attestation.tested().signer(),
            attestation.tested().proof_time(),
            pair.bounds(),
            Some(verifier_input),
            session,
            &DocType::new(R::DOCTYPE),
        )?;
        let pseudonym = R::pseudonym_value(
            pseudonym_item.pseudonym,
            seed.secret_seed(),
            &verifier_input,
        );
        let option = pair.option();
        let results = option_results(
            option.query().query(),
            option.option(),
            Some((pseudonym_item.index, &pseudonym)),
        );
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
    pub fn data_to_sign(&self) -> &siros_mdoc::stored::SigStructure {
        &self.data_to_sign
    }

    /// The statement the proof establishes.
    #[must_use]
    pub fn statement(&self) -> &Statement<R::System> {
        &self.statement
    }

    /// The pseudonym the derivation gives for the session.
    #[must_use]
    pub fn pseudonym(&self) -> &PseudonymValue {
        &self.pseudonym
    }

    /// The prover's job, once the device signature verifies under the MSO's device key. The
    /// rulebook's [`Rulebook::job`] closure assembles its witness instances — its typed
    /// attestation and the opened seed — into the job the prover interface carries.
    ///
    /// # Errors
    ///
    /// `device_binding` for a signature that does not verify.
    pub fn job(&self, device_signature: &Signature) -> Result<ProofJob<R>, ProveError> {
        let device_key = &self.attestation.tested().parts().device_key;
        check_device(device_key, &self.data_to_sign, device_signature)?;
        Ok(R::job(
            self.attestation.tested().attestation(),
            self.seed.secret_seed(),
            self.statement.clone(),
            device_signature.clone(),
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
        self.statement.presentation::<R>(
            self.spec.id.clone(),
            self.req_set,
            &self.results,
            Some(&self.pseudonym),
            output,
            |proof| self.spec.admits_zk_proof(proof),
        )
    }

    /// The job, the prover and `assemble`, for a host that links a prover.
    ///
    /// # Errors
    ///
    /// [`ProveError`]: the device signature, the prover's failure, or its output.
    pub fn prove(
        &self,
        device_signature: &Signature,
        prover: &dyn Prover<R>,
    ) -> Result<ZkpPresentation, ProveError> {
        let job = self.job(device_signature)?;
        let output = prover.prove(&job)?;
        self.assemble(&output)
    }
}
