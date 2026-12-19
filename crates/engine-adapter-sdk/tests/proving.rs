//! The wire of an app's `zkp_req` prover through the SDK's exports. The oracles: nym_auth 0.7's
//! vectors (the public rulebook's `test-vectors/nym_auth_v0.7/`), and siros-zkp-catalogues' own
//! reading and writing of the wire (`ProofJob::decode`, `ProofAnswer::encode`), byte for byte.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use engine_adapter_sdk::proving::{
    decode_proof_job, encode_proof_answer, ProofAnswer, ProofWireError, ProverRefusal,
};
use siros_openid4vp::cbor::{self, Value as Cbor};
use siros_zkp_catalogues::attestation::Opening;
use siros_zkp_catalogues::prover::{ProofJob, ProverFailure};
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::testing::v07::{item_vectors, prepared07, query07, vectors, Channel07};
use siros_zkp_catalogues::testing::TestProver;
use siros_zkp_catalogues::wire;

/// Catches an export that reads a job or writes an answer otherwise than the wire: each 0.7
/// vector's job in each session decodes to the values siros-zkp-catalogues reads, the vector's
/// seed and credential among them, and the answer encodes to its bytes.
#[test]
fn the_vectors_job_and_answer_cross_the_exports_as_the_wire_holds_them() {
    for vector in vectors()
        .into_iter()
        .chain(item_vectors())
        .chain(vectors().map(|v| v.v2()))
        .chain(item_vectors().map(|v| v.v2()))
        .chain(vectors().map(|v| v.age_only()))
        .chain(item_vectors().map(|v| v.without_psc().age_only()))
    {
        let query = vector.query(Some("16+"));
        for channel in [Channel07::Redirect, Channel07::DcApi] {
            let row = format!("{} {channel:?}", vector.name);
            let job = prepared07(&vector, &query, channel)
                .expect("prepares")
                .job(&vector.device_signature(channel))
                .expect("the job")
                .encode()
                .expect("encodes");

            let exported = decode_proof_job(job.clone()).unwrap_or_else(|e| panic!("{row}: {e}"));
            let internal = ProofJob::<NymAuthRulebook>::decode(&job).expect("decodes");
            let statement = internal.statement();
            assert_eq!(
                exported.secret_seed,
                vector.secret_seed(),
                "{row}: the vector's seed"
            );
            // privatedata-spec 5A.2: a Secret Value is never logged.
            let text = format!("{exported:?}");
            assert!(
                !text.contains(&format!("{:?}", exported.secret_seed)),
                "{row}: the Debug text holds no seed"
            );
            assert_eq!(
                exported.issuer_signed,
                URL_SAFE_NO_PAD.decode(vector.data()).expect("base64url"),
                "{row}: the vector's credential"
            );
            assert_eq!(
                exported.proof_time,
                vector.proof_time().to_string(),
                "{row}: the vector's T"
            );
            let internal_birth = match internal.opening() {
                Opening::Ssc => None,
                Opening::Bsc(birth_date) => Some(birth_date.as_bytes().to_vec()),
            };
            assert_eq!(
                (
                    exported.system_id.as_str(),
                    exported.proof_backend.as_str(),
                    exported.issuer_certificate.as_slice(),
                    exported.earliest.clone(),
                    exported.cutoff.clone(),
                    exported.verifier_input.as_deref(),
                    exported.session_transcript.as_slice(),
                    exported.challenge_digest.as_slice(),
                    exported.birth_date.clone(),
                    exported.device_signature.as_slice(),
                ),
                (
                    statement.system().id().as_str(),
                    statement.proof_backend().as_str(),
                    statement.issuer().certificate().der(),
                    statement.earliest().map(|date| date.to_string()),
                    statement.cutoff().map(|date| date.to_string()),
                    statement
                        .verifier_input()
                        .map(|input| input.as_bytes().as_slice()),
                    statement.session_transcript().as_bytes(),
                    statement.challenge_digest().as_bytes(),
                    internal_birth,
                    internal.device_signature().as_bytes(),
                ),
                "{row}: the wire's values"
            );
            assert!(
                exported.birth_date.is_some(),
                "{row}: 0.7's bsc opens a birth date"
            );

            let answer = wire::ProofAnswer::of(&job, &TestProver { fail: None })
                .encode()
                .expect("encodes");
            let wire::ProofAnswer::Proved(output) =
                wire::ProofAnswer::decode(&answer).expect("an answer")
            else {
                panic!("{row}: the test prover proves")
            };
            let zk_proof = output.zk_proof.as_bytes().to_vec();
            let proved = match output.pseudonym {
                Some(nym) => ProofAnswer::Proved {
                    zk_proof,
                    pseudonym: nym.as_bytes().to_vec(),
                },
                None => ProofAnswer::AgeProved { zk_proof },
            };
            assert_eq!(
                encode_proof_answer(proved),
                Ok(answer),
                "{row}: the proof's answer, byte for byte"
            );
        }
    }
}

/// Catches a refusal written under another code, a refusal of an unreadable job other than the
/// one siros-zkp-catalogues answers, and a pseudonym of another length than 32 bytes on the
/// wire.
#[test]
fn refusals_cross_the_exports_as_the_wire_holds_them() {
    let refusals = [
        (ProverRefusal::CredentialForm, ProverFailure::CredentialForm),
        (ProverRefusal::Cancelled, ProverFailure::Cancelled),
        (ProverRefusal::Unavailable, ProverFailure::Unavailable),
        (ProverRefusal::Failed, ProverFailure::Failed),
    ];
    for (refusal, failure) in refusals {
        assert_eq!(
            encode_proof_answer(ProofAnswer::Refused { refusal }),
            Ok(wire::ProofAnswer::Refused(failure)
                .encode()
                .expect("encodes")),
            "{}",
            failure.code()
        );
    }

    let vector = &vectors()[0];
    let job = prepared07(vector, &query07(Some("13-17")), Channel07::Redirect)
        .expect("prepares")
        .job(&vector.device_signature(Channel07::Redirect))
        .expect("the job")
        .encode()
        .expect("encodes");
    let Cbor::Map(members) = cbor::decode(&job).expect("CBOR") else {
        panic!("the job is a map")
    };
    let mut inverted = members.clone();
    for (key, value) in &mut inverted {
        match key.as_text() {
            Some("earliest") => *value = Cbor::Text("2008-05-02".into()),
            Some("cutoff") => *value = Cbor::Text("2008-05-01".into()),
            _ => {}
        }
    }
    let invalid = cbor::encode_deterministic(&Cbor::Map(inverted)).expect("encodes");
    assert!(matches!(
        ProofJob::<NymAuthRulebook>::decode(&invalid),
        Err(wire::JobUnread::Time)
    ));
    assert!(matches!(
        decode_proof_job(invalid),
        Err(ProofWireError::JobUnread { .. })
    ));

    // The job's device signature replaced by the other session's: a signature over no data
    // this job's session gives.
    let other = vector
        .device_signature(Channel07::DcApi)
        .as_bytes()
        .to_vec();
    let members = members
        .into_iter()
        .map(|(key, value)| match key.as_text() {
            Some("device_signature") => (key, Cbor::Bytes(other.clone())),
            _ => (key, value),
        })
        .collect();
    let job = cbor::encode_deterministic(&Cbor::Map(members)).expect("encodes");
    let wire::ProofAnswer::Refused(expected) =
        wire::ProofAnswer::of(&job, &TestProver { fail: None })
    else {
        panic!("a job whose signature is another session's proves nothing")
    };
    match decode_proof_job(job) {
        Err(ProofWireError::JobUnread { refusal, .. }) => {
            assert_eq!(ProverFailure::from(refusal), expected);
        }
        other => panic!("a job whose signature is another session's reads: {other:?}"),
    }

    assert_eq!(
        encode_proof_answer(ProofAnswer::Proved {
            zk_proof: vec![1, 2, 3],
            pseudonym: vec![0; 31],
        }),
        Err(ProofWireError::PseudonymLength { length: 31 })
    );
}

/// A single unverifiable opening rejects a whole issuance, including siblings
/// which would have passed on their own (privatedata §5A.2).
#[test]
fn protected_delivery_stays_bound_to_every_issued_copy() {
    use engine_adapter_sdk::receipt::{
        checked_proof_openings, proof_seed, IssuedBatch, IssuedInstance, ProtectedMetadata,
    };
    let fixed = &vectors()[0];
    let entries = serde_json::json!([{
        "type":"commitment", "alg":"aes-128",
        "value_digest":{"namespace":"eu.nym_auth.v1","digest_id":0},
        "opening": URL_SAFE_NO_PAD.encode(fixed.secret_seed())
    }])
    .to_string();
    let batch = || IssuedBatch {
        credential_configuration_id: "nym".into(),
        format: "mso_mdoc".into(),
        configuration: None,
        response: None,
        credentials: (0..2)
            .map(|_| IssuedInstance {
                data: fixed.data(),
                auxiliary_data: None,
            })
            .collect(),
        proof_keys: vec![],
        protected: ProtectedMetadata {
            encrypted: true,
            auxiliary_data: Some(entries.clone()),
            secret_seed: None,
        },
    };
    let expected = vec![Some(entries.clone()); 2];
    assert_eq!(checked_proof_openings(batch()).unwrap(), expected);
    assert_eq!(
        proof_seed(fixed.data(), entries.clone()).unwrap(),
        fixed.secret_seed()
    );
    let mut plain = batch();
    plain.protected.encrypted = false;
    assert!(checked_proof_openings(plain).is_err());
    let mut wrong_layout = batch();
    wrong_layout.credentials[1].data = item_vectors()[2].data();
    assert!(checked_proof_openings(wrong_layout).is_err());
    let mut ambiguous = batch();
    ambiguous.credentials[1].auxiliary_data = Some(entries.clone());
    assert!(checked_proof_openings(ambiguous).is_err());
    let mut individual = batch();
    individual.credentials[0].auxiliary_data = individual.protected.auxiliary_data.take();
    assert!(checked_proof_openings(individual).is_err());
    let mut individual = batch();
    individual.protected.auxiliary_data = None;
    for copy in &mut individual.credentials {
        copy.auxiliary_data = Some(entries.clone());
    }
    assert_eq!(checked_proof_openings(individual).unwrap(), expected);
}
