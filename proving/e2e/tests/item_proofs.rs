//! nym_auth 0.7's item layout against its published circuits
//! (`systems/longfellow-nym_auth-0.7-item.md`; the public rulebook's
//! `test-vectors/nym_auth_v0.7_item/statements.json`, the reference statement's 24 instances).
//!
//! The oracle is the reference statement and the circuits of Section 8. Each instance gives the
//! prover's values: S, I_b, I_p, the positions, the opening, y and both signatures. The witness
//! program builds the input vectors of Section 7.1 from them alone, and each circuit judges its
//! vector:
//!
//! - an honest instance and a non-vector satisfy both circuits, prove and verify, with the
//!   instance's pseudonym;
//! - a cheat satisfies no circuit that its check belongs to: checks 2 to 9 live in the hash
//!   circuit, check 10 in the signature circuit. The other circuit accepts its vector, so the
//!   refusal comes from the cheat's check. The prover gets `Unsatisfied` for that circuit.
//!
//! The honest item-layout vectors also present through the wallet's chain: the job and the
//! answer on the wire, the item prover, and the Verifier's checks. Section 4.1: "Nothing public
//! depends on the positions". So the presentations of `item_iso` and `item_reordered` have the
//! same shape, and their proofs the same length less the Merkle nodes the transcript chooses.
//!
//! Slow, so ignored. `proving/scripts/fetch-artifacts.sh`, then
//! `cargo test --release --manifest-path proving/Cargo.toml --test item_proofs -- --ignored`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use runtime_algebra::gf2_128::Gf2_128Field;
use runtime_algebra::p256::P256Field;
use serde_json::Value;
use siros_openid4vp::cbor::Value as Cbor;
use siros_zkp_backend_longfellow::v07::{
    CircuitName, Circuits, PrivateInputs, ProofShape, ProveError, V07ItemProver, V07ItemVerifier,
    V07Layout,
};
use siros_zkp_backend_longfellow::witness::bits::BitString;
use siros_zkp_backend_longfellow::witness::digits::TIME_EXCESS;
use siros_zkp_backend_longfellow::witness::item::{
    count_hints, group, length_parts, length_parts_range, ItemParts, ItemWitness, Message,
    Positions, ITEM_BLOCKS, S_BLOCKS,
};
use siros_zkp_backend_longfellow::witness::mac::{Challenge, LinkedValues, MacKeys};
use siros_zkp_backend_longfellow::witness::plucker::pack;
use siros_zkp_backend_longfellow::witness::sha256::{compress_blocks, ChainingValue};
use siros_zkp_backend_longfellow::witness::statement::{StatementValues, V07Statement};
use siros_zkp_backend_longfellow::witness::{CircuitFields, HashInput, SignatureInput};
use siros_zkp_catalogues::artifact::Pinned;
use siros_zkp_catalogues::attestation::DocumentSigner;
use siros_zkp_catalogues::date::{Date, DateTime};
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::system::V07_ITEM_ARTIFACT;
use siros_zkp_catalogues::testing::v07::{item_vectors, prepared07, unhex, Channel07};
use siros_zkp_catalogues::verifier_id::PseudonymValue;
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_catalogues::wire::ProofAnswer;
use siros_zkp_req::{ProofEnvelope, ZkProof, ZkpPresentation};

fn artifact() -> Pinned {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../artifacts/longfellow-v07-item/nym_auth_mdoc_v07_item.lfa2.zst");
    let bytes = std::fs::read(&file).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; run proving/scripts/fetch-artifacts.sh",
            file.display()
        )
    });
    Pinned::check(&V07_ITEM_ARTIFACT.compressed, bytes).unwrap()
}

fn instances() -> Vec<Value> {
    let statements: Value = serde_json::from_str(include_str!(
        "../../../crates/siros-zkp-catalogues/tests/vectors/nym_auth_v0.7_item/statements.json"
    ))
    .unwrap();
    statements["instances"].as_array().unwrap().clone()
}

fn text<'v>(value: &'v Value, pointer: &str) -> &'v str {
    value
        .pointer(pointer)
        .unwrap_or_else(|| panic!("no {pointer}"))
        .as_str()
        .unwrap()
}

fn bytes<const N: usize>(value: &Value, pointer: &str) -> [u8; N] {
    unhex(text(value, pointer)).try_into().unwrap()
}

/// One instance's values, owned.
struct Instance {
    name: String,
    outcome: String,
    check: Option<String>,
    statement: V07Statement,
    pseudonym: [u8; 32],
    sig_structure: Vec<u8>,
    /// The bytes after S that the prover appended (`read_beyond_sig_structure`).
    appended: Vec<u8>,
    bsc_item: Vec<u8>,
    psc_item: Vec<u8>,
    positions: Positions,
    secret_seed: [u8; 16],
    birth_date: [u8; 10],
    device_y: [u8; 32],
    issuer_signature: [u8; 64],
    device_signature: [u8; 64],
}

impl Instance {
    fn of(json: &Value) -> Self {
        let public = &json["public"];
        let witness = &json["witness"];
        let date = |pointer: &str| {
            public
                .pointer(pointer)
                .unwrap()
                .as_str()
                .map(|text| Date::parse(text).unwrap())
        };
        let issuer = DocumentSigner::parse(&unhex(text(public, "/issuer_certificate"))).unwrap();
        let statement = V07Statement::of(&StatementValues {
            proof_time: DateTime::parse(text(public, "/proof_time")).unwrap(),
            earliest: date("/E"),
            cutoff: date("/C"),
            aes_block: bytes(public, "/H"),
            issuer: &issuer,
            e2: bytes(public, "/e2"),
        })
        .unwrap();
        let length = witness["sig_structure_length"].as_u64().unwrap() as usize;
        let mut sig_structure = unhex(text(witness, "/sig_structure"));
        let appended = sig_structure.split_off(length);
        let position = |name: &str| witness["positions"][name].as_u64().unwrap() as usize;
        Self {
            name: text(json, "/name").to_owned(),
            outcome: text(json, "/expected/outcome").to_owned(),
            check: json["expected"]["check"].as_str().map(str::to_owned),
            statement,
            pseudonym: bytes(public, "/pseudonym"),
            sig_structure,
            appended,
            bsc_item: unhex(text(witness, "/bsc_item")),
            psc_item: unhex(text(witness, "/psc_item")),
            positions: Positions {
                bsc_digest: position("bsc_digest"),
                psc_digest: position("psc_digest"),
                device_key_x: position("device_key_x"),
                valid_from: position("validFrom"),
                valid_until: position("validUntil"),
                bsc_identifier: position("bsc_identifier"),
                bsc_value: position("bsc_value"),
                psc_identifier: position("psc_identifier"),
            },
            secret_seed: bytes(witness, "/secret_seed"),
            birth_date: text(witness, "/birth_date").as_bytes().try_into().unwrap(),
            device_y: bytes(witness, "/device_key_y"),
            issuer_signature: bytes(witness, "/issuer_signature"),
            device_signature: bytes(witness, "/device_signature"),
        }
    }

    fn parts(&self) -> ItemParts<'_> {
        ItemParts {
            sig_structure: &self.sig_structure,
            bsc_item: &self.bsc_item,
            psc_item: &self.psc_item,
            positions: self.positions,
            secret_seed: &self.secret_seed,
            birth_date: &self.birth_date,
            device_y: &self.device_y,
            issuer_signature: &self.issuer_signature,
            device_signature: &self.device_signature,
        }
    }

    fn build(&self, fields: &CircuitFields) -> ItemWitness {
        ItemWitness::build(fields, &self.statement, &self.parts())
            .unwrap_or_else(|e| panic!("{}: no witness: {e:?}", self.name))
    }
}

/// A witness whose hash circuit's private inputs the test rewrites: the prover chooses every
/// value of Section 7.1.
struct Spliced<'w> {
    witness: &'w ItemWitness,
    splices: Vec<(usize, Vec<HashInput>)>,
}

impl PrivateInputs for Spliced<'_> {
    fn hash_private(&self, field: &Gf2_128Field, keys: &MacKeys) -> Vec<HashInput> {
        let mut inputs = self.witness.hash_private(field, keys);
        for (at, values) in &self.splices {
            inputs.splice(*at..*at + values.len(), values.iter().copied());
        }
        inputs
    }

    fn sig_private(&self, field: &P256Field, keys: &MacKeys) -> Vec<SignatureInput> {
        self.witness.sig_private(field, keys)
    }

    fn linked(&self) -> &LinkedValues {
        self.witness.linked()
    }

    fn pseudonym(&self) -> &[u8; 32] {
        self.witness.pseudonym()
    }
}

/// Each circuit's verdict on a witness: its evaluation under fixed MAC keys and a fixed
/// challenge, the first step of the ZK prover. The tags hold for any challenge, so the MAC
/// checks pass, and an unsatisfied circuit refuses for the witness alone.
struct Judge {
    fields: CircuitFields,
    circuits: Circuits,
}

/// A circuit's verdict: `Ok`, or the evaluator's reason without the value it found.
type Verdict = Result<(), String>;

impl Judge {
    fn new(archive: &Pinned) -> Self {
        Self {
            fields: CircuitFields::new(),
            circuits: Circuits::load(V07Layout::Item, archive).unwrap(),
        }
    }

    fn verdicts(&self, statement: &V07Statement, witness: &dyn PrivateInputs) -> [Verdict; 2] {
        let (gf2, p256) = (self.fields.gf2(), self.fields.p256());
        let keys = MacKeys::from_le_bytes([[0x11; 16], [0x22; 16], [0x33; 16], [0x44; 16]]);
        let c = Challenge::from_le_bytes([0x5a; 16]);
        let tags = keys.tags(gf2, witness.linked(), &c);
        let mut hash = statement.hash_public(gf2, witness.pseudonym(), &c, &tags);
        hash.extend(witness.hash_private(gf2, &keys));
        let mut sig = statement.sig_public(p256, &c, &tags).unwrap();
        sig.extend(witness.sig_private(p256, &keys));
        let reason = |e: String| e.split(':').next().unwrap_or_default().to_owned();
        [
            runtime_sumcheck::eval_circuit(hash, &self.circuits.hash, gf2)
                .map(|_| ())
                .map_err(reason),
            runtime_sumcheck::eval_circuit(sig, &self.circuits.sig, p256)
                .map(|_| ())
                .map_err(reason),
        ]
    }
}

/// The circuit that holds the instance's check (Section 4.1): check 10 is the signature
/// circuit's, checks 2 to 9 the hash circuit's.
fn refusing_circuit(check: &str) -> CircuitName {
    match check {
        "device_signature" => CircuitName::Signature,
        "bounds"
        | "bsc_digest"
        | "bsc_identifier_count"
        | "bsc_identifier"
        | "psc_digest"
        | "psc_identifier"
        | "validFrom_label"
        | "validUntil_label" => CircuitName::Hash,
        other => panic!("no check {other}"),
    }
}

#[test]
#[ignore = "real proofs: run with --release after proving/scripts/fetch-artifacts.sh"]
fn the_instances_meet_the_reference_statement() {
    let archive = artifact();
    let judge = Judge::new(&archive);
    let prover = V07ItemProver::load(&archive).unwrap();
    let verifier = V07ItemVerifier::load(&archive).unwrap();
    let fields = CircuitFields::new();
    let mut proofs = Vec::new();
    let mut refused = 0;
    for json in instances() {
        let instance = Instance::of(&json);
        let name = instance.name.as_str();
        let witness = instance.build(&fields);
        let [hash, sig] = judge.verdicts(&instance.statement, &witness);
        println!("{name}: hash {hash:?}, signature {sig:?}");
        match instance.outcome.as_str() {
            "accept" => {
                assert_eq!((&hash, &sig), (&Ok(()), &Ok(())), "{name}");
                assert_eq!(witness.pseudonym(), &instance.pseudonym, "{name}");
                if name.starts_with("honest_") {
                    ItemWitness::check(&fields, &instance.statement, &instance.parts())
                        .unwrap_or_else(|e| panic!("{name}: the prover's tests: {e:?}"));
                }
                let zk_proof = prover
                    .prove_witness(&instance.statement, &witness)
                    .unwrap_or_else(|e| panic!("{name}: {e:?}"));
                let pseudonym = PseudonymValue::new(instance.pseudonym);
                verifier
                    .verify_statement(&instance.statement, &pseudonym, &zk_proof)
                    .unwrap_or_else(|e| panic!("{name}: the Verifier refuses: {e:?}"));
                proofs.push(zk_proof);
            }
            "refuse" => {
                let check = instance.check.as_deref().unwrap();
                let refusing = refusing_circuit(check);
                let expected = match refusing {
                    CircuitName::Hash => (hash.is_err(), sig.is_ok()),
                    CircuitName::Signature => (sig.is_err(), hash.is_ok()),
                };
                assert_eq!(expected, (true, true), "{name}: check {check}");
                assert_eq!(
                    prover
                        .prove_witness(&instance.statement, &witness)
                        .map(|_| ()),
                    Err(ProveError::Unsatisfied(refusing)),
                    "{name}"
                );
                refused += 1;
            }
            other => panic!("{name}: outcome {other}"),
        }
    }
    // Section 4.3: 3 honest instances and 10 non-vectors accepted, 11 cheats refused.
    assert_eq!((proofs.len(), refused), (13, 11));
    same_shape(&verifier, &proofs);
}

/// Section 4.1: "Nothing public depends on the positions, or on the lengths of S, I_b and I_p."
/// Each proof has the same length less its Merkle nodes, and the same entries in the subfield.
fn same_shape(verifier: &V07ItemVerifier, proofs: &[ZkProof]) {
    let shapes: Vec<(usize, ProofShape)> = proofs
        .iter()
        .map(|zk_proof| {
            let shape = verifier.shape(zk_proof).unwrap();
            let fixed = shape
                .fixed_len(zk_proof)
                .expect("a proof longer than its nodes");
            println!(
                "zk_proof {} bytes, {fixed} without its Merkle nodes {:?}",
                zk_proof.as_bytes().len(),
                shape.merkle_nodes
            );
            (fixed, shape)
        })
        .collect();
    assert!(
        shapes.windows(2).all(|pair| pair[0].0 == pair[1].0
            && pair[0].1.subfield_entries == pair[1].1.subfield_entries),
        "{shapes:?}"
    );
}

/// The instance named `name`, as JSON.
fn instance_json(name: &str) -> Value {
    instances()
        .into_iter()
        .find(|instance| instance["name"] == name)
        .unwrap_or_else(|| panic!("no instance {name}"))
}

/// The hash-circuit elements of `bits`.
fn elements(fields: &CircuitFields, bits: &BitString) -> Vec<HashInput> {
    bits.elements(fields.gf2())
}

/// The hash circuit's inputs for S's buffer and traces, when the prover writes `buffer`:
/// the buffer's bits in group H2, and the traces of its 128 blocks at the start of group H10.
fn s_buffer_splices(fields: &CircuitFields, buffer: &[u8]) -> Vec<(usize, Vec<HashInput>)> {
    let mut bits = BitString::with_capacity(buffer.len() * 8);
    bits.push_bytes(buffer);
    let mut traces = BitString::with_capacity(S_BLOCKS * 5_888);
    for compression in compress_blocks(ChainingValue::INITIAL, buffer.as_chunks::<64>().0) {
        compression.push_trace(&mut traces);
    }
    vec![
        (
            group::S.start + length_parts_range(S_BLOCKS).end,
            elements(fields, &bits),
        ),
        (group::TRACES.start, pack(fields.gf2(), &traces).unwrap()),
    ]
}

/// Vector D (`count_over_whole_item`, Section 4.3). The portrait item puts the holder's value,
/// `'elementIdentifier' 63 'bsc'` and a commitment, before the issuer's key, which starts at
/// byte 81 of the 159-byte item. A witness that declares the first 81 bytes as I_b and hashes
/// all 159 finds one occurrence over the declared bytes. The circuit counts over exactly the
/// hashed bytes, so no declaration gives an accepting proof:
///
/// - the count over the 159 hashed bytes finds two occurrences;
/// - 81 bytes declared in the length parts and the hints, 159 hashed;
/// - the hints over 81 bytes, the length parts and the count over 159.
///
/// The control splices the helpers' values of `honest_pid`'s true length at the same offsets, and
/// the circuits accept it. So the offsets and the helpers are those of Section 7.1.
#[test]
#[ignore = "real proofs: run with --release after proving/scripts/fetch-artifacts.sh"]
fn vector_d_has_no_accepting_proof() {
    let archive = artifact();
    let judge = Judge::new(&archive);
    let prover = V07ItemProver::load(&archive).unwrap();
    let fields = CircuitFields::new();
    let json = instance_json("count_over_whole_item");
    let circuit = &json["expected"]["circuit"];
    let declared = circuit["declared_bsc_item_length"].as_u64().unwrap() as usize;
    let hashed = circuit["hashed_bsc_item_length"].as_u64().unwrap() as usize;
    let instance = Instance::of(&json);
    assert_eq!(instance.bsc_item.len(), hashed);
    let witness = instance.build(&fields);
    let bsc_item = Message::new(&instance.bsc_item, ITEM_BLOCKS).unwrap();
    let q_b = instance.positions.bsc_identifier - 18;
    let declared_parts = (
        group::BSC_ITEM.start + length_parts_range(ITEM_BLOCKS).start,
        elements(&fields, &length_parts(declared, ITEM_BLOCKS)),
    );
    let declared_hints = (
        group::HINTS.start,
        count_hints(fields.gf2(), bsc_item.buffer(), declared, q_b).unwrap(),
    );
    let variants = [
        ("the count over the hashed bytes", vec![]),
        (
            "the declared length in the length parts and the hints",
            vec![declared_parts, declared_hints.clone()],
        ),
        ("the declared length in the hints", vec![declared_hints]),
    ];
    for (variant, splices) in variants {
        let spliced = Spliced {
            witness: &witness,
            splices,
        };
        let [hash, sig] = judge.verdicts(&instance.statement, &spliced);
        println!("count_over_whole_item, {variant}: hash {hash:?}, signature {sig:?}");
        assert!(hash.is_err() && sig.is_ok(), "{variant}");
        assert_eq!(
            prover
                .prove_witness(&instance.statement, &spliced)
                .map(|_| ()),
            Err(ProveError::Unsatisfied(CircuitName::Hash)),
            "{variant}"
        );
    }

    let control = Instance::of(&instance_json("honest_pid"));
    let control_witness = control.build(&fields);
    let control_item = Message::new(&control.bsc_item, ITEM_BLOCKS).unwrap();
    let spliced = Spliced {
        witness: &control_witness,
        splices: vec![
            (
                group::BSC_ITEM.start + length_parts_range(ITEM_BLOCKS).start,
                elements(&fields, &length_parts(control_item.len(), ITEM_BLOCKS)),
            ),
            (
                group::HINTS.start,
                count_hints(
                    fields.gf2(),
                    control_item.buffer(),
                    control_item.len(),
                    control.positions.bsc_identifier - 18,
                )
                .unwrap(),
            ),
        ],
    };
    assert_eq!(
        judge.verdicts(&control.statement, &spliced),
        [Ok(()), Ok(())],
        "the control"
    );
}

/// The value ν(t) of a date-time's 20 characters plus its excess, over the bytes' values
/// (Section 7.1, group H7).
fn nu(date: &[u8]) -> i128 {
    [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
        .iter()
        .fold(0, |value, at| value * 10 + i128::from(date[*at]))
}

/// `read_beyond_sig_structure` (check 2, Section 4.3): the prover appends a forged `validUntil`
/// after S and points p_u at it. The reads stay inside S, so no placement of the forged bytes
/// gives an accepting proof:
///
/// - at L, where the vector puts them, over S's padding;
/// - after block f = ⌊(L + 8)/64⌋, where no digest of S reaches.
///
/// The control puts the forged bytes after block f and reads the true `validUntil`: the
/// circuits accept it. So the read position alone refuses the second placement: check 2.
#[test]
#[ignore = "real proofs: run with --release after proving/scripts/fetch-artifacts.sh"]
fn a_read_after_s_has_no_accepting_proof() {
    let archive = artifact();
    let judge = Judge::new(&archive);
    let prover = V07ItemProver::load(&archive).unwrap();
    let fields = CircuitFields::new();
    let beyond = Instance::of(&instance_json("read_beyond_sig_structure"));
    let honest = Instance::of(&instance_json("honest_item_iso"));
    assert_eq!(beyond.sig_structure, honest.sig_structure);
    let forged = &beyond.appended;
    let len = beyond.sig_structure.len();
    assert_eq!(forged.len(), 13 + 20);
    let block_f = (len + 8) / 64;
    let past_f = (block_f + 2) * 64;
    let proof_time = text(
        &instance_json("read_beyond_sig_structure"),
        "/public/proof_time",
    )
    .bytes()
    .filter(u8::is_ascii_digit)
    .fold(0i128, |value, digit| value * 10 + i128::from(digit - b'0'));
    let tau = proof_time + i128::from(TIME_EXCESS);
    let rows = [
        ("at L, over the padding", &beyond, len, true),
        ("after block f", &beyond, past_f, true),
        (
            "after block f, the true validUntil read",
            &honest,
            past_f,
            false,
        ),
    ];
    for (placement, instance, at, read_forged) in rows {
        let mut parts = instance.parts();
        if read_forged {
            parts.positions.valid_until = at + 13;
        }
        let witness = ItemWitness::build(&fields, &instance.statement, &parts).unwrap();
        let mut buffer = Message::new(&instance.sig_structure, S_BLOCKS)
            .unwrap()
            .buffer()
            .to_vec();
        buffer[at..at + forged.len()].copy_from_slice(forged);
        let mut splices = s_buffer_splices(&fields, &buffer);
        if read_forged {
            let mut read = BitString::with_capacity(33 * 8);
            read.push_bytes(forged);
            splices.push((group::READS.start + 4 * 256, elements(&fields, &read)));
            let mut difference = BitString::with_capacity(47);
            let delta = (nu(&forged[13..]) - tau).rem_euclid(1 << 47);
            difference
                .push_low_bits(u64::try_from(delta).unwrap(), 47)
                .unwrap();
            splices.push((group::VALIDITY.start + 47, elements(&fields, &difference)));
        }
        let spliced = Spliced {
            witness: &witness,
            splices,
        };
        let [hash, sig] = judge.verdicts(&instance.statement, &spliced);
        println!("read_beyond_sig_structure, {placement}: hash {hash:?}, signature {sig:?}");
        if read_forged {
            assert!(hash.is_err() && sig.is_ok(), "{placement}");
            assert_eq!(
                prover
                    .prove_witness(&instance.statement, &spliced)
                    .map(|_| ()),
                Err(ProveError::Unsatisfied(CircuitName::Hash)),
                "{placement}"
            );
        } else {
            assert_eq!([hash, sig], [Ok(()), Ok(())], "{placement}");
        }
    }
}

/// The honest item-layout vectors through the wallet's chain, in both sessions: the job and the
/// answer on siros-zkp-catalogues' wire, the item prover, the presentation, and the Verifier's
/// checks against its own request. The device's `Sig_structure` is the vector's: it binds the
/// query's `docType` (Section 5). The pseudonym is the vector's known answer.
///
/// Layout independence: `item_iso` and `item_reordered` encode one credential's values in two
/// MSO layouts. In each session their presentations hold the same members and values, and their
/// lengths differ by the Merkle nodes of the proofs alone.
#[test]
#[ignore = "real proofs: run with --release after proving/scripts/fetch-artifacts.sh"]
fn the_item_vectors_present_through_the_wallet() {
    let archive = artifact();
    let prover = V07ItemProver::load(&archive).unwrap();
    let verifier = V07ItemVerifier::load(&archive).unwrap();
    let mut presented = Vec::new();
    for vector in item_vectors() {
        let query = vector.query(Some("13-17"));
        let metadata = vector.client_metadata();
        for channel in [Channel07::Redirect, Channel07::DcApi] {
            let label = format!("{} {channel:?}", vector.name);
            let prepared = prepared07(&vector, &query, channel).unwrap();
            assert_eq!(
                prepared.data_to_sign().as_bytes(),
                vector.device_sig_structure(channel),
                "{label}"
            );
            let job = prepared.job(&vector.device_signature(channel)).unwrap();
            let answer = ProofAnswer::of(&job.encode().unwrap(), &prover)
                .encode()
                .unwrap();
            let ProofAnswer::Proved(output) = ProofAnswer::decode(&answer).unwrap() else {
                panic!("{label}: the prover refused the job on the wire")
            };
            assert_eq!(
                output.pseudonym.as_ref().unwrap().as_bytes().as_slice(),
                vector.pseudonym(),
                "{label}"
            );
            let presentation = prepared.assemble(&output).unwrap().encode().unwrap();
            let anchors = [vector.trust_anchor()];
            let verified = verify(
                &VerifyInput {
                    query: &query,
                    client_metadata: &metadata,
                    session: &vector.session(channel),
                    presentation: &presentation,
                    now: DateTime::from_unix(vector.proof_time().unix() + 5).unwrap(),
                    tolerance: Tolerance::seconds(60, 600),
                    trust_anchors: &anchors,
                },
                &verifier,
            )
            .unwrap_or_else(|rejection| panic!("{label}: the Verifier refuses: {rejection}"));
            assert_eq!(
                verified.statement().system(),
                NymAuthSystem::LongfellowV07Item,
                "{label}"
            );
            assert!(
                verified
                    .results()
                    .iter()
                    .any(|(handle, value)| *handle == "nym"
                        && *value == Cbor::Bytes(vector.pseudonym())),
                "{label}"
            );
            println!(
                "{label}: presentation {} bytes, zk_proof {} bytes",
                presentation.len(),
                output.zk_proof.as_bytes().len()
            );
            presented.push((vector.name, channel, presentation));
        }
    }
    let proofs: Vec<ZkProof> = presented
        .iter()
        .map(|(_, _, presentation)| envelope(presentation).1.zk_proof)
        .collect();
    same_shape(&verifier, &proofs);
    for channel in [Channel07::Redirect, Channel07::DcApi] {
        let [iso, reordered] =
            ["vectors_item_iso.json", "vectors_item_reordered.json"].map(|name| {
                let (_, _, presentation) = presented
                    .iter()
                    .find(|(vector, at, _)| *vector == name && *at == channel)
                    .unwrap();
                presentation
            });
        let (iso_members, iso_envelope) = envelope(iso);
        let (reordered_members, reordered_envelope) = envelope(reordered);
        assert_eq!(iso_members, reordered_members, "{channel:?}");
        assert_eq!(
            iso_envelope.inputs, reordered_envelope.inputs,
            "{channel:?}"
        );
        let less_nodes = |presentation: &[u8], zk_proof: &ZkProof| {
            let shape = verifier.shape(zk_proof).unwrap();
            presentation.len() - ProofShape::NODE * shape.merkle_nodes.iter().sum::<usize>()
        };
        assert_eq!(
            less_nodes(iso, &iso_envelope.zk_proof),
            less_nodes(reordered, &reordered_envelope.zk_proof),
            "{channel:?}"
        );
    }
}

/// The members of a presentation but `proof`, and its proof envelope.
fn envelope(presentation: &[u8]) -> (Vec<String>, ProofEnvelope) {
    let decoded = ZkpPresentation::decode(presentation).unwrap();
    let members = vec![
        decoded.system_id.as_str().to_owned(),
        decoded.proof_backend.as_str().to_owned(),
        format!("{:?}", decoded.req_set),
        format!("{:?}", decoded.results),
    ];
    (members, ProofEnvelope::decode(&decoded.proof).unwrap())
}
