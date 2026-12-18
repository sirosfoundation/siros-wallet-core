//! nym_auth 0.7's item layout (`systems/longfellow-nym_auth-0.7-item.md`), on the wallet's side.
//! The oracle is the reference statement's instances (`test-vectors/nym_auth_v0.7_item/
//! statements.json`, from `verify_nym_auth_v07_item.py`): for each honest credential, S, I_b,
//! I_p and the positions of Section 4.1, the opening and the pseudonym.
//!
//! Layout independence: three credentials whose MSOs differ in encoding (member order, other
//! namespaces, another `docType`) give the same public values: the Document Signer, the opened
//! birth date and the pseudonym. Their positions differ, and stay in the private witness.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::Value;
use siros_mdoc::stored::StoredMdoc;
use siros_zkp_catalogues::attestation::{
    seed_opens, OpenedSeed, Opening, SecretSeed, SeedCheckError, SeedCommitment, SeedLocation,
    TestedAttestation, Unreadable,
};
use siros_zkp_catalogues::catalogue::Config;
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::layout::{Attested, Layout};
use siros_zkp_catalogues::testing::v07::{item_vectors, unhex, vectors};
use siros_zkp_catalogues::verifier_id::{
    aes_block, pseudonym_aes128, verifier_input, Intermediary, ProverInput, VerifierId,
};
use zeroize::Zeroizing;

fn statements() -> Value {
    serde_json::from_str(include_str!("vectors/nym_auth_v0.7_item/statements.json")).unwrap()
}

fn credential(name: &str) -> &'static [u8] {
    match name {
        "item_iso" => include_bytes!("vectors/nym_auth_v0.7_item/issuer_signed_item_iso.cbor"),
        "item_reordered" => {
            include_bytes!("vectors/nym_auth_v0.7_item/issuer_signed_item_reordered.cbor")
        }
        "pid" => include_bytes!("vectors/nym_auth_v0.7_item/issuer_signed_pid.cbor"),
        other => panic!("no credential {other}"),
    }
}

fn text<'v>(value: &'v Value, pointer: &str) -> &'v str {
    value.pointer(pointer).unwrap().as_str().unwrap()
}

#[test]
fn the_honest_credentials_give_the_reference_statement() {
    let statements = statements();
    let honest = ["honest_item_iso", "honest_item_reordered", "honest_pid"];
    let mut public = Vec::new();
    let mut positions = Vec::new();
    for name in honest {
        let instance = statements["instances"]
            .as_array()
            .unwrap()
            .iter()
            .find(|instance| instance["name"] == name)
            .unwrap();
        let witness = &instance["witness"];
        let mdoc =
            StoredMdoc::parse(&URL_SAFE_NO_PAD.encode(credential(text(instance, "/credential"))))
                .unwrap();
        assert_eq!(Layout::of(&mdoc), Some(Layout::Item), "{name}");
        let proof_time = DateTime::parse(text(instance, "/public/proof_time")).unwrap();
        let tested = TestedAttestation::of(&mdoc, proof_time).unwrap();
        let Attested::Item(item) = tested.credential().attested() else {
            panic!("{name}: not read in the item layout");
        };
        assert_eq!(
            item.sig_structure(),
            unhex(text(witness, "/sig_structure")),
            "{name}"
        );
        assert_eq!(item.bsc_item(), unhex(text(witness, "/bsc_item")), "{name}");
        assert_eq!(
            item.psc_item().unwrap(),
            unhex(text(witness, "/psc_item")),
            "{name}"
        );
        assert_eq!(
            item.doc_type(),
            text(instance, "/public/doc_type"),
            "{name}"
        );
        let p = item.positions();
        let recorded = [
            ("bsc_digest", p.bsc_digest()),
            ("psc_digest", p.psc_digest().unwrap()),
            ("device_key_x", p.device_key_x()),
            ("validFrom", p.valid_from()),
            ("validUntil", p.valid_until()),
            ("bsc_identifier", p.bsc_identifier()),
            ("bsc_value", p.bsc_value()),
            ("psc_identifier", p.psc_identifier().unwrap()),
        ];
        for (position, at) in recorded {
            assert_eq!(
                Some(at as u64),
                witness["positions"][position].as_u64(),
                "{name}: {position}"
            );
        }
        positions.push(recorded);

        let seed: [u8; 16] = unhex(text(witness, "/secret_seed")).try_into().unwrap();
        let (opened, birth_date) =
            OpenedSeed::open(tested.credential(), &SecretSeed::new(Zeroizing::new(seed))).unwrap();
        assert!(matches!(opened.opening(), Opening::Bsc(_)), "{name}");
        // The receipt-time check judges the delivered seed the same way.
        let mut flipped = seed;
        flipped[0] ^= 0x01;
        assert_eq!(
            [seed, flipped].map(|s| seed_opens(&mdoc, &SecretSeed::new(Zeroizing::new(s)))),
            [Ok(true), Ok(false)],
            "{name}"
        );
        assert_eq!(
            birth_date.to_string(),
            text(witness, "/birth_date"),
            "{name}"
        );
        let id = VerifierId::x509_san_dns(
            &siros_openid4vp::ids::ClientId::parse(text(instance, "/public/verifier_id")).unwrap(),
            Intermediary::Absent,
        )
        .unwrap();
        let config = Config::KnownOffenderMatchingSsc;
        let block = aes_block(&config, &ProverInput::ZEROS, &verifier_input(&config, &id));
        assert_eq!(block.to_vec(), unhex(text(instance, "/public/H")), "{name}");
        let pseudonym = pseudonym_aes128(&seed, &block);
        assert_eq!(
            pseudonym.as_bytes().to_vec(),
            unhex(text(instance, "/public/pseudonym")),
            "{name}"
        );
        public.push((
            tested.credential().signer().certificate().der().to_vec(),
            birth_date,
            pseudonym,
        ));
    }
    // The public values agree, and the private positions differ, across the encodings.
    assert!(public.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(positions.windows(2).all(|pair| pair[0] != pair[1]));
}

/// Section 2: every data item of the MSO, I_b and I_p has its shortest head. The `long_head`
/// credential writes `validUntil`'s key with a longer head, so the wallet refuses it with
/// `credential_form`.
#[test]
fn a_longer_head_is_credential_form() {
    use siros_mdoc::stored::PositionFault;
    use siros_zkp_catalogues::attestation::{Unreadable, Unusable};
    use siros_zkp_catalogues::layout::ItemFault;

    let mdoc = StoredMdoc::parse(&URL_SAFE_NO_PAD.encode(include_bytes!(
        "vectors/nym_auth_v0.7_item/issuer_signed_long_head.cbor"
    )))
    .unwrap();
    let refused =
        TestedAttestation::of(&mdoc, DateTime::parse("2026-10-27T12:00:00Z").unwrap()).unwrap_err();
    assert!(
        matches!(
            refused,
            Unusable::Unreadable(Unreadable::Item(ItemFault::Positions(PositionFault::Heads)))
        ),
        "{refused:?}"
    );
    assert_eq!(refused.code(), "credential_form");
}

/// Section 2: the device key is a P-256 `COSE_Key` with exactly the labels 1, -1, -2 and -3.
/// The `kid_windows` credential adds a `kid`, so the wallet refuses it with `credential_form`.
#[test]
fn a_device_key_with_more_labels_is_credential_form() {
    use siros_mdoc::stored::PositionFault;
    use siros_zkp_catalogues::attestation::{Unreadable, Unusable};
    use siros_zkp_catalogues::layout::ItemFault;

    let mdoc = StoredMdoc::parse(&URL_SAFE_NO_PAD.encode(include_bytes!(
        "vectors/nym_auth_v0.7_item/issuer_signed_kid_windows.cbor"
    )))
    .unwrap();
    let refused =
        TestedAttestation::of(&mdoc, DateTime::parse("2026-10-27T12:00:00Z").unwrap()).unwrap_err();
    assert!(
        matches!(
            refused,
            Unusable::Unreadable(Unreadable::Item(ItemFault::Positions(
                PositionFault::DeviceKeyLabels
            )))
        ),
        "{refused:?}"
    );
    assert_eq!(refused.code(), "credential_form");
}

/// Credential Auxiliary Data §4.1.2 with nym_auth 0.7's constant blocks ("Issuance of the
/// seeds"): each layout's `bsc` opens with the vector's `holder_openings.secret_seed`, and its
/// `psc` with `holder_openings.private_seed`. A seed with one bit flipped opens neither, and no
/// seed opens the `psc` of 32 zero bytes. The location is the entry's: a `path` into
/// `eu.nym_auth.v1` in a credential of any `docType`, the PID among them, or a `value_digest`
/// in the decoy-digest layout's `docType` alone.
#[test]
fn each_seed_location_opens_with_the_vectors_seeds() {
    let flip = |mut seed: [u8; 16]| {
        seed[0] ^= 0x01;
        seed
    };
    let located = vectors()
        .into_iter()
        .map(|v| {
            let at = |id| {
                SeedLocation::of_value_digest(v.doc_type(), "aes-128", "eu.nym_auth.v1", id)
                    .unwrap()
            };
            (at(0), at(1), v)
        })
        .chain(item_vectors().into_iter().map(|v| {
            let at = |element| {
                SeedLocation::of_element(v.doc_type(), "aes-128", "eu.nym_auth.v1", element)
                    .unwrap()
            };
            (at("bsc"), at("psc"), v)
        }));
    for (bsc, psc, vector) in located {
        let name = vector.name;
        let mdoc = StoredMdoc::parse(&vector.data()).unwrap();
        assert!(
            matches!(
                bsc,
                SeedLocation::Item(SeedCommitment::Bsc)
                    | SeedLocation::DecoyDigest(SeedCommitment::Bsc)
            ),
            "{name}"
        );
        let secret = vector.secret_seed();
        assert_eq!(bsc.opens(&mdoc, &secret), Ok(true), "{name}");
        assert_eq!(bsc.opens(&mdoc, &flip(secret)), Ok(false), "{name}");
        match vector.private_seed() {
            Some(private) => {
                assert_eq!(psc.opens(&mdoc, &private), Ok(true), "{name}");
                assert_eq!(psc.opens(&mdoc, &flip(private)), Ok(false), "{name}");
            }
            None => assert_eq!(psc.opens(&mdoc, &secret), Ok(false), "{name}"),
        }
    }
    // The decoy-digest location exists in nym_auth's `docType` alone, and `aes-128` locates no
    // other element.
    assert_eq!(
        SeedLocation::of_value_digest("eu.europa.ec.eudi.pid.1", "aes-128", "eu.nym_auth.v1", 0),
        None
    );
    assert_eq!(
        SeedLocation::of_element(
            "eu.europa.ec.eudi.pid.1",
            "aes-128",
            "eu.nym_auth.v1",
            "ssc"
        ),
        None
    );
}

/// A reader's refusal is an error, never "cannot judge": the `long_head` credential breaks the
/// item layout's shortest heads, and the receipt check refuses to judge its seed.
#[test]
fn the_receipt_check_refuses_a_credential_its_reader_refuses() {
    use siros_mdoc::stored::PositionFault;
    use siros_zkp_catalogues::layout::ItemFault;

    let mdoc = StoredMdoc::parse(&URL_SAFE_NO_PAD.encode(include_bytes!(
        "vectors/nym_auth_v0.7_item/issuer_signed_long_head.cbor"
    )))
    .unwrap();
    assert_eq!(
        seed_opens(&mdoc, &SecretSeed::new(Zeroizing::new([0; 16]))),
        Err(SeedCheckError::Unreadable(Unreadable::Item(
            ItemFault::Positions(PositionFault::Heads)
        )))
    );
}
