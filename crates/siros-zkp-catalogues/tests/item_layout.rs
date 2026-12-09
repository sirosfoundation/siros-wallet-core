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
    seed_opens, OpenedSeed, Opening, SecretSeed, TestedAttestation,
};
use siros_zkp_catalogues::catalogue::Config;
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::layout::{Attested, Layout};
use siros_zkp_catalogues::testing::v07::unhex;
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
        assert_eq!(item.psc_item(), unhex(text(witness, "/psc_item")), "{name}");
        assert_eq!(
            item.doc_type(),
            text(instance, "/public/doc_type"),
            "{name}"
        );
        let p = item.positions();
        let recorded = [
            ("bsc_digest", p.bsc_digest()),
            ("psc_digest", p.psc_digest()),
            ("device_key_x", p.device_key_x()),
            ("validFrom", p.valid_from()),
            ("validUntil", p.valid_until()),
            ("bsc_identifier", p.bsc_identifier()),
            ("bsc_value", p.bsc_value()),
            ("psc_identifier", p.psc_identifier()),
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
            [Some(true), Some(false)],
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
