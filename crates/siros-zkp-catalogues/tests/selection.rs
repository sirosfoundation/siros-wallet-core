//! The system an attestation's layout selects (nym_auth 0.7, "Systems": "A Wallet Unit selects
//! a system whose rulebook names the version and the layout of its attestation"). One table:
//! a decoy-digest attestation selects `systems/longfellow-nym_auth-0.7.md`; the v1 items select
//! the v1 systems; an item-layout attestation of any `docType` selects
//! `systems/longfellow-nym_auth-0.7-item.md`; a credential of no form a system reads gets
//! `credential_form` (the system rulebooks, Section 9).

#![allow(clippy::unwrap_used, clippy::panic)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::json;
use siros_mdoc::stored::StoredMdoc;
use siros_zkp_catalogues::attestation::TestedAttestation;
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::layout::Layout;
use siros_zkp_catalogues::registry::select;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::testing::v07::{vectors, ITEM_SYSTEM_ID, SYSTEM_ID};
use siros_zkp_catalogues::testing::{encryption_jwk, issue, Issuer, Spec, NOW};
use siros_zkp_req::ZkpFormats;

/// What the row expects: the selected system and whether the credential passes its tests, or
/// the code of the first refusal.
enum Expected {
    Selects(NymAuthSystem),
    Refused(&'static str),
}

#[test]
fn the_layout_selects_the_system() {
    // The Verifier lists every system; the v1 systems first.
    let formats = ZkpFormats::from_client_metadata(&json!({
        "jwks": {"keys": [encryption_jwk()]},
        "vp_formats_supported": {"zkp_req": {
            "proof_backend_values": ["longfellow-libzk-v1", "vega-v1"],
            "system_id_values": [
                "urn:circuits:longfellow:nym_auth:v1",
                "urn:circuits:vega:nym_auth:v1",
                SYSTEM_ID,
                ITEM_SYSTEM_ID
            ]
        }}
    }))
    .unwrap();
    let ds = Issuer::root(0x11, "Test Document Signer");
    let decoy = &vectors()[0];
    let item = URL_SAFE_NO_PAD.encode(include_bytes!(
        "vectors/nym_auth_v0.7_item/issuer_signed_item_iso.cbor"
    ));
    let pid = URL_SAFE_NO_PAD.encode(include_bytes!(
        "vectors/nym_auth_v0.7_item/issuer_signed_pid.cbor"
    ));
    let rows = [
        (
            "decoy-digest layout",
            decoy.data(),
            decoy.proof_time(),
            Some(Layout::DecoyDigest),
            Expected::Selects(NymAuthSystem::LongfellowV07),
        ),
        (
            "v1 items",
            issue(&ds, &Spec::default()),
            DateTime::from_unix(NOW).unwrap(),
            Some(Layout::V1Items),
            Expected::Selects(NymAuthSystem::LongfellowV1),
        ),
        (
            "item layout",
            item,
            decoy.proof_time(),
            Some(Layout::Item),
            Expected::Selects(NymAuthSystem::LongfellowV07Item),
        ),
        (
            "item layout in a PID",
            pid,
            decoy.proof_time(),
            Some(Layout::Item),
            Expected::Selects(NymAuthSystem::LongfellowV07Item),
        ),
        (
            "v1 items under an ES384 issuer, which no circuit reads",
            issue(
                &ds,
                &Spec {
                    issuer_algorithm: -35,
                    ..Spec::default()
                },
            ),
            DateTime::from_unix(NOW).unwrap(),
            Some(Layout::V1Items),
            Expected::Refused("credential_form"),
        ),
    ];
    for (name, data, now, layout, expected) in rows {
        let mdoc = StoredMdoc::parse(&data).unwrap();
        assert_eq!(Layout::of(&mdoc), layout, "{name}");
        let refused = match (select(&mdoc, &formats), &expected) {
            (Ok(system), Expected::Selects(selected)) => {
                assert_eq!(system, *selected, "{name}");
                TestedAttestation::of(&mdoc, now).unwrap();
                continue;
            }
            (Ok(_), Expected::Refused(_)) => TestedAttestation::of(&mdoc, now)
                .unwrap_err()
                .code()
                .to_owned(),
            (Err(refusal), _) => refusal.code().to_owned(),
        };
        match expected {
            Expected::Refused(code) => assert_eq!(refused, code, "{name}"),
            Expected::Selects(_) => panic!("{name}: refused with {refused}"),
        }
    }
}

/// The registry's default shape reads the v1 items alone; a decoy-digest attestation goes to
/// the native chain, which reads its layout.
#[test]
fn the_default_shape_composes_the_decoy_layout_natively() {
    use siros_zkp_catalogues::attestation::SecretSeed;
    use siros_zkp_catalogues::registry::{present, Prepared, Shape};
    use siros_zkp_catalogues::testing::read_query;
    use siros_zkp_catalogues::testing::usable;
    use siros_zkp_catalogues::testing::v07::{client_metadata07, query07, Channel07};
    use siros_zkp_req::{SystemId, ZkpReqQuery};
    use zeroize::Zeroizing;

    let vector = &vectors()[0];
    let query = query07(Some("13-17"));
    let nym = siros_zkp_catalogues::testing::nym_query(&query);
    let now = vector.proof_time();
    let usable = usable(&query, &nym, &vector.data(), now).unwrap();
    let formats = ZkpFormats::from_client_metadata(&client_metadata07()).unwrap();
    let zkp_query = read_query(&query, |q| ZkpReqQuery::parse(q).unwrap()).unwrap();
    let prepared = present(
        Shape::DEFAULT,
        &SystemId::new(SYSTEM_ID),
        &zkp_query,
        &formats,
        &StoredMdoc::parse(&vector.data()).unwrap(),
        usable.issuer(),
        &SecretSeed::new(Zeroizing::new(vector.secret_seed())),
        &vector.session(Channel07::Redirect),
        now,
    )
    .unwrap();
    assert!(matches!(prepared, Prepared::Native(_)));
    assert_eq!(
        prepared.pseudonym().as_bytes().as_slice(),
        vector.pseudonym()
    );
}
