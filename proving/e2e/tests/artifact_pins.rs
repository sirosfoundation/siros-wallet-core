//! A backend loads only the artifact its system rulebook pins (Section 8). Bytes of another
//! length or digest never become a `Pinned` file, and a loader refuses another system's file.

#![allow(clippy::unwrap_used, clippy::panic)]

use siros_zkp_backend_longfellow::v07::{
    self, V07ItemProver, V07ItemVerifier, V07Prover, V07Verifier,
};
use siros_zkp_backend_longfellow::{self as longfellow, LongfellowProver, LongfellowVerifier};
use siros_zkp_backend_vega::{self as vega, VegaNymAuth};
use siros_zkp_catalogues::artifact::{ArtifactPin, Pinned, Unobtained};
use siros_zkp_catalogues::system::NymAuthSystem;

#[test]
fn an_unpinned_artifact_is_refused() {
    for system in NymAuthSystem::ALL {
        let pin = &system.circuit_artifact().compressed;
        assert_eq!(
            Pinned::check(pin, vec![0u8; pin.len]),
            Err(Unobtained::Pin),
            "{system:?}"
        );
        assert_eq!(
            Pinned::check(pin, Vec::new()),
            Err(Unobtained::Size { len: 0 }),
            "{system:?}"
        );
    }
}

/// The real files, fetched by `proving/scripts/fetch-artifacts.sh`, pass their pins. Each
/// loader refuses the other systems' files.
#[test]
fn a_loader_takes_its_own_pinned_file() {
    let read = |path: &str| {
        std::fs::read(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../artifacts")
                .join(path),
        )
        .unwrap_or_else(|e| panic!("{path}: {e}; run proving/scripts/fetch-artifacts.sh"))
    };
    let lf_pin = &NymAuthSystem::LongfellowV1.circuit_artifact().compressed;
    let vg_pin = &NymAuthSystem::VegaV1.circuit_artifact().compressed;
    let v07_pin = &NymAuthSystem::LongfellowV07.circuit_artifact().compressed;
    let lf = Pinned::check(lf_pin, read("longfellow/circuits.zst")).unwrap();
    let vg = Pinned::check(vg_pin, read("vega/shapes.zst")).unwrap();
    let v07 = Pinned::check(v07_pin, read("longfellow-v07/nym_auth_mdoc_v07.lfa2.zst")).unwrap();
    let item_pin = &NymAuthSystem::LongfellowV07Item
        .circuit_artifact()
        .compressed;
    let item = Pinned::check(
        item_pin,
        read("longfellow-v07-item/nym_auth_mdoc_v07_item.lfa2.zst"),
    )
    .unwrap();

    let longfellow_pin = |e| match e {
        longfellow::ArtifactError::Pin(pin) => Some(pin),
        _ => None,
    };
    let vega_pin = |e| match e {
        vega::ArtifactError::Pin(pin) => Some(pin),
        _ => None,
    };
    let v07_refusal = |e| match e {
        v07::ArtifactError::Pin(pin) => Some(pin),
        _ => None,
    };
    let refusals: [(&str, Option<ArtifactPin>, &ArtifactPin); 14] = [
        (
            "Longfellow prover, Vega's file",
            LongfellowProver::load(&vg).err().and_then(longfellow_pin),
            lf_pin,
        ),
        (
            "Longfellow prover, 0.7's file",
            LongfellowProver::load(&v07).err().and_then(longfellow_pin),
            lf_pin,
        ),
        (
            "Longfellow verifier, Vega's file",
            LongfellowVerifier::load(&vg).err().and_then(longfellow_pin),
            lf_pin,
        ),
        (
            "Longfellow verifier, 0.7's file",
            LongfellowVerifier::load(&v07)
                .err()
                .and_then(longfellow_pin),
            lf_pin,
        ),
        (
            "Vega, Longfellow's file",
            VegaNymAuth::load(&lf).err().and_then(vega_pin),
            vg_pin,
        ),
        (
            "Vega, 0.7's file",
            VegaNymAuth::load(&v07).err().and_then(vega_pin),
            vg_pin,
        ),
        (
            "0.7 prover, Longfellow's file",
            V07Prover::load(&lf).err().and_then(v07_refusal),
            v07_pin,
        ),
        (
            "0.7 prover, Vega's file",
            V07Prover::load(&vg).err().and_then(v07_refusal),
            v07_pin,
        ),
        (
            "0.7 verifier, Longfellow's file",
            V07Verifier::load(&lf).err().and_then(v07_refusal),
            v07_pin,
        ),
        (
            "0.7 verifier, Vega's file",
            V07Verifier::load(&vg).err().and_then(v07_refusal),
            v07_pin,
        ),
        // The archives of both 0.7 systems share their format.
        (
            "0.7 prover, the item system's file",
            V07Prover::load(&item).err().and_then(v07_refusal),
            v07_pin,
        ),
        (
            "0.7 verifier, the item system's file",
            V07Verifier::load(&item).err().and_then(v07_refusal),
            v07_pin,
        ),
        (
            "0.7 item prover, the decoy-digest system's file",
            V07ItemProver::load(&v07).err().and_then(v07_refusal),
            item_pin,
        ),
        (
            "0.7 item verifier, the decoy-digest system's file",
            V07ItemVerifier::load(&v07).err().and_then(v07_refusal),
            item_pin,
        ),
    ];
    for (name, refused, own) in refusals {
        assert_eq!(refused, Some(*own), "{name}");
    }
    assert!(LongfellowVerifier::load(&lf).is_ok());
    assert!(V07Verifier::load(&v07).is_ok());
}
