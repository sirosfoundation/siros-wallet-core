//! A backend loads only the artifact its system rulebook pins (Section 8). Bytes of another
//! length or digest never become a `Pinned` file, and a loader refuses another system's file.

#![allow(clippy::unwrap_used, clippy::panic)]

use siros_zkp_backend_longfellow::{self as longfellow, LongfellowProver, LongfellowVerifier};
use siros_zkp_backend_vega::{self as vega, VegaNymAuth};
use siros_zkp_catalogues::artifact::{Pinned, Unobtained};
use siros_zkp_catalogues::system::NymAuthSystem;

#[test]
fn an_unpinned_artifact_is_refused() {
    for system in [NymAuthSystem::LongfellowV1, NymAuthSystem::VegaV1] {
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
/// loader refuses the other system's file.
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
    let lf = Pinned::check(lf_pin, read("longfellow/circuits.zst")).unwrap();
    let vg = Pinned::check(vg_pin, read("vega/shapes.zst")).unwrap();
    assert!(matches!(
        LongfellowProver::load(&vg),
        Err(longfellow::ArtifactError::Pin(pin)) if pin == *lf_pin
    ));
    assert!(matches!(
        LongfellowVerifier::load(&vg),
        Err(longfellow::ArtifactError::Pin(pin)) if pin == *lf_pin
    ));
    assert!(matches!(
        VegaNymAuth::load(&lf),
        Err(vega::ArtifactError::Pin(pin)) if pin == *vg_pin
    ));
    assert!(LongfellowVerifier::load(&lf).is_ok());
}
