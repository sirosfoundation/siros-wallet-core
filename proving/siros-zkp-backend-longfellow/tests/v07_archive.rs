//! The known answers of `systems/longfellow-nym_auth-0.7.md`, Section 8, on the artifact that
//! `proving/scripts/fetch-artifacts.sh` fetches: the archive's size and SHA-256, its header,
//! and each entry's offset, field, circuit id, LFC2 size and SHA-256. A flipped byte in an
//! entry, and a flipped circuit id in the table, are refused.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use sha2::{Digest, Sha256};
use siros_zkp_backend_longfellow::lfa2::{Archive, ArchiveError, Lfc2Header};
use siros_zkp_backend_longfellow::v07::{ArchiveMismatch, Circuits, ARCHIVE};
use siros_zkp_catalogues::artifact::{Pinned, Unobtained};
use siros_zkp_catalogues::system::V07_ARTIFACT;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn artifact() -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../artifacts/longfellow-v07/nym_auth_mdoc_v07.lfa2.zst");
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; run proving/scripts/fetch-artifacts.sh",
            path.display()
        )
    })
}

/// Section 8's table: entry, offset, field (LFC2 id), circuit id, LFC2 bytes, LFC2 SHA-256,
/// inputs, public inputs, subfield boundary, layers.
type Row = (
    &'static str,
    usize,
    u64,
    &'static str,
    usize,
    &'static str,
    u64,
    u64,
    u64,
    u64,
);
const ENTRIES: [Row; 2] = [
    (
        "hash",
        489,
        4,
        "18d504fe8393d4eb3fd8f5528681f94ae5feabf88e36eab9ee3c30247ee0b073",
        489_438,
        "238c78a3bee87bd5ece3eb53ca539c3444dfee7e0f5bcce646a047f447eebb4c",
        9_183,
        267,
        9_175,
        16,
    ),
    (
        "sig",
        489_927,
        1,
        "55cd9b6e515df83d215409818655dacc78e4520f7895e758108054a57f11a344",
        74_805,
        "df0150504f77758f18ace2790c9abab2e452b480618cd06f7d71059c5a64500f",
        4_508,
        899,
        4_508,
        9,
    ),
];

#[test]
fn the_archive_is_section_8s() {
    let compressed = artifact();
    assert_eq!(compressed.len(), 152_142);
    assert_eq!(
        hex(&Sha256::digest(&compressed)),
        "218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd"
    );
    let content = zstd::decode_all(compressed.as_slice()).unwrap();
    assert_eq!(content.len(), 564_732);
    assert_eq!(
        hex(&Sha256::digest(&content)),
        "774c688421017c64cf47371b5a6e59b055bbc1027df49ac41c1a002d1883f329"
    );
    let archive = Archive::read(&content).unwrap();
    assert_eq!(archive.created_at, "2026-11-02T00:00:00Z");
    assert_eq!(archive.author, "SIROS Foundation");
    assert_eq!(archive.generator, "nym-auth-zk-v07 circuits v1");
    assert_eq!(
        hex(&archive.combined_id),
        "77481899ad143cff93eeca2e6f4cb77879ed8ec444050bd8719f4c919f63eb10"
    );
    assert_eq!(archive.entries.len(), ENTRIES.len());
    for (entry, row) in archive.entries.iter().zip(ENTRIES) {
        let (name, offset, field, id, len, sha, inputs, public, boundary, layers) = row;
        assert_eq!(entry.name, name);
        assert_eq!(entry.offset, offset, "{name}");
        assert_eq!(hex(&entry.circuit_id), id, "{name}");
        assert_eq!(entry.lfc2.len(), len, "{name}");
        assert_eq!(hex(&Sha256::digest(entry.lfc2)), sha, "{name}");
        let header = Lfc2Header::read(entry.lfc2).unwrap();
        assert_eq!(
            (header.field, header.inputs, header.public_inputs),
            (field, inputs, public),
            "{name}"
        );
        assert_eq!(
            (header.subfield_boundary, header.layers),
            (boundary, layers),
            "{name}"
        );
    }
    let pinned = Pinned::check(&V07_ARTIFACT.compressed, compressed).unwrap();
    let circuits = Circuits::load(&pinned).unwrap();
    assert_eq!(hex(&circuits.hash.id), ENTRIES[0].3);
    assert_eq!(hex(&circuits.sig.id), ENTRIES[1].3);
}

#[test]
fn a_flipped_entry_is_refused() {
    let content = zstd::decode_all(artifact().as_slice()).unwrap();
    for (index, row) in ENTRIES.iter().enumerate() {
        let mut flipped = content.clone();
        flipped[row.1 + row.4 / 2] ^= 0x01;
        let archive = Archive::read(&flipped).unwrap();
        assert_eq!(
            ARCHIVE.check(&archive),
            Err(ArchiveMismatch::Circuit(index, Unobtained::Pin)),
            "{}",
            row.0
        );
    }
    // The hash entry's stated circuit id: the name's length byte, the 4-byte name, then the id.
    let at = content.windows(5).position(|w| w == b"\x04hash").unwrap() + 5;
    let mut flipped = content;
    flipped[at] ^= 0x01;
    assert_eq!(Archive::read(&flipped), Err(ArchiveError::CombinedId));
}
