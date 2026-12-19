//! The known answers of Section 8 of `systems/longfellow-nym_auth-0.7.md` and
//! `systems/longfellow-nym_auth-0.7-item.md`, on the artifacts that
//! `proving/scripts/fetch-artifacts.sh` fetches: each archive's size and SHA-256, its header,
//! and each entry's offset, field, circuit id, LFC2 size and SHA-256. The decoy-digest loader reads
//! both circuits and recomputes their ids; the real-proof tests load the item circuits. A flipped
//! byte in an entry, and a flipped circuit id in the table, are refused.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use sha2::{Digest, Sha256};
use siros_zkp_backend_longfellow::lfa2::{Archive, ArchiveError, ArchiveMismatch, Lfc2Header};
use siros_zkp_backend_longfellow::v07::{Circuits, V07Layout};
use siros_zkp_catalogues::artifact::{ArchivePin, CircuitArtifact, Pinned, Unobtained};
use siros_zkp_catalogues::system::{
    V07_ARCHIVE, V07_ARTIFACT, V07_ITEM_ARCHIVE, V07_ITEM_ARTIFACT,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn artifact(path: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../artifacts")
        .join(path);
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; run proving/scripts/fetch-artifacts.sh",
            path.display()
        )
    })
}

/// One entry of a Section 8 table: entry, offset, field (LFC2 id), circuit id, LFC2 bytes, LFC2
/// SHA-256, inputs, public inputs, subfield boundary, layers.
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

/// One Section 8: the file, its size and SHA-256, the archive's size and SHA-256, the header,
/// the combined id, the entries, and the pins the crates hold.
struct Table {
    path: &'static str,
    bytes: usize,
    sha256: &'static str,
    content_bytes: usize,
    content_sha256: &'static str,
    created_at: &'static str,
    generator: &'static str,
    combined_id: &'static str,
    entries: [Row; 2],
    artifact: &'static CircuitArtifact,
    archive: &'static ArchivePin,
}

/// The signature circuit, the `sig` entry of both archives.
const SIG_ID: &str = "55cd9b6e515df83d215409818655dacc78e4520f7895e758108054a57f11a344";
const SIG_SHA256: &str = "df0150504f77758f18ace2790c9abab2e452b480618cd06f7d71059c5a64500f";

const TABLES: [Table; 2] = [
    Table {
        path: "longfellow-v07/nym_auth_mdoc_v07.lfa2.zst",
        bytes: 152_142,
        sha256: "218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd",
        content_bytes: 564_732,
        content_sha256: "774c688421017c64cf47371b5a6e59b055bbc1027df49ac41c1a002d1883f329",
        created_at: "2026-11-02T00:00:00Z",
        generator: "nym-auth-zk-v07 circuits v1",
        combined_id: "77481899ad143cff93eeca2e6f4cb77879ed8ec444050bd8719f4c919f63eb10",
        entries: [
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
                "sig", 489_927, 1, SIG_ID, 74_805, SIG_SHA256, 4_508, 899, 4_508, 9,
            ),
        ],
        artifact: &V07_ARTIFACT,
        archive: &V07_ARCHIVE,
    },
    Table {
        path: "longfellow-v07-item/nym_auth_mdoc_v07_item.lfa2.zst",
        bytes: 2_579_703,
        sha256: "8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173",
        content_bytes: 13_536_811,
        content_sha256: "71032858965ff5111fadac20bf22697948d01aa5c2b1d0aefe0654e608e06aa6",
        created_at: "2026-12-09T00:00:00Z",
        generator: "nym-auth-zk-v07-item circuits v1",
        combined_id: "a6657f639cfbf96c0798018fdeca8a219799a8f0fa6a96bbbd71f0bf2866020d",
        entries: [
            (
                "hash",
                538,
                4,
                "a1a02a21527ac5435dec296842084c925dd27f39e9b396911a8ca0d21b9bda52",
                13_461_468,
                "2ac10d2ef34f2e7d49d535e7b66372e16cd8e4cc46187ef9c8c92e597b29cf4d",
                271_316,
                267,
                270_956,
                16,
            ),
            (
                "sig", 13_462_006, 1, SIG_ID, 74_805, SIG_SHA256, 4_508, 899, 4_508, 9,
            ),
        ],
        artifact: &V07_ITEM_ARTIFACT,
        archive: &V07_ITEM_ARCHIVE,
    },
];

#[test]
fn each_archive_is_its_section_8s() {
    for table in &TABLES {
        let path = table.path;
        let compressed = artifact(path);
        assert_eq!(compressed.len(), table.bytes, "{path}");
        assert_eq!(hex(&Sha256::digest(&compressed)), table.sha256, "{path}");
        let content = zstd::decode_all(compressed.as_slice()).unwrap();
        assert_eq!(content.len(), table.content_bytes, "{path}");
        assert_eq!(
            hex(&Sha256::digest(&content)),
            table.content_sha256,
            "{path}"
        );
        assert_eq!(table.artifact.content.check(&content), Ok(()), "{path}");
        let archive = Archive::read(&content).unwrap();
        assert_eq!(archive.created_at, table.created_at, "{path}");
        assert_eq!(archive.author, "SIROS Foundation", "{path}");
        assert_eq!(archive.generator, table.generator, "{path}");
        assert_eq!(hex(&archive.combined_id), table.combined_id, "{path}");
        assert_eq!(archive.entries.len(), table.entries.len(), "{path}");
        for (entry, row) in archive.entries.iter().zip(table.entries) {
            let (name, offset, field, id, len, sha, inputs, public, boundary, layers) = row;
            assert_eq!(entry.name, name, "{path}");
            assert_eq!(entry.offset, offset, "{path} {name}");
            assert_eq!(hex(&entry.circuit_id), id, "{path} {name}");
            assert_eq!(entry.lfc2.len(), len, "{path} {name}");
            assert_eq!(hex(&Sha256::digest(entry.lfc2)), sha, "{path} {name}");
            let header = Lfc2Header::read(entry.lfc2).unwrap();
            assert_eq!(
                (header.field, header.inputs, header.public_inputs),
                (field, inputs, public),
                "{path} {name}"
            );
            assert_eq!(
                (header.subfield_boundary, header.layers),
                (boundary, layers),
                "{path} {name}"
            );
        }
        assert_eq!(archive.check(table.archive), Ok(()), "{path}");
    }
    let pinned = Pinned::check(&V07_ARTIFACT.compressed, artifact(TABLES[0].path)).unwrap();
    let circuits = Circuits::load(V07Layout::DecoyDigest, &pinned).unwrap();
    assert_eq!(hex(&circuits.hash.id), TABLES[0].entries[0].3);
    assert_eq!(hex(&circuits.sig.id), TABLES[0].entries[1].3);
}

#[test]
fn a_flipped_entry_is_refused() {
    for table in &TABLES {
        let path = table.path;
        let content = zstd::decode_all(artifact(path).as_slice()).unwrap();
        for (index, row) in table.entries.iter().enumerate() {
            let mut flipped = content.clone();
            flipped[row.1 + row.4 / 2] ^= 0x01;
            let archive = Archive::read(&flipped).unwrap();
            assert_eq!(
                archive.check(table.archive),
                Err(ArchiveMismatch::Circuit(index, Unobtained::Pin)),
                "{path} {}",
                row.0
            );
        }
        // The hash entry's stated circuit id: the name's length byte, the 4-byte name, then the
        // id.
        let at = content.windows(5).position(|w| w == b"\x04hash").unwrap() + 5;
        let mut flipped = content;
        flipped[at] ^= 0x01;
        assert_eq!(
            Archive::read(&flipped),
            Err(ArchiveError::CombinedId),
            "{path}"
        );
    }
}

/// The v2 kit reuses v1's filenames for the two pseudonym archives. The
/// compiled system pin, never a filename or a shared layout, decides the loader.
#[cfg(feature = "v2")]
#[test]
fn v2_loaders_reject_v1_and_other_v2_profiles() {
    use siros_zkp_backend_longfellow::v2;
    use siros_zkp_catalogues::system::NymAuthSystem::{
        LongfellowV07, LongfellowV07Item, LongfellowV2, LongfellowV2Age, LongfellowV2Item,
        LongfellowV2ItemAge,
    };

    for (profile, directory) in [
        (LongfellowV07, "longfellow-v07"),
        (LongfellowV07Item, "longfellow-v07-item"),
        (LongfellowV2, "longfellow-v2"),
        (LongfellowV2Item, "longfellow-v2-item"),
        (LongfellowV2Age, "longfellow-v2-age"),
        (LongfellowV2ItemAge, "longfellow-v2-item-age"),
    ] {
        let pin = &profile.circuit_artifact().compressed;
        let archive = Pinned::check(pin, artifact(&format!("{directory}/{}", pin.name))).unwrap();
        for (requested, refusal) in [
            (LongfellowV2, v2::V07Prover::load(&archive).err()),
            (LongfellowV2Item, v2::V07ItemProver::load(&archive).err()),
            (LongfellowV2Age, v2::V07AgeProver::load(&archive).err()),
            (
                LongfellowV2ItemAge,
                v2::V07ItemAgeProver::load(&archive).err(),
            ),
        ] {
            if requested == profile {
                assert!(refusal.is_none(), "{requested:?}");
            } else {
                assert!(
                    matches!(refusal, Some(v2::ArtifactError::Pin(_))),
                    "{requested:?} loaded {profile:?}"
                );
            }
        }
    }
}
