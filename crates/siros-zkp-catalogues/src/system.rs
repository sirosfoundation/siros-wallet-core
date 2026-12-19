//! The nym_auth systems of the rulebook and the requests each supports (system rulebooks,
//! Sections 1 to 3): the v1 systems over the v1 items, and the 0.7 systems over the decoy-digest
//! layout (`systems/longfellow-nym_auth-0.7.md`) and the item layout
//! (`systems/longfellow-nym_auth-0.7-item.md`). Experimental Longfellow v2
//! systems have separate artifact pins, backend names and assertion-only variants.
//!
//! `urn:mms:bbs-cd:nym_auth:v1` is not listed: no Wallet proves it yet.

use crate::date::Date;
use siros_zkp_req::{CredentialType, PairRefusal, ProofBackend, SystemId, ZkProof};

use crate::age::Bounds;
use crate::artifact::{ArchivePin, ArtifactPin, CircuitArtifact, CircuitField, EntryPin};
use crate::catalogue::{Config, Form, Item, Prf, MDOC_DOCTYPE};
use crate::curve::{CircuitCurves, Curve};

/// The largest `zk_proof` the proof backends read (`longfellow-libzk-v1`, `vega-v1`).
pub const MAX_ZK_PROOF: usize = 1 << 20;

pub(crate) const LONGFELLOW_ID: SystemId =
    SystemId::from_static("urn:circuits:longfellow:nym_auth:v1");
pub(crate) const VEGA_ID: SystemId = SystemId::from_static("urn:circuits:vega:nym_auth:v1");
/// `zkp_req`, Section 4.3: `urn:circuits:sha256:` and the SHA-256 of the artifact as
/// distributed ([`V07_ARTIFACT`]).
const V07_ID: SystemId = SystemId::from_static(
    "urn:circuits:sha256:218a72dea317cfcde2e715860e6b3a5dda2c67260f4cf9e8311c62ef900c34bd",
);
/// `zkp_req`, Section 4.3: `urn:circuits:sha256:` and the SHA-256 of the artifact as
/// distributed ([`V07_ITEM_ARTIFACT`]).
const V07_ITEM_ID: SystemId = SystemId::from_static(
    "urn:circuits:sha256:8f4da4177413586c2c54fe0ec358fb2b3ae8dc83c5d4ffd8453066a62cb6c173",
);
const V2_ID: SystemId = SystemId::from_static(
    "urn:circuits:sha256:b2cf49f1575fdee4abb06eb03434cd88cb8651f6ad867aaa6a1f815e5b0b9189",
);
/// `zkp_req`, Section 4.3: `urn:circuits:sha256:` and the SHA-256 of the artifact as
/// distributed ([`V2_ITEM_ARTIFACT`]).
const V2_ITEM_ID: SystemId = SystemId::from_static(
    "urn:circuits:sha256:f6a51c4645deec9a7bb732bd73ea5424557aaf9b6efd34cec5c0f1b61b7801ae",
);
const COMPACT_BACKENDS: &[ProofBackend] = &[ProofBackend::from_static(
    "longfellow-libzk-v2-compact-experimental",
)];
const ITEM_BACKENDS: &[ProofBackend] = &[ProofBackend::from_static(
    "longfellow-libzk-v2-experimental",
)];
pub(crate) const LONGFELLOW_BACKENDS: &[ProofBackend] =
    &[ProofBackend::from_static("longfellow-libzk-v1")];
pub(crate) const VEGA_BACKENDS: &[ProofBackend] = &[ProofBackend::from_static("vega-v1")];

/// A nym_auth system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NymAuthSystem {
    /// `urn:circuits:longfellow:nym_auth:v1` on `longfellow-libzk-v1`.
    LongfellowV1,
    /// `urn:circuits:vega:nym_auth:v1` on `vega-v1`.
    VegaV1,
    /// `urn:circuits:sha256:218a72…` on `longfellow-libzk-v1`: nym_auth 0.7's decoy-digest
    /// layout (`systems/longfellow-nym_auth-0.7.md`).
    LongfellowV07,
    /// `urn:circuits:sha256:8f4da4…` on `longfellow-libzk-v1`: nym_auth 0.7's item layout
    /// (`systems/longfellow-nym_auth-0.7-item.md`).
    LongfellowV07Item,
    /// Experimental nym_auth 0.7 decoy-digest layout on Longfellow v2.
    LongfellowV2,
    /// Experimental nym_auth 0.7 item layout on a dedicated Longfellow v2 circuit.
    LongfellowV2Item,
    /// Experimental fixed-layout SSC age assertion, no pseudonym.
    LongfellowV2Age,
    /// Experimental item SSC age assertion, no pseudonym or psc input.
    LongfellowV2ItemAge,
}

/// Why a system answers `unsupported` for an option (system rulebooks, Section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[error("{}", self.code())]
pub enum Unsupported {
    /// The option has no `pseudonym` item.
    NoPseudonym,
    /// An age-only circuit requires exactly one assertion without a return handle.
    AgeOnly,
    /// nym_auth 0.7 forbids an assertion return handle.
    AgeReturn,
    /// `pseudonym.config` is another configuration than `known-offender-matching-ssc`.
    Config,
    /// `pseudonym.prf` is another PRF than the system's: `sha-256` for the v1 systems,
    /// `aes-128` for the 0.7 systems.
    Prf,
    /// E or C lies outside the dates the system encodes.
    AgeBounds,
}

impl Unsupported {
    /// A stable identifier.
    pub fn code(self) -> &'static str {
        match self {
            Self::NoPseudonym => "no_pseudonym",
            Self::AgeOnly => "age_only",
            Self::AgeReturn => "age_return",
            Self::Config => "config",
            Self::Prf => "prf",
            Self::AgeBounds => "age_bounds",
        }
    }
}

/// The stable identifier of a pair refusal (`zkp_req`, Section 1.3) for a nym_auth system.
pub fn pair_code(refusal: &PairRefusal<Unsupported>) -> &'static str {
    match refusal {
        PairRefusal::SystemNotListed => "system_not_listed",
        PairRefusal::NoListedBackend => "no_listed_backend",
        PairRefusal::CredentialType => "credential_type",
        PairRefusal::Unsupported(u) => u.code(),
    }
}

pub(crate) const LONGFELLOW_ARTIFACT: CircuitArtifact = CircuitArtifact {
    compressed: ArtifactPin {
        name: "circuits.zst",
        len: 395_608,
        sha256: [
            0x6c, 0x4b, 0x96, 0xed, 0x43, 0x1e, 0xe5, 0x47, 0xa3, 0xa2, 0xe5, 0xb6, 0x26, 0x21,
            0x94, 0x3a, 0x9a, 0x0a, 0x44, 0x64, 0x62, 0x67, 0x65, 0x3b, 0xf2, 0xdb, 0x0f, 0xcc,
            0x26, 0x9b, 0x5c, 0x3b,
        ],
    },
    content: ArtifactPin {
        name: "circuits.zst, decompressed",
        len: 1_062_842,
        sha256: [
            0x92, 0xdd, 0x42, 0xfd, 0xf9, 0x96, 0x73, 0x24, 0x9e, 0xec, 0x33, 0xc7, 0xd0, 0x78,
            0x50, 0xbd, 0x9d, 0xa6, 0x6f, 0xbd, 0xab, 0x01, 0xef, 0x26, 0x39, 0x1e, 0x04, 0xc8,
            0x34, 0x1c, 0x1b, 0x7f,
        ],
    },
};

pub(crate) const VEGA_ARTIFACT: CircuitArtifact = CircuitArtifact {
    compressed: ArtifactPin {
        name: "shapes.zst",
        len: 361_395,
        sha256: [
            0xb4, 0x57, 0xba, 0x53, 0x82, 0xeb, 0x76, 0x04, 0xef, 0x03, 0x5e, 0x79, 0x0f, 0x2c,
            0xb2, 0x4f, 0x0c, 0xd5, 0xfd, 0xcd, 0x06, 0x5f, 0x38, 0x3f, 0xf1, 0xc2, 0xc4, 0x9f,
            0xab, 0x1b, 0xb4, 0xdf,
        ],
    },
    content: ArtifactPin {
        name: "shapes.zst, decompressed",
        len: 12_205_144,
        sha256: [
            0x4d, 0xa5, 0xe7, 0x3a, 0xfb, 0x9b, 0xe2, 0x68, 0x2e, 0x70, 0xbe, 0x79, 0x3c, 0x99,
            0x56, 0xa7, 0x33, 0x04, 0xe2, 0x1f, 0x31, 0x24, 0x6a, 0xa1, 0x0d, 0xa0, 0xd3, 0xe9,
            0x5c, 0x92, 0x64, 0x25,
        ],
    },
};

/// The artifact of `systems/longfellow-nym_auth-0.7.md`, Section 8:
/// `nym_auth_mdoc_v07.lfa2.zst`, one zstd frame of the LFA2 archive of the decoy-digest
/// circuits, and the archive it decompresses to.
pub static V07_ARTIFACT: CircuitArtifact = CircuitArtifact {
    compressed: ArtifactPin {
        name: "nym_auth_mdoc_v07.lfa2.zst",
        len: 152_142,
        sha256: [
            0x21, 0x8a, 0x72, 0xde, 0xa3, 0x17, 0xcf, 0xcd, 0xe2, 0xe7, 0x15, 0x86, 0x0e, 0x6b,
            0x3a, 0x5d, 0xda, 0x2c, 0x67, 0x26, 0x0f, 0x4c, 0xf9, 0xe8, 0x31, 0x1c, 0x62, 0xef,
            0x90, 0x0c, 0x34, 0xbd,
        ],
    },
    content: ArtifactPin {
        name: "nym_auth_mdoc_v07.lfa2.zst, decompressed",
        len: 564_732,
        sha256: [
            0x77, 0x4c, 0x68, 0x84, 0x21, 0x01, 0x7c, 0x64, 0xcf, 0x47, 0x37, 0x1b, 0x5a, 0x6e,
            0x59, 0xb0, 0x55, 0xbb, 0xc1, 0x02, 0x7d, 0xf4, 0x9a, 0xc4, 0x1c, 0x1a, 0x00, 0x2d,
            0x18, 0x83, 0xf3, 0x29,
        ],
    },
};

/// The signature circuit of nym_auth 0.7, over P-256's base field: the `sig` entry of both
/// archives (`systems/longfellow-nym_auth-0.7.md` and `systems/longfellow-nym_auth-0.7-item.md`,
/// Section 8).
const SIG_CIRCUIT_ID: [u8; 32] = [
    0x55, 0xcd, 0x9b, 0x6e, 0x51, 0x5d, 0xf8, 0x3d, 0x21, 0x54, 0x09, 0x81, 0x86, 0x55, 0xda, 0xcc,
    0x78, 0xe4, 0x52, 0x0f, 0x78, 0x95, 0xe7, 0x58, 0x10, 0x80, 0x54, 0xa5, 0x7f, 0x11, 0xa3, 0x44,
];

/// The LFC2 bytes of [`SIG_CIRCUIT_ID`].
const SIG_LFC2: ArtifactPin = ArtifactPin {
    name: "sig",
    len: 74_805,
    sha256: [
        0xdf, 0x01, 0x50, 0x50, 0x4f, 0x77, 0x75, 0x8f, 0x18, 0xac, 0xe2, 0x79, 0x0c, 0x9a, 0xba,
        0xb2, 0xe4, 0x52, 0xb4, 0x80, 0x61, 0x8c, 0xd0, 0x6f, 0x7d, 0x71, 0x05, 0x9c, 0x5a, 0x64,
        0x50, 0x0f,
    ],
};

/// The `sig` entry at `offset` of an archive.
const fn sig_entry(offset: usize) -> EntryPin {
    EntryPin {
        offset,
        field: CircuitField::P256,
        circuit_id: SIG_CIRCUIT_ID,
        lfc2: SIG_LFC2,
        inputs: 4_508,
        public_inputs: 899,
        subfield_boundary: 4_508,
        layers: 9,
    }
}

/// The archive of [`V07_ARTIFACT`]: `systems/longfellow-nym_auth-0.7.md`, Section 8.
pub static V07_ARCHIVE: ArchivePin = ArchivePin {
    created_at: "2026-11-02T00:00:00Z",
    author: "SIROS Foundation",
    generator: "nym-auth-zk-v07 circuits v1",
    combined_id: [
        0x77, 0x48, 0x18, 0x99, 0xad, 0x14, 0x3c, 0xff, 0x93, 0xee, 0xca, 0x2e, 0x6f, 0x4c, 0xb7,
        0x78, 0x79, 0xed, 0x8e, 0xc4, 0x44, 0x05, 0x0b, 0xd8, 0x71, 0x9f, 0x4c, 0x91, 0x9f, 0x63,
        0xeb, 0x10,
    ],
    entries: [
        EntryPin {
            offset: 489,
            field: CircuitField::Gf2_128,
            circuit_id: [
                0x18, 0xd5, 0x04, 0xfe, 0x83, 0x93, 0xd4, 0xeb, 0x3f, 0xd8, 0xf5, 0x52, 0x86, 0x81,
                0xf9, 0x4a, 0xe5, 0xfe, 0xab, 0xf8, 0x8e, 0x36, 0xea, 0xb9, 0xee, 0x3c, 0x30, 0x24,
                0x7e, 0xe0, 0xb0, 0x73,
            ],
            lfc2: ArtifactPin {
                name: "hash",
                len: 489_438,
                sha256: [
                    0x23, 0x8c, 0x78, 0xa3, 0xbe, 0xe8, 0x7b, 0xd5, 0xec, 0xe3, 0xeb, 0x53, 0xca,
                    0x53, 0x9c, 0x34, 0x44, 0xdf, 0xee, 0x7e, 0x0f, 0x5b, 0xcc, 0xe6, 0x46, 0xa0,
                    0x47, 0xf4, 0x47, 0xee, 0xbb, 0x4c,
                ],
            },
            inputs: 9_183,
            public_inputs: 267,
            subfield_boundary: 9_175,
            layers: 16,
        },
        sig_entry(489_927),
    ],
};

/// The artifact of `systems/longfellow-nym_auth-0.7-item.md`, Section 8:
/// `nym_auth_mdoc_v07_item.lfa2.zst`, one zstd frame of the LFA2 archive of the item-layout
/// circuits, and the archive it decompresses to.
pub static V07_ITEM_ARTIFACT: CircuitArtifact = CircuitArtifact {
    compressed: ArtifactPin {
        name: "nym_auth_mdoc_v07_item.lfa2.zst",
        len: 2_579_703,
        sha256: [
            0x8f, 0x4d, 0xa4, 0x17, 0x74, 0x13, 0x58, 0x6c, 0x2c, 0x54, 0xfe, 0x0e, 0xc3, 0x58,
            0xfb, 0x2b, 0x3a, 0xe8, 0xdc, 0x83, 0xc5, 0xd4, 0xff, 0xd8, 0x45, 0x30, 0x66, 0xa6,
            0x2c, 0xb6, 0xc1, 0x73,
        ],
    },
    content: ArtifactPin {
        name: "nym_auth_mdoc_v07_item.lfa2.zst, decompressed",
        len: 13_536_811,
        sha256: [
            0x71, 0x03, 0x28, 0x58, 0x96, 0x5f, 0xf5, 0x11, 0x1f, 0xad, 0xac, 0x20, 0xbf, 0x22,
            0x69, 0x79, 0x48, 0xd0, 0x1a, 0xa5, 0xc2, 0xb1, 0xd0, 0xae, 0xfe, 0x06, 0x54, 0xe6,
            0x08, 0xe0, 0x6a, 0xa6,
        ],
    },
};

/// The archive of [`V07_ITEM_ARTIFACT`]: `systems/longfellow-nym_auth-0.7-item.md`, Section 8.
pub static V07_ITEM_ARCHIVE: ArchivePin = ArchivePin {
    created_at: "2026-12-09T00:00:00Z",
    author: "SIROS Foundation",
    generator: "nym-auth-zk-v07-item circuits v1",
    combined_id: [
        0xa6, 0x65, 0x7f, 0x63, 0x9c, 0xfb, 0xf9, 0x6c, 0x07, 0x98, 0x01, 0x8f, 0xde, 0xca, 0x8a,
        0x21, 0x97, 0x99, 0xa8, 0xf0, 0xfa, 0x6a, 0x96, 0xbb, 0xbd, 0x71, 0xf0, 0xbf, 0x28, 0x66,
        0x02, 0x0d,
    ],
    entries: [
        EntryPin {
            offset: 538,
            field: CircuitField::Gf2_128,
            circuit_id: [
                0xa1, 0xa0, 0x2a, 0x21, 0x52, 0x7a, 0xc5, 0x43, 0x5d, 0xec, 0x29, 0x68, 0x42, 0x08,
                0x4c, 0x92, 0x5d, 0xd2, 0x7f, 0x39, 0xe9, 0xb3, 0x96, 0x91, 0x1a, 0x8c, 0xa0, 0xd2,
                0x1b, 0x9b, 0xda, 0x52,
            ],
            lfc2: ArtifactPin {
                name: "hash",
                len: 13_461_468,
                sha256: [
                    0x2a, 0xc1, 0x0d, 0x2e, 0xf3, 0x4f, 0x2e, 0x7d, 0x49, 0xd5, 0x35, 0xe7, 0xb6,
                    0x63, 0x72, 0xe1, 0x6c, 0xd8, 0xe4, 0xcc, 0x46, 0x18, 0x7e, 0xf9, 0xc8, 0xc9,
                    0x2e, 0x59, 0x7b, 0x29, 0xcf, 0x4d,
                ],
            },
            inputs: 271_316,
            public_inputs: 267,
            subfield_boundary: 270_956,
            layers: 16,
        },
        sig_entry(13_462_006),
    ],
};

/// Experimental Longfellow v2 compact archive with LFC3 hash and signature circuits.
pub static V2_ARTIFACT: CircuitArtifact = CircuitArtifact {
    compressed: ArtifactPin {
        name: "nym_auth_mdoc_v07.lfa2.zst",
        len: 66_796,
        sha256: [
            0xb2, 0xcf, 0x49, 0xf1, 0x57, 0x5f, 0xde, 0xe4, 0xab, 0xb0, 0x6e, 0xb0, 0x34, 0x34,
            0xcd, 0x88, 0xcb, 0x86, 0x51, 0xf6, 0xad, 0x86, 0x7a, 0xaa, 0x6a, 0x1f, 0x81, 0x5e,
            0x5b, 0x0b, 0x91, 0x89,
        ],
    },
    content: ArtifactPin {
        name: "nym_auth_mdoc_v07.lfa2.zst, decompressed",
        len: 276_536,
        sha256: [
            0xc1, 0x57, 0x0b, 0x83, 0x1a, 0x54, 0x4d, 0x60, 0xb9, 0x0f, 0x71, 0x54, 0x87, 0x2b,
            0x16, 0xf9, 0xa7, 0x0e, 0xaf, 0x3d, 0x5f, 0x7f, 0x1a, 0x41, 0x1a, 0x56, 0xd5, 0xd4,
            0x24, 0x64, 0xcd, 0xe3,
        ],
    },
};

/// Experimental 16 + 3 + 3 item archive, containing the v2 hash and signature circuits.
pub static V2_ITEM_ARTIFACT: CircuitArtifact = CircuitArtifact {
    compressed: ArtifactPin {
        name: "nym_auth_mdoc_v07_item.lfa2.zst",
        len: 79_801,
        sha256: [
            0xf6, 0xa5, 0x1c, 0x46, 0x45, 0xde, 0xec, 0x9a, 0x7b, 0xb7, 0x32, 0xbd, 0x73, 0xea,
            0x54, 0x24, 0x55, 0x7a, 0xaf, 0x9b, 0x6e, 0xfd, 0x34, 0xce, 0xc5, 0xc0, 0xf1, 0xb6,
            0x1b, 0x78, 0x01, 0xae,
        ],
    },
    content: ArtifactPin {
        name: "nym_auth_mdoc_v07_item.lfa2.zst, decompressed",
        len: 376_491,
        sha256: [
            0xba, 0xfd, 0x1f, 0xa5, 0x50, 0x22, 0x34, 0xf0, 0x31, 0x07, 0x66, 0x68, 0xef, 0xa8,
            0x4c, 0x6d, 0x56, 0xe2, 0x5d, 0xab, 0x6a, 0xd6, 0xcf, 0xa2, 0x07, 0x7e, 0xb6, 0x37,
            0xfd, 0xe8, 0xdc, 0xc3,
        ],
    },
};

const V2_AGE_ID: SystemId = SystemId::from_static(
    "urn:circuits:sha256:ef7ae2c57e7ef77de1ad0d40ce9187ccaf16dc350999bcfc256ed29a3aaf7968",
);
/// Age-only SSC archive, pinned separately from the pseudonym circuit.
pub static V2_AGE_ARTIFACT: CircuitArtifact = CircuitArtifact {
    compressed: ArtifactPin {
        name: "nym_auth_mdoc_v07_age.lfa2.zst",
        len: 64_202,
        sha256: [
            0xef, 0x7a, 0xe2, 0xc5, 0x7e, 0x7e, 0xf7, 0x7d, 0xe1, 0xad, 0x0d, 0x40, 0xce, 0x91,
            0x87, 0xcc, 0xaf, 0x16, 0xdc, 0x35, 0x09, 0x99, 0xbc, 0xfc, 0x25, 0x6e, 0xd2, 0x9a,
            0x3a, 0xaf, 0x79, 0x68,
        ],
    },
    content: ArtifactPin {
        name: "nym_auth_mdoc_v07_age.lfa2.zst, decompressed",
        len: 268_636,
        sha256: [
            0xbe, 0xf4, 0x80, 0x24, 0x5c, 0x77, 0x72, 0xb2, 0xda, 0x4f, 0x0d, 0x2b, 0x87, 0x24,
            0xaa, 0x49, 0xdd, 0x88, 0x50, 0x6e, 0x89, 0x07, 0xc9, 0x3f, 0xb0, 0xfc, 0x99, 0xad,
            0x65, 0xf2, 0x39, 0xad,
        ],
    },
};

const V2_ITEM_AGE_ID: SystemId = SystemId::from_static(
    "urn:circuits:sha256:17e4c05a89aa516a6979fc51ed55763499dce8ad35b99cb5083d201ca642e570",
);
/// Age-only SSC archive, pinned separately from the pseudonym circuit.
pub static V2_ITEM_AGE_ARTIFACT: CircuitArtifact = CircuitArtifact {
    compressed: ArtifactPin {
        name: "nym_auth_mdoc_v07_item_age.lfa2.zst",
        len: 74_861,
        sha256: [
            0x17, 0xe4, 0xc0, 0x5a, 0x89, 0xaa, 0x51, 0x6a, 0x69, 0x79, 0xfc, 0x51, 0xed, 0x55,
            0x76, 0x34, 0x99, 0xdc, 0xe8, 0xad, 0x35, 0xb9, 0x9c, 0xb5, 0x08, 0x3d, 0x20, 0x1c,
            0xa6, 0x42, 0xe5, 0x70,
        ],
    },
    content: ArtifactPin {
        name: "nym_auth_mdoc_v07_item_age.lfa2.zst, decompressed",
        len: 356_322,
        sha256: [
            0xfa, 0xdd, 0xb2, 0x44, 0x6c, 0x84, 0x17, 0x87, 0xb1, 0xfe, 0x4a, 0xe2, 0xd7, 0xca,
            0x16, 0xf8, 0x79, 0x80, 0x55, 0xbe, 0x4a, 0x9b, 0x2a, 0x43, 0x25, 0xa3, 0x9a, 0xcd,
            0x75, 0x25, 0xcc, 0x22,
        ],
    },
};

impl NymAuthSystem {
    /// The original nym_auth systems available without enabling the v2 profiles.
    pub const STABLE: [Self; 4] = [
        Self::LongfellowV1,
        Self::VegaV1,
        Self::LongfellowV07,
        Self::LongfellowV07Item,
    ];

    /// Experimental Longfellow v2 systems for nym_auth 0.7. A host opts into these
    /// independently of the original systems, which use different archive pins.
    pub const V2: [Self; 4] = [
        Self::LongfellowV2,
        Self::LongfellowV2Item,
        Self::LongfellowV2Age,
        Self::LongfellowV2ItemAge,
    ];

    /// Every system the catalogue recognizes, irrespective of wallet capabilities.
    pub const ALL: [Self; 8] = [
        Self::LongfellowV1,
        Self::VegaV1,
        Self::LongfellowV07,
        Self::LongfellowV07Item,
        Self::LongfellowV2,
        Self::LongfellowV2Item,
        Self::LongfellowV2Age,
        Self::LongfellowV2ItemAge,
    ];

    /// Whether this proof establishes only a birth-date assertion on the BSC opening.
    #[must_use]
    pub const fn age_only(self) -> bool {
        matches!(self, Self::LongfellowV2Age | Self::LongfellowV2ItemAge)
    }

    /// The system's identity, supported backends and pinned circuit travel together
    /// (`zkp_req`, Sections 1.3 and 4.3).
    fn profile(self) -> (SystemId, &'static [ProofBackend], &'static CircuitArtifact) {
        match self {
            Self::LongfellowV1 => (LONGFELLOW_ID, LONGFELLOW_BACKENDS, &LONGFELLOW_ARTIFACT),
            Self::VegaV1 => (VEGA_ID, VEGA_BACKENDS, &VEGA_ARTIFACT),
            Self::LongfellowV07 => (V07_ID, LONGFELLOW_BACKENDS, &V07_ARTIFACT),
            Self::LongfellowV07Item => (V07_ITEM_ID, LONGFELLOW_BACKENDS, &V07_ITEM_ARTIFACT),
            Self::LongfellowV2 => (V2_ID, COMPACT_BACKENDS, &V2_ARTIFACT),
            Self::LongfellowV2Item => (V2_ITEM_ID, ITEM_BACKENDS, &V2_ITEM_ARTIFACT),
            Self::LongfellowV2Age => (V2_AGE_ID, COMPACT_BACKENDS, &V2_AGE_ARTIFACT),
            Self::LongfellowV2ItemAge => (V2_ITEM_AGE_ID, ITEM_BACKENDS, &V2_ITEM_AGE_ARTIFACT),
        }
    }

    /// The system identifier.
    #[must_use]
    pub fn id(self) -> SystemId {
        self.profile().0
    }

    /// The system with identifier `id`.
    #[must_use]
    pub fn from_id(id: &SystemId) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.id() == *id)
    }

    /// The proof backends the system runs on (Section 1).
    #[must_use]
    pub fn backends(self) -> &'static [ProofBackend] {
        self.profile().1
    }

    /// Whether the system runs on `backend` (Section 1).
    #[must_use]
    pub fn runs_on(self, backend: &ProofBackend) -> bool {
        self.backends().contains(backend)
    }

    /// The attestation form it proves over.
    pub fn form(self) -> Form {
        Form::Mdoc
    }

    /// The issuer and device curves its circuit is built for, as the circuit catalog records
    /// them: P-256 for both. The catalog's `nymauth-longfellow-mdoc-v1` and
    /// `nymauth-vega-mdoc-v1` entries name no curve.
    #[must_use]
    pub const fn curves(self) -> CircuitCurves {
        CircuitCurves::P256
    }

    /// Whether a system has a circuit for `curves`: a credential whose issuer and device keys
    /// are on no listed pair is not ZK-eligible.
    #[must_use]
    pub fn any_has_circuit(curves: CircuitCurves) -> bool {
        Self::ALL
            .into_iter()
            .any(|system| system.curves() == curves)
    }

    /// The device-key curves some system has a circuit for with the issuer curve `issuer`, in
    /// the order of [`Self::ALL`], each once: the curves a holder key of a ZK-enabled
    /// credential may be on.
    #[must_use]
    pub fn device_curves(issuer: Curve) -> Vec<Curve> {
        let mut curves = Vec::new();
        for system in Self::ALL {
            let pair = system.curves();
            if pair.issuer == issuer && !curves.contains(&pair.device) {
                curves.push(pair.device);
            }
        }
        curves
    }

    /// The dates E and C may take (Section 2): 0000-01-01 to 9999-12-31 for every system.
    pub fn bound_window(self) -> (Date, Date) {
        (Date::FIRST, Date::LAST)
    }

    /// The PRF the system's `pseudonym` takes (Section 2).
    #[must_use]
    pub fn prf(self) -> Option<Prf> {
        match self {
            Self::LongfellowV1 | Self::VegaV1 => Some(Prf::Sha256),
            Self::LongfellowV07
            | Self::LongfellowV07Item
            | Self::LongfellowV2
            | Self::LongfellowV2Item => Some(Prf::Aes128),
            Self::LongfellowV2Age | Self::LongfellowV2ItemAge => None,
        }
    }

    /// The circuit artifact the system rulebook pins (Section 8).
    pub fn circuit_artifact(self) -> &'static CircuitArtifact {
        self.profile().2
    }

    /// The v1 LFC2 table, where applicable. The v2 loader checks its own LFC3 entries.
    #[must_use]
    pub fn archive(self) -> Option<&'static ArchivePin> {
        match self {
            Self::LongfellowV07 => Some(&V07_ARCHIVE),
            Self::LongfellowV07Item => Some(&V07_ITEM_ARCHIVE),
            _ => None,
        }
    }

    /// The exact length of `zk_proof` the system rulebook states, if it states one.
    #[must_use]
    pub fn zk_proof_len(self) -> Option<usize> {
        (self == Self::VegaV1).then_some(96_079)
    }

    /// Whether `zk_proof` has a length the system's proof backend reads: at most
    /// [`MAX_ZK_PROOF`], and the rulebook's exact length where it states one.
    #[must_use]
    pub fn admits_zk_proof(self, zk_proof: &ZkProof) -> bool {
        let length = zk_proof.as_bytes().len();
        length <= MAX_ZK_PROOF && self.zk_proof_len().is_none_or(|n| n == length)
    }

    /// Whether the system supports an option: its items, and E and C at the proof date
    /// (Section 2).
    ///
    /// # Errors
    ///
    /// [`Unsupported`]: the first rule of Section 2 the option breaks.
    pub fn supports<'a>(
        self,
        items: impl IntoIterator<Item = &'a Item>,
        bounds: &Bounds,
    ) -> Result<(), Unsupported> {
        let mut pseudonym = None;
        let mut assertions = 0;
        for item in items {
            match item {
                Item::Pseudonym {
                    pseudonym: item, ..
                } => pseudonym = Some(item),
                Item::AgeCheck { ret, .. } => {
                    // nym_auth 0.7, Function catalogue: assertions have no
                    // return handle. Preserve the legacy v1 response format.
                    if ret.is_some() && Self::V2.contains(&self) {
                        return Err(Unsupported::AgeReturn);
                    }
                    assertions += 1;
                }
            }
        }
        if let Some(prf) = self.prf() {
            let pseudonym = pseudonym.ok_or(Unsupported::NoPseudonym)?;
            if *pseudonym.config() != Config::KnownOffenderMatchingSsc {
                return Err(Unsupported::Config);
            }
            if pseudonym.prf() != prf {
                return Err(Unsupported::Prf);
            }
        } else if pseudonym.is_some() || assertions != 1 {
            return Err(Unsupported::AgeOnly);
        }
        let (min, max) = self.bound_window();
        if !bounds.within(min, max) {
            return Err(Unsupported::AgeBounds);
        }
        Ok(())
    }
}

impl siros_zkp_req::System for NymAuthSystem {
    fn id(&self) -> SystemId {
        NymAuthSystem::id(*self)
    }

    fn runs_on(&self, backend: &ProofBackend) -> bool {
        NymAuthSystem::runs_on(*self, backend)
    }

    /// The v1 systems and the decoy-digest system read the nym_auth `docType`. The item
    /// system reads any `docType` (`systems/longfellow-nym_auth-0.7-item.md`, Section 1: "Type
    /// value: `doctype_value`, any `docType`").
    fn proves_over(&self, credential_type: &CredentialType) -> bool {
        match self {
            Self::LongfellowV1
            | Self::VegaV1
            | Self::LongfellowV07
            | Self::LongfellowV2
            | Self::LongfellowV2Age => {
                matches!(
                    credential_type,
                    CredentialType::MsoMdoc { doctype } if doctype.as_str() == MDOC_DOCTYPE
                )
            }
            Self::LongfellowV07Item | Self::LongfellowV2Item | Self::LongfellowV2ItemAge => {
                matches!(credential_type, CredentialType::MsoMdoc { .. })
            }
        }
    }
}
