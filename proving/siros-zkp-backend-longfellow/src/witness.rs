//! The witness program of nym_auth 0.7's Longfellow systems (`systems/longfellow-nym_auth-0.7.md`,
//! Section 7): the input vectors of the hash circuit over GF(2^128) and of the signature circuit
//! over P-256's base field.
//!
//! These modules hold no layout of the attestation:
//!
//! - [`bits`]: bit strings in the order the circuits read them;
//! - [`plucker`]: four bits in one input of the hash circuit;
//! - [`sha256`]: SHA-256 compressions with their traces (FIPS 180-4);
//! - [`aes128`]: AES-128 with the inverses of its S-box inputs (FIPS 197);
//! - [`digits`]: dates and date-times as digit strings, and their public slots;
//! - [`mac`]: the linked values, the MAC keys, the challenge and the tags (Section 3);
//! - [`ecdsa_advice`]: the advice of one ECDSA P-256 verification;
//! - [`signature_circuit`]: the vectors of the signature circuit, which every layout proves;
//! - [`opening`]: the opening of `bsc` and the pseudonym, under one AES-128 key schedule;
//! - [`statement`]: the public values of Section 4, which both layouts share.
//!
//! [`decoy`] composes them for the decoy-digest layout (Sections 2, 4 and 7), and [`item`] for
//! the item layout (`systems/longfellow-nym_auth-0.7-item.md`, Section 7.1).

pub mod aes128;
pub mod bits;
pub mod decoy;
pub mod digits;
pub mod ecdsa_advice;
pub mod item;
pub mod mac;
pub mod opening;
pub mod plucker;
pub mod sha256;
pub mod signature_circuit;
pub mod statement;

use runtime_algebra::gf2_128::Gf2_128Field;
use runtime_algebra::p256::P256Field;
use runtime_algebra::{ElementOf, RuntimeSecp256r1};

/// An input of the hash circuit: a GF(2^128) element.
pub type HashInput = ElementOf<Gf2_128Field>;

/// An input of the signature circuit: an element of P-256's base field.
pub type SignatureInput = ElementOf<P256Field>;

/// The fields of both circuits, and P-256 over the base field (`longfellow-libzk-v1`, "Field
/// contexts").
pub struct CircuitFields {
    gf2: Gf2_128Field,
    p256: P256Field,
    curve: RuntimeSecp256r1<P256Field>,
}

impl CircuitFields {
    /// The fields of google/longfellow-zk's runtime.
    #[must_use]
    pub fn new() -> Self {
        let p256 = P256Field::new();
        let curve = RuntimeSecp256r1::new(&p256);
        Self {
            gf2: Gf2_128Field::new(),
            p256,
            curve,
        }
    }

    /// GF(2^128), the field of the hash circuit.
    #[must_use]
    pub fn gf2(&self) -> &Gf2_128Field {
        &self.gf2
    }

    /// P-256's base field, the field of the signature circuit.
    #[must_use]
    pub fn p256(&self) -> &P256Field {
        &self.p256
    }

    /// P-256 over [`Self::p256`]: its coefficients a and b and its base point G.
    #[must_use]
    pub fn curve(&self) -> &RuntimeSecp256r1<P256Field> {
        &self.curve
    }
}

impl Default for CircuitFields {
    fn default() -> Self {
        Self::new()
    }
}
