// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! ECDSA verification on brainpoolP320r1 and brainpoolP512r1 (RFC 5639 §3.5, §3.7). ISO/IEC
//! 18013-5 lists both curves for an mdoc's device key, and no RustCrypto crate implements them.
//!
//! Each curve is built as RustCrypto's `bp256` and `bp384` 0.14 build theirs:
//! - the base field and the scalar field are `primefield` Montgomery field elements over
//!   `crypto-bigint`;
//! - the points are `primeorder`'s generic short-Weierstrass arithmetic, its `a` generic;
//! - verification is `ecdsa`'s, over [`VerifyingKey`](p320::VerifyingKey) and
//!   [`Signature`](p320::Signature).
//!
//! The crate verifies alone. Its scalar multiplication is `primeorder`'s variable-time backend,
//! which suits public values only: a secret scalar on it leaks through timing.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(unused_results)]
#![deny(clippy::let_underscore_must_use, clippy::let_underscore_untyped)]
// Nothing panics outside the tests. scripts/check_panic_sites.py refuses an
// allow of these lints there and finds the panics they cannot see.
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

/// One brainpool curve: its parameters (RFC 5639), its base and scalar fields, its point
/// arithmetic and its ECDSA types.
macro_rules! brainpool_curve {
    (
        $(#[$doc:meta])*
        curve: $curve:ident,
        uint: $uint:ident,
        bytes: $bytes:ident,
        p: $p:expr,
        p_generator: $p_generator:literal,
        q: $q:expr,
        q_generator: $q_generator:literal,
        a: $a:expr,
        b: $b:expr,
        x: $x:expr,
        y: $y:expr,
    ) => {
        use elliptic_curve::array::typenum::$bytes;
        use elliptic_curve::bigint::{Odd, $uint};
        use elliptic_curve::hazmat::FieldArithmetic;
        use elliptic_curve::{CurveArithmetic, PrimeCurveArithmetic};
        use primeorder::{PrimeCurveParams, mul_backend, point_arithmetic};

        pub use field::FieldElement;
        pub use scalar::Scalar;

        /// The prime p of the base field.
        const P_HEX: &str = $p;

        /// The prime order q of the base point.
        const Q_HEX: &str = $q;

        $(#[$doc])*
        #[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
        pub struct $curve;

        impl elliptic_curve::Curve for $curve {
            type FieldBytesSize = $bytes;
            type Uint = $uint;
            const ORDER: Odd<$uint> = Odd::<$uint>::from_be_hex(Q_HEX);
        }

        impl elliptic_curve::PrimeCurve for $curve {}

        impl elliptic_curve::point::PointCompression for $curve {
            const COMPRESS_POINTS: bool = false;
        }

        #[expect(
            deprecated,
            reason = "primefield 0.14's monty_field_params! calls crypto-bigint 0.7.11's deprecated `bits`"
        )]
        mod field {
            use elliptic_curve::bigint::$uint;
            use elliptic_curve::ff::PrimeField;
            use elliptic_curve::subtle::{Choice, ConstantTimeEq, CtOption};

            primefield::monty_field_params! {
                name: FieldParams,
                modulus: super::P_HEX,
                uint: $uint,
                byte_order: primefield::ByteOrder::BigEndian,
                multiplicative_generator: $p_generator,
                doc: "Montgomery parameters of the base field's prime p"
            }

            primefield::monty_field_element! {
                name: FieldElement,
                params: FieldParams,
                uint: $uint,
                doc: "An element of the base field, modulo p"
            }

            primefield::monty_field_arithmetic! {
                name: FieldElement,
                params: FieldParams,
                uint: $uint
            }

            impl elliptic_curve::ops::BatchInvert for FieldElement {}

            /// The Montgomery element a [`FieldElement`] wraps. Its `from_hex_vartime` reads a value
            /// at the integers' width: `FieldElement::from_hex_vartime` reads the field's byte size
            /// alone, which brainpoolP320r1's 384-bit integers exceed.
            pub(super) type Inner =
                primefield::MontyFieldElement<FieldParams, { <FieldParams>::LIMBS }>;
        }

        #[expect(
            deprecated,
            reason = "primefield 0.14's monty_field_params! calls crypto-bigint 0.7.11's deprecated `bits`"
        )]
        mod scalar {
            use elliptic_curve::bigint::{$uint, ArrayEncoding, Reduce};
            use elliptic_curve::ff::PrimeField;
            use elliptic_curve::scalar::{FromUintUnchecked, IsHigh};
            use elliptic_curve::subtle::{Choice, ConstantTimeEq, ConstantTimeGreater, CtOption};
            use primeorder::wnaf;

            use super::$curve;

            primefield::monty_field_params! {
                name: ScalarParams,
                modulus: super::Q_HEX,
                uint: $uint,
                byte_order: primefield::ByteOrder::BigEndian,
                multiplicative_generator: $q_generator,
                doc: "Montgomery parameters of the scalar field's prime q"
            }

            primefield::monty_field_element! {
                name: Scalar,
                params: ScalarParams,
                uint: $uint,
                doc: "An element of the scalar field, modulo q"
            }

            primefield::monty_field_arithmetic! {
                name: Scalar,
                params: ScalarParams,
                uint: $uint
            }

            /// The Montgomery element a [`Scalar`] wraps.
            type Inner = primefield::MontyFieldElement<ScalarParams, { <ScalarParams>::LIMBS }>;

            impl Reduce<$uint> for Scalar {
                fn reduce(w: &$uint) -> Self {
                    Self(<Inner as Reduce<$uint>>::reduce(w))
                }
            }

            /// A big-endian integer of the field's size, reduced modulo q (FIPS 186-5 §6.4.2).
            /// It is zero-padded to the integers' width, which may be wider.
            impl Reduce<elliptic_curve::FieldBytes<$curve>> for Scalar {
                fn reduce(bytes: &elliptic_curve::FieldBytes<$curve>) -> Self {
                    let mut wide = elliptic_curve::bigint::ByteArray::<$uint>::default();
                    for (to, from) in wide.iter_mut().rev().zip(bytes.iter().rev()) {
                        *to = *from;
                    }
                    Self::reduce(&<$uint>::from_be_byte_array(wide))
                }
            }

            elliptic_curve::scalar_impls!($curve, Scalar);
            wnaf::impl_wnaf_size_for_scalar!(Scalar);

            impl AsRef<Scalar> for Scalar {
                fn as_ref(&self) -> &Scalar {
                    self
                }
            }

            impl FromUintUnchecked for Scalar {
                type Uint = $uint;

                fn from_uint_unchecked(uint: Self::Uint) -> Self {
                    Self::from_uint_unchecked(uint)
                }
            }

            /// Above (q − 1) / 2.
            impl IsHigh for Scalar {
                fn is_high(&self) -> Choice {
                    const HALF: $uint =
                        <$curve as elliptic_curve::Curve>::ORDER.as_ref().shr_vartime(1);
                    self.to_canonical().ct_gt(&HALF)
                }
            }
        }

        /// A point in affine coordinates.
        pub type AffinePoint = primeorder::AffinePoint<$curve>;

        /// A point in projective coordinates.
        pub type ProjectivePoint = primeorder::ProjectivePoint<$curve>;

        impl CurveArithmetic for $curve {
            type AffinePoint = AffinePoint;
            type ProjectivePoint = ProjectivePoint;
            type Scalar = Scalar;
        }

        impl FieldArithmetic for $curve {
            type FieldElement = FieldElement;
        }

        impl PrimeCurveArithmetic for $curve {
            type CurveGroup = ProjectivePoint;
        }

        impl PrimeCurveParams for $curve {
            type PointArithmetic = point_arithmetic::EquationAIsGeneric;
            type Backend = mul_backend::VariableOnly;

            const EQUATION_A: FieldElement = FieldElement(field::Inner::from_hex_vartime($a));
            const EQUATION_B: FieldElement = FieldElement(field::Inner::from_hex_vartime($b));
            const GENERATOR: (FieldElement, FieldElement) = (
                FieldElement(field::Inner::from_hex_vartime($x)),
                FieldElement(field::Inner::from_hex_vartime($y)),
            );
        }

        /// Verification accepts a high S, as FIPS 186-5 §6.4.2 does.
        impl ecdsa::EcdsaCurve for $curve {
            const NORMALIZE_S: bool = false;
        }

        /// An ECDSA public key on the curve.
        pub type VerifyingKey = ecdsa::VerifyingKey<$curve>;

        /// An ECDSA signature on the curve: R ‖ S, each of the field's size.
        pub type Signature = ecdsa::Signature<$curve>;
    };
}

/// brainpoolP320r1 (RFC 5639 §3.5), which ISO/IEC 18013-5 pairs with SHA-384. crypto-bigint
/// encodes no 320-bit integer as bytes, so the curve's integers are 384-bit, each value written
/// with 16 leading zero digits, as NIST P-521's are 576-bit; an element still encodes in 40 bytes.
pub mod p320 {
    brainpool_curve! {
        /// brainpoolP320r1.
        curve: BrainpoolP320r1,
        uint: U384,
        bytes: U40,
        p: "0000000000000000d35e472036bc4fb7e13c785ed201e065f98fcfa6f6f40def4f92b9ec7893ec28fcd412b1f1b32e27",
        // p − 1 does not factor here, so this is p's smallest quadratic non-residue. As p ≡ 3
        // (mod 4), S = 1: a square root takes (p + 1) / 4 and −1 alone, and no other constant
        // reads the generator.
        p_generator: 5,
        q: "0000000000000000d35e472036bc4fb7e13c785ed201e065f98fcfa5b68f12a32d482ec7ee8658e98691555b44c59311",
        // q's smallest primitive root, over the factors of q − 1.
        q_generator: 6,
        a: "00000000000000003ee30b568fbab0f883ccebd46d3f3bb8a2a73513f5eb79da66190eb085ffa9f492f375a97d860eb4",
        b: "0000000000000000520883949dfdbc42d3ad198640688a6fe13f41349554b49acc31dccd884539816f5eb4ac8fb1f1a6",
        x: "000000000000000043bd7e9afb53d8b85289bcc48ee5bfe6f20137d10a087eb6e7871e2a10a599c710af8d0d39e20611",
        y: "000000000000000014fdd05545ec1cc8ab4093247f77275e0743ffed117182eaa9c77877aaac6ac7d35245d1692e8ee1",
    }
}

/// brainpoolP512r1 (RFC 5639 §3.7), which ISO/IEC 18013-5 pairs with SHA-512.
pub mod p512 {
    brainpool_curve! {
        /// brainpoolP512r1.
        curve: BrainpoolP512r1,
        uint: U512,
        bytes: U64,
        p: "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
        // p − 1 does not factor here, so this is p's smallest quadratic non-residue. As p ≡ 3
        // (mod 4), S = 1: a square root takes (p + 1) / 4 and −1 alone, and no other constant
        // reads the generator.
        p_generator: 2,
        q: "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
        // q's smallest primitive root, over the factors of q − 1.
        q_generator: 7,
        a: "7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
        b: "3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723",
        x: "81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822",
        y: "7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
    }
}
