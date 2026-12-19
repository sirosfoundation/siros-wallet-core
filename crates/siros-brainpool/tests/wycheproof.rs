//! Both curves against Wycheproof's ECDSA verification vectors, and RFC 5639's base points on
//! their curves. `tests/data/wycheproof/SOURCE` names the vectors' origin. Every `valid` case
//! verifies, and every `invalid` case is refused, a signature that does not decode included. The
//! files hold no `acceptable` case.

use ecdsa::signature::hazmat::PrehashVerifier as _;
use elliptic_curve::sec1::FromSec1Point as _;
use primeorder::PrimeCurveParams;
use serde_json::Value;
use sha2::Digest as _;
use siros_brainpool::{p320, p512};

fn unhex(text: &str) -> Vec<u8> {
    base16ct::mixed::decode_vec(text).expect("hexadecimal")
}

/// Compare each signature with its Wycheproof verdict, including malformed DER.
fn run(file: &str, verifies: impl Fn(&[u8], &[u8], &[u8]) -> bool) {
    let vectors: Value = serde_json::from_str(file).expect("JSON");
    let mut cases = 0u64;
    for group in vectors["testGroups"].as_array().expect("groups") {
        let key = unhex(group["publicKey"]["uncompressed"].as_str().expect("a key"));
        for case in group["tests"].as_array().expect("cases") {
            let message = unhex(case["msg"].as_str().expect("a message"));
            let signature = unhex(case["sig"].as_str().expect("a signature"));
            let result = if verifies(&key, &signature, &message) {
                "valid"
            } else {
                "invalid"
            };
            assert_eq!(
                case["result"], result,
                "case {}: {}",
                case["tcId"], case["comment"]
            );
            cases += 1;
        }
    }
    assert!(cases > 0);
    assert_eq!(Some(cases), vectors["numberOfTests"].as_u64());
}

#[test]
fn brainpool_p320r1_meets_wycheproofs_vectors() {
    run(
        include_str!("data/wycheproof/ecdsa_brainpoolP320r1_sha384_test.json"),
        |key, signature, message| {
            let (Ok(key), Ok(signature)) = (
                p320::VerifyingKey::from_sec1_bytes(key),
                p320::Signature::from_der(signature),
            ) else {
                return false;
            };
            key.verify_prehash(&sha2::Sha384::digest(message), &signature)
                .is_ok()
        },
    );
}

#[test]
fn brainpool_p512r1_meets_wycheproofs_vectors() {
    run(
        include_str!("data/wycheproof/ecdsa_brainpoolP512r1_sha512_test.json"),
        |key, signature, message| {
            let (Ok(key), Ok(signature)) = (
                p512::VerifyingKey::from_sec1_bytes(key),
                p512::Signature::from_der(signature),
            ) else {
                return false;
            };
            key.verify_prehash(&sha2::Sha512::digest(message), &signature)
                .is_ok()
        },
    );
}

/// RFC 5639 §3.5 and §3.7: each base point G = (x, y) lies on y² = x³ + Ax + B, the values as the
/// RFC writes them. The curve decodes G's SEC 1 encodings to its generator: the uncompressed one,
/// and the compressed one of x and y's parity (SEC 1 §2.3.4), which takes a square root.
#[test]
fn rfc_5639s_base_points_lie_on_their_curves() {
    macro_rules! on_curve {
        ($curve:ty, $module:ident, $x:expr, $y:expr) => {{
            let (x, y) = <$curve as PrimeCurveParams>::GENERATOR;
            let (a, b) = (
                <$curve as PrimeCurveParams>::EQUATION_A,
                <$curve as PrimeCurveParams>::EQUATION_B,
            );
            assert_eq!(
                y.square() - (x.square() * x + a * x + b),
                $module::FieldElement::ZERO,
                "y² = x³ + Ax + B"
            );
            let (x, y) = (unhex($x), unhex($y));
            let odd = y.last().expect("a y") & 1;
            let uncompressed = [&[0x04][..], &x, &y].concat();
            let compressed = [&[0x02 | odd][..], &x].concat();
            for point in [uncompressed, compressed] {
                let encoded = elliptic_curve::sec1::Sec1Point::<$curve>::from_bytes(&point)
                    .expect("a SEC 1 point");
                let decoded = Option::<$module::AffinePoint>::from(
                    $module::AffinePoint::from_sec1_point(&encoded),
                )
                .expect("G decodes on its curve");
                assert_eq!(
                    decoded,
                    $module::AffinePoint::from(
                        <$module::ProjectivePoint as elliptic_curve::group::Group>::generator()
                    ),
                    "the RFC's G, {} bytes, is the curve's generator",
                    point.len()
                );
            }
        }};
    }
    on_curve!(
        p320::BrainpoolP320r1,
        p320,
        "43BD7E9AFB53D8B85289BCC48EE5BFE6F20137D10A087EB6E7871E2A10A599C710AF8D0D39E20611",
        "14FDD05545EC1CC8AB4093247F77275E0743FFED117182EAA9C77877AAAC6AC7D35245D1692E8EE1"
    );
    on_curve!(
        p512::BrainpoolP512r1,
        p512,
        "81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822",
        "7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892"
    );
}
