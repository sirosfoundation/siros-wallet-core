//! Known answers of the RFC 7638 thumbprint: the thumbprints RFC 7638, Section 3.1,
//! RFC 8037, Appendix A.3 and RFC 9964, Appendix A.1 publish, digests computed over the
//! canonical form by hand for the synthetic keys, and the refusals.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use siros_mdoc::{Thumbprint, ThumbprintFault};

/// The ML-DSA-44 public key of RFC 9964, Appendix A.1: the all-zeros seed's key, the example's
/// `pub` member (its `raw_public_key`, base64url).
const RFC9964_ML_DSA_44_PUB: &str = "unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oPCyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvfKLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqSK-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4RdDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-qULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeHnXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMUkF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ";

/// The JWK SHA-256 thumbprints of the published keys — RFC 7638, Section 3.1's RSA example,
/// RFC 8037, Appendix A.3's Ed25519 key, RFC 9964, Appendix A.1's ML-DSA-44 key, whose `kid`
/// is its published thumbprint — and of the synthetic keys, whose digests were computed over
/// the canonical form by hand. The optional members of the RSA example (its `alg`, its `kid`)
/// contribute nothing (RFC 7638, Section 3.2.2).
#[test]
fn the_thumbprints_of_the_published_and_synthetic_keys() {
    let ec = |byte: u8| URL_SAFE_NO_PAD.encode([byte; 32]);
    let ed448 = URL_SAFE_NO_PAD.encode((0u8..57).collect::<Vec<_>>());
    let cases = [
        // RFC 7638, Section 3.1: the RSA example, with its published digest.
        (
            json!({"kty": "RSA",
                   "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
                   "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"}),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs",
        ),
        // RFC 8037, Appendix A.3: the Ed25519 public key, with its published digest.
        (
            json!({"kty": "OKP", "crv": "Ed25519",
                   "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
        ),
        // RFC 9964, Appendix A.1: the ML-DSA-44 key, whose `kid` is its thumbprint
        // (Section 6: the members hash in the order `alg`, `kty`, `pub`).
        (
            json!({"kty": "AKP", "alg": "ML-DSA-44", "pub": RFC9964_ML_DSA_44_PUB}),
            "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o",
        ),
        // The synthetic keys, their digests computed over the canonical form by hand:
        // the EC key of `x` 0x11 and `y` 0x22, the Ed448 key of `x` 0..=56, the ML-DSA-65
        // key of `pub` 0x37.
        (
            json!({"kty": "EC", "crv": "P-256", "x": ec(0x11), "y": ec(0x22)}),
            "ugY8VyWJ3QiYuQ_hQAQP0JMQHAUNJOlEL8zKq2J7hGY",
        ),
        (
            json!({"kty": "OKP", "crv": "Ed448", "x": ed448}),
            "ZyNtjb3e9X0TeCv0RpLBOXI5pIAYmbpjGNo9u-J97u0",
        ),
        (
            json!({"kty": "AKP", "alg": "ML-DSA-65",
                   "pub": URL_SAFE_NO_PAD.encode([0x37; 1952])}),
            "kqc6C16YGjgGw7JpuJ6HRYjiv206w26kz7gGubEkVEw",
        ),
    ];
    for (jwk, expected) in cases {
        let thumbprint = Thumbprint::of_text(&jwk.to_string())
            .unwrap_or_else(|fault| panic!("the thumbprint of {jwk}: {fault}"));
        assert_eq!(URL_SAFE_NO_PAD.encode(thumbprint.as_bytes()), expected);
    }
}

/// A JWK of a key type whose required members no thumbprint names has no thumbprint at all
/// (RFC 7638, Section 3.2; the OKP and AKP members come from RFC 8037, Section 2, and
/// RFC 9964, Section 6).
#[test]
fn a_jwk_of_no_thumbprint_key_type_refuses() {
    for jwk in [
        json!({}),
        json!({"crv": "P-256", "x": "AA", "y": "AA"}),
        json!({"kty": "RSA2", "n": "AA", "e": "AQAB"}),
    ] {
        assert!(
            matches!(
                Thumbprint::of_text(&jwk.to_string()),
                Err(ThumbprintFault::KeyType { .. })
            ),
            "the JWK {jwk} has no thumbprint key type"
        );
    }
}

/// A JWK missing one of its type's thumbprint members, or holding it as no string, has no
/// thumbprint at all — never one over the members that remain (RFC 7638, Section 3.2;
/// RFC 9964, Section 6).
#[test]
fn a_jwk_missing_a_thumbprint_member_refuses() {
    let cases = [
        (json!({"kty": "EC", "crv": "P-256", "x": "AA"}), "y"),
        (json!({"kty": "EC", "crv": "P-256", "x": "AA", "y": 7}), "y"),
        (json!({"kty": "OKP", "crv": "Ed25519"}), "x"),
        (json!({"kty": "AKP", "alg": "ML-DSA-44"}), "pub"),
        (json!({"kty": "AKP", "pub": "AA"}), "alg"),
        (json!({"kty": "RSA", "e": "AQAB"}), "n"),
        (json!({"kty": "oct", "kid": "k-1"}), "k"),
    ];
    for (jwk, member) in cases {
        match Thumbprint::of_text(&jwk.to_string()) {
            Err(ThumbprintFault::Member {
                member: missing, ..
            }) => {
                assert_eq!(missing, member, "the JWK {jwk}");
            }
            _ => panic!("the JWK {jwk} misses its {member} member"),
        }
    }
}
