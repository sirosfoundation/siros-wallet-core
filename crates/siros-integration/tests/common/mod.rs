//! What the tests share: the HAIP and WE BUILD builds' hosts and registries, W3C SRI written from
//! its definition, and the test app's context of a presentation: the testkit's sources in the
//! wallet's language.

#![allow(dead_code, reason = "each test binary uses a part")]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use siros_i18n::Context;
use siros_mdoc::{DeviceMac, Mdoc, TestDeviceMac};
use siros_openid4vp::hash::Sha2;
use siros_openid4vp::host::{Haip, Platform, RequestDecryption, Timestamp};
use siros_openid4vp::modes::{DcApiJwt, DirectPost, DirectPostJwt};
use siros_openid4vp::plugins::Registry;
use siros_openid4vp::routing::VpToken;
use siros_openid4vp::rows::Env;
use siros_openid4vp::uri::{EncryptedRequests, RequestPost};
use siros_paso::{
    CoseEncrypt, IssuerTrust, MetadataSignatures, Paso, PasoProfile, RandomIds, RootCertificate,
    TestCoseEncrypt, TestIssuerTrust, TestMetadataSignatures, TestPaso, TestRandomIds,
};
use siros_qes::QesProfile;
use siros_sdjwt::SdJwtVc;
use siros_testkit::render::Language;
use siros_testkit::{TestHaip, TestPlatform, TestRequestDecryption};
use siros_ts12::{AttestationType, Ts12Profile};

siros_testkit::test_host! {
    /// The HAIP build's host: every module, each a test double.
    #[derive(Debug, Clone, Default)]
    pub struct HaipHost {
        handles {
            platform: TestPlatform => Platform,
            paso: TestPaso => Paso,
            random_ids: TestRandomIds => RandomIds,
            issuer_trust: TestIssuerTrust => IssuerTrust
        }
        zero_sized {
            TestHaip => Haip,
            TestMetadataSignatures => MetadataSignatures,
            TestRequestDecryption => RequestDecryption
        }
        optional { TestCoseEncrypt => CoseEncrypt, TestDeviceMac => DeviceMac }
        lacks {}
    }
}

siros_testkit::test_host! {
    /// The WE BUILD build's host: no `CoseEncrypt` and no `DeviceMac` (section 4.10.4).
    #[derive(Debug, Clone, Default)]
    pub struct WeBuildHost {
        handles {
            platform: TestPlatform => Platform,
            paso: TestPaso => Paso,
            random_ids: TestRandomIds => RandomIds,
            issuer_trust: TestIssuerTrust => IssuerTrust
        }
        zero_sized {
            TestHaip => Haip,
            TestMetadataSignatures => MetadataSignatures,
            TestRequestDecryption => RequestDecryption
        }
        optional {}
        lacks { CoseEncrypt }
    }
}

/// CS-12 §7.1 item 2: the three base types, which the wallet writes TS12's document for.
pub const WE_BUILD_TYPES: [AttestationType; 3] = [
    siros_syntax::checked!(
        AttestationType,
        "https://webuildconsortium.eu/sca/sca-iban/1.0"
    ),
    siros_syntax::checked!(
        AttestationType,
        "https://webuildconsortium.eu/sca/sca-user/1.0"
    ),
    siros_syntax::checked!(
        AttestationType,
        "https://webuildconsortium.eu/sca/sca-card-dpc/1.0"
    ),
];

/// The WE BUILD build's registry (section 4.10.4): SD-JWT VC, `x509_hash` alone, siros-paso and
/// siros-ts12's profile, CS-02's rule and answer reader, `direct_post.jwt`, `direct_post`'s errors and `dc_api.jwt`,
/// the POST of `wallet_metadata` with encrypted Request Objects, `Sha2`.
pub fn we_build_registry() -> Result<Registry<WeBuildHost>, String> {
    let mut builder = Registry::<WeBuildHost>::builder();
    builder.hash(Sha2::Sha256);
    builder.response_type(VpToken);
    builder.jwe_mode(DirectPostJwt);
    builder.error_mode(DirectPostJwt);
    builder.error_mode(DirectPost);
    builder.jwe_mode(DcApiJwt);
    builder.request_post(RequestPost);
    builder.request_encryption(EncryptedRequests);
    builder.format(SdJwtVc::new().map_err(|e| e.to_string())?);
    builder.client_prefix(siros_x509::X509Hash);
    PasoProfile::default()
        .register(&mut builder)
        .map(drop)
        .map_err(|e| e.to_string())?;
    Ts12Profile::default()
        .register(&mut builder)
        .map(drop)
        .map_err(|e| e.to_string())?;
    builder.object_rule(siros_webuild::Cs02Claims);
    builder.answer_reader(siros_webuild::Cs02ErrorAnswer);
    builder.build().map_err(|e| e.to_string())
}

impl HaipHost {
    /// The host whose platform and PaSO module both read the clock at `now`, its trust store
    /// siros-x509's test root.
    pub fn at(now: Timestamp) -> Self {
        Self {
            platform: TestPlatform::at(now),
            paso: TestPaso::at(now),
            random_ids: TestRandomIds::default(),
            issuer_trust: TestIssuerTrust {
                roots: vec![
                    RootCertificate::parse(&siros_testkit::x509::root().expect("the root"))
                        .expect("a certificate"),
                ],
            },
        }
    }
}

/// The real registry: the SD-JWT VC and mdoc formats, PaSO under `urn:paso:sca:`, QES
/// for its type, the test Verifier's Client Identifier Prefix and siros-x509's two.
pub fn registry() -> Result<Registry<HaipHost>, String> {
    registry_with(PasoProfile::default())
}

/// The real registry with this PaSO profile.
pub fn registry_with(paso: PasoProfile) -> Result<Registry<HaipHost>, String> {
    let mut builder = Registry::<HaipHost>::builder();
    siros_testkit::fixtures::openid4vp(&mut builder);
    builder.format(SdJwtVc::new().map_err(|e| e.to_string())?);
    builder.format(Mdoc::new().map_err(|e| e.to_string())?);
    paso.register(&mut builder)
        .map(drop)
        .map_err(|e| e.to_string())?;
    siros_qes::register(&mut builder, QesProfile::default()).map_err(|e| e.to_string())?;
    builder.client_prefix(siros_testkit::TestPrefix::Request);
    builder.client_prefix(siros_x509::X509Hash);
    builder.client_prefix(siros_x509::X509SanDns);
    builder.build().map_err(|e| e.to_string())
}

/// A PNG of a size: the signature, an IHDR chunk, an IDAT chunk of `idat` and IEND, each with
/// its CRC. It takes 57 bytes plus the length of `idat`.
pub fn png(width: u32, height: u32, idat: &[u8]) -> Vec<u8> {
    let chunk = |kind: &[u8], data: &[u8]| {
        let mut out = u32::try_from(data.len())
            .expect("a chunk length")
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc = 0xFFFF_FFFFu32;
        for byte in kind.iter().chain(data) {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        out.extend_from_slice(&(!crc).to_be_bytes());
        out
    };
    let mut header = width.to_be_bytes().to_vec();
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, 0]);
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend(chunk(b"IHDR", &header));
    out.extend(chunk(b"IDAT", idat));
    out.extend(chunk(b"IEND", &[]));
    out
}

/// W3C SRI integrity metadata with sha256.
pub fn sri(content: &[u8]) -> String {
    format!("sha256-{}", STANDARD.encode(Sha256::digest(content)))
}

/// The placement the plug-in of `format` states: siros-mdoc's, siros-sdjwt's or the test
/// format's; `None` for another format.
pub fn placement(
    format: &siros_openid4vp::ids::FormatId<'_>,
) -> Option<siros_openid4vp::wallet_metadata::Placement> {
    let mdoc = siros_mdoc::Mdoc::new().expect("the mdoc plug-in");
    let sd_jwt = siros_sdjwt::SdJwtVc::new().expect("the SD-JWT VC plug-in");
    let test = siros_testkit::TestFormat::new().expect("the test format");
    siros_testkit::fixtures::placement(&[&mdoc, &sd_jwt, &test], format)
}

/// How the wallet words a PaSO amount (View §3 MAY): the test app's wording formats the number
/// in its currency (`€49.99`); a wallet may write it as given, the number then the code
/// (`49.99 EUR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Amounts {
    /// Formatted in the currency.
    Formatted,
    /// As written.
    Written,
}

/// The wallet's own context: the test app's sources in `env`'s [`Language::of`], its amounts worded
/// as `amounts`.
pub fn own_modules(env: &Env, amounts: Amounts) -> &'static Context<'static> {
    let language = Language::of(env);
    match amounts {
        Amounts::Formatted => language.shared().expect("the test app's sources"),
        Amounts::Written => language.amounts_written().expect("the test app's sources"),
    }
}
