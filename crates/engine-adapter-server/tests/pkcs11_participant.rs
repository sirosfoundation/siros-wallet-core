//! The PKCS#11 participant credential's algorithm derivation (#399): the
//! signing algorithm comes from the TOKEN KEY — `CKA_KEY_TYPE` names the
//! key's family, `CKA_EC_PARAMS` its curve — never from
//! `ENGINE_PKCS11_ALG`, which becomes a startup cross-check: a non-empty
//! value that differs from the key's own algorithm refuses the credential
//! at construction, the engine's start line.
//!
//! A real SoftHSM token, provisioned the way a deployment does: software
//! keys generated (rcgen for the EC curves, openssl for RSA), a
//! certificate issued over each, the private key imported
//! (`softhsm2-util --import`). The suite skips when softhsm2-util (or the
//! module) is absent. The oracle: a signature the credential mints
//! verifies under the leaf certificate's key in jose-rs's software
//! verifier — the same JWS layer the software credential rides — and the
//! compact form's protected header names the derived algorithm.
//!
//! SoftHSM reads `SOFTHSM2_CONF` at the process's `C_Initialize` and a
//! second `C_Login` while one session is open fails closed (kryptering),
//! so the whole binary shares ONE token and the cases run one at a time
//! under [`CASE_LOCK`].

use std::path::Path;
use std::process::Command;

use engine_adapter_server::participant::{ParticipantCredential, Pkcs11ParticipantCredential};

/// The SoftHSM module this machine's softhsm2-util pairs with.
const MODULE: &str = "/usr/lib/softhsm/libsofthsm2.so";
const PIN: &str = "engine-test-pin-4931";

/// Every case holds this lock for its whole body: the credentials open
/// authenticated sessions on the ONE token, and a second `C_Login` while
/// one is open fails closed — so the cases run one at a time, the dropped
/// session (and its `C_Finalize`) always ahead of the next connect.
static CASE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The one token this binary provisions.
static TOKEN: std::sync::OnceLock<Option<Token>> = std::sync::OnceLock::new();

/// A key on the token: its label, and the certificate issued over it —
/// the chain the credential carries and the oracle's trust root.
struct Key {
    label: &'static str,
    cert_pem: String,
}

/// The provisioned token: one key per kind the credential derives an
/// algorithm for, each under its own label.
struct Token {
    p256: Key,
    p384: Key,
    rsa: Key,
}

fn on_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).any(|dir| dir.join(bin).is_file()))
        .unwrap_or(false)
}

/// `softhsm2-util` under this token's `SOFTHSM2_CONF`.
fn softhsm(conf: &Path, args: &[&str]) -> bool {
    Command::new("softhsm2-util")
        .env("SOFTHSM2_CONF", conf)
        .args(args)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// Provision the token: the conf, the initialized token, the three keys
/// imported, and `SOFTHSM2_CONF` set for the process. `None` skips the
/// suite (softhsm2-util, openssl or the module absent, or provisioning
/// failed).
fn provision() -> Option<Token> {
    if !on_path("softhsm2-util") || !Path::new(MODULE).is_file() {
        return None;
    }
    let dir = std::env::temp_dir().join(format!(
        "engine-softhsm-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("tokens")).ok()?;
    let conf = dir.join("softhsm2.conf");
    std::fs::write(
        &conf,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            dir.join("tokens").display()
        ),
    )
    .ok()?;
    if !softhsm(
        &conf,
        &[
            "--init-token",
            "--free",
            "--label",
            "engine-test",
            "--so-pin",
            "engine-test-so-pin",
            "--pin",
            PIN,
        ],
    ) {
        return None;
    }
    // The process's token location, set before any module initialization.
    std::env::set_var("SOFTHSM2_CONF", &conf);

    let import = |pem: &Path, label: &str| {
        softhsm(
            &conf,
            &[
                "--import",
                pem.to_str()?,
                "--token",
                "engine-test",
                "--label",
                label,
                "--id",
                "01",
                "--pin",
                PIN,
            ],
        )
        .then_some(())
    };
    // The EC keys: rcgen generates, signs each certificate, exports the
    // PKCS#8 PEM softhsm2-util imports.
    let ec = |label: &'static str, alg: &'static rcgen::SignatureAlgorithm| -> Option<Key> {
        let key_pair = rcgen::KeyPair::generate_for(alg).ok()?;
        let pem = dir.join(format!("{label}.pem"));
        std::fs::write(&pem, key_pair.serialize_pem()).ok()?;
        import(&pem, label)?;
        let params = rcgen::CertificateParams::new(vec!["participant.example".to_owned()]).ok()?;
        let cert = params.self_signed(&key_pair).ok()?;
        Some(Key {
            label,
            cert_pem: cert.pem(),
        })
    };
    // The RSA key: openssl generates and self-signs (rcgen's RSA needs the
    // aws-lc backend this build does not carry), the way a deployment
    // imports one.
    let rsa = || -> Option<Key> {
        if !on_path("openssl") {
            return None;
        }
        let label = "engine-signing-rsa";
        let key_pem = dir.join(format!("{label}.pem"));
        let ok = |out: std::process::Output| out.status.success();
        ok(Command::new("openssl")
            .arg("genpkey")
            .args(["-algorithm", "RSA"])
            .arg("-pkeyopt")
            .arg("rsa_keygen_bits:2048")
            .arg("-out")
            .arg(&key_pem)
            .output()
            .ok()?)
        .then_some(())?;
        let cert_pem = dir.join(format!("{label}.cert.pem"));
        ok(Command::new("openssl")
            .arg("req")
            .args(["-new", "-x509", "-days", "1"])
            .arg("-key")
            .arg(&key_pem)
            .arg("-subj")
            .arg("/CN=participant.example")
            .arg("-out")
            .arg(&cert_pem)
            .output()
            .ok()?)
        .then_some(())?;
        import(&key_pem, label)?;
        Some(Key {
            label,
            cert_pem: std::fs::read_to_string(cert_pem).ok()?,
        })
    };
    Some(Token {
        p256: ec("engine-signing-p256", &rcgen::PKCS_ECDSA_P256_SHA256)?,
        p384: ec("engine-signing-p384", &rcgen::PKCS_ECDSA_P384_SHA384)?,
        rsa: rsa()?,
    })
}

/// The binary's token, provisioned on first use.
fn token() -> Option<&'static Token> {
    TOKEN.get_or_init(provision).as_ref()
}

/// A case's lock: the whole body runs under it.
fn case_lock() -> std::sync::MutexGuard<'static, ()> {
    CASE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The credential from the token's `key`, with `ENGINE_PKCS11_ALG`
/// carrying `engine_alg` (empty: the variable unset).
fn credential(key: &Key, engine_alg: &str) -> Result<Pkcs11ParticipantCredential, String> {
    Pkcs11ParticipantCredential::new(MODULE, None, PIN, key.label, engine_alg, &key.cert_pem)
}

/// The DER bytes of the first certificate in a PEM chain.
fn pem_der(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let begin = pem.find(BEGIN)? + BEGIN.len();
    let end = pem[begin..].find(END)? + begin;
    let text: String = pem[begin..end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

/// The key's certificate's public key as a JWK — the oracle: a signature
/// that verifies under it proves the token's key signed.
fn leaf_verifier(key: &Key) -> jose_rs::jwk::Jwk {
    let der = pem_der(&key.cert_pem).expect("the chain's leaf decodes");
    jose_rs::jwk::cert::public_jwk_from_certificate_der(&der).expect("the leaf parses")
}

/// The credential signs a probe that verifies under its key's certificate
/// in jose-rs's software verifier — the derivation is real, not a name:
/// the ES256 arm over a P-384 key would fail the verification, and the
/// token's mechanism (validated by kryptering against the same
/// `CKA_EC_PARAMS` the derivation read) signs what the header says.
fn signs_and_verifies(credential: &Pkcs11ParticipantCredential, key: &Key) {
    let header = jose_rs::header::JoseHeader::new(credential.algorithm());
    let probe = credential
        .sign_compact(b"pkcs11-participant-probe", &header)
        .expect("the token key signs");
    jose_rs::jws::compact::verify_with_jwk(&leaf_verifier(key), &probe)
        .expect("verifies under the leaf certificate's key");
}

/// #399: a P-384 token key derives ES384 — the algorithm comes from the
/// key, so the default deployment (no `ENGINE_PKCS11_ALG`) signs ES384;
/// the pre-fix code named ES256 by default and refused the key.
#[test]
fn a_p384_token_key_derives_es384() {
    let Some(token) = token() else { return };
    let _case = case_lock();
    let credential = credential(&token.p384, "").expect("the credential builds");
    assert_eq!(credential.algorithm(), "ES384");
    signs_and_verifies(&credential, &token.p384);
}

/// The P-256 arm of the same derivation: ES256.
#[test]
fn a_p256_token_key_derives_es256() {
    let Some(token) = token() else { return };
    let _case = case_lock();
    let credential = credential(&token.p256, "").expect("the credential builds");
    assert_eq!(credential.algorithm(), "ES256");
    signs_and_verifies(&credential, &token.p256);
}

/// The RSA arm of the same derivation (the software path's RSA key):
/// an RSA token key derives RS256.
#[test]
fn an_rsa_token_key_derives_rs256() {
    let Some(token) = token() else { return };
    let _case = case_lock();
    let credential = credential(&token.rsa, "").expect("the credential builds");
    assert_eq!(credential.algorithm(), "RS256");
    signs_and_verifies(&credential, &token.rsa);
}

/// `ENGINE_PKCS11_ALG` that AGREES with the key's own algorithm builds:
/// the deployment may still say what the key says.
#[test]
fn an_agreeing_engine_alg_builds() {
    let Some(token) = token() else { return };
    let _case = case_lock();
    let credential = credential(&token.p384, "ES384").expect("agrees with the key");
    assert_eq!(credential.algorithm(), "ES384");
    signs_and_verifies(&credential, &token.p384);
}

/// #399's refusal: `ENGINE_PKCS11_ALG` that DIFFERS from the key's own
/// algorithm refuses the credential at construction — the engine's start
/// line — naming both, never a silent sign under the configured name.
#[test]
fn a_differing_engine_alg_refuses() {
    let Some(token) = token() else { return };
    let _case = case_lock();
    let refusal = credential(&token.p384, "ES256")
        .err()
        .expect("refuses at startup");
    assert!(
        refusal.contains("ES256") && refusal.contains("ES384"),
        "names the configured and the derived: {refusal}"
    );
}
