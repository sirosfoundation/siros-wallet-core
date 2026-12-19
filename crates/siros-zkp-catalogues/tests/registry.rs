//! The rulebook registry's proof (#198): the dispatch — the entry IDs resolve to their
//! shapes, an unknown id refuses — and the selection, per system, composes byte-identical
//! presentations through both entries (`config nym_auth`, the default, and
//! `native nym_auth`, the native plugin), each accepted by both verifiers.
//!
//! `tests/config_equivalence.rs` pins the chains the two entries compose (the pattern
//! driven by the config against the hand-written reference); this file pins the registry:
//! the selection surface and the dispatch that composes either shape. The composition
//! points are the wasm presenter's (`registry::present` — the first option with a usable
//! pair) and the native respond flow's (`registry::prepare` — the chosen option), which
//! the presentation crate's `rulebook` test drives end to end.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use serde_json::{json, Value};
use siros_mdoc::stored::StoredMdoc as Mdoc;
use siros_trust::{AdmittedIssuer, Certificate, IssuerChain, TrustStore, Unadmitted};
use siros_zkp_catalogues::attestation::SecretSeed;
use siros_zkp_catalogues::date::DateTime;
use siros_zkp_catalogues::layout::Layout;
use siros_zkp_catalogues::pattern::verify as config_verify;
use siros_zkp_catalogues::registry::{self, entry, Shape};
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::testing::{
    client_metadata, device_signature, expected_pseudonym, issue, query, session, Issuer, Spec,
    TestProver, TestVerifier, CLIENT_ID, NONCE, NOW, SEED,
};
use siros_zkp_catalogues::verify::{verify, Tolerance, VerifyInput};
use siros_zkp_req::ZkpReqQuery;
use zeroize::Zeroizing;

/// The dispatch: every entry resolves to its shape, the default is the config-composed
/// chain, and an id the registry does not carry refuses.
#[test]
fn the_entries_resolve_and_an_unknown_id_refuses() {
    assert_eq!(Shape::of(entry::CONFIG_NYM_AUTH), Some(Shape::Config));
    assert_eq!(Shape::of(entry::NATIVE_NYM_AUTH), Some(Shape::Native));
    // The ids round-trip.
    assert_eq!(Shape::Config.id(), entry::CONFIG_NYM_AUTH);
    assert_eq!(Shape::Native.id(), entry::NATIVE_NYM_AUTH);
    // The default: the config-composed chain (#198's cutover, validated live as the
    // default — v0.12.0), not the native plugin.
    assert_eq!(Shape::DEFAULT, Shape::Config);
    // An unknown id refuses: no guessing a shape.
    for unknown in [
        "",
        "nym_auth",
        "config",
        "native",
        "config nym_auth ",
        "native nym_auth!",
    ] {
        assert_eq!(Shape::of(unknown), None, "{unknown:?}");
    }
}

/// The admission of the fixture credential's issuer chain for the query, against an empty
/// trust store, at `now` — the same glue the wasm presenter and the e2e chains run.
fn admission(query: &Value, mdoc: &Mdoc, now: DateTime) -> Result<AdmittedIssuer, Unadmitted> {
    let x5chain = mdoc.issuer_auth().x5chain();
    let chain = IssuerChain::parse(
        x5chain.first().as_bytes(),
        x5chain
            .certificates()
            .skip(1)
            .map(siros_openid4vp::wallet::DerCertificate::as_bytes),
    )
    .unwrap();
    siros_zkp_catalogues::testing::read_query(query, |query| {
        AdmittedIssuer::resolve(
            query,
            Some(&chain),
            &TrustStore::parse("[]").unwrap(),
            siros_openid4vp::host::Timestamp(u64::try_from(now.unix()).unwrap()),
        )
    })
    .unwrap()
}

/// The presentation of `query` and `data` with `system`, in the session of [`NONCE`],
/// composed through the registry's `present` — the wasm surface's composition: the first
/// option with a usable pair.
fn present(
    shape: Shape,
    system: NymAuthSystem,
    query: &Value,
    data: &str,
    seed: &[u8; 16],
) -> registry::Prepared {
    let now = DateTime::from_unix(NOW).unwrap();
    let zkp_query = siros_zkp_catalogues::testing::read_query(query, ZkpReqQuery::parse)
        .unwrap()
        .unwrap();
    let formats = siros_zkp_req::ZkpFormats::from_client_metadata(&client_metadata()).unwrap();
    let mdoc = Mdoc::parse(data).unwrap();
    let issuer = admission(query, &mdoc, now).unwrap();
    registry::present(
        shape,
        &system.id(),
        &zkp_query,
        &formats,
        &mdoc,
        &issuer,
        &SecretSeed::new(Zeroizing::new(*seed)),
        &session(query, NONCE),
        now,
    )
    .unwrap()
}

/// The same presentation composed through the registry's `prepare` — the native respond
/// flow's composition: the chosen option (the first that answers) and the choice's system.
fn prepare(
    shape: Shape,
    system: NymAuthSystem,
    query: &Value,
    data: &str,
    seed: &[u8; 16],
) -> registry::Prepared {
    let now = DateTime::from_unix(NOW).unwrap();
    let zkp_query = siros_zkp_catalogues::testing::read_query(query, ZkpReqQuery::parse)
        .unwrap()
        .unwrap();
    let formats = siros_zkp_req::ZkpFormats::from_client_metadata(&client_metadata()).unwrap();
    let mdoc = Mdoc::parse(data).unwrap();
    let issuer = admission(query, &mdoc, now).unwrap();
    registry::prepare(
        shape,
        system,
        0,
        &zkp_query,
        &formats,
        &mdoc,
        &issuer,
        &SecretSeed::new(Zeroizing::new(*seed)),
        &session(query, NONCE),
        now,
    )
    .unwrap()
}

/// The verifier's input for a presentation, at the flow test's clock and tolerance.
fn verify_input<'a>(
    query: &'a Value,
    metadata: &'a Value,
    trust_anchors: &'a [Certificate],
    presentation: &'a [u8],
    session: &'a siros_zkp_catalogues::presenter::Session,
) -> VerifyInput<'a> {
    VerifyInput {
        query,
        client_metadata: metadata,
        session,
        presentation,
        now: DateTime::from_unix(NOW + 5).unwrap(),
        tolerance: Tolerance::seconds(60, 600),
        trust_anchors,
    }
}

/// Both registry entries compose the same presentation, per system, per composition: the
/// statement, the data to sign and the derivation's pseudonym agree; the presentations are
/// BYTE-IDENTICAL; and each Verifier — the reference's and the config-composed verify —
/// accepts either with the same verdict. The default selection is the config entry's.
#[test]
fn the_selections_compose_byte_identical_presentations_per_system() {
    let query = {
        let mut q = query(Some("18+"), true);
        q["_req_sets"] = json!([[0, 1], [0]]);
        q
    };
    let ds = Issuer::root(0x11, "Test Document Signer");
    let data = issue(&ds, &Spec::default());
    let trust_anchors = [Certificate::parse(&ds.der).unwrap()];
    let metadata = client_metadata();
    let session = session(&query, NONCE);

    for &system in Layout::V1Items.systems() {
        for composition in [
            present as fn(Shape, NymAuthSystem, &Value, &str, &[u8; 16]) -> _,
            prepare,
        ] {
            let config = composition(Shape::Config, system, &query, &data, &SEED);
            let native = composition(Shape::Native, system, &query, &data, &SEED);
            let default = composition(Shape::DEFAULT, system, &query, &data, &SEED);

            // The statement, the data to sign and the derivation's known answer.
            assert_eq!(config.statement(), native.statement(), "{system:?}");
            assert_eq!(
                config.data_to_sign().as_bytes(),
                native.data_to_sign().as_bytes(),
                "{system:?}"
            );
            assert_eq!(
                config.pseudonym().unwrap().as_bytes(),
                &expected_pseudonym(&SEED, CLIENT_ID),
                "{system:?}"
            );

            // The presentation: byte-identical, and the default selection is the config
            // entry's.
            let signature =
                device_signature(Spec::default().device, native.data_to_sign().as_bytes());
            let config_bytes = config
                .prove(&signature, &TestProver { fail: None })
                .unwrap()
                .encode()
                .unwrap();
            let native_bytes = native
                .prove(&signature, &TestProver { fail: None })
                .unwrap()
                .encode()
                .unwrap();
            let default_bytes = default
                .prove(&signature, &TestProver { fail: None })
                .unwrap()
                .encode()
                .unwrap();
            assert_eq!(config_bytes, native_bytes, "{system:?}: the entries differ");
            assert_eq!(
                default_bytes, config_bytes,
                "{system:?}: the default is the config entry's"
            );

            // Each Verifier accepts either entry's presentation with the same verdict.
            for bytes in [&config_bytes, &native_bytes] {
                let reference = verify(
                    &verify_input(&query, &metadata, &trust_anchors, bytes, &session),
                    &TestVerifier,
                )
                .unwrap();
                assert_eq!(reference.system, system);
                let composed =
                    config_verify::verify::<siros_zkp_catalogues::rulebook::NymAuthRulebook>(
                        &verify_input(&query, &metadata, &trust_anchors, bytes, &session),
                        &TestVerifier,
                    )
                    .unwrap();
                assert_eq!(composed, reference, "{system:?}");
            }
        }
    }
}
