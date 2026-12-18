//! The issuer and device curves of a circuit, taken from the circuit catalog, and the
//! ZK eligibility of a credential, which only a catalogued pair of curves gives.
//!
//! SOURCE: sirosfoundation/go-zk-circuits `catalog/manifest.json` at commit `3913d8f`, the
//! `params` of the entries quoted below. The two-curve members follow
//! sirosfoundation/go-zk-circuits#48, which no entry carries yet.

use serde_json::{json, Map, Value};
use siros_mdoc::stored::{CoseAlgorithm, StoredMdoc as Mdoc};
use siros_zkp_catalogues::curve::{CatalogCurveError, CircuitCurves, Curve};
use siros_zkp_catalogues::mdoc::{self, FormError};
use siros_zkp_catalogues::pattern::mdoc_form;
use siros_zkp_catalogues::pattern::Rulebook;
use siros_zkp_catalogues::rulebook::NymAuthRulebook;
use siros_zkp_catalogues::system::NymAuthSystem;
use siros_zkp_catalogues::testing::{issue, Issuer, Spec};

fn params(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

/// The curves `systems/longfellow-nym_auth-0.7.md` states, in the catalog's members: a P-256
/// Document Signer key (Section 6) and a P-256 device key (Section 2).
fn longfellow_mdoc_v07() -> Map<String, Value> {
    params(json!({"issuer_curve": "P-256", "device_curve": "P-256"}))
}

/// The curves `systems/longfellow-nym_auth-0.7-item.md` states (Section 2): the Document Signer
/// key and the device key are P-256 keys.
fn longfellow_mdoc_v07_item() -> Map<String, Value> {
    params(json!({"issuer_curve": "P-256", "device_curve": "P-256"}))
}

/// `nymauth-longfellow-mdoc-v1`.
fn longfellow_mdoc_v1() -> Map<String, Value> {
    params(json!({
        "block_enc_hash": "6983",
        "block_enc_sig": "4679",
        "configuration": "known-offender-matching-ssc",
        "format": "mdoc",
        "hash_circuit_id": "5f8c75ae5c3893ef6ab6a079628cb385ba85e95a85437d58570c455289d75729",
        "sig_circuit_id": "00513797c75b2eab1a9db75004977c15317d4e40c0db1d00674523431baa75cb"
    }))
}

/// `nymauth-vega-mdoc-v1`.
fn vega_mdoc_v1() -> Map<String, Value> {
    params(json!({
        "configuration": "known-offender-matching-ssc",
        "format": "mdoc",
        "role": "shapes"
    }))
}

const P256: CircuitCurves = CircuitCurves::P256;
const P384_ISSUER: CircuitCurves = CircuitCurves {
    issuer: Curve::P384,
    device: Curve::P256,
};

/// Each entry's pair of curves: P-256 where the entry names none, the single `curve` for
/// both keys, and the two-curve members apart, a mixed pair included.
#[test]
fn a_catalog_entry_names_its_pair_of_curves() {
    let cases = [
        ("nymauth-longfellow-mdoc-v1", longfellow_mdoc_v1(), Ok(P256)),
        ("nymauth-vega-mdoc-v1", vega_mdoc_v1(), Ok(P256)),
        (
            "vega-mc-p256-v1-prover-key-r12",
            params(
                json!({"curve": "P-256", "maxClaimBytes": "176", "numClaims": "4",
                "role": "prover", "saltBytes": "32"}),
            ),
            Ok(P256),
        ),
        (
            "a P-384 issuer with a P-256 device key",
            params(json!({"issuer_curve": "P-384", "device_curve": "P-256"})),
            Ok(P384_ISSUER),
        ),
        (
            "one curve, then the device's apart",
            params(json!({"curve": "P-384", "device_curve": "P-256"})),
            Ok(P384_ISSUER),
        ),
        (
            "one P-384 curve",
            params(json!({"curve": "P-384"})),
            Ok(CircuitCurves {
                issuer: Curve::P384,
                device: Curve::P384,
            }),
        ),
        (
            "an unknown curve is refused, not read as P-256",
            params(json!({"issuer_curve": "P-521"})),
            Err(CatalogCurveError::Unknown("issuer_curve", "P-521".into())),
        ),
        (
            "a curve that is no string",
            params(json!({"device_curve": 256})),
            Err(CatalogCurveError::NotText("device_curve")),
        ),
    ];
    for (name, params, expected) in cases {
        assert_eq!(CircuitCurves::from_catalog(&params), expected, "{name}");
    }
}

/// The curves of each system are those of its catalog entry, in both shapes of the rulebook.
#[test]
fn each_system_has_its_catalog_entrys_curves() {
    let entry = |system: NymAuthSystem| match system {
        NymAuthSystem::LongfellowV1 => longfellow_mdoc_v1(),
        NymAuthSystem::VegaV1 => vega_mdoc_v1(),
        NymAuthSystem::LongfellowV07
        | NymAuthSystem::LongfellowV2Compact
        | NymAuthSystem::LongfellowV2CompactAge => longfellow_mdoc_v07(),
        NymAuthSystem::LongfellowV07Item
        | NymAuthSystem::LongfellowV2Item
        | NymAuthSystem::LongfellowV2ItemAge => longfellow_mdoc_v07_item(),
    };
    for system in NymAuthSystem::ALL {
        let catalogued = CircuitCurves::from_catalog(&entry(system)).unwrap();
        assert_eq!(system.curves(), catalogued, "{system:?}");
    }
    for spec in NymAuthRulebook::systems() {
        let catalogued = CircuitCurves::from_catalog(&entry(spec.tag)).unwrap();
        assert_eq!(spec.curves, catalogued, "{:?}", spec.tag);
    }
}

/// A holder key of a ZK-enabled credential may only be on a curve the catalog has a circuit
/// for with the issuer's: P-256 for a P-256 issuer, none for a P-384 issuer yet.
#[test]
fn the_device_curves_are_the_catalogued_ones() {
    assert_eq!(NymAuthSystem::device_curves(Curve::P256), vec![Curve::P256]);
    assert_eq!(
        NymAuthSystem::device_curves(Curve::P384),
        Vec::<Curve>::new()
    );
}

/// RFC 9053, Section 2.1: ES256 (-7) signs with P-256, ES384 (-35) with P-384. A nym_auth
/// mdoc is in the form only when a system has a circuit for its issuer's curve with the
/// P-256 device key, in both shapes: the catalog lists P-256 circuits only, so an ES384
/// issuer, and an algorithm of no known curve, put the credential out of ZK.
#[test]
fn a_credential_is_zk_eligible_only_for_a_catalogued_pair() {
    let issuer = Issuer::root(0x11, "Test Document Signer");
    for (algorithm, eligible) in [(-7, true), (-35, false), (-36, false)] {
        let data = issue(
            &issuer,
            &Spec {
                issuer_algorithm: algorithm,
                ..Spec::default()
            },
        );
        let mdoc = Mdoc::parse(&data).unwrap();
        let native = mdoc::read_mdoc(&mdoc).map(|_| ());
        let config = mdoc_form::read_mdoc::<NymAuthRulebook>(&mdoc).map(|_| ());
        let expected = if eligible {
            Ok(())
        } else {
            Err(FormError::Algorithm(CoseAlgorithm::new(algorithm)))
        };
        assert_eq!(native, expected, "native, {algorithm}");
        assert_eq!(config, expected, "config, {algorithm}");
    }
}

/// A catalog entry carrying the top-level `issuerAlg`/`deviceAlg` of go-zk-circuits#49.
fn entry(algs: Value, params: Value) -> Map<String, Value> {
    let mut entry = params_of(algs);
    if let Some(object) = params.as_object() {
        entry.insert("params".into(), Value::Object(object.clone()));
    }
    entry
}

fn params_of(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

/// The top-level fully-specified algorithms (RFC 9864) name the pair; a mixed pair is
/// refused by the catalog's own consumer rule (go-zk-circuits docs/algorithms.md).
#[test]
fn an_entry_names_its_pair_by_fully_specified_algorithms() {
    let cases = [
        (
            "ESP256 for both",
            json!({"issuerAlg": "ESP256", "deviceAlg": "ESP256"}),
            Ok(P256),
        ),
        (
            "ESP384 for both",
            json!({"issuerAlg": "ESP384", "deviceAlg": "ESP384"}),
            Ok(CircuitCurves {
                issuer: Curve::P384,
                device: Curve::P384,
            }),
        ),
        (
            "a mixed pair is refused",
            json!({"issuerAlg": "ESP384", "deviceAlg": "ESP256"}),
            Err(CatalogCurveError::MixedPair {
                issuer: "ESP384".into(),
                device: "ESP256".into(),
            }),
        ),
        (
            "ESP512 names a curve this crate does not model",
            json!({"issuerAlg": "ESP512", "deviceAlg": "ESP512"}),
            Err(CatalogCurveError::AlgorithmUnknown(
                "issuerAlg",
                "ESP512".into(),
            )),
        ),
        (
            "the Brainpool family names no curve this crate models",
            json!({"issuerAlg": "ESB256", "deviceAlg": "ESB256"}),
            Err(CatalogCurveError::AlgorithmUnknown(
                "issuerAlg",
                "ESB256".into(),
            )),
        ),
        (
            "an algorithm that is no string",
            json!({"issuerAlg": -9, "deviceAlg": "ESP256"}),
            Err(CatalogCurveError::NotText("issuerAlg")),
        ),
        (
            "issuerAlg without deviceAlg",
            json!({"issuerAlg": "ESP256"}),
            Err(CatalogCurveError::Unpaired("issuerAlg")),
        ),
        (
            "deviceAlg without issuerAlg",
            json!({"deviceAlg": "ESP384"}),
            Err(CatalogCurveError::Unpaired("deviceAlg")),
        ),
    ];
    for (name, algs, expected) in cases {
        let entry = entry(algs, json!({}));
        assert_eq!(CircuitCurves::of_entry(&entry), expected, "{name}");
    }
}

/// An entry without the algorithm members falls back to its `params`, and to P-256 when
/// they name nothing either — the entries the catalog wrote before go-zk-circuits#49.
#[test]
fn an_entry_without_the_algorithm_members_falls_back_to_its_params() {
    let with_curve = entry(json!({"published": true}), json!({"curve": "P-384"}));
    assert_eq!(
        CircuitCurves::of_entry(&with_curve),
        Ok(CircuitCurves {
            issuer: Curve::P384,
            device: Curve::P384,
        }),
    );
    let without = entry(json!({"published": true}), json!({}));
    assert_eq!(CircuitCurves::of_entry(&without), Ok(P256));
}
