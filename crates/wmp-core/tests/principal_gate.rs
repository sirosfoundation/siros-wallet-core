//! The principal gates (wmp-core §8.2.2, spec #76): they apply to every
//! principal type, and a gate whose input is absent refuses — the value
//! comes from the credential the principal carries, else from the
//! configuration of the trust anchor that vouches for it; nowhere means not
//! admitted. The matrix is §8.2.2's own shapes, the mirror of go-wmp #87's
//! `TestPrincipalGateRefusesAbsentInputs`.

use wmp_core::principal::Principal;
use wmp_core::principal_gate::{GateInputs, PrincipalGate};

const CUTOFF: i64 = 1_795_000_000;

fn alice() -> Principal {
    Principal::new("x509:san:dns:alice.example.eu", "")
}

fn inputs(iat: Option<i64>, tenant: Option<&str>) -> GateInputs {
    GateInputs {
        issued_at: iat,
        tenant: tenant.map(str::to_owned),
    }
}

/// The allow-list gate: exactly these identifiers, and a principal outside
/// is refused (§8.2.2).
#[test]
fn the_allow_list_gate_admits_exactly_its_identifiers() {
    let gate = PrincipalGate {
        has_allow_list: true,
        allow_list: ["x509:san:dns:alice.example.eu".to_owned()]
            .into_iter()
            .collect(),
        ..PrincipalGate::none()
    };
    assert!(gate
        .admit(&alice(), &inputs(None, None), &inputs(None, None))
        .is_ok());
    let mallory = Principal::new("x509:san:dns:mallory.example.eu", "");
    assert!(
        gate.admit(&mallory, &inputs(None, None), &inputs(None, None))
            .is_err(),
        "a principal outside the list must be refused"
    );
}

/// The issued-at cutoff: a credential after it passes, one before it is
/// refused, and one carried nowhere — a DPoP proof carries no issued-at —
/// falls to the anchor's configured value, and none means refuse
/// (§8.2.2).
#[test]
fn the_issued_at_cutoff_refuses_the_absent() {
    let gate = PrincipalGate {
        has_issued_at_cutoff: true,
        issued_at_cutoff: CUTOFF,
        ..PrincipalGate::none()
    };
    // From the credential.
    assert!(gate
        .admit(
            &alice(),
            &inputs(Some(CUTOFF + 3600), None),
            &inputs(None, None)
        )
        .is_ok());
    assert!(gate
        .admit(
            &alice(),
            &inputs(Some(CUTOFF - 3600), None),
            &inputs(None, None)
        )
        .is_err());

    // A credential that carries none: the anchor's configured value
    // stands in (§8.2.2).
    assert!(gate
        .admit(
            &alice(),
            &inputs(None, None),
            &inputs(Some(CUTOFF + 3600), None)
        )
        .is_ok());
    assert!(
        gate.admit(&alice(), &inputs(None, None), &inputs(None, None))
            .is_err(),
        "a gate must not pass because its input is absent"
    );
}

/// The tenant gate: an admitted tenant passes, one outside is refused,
/// and a tenant carried nowhere — with none configured on the anchor —
/// is refused (§8.2.2).
#[test]
fn the_tenant_gate_refuses_the_absent() {
    let gate = PrincipalGate {
        has_tenants: true,
        tenants: ["acme".to_owned()].into_iter().collect(),
        ..PrincipalGate::none()
    };
    assert!(gate
        .admit(&alice(), &inputs(None, Some("acme")), &inputs(None, None))
        .is_ok());
    assert!(gate
        .admit(&alice(), &inputs(None, Some("evil")), &inputs(None, None))
        .is_err());
    assert!(
        gate.admit(&alice(), &inputs(None, None), &inputs(None, None))
            .is_err(),
        "a tenantless principal must not pass the tenant gate"
    );
    // The anchor's tenant stands in.
    assert!(gate
        .admit(&alice(), &inputs(None, None), &inputs(None, Some("acme")))
        .is_ok());
}

/// A gate with nothing turned on is a deployment that stated it runs none
/// (§8.2.2): every principal passes it.
#[test]
fn a_gate_with_nothing_on_runs_none() {
    let gate = PrincipalGate::none();
    assert!(gate
        .admit(&alice(), &inputs(None, None), &inputs(None, None))
        .is_ok());
    let anyone = Principal::new("x509:san:dns:anyone.example.eu", "");
    assert!(gate
        .admit(
            &anyone,
            &inputs(Some(0), Some("")),
            &inputs(Some(0), Some(""))
        )
        .is_ok());
}
