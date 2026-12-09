//! The registration policy (issue #194): what the engine does when a
//! verifier's request goes beyond its registration certificate (the
//! WRPRC, ETSI TS 119 472-2 RO-13..16) — or carries none.
//!
//! go-trust runs **non-strict** for `credential-verifier`: it reports
//! the parsed entitlements in `trust_metadata.wrprc` and the
//! over-request in `reason.over_request_warnings` of the response
//! context, and the engine decides. A strict go-trust deny — a
//! certificate that is invalid or not bound to the access certificate
//! that signed the request — surfaces as the trust evaluation's own
//! refusal (`-31006`, indistinguishable from an actually untrusted
//! verifier) before this policy ever runs: refused in both modes.
//!
//! The mode is deployment policy, **never the user's**: the adapter
//! parses its configured value onto
//! [`Ports::registration_policy`](engine_core::Ports::registration_policy);
//! the backend may supply a tenant value in the evaluation response
//! context (`registration_policy`), which can only tighten — the
//! stricter of the two wins. No WMP message, user setting or verifier
//! input changes it.
//!
//! `notify` (the default) records a typed finding on the verifier
//! info and the `trust_evaluated` progress — the SDK consent screens
//! render it without parsing go-trust's context; `enforce` refuses
//! before the user is asked (the verifier is answered `access_denied`,
//! as a decline is); `off` compares nothing.

use engine_ports::{
    RegistrationFinding, RegistrationFindingCode, RegistrationPolicyMode, VerifierInfo,
};

use engine_core::Ports;

use super::types::AuthorizationRequest;

/// Applies the registration policy after the trust decision and
/// before matching or consent (#194): decides the registration finding
/// from the request and the PDP's answer, records it on the verifier
/// (both `notify` and `enforce` — the finding rides the match ask and
/// the `trust_evaluated` progress), and returns it when the policy
/// refuses (`enforce`): the caller answers the verifier
/// `access_denied` before the user is asked.
///
/// `None` when the flow proceeds: the request stayed within its
/// registration, or the policy is `off`.
///
/// The decision table (the situation, the finding):
///
/// | Situation | Finding |
/// |---|---|
/// | No registration certificate | `unregistered` |
/// | Certificate sent, no `wrprc` block in the PDP's answer | `not_evaluated` |
/// | The request names an intended use the certificate does not describe (the PDP reported it) | `intended_use_mismatch`, with the report (and any over-request report) |
/// | Over-request, or a whole credential requested without claims (the PDP reported it) | `over_request`, with the report |
/// | Within the registration | none — the flow proceeds |
pub fn decide(
    ports: &Ports,
    auth_req: &AuthorizationRequest,
    verifier: &mut VerifierInfo,
) -> Option<RegistrationFinding> {
    // The effective mode: the deployment's, tightened by the
    // backend-supplied tenant value when the evaluation response
    // context carries one — an unrecognised value parses to notify,
    // never off, so a malformed member cannot loosen the policy
    // either.
    let deployment = ports.registration_policy;
    let tenant = verifier
        .trust_context
        .as_ref()
        .and_then(|context| context.get("registration_policy"))
        .and_then(|value| value.as_str())
        .map(RegistrationPolicyMode::parse);
    let mode = stricter(deployment, tenant.unwrap_or(deployment));

    if mode == RegistrationPolicyMode::Off {
        return None;
    }

    let finding = match auth_req.registration_cert_jws() {
        // No registration certificate (RO-13): the verifier is
        // unregistered.
        None => RegistrationFinding {
            code: RegistrationFindingCode::Unregistered,
            over_request: None,
            intended_use: None,
        },
        // The certificate was sent (#193 carried it to the PDP as
        // `context.wrprc`): what the PDP's answer says about it.
        Some(_) => evaluated_finding(verifier.trust_context.as_ref())?,
    };

    verifier.registration = Some(finding.clone());
    if mode == RegistrationPolicyMode::Enforce {
        return Some(finding);
    }
    None
}

/// The finding for a request whose registration certificate was sent:
/// what the PDP's answer says about it. `None` when the request stays
/// within its registration — the flow proceeds.
///
/// The `wrprc` block of the response's `trust_metadata` is the
/// evaluated entitlements; its absence means nobody evaluated the
/// certificate — a PDP that does not implement the registration path
/// among them. A certificate that FAILED evaluation denied the
/// request, and the trust step that ran before this policy already
/// refused it.
fn evaluated_finding(context: Option<&serde_json::Value>) -> Option<RegistrationFinding> {
    if context
        .and_then(|context| context.pointer("/trust_metadata/wrprc"))
        .is_none()
    {
        return Some(RegistrationFinding {
            code: RegistrationFindingCode::NotEvaluated,
            over_request: None,
            intended_use: None,
        });
    }
    // go-trust's non-strict reports: the over-requested claims — a
    // whole credential requested without claims included ("<the entire
    // credential>") — and the intended-use mismatch. The mismatch is
    // the code when both are reported: the request is not for the
    // registered use at all, so its grants are not the measure. The
    // over-request report still rides along.
    let report = |pointer: &str| {
        context
            .and_then(|context| context.pointer(pointer))
            .cloned()
    };
    let over_request = report("/reason/over_request_warnings");
    if let Some(intended_use) = report("/reason/intended_use_warnings") {
        return Some(RegistrationFinding {
            code: RegistrationFindingCode::IntendedUseMismatch,
            over_request,
            intended_use: Some(intended_use),
        });
    }
    over_request.map(|report| RegistrationFinding {
        code: RegistrationFindingCode::OverRequest,
        over_request: Some(report),
        intended_use: None,
    })
}

/// The stricter of two modes: enforce over notify over off.
fn stricter(a: RegistrationPolicyMode, b: RegistrationPolicyMode) -> RegistrationPolicyMode {
    match (a, b) {
        (RegistrationPolicyMode::Enforce, _) | (_, RegistrationPolicyMode::Enforce) => {
            RegistrationPolicyMode::Enforce
        }
        (RegistrationPolicyMode::Notify, _) | (_, RegistrationPolicyMode::Notify) => {
            RegistrationPolicyMode::Notify
        }
        (RegistrationPolicyMode::Off, RegistrationPolicyMode::Off) => RegistrationPolicyMode::Off,
    }
}
