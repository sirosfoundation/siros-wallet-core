//! The registration policy (issue #194) on the Verifier's own evaluation, as `main`'s engine
//! decides it (`main` `crates/engine-core/src/oid4vp/registration.rs:36-157`).
//!
//! The mode is deployment policy. A tenant value in the PDP's answer can only tighten it.
//! `off` compares nothing. `notify` records the finding, which the decision states in its facts.
//! `enforce` refuses before the End-User is asked: the decision is `Deny`.

use engine_ports::{RegistrationFinding, RegistrationFindingCode, RegistrationPolicyMode};
use serde_json::{Map, Value};

/// Whether the request's `verifier_info` carries a registration certificate (ETSI TS 119 472-2
/// RO-13).
#[derive(Clone, Copy)]
pub(crate) enum Certificate {
    Carried,
    Absent,
}

/// The policy over one Verifier evaluation: the deployment's mode and the request's certificate.
pub(crate) struct Policy {
    pub(crate) deployment: RegistrationPolicyMode,
    pub(crate) certificate: Certificate,
}

/// What the policy does with the flow.
pub(crate) enum Ruling {
    /// The flow proceeds with no finding: within the registration, or under `off`.
    Proceed,
    /// `notify`: the flow proceeds with the finding.
    Notify(RegistrationFinding),
    /// `enforce`: the flow ends with the finding.
    Refuse(RegistrationFinding),
}

impl Policy {
    /// The ruling on a trusted answer whose context is `context` (`registration.rs:56-97`):
    /// the stricter of the deployment's mode and the tenant's `registration_policy`, then the
    /// finding of the decision table.
    pub(crate) fn rule(&self, context: &Map<String, Value>) -> Ruling {
        let tenant = context
            .get("registration_policy")
            .and_then(Value::as_str)
            .map(RegistrationPolicyMode::parse);
        let refuses = match stricter(self.deployment, tenant.unwrap_or(self.deployment)) {
            RegistrationPolicyMode::Off => return Ruling::Proceed,
            RegistrationPolicyMode::Notify => false,
            RegistrationPolicyMode::Enforce => true,
        };
        let finding = match self.certificate {
            Certificate::Absent => Some(RegistrationFinding {
                code: RegistrationFindingCode::Unregistered,
                over_request: None,
                intended_use: None,
            }),
            Certificate::Carried => evaluated(context),
        };
        match finding {
            None => Ruling::Proceed,
            Some(finding) if refuses => Ruling::Refuse(finding),
            Some(finding) => Ruling::Notify(finding),
        }
    }
}

/// The finding for a request that carried its certificate, from the PDP's answer
/// (`registration.rs:99-144`):
///
/// - no `trust_metadata.wrprc`: nobody evaluated the certificate, `not_evaluated`;
/// - `reason.intended_use_warnings`: `intended_use_mismatch`, with any over-request report;
/// - `reason.over_request_warnings`: `over_request`, with the report;
/// - otherwise the request stays within its registration, and there is no finding.
fn evaluated(context: &Map<String, Value>) -> Option<RegistrationFinding> {
    let member = |outer: &str, inner: &str| {
        context
            .get(outer)
            .and_then(|value| value.get(inner))
            .cloned()
    };
    if member("trust_metadata", "wrprc").is_none() {
        return Some(RegistrationFinding {
            code: RegistrationFindingCode::NotEvaluated,
            over_request: None,
            intended_use: None,
        });
    }
    let over_request = member("reason", "over_request_warnings");
    if let Some(intended_use) = member("reason", "intended_use_warnings") {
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

/// The stricter of two modes: `enforce` over `notify` over `off` (`registration.rs:146-157`).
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
