//! The principal gates (wmp-core §8.2.2, spec #76): a deployment's
//! allow-list, issued-at cutoff and tenant gate, applying to **every**
//! principal type — a deployment that gates bearer principals gates its
//! x5c, mtls and DPoP principals the same way. A gate refuses when its
//! input is absent: carried by neither the principal's credential nor the
//! configuration of the trust anchor that vouches for it, the principal is
//! not admitted.

use crate::principal::Principal;

/// What a credential carries into the principal gates (wmp-core §8.2.2):
/// a token's issued-at time and its tenant, for the gates that need them.
/// A credential that carries none of a gate's inputs — a DPoP proof
/// carries no tenant claim and no token issued-at time — leaves that gate
/// to the value configured on the trust anchor that vouches for the
/// principal, and when that configuration has no value the gate refuses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateInputs {
    /// When the credential was issued; `None` when it carries no
    /// issued-at time.
    pub issued_at: Option<i64>,
    /// The credential's tenant claim; empty when it carries none.
    pub tenant: Option<String>,
}

/// The principal gates of one deployment (wmp-core §8.2.2), each
/// configured individually. A gate that is not turned on is a deployment
/// that stated it runs none; a gate that IS turned on refuses when its
/// input is absent — carried by neither the credential nor the vouching
/// anchor's configuration (§8.2.2: a gate MUST NOT pass because its input
/// is absent).
#[expect(
    clippy::disallowed_types,
    reason = "main's WMP API holds the allow-list and the tenants as ordered sets"
)]
#[derive(Debug, Clone, Default)]
pub struct PrincipalGate {
    /// Admits exactly these participant identifiers. When
    /// [`PrincipalGate::has_allow_list`] is set and the principal's
    /// identifier is not a member, the gate refuses.
    pub allow_list: std::collections::BTreeSet<String>,
    /// Turns the allow-list gate on.
    pub has_allow_list: bool,
    /// Refuses a credential issued before this time (the #319-style
    /// lifecycle gate); unix seconds.
    pub has_issued_at_cutoff: bool,
    /// The cutoff itself.
    pub issued_at_cutoff: i64,
    /// Admits these tenants; [`PrincipalGate::has_tenants`] turns the
    /// tenant gate on.
    pub has_tenants: bool,
    /// The admitted tenants.
    pub tenants: std::collections::BTreeSet<String>,
}

impl PrincipalGate {
    /// A gate with nothing turned on: a deployment that runs none.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Runs the gates for one principal (wmp-core §8.2.2): `carried` is
    /// what the principal's own credential carries into them,
    /// `from_anchor` the values configured on the trust anchor that
    /// vouches for it. A gate whose input is carried nowhere refuses —
    /// the principal is not admitted.
    ///
    /// # Errors
    ///
    /// The name of the gate that refused, for the log — never a value
    /// from the credential.
    pub fn admit(
        &self,
        principal: &Principal,
        carried: &GateInputs,
        from_anchor: &GateInputs,
    ) -> Result<(), String> {
        if self.has_allow_list && !self.allow_list.contains(&principal.subject) {
            return Err("the allow-list gate refuses this identifier".to_owned());
        }
        if self.has_issued_at_cutoff {
            // The credential carries no issued-at (a DPoP proof carries
            // none): the anchor's configured value, and none means refuse
            // (§8.2.2).
            let issued = carried.issued_at.or(from_anchor.issued_at);
            match issued {
                Some(issued) if issued >= self.issued_at_cutoff => {}
                Some(_) => return Err("the issued-at gate refuses this credential".to_owned()),
                None => return Err("the issued-at gate has no value for this principal".to_owned()),
            }
        }
        if self.has_tenants {
            let tenant = carried
                .tenant
                .clone()
                .or_else(|| from_anchor.tenant.clone());
            match tenant {
                Some(tenant) if self.tenants.contains(&tenant) => {}
                Some(_) => return Err("the tenant gate refuses this tenant".to_owned()),
                None => return Err("the tenant gate has no value for this principal".to_owned()),
            }
        }
        Ok(())
    }
}
