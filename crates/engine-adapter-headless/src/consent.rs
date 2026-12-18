// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! Local policy over the shared consent wire (design §10.4). The engine
//! keeps the typed selections and checks the chosen record ids in phase 2.

use crate::host::Amr;
use crate::policy::ConsentPolicy;
use crate::presentation::{now, sign, LocalWallet, Signer};
use crate::store::SealedStore;
use crate::wscd::Wscd;
use engine_ports::{
    AuthenticationFactor, AuthenticationParams, AuthenticationResult, AuthenticationStrength,
    CoreConsentParams, CoreConsentResult, DisclosureContext, HostError, KeyHolder, SignParams,
    SignResult, WalletParams, WalletResult, Wording,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Deserialize)]
struct Plan {
    slots: Vec<Slot>,
}

#[derive(Deserialize)]
struct Slot {
    required: bool,
    selected: Vec<usize>,
    options: Vec<Choice>,
    transaction: Option<Value>,
}

#[derive(Deserialize)]
struct Choice {
    id: String,
    credential_id: String,
    format: String,
    #[serde(rename = "type")]
    kind: String,
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    id: Vec<Value>,
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct Verifier {
    #[serde(rename = "type")]
    kind: String,
    id: String,
    domain: Option<String>,
}

struct Selection {
    signer: Signer,
    choice: Choice,
    transaction: Option<Value>,
}

fn invalid() -> HostError {
    HostError::Cannot("invalid core consent plan".into())
}

/// Who can choose among alternatives in a consent plan (holder design §4.3).
#[derive(Clone, Copy)]
enum Reviewer {
    Person,
    Policy,
}

/// Only required slots can confer permission. A human can review the default
/// proposal. Today's policy service permits or declines and cannot choose a record.
fn selected(
    consents: &Value,
    reviewer: Reviewer,
    wallet: &LocalWallet,
) -> Result<Vec<Selection>, HostError> {
    let plans = consents
        .get("plans")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let first = plans.first().ok_or_else(invalid)?;
    if matches!(reviewer, Reviewer::Policy) && plans.len() != 1 {
        return Err(HostError::Declined);
    }
    let plan = Plan::deserialize(first).map_err(|_| invalid())?;
    let mut selections: Vec<Selection> = Vec::new();
    for slot in plan.slots.into_iter().filter(|slot| slot.required) {
        if matches!(reviewer, Reviewer::Policy) && slot.options.len() != 1 {
            return Err(HostError::Declined);
        }
        let [index] = slot.selected.as_slice() else {
            return Err(invalid());
        };
        let choice = slot.options.into_iter().nth(*index).ok_or_else(invalid)?;
        if choice.id.is_empty()
            || choice.credential_id.is_empty()
            || selections.iter().any(|s| s.choice.id == choice.id)
        {
            return Err(invalid());
        }
        selections.push(Selection {
            signer: wallet
                .signer(&choice.credential_id, &choice.format)
                .ok_or(HostError::Declined)?
                .clone(),
            choice,
            transaction: slot.transaction,
        });
    }
    if selections.is_empty() {
        return Err(HostError::Declined);
    }
    Ok(selections)
}

fn claim_paths(items: &[Item], claims: &mut Vec<String>) -> Result<(), HostError> {
    for item in items {
        if item
            .id
            .iter()
            .any(|step| !step.is_string() && !step.is_u64())
        {
            return Err(invalid());
        }
        claims.push(serde_json::to_string(&item.id).map_err(|_| invalid())?);
        claim_paths(&item.items, claims)?;
    }
    Ok(())
}

/// Approval state for one local flow context. Create a fresh instance when
/// binding the host to a flow in Host::for_session (WMP Core §6.2).
#[derive(Default)]
pub struct Approvals {
    session: Mutex<Session>,
}

#[derive(Default)]
struct Session {
    flow_id: Option<String>,
    wallet: LocalWallet,
    approval: Option<Approval>,
    policy_attempted: bool,
}

/// A proposed selection. The host shows these exact record ids for approval.
/// Dropping the proposal leaves the flow without permission to sign.
pub struct Proposal<'a> {
    approvals: &'a Approvals,
    params: &'a CoreConsentParams,
    choices: Arc<[Selection]>,
    selection: CoreConsentResult,
}

impl Proposal<'_> {
    /// The options to present for consent in the first plan.
    pub fn selection(&self) -> &CoreConsentResult {
        &self.selection
    }

    /// Record the user's explicit confirmation of this proposal.
    pub fn approve(self) -> Result<CoreConsentResult, HostError> {
        self.permit(None)
    }

    fn permit(
        self,
        evidence: Option<AuthenticationResult>,
    ) -> Result<CoreConsentResult, HostError> {
        self.approvals.session()?.active(&self.choices)?.stage = Stage::Permitted(evidence);
        Ok(self.selection)
    }

    /// Only the selected claim paths, verifier identity and transaction reach the PDP.
    /// The display's claim values, credential bytes and unselected options stay local.
    pub(crate) async fn by_policy(
        self,
        policy: &ConsentPolicy,
        context: DisclosureContext<'_>,
        amr: Option<&Amr>,
    ) -> Result<CoreConsentResult, HostError> {
        let verifier =
            Verifier::deserialize(self.params.consents.get("verifier").ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
        if verifier.id.is_empty()
            || verifier.kind.is_empty()
            || verifier.id != context.client_id
            || verifier.kind != context.client_id_scheme
        {
            return Err(invalid());
        }
        let mut claims = Vec::new();
        let mut disclosures = Vec::new();
        for Selection {
            choice,
            transaction,
            ..
        } in self.choices.iter()
        {
            let mut paths = Vec::new();
            claim_paths(&choice.items, &mut paths)?;
            disclosures.push(json!({
                "format": choice.format, "type": choice.kind,
                "claims": paths, "transaction": transaction,
            }));
            claims.extend(paths);
        }
        // OpenID4VP §5.9.1. The core supplies the full identifier, prefix
        // included, and the scheme it actually authenticated. Keep the
        // headless and AuthZEN field names bound to this same identity.
        let resource = json!({
            "type": "claims", "purpose": context.purpose, "claims": claims,
            "transaction_data": context.transaction_data,
            "verifier": {
                "type": verifier.kind, "id": verifier.id,
                "client_id": context.client_id, "client_id_scheme": context.client_id_scheme,
                "domain": verifier.domain, "trusted": true,
                "trust_context": context.trust_context,
            },
            "disclosures": disclosures,
        });
        // EC TS12 §3.6. A configured method alone proves nothing. Only
        // factors reported for this proposal, in the required order, qualify.
        let evidence = policy
            .approve(&self.params.flow_id, resource)
            .await?
            .filter(|result| {
                let methods = result
                    .factors
                    .iter()
                    .map(|factor| siros_ts12::amr(&engine_oid4vp::factor(*factor)));
                amr.is_some_and(|required| methods.eq(required.factors().iter().copied()))
            });
        self.permit(evidence)
    }
}

/// A policy permit is for one consent round of one flow. Each selected credential
/// permits a single signature after authentication. Dropping the flow drops its permit.
struct Approval {
    choices: Arc<[Selection]>,
    stage: Stage,
}

enum Stage {
    Reviewing,
    Permitted(Option<AuthenticationResult>),
    Authenticated { next: usize },
    Busy,
}

impl Session {
    fn for_flow(&mut self, flow_id: &str) -> Result<&mut Approval, HostError> {
        self.approval
            .as_mut()
            .filter(|_| self.flow_id.as_deref() == Some(flow_id))
            .ok_or(HostError::Declined)
    }

    // A cancelled or superseded round cannot be restored by a late response.
    fn active(&mut self, choices: &Arc<[Selection]>) -> Result<&mut Approval, HostError> {
        self.approval
            .as_mut()
            .filter(|a| Arc::ptr_eq(&a.choices, choices))
            .ok_or(HostError::Declined)
    }
}

impl Approvals {
    /// Register the live wallet for this flow, pinning only locally signable forms.
    pub async fn snapshot(
        &self,
        params: WalletParams,
        store: &SealedStore,
        wscd: &Wscd,
        trust: Option<&str>,
        wording: Wording,
    ) -> Result<WalletResult, HostError> {
        let keys = wscd
            .keys()
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        let mut session = self.session()?;
        if session.flow_id.get_or_insert(params.flow_id.clone()) != &params.flow_id {
            return Err(HostError::Declined);
        }
        let result = session.wallet.snapshot(store, &keys, trust, wording);
        if session.approval.as_ref().is_some_and(|a| {
            a.choices.iter().any(|s| {
                session
                    .wallet
                    .signer(&s.choice.credential_id, &s.choice.format)
                    != Some(&s.signer)
            })
        }) {
            session.approval = None;
        }
        result
    }

    /// Invalidate the previous round and propose the required default options.
    pub fn propose<'a>(&'a self, params: &'a CoreConsentParams) -> Result<Proposal<'a>, HostError> {
        self.proposal(params, Reviewer::Person)
    }

    /// The unattended holder cannot choose between credentials on the user's behalf.
    pub(crate) fn unambiguous<'a>(
        &'a self,
        params: &'a CoreConsentParams,
    ) -> Result<Proposal<'a>, HostError> {
        self.proposal(params, Reviewer::Policy)
    }

    fn proposal<'a>(
        &'a self,
        params: &'a CoreConsentParams,
        reviewer: Reviewer,
    ) -> Result<Proposal<'a>, HostError> {
        let mut session = self.session()?;
        if session.flow_id.as_deref() != Some(&params.flow_id) {
            return Err(HostError::Declined);
        }
        session.approval = None;
        if matches!(reviewer, Reviewer::Policy) && session.policy_attempted {
            return Err(HostError::Declined);
        }
        let choices: Arc<[Selection]> =
            selected(&params.consents, reviewer, &session.wallet)?.into();
        session.policy_attempted |= matches!(reviewer, Reviewer::Policy);
        session.approval = Some(Approval {
            choices: choices.clone(),
            stage: Stage::Reviewing,
        });
        let ids = choices.iter().map(|s| s.choice.id.clone()).collect();
        Ok(Proposal {
            approvals: self,
            params,
            choices,
            selection: CoreConsentResult { ids },
        })
    }

    /// Drop outstanding permissions when a prompt or a flow ends.
    pub fn clear(&self) -> Result<(), HostError> {
        self.session()?.approval = None;
        Ok(())
    }

    /// Confirm software key custody after approval or consume the policy's strong
    /// authentication evidence for this proposal.
    pub async fn authenticate(
        &self,
        store: &SealedStore,
        wscd: &Wscd,
        params: AuthenticationParams,
    ) -> Result<AuthenticationResult, HostError> {
        self.authenticate_after(store, wscd, params, std::future::ready(Ok(())))
            .await
    }

    /// Pin the approved round before asking a person to unlock its key. A
    /// cancelled prompt burns this round and a late answer cannot unlock another.
    pub async fn authenticate_after(
        &self,
        store: &SealedStore,
        wscd: &Wscd,
        params: AuthenticationParams,
        confirm: impl std::future::Future<Output = Result<(), HostError>>,
    ) -> Result<AuthenticationResult, HostError> {
        let (choices, evidence) = {
            let mut session = self.session()?;
            let approval = session.for_flow(&params.flow_id)?;
            let Stage::Permitted(evidence) = &mut approval.stage else {
                return Err(HostError::Declined);
            };
            let evidence = evidence.take();
            approval.stage = Stage::Busy;
            (approval.choices.clone(), evidence)
        };
        confirm.await?;
        self.recheck(store, wscd, &choices).await?;
        let authentication = match params.need {
            AuthenticationStrength::Strong => evidence.ok_or(HostError::Declined)?,
            AuthenticationStrength::Presence => AuthenticationResult {
                completed_at: now()?,
                factors: vec![AuthenticationFactor::Possession {
                    holder: KeyHolder::Software,
                }],
            },
        };
        self.session()?.active(&choices)?.stage = Stage::Authenticated { next: 0 };
        Ok(authentication)
    }

    /// The engine signs the chosen records in slot order. No later slot may
    /// take the place of the next one, even if both use the same algorithm.
    pub async fn sign(
        &self,
        store: &SealedStore,
        wscd: &Wscd,
        params: SignParams,
    ) -> Result<SignResult, HostError> {
        let (choices, next) = {
            let mut session = self.session()?;
            let approval = session.for_flow(&params.flow_id)?;
            let Stage::Authenticated { next } = approval.stage else {
                return Err(HostError::Declined);
            };
            approval.stage = Stage::Busy;
            (approval.choices.clone(), next)
        };
        let selected = choices
            .get(next)
            .filter(|s| params.key_id.as_deref() == Some(&s.choice.credential_id))
            .ok_or(HostError::Declined)?;
        self.recheck(store, wscd, &choices).await?;
        let result = sign(&selected.signer, &selected.choice.kind, wscd, params).await?;
        let mut session = self.session()?;
        let approval = session.active(&choices)?;
        if next + 1 == choices.len() {
            session.approval = None;
        } else {
            approval.stage = Stage::Authenticated { next: next + 1 };
        }
        Ok(result)
    }

    async fn recheck(
        &self,
        store: &SealedStore,
        wscd: &Wscd,
        choices: &Arc<[Selection]>,
    ) -> Result<(), HostError> {
        let keys = wscd
            .keys()
            .await
            .map_err(|e| HostError::Cannot(e.to_string()))?;
        let mut session = self.session()?;
        session.active(choices)?;
        session.wallet.recheck(
            store,
            &keys,
            choices
                .iter()
                .map(|s| (s.choice.credential_id.as_str(), &s.signer)),
        )
    }

    fn session(&self) -> Result<MutexGuard<'_, Session>, HostError> {
        self.session
            .lock()
            .map_err(|_| HostError::Cannot("policy lock failed".into()))
    }
}
