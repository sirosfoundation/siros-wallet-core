//! The consent screens: the core's plans under the authenticated Verifier and the wallet's labels.

use std::borrow::Cow;

use siros_explain::Explain;
use siros_i18n::{Context, ResolveError};
use siros_openid4vp::consent::{
    ConsentPlan, ConsentPlans, HandoffError, UiLabels, wallet_ui_labels,
};

use crate::verifier::VerifierBlock;

/// One consent screen: a plan of the core's under the Verifier and the wallet's labels. The
/// End-User's choice goes to [`ConsentPlan::select`] or [`ConsentPlan::select_ids`].
/// `Prepared::prepare` takes the ids they return.
#[derive(Debug, Clone)]
pub struct WalletConsent<'p> {
    verifier: VerifierBlock<'p>,
    ui_labels: UiLabels,
    plan: Cow<'p, ConsentPlan<'p>>,
}

/// Every consent screen of a request: the core's plans under one Verifier and one set of the
/// wallet's labels.
#[derive(Debug, Clone)]
pub struct WalletConsents<'p> {
    verifier: VerifierBlock<'p>,
    ui_labels: UiLabels,
    plans: &'p ConsentPlans<'p>,
}

/// Why the wallet builds no screen for a picker's ids.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum BuildError {
    /// The context words no label of the page.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    /// The picker's record ids fit no plan.
    #[error(transparent)]
    Handoff(#[from] HandoffError),
}

impl<'p> WalletConsent<'p> {
    /// The screen of the default plan under `verifier`.
    ///
    /// # Errors
    ///
    /// [`ResolveError`]: `context` words no label of the page.
    pub fn of(
        verifier: VerifierBlock<'p>,
        plans: &'p ConsentPlans<'p>,
        context: &Context,
    ) -> Result<Self, ResolveError> {
        Ok(Self {
            verifier,
            ui_labels: wallet_ui_labels(context)?,
            plan: Cow::Borrowed(plans.default_plan()),
        })
    }

    /// The screen of the first plan that accepts the ids a picker returned, such as Credential
    /// Manager, with those ids preselected.
    ///
    /// # Errors
    ///
    /// - [`BuildError::Handoff`]: no plan accepts `ids`.
    /// - [`BuildError::Resolve`]: `context` words no label of the page.
    pub fn from_handoff(
        verifier: VerifierBlock<'p>,
        plans: &'p ConsentPlans<'p>,
        ids: &[&str],
        context: &Context,
    ) -> Result<Self, BuildError> {
        let plan = plans.with_handoff(ids)?;
        Ok(Self {
            verifier,
            ui_labels: wallet_ui_labels(context)?,
            plan: Cow::Owned(plan),
        })
    }

    /// The authenticated Verifier.
    #[must_use]
    pub const fn verifier(&self) -> &VerifierBlock<'p> {
        &self.verifier
    }

    /// The wallet's labels of the page ([`wallet_ui_labels`]).
    #[must_use]
    pub const fn ui_labels(&self) -> &UiLabels {
        &self.ui_labels
    }

    /// The plan the screen shows.
    #[must_use]
    pub fn plan(&self) -> &ConsentPlan<'p> {
        &self.plan
    }
}

impl<'p> WalletConsents<'p> {
    /// The screens of every plan under `verifier`, the default first. The app passes the ids
    /// that the UI returns to [`ConsentPlans::with_handoff`], then to that plan's
    /// [`ConsentPlan::select_ids`].
    ///
    /// # Errors
    ///
    /// [`ResolveError`]: `context` words no label of the page.
    pub fn of(
        verifier: VerifierBlock<'p>,
        plans: &'p ConsentPlans<'p>,
        context: &Context,
    ) -> Result<Self, ResolveError> {
        Ok(Self {
            verifier,
            ui_labels: wallet_ui_labels(context)?,
            plans,
        })
    }

    /// The authenticated Verifier.
    #[must_use]
    pub const fn verifier(&self) -> &VerifierBlock<'p> {
        &self.verifier
    }

    /// The wallet's labels of the page ([`wallet_ui_labels`]).
    #[must_use]
    pub const fn ui_labels(&self) -> &UiLabels {
        &self.ui_labels
    }

    /// The plans, one screen each.
    #[must_use]
    pub const fn plans(&self) -> &'p ConsentPlans<'p> {
        self.plans
    }
}
