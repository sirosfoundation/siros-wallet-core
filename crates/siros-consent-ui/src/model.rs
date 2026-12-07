//! Wallet consent UI structures built over `siros-openid4vp`'s common [`ConsentPlans`].

use siros_explain::Explain;
use siros_i18n::{Context, ResolveError, Text};
use siros_openid4vp::authenticate::Authenticated;
pub use siros_openid4vp::consent::{
    CardVisual, ConsentPlan, ConsentPlans, ConsentSlot, CredentialOption, HandoffError,
    PlanSelectionError, TransactionBlock, UiLabels, wallet_ui_labels,
};
pub use siros_openid4vp::matching::RecordId;
pub use siros_openid4vp::rows::{CardImage, DisplayItem, DisplayValue, Env, RawValue};

/// Alias matching the UI-facing vocabulary (`Slot`).
pub type Slot<'v> = ConsentSlot<'v>;

/// A resolved image resource carried on [`VerifierBlock::icon`] and serialized for card and item
/// images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageResource {
    /// URI or wallet asset identifier (e.g. `"https://..."`, `"wallet:card"`).
    pub uri: String,
    /// Optional image MIME type (e.g. `"image/png"`, `"image/jpeg"`, `"image/svg+xml"`).
    pub media: Option<String>,
    /// Optional pixel width.
    pub width: Option<u32>,
    /// Optional pixel height.
    pub height: Option<u32>,
    /// Optional accessibility alternative text.
    pub alt_text: Option<String>,
}

/// The authenticated Verifier block displayed at the top of the consent screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierBlock {
    /// Identifier kind: Client Identifier Prefix (e.g. `"x509_san_dns"`, `"x509_hash"`) or
    /// `"origin"` for an unsigned DC API request (OpenID4VP 1.0 §5.9.3).
    pub r#type: String,
    /// Full authenticated identifier (`client_id` or `origin`).
    pub id: String,
    /// Display name: trust-framework-bound name when present, else validated
    /// `client_metadata.client_name`.
    pub name: Option<Text>,
    /// Authenticated host / domain derived from `Origin`, `x509_san_dns`, or bound `response_uri`.
    pub domain: Option<String>,
    /// Optional verifier logo resolved from `client_metadata.logo_uri` through [`Env`].
    pub icon: Option<ImageResource>,
    /// Optional structured verifier facts projected from trust-framework `Verifier::facts()`.
    pub items: Vec<DisplayItem>,
}

/// Ready-to-render Wallet consent screen built from the core's common [`ConsentPlan`] and an
/// authenticated [`VerifierBlock`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletConsent<'v> {
    /// The authenticated Verifier.
    pub verifier: VerifierBlock,
    /// Default page display labels, strictly from the wallet's own wording.
    pub ui_labels: UiLabels,
    /// Ordered slots for the End-User to review and choose from.
    pub slots: Vec<Slot<'v>>,
}

/// All disjoint alternative [`WalletConsent`] screens in request order, built from
/// [`ConsentPlans`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletConsents<'v> {
    /// The authenticated Verifier shared across all plans.
    pub verifier: VerifierBlock,
    /// Default page display labels, strictly from the wallet's own wording.
    pub ui_labels: UiLabels,
    /// Disjoint alternative consent screens (the first is the request default).
    pub plans: Vec<WalletConsent<'v>>,
}

/// Validated UI selection carrying opaque [`RecordId`]s ready for
/// `siros_openid4vp::resolve::Prepared::prepare`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletConsentSelection(Vec<RecordId>);

impl WalletConsentSelection {
    /// The validated record identifiers in canonical slot order.
    #[must_use]
    pub fn record_ids(&self) -> &[RecordId] {
        &self.0
    }

    /// Borrowed record identifier strings ready for `Prepared::prepare`.
    #[must_use]
    pub fn ids(&self) -> Vec<&str> {
        self.0.iter().map(RecordId::as_str).collect()
    }

    /// Consumes the selection into its owned [`RecordId`]s.
    #[must_use]
    pub fn into_record_ids(self) -> Vec<RecordId> {
        self.0
    }
}

/// Why building a [`WalletConsent`] or [`WalletConsents`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Explain)]
pub enum BuildError {
    /// The wallet's i18n context could not resolve a verifier text.
    #[error("verifier text resolution failed: {0}")]
    #[explain(id = "build.resolve")]
    Resolve(#[from] ResolveError),
    /// The common [`ConsentPlans`] contained no plans.
    #[error("consent plans contain no selectable plan")]
    #[explain(id = "build.no_plan")]
    NoPlan,
    /// A picker handoff's record ids matched no plan.
    #[error(transparent)]
    Handoff(#[from] HandoffError),
}

impl<'v> WalletConsents<'v> {
    /// Builds all disjoint [`WalletConsent`] screens from the core's common [`ConsentPlans`] and
    /// an [`Authenticated`] Verifier.
    ///
    /// # Errors
    ///
    /// [`BuildError::Resolve`] if `context` cannot resolve a verifier text.
    pub fn of(
        authenticated: &Authenticated<'_>,
        plans: &ConsentPlans<'v>,
        env: &Env,
        context: &Context,
    ) -> Result<Self, BuildError> {
        let verifier = VerifierBlock::of(authenticated, env, context)?;
        let ui_labels = wallet_ui_labels(context)?;
        let consents = plans
            .plans()
            .map(|plan| WalletConsent {
                verifier: verifier.clone(),
                ui_labels: ui_labels.clone(),
                slots: plan.slots().to_vec(),
            })
            .collect();
        Ok(Self {
            verifier,
            ui_labels,
            plans: consents,
        })
    }

    /// The default (first) consent screen in request order.
    #[must_use]
    pub fn default_consent(&self) -> Option<&WalletConsent<'v>> {
        self.plans.first()
    }
}

impl<'v> WalletConsent<'v> {
    /// Builds the default [`WalletConsent`] screen from [`ConsentPlans`] and an [`Authenticated`]
    /// Verifier.
    ///
    /// # Errors
    ///
    /// - [`BuildError::Resolve`] if `context` cannot resolve a verifier text.
    /// - [`BuildError::NoPlan`] if `plans` holds no plan.
    pub fn of(
        authenticated: &Authenticated<'_>,
        plans: &ConsentPlans<'v>,
        env: &Env,
        context: &Context,
    ) -> Result<Self, BuildError> {
        let plan = plans.default_plan();
        let verifier = VerifierBlock::of(authenticated, env, context)?;
        Ok(Self {
            verifier,
            ui_labels: wallet_ui_labels(context)?,
            slots: plan.slots().to_vec(),
        })
    }

    /// Builds a [`WalletConsent`] pre-selected from a DC-API / Credential Manager picker handoff's
    /// record ids.
    ///
    /// # Errors
    ///
    /// - [`BuildError::Handoff`] if `handoff_ids` match no plan in `plans`.
    /// - [`BuildError::Resolve`] if `context` cannot resolve a verifier text.
    pub fn from_handoff(
        authenticated: &Authenticated<'_>,
        plans: &ConsentPlans<'v>,
        handoff_ids: &[&str],
        env: &Env,
        context: &Context,
    ) -> Result<Self, BuildError> {
        let plan = plans.with_handoff(handoff_ids)?;
        let verifier = VerifierBlock::of(authenticated, env, context)?;
        Ok(Self {
            verifier,
            ui_labels: wallet_ui_labels(context)?,
            slots: plan.slots().to_vec(),
        })
    }

    /// The record ids currently pre-selected across all slots.
    #[must_use]
    pub fn selected_ids(&self) -> Vec<&'v str> {
        self.slots
            .iter()
            .flat_map(|slot| {
                slot.selected()
                    .iter()
                    .filter_map(|&index| slot.options().get(index))
                    .map(|option| option.id().as_str())
            })
            .collect()
    }

    /// Validates per-slot chosen option indices and returns a [`WalletConsentSelection`] ready for
    /// `Prepared::prepare`.
    ///
    /// # Errors
    ///
    /// [`PlanSelectionError`] if the selection breaks any slot or C3 transaction invariant.
    pub fn select(
        &self,
        chosen_per_slot: &[Vec<usize>],
    ) -> Result<WalletConsentSelection, PlanSelectionError> {
        let ids = ConsentPlan::select_slots(&self.slots, chosen_per_slot)?
            .into_iter()
            .cloned()
            .collect();
        Ok(WalletConsentSelection(ids))
    }

    /// Validates a flat slice of chosen record ids (the UI selection wire payload) and returns a
    /// [`WalletConsentSelection`] ready for `Prepared::prepare`.
    ///
    /// # Errors
    ///
    /// [`PlanSelectionError`] if any id is duplicated, unknown, or violates slot / C3 rules.
    pub fn select_ids(&self, ids: &[&str]) -> Result<WalletConsentSelection, PlanSelectionError> {
        let validated = ConsentPlan::select_slot_ids(&self.slots, ids)?
            .into_iter()
            .cloned()
            .collect();
        Ok(WalletConsentSelection(validated))
    }
}
