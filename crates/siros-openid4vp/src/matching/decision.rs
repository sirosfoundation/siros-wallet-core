//! Wallet-local decisions. Only the wallet resolves picker references to credentials.

use siros_i18n::Context;

use super::{Accepted, Consent, ConsentPlans, Match, Selection, UnmetCode, Unplanned, Views};
use crate::envelope::Channel;
use crate::ids::CredentialId;
use crate::plugins::Fault;
use crate::request::{QueryIndex, RequestDigest};
use crate::rows::Env;
use crate::wallet::Wallet;

/// How a trusted adapter started this match. Picker metadata cannot set the policy.
#[derive(Debug, Clone, Copy)]
pub enum Invocation<'a> {
    /// Ask the user to choose, including a wallet-only picker launch.
    Interactive,
    /// Apply the host's unattended policy only to an unambiguous selection.
    Unattended,
    /// Require review of these precise credentials against the original DC API invocation.
    Picker {
        /// Digest of the original request, including its protocol and verified origin.
        request: &'a RequestDigest,
        /// Selections in picker slot order, resolved locally against the current account.
        slots: &'a [(QueryIndex, CredentialId<'a>)],
    },
}

/// A matching result. Even a unique selection still needs authorization to present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchDecision {
    /// One possible answer for the unattended policy to consider.
    Ready(Selection),
    /// Show the exact disclosures and transactions and obtain a fresh decision.
    Review(ConsentPlans),
    /// No permissible answer in this invocation (OpenID4VP §8.5, §15.4.1).
    Refused(UnmetCode),
}

impl Accepted<'_> {
    /// Match a live wallet and retain only the choices needed across a UI callback.
    /// No host, transport, prover or signing key is needed.
    ///
    /// # Errors
    ///
    /// A format, transaction or rendering plug-in failed to construct its view.
    pub fn match_wallet(
        &self,
        wallet: &Wallet<'_>,
        env: &Env,
        context: &Context,
        invocation: Invocation<'_>,
    ) -> Result<MatchDecision, Fault> {
        let denied = MatchDecision::Refused(UnmetCode::AccessDenied);
        if let Invocation::Picker { request, slots } = invocation
            && (slots.is_empty()
                || request != self.request().digest()
                || !matches!(self.request().envelope().channel(), Channel::DcApi(_)))
        {
            return Ok(denied);
        }
        let matched = Match::run(self, wallet, env, context)?;
        let Some(consent) = Consent::of(&matched) else {
            return Ok(MatchDecision::Refused(matched.unmet()));
        };
        let views = Views::of(&matched, env, context)?;
        let plans = match ConsentPlans::of(&matched, &views, &consent, env) {
            Ok(plans) => plans,
            Err(Unplanned::TooMany(limit)) => return Ok(MatchDecision::Refused(limit.unmet())),
            Err(Unplanned::Fault(fault)) => return Err(fault),
        };
        Ok(match invocation {
            Invocation::Interactive => MatchDecision::Review(plans),
            Invocation::Unattended => plans.unique_answer().map_or(denied, MatchDecision::Ready),
            Invocation::Picker { slots, .. } => plans
                .for_picker(slots)
                .map_or(denied, MatchDecision::Review),
        })
    }
}
