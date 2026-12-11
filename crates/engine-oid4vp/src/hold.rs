//! The hold point (issue #336; OpenID4VP 1.0 §15.4.1, §15.9.2; RFC 9700 §4.11.2): every reply
//! the core path makes leaves after an End-User act. An answer leaves after the End-User
//! consented; a decline is its own act; an error before any End-User step waits for the
//! End-User's act on it. Only an [`Acted`] releases a reply.

use engine_ports::{Act, ActResult, HostError, Recipient};
use siros_openid4vp::recourse::{ErrorTarget, Reply};

/// An End-User act: the proof the delivery functions take. Only the consent's answer and the
/// act port's `return` make one.
#[derive(Debug)]
pub(crate) struct Acted(());

impl Acted {
    /// The End-User consented, or declined: either answer of the consent ask is an act.
    pub(crate) const fn consent() -> Self {
        Self(())
    }

    /// The End-User's act on a held reply: `return` releases it. `dismiss` and the End-User's
    /// decline release nothing, and so does a host that answers no act ask (§15.9.2: no error
    /// without End-User interaction).
    ///
    /// # Errors
    ///
    /// The host's failure to ask (`Cannot`), which ends the flow with an error.
    pub(crate) fn act(answer: Result<ActResult, HostError>) -> Result<Option<Self>, HostError> {
        match answer {
            Ok(ActResult { act: Act::Return }) => Ok(Some(Self(()))),
            Ok(ActResult { act: Act::Dismiss })
            | Err(HostError::Declined | HostError::Unsupported) => Ok(None),
            Err(cannot @ HostError::Cannot(_)) => Err(cannot),
        }
    }
}

/// An error reply that waits for the End-User: the reply, its error's code, the rule that
/// refused the request and where the reply goes.
#[derive(Debug)]
pub(crate) struct Held {
    reply: Reply,
    error: String,
    rule: &'static str,
    recipient: Option<Recipient>,
}

impl Held {
    /// The reply of an error of `error`'s code, under the rule of Explain id `rule`, bound for
    /// `target`.
    pub(crate) fn of(
        reply: Reply,
        error: &str,
        rule: &'static str,
        target: Option<&ErrorTarget>,
    ) -> Self {
        let recipient = match (&reply, target) {
            (Reply::Cancel, _) | (_, None) => None,
            (Reply::Deliver(_), Some(ErrorTarget::DcApi)) => Some(Recipient::DcApi),
            (Reply::Deliver(_), Some(ErrorTarget::Listed(uri))) => Some(Recipient::Verifier {
                host: uri.host().to_owned(),
            }),
            (Reply::Deliver(_), Some(ErrorTarget::Unverified(uri))) => {
                Some(Recipient::Unverified {
                    host: uri.host().to_owned(),
                })
            }
        };
        Self {
            reply,
            error: error.to_owned(),
            rule,
            recipient,
        }
    }

    /// The error's code.
    pub(crate) fn error(&self) -> &str {
        &self.error
    }

    /// The Explain id of the rule that refused the request.
    pub(crate) const fn rule(&self) -> &'static str {
        self.rule
    }

    /// Where the reply goes; `None` when it sends nothing, and no act is asked for.
    pub(crate) const fn recipient(&self) -> Option<&Recipient> {
        self.recipient.as_ref()
    }

    /// The reply, released by the End-User's act.
    pub(crate) fn release(self, _acted: &Acted) -> Released {
        Released(self.reply)
    }
}

/// A reply an End-User act released: what the delivery takes.
#[derive(Debug)]
pub(crate) struct Released(Reply);

impl Released {
    /// The answer a consent released.
    pub(crate) const fn answer(reply: Reply, _acted: &Acted) -> Self {
        Self(reply)
    }

    /// The reply.
    pub(crate) fn into_reply(self) -> Reply {
        self.0
    }
}
