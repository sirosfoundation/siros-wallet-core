// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The invite parsing: the join decision's input.

use anyhow::{anyhow, Result};
use wmp_core::invitation;

/// A parsed, validated invite: the join decision's input.
#[derive(Debug)]
pub struct ParsedInvite {
    /// The raw URI (for logs and the report).
    pub uri: String,
    /// The counterpart whose group this is.
    pub provider: String,
    /// The invite sender.
    pub sender: String,
    /// The relay the sender is reached through.
    pub relay: String,
    /// The purpose (`join` for group invitations; `session` ones are
    /// refused at this gate — they bootstrap sessions, not groups).
    pub purpose: String,
}

impl ParsedInvite {
    /// Parse an invite URI into the gate's input, refusing what cannot
    /// be parsed or is not a group invitation.
    pub fn parse(uri: &str) -> Result<Self> {
        let inv =
            invitation::parse_invitation_uri(uri).map_err(|e| anyhow!("invite {uri}: {e}"))?;
        if inv.purpose != invitation::INVITATION_PURPOSE_JOIN {
            return Err(anyhow!(
                "invite {uri}: purpose {:?} is not a group invitation (join) — the member surface joins groups, it does not bootstrap sessions",
                inv.purpose
            ));
        }
        Ok(Self {
            uri: uri.to_string(),
            provider: inv.provider,
            sender: inv.sender,
            relay: inv.relay,
            purpose: inv.purpose,
        })
    }
}
