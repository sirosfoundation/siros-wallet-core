// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
//! The join gate: the member surface — the config, the identity, the
//! PDP evaluations, the Welcome exchange. The transport-independent
//! core every WMP member service shares.

use serde::Deserialize;

#[cfg(all(feature = "mls", feature = "pdp"))]
use crate::authzen::{AuthZenRequest, Decision, SpocpPdp};
#[cfg(all(feature = "mls", feature = "pdp"))]
use crate::identity::{key_public, leaf_dns_names, leaf_public_key, PublicKey};
#[cfg(all(feature = "mls", feature = "pdp"))]
use crate::invite::ParsedInvite;
#[cfg(all(feature = "mls", feature = "pdp"))]
use anyhow::{anyhow, Context as _, Result};

/// The `[wmp]` block: the member surface's deployment config.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WmpConfig {
    /// The PDP: the AuthZEN endpoint that decides every join,
    /// presentation and relay. Fail-closed: unreachable or malformed
    /// answers deny.
    pub join_pdp_url: String,
    /// Serve `POST /wmp/invites` (the live invite channel). Optional;
    /// the config-declared invites alone are a valid surface.
    #[serde(default)]
    pub invite_endpoint: bool,
    /// Permit a plain-HTTP PDP on a non-loopback address.
    #[serde(default)]
    pub allow_insecure_pdp: bool,
    /// The member's WMP identifier (its `x509:san:dns:<host>` leaf
    /// identity; the MLS credential carries the certificate chain).
    pub identity: String,
    /// The member's X.509 chain (PEM file, leaf first).
    pub identity_chain_path: String,
    /// The member's private key (PKCS#8 PEM): the leaf's key, the MLS
    /// signer.
    pub identity_key_path: String,
    /// The held credentials.
    #[serde(default)]
    pub credentials: Vec<WmpCredential>,
    /// The config-declared invites.
    #[serde(default)]
    pub invites: Vec<WmpInvite>,
    /// The relay targets.
    #[serde(default)]
    pub relay: Vec<WmpRelayTarget>,
    /// The group candidates.
    #[serde(default)]
    pub groups: Vec<WmpGroupDeclaration>,
}

/// One held credential: a presentation may result in multiple tokens.
#[derive(Debug, Clone, Deserialize)]
pub struct WmpCredential {
    pub format: String,
    pub type_id: String,
    pub key_path: String,
    pub credential_path: String,
}

/// One config-declared invite.
#[derive(Debug, Clone, Deserialize)]
pub struct WmpInvite {
    pub uri: String,
}

/// One candidate group the member may join.
#[derive(Debug, Clone, Deserialize)]
pub struct WmpGroupDeclaration {
    pub id: String,
    pub via: String,
}

/// One candidate relay target.
#[derive(Debug, Deserialize)]
pub struct WmpRelayTarget {
    pub group: String,
    pub content: String,
}

/// The membership record: one joined group.
#[derive(Debug, Clone)]
pub struct JoinedGroup {
    pub id: String,
    pub epoch: i64,
}

/// The WMP member surface: the member identity, the held credentials,
/// the parsed invites, the joined groups.
#[cfg(all(feature = "mls", feature = "pdp"))]
pub struct WmpSurface {
    /// Held for the responder and the relay.
    #[allow(dead_code)]
    config: WmpConfig,
    provider: wmp_mls::OpenMlsProvider,
    served_suite: i64,
    pdp: SpocpPdp,
    config_invites: Vec<ParsedInvite>,
    config_groups: Vec<WmpGroupDeclaration>,
    joined: tokio::sync::Mutex<Vec<JoinedGroup>>,
}

#[cfg(all(feature = "mls", feature = "pdp"))]
impl WmpSurface {
    /// Build the surface from the config: the member provider (the
    /// identity chain + key loaded and checked), the config invites
    /// parsed, the PDP client built. Any failure refuses the boot.
    pub fn new(config: WmpConfig, config_dir: &std::path::Path) -> Result<Self> {
        let chain_path = std::path::Path::new(&config.identity_chain_path);
        let chain_path = if chain_path.is_absolute() {
            chain_path.to_path_buf()
        } else {
            config_dir.join(chain_path)
        };
        let chain_pem = std::fs::read_to_string(&chain_path)
            .with_context(|| format!("reading the identity chain {}", chain_path.display()))?;
        let chain_der: Vec<Vec<u8>> = pem::parse_many(chain_pem)?
            .into_iter()
            .filter(|block| block.tag() == "CERTIFICATE")
            .map(|block| block.into_contents())
            .collect();
        if chain_der.is_empty() {
            return Err(anyhow!(
                "the identity chain {} carries no certificates",
                chain_path.display()
            ));
        }
        let Some(dns_name) = config.identity.strip_prefix("x509:san:dns:") else {
            return Err(anyhow!(
                "the [wmp] identity must be the x509:san:dns:<host> form (got {:?})",
                config.identity
            ));
        };
        let leaf = chain_der
            .first()
            .ok_or_else(|| anyhow!("the identity chain carries no leaf certificate"))?;
        if !leaf_dns_names(leaf)?.contains(&dns_name.to_string()) {
            return Err(anyhow!(
                "the identity chain's leaf carries no SAN DNS {dns_name:?}"
            ));
        }
        let key_path = std::path::Path::new(&config.identity_key_path);
        let key_path = if key_path.is_absolute() {
            key_path.to_path_buf()
        } else {
            config_dir.join(key_path)
        };
        let key_pem = std::fs::read_to_string(&key_path)
            .with_context(|| format!("reading the identity key {}", key_path.display()))?;
        let key_der = pem::parse_many(key_pem)?
            .into_iter()
            .find(|block| block.tag() == "PRIVATE KEY")
            .map(pem::Pem::into_contents)
            .ok_or_else(|| {
                anyhow!(
                    "the identity key {} carries no PRIVATE KEY block",
                    key_path.display()
                )
            })?;
        let key_public = key_public(&key_der)
            .with_context(|| format!("the identity key {}", key_path.display()))?;
        let leaf_public = leaf_public_key(leaf).with_context(|| "the chain leaf's public key")?;
        if key_public != leaf_public {
            return Err(anyhow!(
                "the identity key {} is not the chain leaf's key — the MLS credential's key must bind (RFC 9420 §5.3.1)",
                key_path.display()
            ));
        }
        let served_suite = match &key_public {
            PublicKey::Ed25519(_) => wmp_core::mls::CIPHER_SUITE_X25519_AES128_GCM,
            PublicKey::P256(_) => wmp_core::mls::CIPHER_SUITE_P256_AES128_GCM,
        };
        let provider = wmp_mls::OpenMlsProvider::for_identity_with_certificate_and_key(
            &config.identity,
            Some(chain_der),
            Some(key_der),
        )
        .map_err(|e| anyhow!("the member provider: {}", e.to_rpc()))?;
        let config_invites = config
            .invites
            .iter()
            .map(|invite| ParsedInvite::parse(&invite.uri))
            .collect::<Result<Vec<_>>>()
            .with_context(|| "the [wmp] invites: a config-declared invite refused the parse")?;
        let pdp = SpocpPdp::new(&config.join_pdp_url, config.allow_insecure_pdp)
            .with_context(|| "the [wmp] join_pdp_url")?;
        let config_groups = config.groups.clone();
        Ok(Self {
            config,
            provider,
            served_suite,
            pdp,
            config_invites,
            config_groups,
            joined: tokio::sync::Mutex::new(Vec::new()),
        })
    }

    pub fn config_invites(&self) -> &[ParsedInvite] {
        &self.config_invites
    }

    pub fn config_groups_len(&self) -> usize {
        self.config_groups.len()
    }

    pub fn identity(&self) -> &str {
        self.provider.identity()
    }

    pub fn served_cipher_suite(&self) -> i64 {
        self.served_suite
    }

    pub fn fresh_key_package(&self, cipher_suite: i64) -> Result<String> {
        use wmp_core::mls::MlsProvider as _;
        self.provider
            .generate_key_package(cipher_suite)
            .map(|kp| kp.key_package)
            .map_err(|e| anyhow!("the key package: {}", e.to_rpc()))
    }

    /// The invite gate: the join decision for one parsed invite.
    pub async fn join_decision(&self, invite: &ParsedInvite) -> Decision {
        let request = AuthZenRequest::join(self.identity(), invite);
        self.pdp.evaluate(&request).await
    }

    /// The config invites' decisions, evaluated at boot.
    pub async fn evaluate_config_invites(&self) -> Vec<(&ParsedInvite, Decision)> {
        let mut decisions = Vec::with_capacity(self.config_invites.len());
        for invite in &self.config_invites {
            decisions.push((invite, self.join_decision(invite).await));
        }
        decisions
    }

    /// The config groups' join decisions, evaluated at boot.
    pub async fn evaluate_config_groups(&self) -> Vec<(&WmpGroupDeclaration, Decision)> {
        let mut decisions = Vec::with_capacity(self.config_groups.len());
        for group in &self.config_groups {
            let request = AuthZenRequest::join_group(self.identity(), group);
            decisions.push((group, self.pdp.evaluate(&request).await));
        }
        decisions
    }

    /// Resolve a configured candidate by group id.
    pub fn resolve_candidate(&self, group_id: &str) -> Result<WmpGroupDeclaration> {
        self.config_groups
            .iter()
            .find(|g| g.id == group_id)
            .cloned()
            .ok_or_else(|| anyhow!("the group {group_id:?} names no configured candidate"))
    }

    /// The join: process a Welcome the orchestrator delivered, through
    /// the policy gate.
    pub async fn join_by_welcome(
        &self,
        declaration: &WmpGroupDeclaration,
        welcome: &str,
    ) -> Result<JoinedGroup> {
        let request = AuthZenRequest::join_group(self.identity(), declaration);
        match self.pdp.evaluate(&request).await {
            Decision::Allow => {}
            Decision::Deny => {
                return Err(anyhow!(
                    "the group join for {:?} is denied by policy",
                    declaration.id
                ))
            }
        }
        use wmp_core::mls::MlsProvider as _;
        let (group_id, epoch) = self
            .provider
            .process_welcome_for_group(welcome, &declaration.id)
            .map_err(|e| anyhow!("processing the Welcome: {}", e.to_rpc()))?;
        let joined = JoinedGroup {
            id: group_id,
            epoch,
        };
        tracing::info!(
            group = joined.id.as_str(),
            epoch = joined.epoch,
            "joined the group"
        );
        self.joined.lock().await.push(joined.clone());
        Ok(joined)
    }

    /// Is the group joined?
    pub async fn is_joined(&self, group: &str) -> bool {
        self.joined.lock().await.iter().any(|g| g.id == group)
    }

    pub async fn joined_groups(&self) -> Vec<JoinedGroup> {
        self.joined.lock().await.clone()
    }

    /// The member provider (for the message channel's decrypt/encrypt).
    pub fn provider(&self) -> &wmp_mls::OpenMlsProvider {
        &self.provider
    }

    /// The held credentials (the responder's draw).
    pub fn credentials(&self) -> &[WmpCredential] {
        &self.config.credentials
    }
}
