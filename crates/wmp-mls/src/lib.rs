// The panic-lint discipline (AGENTS.md: nothing panics outside the tests).
#![cfg_attr(
    not(test),
    deny(
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::disallowed_methods
    )
)]

//! The OpenMLS-backed [`MlsProvider`] (the wmp-mls spec, RFC 9420): the
//! engine's real MLS group cryptography.
//!
//! **The 0.10 line** (issue #114): `openmls_rust_crypto` 0.7 carries
//! hpke-rs 0.8 → hpke-rs-libcrux 0.8.1 → libcrux ≥0.0.10, lifting the
//! eight RUSTSEC advisories the 0.8 line's libcrux =0.0.7 carried.
//! The 0.10 crates declare MSRV 1.94 — above the workspace floor
//! (1.94, raised with this upgrade, issue #114).
//!
//! The wire shapes (wmp-mls spec §2–§4): every MLS artefact — KeyPackage,
//! Welcome, Commit, the application ciphertext — crosses WMP
//! **base64url-encoded** inside its JSON member; the group id is the
//! provider's own opaque string. The suites: 0x0001
//! (X25519/AES128GCM/Ed25519, MUST) and 0x0002 (P-256/AES128GCM, SHOULD) —
//! both openmls supports.
//!
//! The credential (spec §2.2): `basic` — the member's WMP identifier
//! string in the credential identity, authenticated outside MLS (the
//! session's own channel). The `x509` type arrives with the trust-anchor
//! work (Madrid's test-CA decision).
//!
//! **One provider = one WMP member** (one identity, one key store): the
//! provider's own `crypto` holds the member's private keys — the key
//! packages it issues and the Welcomes it joins — and every group it
//! holds is a group *this member* belongs to. The cross-member flows
//! (A's Welcome reaching B) ride the engine's message passing, the
//! KeyPackages riding the well-known publication (spec §2.3).

/// The engine's MLS handler bridge.
pub mod engine;

pub use engine::EngineMlsHandler;
use rustc_hash::FxHashMap;
use std::sync::Mutex;

use openmls::framing::{MlsMessageBodyIn, MlsMessageIn, ProcessedMessage, ProcessedMessageContent};
use openmls::group::{GroupEpoch, MlsGroup, MlsGroupJoinConfig, StagedWelcome};
use openmls::key_packages::{KeyPackage, KeyPackageIn};
// The prelude glob: openmls's own types (BasicCredential, Ciphersuite,
// CredentialWithKey, LeafNodeParameters) AND its tls_codec re-export (the
// Serialize/Deserialize traits — tls_serialize_detached,
// tls_deserialize_exact). One glob, one version.
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider as _;

// The certificate key import (issue #114): the PKCS#8 decoder trait
// (the same pkcs8 0.11 both signature crates re-export) and the SEC1
// point encoder for the P-256 public key.
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::pkcs8::DecodePrivateKey as _;

use wmp_core::error::RpcError;
use wmp_core::handler::HandlerError;
use wmp_core::mls::{
    KeyPackage as WmpKeyPackage, MlsProvider, CIPHER_SUITE_P256_AES128_GCM,
    CIPHER_SUITE_X25519_AES128_GCM, CREDENTIAL_TYPE_BASIC, CREDENTIAL_TYPE_X509,
};

/// The credential and identifier policy a group creator declared (wmp-mls
/// §2.2). It lives beside the MLS group so every later add and incoming commit
/// is checked against the same policy, never against a fresh hard-coded default.
#[derive(Clone)]
struct GroupPolicy {
    credential_types: Vec<CredentialType>,
    identity_schemes: Vec<String>,
    restricted: bool,
}

impl GroupPolicy {
    fn unrestricted() -> Self {
        Self {
            credential_types: vec![CredentialType::Basic, CredentialType::X509],
            identity_schemes: supported_identity_schemes()
                .iter()
                .map(|scheme| (*scheme).to_owned())
                .collect(),
            restricted: false,
        }
    }

    fn parse(
        credential_types: &[String],
        identity_schemes: &[String],
    ) -> Result<Self, HandlerError> {
        let restricted = !credential_types.is_empty() || !identity_schemes.is_empty();
        let mut parsed_types = Vec::new();
        for name in credential_types {
            let credential_type = match name.as_str() {
                CREDENTIAL_TYPE_BASIC => CredentialType::Basic,
                CREDENTIAL_TYPE_X509 => CredentialType::X509,
                _ => return Err(policy_error("unknown accepted credential type")),
            };
            if !parsed_types.contains(&credential_type) {
                parsed_types.push(credential_type);
            }
        }
        if parsed_types.is_empty() {
            parsed_types = vec![CredentialType::Basic, CredentialType::X509];
        }
        let mut parsed_schemes = Vec::new();
        for scheme in identity_schemes {
            if !supported_identity_schemes().contains(&scheme.as_str()) {
                return Err(policy_error("unknown accepted identity scheme"));
            }
            if !parsed_schemes.contains(scheme) {
                parsed_schemes.push(scheme.clone());
            }
        }
        if parsed_schemes.is_empty() {
            parsed_schemes = GroupPolicy::unrestricted().identity_schemes;
        }
        Ok(Self {
            credential_types: parsed_types,
            identity_schemes: parsed_schemes,
            restricted,
        })
    }

    fn accepts_type(&self, credential_type: CredentialType) -> bool {
        self.credential_types.contains(&credential_type)
    }

    fn accepts_scheme(&self, scheme: &str) -> bool {
        self.identity_schemes
            .iter()
            .any(|accepted| accepted == scheme)
    }
}

struct GroupState {
    group: MlsGroup,
    policy: GroupPolicy,
}

/// The OpenMLS-backed provider: **one WMP member's** MLS cryptography. The
/// member's identity is its WMP identifier string; its key store holds
/// its private keys; its groups are the groups it belongs to.
pub struct OpenMlsProvider {
    /// The member's own key store: its key packages' private keys and the
    /// Welcomes it joins. One store for the member's whole life.
    crypto: OpenMlsRustCrypto,
    /// The member's own signature keypair (the group operations sign with
    /// it; the key packages mint it).
    signer: SignatureKeyPair,
    /// The member's WMP identifier string (the basic credential identity).
    identity: String,
    /// The member's X.509 certificate chain (DER, leaf first) when the
    /// identity authenticates by certificate (the `mtls`/`x5c` schemes):
    /// the MLS credential is X.509 (wmp-mls §2.3: "each participant uses
    /// the MLS credential type appropriate for their scheme"). Absent = the
    /// basic credential (the `did`/`opaque` schemes).
    certificate_chain: Vec<Vec<u8>>,
    groups: Mutex<FxHashMap<String, GroupState>>,
}

/// A staged join (issue #127): a Welcome processed — its key material
/// consumed, its group id readable — but **not committed**; the group
/// enters the provider's map only at [`OpenMlsProvider::commit_staged`].
/// The caller holds this between the compare and the commit.
pub struct StagedJoin {
    staged: StagedWelcome,
}

impl OpenMlsProvider {
    /// The member's identity (its WMP identifier string).
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// A provider for the member `identity` (the WMP identifier string -
    /// the sender the session names).
    /// A provider for the member `identity` (the WMP identifier string -
    /// the sender the session names). Fallsible: the member's own
    /// signature keypair mints here (never a panic in library code).
    #[allow(clippy::needless_return)]
    pub fn for_identity(identity: &str) -> Result<Self, HandlerError> {
        Self::for_identity_with_certificate(identity, None)
    }

    /// A provider whose MLS credential is the X.509 certificate chain
    /// (wmp-mls §2.3: "each participant uses the MLS credential type
    /// appropriate for their scheme" — the `mtls`/`x50c` schemes carry the
    /// subscriber certificate, not a bare identity string). The chain is
    /// DER, leaf first; the MLS credential carries it so the group's peers
    /// find the member by certificate (found live at the Cleverbase
    /// interop: Echo's MLS refused to decrypt our messages because our
    /// member carried a BasicCredential while the scheme called for X.509).
    ///
    /// A chain arrives WITH its leaf's private key or not at all (#291):
    /// RFC 9420 §5.3 — "the public key encoded in the
    /// subjectPublicKeyInfo of the end-entity certificate MUST be
    /// identical to the signature_key" — so a fresh Ed25519 pair minted
    /// beside the chain would sign with a key the certificate never
    /// certified, and the group's peers refuse the member ("the leaf
    /// node signature is not valid"). The chain+key form is
    /// [`Self::for_identity_with_certificate_and_key`].
    pub fn for_identity_with_certificate(
        identity: &str,
        certificate_chain_der: Option<Vec<Vec<u8>>>,
    ) -> Result<Self, HandlerError> {
        if certificate_chain_der
            .as_ref()
            .is_some_and(|chain| !chain.is_empty())
        {
            return Err(mls_error(
                "the certificate chain arrives without the leaf's private key — the MLS \
                 credential's key must be the certificate's (RFC 9420 §5.3); pass the \
                 leaf's PKCS#8 key",
            ));
        }
        Self::for_identity_with_certificate_and_key(identity, certificate_chain_der, None)
    }

    /// The signer-accepting form of [`Self::for_identity_with_certificate`]:
    /// the certificate's own private key signs the member's group
    /// operations. RFC 9420 §5.3.1: the leaf node's signature key is the
    /// credential's key — a chain whose leaf is P-256 must sign with that
    /// P-256 key, not with a fresh Ed25519 pair (the mismatch refuses:
    /// "the leaf node signature is not valid").
    ///
    /// `private_key_der` is the leaf's private key, PKCS#8 (RFC 5958) —
    /// the one DER form that names its own algorithm (the OID), so the
    /// signer type derives from the key itself: Ed25519 (RFC 8410 §7)
    /// or P-256 (RFC 5915). Without a certificate chain the member
    /// signs with a fresh Ed25519 pair (the basic credential's own
    /// key); a chain never arrives without its key (#291, RFC 9420
    /// §5.3).
    ///
    /// # Errors
    ///
    /// The MLS error (`-31004`) refuses these, because RFC 9420 §5.3 makes
    /// the leaf certificate's key the LeafNode's `signature_key`:
    ///
    /// - an empty chain, or a chain without a key;
    /// - a key that [`wmp_core::binding::prove_leaf_key`] refuses for the
    ///   chain's leaf;
    /// - a key of another algorithm.
    pub fn for_identity_with_certificate_and_key(
        identity: &str,
        certificate_chain_der: Option<Vec<Vec<u8>>>,
        private_key_der: Option<Vec<u8>>,
    ) -> Result<Self, HandlerError> {
        let crypto = OpenMlsRustCrypto::default();
        // RFC 9420 §5.3: the leaf certificate's key is the LeafNode's
        // `signature_key`. A chain names its leaf, and the signer proves
        // that it holds the leaf's key.
        let leaf = match certificate_chain_der.as_deref() {
            None => None,
            Some([]) => {
                return Err(mls_error(
                    "an empty certificate chain names no leaf (RFC 9420 §5.3)",
                ))
            }
            Some([leaf, ..]) => Some(leaf),
        };
        let signer = match (leaf, private_key_der) {
            (Some(leaf), Some(der)) => {
                wmp_core::binding::pkcs8_signer(&der)
                    .and_then(|signer| wmp_core::binding::prove_leaf_key(leaf, &signer))
                    .map_err(|err| mls_error(&err.to_string()))?;
                signer_from_pkcs8_der(&der)?
            }
            (Some(_), None) => {
                return Err(mls_error(
                    "a certificate chain needs its leaf's private key (RFC 9420 §5.3)",
                ))
            }
            (None, Some(der)) => signer_from_pkcs8_der(&der)?,
            (None, None) => fresh_ed25519_signer()?,
        };
        Ok(Self {
            crypto,
            signer,
            identity: identity.to_owned(),
            certificate_chain: certificate_chain_der.unwrap_or_default(),
            groups: Mutex::new(FxHashMap::default()),
        })
    }

    /// The cipher suite that the provider's signer serves: X25519 for an
    /// Ed25519 signer, P-256 for a P-256 signer.
    ///
    /// # Errors
    ///
    /// The MLS error (`-31004`) for a signer of another scheme.
    pub fn cipher_suite(&self) -> Result<i64, HandlerError> {
        match self.signer.signature_scheme() {
            SignatureScheme::ED25519 => Ok(CIPHER_SUITE_X25519_AES128_GCM),
            SignatureScheme::ECDSA_SECP256R1_SHA256 => Ok(CIPHER_SUITE_P256_AES128_GCM),
            other => Err(mls_error(&format!(
                "the signer's scheme {other:?} serves no suite of this provider"
            ))),
        }
    }

    /// The suite a number names, or `-32602` (an unknown suite).
    fn suite(cipher_suite: i64) -> Result<Ciphersuite, HandlerError> {
        match cipher_suite {
            CIPHER_SUITE_X25519_AES128_GCM => {
                Ok(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519)
            }
            CIPHER_SUITE_P256_AES128_GCM => {
                Ok(Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256)
            }
            other => Err(RpcError::new(
                wmp_core::error::ERR_INVALID_PARAMS,
                Some(serde_json::json!({
                    "reason": "unknown cipher suite", "cipher_suite": other,
                })),
            )
            .into()),
        }
    }

    /// The member's own credential bundle: the X.509 certificate chain
    /// when the identity authenticates by certificate (wmp-mls §2.3:
    /// "each participant uses the MLS credential type appropriate for
    /// their scheme" — the mtls/x5c schemes carry the chain, and the
    /// group's peers find the member by it), the basic credential
    /// otherwise (the did/opaque schemes' bare identity string).
    /// Fallible: an oversize chain member exceeds the MLS varint range
    /// (RFC 9420 §2.1.2) and refuses rather than truncating (#291).
    fn credential(&self) -> Result<CredentialWithKey, HandlerError> {
        let credential = if !self.certificate_chain.is_empty() {
            // The X.509 credential content: the TLS-encoded certificate
            // chain (each cert: uint16 length + DER bytes), which
            // VLBytes wraps with the outer length during serialization.
            let mut content = Vec::new();
            for cert in &self.certificate_chain {
                // The certificate length rides the MLS varint encoding
                // (RFC 9420 §2.1.2: the two most significant bits of
                // the first byte encode the length in bytes — 00 = one
                // byte for 0-63, 01 = two bytes for 64-16383, 10 = FOUR
                // bytes for 16384-2^30-1, 11 invalid — and the encoded
                // value MUST use the smallest form), NOT a uint16 and
                // NOT a capped two-byte form (#291: a certificate
                // longer than 16383 bytes — a long chain's leaf — got
                // a wrong length prefix, desyncing the whole chain;
                // a 64-127 byte length took the one-byte form, which
                // decodes as a two-byte prefix eating the first DER
                // byte). Found live at the interop for the 128-16383
                // range: Echo's ts-mls stopped with "Data length
                // exceeds buffer" on the uint16 form.
                mls_varint(cert.len(), &mut content)?;
                content.extend_from_slice(cert);
            }
            openmls::credentials::Credential::new(
                openmls::credentials::CredentialType::X509,
                content,
            )
        } else {
            BasicCredential::new(self.identity.as_bytes().to_vec()).into()
        };
        Ok(CredentialWithKey {
            credential,
            signature_key: self.signer.public().to_vec().into(),
        })
    }

    /// The epoch as the WMP results name it.
    fn epoch(group: &MlsGroup) -> i64 {
        let epoch: GroupEpoch = group.epoch();
        epoch.as_u64() as i64
    }

    /// Stages a Welcome (issue #127's split of the join): decodes, names
    /// its Welcome, and stages it — the member's key material consumed,
    /// the group id readable — WITHOUT committing anything to the
    /// provider's map. The shared internal of [`Self::stage_welcome`],
    /// [`Self::process_welcome`] and [`Self::process_welcome_for_group`].
    fn stage(&self, welcome: &str) -> Result<StagedWelcome, HandlerError> {
        let bytes = decode_base64url(welcome)?;
        let message =
            MlsMessageIn::tls_deserialize_exact(&bytes).map_err(|e| mls_error(&e.to_string()))?;
        // The official extraction (the book's own join path): the body
        // names its Welcome or the join refuses.
        let welcome = match message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => return Err(mls_error("the message is not a Welcome")),
        };
        StagedWelcome::new_from_welcome(
            &self.crypto,
            // The join keeps the ratchet tree riding the group's
            // GroupInfo (the create pins `use_ratchet_tree_extension`,
            // so the Welcome this member processed carried it — the
            // book's own async handshaking rule): a member that joined
            // by a tree-bearing Welcome mints tree-bearing Welcomes for
            // ITS adds, or the added member cannot join ("No ratchet
            // tree available", found by the engine handler's add flow
            // — the default join config drops the extension).
            &MlsGroupJoinConfig::builder()
                .use_ratchet_tree_extension(true)
                .build(),
            welcome,
            // The ratchet tree rides the Welcome's GroupInfo (the create's
            // use_ratchet_tree_extension) — nothing out of band.
            None,
        )
        .map_err(|e| mls_error(&e.to_string()))
    }

    /// Stages a Welcome and answers the staged join beside the group id
    /// it names — the join held **uncommitted** between this and
    /// [`Self::commit_staged`] (issue #127: the caller's compare window;
    /// the GroupInfo is encrypted, so the id is readable only here,
    /// after the staging). Dropping the [`StagedJoin`] abandons the
    /// join: no group state changes (the staging consumed the key
    /// material — MLS's own rule, the package does not come back).
    #[must_use = "the staged join commits nothing until commit_staged"]
    pub fn stage_welcome(&self, welcome: &str) -> Result<(StagedJoin, String), HandlerError> {
        let staged = self.stage(welcome)?;
        // The SAME id the creator's create answered (the MLS GroupId from
        // the shared GroupContext — see create_group), readable off the
        // staged welcome before any commit.
        let group_id = base64url(staged.group_context().group_id().as_slice());
        Ok((StagedJoin { staged }, group_id))
    }

    /// Commits a staged join: the group enters the provider's map, keyed
    /// by the MLS GroupId the Welcome named, answering the id and the
    /// epoch joined at.
    pub fn commit_staged(&self, staged: StagedJoin) -> Result<(String, i64), HandlerError> {
        let StagedJoin { staged } = staged;
        let group = staged
            .into_group(&self.crypto)
            .map_err(|e| mls_error(&e.to_string()))?;
        let epoch = Self::epoch(&group);
        // The SAME id the creator's create answered (the MLS GroupId from
        // the shared GroupContext — see create_group): the join keys the
        // member's group by it, so the creator's id addresses the joiner's
        // group too.
        let group_id = base64url(group.group_id().as_slice());
        // A poisoned map answers -32603 (#296), never the state a
        // panic left.
        self.locked_groups()?.insert(
            group_id.clone(),
            GroupState {
                group,
                // A Welcome carries no WMP identity-scheme list. Callers that
                // receive one out of band must install it explicitly before
                // using a restricted add; absent policy stays legacy-compatible
                // but never weakens a policy already stored at creation.
                policy: GroupPolicy::unrestricted(),
            },
        );
        Ok((group_id, epoch))
    }

    /// Creates a group under its declared wmp-mls §2.2 policy. Empty lists
    /// retain the legacy all-supported policy; a non-empty list is normative
    /// and is enforced on the creator and every subsequent add.
    #[expect(
        clippy::disallowed_types,
        reason = "MlsProvider::create_group answers wmp-core's ordered map of Welcomes"
    )]
    pub fn create_group_with_policy(
        &self,
        cipher_suite: i64,
        group_id: &str,
        participants: &[String],
        accepted_credential_types: &[String],
        accepted_identity_schemes: &[String],
    ) -> Result<(String, std::collections::BTreeMap<String, String>), HandlerError> {
        let policy = GroupPolicy::parse(accepted_credential_types, accepted_identity_schemes)?;
        let suite = Self::suite(cipher_suite)?;
        let named = if group_id.is_empty() {
            None
        } else {
            Some(decode_base64url(group_id)?)
        };
        if let Some(bytes) = &named {
            let canonical = base64url(bytes);
            if self.locked_groups()?.contains_key(&canonical) {
                return Err(group_exists(&canonical));
            }
        }
        let credential = self.credential()?;
        if policy.restricted {
            validate_participant_credential(&policy, &credential.credential, Some(&self.identity))?;
        }
        let group = MlsGroup::builder()
            .ciphersuite(suite)
            .with_group_id(match &named {
                Some(bytes) => GroupId::from_slice(bytes),
                None => GroupId::random(self.crypto.rand()),
            })
            .use_ratchet_tree_extension(true)
            // RFC 9420 valn0104 plus wmp-mls §2.2: advertise exactly the
            // credential types this group accepts, not both unconditionally.
            .with_capabilities(Capabilities::new(
                None,
                Some(&[
                    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                    Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
                ]),
                None,
                None,
                Some(&policy.credential_types),
            ))
            .build(&self.crypto, &self.signer, credential)
            .map_err(|e| mls_error(&e.to_string()))?;
        if !participants.is_empty() {
            return Err(not_implemented(
                "participant packages in create (use add_member)",
            ));
        }
        let group_id = base64url(group.group_id().as_slice());
        let mut groups = self.locked_groups()?;
        if groups.contains_key(&group_id) {
            return Err(group_exists(&group_id));
        }
        groups.insert(group_id.clone(), GroupState { group, policy });
        Ok((group_id, std::collections::BTreeMap::new()))
    }

    /// Installs the policy received out of band when this member joined by a
    /// Welcome. WMP's Welcome envelope has no identity-scheme field, so a
    /// joiner needs the group.create policy through the session; installing it
    /// is atomic with respect to subsequent group operations and refuses when
    /// an existing member already violates it.
    pub fn install_group_policy(
        &self,
        group_id: &str,
        accepted_credential_types: &[String],
        accepted_identity_schemes: &[String],
    ) -> Result<(), HandlerError> {
        let policy = GroupPolicy::parse(accepted_credential_types, accepted_identity_schemes)?;
        let mut groups = self.locked_groups()?;
        let Some(state) = groups.get_mut(group_id) else {
            return Err(no_group(group_id));
        };
        if policy.restricted {
            for member in state.group.members() {
                validate_participant_credential(&policy, &member.credential, None)?;
            }
        }
        state.policy = policy;
        Ok(())
    }

    /// Stages an add for an explicitly authorized WMP participant. The actual
    /// KeyPackage credential must implement wmp-mls §2.2's binding for that
    /// participant and satisfy the group's persisted policy before OpenMLS
    /// creates or merges any commit.
    pub fn add_member_for_participant(
        &self,
        group_id: &str,
        participant: &str,
        key_package: &str,
    ) -> Result<(String, String), HandlerError> {
        self.add_member_inner(group_id, key_package, Some(participant))
    }

    /// Processes a `group.add` commit only when it adds exactly one member,
    /// whose actual staged credential is bound to `params.participant`.
    /// Inspection happens after OpenMLS validation but before merge.
    pub fn process_add_commit(
        &self,
        group_id: &str,
        commit: &str,
        participant: &str,
    ) -> Result<i64, HandlerError> {
        self.process_commit_inner(group_id, commit, Some(participant))
    }

    fn add_member_inner(
        &self,
        group_id: &str,
        key_package: &str,
        participant: Option<&str>,
    ) -> Result<(String, String), HandlerError> {
        let mut groups = self.locked_groups()?;
        let Some(state) = groups.get_mut(group_id) else {
            return Err(no_group(group_id));
        };
        let bytes = decode_base64url(key_package)?;
        let package_in =
            KeyPackageIn::tls_deserialize_exact(&bytes).map_err(|e| mls_error(&e.to_string()))?;
        let package = package_in
            .validate(
                self.crypto.crypto(),
                openmls::versions::ProtocolVersion::default(),
            )
            .map_err(|e| mls_error(&e.to_string()))?;
        validate_participant_credential(
            &state.policy,
            package.leaf_node().credential(),
            participant,
        )?;
        let (commit, welcome, _info) = state
            .group
            .add_members(&self.crypto, &self.signer, &[package])
            .map_err(|e| mls_error(&e.to_string()))?;
        state
            .group
            .merge_pending_commit(&self.crypto)
            .map_err(|e| mls_error(&e.to_string()))?;
        let commit_bytes = commit.to_bytes().map_err(|e| mls_error(&e.to_string()))?;
        let welcome_bytes = welcome.to_bytes().map_err(|e| mls_error(&e.to_string()))?;
        Ok((base64url(&commit_bytes), base64url(&welcome_bytes)))
    }

    fn process_commit_inner(
        &self,
        group_id: &str,
        commit: &str,
        participant: Option<&str>,
    ) -> Result<i64, HandlerError> {
        let mut groups = self.locked_groups()?;
        let Some(state) = groups.get_mut(group_id) else {
            return Err(no_group(group_id));
        };
        let bytes = decode_base64url(commit)?;
        let message =
            MlsMessageIn::tls_deserialize_exact(&bytes).map_err(|e| mls_error(&e.to_string()))?;
        let protocol_message = message
            .try_into_protocol_message()
            .map_err(|e| mls_error(&e.to_string()))?;
        let processed = state
            .group
            .process_message(&self.crypto, protocol_message)
            .map_err(|e| mls_error(&e.to_string()))?;
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err(mls_error("the message is not an MLS commit"));
        };
        let mut adds = staged.add_proposals();
        if participant.is_some() {
            let Some(add) = adds.next() else {
                return Err(mls_error("a group.add commit adds no participant"));
            };
            if adds.next().is_some() || staged.remove_proposals().next().is_some() {
                return Err(mls_error(
                    "a group.add commit must add exactly one participant and remove none",
                ));
            }
            validate_participant_credential(
                &state.policy,
                add.add_proposal().key_package().leaf_node().credential(),
                participant,
            )?;
        } else {
            for add in adds.by_ref() {
                // A non-group.add commit has no authorized participant string
                // to bind to. Restricted groups therefore refuse adds here;
                // group.add is the only path that can prove that binding.
                if state.policy.restricted {
                    return Err(mls_error(
                        "an add outside group.add has no authorized participant binding",
                    ));
                }
                validate_participant_credential(
                    &state.policy,
                    add.add_proposal().key_package().leaf_node().credential(),
                    None,
                )?;
            }
        }
        drop(adds);
        state
            .group
            .merge_staged_commit(&self.crypto, *staged)
            .map_err(|e| mls_error(&e.to_string()))?;
        Ok(Self::epoch(&state.group))
    }
}

impl MlsProvider for OpenMlsProvider {
    /// A fresh KeyPackage (spec §2.3): serialized base64url, its `id`
    /// minted (`kp-<serial>`), the identity THIS member's own. The private
    /// keys land in the member's own key store — the Welcome join reads
    /// them back from there.
    ///
    /// **The configured signer signs** (issue #127, RFC 9420 §5.3.1):
    /// the package's leaf carries the member's own signature key and
    /// the credential its group operations use — the X.509 chain when
    /// configured, the basic identity otherwise — never a fresh
    /// per-suite pair beside them (the group's peers resolve the
    /// member by the leaf; a package advertising a key the member
    /// cannot sign with lied to them). A suite whose signature
    /// algorithm the signer does not serve refuses loudly.
    fn generate_key_package(&self, cipher_suite: i64) -> Result<WmpKeyPackage, HandlerError> {
        let suite = Self::suite(cipher_suite)?;
        // RFC 9420 §5.1: the ciphersuite names the signature scheme. The
        // member has ONE signer — the configured identity key — so a
        // suite asking for another scheme is a configuration mismatch,
        // refused by name: never a fresh key minted to satisfy it (the
        // member could not sign with that key in the group anyway).
        if suite.signature_algorithm() != self.signer.signature_scheme() {
            return Err(RpcError::new(
                wmp_core::error::ERR_INVALID_PARAMS,
                Some(serde_json::json!({
                    "reason": "the member's signer does not serve the suite's signature algorithm",
                    "cipher_suite": cipher_suite,
                    "signer_scheme": format!("{:?}", self.signer.signature_scheme()),
                })),
            )
            .into());
        }
        // The signer lands in the member's key store beside the package
        // (the join path reads the member's own keys back from there).
        self.signer
            .store(self.crypto.storage())
            .map_err(|e| mls_error(&e.to_string()))?;
        let credential = self.credential()?;
        let bundle = KeyPackage::builder()
            // The published package must be addable to any group the
            // wire spec's accepted_credential_types ([x509, basic],
            // wmp-mls §2.3) admits: RFC 9420 valn0104 runs BOTH ways —
            // the group's members must accept the package's credential
            // type, and the package's leaf must accept the credential
            // types the group's members carry. openmls 0.10 holds an
            // explicitly-set capability list to exactly what it names
            // (the Reject policy), so both wire suites and both
            // credential types go in explicitly (a package minted
            // basic-only refuses a group with an X.509 member: found
            // by the certificate-key suite — the add failed with
            // "Credentials are not acceptable" the other way round).
            .leaf_node_capabilities(Capabilities::new(
                None,
                Some(&[
                    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                    Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
                ]),
                None,
                None,
                Some(&[CredentialType::Basic, CredentialType::X509]),
            ))
            .build(suite, &self.crypto, &self.signer, credential)
            .map_err(|e| mls_error(&e.to_string()))?;
        let bytes = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| mls_error(&e.to_string()))?;
        // The id is the KeyPackageRef (RFC 9420 §5.2) of the encoded
        // package — base64url without padding (wmp-mls §2.3, spec #63):
        // the value a Welcome names the package by, and the id a
        // recipient recomputes from `key_package`, never trusting the
        // one the list carries. A provider-local counter mint would
        // name nothing but its own counter.
        let id = wmp_core::mls::key_package_ref(&bytes)?;
        Ok(WmpKeyPackage {
            id,
            cipher_suite,
            key_package: base64url(&bytes),
            expires: String::new(),
        })
    }

    /// Creates a group (spec §3.1): THIS member's group. The Welcomes for
    /// the initial participants ride their KeyPackages — fetched from
    /// their well-known publication (spec §2.3) by the engine wiring — so
    /// this engine-side create names the participants for the registry
    /// and mints the group; the add flow ([`MlsProvider::add_member`]) is how members
    /// with real packages join.
    ///
    /// **The id**: the group's own MLS `GroupId` (base64url) — NOT a
    /// provider-local mint. The GroupId rides the GroupContext (every
    /// member's tree shares it), so the id the create answers HERE is
    /// the same id [`MlsProvider::process_welcome`] answers for a member joining the
    /// same group by its Welcome — the FFI contract keys the group
    /// operations by it across members (found by the FFI round-trip
    /// test: a member could not decrypt under the CREATOR's id because
    /// the join had minted a fresh, unrelated one).
    #[expect(
        clippy::disallowed_types,
        reason = "MlsProvider::create_group answers wmp-core's ordered map of Welcomes"
    )]
    fn create_group(
        &self,
        cipher_suite: i64,
        group_id: &str,
        participants: &[String],
    ) -> Result<(String, std::collections::BTreeMap<String, String>), HandlerError> {
        let suite = Self::suite(cipher_suite)?;
        // The group's own name (wmp-mls §3.1's `group_id` — the
        // base64url form of the MLS GroupId bytes, §9.1): an empty name
        // mints a fresh random GroupId (the wallet's local mint — the
        // FFI path); a non-empty name is decoded and the group is
        // minted UNDER it (RFC 9420 §11: the creator chooses the opaque
        // GroupId), so the id the create answers is the id every later
        // group operation keys by — the same id a joiner's
        // process_welcome answers (the FFI contract). A malformed name
        // refuses (it is not the base64url form the spec defines).
        let named = if group_id.is_empty() {
            None
        } else {
            Some(decode_base64url(group_id)?)
        };
        // The overwrite refusal (#291): a create on a name the provider
        // already holds would silently replace the group's state with a
        // fresh epoch-0 group — the same name must answer the same
        // group. The check runs BEFORE the mint so a duplicate costs
        // no group state.
        if let Some(bytes) = &named {
            let canonical = base64url(bytes);
            let groups = self.locked_groups()?;
            if groups.contains_key(&canonical) {
                return Err(group_exists(&canonical));
            }
        }
        let group = MlsGroup::builder()
            // The suite the caller names governs the group (spec §3.1's
            // cipher_suite param). The builder's own default is 0x0001,
            // and a create that silently minted the default refused
            // every 0x0002 member's package later ("the add proposal's
            // ciphersuite ... do not match the ones in the group
            // context", RFC 9420 valn0201 — found by the
            // certificate-key suite after the 0.10 upgrade: the group
            // was 0x0001 while the added member's package was 0x0002).
            .ciphersuite(suite)
            // The named create mints the GroupId the caller chose
            // (RFC 9420 §11: the creator picks the opaque GroupId; the
            // MLS-ARCH duty on the chooser is uniqueness per creator —
            // the overwrite refusal above holds it here).
            .with_group_id(match &named {
                Some(bytes) => GroupId::from_slice(bytes),
                None => GroupId::random(self.crypto.rand()),
            })
            // The Welcome's GroupInfo carries the ratchet tree (the
            // extension), so the joiner needs nothing out of band - the
            // book's own async handshaking rule.
            .use_ratchet_tree_extension(true)
            // The group creator's capabilities MUST advertise the wire
            // suites and the accepted credential types (wmp-mls spec
            // 2.3; RFC 9420 valn0104: every member's leaf must support
            // the group's ciphersuite and every other member's
            // credential type). openmls 0.10 holds an explicitly-set
            // capability list to exactly what it names (the Reject
            // policy) — an unset ciphersuite list is EMPTY, and the
            // create refused its own group (found by the round-trip
            // suite after the 0.10 upgrade). Both wire suites go in:
            // 0x0001 (the MUST) and 0x0002 (the SHOULD), both the
            // provider answers. Found live at the Cleverbase interop
            // in the 0.8 line: a creator's leaf that advertised
            // basic-only refused a peer whose KeyPackage carried an
            // X.509 credential ("Credentials are not acceptable") - the
            // provider's own group create refused the very members the
            // spec's accepted_credential_types ([x509, basic]) promise
            // to accept.
            .with_capabilities(Capabilities::new(
                None,
                Some(&[
                    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
                    Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
                ]),
                None,
                None,
                Some(&[CredentialType::Basic, CredentialType::X509]),
            ))
            .build(&self.crypto, &self.signer, self.credential()?)
            .map_err(|e| mls_error(&e.to_string()))?;
        // The participants the create names join by the add flow once
        // their KeyPackages arrive; the create still answers a Welcome per
        // name here for the engine's registry shape (empty ones until then
        // would be wrong - so the create with participants refuses the
        // not-yet-wired form rather than minting placeholder Welcomes).
        if !participants.is_empty() {
            return Err(not_implemented(
                "participant packages in create (use add_member)",
            ));
        }
        let group_id = base64url(group.group_id().as_slice());
        let mut groups = self.locked_groups()?;
        // The fresh-mint collision arm: a random GroupId colliding with
        // a held group would overwrite it — refuse rather than replace
        // (the named arm checked before the mint; this one checks the
        // mint's own id).
        if groups.contains_key(&group_id) {
            return Err(group_exists(&group_id));
        }
        groups.insert(
            group_id.clone(),
            GroupState {
                group,
                policy: GroupPolicy::unrestricted(),
            },
        );
        Ok((group_id, std::collections::BTreeMap::new()))
    }

    /// The group's current epoch, read-only (spec §3.2: the Welcome was
    /// processed before the join announces, so the epoch answered is the
    /// group's live one). An unknown group answers `-31022` (#291: the
    /// join used to answer the greatest id in a map).
    fn group_epoch(&self, group_id: &str) -> Result<i64, HandlerError> {
        let groups = self.locked_groups()?;
        let Some(state) = groups.get(group_id) else {
            return Err(no_group(group_id));
        };
        Ok(Self::epoch(&state.group))
    }

    /// Joins by processing a Welcome (spec §3.2): the member's own key
    /// store holds the package the Welcome encrypted to — the group
    /// answers under a fresh minted id.
    ///
    /// The unconditional form (issue #127 kept it for the legacy
    /// callers): stage and commit in one breath. The join surface that
    /// knows its group id uses [`Self::process_welcome_for_group`]; a
    /// caller that must hold the join between its own checks uses
    /// [`Self::stage_welcome`] + [`Self::commit_staged`].
    fn process_welcome(&self, welcome: &str) -> Result<(String, i64), HandlerError> {
        let (staged, _group_id) = self.stage_welcome(welcome)?;
        self.commit_staged(staged)
    }

    /// Joins by processing a Welcome whose group is already declared
    /// (issue #127): the Welcome's MLS GroupId — readable only after
    /// the staging, because the GroupInfo it rides is encrypted — must
    /// be the expected one, or the join refuses **before any commit**:
    /// the group never enters the provider's map, so a Welcome for
    /// group B delivered under a declaration for group A leaves B
    /// unstated (the refusal names both ids). On a match the commit is
    /// the staged join's own.
    fn process_welcome_for_group(
        &self,
        welcome: &str,
        expected_group_id: &str,
    ) -> Result<(String, i64), HandlerError> {
        let (staged, group_id) = self.stage_welcome(welcome)?;
        if group_id != expected_group_id {
            return Err(RpcError::new(
                wmp_core::error::ERR_MLS_ERROR,
                Some(serde_json::json!({
                    "reason": "the Welcome names another group",
                    "expected": expected_group_id,
                    "actual": group_id,
                })),
            )
            .into());
        }
        self.commit_staged(staged)
    }

    /// Adds a member (spec §3.3): the commit for the group, the Welcome
    /// for the member. The commit is merged immediately (the member set
    /// has grown the moment the commit is answered).
    fn add_member(
        &self,
        group_id: &str,
        key_package: &str,
    ) -> Result<(String, String), HandlerError> {
        self.add_member_inner(group_id, key_package, None)
    }

    /// Removes a member (spec §3.4): the commit.
    fn remove_member(&self, group_id: &str, participant: &str) -> Result<String, HandlerError> {
        let mut groups = self.locked_groups()?;
        let Some(state) = groups.get_mut(group_id) else {
            return Err(no_group(group_id));
        };
        let wanted = BasicCredential::new(participant.as_bytes().to_vec());
        let index = state
            .group
            .members()
            .find(|m| m.credential.serialized_content() == wanted.identity())
            .map(|m| m.index)
            .ok_or_else(|| mls_error("the participant is not a member"))?;
        let (commit, _welcome, _info) = state
            .group
            .remove_members(&self.crypto, &self.signer, &[index])
            .map_err(|e| mls_error(&e.to_string()))?;
        state
            .group
            .merge_pending_commit(&self.crypto)
            .map_err(|e| mls_error(&e.to_string()))?;
        let bytes = commit.to_bytes().map_err(|e| mls_error(&e.to_string()))?;
        Ok(base64url(&bytes))
    }

    /// Processes a commit: the epoch it advanced to. The commit is
    /// **merged** — `process_message` only stages it (OpenMLS: the
    /// `StagedCommit` waits for [`MlsGroup::merge_staged_commit`], so the
    /// epoch does not advance until the merge — found by the FFI
    /// round-trip test: a member processed a removal commit and its
    /// epoch stayed put).
    fn process_commit(&self, group_id: &str, commit: &str) -> Result<i64, HandlerError> {
        self.process_commit_inner(group_id, commit, None)
    }

    /// A self-update commit (spec §3.5): the new leaf's commit, merged.
    fn self_update(&self, group_id: &str) -> Result<String, HandlerError> {
        let mut groups = self.locked_groups()?;
        let Some(state) = groups.get_mut(group_id) else {
            return Err(no_group(group_id));
        };
        let bundle = state
            .group
            .self_update(&self.crypto, &self.signer, LeafNodeParameters::default())
            .map_err(|e| mls_error(&e.to_string()))?;
        state
            .group
            .merge_pending_commit(&self.crypto)
            .map_err(|e| mls_error(&e.to_string()))?;
        let bytes = bundle
            .commit()
            .to_bytes()
            .map_err(|e| mls_error(&e.to_string()))?;
        Ok(base64url(&bytes))
    }

    /// Encrypts plaintext for the group (spec §4): the ciphertext, the
    /// epoch it was encrypted under.
    fn encrypt(&self, group_id: &str, plaintext: &[u8]) -> Result<(String, i64), HandlerError> {
        let mut groups = self.locked_groups()?;
        let Some(state) = groups.get_mut(group_id) else {
            return Err(no_group(group_id));
        };
        let message = state
            .group
            .create_message(&self.crypto, &self.signer, plaintext)
            .map_err(|e| mls_error(&e.to_string()))?;
        let epoch = Self::epoch(&state.group);
        let bytes = message.to_bytes().map_err(|e| mls_error(&e.to_string()))?;
        Ok((base64url(&bytes), epoch))
    }

    /// Decrypts the group's ciphertext (spec §4): the plaintext, the
    /// Exports the group's GroupInfo (spec 3.1's create param): the
    /// serialized MlsMessageOut, base64url, with the ratchet tree —
    /// the joiner's out-of-band bootstrap when the Welcome's own
    /// GroupInfo cannot serve.
    fn export_group_info(&self, group_id: &str) -> Result<String, HandlerError> {
        use openmls_traits::OpenMlsProvider as _;
        let groups = self.locked_groups()?;
        let Some(state) = groups.get(group_id) else {
            return Err(no_group(group_id));
        };
        let info = state
            .group
            .export_group_info(self.crypto.crypto(), &self.signer, true)
            .map_err(|e| mls_error(&e.to_string()))?;
        let bytes = info
            .tls_serialize_detached()
            .map_err(|e| mls_error(&e.to_string()))?;
        Ok(base64url(&bytes))
    }

    /// Decrypts base64url ciphertext from the group, returning the plaintext and the
    /// epoch. A message this member sent itself refuses (MLS ratchets —
    /// own ciphertexts do not decrypt; the recipient's provider answers).
    fn decrypt(&self, group_id: &str, ciphertext: &str) -> Result<(Vec<u8>, i64), HandlerError> {
        let mut groups = self.locked_groups()?;
        let Some(state) = groups.get_mut(group_id) else {
            return Err(no_group(group_id));
        };
        let bytes = decode_base64url(ciphertext)?;
        let message =
            MlsMessageIn::tls_deserialize_exact(&bytes).map_err(|e| mls_error(&e.to_string()))?;
        let protocol_message = message
            .try_into_protocol_message()
            .map_err(|e| mls_error(&e.to_string()))?;
        let processed: ProcessedMessage = state
            .group
            .process_message(&self.crypto, protocol_message)
            .map_err(|e| mls_error(&e.to_string()))?;
        let epoch = Self::epoch(&state.group);
        let plaintext = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => message.into_bytes(),
            _ => return Err(mls_error("the message is not an application message")),
        };
        Ok((plaintext, epoch))
    }
}

// ─── Group credential policy (wmp-mls §2.2) ────────────────────────────────

fn supported_identity_schemes() -> &'static [&'static str] {
    // wmp-mls §2.2 plus the ebCore profile's X.509-only scheme.
    &["did", "x509", "uri", "mdoc", "opaque", "ebcore"]
}

fn policy_error(reason: &str) -> HandlerError {
    RpcError::new(
        wmp_core::error::ERR_INVALID_PARAMS,
        Some(serde_json::json!({ "reason": reason })),
    )
    .into()
}

fn participant_scheme(participant: &str) -> &str {
    if participant.starts_with("did:") {
        "did"
    } else if participant.starts_with("x509:") {
        "x509"
    } else if participant.starts_with("https://") {
        "uri"
    } else if participant.starts_with("mdoc:") {
        "mdoc"
    } else if participant.starts_with("ebcore:") {
        "ebcore"
    } else {
        // Bare identifiers and opaque:* are session-scoped opaque strings.
        "opaque"
    }
}

fn scheme_accepts_credential(scheme: &str, credential_type: CredentialType) -> bool {
    match scheme {
        "did" => matches!(
            credential_type,
            CredentialType::Basic | CredentialType::X509
        ),
        "x509" | "mdoc" | "ebcore" => credential_type == CredentialType::X509,
        "uri" | "opaque" => credential_type == CredentialType::Basic,
        _ => false,
    }
}

fn policy_allows_participant(
    policy: &GroupPolicy,
    participant: &str,
    credential_type: CredentialType,
) -> bool {
    let scheme = participant_scheme(participant);
    policy.accepts_scheme(scheme) && scheme_accepts_credential(scheme, credential_type)
}

/// Enforces both halves of wmp-mls §2.2: the group's accepted type/scheme
/// policy and the credential-to-participant binding. A Basic credential binds
/// by exact identity bytes. X.509 binds by SAN DNS/URI, including a DID carried
/// in SAN URI; an unrecognized form fails closed rather than being accepted as
/// an arbitrary certificate.
fn validate_participant_credential(
    policy: &GroupPolicy,
    credential: &Credential,
    participant: Option<&str>,
) -> Result<(), HandlerError> {
    let credential_type = credential.credential_type();
    if !policy.accepts_type(credential_type) {
        return Err(mls_error(
            "the credential type is not accepted by the group",
        ));
    }
    let Some(participant) = participant else {
        if !policy.restricted {
            return Ok(());
        }
        return match credential_type {
            CredentialType::Basic => {
                let identity = std::str::from_utf8(credential.serialized_content())
                    .map_err(|_| mls_error("a Basic credential identity is not UTF-8"))?;
                if policy_allows_participant(policy, identity, credential_type) {
                    Ok(())
                } else {
                    Err(mls_error("the participant identity scheme is not accepted"))
                }
            }
            CredentialType::X509 => {
                let identifiers = certificate_identifiers(credential.serialized_content())?;
                if identifiers
                    .iter()
                    .any(|id| policy_allows_participant(policy, id, credential_type))
                {
                    Ok(())
                } else {
                    Err(mls_error("the certificate identity scheme is not accepted"))
                }
            }
            _ => Err(mls_error("unsupported MLS credential type")),
        };
    };
    if !policy_allows_participant(policy, participant, credential_type) {
        return Err(mls_error(
            "the participant identity scheme or credential type is not accepted",
        ));
    }
    let bound = match credential_type {
        CredentialType::Basic => credential.serialized_content() == participant.as_bytes(),
        CredentialType::X509 => certificate_matches(credential.serialized_content(), participant)?,
        _ => false,
    };
    if !bound {
        return Err(mls_error(
            "the added credential does not bind the authorized participant",
        ));
    }
    Ok(())
}

/// The WMP identifiers a leaf certificate's SAN can authenticate (wmp-mls
/// §2.2). Only the leaf is identity-bearing; later chain certificates are not
/// alternate participant identities.
fn certificate_identifiers(credential_content: &[u8]) -> Result<Vec<String>, HandlerError> {
    let leaf = leaf_certificate(credential_content)?;
    let mut identifiers = Vec::new();
    for uri in &leaf.uris {
        identifiers.push(uri.clone());
        identifiers.push(format!("x509:san:uri:{uri}"));
    }
    for dns in &leaf.dns_names {
        identifiers.push(format!("x509:san:dns:{dns}"));
    }
    Ok(identifiers)
}

fn certificate_matches(credential_content: &[u8], participant: &str) -> Result<bool, HandlerError> {
    let leaf = leaf_certificate(credential_content)?;
    if let Some(expected) = participant.strip_prefix("x509:san:dns:") {
        return Ok(leaf
            .dns_names
            .iter()
            .any(|dns| dns.eq_ignore_ascii_case(expected)));
    }
    if let Some(expected) = participant.strip_prefix("x509:san:uri:") {
        return Ok(leaf.uris.iter().any(|uri| uri == expected));
    }
    // DID and ebCore identifiers ride SAN URI (wmp-mls §2.2 and the ebCore
    // profile). Other opaque/DN forms have no unambiguous mapping here and
    // therefore refuse rather than guessing.
    Ok(leaf.uris.iter().any(|uri| uri == participant))
}

struct LeafIdentifiers {
    dns_names: Vec<String>,
    uris: Vec<String>,
}

fn leaf_certificate(credential_content: &[u8]) -> Result<LeafIdentifiers, HandlerError> {
    use x509_cert::der::Decode as _;

    let (certificate_len, prefix_len) = decode_mls_varint(credential_content)?;
    let end = prefix_len
        .checked_add(certificate_len)
        .ok_or_else(|| mls_error("the X.509 credential length overflows"))?;
    let der = credential_content
        .get(prefix_len..end)
        .ok_or_else(|| mls_error("the X.509 credential truncates its leaf certificate"))?;
    let certificate = x509_cert::Certificate::from_der(der)
        .map_err(|_| mls_error("the X.509 credential's leaf certificate is malformed"))?;
    let san: Option<x509_cert::ext::pkix::SubjectAltName> = certificate
        .tbs_certificate
        .get::<x509_cert::ext::pkix::SubjectAltName>()
        .ok()
        .flatten()
        .map(|(_, san)| san);
    let mut leaf = LeafIdentifiers {
        dns_names: Vec::new(),
        uris: Vec::new(),
    };
    if let Some(san) = san {
        for name in &san.0 {
            match name {
                x509_cert::ext::pkix::name::GeneralName::DnsName(dns) => {
                    leaf.dns_names.push(dns.to_string());
                }
                x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(uri) => {
                    leaf.uris.push(uri.to_string());
                }
                _ => {}
            }
        }
    }
    Ok(leaf)
}

/// Reads one minimally encoded RFC 9420 §2.1.2 variable-length integer.
fn decode_mls_varint(bytes: &[u8]) -> Result<(usize, usize), HandlerError> {
    let first = *bytes
        .first()
        .ok_or_else(|| mls_error("the X.509 credential is empty"))?;
    let length_bytes = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => return Err(mls_error("invalid MLS variable-length integer")),
    };
    let encoded = bytes
        .get(..length_bytes)
        .ok_or_else(|| mls_error("truncated MLS variable-length integer"))?;
    let mut value = usize::from(first & 0x3f);
    for byte in encoded.iter().skip(1) {
        value = (value << 8) | usize::from(*byte);
    }
    let minimal = match length_bytes {
        1 => value < 64,
        2 => (64..=16_383).contains(&value),
        4 => value >= 16_384,
        _ => false,
    };
    if !minimal {
        return Err(mls_error("non-minimal MLS variable-length integer"));
    }
    Ok((value, length_bytes))
}

// ─── The signer (the certificate's key import) ─────────────────────────────

/// A fresh Ed25519 signer — the member's own signature keypair when no
/// certificate key arrives (the 0x0001 suite's algorithm, RFC 9420
/// §5.1). Fallible: never a panic in library code.
fn fresh_ed25519_signer() -> Result<SignatureKeyPair, HandlerError> {
    SignatureKeyPair::new(
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.signature_algorithm(),
    )
    .map_err(|e| mls_error(&e.to_string()))
}

/// The certificate's private key as the member's signer. The PKCS#8
/// algorithm OID names the scheme — RFC 9420 §5.3.1: the credential's
/// signature key is the certificate's, so the signer type derives from
/// the key, and the public key derives from the private (the
/// certificate's own key pair, never a fresh one beside it).
///
/// Ed25519 (RFC 8410 §7) and P-256 (RFC 5915) — the two algorithms the
/// wire suites' leaf certificates carry. Each decoder checks its own
/// OID, so the two parses cannot borrow each other's keys; anything
/// else refuses (never a silent fallback that signs with a key the
/// certificate never certified).
fn signer_from_pkcs8_der(der: &[u8]) -> Result<SignatureKeyPair, HandlerError> {
    if let Ok(ed) = ed25519_dalek::SigningKey::from_pkcs8_der(der) {
        return Ok(SignatureKeyPair::from_raw(
            SignatureScheme::ED25519,
            ed.as_bytes().to_vec(),
            ed.verifying_key().to_bytes().to_vec(),
        ));
    }
    if let Ok(ec) = p256::SecretKey::from_pkcs8_der(der) {
        // The public key in the encoding the MLS credential carries:
        // the uncompressed SEC1 point (RFC 9420 §5.3.1's signature
        // key; the same form SignatureKeyPair::new mints for 0x0002).
        let public = ec.public_key().to_sec1_point(false).as_bytes().to_vec();
        return Ok(SignatureKeyPair::from_raw(
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            ec.to_bytes().to_vec(),
            public,
        ));
    }
    Err(mls_error(
        "the private key is neither Ed25519 (RFC 8410) nor P-256 (RFC 5915) PKCS#8",
    ))
}

// ─── The codec + the errors ────────────────────────────────────────────────

/// The group map under its lock, or `-32603` when a panic left it
/// poisoned (#296: the old reads took `into_inner` and ran on the
/// half-written state a panic left — the deliberate recovery is the
/// refusal, never the stale state).
fn poisoned() -> HandlerError {
    RpcError::new(
        wmp_core::error::ERR_INTERNAL_ERROR,
        Some(serde_json::json!({
            "reason": "the MLS state is poisoned by an earlier failure",
        })),
    )
    .into()
}

impl OpenMlsProvider {
    /// The group's members, by the identity their MLS credentials carry
    /// (spec 3.8.0's sender-membership question): a basic credential's
    /// identity is the member's own string (the `identity` the provider
    /// was built with), an X.509 credential's is its DER certificate.
    /// The [`crate::engine::EngineMlsHandler`] answers the
    /// [`wmp_core::mls::GroupDirectory`] with it: whether a sender is a
    /// member of the group is the ratchet tree's truth, never a guess.
    fn group_members(&self, group_id: &str) -> Result<Vec<String>, HandlerError> {
        let groups = self.locked_groups()?;
        let Some(state) = groups.get(group_id) else {
            return Err(no_group(group_id));
        };
        Ok(state
            .group
            .members()
            .map(|member| {
                String::from_utf8_lossy(member.credential.serialized_content()).to_string()
            })
            .collect())
    }

    /// The groups map under its lock; a poisoned lock answers `-32603`
    /// (#296), never the state a panic left.
    fn locked_groups(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, FxHashMap<String, GroupState>>, HandlerError> {
        let Ok(groups) = self.groups.lock() else {
            return Err(poisoned());
        };
        Ok(groups)
    }
}

/// base64url, unpadded (the wmp-mls spec's wire form).
fn base64url(bytes: &[u8]) -> String {
    wmp_core::token::base64url_unpadded(bytes)
}

/// base64url decode; `-31004` on a malformed member.
fn decode_base64url(encoded: &str) -> Result<Vec<u8>, HandlerError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD_INDIFFERENT, Engine as _};
    URL_SAFE_NO_PAD_INDIFFERENT
        .decode(encoded)
        .map_err(|_| mls_error("invalid base64url member"))
}

/// An MLS failure answers the spec's MLS error code (-31004).
fn mls_error(reason: &str) -> HandlerError {
    RpcError::new(
        wmp_core::error::ERR_MLS_ERROR,
        Some(serde_json::json!({ "reason": reason })),
    )
    .into()
}

/// The MLS varint length prefix (RFC 9420 §2.1.2, Table 1): one byte
/// for 0-63 (`00xxxxxx`), two for 64-16383 (`01xxxxxx` + 8), four for
/// 16384-2^30-1 (`10xxxxxx` + 24) — always the smallest form the value
/// fits, as the RFC's minimum-size rule demands. The `11` prefix is
/// invalid and no form reaches past 2^30-1, so an oversize vector
/// refuses rather than truncating (#291: the write used to cap every
/// length at the two-byte form's 16383 maximum).
fn mls_varint(len: usize, out: &mut Vec<u8>) -> Result<(), HandlerError> {
    const VARINT_MAX: usize = (1 << 30) - 1;
    if len < 64 {
        out.push(len as u8);
    } else if len < 16384 {
        out.push(0x40 | ((len >> 8) as u8 & 0x3F));
        out.push((len & 0xFF) as u8);
    } else if len <= VARINT_MAX {
        out.push(0x80 | ((len >> 24) as u8 & 0x3F));
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        return Err(mls_error(
            "the vector length exceeds the MLS varint range (RFC 9420 §2.1.2)",
        ));
    }
    Ok(())
}

/// A group the provider does not hold answers `-31022` (wmp-core §3.8:
/// "the MLS group named by `group_id` is unknown to the relay, or the
/// sender is not a member of it" — from the member's side, this member
/// holds no state for it). The spec minted the code for exactly this
/// case (spec PR #57: "today the only fit is the generic `-31004` MLS
/// error"); MLS protocol failures — a malformed artefact, a Welcome
/// naming another group — keep `-31004`.
fn no_group(group_id: &str) -> HandlerError {
    RpcError::new(
        wmp_core::error::ERR_GROUP_NOT_FOUND,
        Some(serde_json::json!({
            "reason": "unknown group", "group_id": group_id,
        })),
    )
    .into()
}

/// A create on a group name the provider already holds answers the MLS
/// error (#291: the create used to overwrite the entry with a fresh
/// epoch-0 group, silently resetting the group's state).
fn group_exists(group_id: &str) -> HandlerError {
    RpcError::new(
        wmp_core::error::ERR_MLS_ERROR,
        Some(serde_json::json!({
            "reason": "group already exists", "group_id": group_id,
        })),
    )
    .into()
}

/// Not yet wired (the arms above that answer it).
fn not_implemented(what: &str) -> HandlerError {
    RpcError::new(
        wmp_core::error::ERR_INTERNAL_ERROR,
        Some(serde_json::json!({ "reason": "not implemented", "what": what })),
    )
    .into()
}
