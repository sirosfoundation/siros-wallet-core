//! The host the core path runs the core over (design §10.4, gap G3): the core's modules, PaSO's
//! and the `zkp_req` plug-in's, each answering from data the engine holds. The engine asks every
//! port before the step that reads its answer, so no module waits on a port.

use std::sync::Arc;

use siros_mdoc::DeviceMac;
use siros_openid4vp::host::{
    Authentication, AuthenticationNeed, Empty, Haip, Has, MayHave, Platform, RequestDecryption,
    Seconds, Timestamp, Usable,
};
use siros_openid4vp::ids::CredentialId;
use siros_openid4vp::json::Node;
use siros_openid4vp::plugins::Fault;
use siros_openid4vp::resolve::ResponseMember;
use siros_openid4vp::routing::{ResponseParameters, ResponseParametersHost, ResponseTypeName};
use siros_openid4vp::session::Session;
use siros_openid4vp::wallet::Credential;
use siros_openid4vp::wallet_metadata::ParameterName;
use siros_paso::risk::SignalType;
use siros_paso::{
    CoseEncrypt, IssuerTrust, Measurement, Paso, RandomId, RandomIds, Reading, WalletVersion,
};
use siros_zkp_catalogues::attestation::SecretSeed;
use siros_zkp_catalogues::plugin::NymSecrets;
use siros_zkp_req::cwt::CwtEncrypt;

use crate::cwt::EngineCwtEncrypt;
use crate::decryption::{EngineRequestDecryption, Random};
use crate::haip::EngineHaip;
use crate::wallet::{EngineIssuerTrust, PasoData, RegistrationKey, WalletData};

/// The wallet app as the engine knows it for one flow: the clock read when the step began, the
/// credentials the wallet found usable, and the End-User's authentication once the host gave it.
#[derive(Debug)]
pub(crate) struct EnginePlatform {
    now: Timestamp,
    usable: Vec<RegistrationKey>,
    authentication: Option<Authentication>,
}

impl Platform for EnginePlatform {
    fn now(&self) -> Timestamp {
        self.now
    }

    /// The wallet's verdict, which the host gave with the credential (`usable`).
    fn usable<'c>(&self, credential: &'c Credential<'c>) -> Option<Usable<'c>> {
        self.usable
            .iter()
            .any(|key| key.matches(credential.id.as_str(), credential.format.as_str()))
            .then(|| Usable::checked(credential))
    }

    /// The authentication the host gave before phase 2 asked, for the need `Prepared::need`
    /// stated; `None` before it gave one.
    fn authenticate(&self, _need: AuthenticationNeed) -> Option<Authentication> {
        self.authentication.clone()
    }
}

/// PaSO's module (PaSO Core §6.1, Risk Signals): the version and the measurements the wallet
/// gave. The core path registers PaSO only for a wallet that gave its state.
#[derive(Debug)]
pub(crate) struct EnginePaso {
    now: Timestamp,
    state: Option<PasoData>,
}

impl Paso for EnginePaso {
    /// The wallet's `wallet_instance_version`; the empty text for a wallet without PaSO state,
    /// whose registry holds no PaSO profile that reads it.
    fn version(&self) -> WalletVersion<'_> {
        WalletVersion::new(
            self.state
                .as_ref()
                .map_or("", |state| state.version.as_str()),
        )
    }

    /// The last measurement the wallet gave when no older than `max_age`; an unavailable one
    /// at `now` when older, as the engine cannot measure again; `None` for a signal the wallet
    /// gave no measurement of (Risk Signals §2.3). A measurement collected after `now` is passed
    /// on as it is, and the response refuses it.
    fn measure(&self, signal: &SignalType<'_>, max_age: Option<Seconds>) -> Option<Measurement> {
        let (_, measured) = self
            .state
            .as_ref()?
            .signals
            .iter()
            .find(|(kind, _)| kind.as_str() == signal.as_str())?;
        let fresh = max_age.is_none_or(|Seconds(bound)| {
            self.now
                .0
                .checked_sub(measured.collected_at.0)
                .is_none_or(|age| age <= bound)
        });
        Some(if fresh {
            measured.clone()
        } else {
            Measurement {
                collected_at: self.now,
                reading: Reading::Unavailable,
            }
        })
    }
}

/// Fresh identifiers from the module's randomness (RFC 9562 §5.4).
#[derive(Debug)]
pub(crate) struct EngineRandomIds(Arc<Random>);

impl RandomIds for EngineRandomIds {
    fn random_id(&self) -> RandomId {
        let mut bytes = [0u8; 16];
        self.0.fill(&mut bytes);
        RandomId::from_bytes(bytes)
    }
}

/// The seeds the host gave for the `zkp_req` credentials the End-User chose, each through
/// `Host::request_seed` before phase 2 (nym_auth 0.7, "Issuance of the seeds").
#[derive(Debug, Default)]
pub(crate) struct EngineSecrets(Vec<(CredentialId<'static>, SecretSeed)>);

impl EngineSecrets {
    /// The seeds of the credentials `seeds` names.
    pub(crate) fn of(seeds: Vec<(CredentialId<'static>, SecretSeed)>) -> Self {
        Self(seeds)
    }
}

impl NymSecrets for EngineSecrets {
    /// The seed the host gave. A credential without one is a fault: the engine asks a seed for
    /// each chosen credential of the `zkp_req` format before phase 2 reads it.
    fn secret_seed(&self, credential: &CredentialId<'_>) -> Result<SecretSeed, Fault> {
        self.0
            .iter()
            .find(|(id, _)| id == credential)
            .map(|(_, seed)| seed.clone())
            .ok_or_else(|| {
                crate::fault::fault(siros_openid4vp::detail!(
                    "phase 2 reads the seed of {credential}, which the engine did not ask",
                    credential = credential.to_string()
                ))
            })
    }
}

/// The core path's host: the core's modules, PaSO's, the `zkp_req` plug-in's seeds,
/// `direct_post.cwt`'s sealing, and no PaSO `CoseEncrypt` and no `DeviceMac` (an mdoc entry whose
/// signals need sealing, and a Verifier that accepts a device MAC alone, fall back as the core
/// rules).
#[derive(Debug)]
pub(crate) struct EngineHost {
    platform: EnginePlatform,
    wmp_response: bool,
    decryption: Arc<EngineRequestDecryption>,
    cwt: EngineCwtEncrypt,
    random_ids: EngineRandomIds,
    paso: EnginePaso,
    issuers: EngineIssuerTrust,
    secrets: EngineSecrets,
}

/// Only the flow's randomness and request keys outlive a wallet snapshot.
#[derive(Debug)]
pub(crate) struct Shared {
    pub(crate) random: Arc<Random>,
    pub(crate) decryption: Arc<EngineRequestDecryption>,
}

impl EngineHost {
    /// The host of a step that began at `now`.
    pub(crate) fn of(shared: &Shared, wallet: Option<&WalletData>, now: Timestamp) -> Self {
        Self {
            wmp_response: false,
            platform: EnginePlatform {
                now,
                usable: Vec::new(),
                authentication: None,
            },
            decryption: Arc::clone(&shared.decryption),
            cwt: EngineCwtEncrypt::new(Arc::clone(&shared.random)),
            random_ids: EngineRandomIds(Arc::clone(&shared.random)),
            paso: EnginePaso {
                now,
                state: wallet.and_then(|w| w.paso.clone()),
            },
            issuers: EngineIssuerTrust::of(wallet.and_then(|w| w.issuers.clone())),
            secrets: EngineSecrets::default(),
        }
    }

    /// Only a WMP wallet seals JARM responses (OpenID4x §7.7).
    pub(crate) fn with_wmp_response(mut self, enabled: bool) -> Self {
        self.wmp_response = enabled;
        self
    }

    /// Permit only the selected registrations checked against the fresh wallet.
    pub(crate) fn authenticated(
        mut self,
        authentication: Authentication,
        selected: &[&Credential<'_>],
        secrets: EngineSecrets,
    ) -> Self {
        self.platform.authentication = Some(authentication);
        self.platform.usable = selected
            .iter()
            .map(|held| RegistrationKey::of(held))
            .collect();
        self.secrets = secrets;
        self
    }
}

impl Has<dyn Platform> for EngineHost {
    fn module(&self) -> &(dyn Platform + 'static) {
        &self.platform
    }
}

impl Has<dyn Haip> for EngineHost {
    fn module(&self) -> &(dyn Haip + 'static) {
        if self.wmp_response {
            &WmpJarm
        } else {
            &EngineHaip
        }
    }
}

/// Additional claims in the wallet-sealed response (WMP OpenID4x §7.7).
/// Their audience is the same authenticated session as each presentation.
#[derive(Clone, Copy)]
pub(crate) struct WmpJarm;

const CLAIMS: [ParameterName; 4] = [
    siros_syntax::checked!(ParameterName, "iss"),
    siros_syntax::checked!(ParameterName, "aud"),
    siros_syntax::checked!(ParameterName, "iat"),
    siros_syntax::checked!(ParameterName, "exp"),
];

impl ResponseParameters for WmpJarm {
    fn names(&self) -> &'static [ParameterName] {
        &CLAIMS
    }
}

impl ResponseParametersHost<EngineHost> for WmpJarm {
    fn members(
        &self,
        _: ResponseTypeName,
        session: &Session<'_>,
        host: &EngineHost,
    ) -> Result<Vec<ResponseMember>, Fault> {
        if !host.wmp_response || session.encrypted_to().is_none() {
            return Ok(Vec::new());
        }
        let [iss, aud, iat, exp] = CLAIMS;
        let now = i128::from(host.platform.now.0);
        Ok(vec![
            ResponseMember::new(iss, Node::String("https://self-issued.me/v2".into())),
            ResponseMember::new(
                aud,
                Node::String(session.audience().as_str().to_owned().into()),
            ),
            ResponseMember::new(iat, Node::integer(now)),
            ResponseMember::new(exp, Node::integer(now + 300)),
        ])
    }
}

impl Has<dyn RequestDecryption> for EngineHost {
    fn module(&self) -> &(dyn RequestDecryption + 'static) {
        self.decryption.as_ref()
    }
}

impl Has<dyn CwtEncrypt> for EngineHost {
    fn module(&self) -> &(dyn CwtEncrypt + 'static) {
        &self.cwt
    }
}

impl Has<dyn RandomIds> for EngineHost {
    fn module(&self) -> &(dyn RandomIds + 'static) {
        &self.random_ids
    }
}

impl Has<dyn Paso> for EngineHost {
    fn module(&self) -> &(dyn Paso + 'static) {
        &self.paso
    }
}

impl Has<dyn IssuerTrust> for EngineHost {
    fn module(&self) -> &(dyn IssuerTrust + 'static) {
        &self.issuers
    }
}

impl Has<dyn siros_paso::MetadataSignatures> for EngineHost {
    fn module(&self) -> &(dyn siros_paso::MetadataSignatures + 'static) {
        &crate::wallet::EngineMetadataSignatures
    }
}

impl NymSecrets for EngineHost {
    fn issuer_trust_store(&self) -> Option<&siros_trust::TrustStore> {
        self.issuers.store()
    }

    fn secret_seed(&self, credential: &CredentialId<'_>) -> Result<SecretSeed, Fault> {
        self.secrets.secret_seed(credential)
    }
}

impl Has<dyn NymSecrets> for EngineHost {
    fn module(&self) -> &(dyn NymSecrets + 'static) {
        self
    }
}

impl MayHave<dyn CoseEncrypt> for EngineHost {
    type Slot = Empty;

    fn slot(&self) -> &Self::Slot {
        &Empty
    }
}

impl MayHave<dyn DeviceMac> for EngineHost {
    type Slot = Empty;

    fn slot(&self) -> &Self::Slot {
        &Empty
    }
}
