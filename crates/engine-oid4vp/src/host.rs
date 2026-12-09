//! The host the core path runs the core over (design §10.4, gap G3): the core's modules and
//! PaSO's, each answering from data the engine holds. The engine asks every port before the
//! step that reads its answer, so no module waits on a port.

use std::sync::Arc;

use siros_mdoc::DeviceMac;
use siros_openid4vp::host::{
    Authentication, AuthenticationNeed, Empty, Haip, Has, MayHave, Platform, RequestDecryption,
    Seconds, Timestamp, Usable,
};
use siros_openid4vp::wallet::Credential;
use siros_paso::risk::SignalType;
use siros_paso::{
    CoseEncrypt, IssuerTrust, Measurement, Paso, RandomId, RandomIds, Reading, RootCertificate,
    WalletVersion,
};
use siros_trust::{Certificate, IssuerChain, TrustStore};
use siros_x509::X5c;

use crate::decryption::{EngineRequestDecryption, Random};
use crate::haip::EngineHaip;

/// The wallet app as the engine knows it for one flow: the clock read when the step began, the
/// credentials the wallet found usable, and the End-User's authentication once the host gave it.
#[derive(Debug)]
pub(crate) struct EnginePlatform {
    now: Timestamp,
    usable: Vec<String>,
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
            .any(|id| id.as_str() == credential.id.as_str())
            .then(|| Usable::checked(credential))
    }

    /// The authentication the host gave before phase 2 asked, for the need `Prepared::need`
    /// stated; `None` before it gave one.
    fn authenticate(&self, _need: AuthenticationNeed) -> Option<Authentication> {
        self.authentication.clone()
    }
}

/// What the wallet gave of PaSO: `wallet_instance_version` and the risk signals' last
/// measurements, each with its type.
#[derive(Debug, Clone)]
pub(crate) struct PasoData {
    pub(crate) version: String,
    pub(crate) signals: Vec<(String, Measurement)>,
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
    /// gave no measurement of (Risk Signals §2.3).
    fn measure(&self, signal: &SignalType<'_>, max_age: Option<Seconds>) -> Option<Measurement> {
        let (_, measured) = self
            .state
            .as_ref()?
            .signals
            .iter()
            .find(|(kind, _)| kind.as_str() == signal.as_str())?;
        let fresh = max_age
            .is_none_or(|Seconds(age)| self.now.0.saturating_sub(measured.collected_at.0) <= age);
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

/// The wallet's trust store of credential issuers (siros-trust's `TrustStore::anchor`).
#[derive(Debug)]
pub(crate) struct EngineIssuerTrust(Option<TrustStore>);

impl IssuerTrust for EngineIssuerTrust {
    /// RFC 5280 §6.1's path from the chain, leaf first, to an entry of the store at `at`.
    fn anchor(&self, chain: &X5c, at: Timestamp) -> Option<RootCertificate> {
        let store = self.0.as_ref()?;
        let mut certificates = chain
            .certificates()
            .map(|item| Certificate::parse(item.der()));
        let leaf = certificates.next()?.ok()?;
        let issuers = certificates.collect::<Result<Vec<_>, _>>().ok()?;
        let anchor = store.anchor(&IssuerChain::new(leaf, issuers), at).ok()?;
        RootCertificate::parse(anchor.der()).ok()
    }
}

/// The core path's host: the core's modules, PaSO's, and no `CoseEncrypt` and no `DeviceMac`
/// (an mdoc entry whose signals need sealing, and a Verifier that accepts a device MAC alone,
/// fall back as the core rules).
#[derive(Debug)]
pub(crate) struct EngineHost {
    platform: EnginePlatform,
    decryption: Arc<EngineRequestDecryption>,
    random_ids: EngineRandomIds,
    paso: EnginePaso,
    issuers: EngineIssuerTrust,
}

/// What a flow's hosts share: the module's randomness, the keys it drew, the wallet's PaSO state
/// and trust store.
#[derive(Debug)]
pub(crate) struct Shared {
    pub(crate) random: Arc<Random>,
    pub(crate) decryption: Arc<EngineRequestDecryption>,
    pub(crate) paso: Option<PasoData>,
    pub(crate) issuers: Option<TrustStore>,
    pub(crate) usable: Vec<String>,
}

impl EngineHost {
    /// The host of a step that began at `now`, the End-User's authentication once given.
    pub(crate) fn of(
        shared: &Shared,
        now: Timestamp,
        authentication: Option<Authentication>,
    ) -> Self {
        Self {
            platform: EnginePlatform {
                now,
                usable: shared.usable.clone(),
                authentication,
            },
            decryption: Arc::clone(&shared.decryption),
            random_ids: EngineRandomIds(Arc::clone(&shared.random)),
            paso: EnginePaso {
                now,
                state: shared.paso.clone(),
            },
            issuers: EngineIssuerTrust(shared.issuers.clone()),
        }
    }
}

impl Has<dyn Platform> for EngineHost {
    fn module(&self) -> &(dyn Platform + 'static) {
        &self.platform
    }
}

impl Has<dyn Haip> for EngineHost {
    fn module(&self) -> &(dyn Haip + 'static) {
        &EngineHaip
    }
}

impl Has<dyn RequestDecryption> for EngineHost {
    fn module(&self) -> &(dyn RequestDecryption + 'static) {
        self.decryption.as_ref()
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
