//! The core path's build (design §4.11, §10.4): HAIP 1.0's width over the engine's host, its
//! formats, prefixes, response type and modes, with TS12's profile and the scheme of
//! `owf_payment_initiation`; PaSO's for a wallet that gave its PaSO state; and the `zkp_req`
//! format for a host that proves. A further mode or prefix registers here.

use siros_direct_post::DirectPost;
use siros_openid4vp::hash::Sha2;
use siros_openid4vp::ids::{FormatId, InvalidId};
use siros_openid4vp::modes::{DcApi, DcApiJwt, DirectPostJwt};
use siros_openid4vp::plugins::{Format as _, Registry, RegistryError};
use siros_openid4vp::routing::VpToken;
use siros_openid4vp::uri::{EncryptedRequests, RedirectUri, RequestPost};
use siros_paso::scheme::SchemeProfile;
use siros_paso::PasoProfile;
use siros_ts12::Ts12Profile;
use siros_zkp_catalogues::plugin::ZkpReq;
use siros_zkp_req::cwt::DirectPostCwt;

use crate::host::EngineHost;
use crate::owf::OWF;

/// Why the core path's registry does not build: a registration that cannot exist.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// A plug-in's identifier.
    #[error(transparent)]
    Id(#[from] InvalidId),
    /// The registry refuses a registration.
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

/// The Credential Format Identifier of siros-zkp-catalogues' `zkp_req` plug-in, which routes its
/// asks to the host's prover.
///
/// # Errors
///
/// [`BuildError`]: the plug-in's identifier.
pub(crate) fn zkp_req() -> Result<FormatId<'static>, BuildError> {
    Ok(ZkpReq::new()?.id().into_owned())
}

/// The core path's registry:
/// - `vp_token`; SHA-256 for transaction data (B.3.3.1's default);
/// - the DC API's `dc_api` and `dc_api.jwt`, and `direct_post.jwt` for answers and errors;
/// - siros-direct-post's `direct_post` for answers and errors, which `main`'s engine answers in
///   §8.2's plain form;
/// - siros-zkp-req's `direct_post.cwt` for answers and errors (zkp_req §6.2), which seals itself
///   through the engine's module, as `main`'s zkp_req answered;
/// - the POST of `wallet_metadata` with encrypted Request Objects (§5.10);
/// - SD-JWT VC and mdoc;
/// - `x509_hash`, `x509_san_dns`, `x509_san_uri` and `decentralized_identifier`, and the core's
///   `redirect_uri` for an unsigned request by URI (§5.9.3);
/// - TS12's profile, the scheme of `owf_payment_initiation` (decision O8), and PaSO's when `paso`
///   holds;
/// - siros-zkp-catalogues' `zkp_req` format when `proves` holds: the host answers its seed and
///   proof asks (`Host::proves`). Its `verifier_id` takes the `x509_san_dns` form, as `main`'s
///   presenter takes it.
///
/// # Errors
///
/// [`BuildError`]: a registration the registry refuses.
pub(crate) fn build(paso: bool, proves: bool) -> Result<Registry<EngineHost>, BuildError> {
    let mut builder = Registry::<EngineHost>::builder();
    builder.hash(Sha2::Sha256);
    builder.response_type(VpToken);
    builder.mode(DcApi);
    builder.jwe_mode(DcApiJwt);
    builder.jwe_mode(DirectPostJwt);
    builder.error_mode(DirectPostJwt);
    builder.mode(DirectPost);
    builder.error_mode(DirectPost);
    builder.sealing_mode(DirectPostCwt);
    builder.error_mode(DirectPostCwt);
    builder.request_post(RequestPost);
    builder.request_encryption(EncryptedRequests);
    builder.format(siros_sdjwt::SdJwtVc::new()?);
    builder.format(siros_mdoc::Mdoc::new()?);
    builder.client_prefix(siros_x509::X509Hash);
    builder.client_prefix(siros_x509::X509SanDns);
    builder.client_prefix(siros_x509::X509SanUri);
    builder.client_prefix(siros_did::DecentralizedIdentifier);
    builder.redirect_uri(RedirectUri);
    Ts12Profile::default().register(&mut builder)?;
    SchemeProfile::new(OWF).register(&mut builder)?;
    if paso {
        PasoProfile::default().register(&mut builder)?;
    }
    if proves {
        builder.format(ZkpReq::new()?);
    }
    Ok(builder.build()?)
}
