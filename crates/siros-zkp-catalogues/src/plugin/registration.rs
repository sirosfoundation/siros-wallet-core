//! The registration of a nym_auth credential under the format `zkp_req`: its view, and its
//! IssuerSigned as the plug-in's document. The nym_auth rulebook, "Non-disclosure", decides
//! where else it registers:
//! - a credential of the nym_auth `docType` registers here alone: "A Wallet Unit MUST NOT present
//!   a credential of docType eu.europa.ec.eudi.nym_auth.1 other than in zkp_req";
//! - an item-layout credential of another `docType`, such as a PID, also registers in its own
//!   format: "A Wallet Unit MAY present the other data elements of an item-layout credential of
//!   another docType in that credential's own format". siros-mdoc refuses a query for `bsc` or
//!   `psc`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use siros_explain::Explain;
use siros_mdoc::stored::{MdocError, StoredMdoc};
use siros_openid4vp::json::Node;
use siros_openid4vp::known_object;
use siros_openid4vp::wallet::{DocumentBytes, ViewBytes};

use super::json_text;
use crate::catalogue::MDOC_DOCTYPE;
use crate::layout::Layout;

/// The document key under which the registration holds a nym_auth credential's IssuerSigned.
pub const DOCUMENT: &str = "zkp_req";

/// Why a stored mdoc registers as no nym_auth credential.
#[derive(Debug, thiserror::Error, Explain)]
pub enum RegistrationError {
    /// A credential id has at most one registration under a format (OpenID4VP §6).
    #[error("multiple proof catalogues registered the same mdoc")]
    #[explain(id = "registration.ambiguous")]
    Ambiguous,
    /// The text is no stored mdoc (ISO/IEC 18013-5 §8.3.2.1.2.2).
    #[error("no stored mdoc")]
    #[explain(id = "registration.stored")]
    Stored(#[source] MdocError),
    /// The mdoc holds no nym_auth attestation, in no layout (nym_auth 0.7, "Layouts").
    #[error("the mdoc holds no nym_auth attestation")]
    #[explain(id = "registration.no_layout")]
    NoLayout,
}

/// A nym_auth credential as the registration holds it: the view, and the IssuerSigned phase 1
/// and phase 2 read.
#[derive(Clone, PartialEq, Eq)]
pub struct Registered {
    view: Vec<u8>,
    document: Vec<u8>,
    own_format: bool,
    algorithm: &'static str,
}

/// Claim values and the original signed documents stay out of diagnostics (K1/R-G6).
impl std::fmt::Debug for Registered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registered").finish_non_exhaustive()
    }
}

impl Registered {
    /// The registration of `stored`, the base64url of an IssuerSigned, a Document or a
    /// DeviceResponse with one document. The wallet checks `issuerAuth`'s signature and chain
    /// before it registers (siros-trust).
    ///
    /// # Errors
    ///
    /// [`RegistrationError`]: the text is no stored mdoc, or the mdoc holds no nym_auth
    /// attestation.
    pub fn of(stored: &str) -> Result<Self, RegistrationError> {
        let mdoc = StoredMdoc::parse(stored).map_err(RegistrationError::Stored)?;
        Self::from_mdoc(&mdoc).ok_or(RegistrationError::NoLayout)
    }

    /// The proof view of an already parsed mdoc, when it has a nym_auth layout.
    /// No claims or commitments cross into the picker (K1/R-G6).
    #[must_use]
    pub fn from_mdoc(mdoc: &StoredMdoc) -> Option<Self> {
        let layout = Layout::of(mdoc)?;
        let own_format = layout == Layout::Item && *mdoc.doc_type() != MDOC_DOCTYPE;
        Some(Self::mdoc(mdoc, own_format, "ES256"))
    }

    /// Register the mdoc under `zkp_req`, with its device signing algorithm.
    /// The catalogue decides whether the mdoc can also present in its native format.
    #[must_use]
    pub fn mdoc(mdoc: &StoredMdoc, own_format: bool, algorithm: &'static str) -> Self {
        let view = Node::Object(known_object! {
            "type" => Some(json_text(mdoc.doc_type().as_str())),
        });
        Self {
            view: view.json_compact().to_string().into_bytes(),
            document: URL_SAFE_NO_PAD.encode(mdoc.issuer_signed()).into_bytes(),
            own_format,
            algorithm,
        }
    }

    /// The signing algorithm to check against the device key at registration.
    #[must_use]
    pub fn algorithm(&self) -> &'static str {
        self.algorithm
    }

    /// Whether the credential also registers in its own format, `mso_mdoc`: an item-layout
    /// credential of a `docType` other than nym_auth's (the module documentation).
    #[must_use]
    pub fn registers_in_own_format(&self) -> bool {
        self.own_format
    }

    /// The view: `{"type": the docType}`.
    #[must_use]
    pub fn view(&self) -> ViewBytes<'_> {
        ViewBytes::new(&self.view)
    }

    /// The document, under [`DOCUMENT`]: the IssuerSigned as the issuer wrote it, base64url
    /// without padding.
    #[must_use]
    pub fn document(&self) -> DocumentBytes<'_> {
        DocumentBytes::new(&self.document)
    }
}
