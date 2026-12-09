//! The registration of a nym_auth credential under the format `zkp_req`: its view, and its
//! IssuerSigned as the plug-in's document. A nym_auth credential registers here alone, so no
//! `mso_mdoc` query presents it (nym_auth rulebook, "Non-disclosure").

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use siros_explain::Explain;
use siros_mdoc::stored::{MdocError, StoredMdoc};
use siros_openid4vp::json::Node;
use siros_openid4vp::known_object;
use siros_openid4vp::wallet::{DocumentBytes, ViewBytes};

use super::json_text;
use crate::layout::Layout;

/// The document key under which the registration holds a nym_auth credential's IssuerSigned.
pub const DOCUMENT: &str = "zkp_req";

/// Why a stored mdoc registers as no nym_auth credential.
#[derive(Debug, thiserror::Error, Explain)]
pub enum RegistrationError {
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    view: Vec<u8>,
    document: Vec<u8>,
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
        if Layout::of(&mdoc).is_none() {
            return Err(RegistrationError::NoLayout);
        }
        let view = Node::Object(known_object! {
            "type" => Some(json_text(mdoc.doc_type().as_str())),
        });
        Ok(Self {
            view: view.json_compact().to_string().into_bytes(),
            document: URL_SAFE_NO_PAD.encode(mdoc.issuer_signed()).into_bytes(),
        })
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
