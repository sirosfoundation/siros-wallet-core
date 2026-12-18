//! The IssuerSigned the wallet stored at issuance, the credential's `mso_mdoc` document
//! (ISO/IEC 18013-5 §8.3.2.1.2.2), and the part of it a presentation discloses. The issuer's
//! items and IssuerAuth go out as written (§8.1).

use siros_explain::Explain;
use siros_openid4vp::cbor::{self, CborError, Composed, Value, Written};
use siros_openid4vp::json::Node;

use crate::stored::{DocType, ElementIdentifier, MdocError, NameSpace, StoredMdoc};

/// The document key under which a registration holds its IssuerSigned.
pub const DOCUMENT: &str = "mso_mdoc";

/// IssuerSigned as the stored mdoc reads it: its items, IssuerAuth and the MSO.
#[derive(Debug, Clone, PartialEq)]
pub struct IssuerSigned(StoredMdoc);

/// An issuer-signed data element a presentation discloses, with the value the view shows.
#[derive(Debug, Clone)]
pub struct Disclosed<'a> {
    /// The name space.
    pub namespace: NameSpace,
    /// The data element identifier.
    pub element: ElementIdentifier,
    /// The value the view shows, which the End-User consented to.
    pub shown: &'a Node<'a>,
}

/// Why a stored IssuerSigned cannot be presented.
#[derive(Debug, thiserror::Error, Explain)]
pub enum IssuedError {
    /// No CBOR the wallet reads.
    #[error("no CBOR the wallet reads")]
    #[explain(id = "issued.cbor")]
    Cbor(#[from] CborError),
    /// The stored mdoc's reader refuses the IssuerSigned.
    #[error("the stored mdoc's reader refuses the IssuerSigned")]
    #[explain(id = "issued.stored")]
    Stored(#[from] MdocError),
    /// The view discloses an element the issuer did not sign.
    #[error("{namespace}: {element} was not issued")]
    #[explain(id = "issued.missing")]
    Missing {
        /// The name space.
        namespace: NameSpace,
        /// The element identifier.
        element: ElementIdentifier,
    },
    /// The issued value differs from the view's: the End-User consented to another value.
    #[error("{namespace}: {element}'s issued value is not the view's")]
    #[explain(id = "issued.differs")]
    Differs {
        /// The name space.
        namespace: NameSpace,
        /// The element identifier.
        element: ElementIdentifier,
    },
}

impl IssuerSigned {
    /// The registration's IssuerSigned, read as `StoredMdoc::parse` reads one.
    pub fn read(document: &[u8]) -> Result<Self, IssuedError> {
        Ok(Self(StoredMdoc::read(&Written::read(document)?, None)?))
    }

    /// The MSO's `docType` (ISO/IEC 18013-5 §9.1.2.4).
    #[must_use]
    pub fn doctype(&self) -> &DocType {
        self.0.doc_type()
    }

    /// The MSO's `deviceKey` (ISO/IEC 18013-5 §9.1.2.4), which the device signature verifies
    /// under.
    #[must_use]
    pub fn device_key(&self) -> &crate::stored::DeviceKey {
        self.0.mso().device_key()
    }

    /// The IssuerSigned a presentation holds: the disclosed elements' items as issued, by name
    /// space in the order each first comes, `nameSpaces` left out when none is disclosed; and
    /// IssuerAuth as stored. Each issued value, read by RFC 8949 §6.1, equals the view's. The
    /// items and IssuerAuth keep the issuer's bytes (ISO/IEC 18013-5:2021 §8.1).
    pub fn disclose(&self, disclosed: &[Disclosed<'_>]) -> Result<Composed<'_>, IssuedError> {
        let mut spaces: Vec<(Value, Vec<Composed<'_>>)> = Vec::new();
        for shown in disclosed {
            let named = |error: fn(NameSpace, ElementIdentifier) -> IssuedError| {
                error(shown.namespace.clone(), shown.element.clone())
            };
            let item = self
                .0
                .name_spaces()
                .iter()
                .find(|space| *space.name() == shown.namespace)
                .and_then(|space| {
                    space
                        .items()
                        .iter()
                        .find(|item| *item.identifier() == shown.element)
                })
                .ok_or_else(|| {
                    named(|namespace, element| IssuedError::Missing { namespace, element })
                })?;
            if cbor::to_json(item.value())? != *shown.shown {
                return Err(named(|namespace, element| IssuedError::Differs {
                    namespace,
                    element,
                }));
            }
            let key = Value::Text(shown.namespace.as_str().to_owned());
            let tagged = Composed::Item(item.item());
            match spaces.iter_mut().find(|(name, _)| *name == key) {
                Some((_, items)) => items.push(tagged),
                None => spaces.push((key, vec![tagged])),
            }
        }
        let mut members = Vec::new();
        if !spaces.is_empty() {
            members.push((
                Value::Text("nameSpaces".to_owned()),
                Composed::Map(
                    spaces
                        .into_iter()
                        .map(|(name, items)| (name, Composed::Array(items)))
                        .collect(),
                ),
            ));
        }
        members.push((
            Value::Text("issuerAuth".to_owned()),
            Composed::Item(self.0.issuer_auth().item()),
        ));
        Ok(Composed::Map(members))
    }
}
