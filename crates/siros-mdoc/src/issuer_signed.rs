//! The IssuerSigned the wallet stored at issuance, the credential's `mso_mdoc` document
//! (ISO/IEC 18013-5 §8.3.2.1.2.2), and the part of it a presentation discloses. The issuer's
//! items and IssuerAuth go out as written (§8.1).

use siros_explain::Explain;
use siros_openid4vp::cbor::cose::coset::CoseSign1;
use siros_openid4vp::cbor::cose::{CoseShape, read_sign1};
use siros_openid4vp::cbor::{self, CborError, Composed, Content, Item, Value, Written};
use siros_openid4vp::json::Node;

use crate::stored::{DocType, ElementIdentifier, NameSpace};

/// The document key under which a registration holds its IssuerSigned.
pub const DOCUMENT: &str = "mso_mdoc";

/// One IssuerSignedItem as issued: its IssuerSignedItemBytes as written, which the MSO's digest
/// covers (§9.1.2.5), and what they say.
#[derive(Debug, Clone, PartialEq)]
struct IssuedItem {
    tagged: Item,
    identifier: ElementIdentifier,
    value: Value,
}

/// A name space's items as issued.
#[derive(Debug, Clone, PartialEq)]
struct IssuedNameSpace {
    name: NameSpace,
    items: Vec<IssuedItem>,
}

/// IssuerSigned: per name space the items as issued, and IssuerAuth, a COSE_Sign1 as written,
/// with the docType of the MSO it carries.
#[derive(Debug, Clone, PartialEq)]
pub struct IssuerSigned {
    namespaces: Vec<IssuedNameSpace>,
    issuer_auth: Item,
    doctype: DocType,
}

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
    /// Another shape than ISO/IEC 18013-5's CDDL, or an unknown member.
    #[error("{0}")]
    #[explain(id = "issued.shape")]
    Shape(#[explain(skip)] String),
    /// IssuerAuth is no COSE_Sign1 the wallet reads.
    #[error("IssuerAuth")]
    #[explain(id = "issued.issuer_auth")]
    IssuerAuth(#[from] CoseShape),
    /// One element identifier twice in a name space.
    #[error("{namespace}: {element} issued twice")]
    #[explain(id = "issued.twice")]
    Twice {
        /// The name space.
        namespace: NameSpace,
        /// The element identifier.
        element: ElementIdentifier,
    },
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

fn shape(what: impl Into<String>) -> IssuedError {
    IssuedError::Shape(what.into())
}

fn text<'w>(item: &'w Written<'_>, what: &str) -> Result<&'w str, IssuedError> {
    match item.content() {
        Content::Scalar(Value::Text(text)) => Ok(text),
        _ => Err(shape(what)),
    }
}

/// The embedded item's decoding: `#6.24(bstr .cbor item)`.
fn unembedded(tagged: &Written<'_>, what: &str) -> Result<Value, IssuedError> {
    let Content::Tag(24, inner) = tagged.content() else {
        return Err(shape(format!("{what} that is no tag 24")));
    };
    let Content::Scalar(Value::Bytes(bytes)) = inner.content() else {
        return Err(shape(format!("{what} that holds no byte string")));
    };
    Ok(cbor::decode(bytes)?)
}

/// A member name of an IssuerSignedItem.
fn member_name(name: Value) -> Result<String, IssuedError> {
    match name {
        Value::Text(text) => Ok(text),
        _ => Err(shape("an IssuerSignedItem key that is no text")),
    }
}

impl IssuedItem {
    /// `#6.24(bstr .cbor IssuerSignedItem)`: `digestID`, `random`, `elementIdentifier` and
    /// `elementValue`, each once, nothing else.
    fn read(tagged: &Written<'_>) -> Result<Self, IssuedError> {
        let item = unembedded(tagged, "an IssuerSignedItemBytes")?;
        let Value::Map(members) = item else {
            return Err(shape("an IssuerSignedItem that is no map"));
        };
        let (mut digest_id, mut random, mut identifier, mut value) = (false, false, None, None);
        for (name, item) in members {
            match (member_name(name)?.as_str(), item) {
                ("digestID", Value::Integer(_)) => digest_id = true,
                ("random", Value::Bytes(_)) => random = true,
                ("elementIdentifier", Value::Text(element)) => identifier = Some(element),
                ("elementValue", element_value) => value = Some(element_value),
                (other, _) => {
                    return Err(shape(format!(
                        "an IssuerSignedItem member {other}, unknown or of another type"
                    )));
                }
            }
        }
        match (digest_id, random, identifier, value) {
            (true, true, Some(identifier), Some(value)) => Ok(Self {
                tagged: Item::from(tagged),
                identifier: ElementIdentifier::new(&identifier),
                value,
            }),
            _ => Err(shape("an IssuerSignedItem without its four members")),
        }
    }
}

impl IssuedNameSpace {
    /// A name space's items, each element identifier once.
    fn read(name: &Written<'_>, items: &Written<'_>) -> Result<Self, IssuedError> {
        let name = NameSpace::new(text(name, "a name space that is no text")?);
        let Content::Array(items) = items.content() else {
            return Err(shape("a name space's items that are no array"));
        };
        let items = items
            .iter()
            .map(IssuedItem::read)
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(twice) = items.iter().enumerate().find_map(|(k, item)| {
            items
                .iter()
                .take(k)
                .find(|before| before.identifier == item.identifier)
        }) {
            return Err(IssuedError::Twice {
                element: twice.identifier.clone(),
                namespace: name,
            });
        }
        Ok(Self { name, items })
    }
}

/// The MSO's `docType`: IssuerAuth's payload is an embedded item holding the MobileSecurityObject
/// map.
fn mso_doctype(issuer_auth: &CoseSign1) -> Result<DocType, IssuedError> {
    let payload = issuer_auth
        .payload
        .as_deref()
        .ok_or_else(|| shape("IssuerAuth without its MSO"))?;
    let mso = unembedded(&Written::read(payload)?, "an MSO")?;
    let Value::Map(members) = mso else {
        return Err(shape("an MSO that is no map"));
    };
    members
        .into_iter()
        .find_map(|(key, value)| match (key, value) {
            (Value::Text(key), Value::Text(doctype)) if key == "docType" => {
                Some(DocType::new(&doctype))
            }
            _ => None,
        })
        .ok_or_else(|| shape("an MSO without a docType text"))
}

impl IssuerSigned {
    /// The stored IssuerSigned: `nameSpaces`, when present, and `issuerAuth`, nothing else;
    /// IssuerAuth's payload is the embedded MSO, which holds a `docType` text.
    pub fn read(document: &[u8]) -> Result<Self, IssuedError> {
        let written = Written::read(document)?;
        let Content::Map(members) = written.content() else {
            return Err(shape("an IssuerSigned that is no map"));
        };
        let (mut namespaces, mut issuer_auth) = (Vec::new(), None);
        for (name, item) in members {
            match (text(name, "a key that is no text")?, item.content()) {
                ("nameSpaces", Content::Map(spaces)) => {
                    namespaces = spaces
                        .iter()
                        .map(|(name, items)| IssuedNameSpace::read(name, items))
                        .collect::<Result<_, _>>()?;
                }
                ("issuerAuth", _) => {
                    issuer_auth = Some((Item::from(item), read_sign1(item.to_value())?));
                }
                (other, _) => {
                    return Err(shape(format!(
                        "an IssuerSigned member {other}, unknown or of another type"
                    )));
                }
            }
        }
        let (issuer_auth, sign1) =
            issuer_auth.ok_or_else(|| shape("an IssuerSigned without issuerAuth"))?;
        let doctype = mso_doctype(&sign1)?;
        Ok(Self {
            namespaces,
            issuer_auth,
            doctype,
        })
    }

    /// The MSO's `docType` (ISO/IEC 18013-5 §9.1.2.4).
    #[must_use]
    pub fn doctype(&self) -> &DocType {
        &self.doctype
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
                .namespaces
                .iter()
                .find(|space| space.name == shown.namespace)
                .and_then(|space| {
                    space
                        .items
                        .iter()
                        .find(|item| item.identifier == shown.element)
                })
                .ok_or_else(|| {
                    named(|namespace, element| IssuedError::Missing { namespace, element })
                })?;
            if cbor::to_json(&item.value)? != *shown.shown {
                return Err(named(|namespace, element| IssuedError::Differs {
                    namespace,
                    element,
                }));
            }
            let key = Value::Text(shown.namespace.as_str().to_owned());
            let tagged = Composed::Item(&item.tagged);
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
            Composed::Item(&self.issuer_auth),
        ));
        Ok(Composed::Map(members))
    }
}
