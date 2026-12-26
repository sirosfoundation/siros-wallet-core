//! A stored mdoc: its `IssuerSigned` and the MSO (ISO/IEC 18013-5, 8.3.2.1.2.2 and 9.1.2).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use siros_openid4vp::cbor::{self, Content, Item, Value, Written};
use siros_openid4vp::json::{Distinct, Named};

use super::item::Read;
use super::names::DocType;

use super::error::{
    DocTypeFault, EnvelopeFault, IssuerAuthFault, ItemFault, ItemMember, MdocError, NameSpacesFault,
};
use super::issuer_auth::IssuerAuth;
use super::mso::{Mso, non_empty_array, non_empty_map};
use super::names::{DigestId, ElementIdentifier, NameSpace};

/// An mdoc whose `Document` and items agree with its MSO.
#[derive(Clone, PartialEq)]
pub struct StoredMdoc {
    issuer_signed: Vec<u8>,
    name_spaces: Distinct<IssuerNameSpace>,
    issuer_auth: IssuerAuth,
    mso: Mso,
}

/// A namespace of `IssuerSigned` and its items, in the issuer's order.
#[derive(Debug, Clone, PartialEq)]
pub struct IssuerNameSpace {
    name: NameSpace,
    items: Distinct<IssuerSignedItem>,
}

impl Named for IssuerNameSpace {
    fn name(&self) -> &str {
        self.name.as_str()
    }
}

impl Named for IssuerSignedItem {
    fn name(&self) -> &str {
        self.identifier.as_str()
    }
}

/// An `IssuerSignedItem` whose digest the MSO lists: its `IssuerSignedItemBytes` as the issuer
/// wrote them, which the digest covers (ISO/IEC 18013-5:2021 §9.1.2.5), and what they say.
#[derive(Clone, PartialEq)]
pub struct IssuerSignedItem {
    bytes: Item,
    digest_id: DigestId,
    identifier: ElementIdentifier,
    value: Value,
}

impl StoredMdoc {
    /// Reads base64url, without padding, of an `IssuerSigned`, of a `Document`, or of a
    /// `DeviceResponse` with one document. The digests and the signature are checked over the
    /// bytes as the issuer wrote them: ISO/IEC 18013-5:2021 §8.1 admits other heads than RFC 8949
    /// §4.1's shortest.
    ///
    /// # Errors
    ///
    /// [`MdocError`]: the first part of the credential that breaks its structure or disagrees
    /// with the MSO.
    pub fn parse(data: &str) -> Result<Self, MdocError> {
        let bytes = URL_SAFE_NO_PAD.decode(data).map_err(MdocError::Encoding)?;
        let root = Written::read(&bytes).map_err(|e| MdocError::Cbor(e.into()))?;
        let (issuer_signed, doc_type) = envelope(&root)?;
        Self::read(issuer_signed, doc_type)
    }

    /// An `IssuerSigned`, the `docType` of its `Document` when there is one. It reads
    /// `nameSpaces` and `issuerAuth`, and reads past a member under another text key. The second
    /// edition's DIS opens the map with `* tstr => RFU` (§10.3.3), and a reader "shall not give
    /// an error" for one (§8.3).
    pub(crate) fn read(
        issuer_signed: &Written<'_>,
        doc_type: Option<&str>,
    ) -> Result<Self, MdocError> {
        let Content::Map(members) = issuer_signed.content() else {
            return Err(MdocError::Envelope(EnvelopeFault::NotMap));
        };
        if members.iter().any(|(name, _)| name.text().is_none()) {
            return Err(MdocError::Envelope(EnvelopeFault::Key));
        }
        let auth = issuer_signed
            .get("issuerAuth")
            .ok_or(MdocError::IssuerAuth(IssuerAuthFault::Absent))?;
        let (issuer_auth, payload) = IssuerAuth::read(auth)?;
        let mso = Mso::read(&payload)?;
        if doc_type.is_some_and(|d| *mso.doc_type() != d) {
            return Err(MdocError::DocType(DocTypeFault::Mismatch));
        }
        let name_spaces = match issuer_signed.get("nameSpaces") {
            Some(spaces) => read_name_spaces(spaces, &mso)?,
            None => Distinct::default(),
        };
        Ok(Self {
            issuer_signed: issuer_signed.encoding().to_vec(),
            name_spaces,
            issuer_auth,
            mso,
        })
    }

    /// `docType`.
    #[must_use]
    pub fn doc_type(&self) -> &DocType {
        self.mso.doc_type()
    }

    /// The namespaces of `IssuerSigned`, in the issuer's order.
    pub fn name_spaces(&self) -> &[IssuerNameSpace] {
        self.name_spaces.as_slice()
    }

    /// The namespaces of `IssuerSigned`, in the issuer's order.
    pub(crate) fn distinct_name_spaces(&self) -> &Distinct<IssuerNameSpace> {
        &self.name_spaces
    }

    /// `issuerAuth`.
    pub fn issuer_auth(&self) -> &IssuerAuth {
        &self.issuer_auth
    }

    /// The MSO.
    pub fn mso(&self) -> &Mso {
        &self.mso
    }

    /// The `IssuerSigned`, as the issuer wrote it.
    pub fn issuer_signed(&self) -> &[u8] {
        &self.issuer_signed
    }
}

impl IssuerNameSpace {
    /// The namespace.
    #[must_use]
    pub fn name(&self) -> &NameSpace {
        &self.name
    }

    /// Its items, in the issuer's order.
    pub(crate) fn distinct_items(&self) -> &Distinct<IssuerSignedItem> {
        &self.items
    }

    /// Its items, in the issuer's order, each element identifier once.
    pub fn items(&self) -> &[IssuerSignedItem] {
        self.items.as_slice()
    }
}

impl IssuerSignedItem {
    /// `IssuerSignedItemBytes`, `#6.24(bstr .cbor IssuerSignedItem)`, as the issuer wrote it.
    pub fn bytes(&self) -> &[u8] {
        self.bytes.as_bytes()
    }

    /// `IssuerSignedItemBytes` as a data item a presentation holds.
    pub(crate) fn item(&self) -> &Item {
        &self.bytes
    }

    /// `digestID`.
    #[must_use]
    pub fn digest_id(&self) -> DigestId {
        self.digest_id
    }

    /// `elementIdentifier`.
    #[must_use]
    pub fn identifier(&self) -> &ElementIdentifier {
        &self.identifier
    }

    /// `elementValue`.
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// `IssuerSignedItem = {"digestID": uint, "random": bstr, "elementIdentifier": tstr,
    /// "elementValue": any}` (ISO/IEC 18013-5:2021 §8.3.2.1.2.2). It reads past a member under
    /// another text key, as the second edition's DIS admits (§8.3, §10.3.3). The digest covers
    /// that member too, in the bytes as written.
    fn read(name_space: &NameSpace, tagged: &Written<'_>) -> Result<Self, MdocError> {
        let inner = tagged.untag(24).and_then(Read::bytes).ok_or_else(|| {
            MdocError::NameSpaces(NameSpacesFault::NotTagged {
                namespace: name_space.clone(),
            })
        })?;
        let item = cbor::decode(inner).map_err(|e| MdocError::Item(ItemFault::Cbor(e.into())))?;
        let Value::Map(members) = &item else {
            return Err(MdocError::Item(ItemFault::NotMap));
        };
        if members.iter().any(|(name, _)| name.as_text().is_none()) {
            return Err(MdocError::Item(ItemFault::Key));
        }
        let missing = |member| MdocError::Item(ItemFault::Member { member });
        let Some(digest_id) = item.get("digestID").and_then(|id| id.as_unsigned()) else {
            return Err(missing(ItemMember::DigestId));
        };
        if item.get("random").and_then(|v| v.bytes()).is_none() {
            return Err(missing(ItemMember::Random));
        }
        let identifier = item
            .get("elementIdentifier")
            .and_then(Value::as_text)
            .ok_or(missing(ItemMember::ElementIdentifier))?;
        let value = item
            .get("elementValue")
            .ok_or(missing(ItemMember::ElementValue))?;
        Ok(Self {
            bytes: Item::from(tagged),
            digest_id: DigestId::new(digest_id),
            identifier: ElementIdentifier::new(identifier),
            value: value.clone(),
        })
    }
}

/// Shows the namespaces, `issuerAuth` and the MSO: an element value may be a secret.
impl fmt::Debug for StoredMdoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredMdoc")
            .field("name_spaces", &self.name_spaces)
            .field("issuer_auth", &self.issuer_auth)
            .field("mso", &self.mso)
            .finish_non_exhaustive()
    }
}

/// Shows `digestID` and the element identifier: the value may be a secret.
impl fmt::Debug for IssuerSignedItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuerSignedItem")
            .field("digest_id", &self.digest_id)
            .field("identifier", &self.identifier)
            .finish_non_exhaustive()
    }
}

/// The `IssuerSigned` map, and the `Document`'s `docType` when there is one.
fn envelope<'r, 'b>(
    root: &'r Written<'b>,
) -> Result<(&'r Written<'b>, Option<&'r str>), MdocError> {
    if root.get("issuerAuth").is_some() {
        return Ok((root, None));
    }
    let document = match root.get("documents").and_then(|v| v.items()) {
        Some([document]) => document,
        Some(documents) => {
            return Err(MdocError::Envelope(EnvelopeFault::Documents {
                count: documents.len(),
            }));
        }
        None => root,
    };
    let issuer_signed = document
        .get("issuerSigned")
        .ok_or(MdocError::Envelope(EnvelopeFault::IssuerSigned))?;
    let doc_type = document
        .get("docType")
        .and_then(Read::text)
        .ok_or(MdocError::DocType(DocTypeFault::Document))?;
    Ok((issuer_signed, Some(doc_type)))
}

/// `IssuerNameSpaces = {+ NameSpace => [+ IssuerSignedItemBytes]}`, each item with the digest
/// the MSO lists.
fn read_name_spaces(
    spaces: &Written<'_>,
    mso: &Mso,
) -> Result<Distinct<IssuerNameSpace>, MdocError> {
    let fault = MdocError::NameSpaces;
    let entries = non_empty_map(Some(spaces)).map_err(|e| fault(NameSpacesFault::Member(e)))?;
    cbor::distinct_map(entries, |name, items| {
        let name = NameSpace::new(name.text().ok_or(fault(NameSpacesFault::NameSpace))?);
        let items = non_empty_array(Some(items)).map_err(|cause| {
            fault(NameSpacesFault::Items {
                namespace: name.clone(),
                cause,
            })
        })?;
        let items = read_items(&name, items, mso)?;
        Ok(IssuerNameSpace { name, items })
    })
}

fn read_items(
    name_space: &NameSpace,
    items: &[Written<'_>],
    mso: &Mso,
) -> Result<Distinct<IssuerSignedItem>, MdocError> {
    let mut read = Vec::with_capacity(items.len());
    for tagged in items {
        let item = IssuerSignedItem::read(name_space, tagged)?;
        let digest = mso.digest_algorithm().digest(item.bytes());
        if mso.value_digest(name_space, item.digest_id) != Some(&digest) {
            return Err(MdocError::ItemDigest);
        }
        read.push(item);
    }
    Distinct::new(read).map_err(|repeated| MdocError::RepeatedElement {
        namespace: name_space.clone(),
        element: ElementIdentifier::new(&repeated.name),
    })
}
