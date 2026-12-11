//! The member shapes the request rules share, over the query as the core's [`Node`] reads it and
//! over `client_metadata`.

use serde_json::Value;
use siros_openid4vp::json::Node;

use crate::member::{ArrayIndex, MemberFault};
use crate::outcome::IdentifierFault;

/// A JSON value the request rules read: a query's as the core reads it, or `client_metadata`'s.
pub(crate) trait Json: Sized {
    /// The elements, when the value is an array.
    fn elements(&self) -> Option<&[Self]>;
    /// The text, when the value is a string.
    fn text(&self) -> Option<&str>;
    /// Whether the value is an object.
    fn is_object(&self) -> bool;
    /// The member `name`, when the value is an object that holds it.
    fn member(&self, name: &str) -> Option<&Self>;
}

impl Json for Value {
    fn elements(&self) -> Option<&[Self]> {
        self.as_array().map(Vec::as_slice)
    }

    fn text(&self) -> Option<&str> {
        self.as_str()
    }

    fn is_object(&self) -> bool {
        Value::is_object(self)
    }

    fn member(&self, name: &str) -> Option<&Self> {
        self.as_object().and_then(|object| object.get(name))
    }
}

impl Json for Node<'_> {
    fn elements(&self) -> Option<&[Self]> {
        self.as_array()
    }

    fn text(&self) -> Option<&str> {
        self.as_str()
    }

    fn is_object(&self) -> bool {
        self.as_object().is_some()
    }

    fn member(&self, name: &str) -> Option<&Self> {
        self.as_object().and_then(|object| object.get(name))
    }
}

/// A non-empty array.
pub(crate) fn non_empty_array<J: Json>(value: Option<&J>) -> Result<&[J], MemberFault> {
    match value.map(Json::elements) {
        None => Err(MemberFault::Absent),
        Some(Some([])) => Err(MemberFault::Empty),
        Some(Some(list)) => Ok(list),
        Some(None) => Err(MemberFault::WrongType),
    }
}

/// A non-empty array of strings. One function per JSON type for every value type, so that
/// `matcher.wasm` holds its code once per JSON type.
#[inline(never)]
pub(crate) fn non_empty_texts<J: Json>(value: Option<&J>) -> Result<Vec<&str>, MemberFault> {
    non_empty_array(value)?
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            entry
                .text()
                .ok_or(MemberFault::Entry(ArrayIndex::new(index)))
        })
        .collect()
}

/// A non-empty array of strings, each read by `read`.
pub(crate) fn non_empty_strings<T, J: Json>(
    value: Option<&J>,
    read: fn(&str) -> T,
) -> Result<Vec<T>, MemberFault> {
    Ok(non_empty_texts(value)?.into_iter().map(read).collect())
}

/// A member that holds an identifier, read by `parse`.
pub(crate) fn identifier<T, E, J: Json>(
    value: Option<&J>,
    parse: fn(&str) -> Result<T, E>,
) -> Result<T, IdentifierFault<E>> {
    let text = value
        .ok_or(IdentifierFault::Absent)?
        .text()
        .ok_or(IdentifierFault::NotString)?;
    parse(text).map_err(IdentifierFault::Syntax)
}
