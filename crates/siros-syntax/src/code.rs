//! Compiled values as bytes: what a wallet writes once and a reader decodes on demand. Every
//! integer is an unsigned LEB128 varint in its fewest bytes, a signed one zigzag-encoded first; a
//! text or a byte string is its length, then its bytes; a list is its count, then its items; an
//! option is a byte, `0` for none and `1` before the value; a choice among variants is a tag byte.
//! [`Writer`] writes them, [`Reader`] reads them and refuses bytes that break a rule
//! ([`Undecoded`]). The encoders of schemas, rules and conditions are the `write` feature's.

use siros_explain::Explain;

/// A rule of the encoding that bytes break.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum Undecoded {
    /// The bytes end inside a value.
    #[error("the bytes end inside a value")]
    #[explain(id = "undecoded.end")]
    End,
    /// A varint longer than its fewest bytes, or past its type's range.
    #[error("a varint is longer than its fewest bytes or passes its range")]
    #[explain(id = "undecoded.varint")]
    Varint,
    /// A text whose bytes are no UTF-8.
    #[error("a text is no UTF-8")]
    #[explain(id = "undecoded.text")]
    Text,
    /// A tag no variant of its choice has.
    #[error("the tag {tag} names no variant")]
    #[explain(id = "undecoded.tag")]
    Tag {
        /// The tag.
        tag: u8,
    },
    /// A count of items past the bytes that remain.
    #[error("a count passes the bytes that remain")]
    #[explain(id = "undecoded.count")]
    Count,
    /// Bytes after the value.
    #[error("bytes follow the value")]
    #[explain(id = "undecoded.trailing")]
    Trailing,
    /// A reference to a part that does not come before the part that names it: an expression's
    /// operand, a declared call's variable, a format a format calls.
    #[error("a reference names a part that does not come before it")]
    #[explain(id = "undecoded.order")]
    Order,
    /// A part that nests deeper than its bound: an expression, or a format's applications of
    /// formats.
    #[error("a part nests past its bound")]
    #[explain(id = "undecoded.depth")]
    Depth,
    /// A format whose resolution applies more formats in all than its bound.
    #[error("a part expands past its bound")]
    #[explain(id = "undecoded.size")]
    Size,
    /// A number that names no part: a table, a schema or a format past those it may name.
    #[error("a number names no part it may name")]
    #[explain(id = "undecoded.number")]
    Number,
    /// A value outside what its type holds: a slot or a count past its bound, an empty name.
    #[error("a value is outside what its type holds")]
    #[explain(id = "undecoded.value")]
    Value,
}

/// A reader of encoded bytes, which it borrows.
#[derive(Debug, Clone)]
pub struct Reader<'b> {
    rest: &'b [u8],
}

impl<'b> Reader<'b> {
    /// The most items [`Reader::list`] takes room for before they decode.
    pub const ROOM: usize = 32;

    /// The reader of `bytes`, from their start.
    #[must_use]
    pub const fn new(bytes: &'b [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The count of bytes not read.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Refuses bytes after those read.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Trailing`] when bytes remain.
    pub const fn finish(self) -> Result<(), Undecoded> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Undecoded::Trailing)
        }
    }

    /// The next byte.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] at the end.
    pub fn byte(&mut self) -> Result<u8, Undecoded> {
        let (first, rest) = self.rest.split_first().ok_or(Undecoded::End)?;
        self.rest = rest;
        Ok(*first)
    }

    /// The next `length` bytes.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] when fewer remain.
    pub fn raw(&mut self, length: usize) -> Result<&'b [u8], Undecoded> {
        let (head, rest) = self.rest.split_at_checked(length).ok_or(Undecoded::End)?;
        self.rest = rest;
        Ok(head)
    }

    /// An unsigned varint.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] inside it, [`Undecoded::Varint`] past 64 bits or longer than its fewest
    /// bytes.
    pub fn u64(&mut self) -> Result<u64, Undecoded> {
        let mut value: u64 = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            let bits = u64::from(byte & 0x7f);
            if shift == 63 && bits > 1 {
                return Err(Undecoded::Varint);
            }
            value |= bits << shift;
            if byte & 0x80 == 0 {
                // The fewest bytes: a last byte of 0 after another adds nothing.
                if byte == 0 && shift > 0 {
                    return Err(Undecoded::Varint);
                }
                return Ok(value);
            }
        }
        Err(Undecoded::Varint)
    }

    /// An unsigned varint that a `u32` holds.
    ///
    /// # Errors
    ///
    /// As [`Reader::u64`], and [`Undecoded::Varint`] past `u32::MAX`.
    pub fn u32(&mut self) -> Result<u32, Undecoded> {
        u32::try_from(self.u64()?).map_err(|_| Undecoded::Varint)
    }

    /// An unsigned varint that a `u16` holds.
    ///
    /// # Errors
    ///
    /// As [`Reader::u64`], and [`Undecoded::Varint`] past `u16::MAX`.
    pub fn u16(&mut self) -> Result<u16, Undecoded> {
        u16::try_from(self.u64()?).map_err(|_| Undecoded::Varint)
    }

    /// An unsigned varint that a `usize` holds.
    ///
    /// # Errors
    ///
    /// As [`Reader::u64`], and [`Undecoded::Varint`] past `usize::MAX`.
    pub fn usize(&mut self) -> Result<usize, Undecoded> {
        usize::try_from(self.u64()?).map_err(|_| Undecoded::Varint)
    }

    /// A zigzag-encoded signed varint.
    ///
    /// # Errors
    ///
    /// As [`Reader::u64`].
    pub fn i64(&mut self) -> Result<i64, Undecoded> {
        let zigzag = self.u64()?;
        let magnitude = i64::try_from(zigzag >> 1).map_err(|_| Undecoded::Varint)?;
        Ok(if zigzag & 1 == 0 {
            magnitude
        } else {
            -magnitude - 1
        })
    }

    /// A boolean: the byte `0` or `1`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::End`] at the end, [`Undecoded::Tag`] for another byte.
    pub fn bool(&mut self) -> Result<bool, Undecoded> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            tag => Err(Undecoded::Tag { tag }),
        }
    }

    /// A count of items each at least one byte long.
    ///
    /// # Errors
    ///
    /// As [`Reader::usize`], and [`Undecoded::Count`] past the bytes that remain.
    pub fn count(&mut self) -> Result<usize, Undecoded> {
        let count = self.usize()?;
        if count > self.rest.len() {
            return Err(Undecoded::Count);
        }
        Ok(count)
    }

    /// A byte string.
    ///
    /// # Errors
    ///
    /// As [`Reader::usize`], and [`Undecoded::End`] when fewer bytes remain than its length.
    pub fn bytes(&mut self) -> Result<&'b [u8], Undecoded> {
        let length = self.usize()?;
        self.raw(length)
    }

    /// A text.
    ///
    /// # Errors
    ///
    /// As [`Reader::bytes`], and [`Undecoded::Text`] for bytes that are no UTF-8.
    pub fn str(&mut self) -> Result<&'b str, Undecoded> {
        std::str::from_utf8(self.bytes()?).map_err(|_| Undecoded::Text)
    }

    /// A text, owned.
    ///
    /// # Errors
    ///
    /// As [`Reader::str`].
    pub fn boxed(&mut self) -> Result<Box<str>, Undecoded> {
        self.str().map(Box::from)
    }

    /// A list, each item read by `item`. The list grows as its items decode: room for at most
    /// [`Reader::ROOM`] items is taken before the first, whatever the count says.
    ///
    /// # Errors
    ///
    /// As [`Reader::count`], and the first item's error.
    pub fn list<T>(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<T, Undecoded>,
    ) -> Result<Vec<T>, Undecoded> {
        let count = self.count()?;
        let mut items = Vec::with_capacity(count.min(Self::ROOM));
        for _ in 0..count {
            items.push(item(self)?);
        }
        Ok(items)
    }

    /// What `read` reads next, and the bytes it read.
    ///
    /// # Errors
    ///
    /// The error of `read`.
    pub fn span<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, Undecoded>,
    ) -> Result<(T, &'b [u8]), Undecoded> {
        let start = self.rest;
        let value = read(self)?;
        let length = start.len().checked_sub(self.rest.len());
        let read = length
            .and_then(|length| start.get(..length))
            .ok_or(Undecoded::End)?;
        Ok((value, read))
    }

    /// An option, its value read by `value`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::Tag`] for a first byte other than `0` and `1`, and the value's error.
    pub fn option<T>(
        &mut self,
        value: impl FnOnce(&mut Self) -> Result<T, Undecoded>,
    ) -> Result<Option<T>, Undecoded> {
        if self.bool()? {
            value(self).map(Some)
        } else {
            Ok(None)
        }
    }
}

/// A writer of encoded bytes.
#[derive(Debug, Clone, Default)]
pub struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    /// No byte.
    #[must_use]
    pub const fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    /// The bytes written.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// The count of bytes written.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether no byte is written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// One byte.
    pub fn byte(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    /// Bytes as they are, without a length.
    pub fn raw(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// An unsigned varint.
    pub fn u64(&mut self, mut value: u64) {
        loop {
            let [low, ..] = (value & 0x7f).to_le_bytes();
            value >>= 7;
            if value == 0 {
                self.bytes.push(low);
                return;
            }
            self.bytes.push(low | 0x80);
        }
    }

    /// An unsigned varint.
    pub fn u32(&mut self, value: u32) {
        self.u64(u64::from(value));
    }

    /// An unsigned varint.
    pub fn u16(&mut self, value: u16) {
        self.u64(u64::from(value));
    }

    /// An unsigned varint.
    pub fn usize(&mut self, value: usize) {
        // A `usize` holds at most 64 bits on every target the crate builds for.
        self.u64(value as u64);
    }

    /// A zigzag-encoded signed varint.
    pub fn i64(&mut self, value: i64) {
        let zigzag = (value << 1) ^ (value >> 63);
        self.u64(u64::from_ne_bytes(zigzag.to_ne_bytes()));
    }

    /// A boolean.
    pub fn bool(&mut self, value: bool) {
        self.byte(u8::from(value));
    }

    /// A byte string.
    pub fn bytes(&mut self, bytes: &[u8]) {
        self.usize(bytes.len());
        self.raw(bytes);
    }

    /// The bytes written so far.
    #[must_use]
    pub fn written(&self) -> &[u8] {
        &self.bytes
    }

    /// A text.
    pub fn str(&mut self, text: &str) {
        self.bytes(text.as_bytes());
    }

    /// A list, each item written by `item`.
    pub fn list<T>(&mut self, items: &[T], mut item: impl FnMut(&mut Self, &T)) {
        self.usize(items.len());
        for one in items {
            item(self, one);
        }
    }

    /// An option, its value written by `value`.
    pub fn option<T: ?Sized>(&mut self, option: Option<&T>, value: impl FnOnce(&mut Self, &T)) {
        match option {
            None => self.bool(false),
            Some(held) => {
                self.bool(true);
                value(self, held);
            }
        }
    }
}
