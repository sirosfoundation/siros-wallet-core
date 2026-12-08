//! DIDs and the DID URLs that name a verification method (DID Core 1.0 §3.1, §3.2).

use std::fmt;

/// A DID (DID Core §3.1): `did:`, a method name of lowercase letters and digits, `:`, and a
/// method-specific id of `idchar`s and `:`s that ends in an `idchar`. Only [`Did::parse`] makes
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Did {
    text: String,
    method: String,
}

impl Did {
    /// The DID; `None` for a text outside DID Core §3.1's `did` production.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (method, id) = text.strip_prefix("did:")?.split_once(':')?;
        let method_holds = !method.is_empty()
            && method
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
        // method-specific-id = *( *idchar ":" ) 1*idchar: idchars and colons, an idchar last.
        let id_holds = !id.is_empty()
            && !id.ends_with(':')
            && spelled(id, |byte| idchar(byte) || byte == b':');
        (method_holds && id_holds).then(|| Self {
            text: text.to_owned(),
            method: method.to_owned(),
        })
    }

    /// The DID as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The method name.
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }
}

impl fmt::Display for Did {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// A DID URL that names a fragment of its DID's document: the DID, `#`, and a non-empty fragment
/// of RFC 3986 §3.5's characters (DID Core §3.2). Only [`DidUrl::of`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidUrl {
    did: Did,
    fragment: String,
}

impl DidUrl {
    /// The DID URL `text` when it is `did`, `#` and a fragment; `None` otherwise.
    #[must_use]
    pub fn of(did: &Did, text: &str) -> Option<Self> {
        let fragment = text.strip_prefix(did.as_str())?.strip_prefix('#')?;
        (!fragment.is_empty() && spelled(fragment, fragment_char)).then(|| Self {
            did: did.clone(),
            fragment: fragment.to_owned(),
        })
    }

    /// Whether a verification method's `id` names this DID URL: written in full, or relative as
    /// `#` and the fragment, which resolves against the DID (DID Core §3.2.2, RFC 3986 §5.2).
    #[must_use]
    pub fn named_by(&self, id: &str) -> bool {
        match id.strip_prefix('#') {
            Some(fragment) => fragment == self.fragment,
            None => id
                .strip_prefix(self.did.as_str())
                .and_then(|rest| rest.strip_prefix('#'))
                .is_some_and(|fragment| fragment == self.fragment),
        }
    }
}

impl fmt::Display for DidUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.did, self.fragment)
    }
}

/// Whether every character of `text` is one `allowed` takes, or `pct-encoded`: `%` and two
/// hexadecimal digits (RFC 3986 §2.1).
fn spelled(text: &str, allowed: fn(u8) -> bool) -> bool {
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        let holds = if byte == b'%' {
            matches!(
                (bytes.next(), bytes.next()),
                (Some(high), Some(low)) if high.is_ascii_hexdigit() && low.is_ascii_hexdigit()
            )
        } else {
            allowed(byte)
        };
        if !holds {
            return false;
        }
    }
    true
}

/// DID Core §3.1's `idchar` other than `pct-encoded`: `ALPHA / DIGIT / "." / "-" / "_"`.
const fn idchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
}

/// RFC 3986 §3.5's `fragment` characters other than `pct-encoded`: `unreserved`, `sub-delims`,
/// `:`, `@`, `/` and `?`.
const fn fragment_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'/'
                | b'?'
        )
}
