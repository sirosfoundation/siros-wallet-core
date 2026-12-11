//! The expectation matchers: JSON members by presence and value, `*`
//! wildcards (bound by name for later steps), `re:` regular expressions
//! over URLs, and numbers by value (the runner contract's comparison
//! rules).
//!
//! Bindings: a `*` (or `prefix-*`) wildcard that matched is bound by its
//! JSON path within the expectation — a later expectation names the
//! binding as `"$<path>"` to assert the same value recurred.

use rustc_hash::FxHashMap;
use serde_json::Value;

/// The wildcard bindings a run has collected, by expectation path.
#[derive(Debug, Default)]
pub struct Bindings {
    bound: FxHashMap<String, Value>,
}

impl Bindings {
    /// Records a binding.
    pub fn bind(&mut self, path: &str, value: Value) {
        self.bound.insert(path.to_owned(), value);
    }

    /// A recorded binding.
    pub fn get(&self, path: &str) -> Option<&Value> {
        self.bound.get(path)
    }
}

/// Why an expectation did not match.
pub struct Mismatch {
    /// The expectation path that failed.
    pub path: String,
    /// What the expectation wanted.
    pub expected: Value,
    /// What the engine produced, `None` when the member is absent.
    pub actual: Option<Value>,
    /// Why the values do not compare, when equality is not the reason.
    pub cause: Option<String>,
}

impl Mismatch {
    /// The engine's value differs from the expectation.
    fn differs(path: &str, expected: &Value, actual: &Value) -> Self {
        Self {
            path: path.to_owned(),
            expected: expected.clone(),
            actual: Some(actual.clone()),
            cause: None,
        }
    }

    /// The engine's value fails the expectation for `cause`.
    fn because(path: &str, expected: &Value, actual: Option<&Value>, cause: String) -> Self {
        Self {
            path: path.to_owned(),
            expected: expected.clone(),
            actual: actual.cloned(),
            cause: Some(cause),
        }
    }
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: expected {}, ", self.path, self.expected)?;
        match &self.actual {
            Some(actual) => write!(f, "found {actual}")?,
            None => f.write_str("found nothing")?,
        }
        match &self.cause {
            Some(cause) => write!(f, " ({cause})"),
            None => Ok(()),
        }
    }
}

/// The binding path a `"$<path>"` reference names. A reference opens with `$.` or `$[`, as every
/// binding path opens with a member or an element. Any other text is a literal.
pub fn reference(text: &str) -> Option<&str> {
    text.strip_prefix('$')
        .filter(|path| path.starts_with('.') || path.starts_with('['))
}

/// Matches an expectation against an actual value: every member the
/// expectation names must be present and equal, with the wildcard and
/// binding rules; members the expectation does not name are free (the
/// contract: "an object may carry more members than the expectation
/// names").
pub fn matches(expect: &Value, actual: &Value, bindings: &mut Bindings) -> Result<(), Mismatch> {
    match_expectation(expect, actual, bindings, "")
}

fn match_expectation(
    expect: &Value,
    actual: &Value,
    bindings: &mut Bindings,
    path: &str,
) -> Result<(), Mismatch> {
    // A binding reference: "$<path>" asserts the value the earlier
    // wildcard captured.
    if let Some(name) = expect.as_str().and_then(reference) {
        let Some(bound) = bindings.get(name) else {
            return Err(Mismatch::because(
                path,
                expect,
                Some(actual),
                "the expectation names a binding no earlier step captured".to_owned(),
            ));
        };
        if bound == actual {
            return Ok(());
        }
        return Err(Mismatch::differs(path, expect, actual));
    }

    // The JWE header form: an expectation object of one member
    // `$jwe_header` matches a compact-serialization string by decoding
    // its first part and matching the header object — the only way to
    // assert what an engine encrypted (the ciphertext cannot be
    // predicted, and only the recipient can read it).
    let single = expect
        .as_object()
        .and_then(|o| o.iter().collect::<Vec<_>>().into_iter().next())
        .filter(|_| expect.as_object().is_some_and(|o| o.len() == 1));
    if let Some((name, header_expect)) = single {
        if name == "$jwe_header" {
            let header_path = format!("{path}.jwe_header");
            let header = protected_header(actual).map_err(|cause| {
                Mismatch::because(&header_path, header_expect, Some(actual), cause)
            })?;
            return match_expectation(header_expect, &header, bindings, &header_path);
        }
    }

    match (expect, actual) {
        (Value::Object(expect_obj), Value::Object(actual_obj)) => {
            for (name, expected_member) in expect_obj {
                let member_path = format!("{path}.{name}");
                let Some(actual_member) = actual_obj.get(name) else {
                    return Err(Mismatch::because(
                        &member_path,
                        expected_member,
                        None,
                        "the member is absent".to_owned(),
                    ));
                };
                match_expectation(expected_member, actual_member, bindings, &member_path)?;
            }
            Ok(())
        }
        (Value::Array(expect_arr), Value::Array(actual_arr)) => {
            // Arrays compare element-wise in order; the expectation may
            // name fewer elements than the actual carries.
            for (index, expected_member) in expect_arr.iter().enumerate() {
                let member_path = format!("{path}[{index}]");
                let Some(actual_member) = actual_arr.get(index) else {
                    return Err(Mismatch::because(
                        &member_path,
                        expected_member,
                        None,
                        format!("the array holds {} elements", actual_arr.len()),
                    ));
                };
                match_expectation(expected_member, actual_member, bindings, &member_path)?;
            }
            Ok(())
        }
        (Value::String(expected), _) => match_wildcard(expected, actual, bindings, path),
        // Numbers compare by value: 1 and 1.0 are equal (serde_json's
        // Value equality already does this).
        _ => {
            if expect == actual {
                Ok(())
            } else {
                Err(Mismatch::differs(path, expect, actual))
            }
        }
    }
}

/// The protected header of a JWE compact serialization (RFC 7516 §7.1): the JSON of the first of
/// its five base64url parts.
fn protected_header(actual: &Value) -> Result<Value, String> {
    let compact = actual
        .as_str()
        .ok_or_else(|| "a JWE compact serialization is a string".to_owned())?;
    let parts: Vec<&str> = compact.split('.').collect();
    let [header, _, _, _, _] = parts.as_slice() else {
        return Err(format!(
            "{} parts, and a JWE compact serialization holds 5",
            parts.len()
        ));
    };
    let decoded = jose_rs::base64url::decode(header)
        .map_err(|err| format!("the protected header is no base64url: {err}"))?;
    serde_json::from_slice(&decoded)
        .map_err(|err| format!("the protected header is no JSON: {err}"))
}

/// The string rules: `*` matches anything (bound), `prefix-*` matches
/// and binds the suffixed part, anything else is exact equality.
fn match_wildcard(
    expected: &str,
    actual: &Value,
    bindings: &mut Bindings,
    path: &str,
) -> Result<(), Mismatch> {
    if expected == "*" {
        bindings.bind(path, actual.clone());
        return Ok(());
    }
    if let Some(prefix) = expected.strip_suffix('*') {
        if let Some(text) = actual.as_str() {
            if let Some(suffix) = text.strip_prefix(prefix) {
                bindings.bind(path, Value::String(suffix.to_owned()));
                return Ok(());
            }
        }
        return Err(Mismatch::differs(
            path,
            &Value::String(expected.to_owned()),
            actual,
        ));
    }
    let expected = Value::String(expected.to_owned());
    if expected == *actual {
        Ok(())
    } else {
        Err(Mismatch::differs(path, &expected, actual))
    }
}

/// Matches a URL expectation: exact, `*` wildcards, or a `re:` regular
/// expression over the whole URL.
pub fn match_url(
    expected: &str,
    actual: &str,
    bindings: &mut Bindings,
    path: &str,
) -> Result<(), Mismatch> {
    let expected_value = Value::String(expected.to_owned());
    let actual_value = Value::String(actual.to_owned());
    let compiled = |pattern: &str| {
        regex::Regex::new(pattern).map_err(|err| {
            Mismatch::because(
                path,
                &expected_value,
                Some(&actual_value),
                format!("the expectation is no regular expression: {err}"),
            )
        })
    };
    if let Some(pattern) = expected.strip_prefix("re:") {
        if compiled(pattern)?.is_match(actual) {
            return Ok(());
        }
        return Err(Mismatch::differs(path, &expected_value, &actual_value));
    }
    if expected == actual {
        return Ok(());
    }
    // Segment wildcards: https://*.example/x matches any single host.
    if expected.contains('*') {
        let re_pattern = format!("^{}$", regex::escape(expected).replace("\\*", "[^/]*"));
        if compiled(&re_pattern)?.is_match(actual) {
            bindings.bind(path, actual_value);
            return Ok(());
        }
    }
    Err(Mismatch::differs(path, &expected_value, &actual_value))
}

/// Parses a form body into a JSON object: `a=1&b=2` to
/// `{"a":"1","b":"2"}`, with percent-decoding. The WHATWG URL Standard's
/// `application/x-www-form-urlencoded` parser (§5.1) skips an empty
/// sequence and reads a sequence without `=` as a name with the empty
/// value.
pub fn parse_form(body: &[u8]) -> Value {
    let text = String::from_utf8_lossy(body);
    let mut object = serde_json::Map::new();
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = match pair.split_once('=') {
            Some((name, value)) => (name, value),
            None => (pair, ""),
        };
        object.insert(percent_decode(name), Value::String(percent_decode(value)));
    }
    Value::Object(object)
}

/// Minimal percent-decoding for form members.
fn percent_decode(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            let byte = if c == '+' { b' ' } else { 0 };
            if c == '+' {
                out.push(byte);
            } else {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
            continue;
        }
        let mut hex = String::with_capacity(2);
        for _ in 0..2 {
            if let Some(h) = chars.next() {
                hex.push(h);
            }
        }
        match u8::from_str_radix(&hex, 16) {
            Ok(byte) if hex.len() == 2 => out.push(byte),
            _ => {
                out.push(b'%');
                out.extend(hex.as_bytes());
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
