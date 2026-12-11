//! The schema validator: every vector is validated against the
//! repository's `vector-schema.json` before it runs — an unvalidated
//! vector is a typo away from testing nothing (the runner contract).
//!
//! The interpreter implements the JSON Schema 2020-12 keywords that the
//! schema uses:
//! - `$ref` to `#/$defs/<name>`;
//! - `oneOf`, `enum`, `const` and `type`;
//! - `pattern` and `format: date`;
//! - `required`, `properties` and `additionalProperties`;
//! - `items`, `minItems` and `uniqueItems`.
//!
//! Each keyword of a schema object applies beside its siblings
//! (JSON Schema 2020-12 Core §7.7.1.1). A boolean schema accepts (`true`)
//! or refuses (`false`) every value (Core §4.3.2). The annotations
//! `$schema`, `$defs`, `title` and `description` constrain nothing. Any
//! other keyword refuses the document, as does a keyword whose value is
//! malformed: the validator never passes a constraint it did not check.

use serde_json::{Map, Value};

/// Validates one vector document against the schema. Errors are the
/// violation messages, prefixed with the JSON path.
pub fn validate(schema: &Value, document: &Value) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    validate_at(schema, schema, document, &mut errors, "");
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// The keywords that annotate and constrain nothing.
const ANNOTATIONS: &[&str] = &["$schema", "$defs", "title", "description"];

fn validate_at(root: &Value, schema: &Value, doc: &Value, errors: &mut Vec<String>, path: &str) {
    let keywords = match schema {
        Value::Bool(true) => return,
        Value::Bool(false) => {
            errors.push(format!("{path}: the schema allows no value here"));
            return;
        }
        Value::Object(keywords) => keywords,
        other => {
            errors.push(format!(
                "{path}: the schema node {other} is neither an object nor a boolean"
            ));
            return;
        }
    };
    for (keyword, value) in keywords {
        match keyword.as_str() {
            "$ref" => apply_ref(root, value, doc, errors, path),
            "oneOf" => apply_one_of(root, value, doc, errors, path),
            "enum" => match value.as_array() {
                Some(allowed) if !allowed.contains(doc) => {
                    errors.push(format!("{path}: {doc} is not one of the allowed values"));
                }
                Some(_) => {}
                None => errors.push(malformed(path, keyword, value)),
            },
            "const" => {
                if doc != value {
                    errors.push(format!("{path}: {doc} is not the constant {value}"));
                }
            }
            "type" => match type_matches(value, doc) {
                Some(true) => {}
                Some(false) => errors.push(format!("{path}: expected type {value}, found {doc}")),
                None => errors.push(malformed(path, keyword, value)),
            },
            "pattern" => apply_pattern(value, doc, errors, path),
            "format" => apply_format(value, doc, errors, path),
            "required" => apply_required(value, doc, errors, path),
            "properties" => apply_properties(root, value, doc, errors, path),
            "additionalProperties" => {
                apply_additional(root, keywords, value, doc, errors, path);
            }
            "items" => {
                if let Some(array) = doc.as_array() {
                    for (index, item) in array.iter().enumerate() {
                        validate_at(root, value, item, errors, &format!("{path}[{index}]"));
                    }
                }
            }
            "minItems" => match value.as_u64() {
                Some(min_items) => {
                    if let Some(array) = doc.as_array() {
                        if (array.len() as u64) < min_items {
                            errors.push(format!(
                                "{path}: {} items is fewer than the required {min_items}",
                                array.len()
                            ));
                        }
                    }
                }
                None => errors.push(malformed(path, keyword, value)),
            },
            "uniqueItems" => match value.as_bool() {
                Some(true) => {
                    if let Some(array) = doc.as_array() {
                        let repeated = array.iter().enumerate().find(|(index, item)| {
                            array
                                .get(..*index)
                                .is_some_and(|earlier| earlier.contains(item))
                        });
                        if let Some((index, item)) = repeated {
                            errors.push(format!("{path}[{index}]: {item} repeats an earlier item"));
                        }
                    }
                }
                Some(false) => {}
                None => errors.push(malformed(path, keyword, value)),
            },
            annotation if ANNOTATIONS.contains(&annotation) => {}
            unknown => errors.push(format!(
                "{path}: the validator does not implement the schema keyword {unknown:?}"
            )),
        }
    }
}

/// The error for a keyword whose value the schema writes wrongly.
fn malformed(path: &str, keyword: &str, value: &Value) -> String {
    format!("{path}: the schema's {keyword:?} is malformed: {value}")
}

/// `$ref`: the referenced schema applies to the same value.
fn apply_ref(root: &Value, reference: &Value, doc: &Value, errors: &mut Vec<String>, path: &str) {
    let Some(reference) = reference.as_str() else {
        errors.push(malformed(path, "$ref", reference));
        return;
    };
    match resolve_ref(root, reference) {
        Some(resolved) => validate_at(root, resolved, doc, errors, path),
        None => errors.push(format!("{path}: unresolvable $ref {reference:?}")),
    }
}

/// `oneOf`: exactly one branch validates.
fn apply_one_of(root: &Value, branches: &Value, doc: &Value, errors: &mut Vec<String>, path: &str) {
    let Some(branches) = branches.as_array() else {
        errors.push(malformed(path, "oneOf", branches));
        return;
    };
    let matching = branches
        .iter()
        .filter(|branch| {
            let mut branch_errors = Vec::new();
            validate_at(root, branch, doc, &mut branch_errors, path);
            branch_errors.is_empty()
        })
        .count();
    if matching != 1 {
        errors.push(format!(
            "{path}: matches {matching} of {} oneOf branches (exactly one required)",
            branches.len()
        ));
    }
}

/// `pattern`: an unanchored regular expression over a string. The
/// schema's own patterns carry their anchors.
fn apply_pattern(pattern: &Value, doc: &Value, errors: &mut Vec<String>, path: &str) {
    let Some(pattern) = pattern.as_str() else {
        errors.push(malformed(path, "pattern", pattern));
        return;
    };
    let regex = match regex::Regex::new(pattern) {
        Ok(regex) => regex,
        Err(err) => {
            errors.push(format!(
                "{path}: the schema's pattern {pattern:?} does not compile: {err}"
            ));
            return;
        }
    };
    if let Some(text) = doc.as_str() {
        if !regex.is_match(text) {
            errors.push(format!("{path}: {text:?} does not match {pattern:?}"));
        }
    }
}

/// `format`: only `date`, the RFC 3339 `full-date` (JSON Schema 2020-12
/// Validation §7.3.1).
fn apply_format(format: &Value, doc: &Value, errors: &mut Vec<String>, path: &str) {
    if format.as_str() != Some("date") {
        errors.push(format!(
            "{path}: the validator does not implement the format {format}"
        ));
        return;
    }
    if let Some(text) = doc.as_str() {
        if full_date(text).is_none() {
            errors.push(format!("{path}: {text:?} is not a date"));
        }
    }
}

/// `required`: each named member is present in an object.
fn apply_required(required: &Value, doc: &Value, errors: &mut Vec<String>, path: &str) {
    let Some(names) = required.as_array() else {
        errors.push(malformed(path, "required", required));
        return;
    };
    for name in names {
        let Some(name) = name.as_str() else {
            errors.push(malformed(path, "required", required));
            return;
        };
        if let Some(object) = doc.as_object() {
            if !object.contains_key(name) {
                errors.push(format!("{path}: missing required member {name:?}"));
            }
        }
    }
}

/// `properties`: each present member validates against its schema.
fn apply_properties(
    root: &Value,
    properties: &Value,
    doc: &Value,
    errors: &mut Vec<String>,
    path: &str,
) {
    let Some(properties) = properties.as_object() else {
        errors.push(malformed(path, "properties", properties));
        return;
    };
    if let Some(object) = doc.as_object() {
        for (name, subschema) in properties {
            if let Some(member) = object.get(name) {
                validate_at(root, subschema, member, errors, &format!("{path}.{name}"));
            }
        }
    }
}

/// `additionalProperties`: each member that the sibling `properties` does
/// not name validates against this schema.
fn apply_additional(
    root: &Value,
    keywords: &Map<String, Value>,
    additional: &Value,
    doc: &Value,
    errors: &mut Vec<String>,
    path: &str,
) {
    let Some(object) = doc.as_object() else {
        return;
    };
    let named = keywords.get("properties").and_then(Value::as_object);
    for (name, member) in object {
        if !named.is_some_and(|named| named.contains_key(name)) {
            validate_at(root, additional, member, errors, &format!("{path}.{name}"));
        }
    }
}

/// Whether the value matches a `type` that names one type. `None` for a
/// `type` that names no type this schema uses.
fn type_matches(expected: &Value, doc: &Value) -> Option<bool> {
    let matches = match expected.as_str()? {
        "object" => doc.is_object(),
        "array" => doc.is_array(),
        "string" => doc.is_string(),
        "boolean" => doc.is_boolean(),
        "integer" => doc.is_i64() || doc.is_u64(),
        "number" => doc.is_number(),
        "null" => doc.is_null(),
        _ => return None,
    };
    Some(matches)
}

/// Resolves `#/$defs/<name>` against the schema root. Anything else is
/// unresolvable — this schema references only within itself.
fn resolve_ref<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    let name = reference.strip_prefix("#/$defs/")?;
    root.get("$defs")?.get(name)
}

/// The year, month and day of an RFC 3339 `full-date` (`YYYY-MM-DD`,
/// RFC 3339 §5.6), whose day exists in its month (§5.7).
pub(crate) fn full_date(text: &str) -> Option<(i64, u32, u32)> {
    let mut parts = text.split('-');
    let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
    let digits =
        |part: &str, len: usize| part.len() == len && part.bytes().all(|b| b.is_ascii_digit());
    if parts.next().is_some() || !digits(year, 4) || !digits(month, 2) || !digits(day, 2) {
        return None;
    }
    let (year, month, day): (i64, u32, u32) =
        (year.parse().ok()?, month.parse().ok()?, day.parse().ok()?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (1..=days_in_month)
        .contains(&day)
        .then_some((year, month, day))
}
