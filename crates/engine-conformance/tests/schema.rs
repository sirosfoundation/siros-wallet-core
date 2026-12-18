//! The validator's own proof. Each keyword applies beside its siblings
//! (JSON Schema 2020-12 Core §7.7.1.1): one violation per keyword is
//! refused, and a conforming document passes. The schema has the shape of
//! `vector-schema.json`: a top-level `oneOf` beside `required`,
//! `properties` and `additionalProperties`.

use engine_conformance::schema::validate;
use serde_json::{json, Value};

fn schema() -> Value {
    json!({
        "type": "object",
        "required": ["id"],
        "properties": {
            "id": { "type": "string", "pattern": "^[a-z]+$" },
            "kind": { "const": "vector" },
            "tags": { "type": "array", "items": { "type": "string" }, "uniqueItems": true },
            "script": { "type": "array", "minItems": 1 },
            "input": { "type": "object" }
        },
        "additionalProperties": false,
        "oneOf": [
            { "required": ["script"], "properties": { "input": false } },
            { "required": ["input"], "properties": { "script": false } }
        ]
    })
}

fn document() -> Value {
    json!({ "id": "abc", "kind": "vector", "tags": ["a", "b"], "script": [1] })
}

#[test]
fn a_conforming_document_passes() {
    validate(&schema(), &document()).expect("a conforming document passes");
}

#[test]
fn each_keyword_refuses_its_violation() {
    type Change = fn(&mut Value, &mut Value);
    // The keyword, the change that violates it, and the error it gives.
    let rows: [(&str, Change, &str); 7] = [
        (
            "required",
            |_, doc| {
                doc.as_object_mut().map(|object| object.remove("id"));
            },
            ": missing required member \"id\"",
        ),
        (
            "properties",
            |_, doc| doc["id"] = json!("ABC"),
            ".id: \"ABC\" does not match",
        ),
        (
            "additionalProperties",
            |_, doc| doc["extra"] = json!(1),
            ".extra: the schema allows no value here",
        ),
        (
            "const",
            |_, doc| doc["kind"] = json!("other"),
            ".kind: \"other\" is not the constant \"vector\"",
        ),
        (
            "uniqueItems",
            |_, doc| doc["tags"] = json!(["a", "a"]),
            ".tags[1]: \"a\" repeats an earlier item",
        ),
        (
            "oneOf",
            |_, doc| doc["input"] = json!({}),
            ": matches 0 of 2 oneOf branches",
        ),
        (
            "an unimplemented keyword",
            |schema, _| schema["properties"]["id"]["minLength"] = json!(1),
            ".id: the validator does not implement the schema keyword \"minLength\"",
        ),
    ];
    for (keyword, change, expected) in rows {
        let (mut schema, mut doc) = (schema(), document());
        change(&mut schema, &mut doc);
        let errors = validate(&schema, &doc).expect_err(keyword);
        assert!(
            errors.iter().any(|error| error.starts_with(expected)),
            "{keyword}: the errors hold {expected:?}: {errors:?}"
        );
    }
}
