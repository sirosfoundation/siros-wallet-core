//! Request and presentation cases share the draft's query and metadata syntax.

use std::{fs, path::Path};

use serde_json::Value;

pub fn cases(directory: &str) -> impl Iterator<Item = (String, Value)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(directory);
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "no vector in {}", dir.display());
    paths.into_iter().map(|path| {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let mut case: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        // Raw request members that are not JSON read as null. Keep vp_token_text
        // verbatim so its duplicate-member and malformed-JSON cases reach the parser.
        for key in ["query", "client_metadata"] {
            if let Some(text) = case[format!("{key}_text")].as_str() {
                case[key] = serde_json::from_str(text).unwrap_or(Value::Null);
            }
        }
        (name, case)
    })
}
