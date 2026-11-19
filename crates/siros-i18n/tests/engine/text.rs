//! A resolved text: its placeholders isolated by MF2's Default Bidi Strategy, and its spans
//! styled by its markup.

use siros_i18n::{
    Bidi, CatalogError, Context, Functions, ResolveError, Span, Style, Styles, Undecoded, Window,
};

use crate::Given;

/// MF2's Default Bidi Strategy (spec/formatting.md, "Handling Bidirectional Text"): a value of
/// unknown direction, as `:string`'s are, stands between U+2068 and U+2069 in a message of any
/// direction, and alone under `Bidi::None`.
#[test]
fn placeholders_isolate_by_the_default_bidi_strategy() {
    let context = |dir: &str, bidi: Bidi| {
        Context::builder()
            .bidi(bidi)
            .build()
            .module(&format!("@locale en\n{dir}---\nstring = {{$x}}\n"))
            .expect("the module loads")
    };
    let cases = [
        (context("@dir ltr\n", Bidi::Default), "\u{2068}5\u{2069}"),
        (context("@dir rtl\n", Bidi::Default), "\u{2068}5\u{2069}"),
        (context("", Bidi::Default), "\u{2068}5\u{2069}"),
        (context("@dir rtl\n", Bidi::None), "5"),
    ];
    for (context, expected) in cases {
        let text = context
            .resolve(&Given::with("string", "x", "5"))
            .expect("a text");
        assert_eq!(text.to_string(), expected);
    }
}

/// Markup opens and closes a style; adjacent text of one style set is one span, and a text
/// without characters is none.
#[test]
fn markup_styles_the_spans() {
    let body = "styled = {#strong}a{/strong}{#strong}b{/strong}{#emphasis}{/emphasis}c\
                {#strong}{#underline}d{/underline}{/strong}";
    let context = Context::new()
        .module(&format!("@locale en\n---\n{body}\n"))
        .expect("the module loads");
    let text = context.resolve(&Given::bare("styled")).expect("a text");
    let span = |text: &str, styles: &[Style]| Span {
        text: text.to_owned(),
        styles: styles
            .iter()
            .fold(Styles::empty(), |set, &style| set.with(style)),
    };
    assert_eq!(
        text.spans(),
        [
            span("ab", &[Style::Strong]),
            span("c", &[]),
            span("d", &[Style::Strong, Style::Underline]),
        ]
    );
    assert_eq!(text.to_string(), "abcd");
}

/// A catalog's message whose markup opens a style open already, closes another than the
/// innermost, or leaves one open breaks the encoding's order rule, which resolving the message
/// reports; the catalog as written resolves. The message names an argument, so the catalog holds
/// its pattern.
#[test]
fn a_catalog_refuses_markup_that_does_not_nest() {
    let context = Context::new()
        .module("@locale en\n---\nstyled = {$x}{#strong}{#emphasis}MARKUP{/emphasis}{/strong}\n")
        .expect("the module loads");
    let message = Given::with("styled", "x", "1");
    let written = context.compile(&[]).expect("the context compiles");
    let text = written
        .windows(6)
        .position(|bytes| bytes == b"MARKUP")
        .expect("the message's text");
    // Open strong, open emphasis, the text (tag 0, its length 6), close emphasis, close strong.
    let opens = text - 6;
    let closes = text + 6;
    assert_eq!(written.get(opens..text), Some(&[2, 0, 2, 1, 0, 6][..]));
    assert_eq!(written.get(closes..closes + 4), Some(&[3, 1, 3, 0][..]));
    let resolved = |blob: &[u8]| {
        Context::open(Window::whole(&blob).expect("a window"), Functions::new())
            .expect("the catalog opens")
            .resolve(&message)
    };
    assert_eq!(
        resolved(&written).map(|text| text.to_string()).ok(),
        Some("\u{2068}1\u{2069}MARKUP".to_owned())
    );
    let edits: [&[(usize, u8)]; 3] = [
        // Open strong twice.
        &[(opens + 3, 0), (closes + 1, 0)],
        // Close strong inside emphasis.
        &[(closes + 1, 0), (closes + 3, 1)],
        // Open underline in place of closing strong.
        &[(closes + 2, 2), (closes + 3, 2)],
    ];
    for edit in edits {
        let mut blob = written.clone();
        for &(at, byte) in edit {
            *blob.get_mut(at).expect("a byte of the catalog") = byte;
        }
        assert!(
            matches!(
                resolved(&blob),
                Err(ResolveError::Catalog {
                    cause: CatalogError::Undecoded {
                        rule: Undecoded::Order,
                        ..
                    },
                    ..
                })
            ),
            "{edit:?}: {:?}",
            resolved(&blob)
        );
    }
}
