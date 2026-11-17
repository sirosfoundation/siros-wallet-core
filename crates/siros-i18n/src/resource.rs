//! A module's source: a siros-syntax source (the W3C i18n-discuss message resource syntax) that
//! names its locale in `@locale` metadata, and its text direction in `@dir` metadata when it is
//! known. A context gives each `[tables]`, `[schemas.<name>]` and `[formats.<name>]` section to
//! its schemas and formats, each section a formatter reads to that formatter, and reads every
//! other section's settings as messages, each under its section's name and a dot.

use siros_syntax::source::{Section, Source};

use crate::error::{LoadError, SyntaxRule};
use crate::formatter::Direction;
use crate::locale::LocaleTag;

/// A module's source, parsed: its locale, its direction and its sections, in source order.
#[derive(Debug)]
pub(crate) struct Resource<'s> {
    pub(crate) locale: Option<LocaleTag>,
    pub(crate) direction: Direction,
    pub(crate) sections: Vec<Section<'s>>,
}

/// Parses the module source `text`.
pub(crate) fn parse(text: &str) -> Result<Resource<'_>, LoadError> {
    let refuse = |line: usize, rule: SyntaxRule| LoadError::Syntax { line, rule };
    let source = Source::parse(text).map_err(|error| refuse(error.line, error.rule.into()))?;
    let mut locale: Option<LocaleTag> = None;
    let mut direction: Option<Direction> = None;
    for metadata in source.metadata {
        match &*metadata.key {
            "locale" if locale.is_none() => {
                let tag = LocaleTag::parse(&metadata.text).map_err(|_| {
                    let tag = metadata.text.to_string();
                    refuse(metadata.line, SyntaxRule::Tag { tag })
                })?;
                locale = Some(tag);
            }
            "dir" if direction.is_none() => {
                direction = Some(match &*metadata.text {
                    "ltr" => Direction::Ltr,
                    "rtl" => Direction::Rtl,
                    _ => {
                        let direction = metadata.text.into_owned();
                        return Err(refuse(metadata.line, SyntaxRule::Direction { direction }));
                    }
                });
            }
            _ => {
                let name = metadata.key.into_owned();
                return Err(refuse(metadata.line, SyntaxRule::Metadata { name }));
            }
        }
    }
    Ok(Resource {
        locale,
        direction: direction.unwrap_or(Direction::Unknown),
        sections: source.sections,
    })
}
