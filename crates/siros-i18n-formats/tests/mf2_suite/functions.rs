//! `:test:function`, `:test:select` and `:test:format`, the functions the suite's README
//! defines for its cases.

use siros_i18n::{
    Direction, Formatter, FunctionId, Load, Operand, OptionValue, Refusal, Refused, Resolved,
    Selection, Setting, Undecoded,
};
use siros_syntax::Field;

/// `:test:function`, `:test:select` and `:test:format`, as the suite's README defines them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TestFunctions;

const NAMES: [&str; 3] = ["test:function", "test:select", "test:format"];

/// A `:test:*` call's state: its input, its decimal places, and where it fails.
struct State {
    input: String,
    places: u8,
    fails_format: bool,
    fails_select: bool,
}

impl State {
    /// The value of the input.
    fn number(&self) -> f64 {
        self.input.parse().unwrap_or(f64::NAN)
    }

    /// The options a resolved value carries.
    fn options(&self) -> Vec<(String, String)> {
        let fails = match (self.fails_format, self.fails_select) {
            (true, true) => "always",
            (true, false) => "format",
            (false, true) => "select",
            (false, false) => "never",
        };
        vec![
            ("decimalPlaces".to_owned(), self.places.to_string()),
            ("fails".to_owned(), fails.to_owned()),
        ]
    }
}

impl TestFunctions {
    /// The state of a call: the operand's input, and its options, those its value carries
    /// under the call's own.
    fn state(operand: Operand<'_>, own: &[(&str, &str)]) -> Result<State, Refusal> {
        let input = match operand.value {
            Field::Text(text) => text.to_owned(),
            Field::Number(number) => number.written().to_owned(),
            Field::Int(value) => value.to_string(),
        };
        if !number_literal(&input) {
            return Err(Refusal::Operand);
        }
        let mut state = State {
            input,
            places: 0,
            fails_format: false,
            fails_select: false,
        };
        for &(name, text) in operand.options.iter().chain(own) {
            let bad = || Refusal::Option {
                option: name.to_owned(),
            };
            match name {
                "decimalPlaces" => {
                    state.places = match text {
                        "0" => 0,
                        "1" => 1,
                        _ => return Err(bad()),
                    };
                }
                "fails" => {
                    (state.fails_format, state.fails_select) = match text {
                        "always" => (true, true),
                        "format" => (true, false),
                        "select" => (false, true),
                        "never" => (false, false),
                        _ => return Err(bad()),
                    };
                }
                _ => {}
            }
        }
        Ok(state)
    }
}

/// MF2's `number-literal`.
fn number_literal(text: &str) -> bool {
    let rest = text.strip_prefix('-').unwrap_or(text);
    let (int, rest) = rest.split_at(
        rest.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len()),
    );
    if int.is_empty() || (int.len() > 1 && int.starts_with('0')) {
        return false;
    }
    let rest = match rest.strip_prefix('.') {
        Some(fraction) => {
            let end = fraction
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(fraction.len());
            if end == 0 {
                return false;
            }
            &fraction[end..]
        }
        None => rest,
    };
    match rest.strip_prefix(['e', 'E']) {
        Some(exponent) => {
            let digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        }
        None => rest.is_empty(),
    }
}

impl Load for TestFunctions {
    fn load(
        &mut self,
        _: &str,
        _: &[Setting<'_>],
        _: Direction,
    ) -> Result<(), siros_i18n::FormatRule> {
        Ok(())
    }

    fn state(&self) -> Vec<u8> {
        Vec::new()
    }
}

impl Formatter for TestFunctions {
    fn reads(&self, _section: &str) -> bool {
        false
    }

    fn restore(&mut self, state: &[u8]) -> Result<(), Undecoded> {
        if state.is_empty() {
            Ok(())
        } else {
            Err(Undecoded::Trailing)
        }
    }

    fn function(&self, name: &str) -> Option<FunctionId> {
        let at = NAMES.iter().position(|held| *held == name)?;
        Some(FunctionId(u32::try_from(at).ok()?))
    }

    fn option(&self, _: FunctionId, name: &str, value: OptionValue<'_>) -> Result<(), Refused> {
        let bad = || -> Refused {
            Refusal::Option {
                option: name.to_owned(),
            }
            .into()
        };
        match (name, value.text()) {
            ("decimalPlaces", Some("0" | "1") | None) => Ok(()),
            ("decimalPlaces", Some(_)) => Err(bad()),
            ("fails", Some("never" | "select" | "format" | "always") | None) => Ok(()),
            ("fails", Some(_)) => Err(bad()),
            _ => Ok(()),
        }
    }

    fn literal(&self, _: FunctionId, text: &str) -> Result<(), Refusal> {
        if number_literal(text) {
            Ok(())
        } else {
            Err(Refusal::Operand)
        }
    }

    fn key(&self, _: FunctionId, _: &str) -> Result<(), Refusal> {
        Ok(())
    }

    fn selects(&self, function: FunctionId) -> bool {
        function.0 != 2
    }

    fn resolve(
        &self,
        _: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
    ) -> Result<Resolved, Refusal> {
        let state = Self::state(operand, options)?;
        Ok(Resolved::new(state.input.clone(), state.options()))
    }

    fn format(
        &self,
        function: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
        out: &mut String,
    ) -> Result<Direction, Refused> {
        let state = Self::state(operand, options)?;
        if function.0 == 1 || state.fails_format {
            return Err(Refusal::Option {
                option: "fails".to_owned(),
            }
            .into());
        }
        let input = state.number();
        if input < 0.0 {
            out.push('-');
        }
        let magnitude = input.abs();
        out.push_str(&magnitude.floor().to_string());
        if state.places == 1 {
            let tenth = ((magnitude - magnitude.floor()) * 10.0).floor();
            out.push('.');
            out.push_str(&tenth.to_string());
        }
        Ok(Direction::Unknown)
    }

    fn select(
        &self,
        function: FunctionId,
        operand: Operand<'_>,
        options: &[(&str, &str)],
    ) -> Result<Selection<'_>, Refused> {
        let state = Self::state(operand, options)?;
        if function.0 == 2 || state.fails_select {
            return Err(Refusal::Selector.into());
        }
        let input = state.number();
        Ok(if input == 1.0 && state.places == 1 {
            Selection::new("1.0".to_owned(), Some("1"))
        } else if input == 1.0 {
            Selection::new("1".to_owned(), None)
        } else {
            Selection::new("\u{0}".to_owned(), None)
        })
    }
}
