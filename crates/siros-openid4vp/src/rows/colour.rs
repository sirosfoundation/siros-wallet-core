//! A card's colour: a numerical colour value of CSS Color Module Level 3 (§4.2). OpenID4VCI 1.0
//! §12.2.4 names these values for a display entry's `background_color` and `text_color`. SD-JWT
//! VC §8.1.1 names an RGB colour value (§4.2.1), which is one of them.

use siros_explain::Explain;

use crate::json::Node;

/// An sRGB colour with its opacity. Only [`Colour::parse`] and [`Colour::of`] make one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Colour {
    red: u8,
    green: u8,
    blue: u8,
    alpha: u8,
}

/// Why a display entry's colour is no numerical colour value of CSS Color Module Level 3 (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error, Explain)]
pub enum NotColour {
    /// The member is no string (OpenID4VCI 1.0 §12.2.4).
    #[error("the colour is no string")]
    #[explain(id = "colour.not_string")]
    NotString,
    /// The text after `#` is other than three or six hexadecimal digits (§4.2.1).
    #[error("the text after `#` is other than three or six hexadecimal digits")]
    #[explain(id = "colour.hexadecimal")]
    Hexadecimal,
    /// The text is no `transparent` and starts with no `#`. It has no `(`, or it does not end
    /// with `)`.
    #[error("the text has no `(`, or does not end with `)`")]
    #[explain(id = "colour.notation")]
    Notation,
    /// The function is none of `rgb`, `rgba`, `hsl` and `hsla` with its number of arguments.
    #[error(
        "the function is none of `rgb`, `rgba`, `hsl` and `hsla` with its number of arguments; it \
         has {arguments}"
    )]
    #[explain(id = "colour.function")]
    Function {
        /// The number of arguments it has.
        arguments: usize,
    },
    /// An argument is no `<integer>`, `<number>` or `<percentage>` as its place takes.
    #[error(
        "the argument at position {position} is no `<integer>`, `<number>` or `<percentage>` as \
         its place takes"
    )]
    #[explain(id = "colour.argument")]
    Argument {
        /// The argument's position, from 0.
        position: usize,
    },
}

impl Colour {
    /// `transparent`: transparent black, rgba(0,0,0,0) (§4.2.3).
    const TRANSPARENT: Self = Self {
        red: 0,
        green: 0,
        blue: 0,
        alpha: 0,
    };

    /// The colour of a numerical colour value: `#rgb`, `#rrggbb`, `rgb()`, `rgba()`,
    /// `transparent`, `hsl()` or `hsla()` (§4.2.1 to §4.2.5). The keyword and a function's name
    /// read in any ASCII case (CSS 2.1 §4.1.3). CSS white space may surround the value and each
    /// argument: space, tab, line feed, carriage return and form feed (CSS 2.1 §4.1.1). Components
    /// outside their range are clipped to it, as §4.2 requires.
    ///
    /// # Errors
    ///
    /// [`NotColour`]: the text is of none of these forms.
    pub fn parse(text: &str) -> Result<Self, NotColour> {
        let text = css_trim(text);
        if text.eq_ignore_ascii_case("transparent") {
            return Ok(Self::TRANSPARENT);
        }
        match text.strip_prefix('#') {
            Some(hex) => hexadecimal(hex),
            None => functional(text),
        }
    }

    /// The colour of a display entry's member.
    ///
    /// # Errors
    ///
    /// [`NotColour`]: the member is no string, or no numerical colour value.
    pub fn of(member: &Node<'_>) -> Result<Self, NotColour> {
        member
            .as_str()
            .ok_or(NotColour::NotString)
            .and_then(Self::parse)
    }

    /// The red component.
    #[must_use]
    pub const fn red(&self) -> u8 {
        self.red
    }

    /// The green component.
    #[must_use]
    pub const fn green(&self) -> u8 {
        self.green
    }

    /// The blue component.
    #[must_use]
    pub const fn blue(&self) -> u8 {
        self.blue
    }

    /// The opacity, from 0 (transparent) to 255 (opaque).
    #[must_use]
    pub const fn alpha(&self) -> u8 {
        self.alpha
    }
}

/// `text` without the CSS white space around it (CSS 2.1 §4.1.1).
fn css_trim(text: &str) -> &str {
    text.trim_matches([' ', '\t', '\n', '\r', '\u{c}'])
}

const fn opaque(red: u8, green: u8, blue: u8) -> Colour {
    Colour {
        red,
        green,
        blue,
        alpha: u8::MAX,
    }
}

/// `#rgb`, each digit repeated, or `#rrggbb` (§4.2.1).
fn hexadecimal(hex: &str) -> Result<Colour, NotColour> {
    let digits = hex
        .chars()
        .map(|digit| {
            digit
                .to_digit(16)
                .and_then(|value| u8::try_from(value).ok())
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or(NotColour::Hexadecimal)?;
    match digits.as_slice() {
        [r, g, b] => Ok(opaque(r * 17, g * 17, b * 17)),
        [r1, r2, g1, g2, b1, b2] => Ok(opaque(r1 * 16 + r2, g1 * 16 + g2, b1 * 16 + b2)),
        _ => Err(NotColour::Hexadecimal),
    }
}

/// `rgb(…)`, `rgba(…)`, `hsl(…)` or `hsla(…)`, the name in any ASCII case.
fn functional(text: &str) -> Result<Colour, NotColour> {
    let (name, rest) = text.split_once('(').ok_or(NotColour::Notation)?;
    let inner = rest.strip_suffix(')').ok_or(NotColour::Notation)?;
    let args: Vec<&str> = inner.split(',').map(css_trim).collect();
    let (colour, alpha) = match (name.to_ascii_lowercase().as_str(), args.as_slice()) {
        ("rgb", [r, g, b]) => (rgb([r, g, b])?, None),
        ("rgba", [r, g, b, a]) => (rgb([r, g, b])?, Some(*a)),
        ("hsl", [h, s, l]) => (hsl(h, s, l)?, None),
        ("hsla", [h, s, l, a]) => (hsl(h, s, l)?, Some(*a)),
        _ => {
            return Err(NotColour::Function {
                arguments: args.len(),
            });
        }
    };
    let alpha = match alpha {
        None => u8::MAX,
        Some(a) => channel(number(a, 3)?.clamp(0.0, 1.0)),
    };
    Ok(Colour { alpha, ..colour })
}

/// Three integers, or three percentages (§4.2.1).
fn rgb(parts: [&str; 3]) -> Result<Colour, NotColour> {
    let percentages = parts.iter().all(|part| part.ends_with('%'));
    let mut values = [0u8; 3];
    for (position, (part, value)) in parts.iter().zip(&mut values).enumerate() {
        let component = if percentages {
            percentage(part, position)?.clamp(0.0, 1.0) * 255.0
        } else {
            integer(part, position)?.clamp(0.0, 255.0)
        };
        *value = rounded(component);
    }
    let [r, g, b] = values;
    Ok(opaque(r, g, b))
}

/// A hue in degrees, then saturation and lightness as percentages (§4.2.4).
fn hsl(h: &str, s: &str, l: &str) -> Result<Colour, NotColour> {
    let hue = number(h, 0)?;
    let saturation = percentage(s, 1)?.clamp(0.0, 1.0);
    let lightness = percentage(l, 2)?.clamp(0.0, 1.0);
    // §4.2.4's HSL-to-RGB conversion, the hue in degrees.
    let m2 = if lightness <= 0.5 {
        lightness * (saturation + 1.0)
    } else {
        lightness + saturation - lightness * saturation
    };
    let m1 = lightness * 2.0 - m2;
    let component = |h: f64| channel(hue_to_rgb(m1, m2, h));
    Ok(opaque(
        component(hue + 120.0),
        component(hue),
        component(hue - 120.0),
    ))
}

fn hue_to_rgb(m1: f64, m2: f64, degrees: f64) -> f64 {
    let h = degrees.rem_euclid(360.0);
    if h < 60.0 {
        m1 + (m2 - m1) * h / 60.0
    } else if h < 180.0 {
        m2
    } else if h < 240.0 {
        m1 + (m2 - m1) * (240.0 - h) / 60.0
    } else {
        m1
    }
}

/// `value` of 0 to 1 as 0 to 255.
fn channel(value: f64) -> u8 {
    rounded(value * 255.0)
}

/// `value` of 0 to 255, to the nearest integer.
fn rounded(value: f64) -> u8 {
    // The value is clamped to 0 to 255 first, so the conversion is exact.
    value.round().clamp(0.0, 255.0) as u8
}

/// The value of `text`, the argument at `position`, when `valid` holds of its digits.
fn value(text: &str, position: usize, valid: bool) -> Result<f64, NotColour> {
    let refused = NotColour::Argument { position };
    if !valid {
        return Err(refused);
    }
    text.parse().map_err(|_| refused)
}

/// A CSS 2.1 `<integer>` (§4.3.1), the argument at `position`: an optional sign and decimal
/// digits.
fn integer(text: &str, position: usize) -> Result<f64, NotColour> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let valid = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    value(text, position, valid)
}

/// A CSS 2.1 `<number>` (§4.3.1), the argument at `position`: an optional sign, digits, and an
/// optional fraction with at least one digit after the point.
fn number(text: &str, position: usize) -> Result<f64, NotColour> {
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, "1"));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let valid = !unsigned.is_empty() && digits(whole) && !fraction.is_empty() && digits(fraction);
    value(text, position, valid)
}

/// A CSS 2.1 `<percentage>` (§4.3.3), the argument at `position`, as a fraction of one.
fn percentage(text: &str, position: usize) -> Result<f64, NotColour> {
    let number_text = text
        .strip_suffix('%')
        .ok_or(NotColour::Argument { position })?;
    number(number_text, position).map(|p| p / 100.0)
}
