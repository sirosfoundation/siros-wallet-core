//! A deployment setting's value, read from the name a configuration gives it. A name the setting
//! does not define refuses, and the refusal names the accepted values, so a misspelt policy never
//! runs as another. The Go engine refuses an unknown value at startup as well
//! (`config.go:2900-2905`).

/// A configured name that names no value of its setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{setting} names no value of its setting: {value:?}; the accepted values are {}",
    .accepted.join(", ")
)]
pub struct UnknownSetting {
    /// The setting, as the configuration names it.
    pub setting: &'static str,
    /// The name the configuration gives.
    pub value: String,
    /// The names the setting accepts, in its table's order.
    pub accepted: Vec<&'static str>,
}

impl UnknownSetting {
    /// The value that `names` gives `value`, for the setting named `setting`.
    ///
    /// # Errors
    ///
    /// [`UnknownSetting`] when `names` gives `value` no value.
    pub fn lookup<T: Copy>(
        setting: &'static str,
        names: &[(&'static str, T)],
        value: &str,
    ) -> Result<T, Self> {
        names
            .iter()
            .find(|(name, _)| *name == value)
            .map(|(_, named)| *named)
            .ok_or_else(|| Self {
                setting,
                value: value.to_owned(),
                accepted: names.iter().map(|(name, _)| *name).collect(),
            })
    }
}
