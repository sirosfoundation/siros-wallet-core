//! Names a Verifier chooses, sorted once. A lookup then takes one binary search.
//! A hash table without a secret key spends quadratic effort on chosen names (RFC 8949 §10), and
//! rustc-hash takes no key. std's keyed `RandomState` reads WASI `random_get`, which the
//! matcher's host lacks (design doc §10.7, `clippy.toml`).

/// Names with their positions, sorted by name, then position.
#[derive(Debug, Clone, Default)]
pub(crate) struct NameIndex<'n>(Vec<(&'n str, usize)>);

impl<'n> NameIndex<'n> {
    /// The index of `names`, each at its position. The sort takes O(n log n) comparisons
    /// ([`slice::sort_unstable`]).
    pub(crate) fn new(names: impl IntoIterator<Item = (usize, &'n str)>) -> Self {
        let mut sorted: Vec<(&'n str, usize)> = names
            .into_iter()
            .map(|(position, name)| (name, position))
            .collect();
        sorted.sort_unstable();
        Self(sorted)
    }

    /// The position of the first name that repeats an earlier one, reading in position order.
    pub(crate) fn first_repeat(&self) -> Option<usize> {
        self.0
            .windows(2)
            .filter_map(|pair| match pair {
                [(name, _), (again, position)] if name == again => Some(*position),
                _ => None,
            })
            .min()
    }

    /// The first position of the name: one binary search, about `log2 n` comparisons.
    pub(crate) fn position(&self, name: &str) -> Option<usize> {
        let at = self.0.partition_point(|(known, _)| *known < name);
        match self.0.get(at) {
            Some((known, position)) if *known == name => Some(*position),
            _ => None,
        }
    }
}
