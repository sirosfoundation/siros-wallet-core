//! Branch coverage of the generated cases.

use rustc_hash::FxHashMap;

#[derive(Default)]
pub struct Tally(FxHashMap<String, usize>);

impl Tally {
    pub fn add(&mut self, name: impl Into<String>) {
        self.add_many(name, 1);
    }

    pub fn add_many(&mut self, name: impl Into<String>, by: usize) {
        *self.0.entry(name.into()).or_default() += by;
    }

    pub fn assert_coverage(&self, branches: &[&str]) {
        for (name, count) in &self.0 {
            println!("{count:>7} {name}");
        }
        let missing: Vec<_> = branches
            .iter()
            .copied()
            .filter(|&branch| self.0.get(branch).copied().unwrap_or_default() == 0)
            .collect();
        assert!(missing.is_empty(), "no case reached {missing:?}");
    }
}
