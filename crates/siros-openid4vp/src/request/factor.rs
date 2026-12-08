//! The factoring of a family of sets into independent choices: the finest partition of its
//! positions over which the family is a product. The common refinement of two such partitions
//! is one, so the finest partition is unique.

use rustc_hash::FxHashSet;

use super::sets::{Position, Set};

/// The distinct intersections of the family's sets with `block`, in order of first appearance.
#[must_use]
pub fn project<P: Position>(family: &[Set<P>], block: Set<P>) -> Vec<Set<P>> {
    let mut out: Vec<Set<P>> = Vec::new();
    for set in family {
        let part = set.intersection(block);
        if !out.contains(&part) {
            out.push(part);
        }
    }
    out
}

/// The finest partition of the family's positions over which the family is a product, its
/// blocks in `order` of their first position; a position `order` lacks comes after, in index
/// order.
///
/// The positions join one at a time, in that order. The finest partition of the positions so far
/// keeps each block the new position does not need, and merges the others with it. The block
/// sets that may merge are closed under supersets and intersections, so dropping each block the
/// product does not need leaves the least one. A test counts distinct projections, so the work is
/// O(n² × |family|) for n positions.
#[must_use]
pub fn factor<P: Position>(family: &[Set<P>], order: &[P]) -> Vec<Set<P>> {
    let present = family.iter().fold(Set::empty(), |all, set| all.union(*set));
    let mut positions: Vec<P> = Vec::new();
    let mut listed = Set::empty();
    for position in order
        .iter()
        .copied()
        .chain(present.iter())
        .filter(|p| present.contains(*p))
    {
        if !listed.contains(position) {
            listed = listed.with(position);
            positions.push(position);
        }
    }
    // Each block with the rank of its first position.
    let mut blocks: Vec<(usize, Set<P>)> = Vec::new();
    let mut joined = Set::empty();
    for (rank, &position) in positions.iter().enumerate() {
        joined = joined.with(position);
        let whole = distinct(family, joined);
        let mut merged = joined;
        let mut first = rank;
        let mut kept = Vec::new();
        for (block_first, block) in blocks {
            let fewer = merged.difference(block);
            if splits_at(family, fewer, joined.difference(fewer), whole) {
                merged = fewer;
                kept.push((block_first, block));
            } else {
                first = first.min(block_first);
            }
        }
        kept.push((first, merged));
        blocks = kept;
    }
    blocks.sort_unstable_by_key(|(first, _)| *first);
    blocks.into_iter().map(|(_, block)| block).collect()
}

/// The number of distinct intersections of the family's sets with `block`.
fn distinct<P: Position>(family: &[Set<P>], block: Set<P>) -> usize {
    family
        .iter()
        .map(|set| set.intersection(block))
        .collect::<FxHashSet<_>>()
        .len()
}

/// Whether the family's projection on `block` ∪ `rest`, of `whole` distinct sets, is the product
/// of its projections on the disjoint `block` and `rest`. The projection lies inside that
/// product, so equal sizes make them equal.
fn splits_at<P: Position>(family: &[Set<P>], block: Set<P>, rest: Set<P>, whole: usize) -> bool {
    distinct(family, block).checked_mul(distinct(family, rest)) == Some(whole)
}
