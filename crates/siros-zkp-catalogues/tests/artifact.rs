//! The circuit sources (`zkp_req`, Section 4.3; `systems/longfellow-nym_auth-0.7-item.md`,
//! Section 8): an app checks an artifact's size and SHA-256 against the pin before use, and
//! refuses one that does not match. The pin is FIPS 180-4's first SHA-256 example, `"abc"`.
//!
//! One table: each row configures a store and the mirrors, and states the answer, the loader
//! calls, the evictions and the writes.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::cell::Cell;
use std::future::{ready, Ready};

use siros_zkp_catalogues::artifact::{
    ArtifactPin, CircuitSource, CircuitStore, Pinned, Sources, Unobtained,
};

/// FIPS 180-4, Appendix B.1: SHA-256("abc").
static ABC: ArtifactPin = ArtifactPin {
    name: "abc",
    len: 3,
    sha256: [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ],
};

/// A source that answers at once with what it holds.
struct Held {
    copy: Cell<Option<Vec<u8>>>,
    asked: Cell<usize>,
    evicted: Cell<usize>,
    kept: Cell<usize>,
}

impl Held {
    fn new(copy: Option<&[u8]>) -> Self {
        Self {
            copy: Cell::new(copy.map(<[u8]>::to_vec)),
            asked: Cell::new(0),
            evicted: Cell::new(0),
            kept: Cell::new(0),
        }
    }
}

impl CircuitSource for Held {
    type Obtained<'a> = Ready<Result<Vec<u8>, Unobtained>>;

    fn obtain<'a>(&'a self, _pin: &'static ArtifactPin) -> Self::Obtained<'a> {
        self.asked.set(self.asked.get() + 1);
        let copy = self.copy.take();
        self.copy.set(copy.clone());
        ready(copy.ok_or(Unobtained::Absent))
    }
}

impl CircuitStore for Held {
    type Kept<'a> = Ready<Result<(), Unobtained>>;
    type Evicted<'a> = Ready<Result<(), Unobtained>>;

    fn keep<'a>(&'a self, pinned: &'a Pinned) -> Self::Kept<'a> {
        self.kept.set(self.kept.get() + 1);
        self.copy.set(Some(pinned.bytes().to_vec()));
        ready(Ok(()))
    }

    fn evict<'a>(&'a self, _pin: &'static ArtifactPin) -> Self::Evicted<'a> {
        self.evicted.set(self.evicted.get() + 1);
        self.copy.set(None);
        ready(Ok(()))
    }
}

struct Row {
    name: &'static str,
    stored: Option<Option<&'static [u8]>>,
    mirrors: &'static [Option<&'static [u8]>],
    answer: Result<(), Unobtained>,
    loads: usize,
    evicted: usize,
    kept: usize,
}

#[test]
fn sources_give_only_pinned_bytes() {
    let rows = [
        Row {
            name: "the stored copy matches",
            stored: Some(Some(b"abc")),
            mirrors: &[Some(b"abc")],
            answer: Ok(()),
            loads: 1,
            evicted: 0,
            kept: 0,
        },
        Row {
            name: "one flipped byte in the only copy",
            stored: Some(Some(b"abd")),
            mirrors: &[],
            answer: Err(Unobtained::Pin),
            loads: 0,
            evicted: 1,
            kept: 0,
        },
        Row {
            name: "a copy of another size",
            stored: None,
            mirrors: &[Some(b"abcd")],
            answer: Err(Unobtained::Size { len: 4 }),
            loads: 0,
            evicted: 0,
            kept: 0,
        },
        Row {
            name: "a flipped stored copy is evicted and the mirror's kept",
            stored: Some(Some(b"abd")),
            mirrors: &[Some(b"abc")],
            answer: Ok(()),
            loads: 1,
            evicted: 1,
            kept: 1,
        },
        Row {
            name: "no stored copy: the second mirror's",
            stored: Some(None),
            mirrors: &[Some(b"xyz"), Some(b"abc")],
            answer: Ok(()),
            loads: 1,
            evicted: 0,
            kept: 1,
        },
        Row {
            name: "no source holds it",
            stored: Some(None),
            mirrors: &[None],
            answer: Err(Unobtained::Absent),
            loads: 0,
            evicted: 0,
            kept: 0,
        },
    ];
    for row in rows {
        let store = row.stored.map(Held::new);
        let mirrors: Vec<Held> = row.mirrors.iter().map(|copy| Held::new(*copy)).collect();
        let sources = Sources::new(store.as_ref(), mirrors.iter().collect());
        let loads = Cell::new(0);
        let answer = sources.obtain_now(&ABC).map(|pinned| {
            assert_eq!(pinned.bytes(), b"abc", "{}", row.name);
            loads.set(loads.get() + 1);
        });
        assert_eq!(answer, row.answer, "{}", row.name);
        assert_eq!(loads.get(), row.loads, "{}: loads", row.name);
        let (evicted, kept) = store
            .as_ref()
            .map_or((0, 0), |s| (s.evicted.get(), s.kept.get()));
        assert_eq!((evicted, kept), (row.evicted, row.kept), "{}", row.name);
        for mirror in &mirrors {
            assert!(
                mirror.asked.get() <= 1,
                "{}: a mirror asked twice",
                row.name
            );
        }
    }
}
