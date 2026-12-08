//! The wallet's bounds on what a Verifier sends. Each hostile input is refused with its bound's
//! error before the work it asks for, and an honest input at the bound is read. A counting
//! allocator measures the heap each reading asks for.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use siros_openid4vp::arrival::Unreadable;
use siros_openid4vp::cbor::{self, CborError};
use siros_openid4vp::json::{JsonError, MAX_DEPTH, MAX_TEXT, Node};
use siros_openid4vp::request::MetadataError;

use common::{parameters, request_of, test_queries, unsigned};
use siros_testkit::fixtures::FixtureError;

/// The heap a thread asked for since its count began: the bytes of every allocation and
/// reallocation, and the largest one.
#[derive(Debug, Clone, Copy, Default)]
struct Heap {
    bytes: usize,
    largest: usize,
}

thread_local! {
    static HEAP: Cell<Heap> = const { Cell::new(Heap { bytes: 0, largest: 0 }) };
}

/// Counts a request for `size` bytes on the calling thread. A thread whose locals are gone
/// counts nothing.
fn count(size: usize) {
    HEAP.try_with(|heap| {
        let Heap { bytes, largest } = heap.get();
        heap.set(Heap {
            bytes: bytes.saturating_add(size),
            largest: largest.max(size),
        });
    })
    .unwrap_or_default();
}

struct Counting;

// SAFETY: each method counts, then forwards its arguments to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's contract for `alloc` holds for `System.alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's contract for `alloc_zeroed` holds for `System.alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size);
        // SAFETY: `ptr` came from this allocator, which is the system allocator's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator, which is the system allocator's.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// What `read` returns, and the heap it asked for on this thread.
fn measured<T>(read: impl FnOnce() -> T) -> (T, Heap) {
    HEAP.with(|heap| heap.set(Heap::default()));
    let out = read();
    (out, HEAP.with(Cell::get))
}

/// `levels` arrays, each inside the one before.
fn nested(levels: usize) -> String {
    format!("{}{}", "[".repeat(levels), "]".repeat(levels))
}

/// RFC 8259 §9 lets the wallet bound nesting. The request's parameters object is the first level,
/// for its members and for `client_metadata` (C6) alike.
#[test]
fn nesting_past_max_depth_is_refused_where_it_opens() {
    let request = |member: &str| parameters(&test_queries(&["q"]), member);
    // A member's value at the bound reads, one level more is refused.
    let at_bound = request(&format!(r#""x":{}"#, nested(MAX_DEPTH - 1)));
    let received = unsigned(&at_bound).expect("64 levels read");
    request_of(&received).expect("the request reads");
    let past = request(&format!(r#""x":{}"#, nested(MAX_DEPTH)));
    assert!(matches!(
        unsigned(&past),
        Err(FixtureError::Unreadable(Unreadable::Json(
            JsonError::TooDeep
        )))
    ));
    // client_metadata nests inside the parameters too.
    let metadata =
        |levels: usize| request(&format!(r#""client_metadata":{{"x":{}}}"#, nested(levels)));
    let at_bound = metadata(MAX_DEPTH - 2);
    let received = unsigned(&at_bound).expect("received");
    let request_at_bound = request_of(&received).expect("the request reads");
    assert!(request_at_bound.envelope().client_metadata().is_ok());
    let past = metadata(MAX_DEPTH - 1);
    let received = unsigned(&past).expect("received");
    let request_past = request_of(&received).expect("C6 is the matcher's");
    assert_eq!(
        request_past.envelope().client_metadata().err(),
        Some(&MetadataError::Json(JsonError::TooDeep))
    );
    // A hostile depth is refused at its 65th level, without a frame per level: the heap is
    // serde_json's validation, a byte per open level in a vector that doubles as it grows.
    let hostile = request(&format!(r#""x":{}"#, nested(1_000_000)));
    let (read, heap) = measured(|| unsigned(&hostile).map(drop));
    assert!(matches!(
        read,
        Err(FixtureError::Unreadable(Unreadable::Json(
            JsonError::TooDeep
        )))
    ));
    assert!(
        heap.bytes <= 4 * hostile.len(),
        "{heap:?} for {} bytes",
        hostile.len()
    );
}

/// A request of `length` bytes: its member `x` a string padded to that length.
fn padded(length: usize) -> String {
    let request = |pad: &str| parameters(&test_queries(&["q"]), &format!(r#""x":"{pad}""#));
    let pad = length.saturating_sub(request("").len());
    request(&"a".repeat(pad))
}

/// RFC 8259 §9 lets the wallet bound a text's size. A text one byte past the bound is refused
/// before a byte of it is read.
#[test]
fn a_text_past_max_text_is_refused_before_it_is_read() {
    let at_bound = padded(MAX_TEXT);
    assert_eq!(at_bound.len(), MAX_TEXT);
    let received = unsigned(&at_bound).expect("8 MiB read");
    request_of(&received).expect("the request reads");
    let hostile = padded(MAX_TEXT + 1);
    let (read, heap) = measured(|| Node::parse(&hostile).map(drop));
    assert_eq!(read, Err(JsonError::TooLong));
    assert_eq!(heap.bytes, 0);
    let (read, heap) = measured(|| unsigned(&hostile).map(drop));
    assert!(matches!(
        read,
        Err(FixtureError::Unreadable(Unreadable::Json(
            JsonError::TooLong
        )))
    ));
    assert!(
        heap.bytes < hostile.len() / 1024,
        "{heap:?} for {} bytes",
        hostile.len()
    );
}

/// `levels` CBOR arrays, each inside the one before, around a 0.
fn nested_cbor(levels: usize) -> Vec<u8> {
    let mut bytes = vec![0x81; levels];
    bytes.push(0x00);
    bytes
}

/// RFC 8949 §10 lets the wallet bound nesting. A hostile depth is refused at its 33rd level,
/// before the reading asks for a byte of heap.
#[test]
fn cbor_nesting_past_max_depth_is_refused_where_it_opens() {
    cbor::decode(&nested_cbor(cbor::MAX_DEPTH)).expect("32 levels read");
    assert!(matches!(
        cbor::decode(&nested_cbor(cbor::MAX_DEPTH + 1)),
        Err(CborError::Depth {
            levels: cbor::MAX_DEPTH
        })
    ));
    let hostile = nested_cbor(1_000_000);
    let (read, heap) = measured(|| cbor::decode(&hostile).map(drop));
    assert!(matches!(
        read,
        Err(CborError::Depth {
            levels: cbor::MAX_DEPTH
        })
    ));
    assert_eq!(heap.bytes, 0);
}

/// A CBOR byte string whose item is `length` bytes long: a 5-byte head, then zeros.
fn cbor_bytes(length: usize) -> Vec<u8> {
    let content = u32::try_from(length - 5).expect("a 32-bit length");
    let mut item = vec![0x5a];
    item.extend(content.to_be_bytes());
    item.resize(length, 0);
    item
}

/// RFC 8949 §10 lets the wallet bound an item's size. An input one byte past the bound is refused
/// before a byte of it is read.
#[test]
fn cbor_past_max_input_is_refused_before_it_is_read() {
    cbor::decode(&cbor_bytes(cbor::MAX_INPUT)).expect("8 MiB read");
    let hostile = cbor_bytes(cbor::MAX_INPUT + 1);
    let (read, heap) = measured(|| cbor::decode(&hostile).map(drop));
    assert!(matches!(read, Err(CborError::TooLong)));
    assert_eq!(heap.bytes, 0);
}
