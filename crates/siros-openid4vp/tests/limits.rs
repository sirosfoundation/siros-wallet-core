//! The wallet's bounds on what a Verifier sends. Each hostile input is refused with its bound's
//! error before the work it asks for, and an honest input at the bound is read. A counting
//! allocator measures the heap each reading asks for.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use siros_credman::{Display, display};
use siros_openid4vp::arrival::{Unreadable, UriError};
use siros_openid4vp::cbor::cose::{CoseShape, read_sign1};
use siros_openid4vp::cbor::{self, CborError};
use siros_openid4vp::claims::{Claims, ClaimsError, MAX_OPTIONS};
use siros_openid4vp::jose::CompactJws;
use siros_openid4vp::jose::{JsonJws, JwsError, MAX_PART, MAX_SIGNATURES};
use siros_openid4vp::json::{JsonError, MAX_DEPTH, MAX_TEXT, Node};
use siros_openid4vp::matching::{
    Accepted, Consent, ConsentPlans, ConsentSlot, MAX_PLANS, Match, Unplanned, Views,
};
use siros_openid4vp::refusal::{ErrorCode, Refused};
use siros_openid4vp::request::{
    DcqlRule, HEAP_BASE, HEAP_PER_BYTE, MAX_ALTERNATIVES, MetadataError, QueryIndex, QuerySet,
    factor,
};
use siros_openid4vp::rows::Choice;
use siros_openid4vp::uri::{self, AuthorizationUri};
use siros_openid4vp::wallet::Wallet;
use siros_testkit::Binds;

use common::{Held, env, parameters, request_of, test_queries, test_registry, unsigned};
use siros_testkit::fixtures::{FixtureError, signed, signed_data, signed_parameters};

/// The heap a thread asked for since its count began: the bytes of every allocation and
/// reallocation, the largest one, and how many it asked for.
#[derive(Debug, Clone, Copy, Default)]
struct Heap {
    bytes: usize,
    largest: usize,
    calls: usize,
}

/// The most bytes and allocations a measured reading asks for. A request past either fails, and
/// the failed allocation aborts the test binary: a reading whose bound is reverted ends there.
const LIMIT: Heap = Heap {
    bytes: 3 << 29,
    largest: usize::MAX,
    calls: 1 << 24,
};

thread_local! {
    static HEAP: Cell<Heap> = const { Cell::new(Heap { bytes: 0, largest: 0, calls: 0 }) };
    static MEASURING: Cell<bool> = const { Cell::new(false) };
}

/// Counts a request for `size` bytes on the calling thread; `false` when a measured reading goes
/// past [`LIMIT`]. A thread whose locals are gone counts nothing.
fn count(size: usize) -> bool {
    HEAP.try_with(|heap| {
        let before = heap.get();
        let now = Heap {
            bytes: before.bytes.saturating_add(size),
            largest: before.largest.max(size),
            calls: before.calls.saturating_add(1),
        };
        heap.set(now);
        let measuring = MEASURING.try_with(Cell::get).unwrap_or_default();
        !measuring || (now.bytes <= LIMIT.bytes && now.calls <= LIMIT.calls)
    })
    .unwrap_or(true)
}

struct Counting;

// SAFETY: each method counts, then forwards its arguments to the system allocator unchanged, or
// reports a failed allocation with a null pointer.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !count(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller's contract for `alloc` holds for `System.alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if !count(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller's contract for `alloc_zeroed` holds for `System.alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !count(new_size) {
            return std::ptr::null_mut();
        }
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

/// What `read` returns, and the heap it asked for on this thread, within [`LIMIT`].
fn measured<T>(read: impl FnOnce() -> T) -> (T, Heap) {
    HEAP.with(|heap| heap.set(Heap::default()));
    MEASURING.with(|measuring| measuring.set(true));
    let out = read();
    MEASURING.with(|measuring| measuring.set(false));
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

/// An Authorization Request URI of `length` bytes whose query asks for the most heap per byte:
/// empty names, each with the value `+`.
fn heaviest_uri(length: usize) -> String {
    let head = "openid4vp://?";
    let pairs = (length - head.len()) / 3;
    let rest = length - head.len() - 3 * pairs;
    format!("{head}{}{}", "=+&".repeat(pairs), "a".repeat(rest))
}

/// RFC 3986 sets no length on a URI, and the wallet bounds an Authorization Request URI at
/// [`MAX_TEXT`]. The heaviest URI found at the bound is read within [`uri::HEAP_PER_BYTE`] bytes
/// per byte, and refused for its repeated name (U4). A URI one byte longer is refused before a
/// byte of it is read.
#[test]
fn an_authorization_request_uri_past_max_text_is_refused_before_it_is_read() {
    let at_bound = heaviest_uri(MAX_TEXT);
    assert_eq!(at_bound.len(), MAX_TEXT);
    let (read, heap) = measured(|| AuthorizationUri::parse(&at_bound).map(drop));
    assert!(matches!(read, Err(Unreadable::Repeated { .. })), "{read:?}");
    assert!(
        heap.bytes <= uri::HEAP_PER_BYTE * at_bound.len(),
        "{heap:?} for {} bytes",
        at_bound.len()
    );
    let hostile = heaviest_uri(MAX_TEXT + 1);
    let (read, heap) = measured(|| AuthorizationUri::parse(&hostile).map(drop));
    assert!(
        matches!(read, Err(Unreadable::Uri(UriError::TooLong))),
        "{read:?}"
    );
    assert_eq!(heap.bytes, 0);
}

/// A request of [`MAX_TEXT`] bytes whose items ask for the most heap per byte: a query's member
/// of arrays of zeros, which the query's copy of its object holds once more. Each array but the
/// last holds one zero past a power of two, where its vector has asked for four slots per item.
/// The last array fills the rest.
fn heaviest() -> String {
    let request = |arrays: &str| {
        parameters(
            &format!(r#"{{"credentials":[{{"id":"q","format":"test","x":[{arrays}]}}]}}"#),
            "",
        )
    };
    let zeros = |count: usize| format!("[{}]", vec!["0"; count].join(","));
    let mut arrays = Vec::new();
    let mut room = MAX_TEXT - request("").len();
    for power in (2..=21).rev() {
        let array = zeros((1 << power) + 1);
        if array.len() + 4 <= room {
            room -= array.len() + 1;
            arrays.push(array);
        }
    }
    let count = (room - 1) / 2;
    arrays.push(format!(
        "{}{}",
        zeros(count),
        " ".repeat(room - 2 * count - 1)
    ));
    request(&arrays.join(","))
}

/// The heaviest request at [`MAX_TEXT`] reads within [`HEAP_PER_BYTE`] bytes per byte and
/// [`HEAP_BASE`] more.
#[test]
fn the_heaviest_request_at_max_text_reads_within_its_budget() {
    let text = heaviest();
    assert_eq!(text.len(), MAX_TEXT);
    let small = parameters(&test_queries(&["q"]), "");
    let warm = unsigned(&small).expect("received");
    request_of(&warm).expect("the routing registry is built before the count");
    let (read, heap) = measured(|| {
        let received = unsigned(&text).map_err(|e| format!("{e:?}"))?;
        request_of(&received)
            .map(drop)
            .map_err(|e| format!("{e:?}"))
    });
    assert_eq!(read, Ok(()));
    assert!(
        heap.bytes <= HEAP_PER_BYTE * text.len() + HEAP_BASE,
        "{heap:?} for {} bytes",
        text.len()
    );
}

/// A signed request whose payload part holds `length` bytes of parameters.
fn signed_of(length: usize) -> String {
    let request = |pad: &str| {
        let parameters = parameters(&test_queries(&["q"]), &format!(r#""x":"{pad}""#));
        signed_parameters(&parameters).expect("parameters")
    };
    let pad = length - request("").len();
    let parameters = parameters(
        &test_queries(&["q"]),
        &format!(r#""x":"{}""#, "a".repeat(pad)),
    );
    signed_data(&parameters).expect("signed data")
}

/// A JWS part of [`MAX_PART`] characters is read. A payload of one byte more encodes to 2 more
/// characters, and its request is refused before the part is decoded.
#[test]
fn a_part_past_max_part_is_refused_before_it_is_decoded() {
    let at_bound = signed_of(MAX_PART / 4 * 3);
    signed(&at_bound).expect("a payload part of MAX_PART characters reads");
    let hostile = signed_of(MAX_PART / 4 * 3 + 1);
    let (read, heap) = measured(|| signed(&hostile).map(drop));
    assert!(
        matches!(
            read,
            Err(FixtureError::Unreadable(Unreadable::Jws(JwsError::TooLong)))
        ),
        "{read:?}"
    );
    assert!(heap.bytes < MAX_PART / 4, "{heap:?}");
}

/// A compact JWS splits into four slices at most: 8 MiB of dots are refused with 64 bytes of
/// heap, four slices of 16 bytes.
#[test]
fn a_compact_jws_of_dots_is_refused_within_four_slices() {
    let dots = ".".repeat(8 << 20);
    let (read, heap) = measured(|| CompactJws::parse(dots.as_str()).err());
    assert_eq!(read, Some(JwsError::Structure));
    assert!(heap.bytes <= 4 * size_of::<&str>(), "{heap:?}");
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

/// Appends the shortest CBOR head of the major type `major` and the argument `argument`.
fn head(major: u8, argument: usize, out: &mut Vec<u8>) {
    let major = major << 5;
    match (u8::try_from(argument), u16::try_from(argument)) {
        (Ok(small), _) if small < 24 => out.push(major | small),
        (Ok(byte), _) => out.extend([major | 24, byte]),
        (_, Ok(short)) => {
            out.push(major | 25);
            out.extend(short.to_be_bytes());
        }
        _ => {
            out.push(major | 26);
            let word = u32::try_from(argument).expect("a 32-bit argument");
            out.extend(word.to_be_bytes());
        }
    }
}

/// Appends the shortest head of a CBOR array of `count` items.
fn array_head(count: usize, out: &mut Vec<u8>) {
    head(4, count, out);
}

/// Arrays of zeros, each one item past a power of two, `length` bytes in all. A vector of that
/// many items has asked for four slots per item. An outer array holds them, and its last array
/// fills the rest.
fn zero_arrays(length: usize) -> Vec<u8> {
    let mut arrays = Vec::new();
    let mut room = length - 2;
    for power in (2..=22).rev() {
        let count = (1_usize << power) + 1;
        let mut head = Vec::new();
        array_head(count, &mut head);
        if head.len() + count <= room {
            room -= head.len() + count;
            arrays.push(count);
        }
    }
    assert!(room < 24, "{room} zeros left");
    arrays.push(room);
    let mut out = Vec::new();
    array_head(arrays.len(), &mut out);
    for count in arrays {
        array_head(count, &mut out);
        out.resize(out.len() + count, 0);
    }
    out
}

/// A CBOR input of [`cbor::MAX_INPUT`] bytes that asks for the most heap per byte: a map whose
/// two keys are the same arrays of zeros. The reading asks for four slots per zero, and the
/// refusal copies one key.
fn heaviest_cbor() -> Vec<u8> {
    let key = zero_arrays((cbor::MAX_INPUT - 4) / 2);
    let mut input = vec![0xa2];
    input.extend(&key);
    input.push(0x00);
    input.extend(&key);
    input.extend([0x18, 0x00]);
    input
}

/// An array of maps nested 31 levels through their keys, `{{..{0: 0}..: 0}: 0}`, 63 bytes each,
/// in `length` bytes at most.
fn key_chains(length: usize) -> Vec<u8> {
    let chains = (length - 5) / 63;
    let mut input = Vec::new();
    array_head(chains, &mut input);
    for _ in 0..chains {
        input.extend([0xa1; 31]);
        input.extend([0x00; 32]);
    }
    input
}

/// An untagged COSE_Sign1 whose protected bucket holds `labels` keys. Key `i` is a map nested
/// `depth` levels through its keys, `{..{i: 0}..: 0}`, and its value is 0.
fn sign1_of_map_labels(labels: usize, depth: usize) -> Vec<u8> {
    let mut bucket = Vec::new();
    head(5, labels, &mut bucket);
    for i in 0..labels {
        bucket.extend(std::iter::repeat_n(0xa1, depth));
        head(0, i, &mut bucket);
        // The values of the key's maps, then the label's own.
        bucket.extend(std::iter::repeat_n(0x00, depth + 1));
    }
    let mut sign1 = vec![0x84];
    head(2, bucket.len(), &mut sign1);
    sign1.extend(bucket);
    sign1.extend([0xa0, 0xf6, 0x40]);
    sign1
}

/// The heaviest CBOR input at [`cbor::MAX_INPUT`] is refused for its repeated key within
/// [`cbor::HEAP_PER_BYTE`] bytes per byte. Keys nested 31 levels read within that budget too. A
/// check that writes each key's encoding asks for 291 bytes per byte of them.
///
/// RFC 9052 §1.5 makes a COSE label an `int` or a `tstr`. A COSE_Sign1 whose protected bucket holds
/// 4,097 labels, each a map nested 29 levels, is refused within the same budget, its decoding
/// included. A check that writes each label's encoding asks for 410 bytes per byte of it.
#[test]
fn the_heaviest_cbor_at_max_input_is_refused_within_its_budget() {
    let input = heaviest_cbor();
    assert_eq!(input.len(), cbor::MAX_INPUT);
    let (read, heap) = measured(|| cbor::decode(&input).map(drop));
    assert!(matches!(read, Err(CborError::RepeatedKey(_))), "{read:?}");
    assert!(
        heap.bytes <= cbor::HEAP_PER_BYTE * input.len(),
        "{heap:?} for {} bytes",
        input.len()
    );
    let chains = key_chains(1 << 20);
    let (read, heap) = measured(|| cbor::decode(&chains).map(drop));
    assert!(read.is_ok(), "{read:?}");
    assert!(
        heap.bytes <= cbor::HEAP_PER_BYTE * chains.len(),
        "{heap:?} for {} bytes of key chains",
        chains.len()
    );
    let sign1 = sign1_of_map_labels(4097, 29);
    let (read, heap) = measured(|| cbor::decode(&sign1).map(read_sign1));
    assert!(
        matches!(read, Ok(Err(CoseShape::Layout { .. }))),
        "{read:?}"
    );
    assert!(
        heap.bytes <= cbor::HEAP_PER_BYTE * sign1.len(),
        "{heap:?} for {} bytes of map labels",
        sign1.len()
    );
}

/// A DCQL query of the `test` queries `ids` and the Credential Sets `sets`.
fn with_sets(ids: &[&str], sets: &[String]) -> String {
    let queries = test_queries(ids);
    let credentials = queries.strip_suffix('}').expect("an object");
    format!(r#"{credentials},"credential_sets":[{}]}}"#, sets.join(","))
}

/// An optional Credential Set of the options `options`, each a list of query ids.
fn optional(options: &[&[&str]]) -> String {
    let options: Vec<String> = options
        .iter()
        .map(|ids| {
            let ids: Vec<String> = ids.iter().map(|id| format!("\"{id}\"")).collect();
            format!("[{}]", ids.join(","))
        })
        .collect();
    format!(r#"{{"options":[{}],"required":false}}"#, options.join(","))
}

/// Whether the request is refused by the DCQL rule `rule` alone, with `invalid_request`.
fn refused_by(refused: &Refused, rule: &DcqlRule) -> bool {
    matches!(refused.refusals(), [refusal]
        if refusal.code() == ErrorCode::INVALID_REQUEST
            && (refusal.rule() as &dyn std::error::Error).downcast_ref::<DcqlRule>() == Some(rule))
}

/// §6.4.2's alternatives multiply within a group of sets that share a query: n optional sets of
/// the option [q0, qk] allow 2^n. The wallet counts them before it builds one, and refuses more
/// than [`MAX_ALTERNATIVES`].
#[test]
fn alternatives_past_the_bound_are_refused_before_they_are_built() {
    // The sets share q0, so they form one group, and its alternatives are the subsets of the
    // sets: the most sets within the bound, and one more past it.
    let within = MAX_ALTERNATIVES.ilog2() as usize;
    let ids: Vec<String> = (0..=within + 1).map(|k| format!("q{k}")).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let sets = |n: usize| -> Vec<String> {
        ids.iter()
            .skip(1)
            .take(n)
            .map(|id| optional(&[&["q0", id]]))
            .collect()
    };
    let at_bound = parameters(&with_sets(&ids, &sets(within)), "");
    let received = unsigned(&at_bound).expect("received");
    let request = request_of(&received).expect("the alternatives within the bound read");
    let [group] = request.groups() else {
        panic!("one group: {:?}", request.groups());
    };
    assert_eq!(group.alternatives().len(), 1 << within);
    let past = parameters(&with_sets(&ids, &sets(within + 1)), "");
    let received = unsigned(&past).expect("received");
    match request_of(&received) {
        Err(FixtureError::Refused(refused)) => {
            assert!(refused_by(&refused, &DcqlRule::Alternatives), "{refused:?}");
        }
        other => panic!("2^{} alternatives: {other:?}", within + 1),
    }
    // 1,000 optional sets of three options: 4^1000 alternatives, past every machine number.
    let three: &[&[&str]] = &[&["q0"], &["q1"], &["q2"]];
    let hostile = parameters(&with_sets(&ids[..3], &vec![optional(three); 1000]), "");
    let received = unsigned(&hostile).expect("received");
    let (read, heap) = measured(|| request_of(&received).map(drop));
    match read {
        Err(FixtureError::Refused(refused)) => {
            assert!(refused_by(&refused, &DcqlRule::Alternatives), "{refused:?}");
        }
        other => panic!("4^1000 alternatives: {other:?}"),
    }
    // The reading is linear in the request's bytes; the product holds 4^1000 alternatives.
    assert!(heap.bytes <= 64 * hostile.len(), "{heap:?}");
}

/// The queries of the honest request below: a PID in two formats and 10 attestations.
const HONEST: [&str; 12] = [
    "pid_sd_jwt",
    "pid_mdoc",
    "a0",
    "a1",
    "a2",
    "a3",
    "a4",
    "a5",
    "a6",
    "a7",
    "a8",
    "a9",
];

/// The consent plans of the request `text` against a wallet that holds one credential per query
/// of `ids`, each answering its query alone, handed to `check` with the consent.
fn planned<R>(
    text: &str,
    ids: &[&str],
    check: impl FnOnce(&Consent, Result<ConsentPlans<'_>, Unplanned>, Heap) -> R,
) -> R {
    let received = unsigned(text).expect("received");
    let request = request_of(&received).expect("request");
    let held: Vec<Held> = ids
        .iter()
        .map(|id| Held::answering(id, &[*id], &[]))
        .collect();
    let wallet = Wallet::new(
        held.iter()
            .map(|held| held.credential().expect("credential"))
            .collect(),
    )
    .expect("wallet");
    let registry = test_registry(Binds::First, &[]).expect("registry");
    let accepted = Accepted::new(&request, &registry).expect("accepted");
    let context = siros_testkit::render::Language::English
        .shared()
        .expect("the test app");
    let env = env("en");
    let matched = Match::run(&accepted, &wallet, &env, context).expect("matched");
    let consent = Consent::of(&matched).expect("the wallet meets the request");
    let views = Views::of(&matched, &env, context).expect("views");
    let (plans, heap) = measured(|| ConsentPlans::of(&matched, &views, &consent, &env));
    check(&consent, plans, heap)
}

/// A PID set of two options and 10 optional sets of one attestation each allow 2^11 = 2,048
/// alternatives. The sets share no query, so each forms a group of two alternatives. The wallet
/// reads the request, and its consent is one plan of 11 slots.
#[test]
fn an_honest_request_of_independent_sets_is_served() {
    let mut sets = vec![r#"{"options":[["pid_sd_jwt"],["pid_mdoc"]]}"#.to_owned()];
    sets.extend(HONEST.iter().skip(2).map(|id| optional(&[&[*id]])));
    let text = parameters(&with_sets(&HONEST, &sets), "");
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("2,048 alternatives in 11 groups");
    let counts: Vec<usize> = request
        .groups()
        .iter()
        .map(|group| group.alternatives().len())
        .collect();
    assert_eq!(counts, [2; 11]);
    planned(&text, &HONEST, |consent, plans, _| {
        assert_eq!(consent.slots().len(), 11);
        let plans = plans.expect("one plan");
        assert_eq!(plans.plans().count(), 1);
        assert_eq!(plans.default_plan().slots().len(), 11);
        // Credential Manager shows the plan as one set of 11 slots in First's shape. LetChoose's
        // shape would hold 2 × 2^10 = 2,048 sets, past `MAX_PLANS`, so it takes First's.
        let first = display(&plans, Choice::First, &[]).expect("one set");
        assert_eq!(first.sets().len(), 1);
        assert_eq!(first.sets().first().map(Vec::len), Some(11));
        let chosen = display(&plans, Choice::LetChoose, &[]).expect("First's shape");
        assert_eq!(choice_ids(&chosen), choice_ids(&first));
    });
}

/// The ids of each choice of each slot of each set of `shown`.
fn choice_ids<'p>(shown: &Display<'p>) -> Vec<Vec<Vec<&'p str>>> {
    shown
        .sets()
        .iter()
        .map(|set| {
            set.iter()
                .map(|slot| slot.iter().map(|choice| choice.id().as_str()).collect())
                .collect()
        })
        .collect()
}

/// 21 required sets of the options [ak, bk] and [ck] share no query. The request allows 2^21
/// alternatives in 21 groups of two, and the wallet reads it. Each slot of its consent branches
/// on the option of two queries, so the consent would hold 2^21 plans. The wallet refuses the
/// consent before it builds one plan.
#[test]
fn a_consent_past_max_plans_is_refused_before_it_is_built() {
    let ids: Vec<&'static str> = (0..21)
        .flat_map(|k| ["a", "b", "c"].map(|kind| format!("{kind}{k}")))
        .map(|id| &*Box::leak(id.into_boxed_str()))
        .collect();
    let sets: Vec<String> = (0..21)
        .map(|k| format!(r#"{{"options":[["a{k}","b{k}"],["c{k}"]]}}"#))
        .collect();
    let text = parameters(&with_sets(&ids, &sets), "");
    planned(&text, &ids, |consent, plans, heap| {
        assert_eq!(consent.slots().len(), 21);
        assert!(matches!(plans, Err(Unplanned::TooMany(_))), "{plans:?}");
        // The refusal asks for less than the slots of [`MAX_PLANS`] plans, a consent within the
        // bound.
        let within = MAX_PLANS * consent.slots().len() * size_of::<ConsentSlot<'_>>();
        assert!(heap.bytes <= within, "{heap:?}");
    });
}

/// A set of one choice adds the same queries to every alternative. 100,000 required sets of one
/// option allow one alternative, and the wallet reads them in time and heap linear in the request.
#[test]
fn sets_of_one_choice_are_read_once() {
    let required = r#"{"options":[["q0"],["q1"]]}"#;
    let mut sets = vec![r#"{"options":[["q0"]]}"#.to_owned(); 100_000];
    sets.push(required.to_owned());
    let hostile = parameters(&with_sets(&["q0", "q1"], &sets), "");
    let received = unsigned(&hostile).expect("received");
    let (read, heap) = measured(|| request_of(&received));
    let request = read.expect("one set of two options: two alternatives");
    let [q0, q1] = [0, 1].map(|at| QueryIndex::new(at).expect("a query"));
    let [group] = request.groups() else {
        panic!("one group: {:?}", request.groups());
    };
    assert_eq!(
        group.alternatives(),
        [QuerySet::of([q0]), QuerySet::of([q0, q1])]
    );
    assert_eq!(request.query_order(), [q0, q1]);
    assert!(heap.bytes <= 64 * hostile.len(), "{heap:?}");
}

/// One required set of the options [q0..q39] and [q0]. The subset search tried every subset of
/// the 39 positions beside a pivot, about 5.5e11 tests. The finest factoring, by hand, is {q0}
/// and {q1..q39}: q0 is in every alternative, and q1 to q39 come and go together.
#[test]
fn the_factoring_of_a_wide_option_is_polynomial() {
    let ids: Vec<String> = (0..40).map(|k| format!("q{k}")).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let options: Vec<String> = [&ids[..], &ids[..1]]
        .iter()
        .map(|option| {
            let quoted: Vec<String> = option.iter().map(|id| format!("\"{id}\"")).collect();
            format!("[{}]", quoted.join(","))
        })
        .collect();
    let set = format!(r#"{{"options":[{}]}}"#, options.join(","));
    let text = parameters(&with_sets(&ids, &[set]), "");
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("two alternatives");
    let [group] = request.groups() else {
        panic!("one group: {:?}", request.groups());
    };
    let (blocks, heap) = measured(|| factor(group.alternatives(), request.query_order()));
    let query = |at: usize| QueryIndex::new(at).expect("a query");
    assert_eq!(
        blocks,
        [QuerySet::of([query(0)]), QuerySet::of((1..40).map(query))]
    );
    // Each of the 40 positions tests each block once at most, a test a few allocations: 40²
    // bounds the calls. The subset search asked for more than 2^24.
    assert!(heap.calls <= 40 * 40, "{heap:?}");
}

/// A JWS JSON Serialization of `signatures` signatures over a payload of `payload` bytes. Each
/// signature's protected header is `{"alg":"ES256"}`.
fn multisigned(signatures: usize, payload: usize) -> String {
    let signature = r#"{"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}"#;
    format!(
        r#"{{"payload":"{}","signatures":[{}]}}"#,
        "YWFh".repeat(payload.div_ceil(3)),
        vec![signature; signatures].join(",")
    )
}

/// Each signature copies the payload into its signing input. 10,000 signatures over 192 KiB, a
/// payload [`MAX_PART`] holds, ask for 2 GB; the bound refuses them after one reading of the text.
#[test]
fn signatures_past_max_signatures_are_refused_before_they_are_read() {
    let honest = multisigned(MAX_SIGNATURES, 3);
    let jws = JsonJws::parse(honest.as_str()).expect("MAX_SIGNATURES signatures");
    assert_eq!(jws.signatures().count(), MAX_SIGNATURES);
    assert_eq!(
        JsonJws::parse(multisigned(MAX_SIGNATURES + 1, 3).as_str()).err(),
        Some(JwsError::Signatures)
    );
    let hostile = multisigned(10_000, 192 << 10);
    let (read, heap) = measured(|| JsonJws::parse(hostile.as_str()).err());
    assert_eq!(read, Some(JwsError::Signatures));
    assert!(heap.bytes <= 64 * hostile.len(), "{heap:?}");
}

/// `claim_sets` of [`MAX_OPTIONS`] options is read, and one more option is refused with the
/// bound's error.
#[test]
fn claim_sets_past_max_options_are_refused() {
    let read = |options: usize| {
        let text = format!(
            r#"{{"claims":[{{"id":"a","path":["a"]}}],"claim_sets":[{}]}}"#,
            vec![r#"["a"]"#; options].join(",")
        );
        let node = Node::parse(&text).expect("JSON");
        Claims::parse(node.as_object().expect("an object")).map(|_| ())
    };
    assert_eq!(read(MAX_OPTIONS), Ok(()));
    assert_eq!(read(MAX_OPTIONS + 1), Err(ClaimsError::Options));
}
