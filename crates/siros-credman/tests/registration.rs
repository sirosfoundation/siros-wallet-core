//! The registration's format, as the crate README's "Format" lays it out: the writer writes that
//! layout and the reader gives back what was written; a registration that breaks a rule is
//! refused with that rule's error; sources that do not load are refused by the base and the
//! writer, catalogs that do not open by the reader; one source under two types is written once
//! and opens; a request reads the header, the directory, the priority list, the head of the
//! wording and of the layer of the type it names, and the records its texts need.

use std::io;
use std::sync::mpsc;

use siros_credman::register::{RegisterError, write};
use siros_credman::{Base, ContextError, Kind, Malformed, ReadError, Registration};
use siros_i18n::{
    Bidi, Builder, CatalogError, Context, Functions, LoadError, LocaleTag, ReadAt, ResolveError,
};
use siros_openid4vp::ids::TransactionType;
use siros_openid4vp::request::Request;
use siros_syntax::{AllOf, Entry, Keyed};
use siros_testkit::fixtures::{parameters, request_of, unsigned};
use siros_testkit::render::Language;
use siros_testkit::verifier::encode;

const QUERY: &str = r#"{"credentials":[{"id":"q","format":"test"}]}"#;

/// The test app's builder: `Numbers` and the ISO schemas.
fn builder() -> Builder {
    siros_testkit::render::builder().expect("the test app's builder")
}

/// The formatters of the test app's builder.
fn functions() -> Functions {
    siros_testkit::render::functions()
}

/// A source that loads into an English context and words nothing.
const SOURCE: &str = "@locale en\n---\n";

/// The source of the honest registration's type `t1`.
const T1: &str = "@locale en\n---\n[gate]\nt1 = Type one\n";

/// A record of the directory and its entry's bytes.
struct Record {
    code: u8,
    name: Vec<u8>,
    bytes: Vec<u8>,
}

fn record(code: u8, bytes: &[u8]) -> Record {
    named(code, b"", bytes)
}

fn named(code: u8, name: &[u8], bytes: &[u8]) -> Record {
    Record {
        code,
        name: name.to_vec(),
        bytes: bytes.to_vec(),
    }
}

/// The README's layout of `records`, with `tail` after the last record inside the directory: the
/// header, the directory, then the entries back to back.
fn laid_out(records: &[Record], tail: &[u8]) -> Vec<u8> {
    let directory = records.iter().map(|r| 11 + r.name.len()).sum::<usize>() + tail.len();
    let mut blob = vec![0x89, 0x53, 0x43, 0x4D, 0x0D, 0x0A, 0x1A, 0x0A];
    blob.extend(1_u32.to_le_bytes());
    blob.extend(u32::try_from(directory).expect("a u32").to_le_bytes());
    let mut offset = 16 + directory;
    for r in records {
        blob.push(r.code);
        blob.extend(u32::try_from(offset).expect("a u32").to_le_bytes());
        blob.extend(u32::try_from(r.bytes.len()).expect("a u32").to_le_bytes());
        blob.extend(u16::try_from(r.name.len()).expect("a u16").to_le_bytes());
        blob.extend(&r.name);
        offset += r.bytes.len();
    }
    blob.extend(tail);
    for r in records {
        blob.extend(&r.bytes);
    }
    blob
}

/// Where the directory entry at position `entry` starts in `blob`, whose names are those of
/// `names`, in order.
fn start_of(names: &[&[u8]], entry: usize) -> usize {
    16 + names[..entry]
        .iter()
        .map(|name| 11 + name.len())
        .sum::<usize>()
}

/// The u32 at `offset` of `blob`.
fn u32_at(blob: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(blob[offset..offset + 4].try_into().expect("four bytes"))
}

fn tag(text: &str) -> LocaleTag {
    LocaleTag::parse(text).expect("a tag")
}

fn kind(text: &str) -> TransactionType<'static> {
    TransactionType::parse(text.to_owned()).expect("a type")
}

/// The base of `sources` in `locale` under `bidi`, the priority list `priority`.
fn base_of(locale: &str, priority: &[&str], bidi: Bidi, sources: &[&str]) -> Base {
    Base::load(
        tag(locale),
        AllOf::new(priority.iter().map(|text| tag(text)).collect()).expect("tags"),
        bidi,
        builder(),
        AllOf::new(sources.iter().map(|source| (*source).to_owned()).collect()).expect("sources"),
    )
    .expect("the base loads")
}

/// The base of the honest registration: locale `en`, priority `en,de-CH`, the Default Bidi
/// Strategy and one source.
fn honest_base() -> Base {
    base_of("en", &["en", "de-CH"], Bidi::Default, &[SOURCE])
}

/// The layer `source` compiles to over `base`'s context.
fn layer(base: &Base, source: &str) -> Vec<u8> {
    Context::over(base.context())
        .module(source)
        .expect("the source loads")
        .compile(&[])
        .expect("the layer compiles")
}

/// The records of a registration that keeps every rule: the honest base's priority list and
/// wording, and the type `t1`.
fn honest() -> Vec<Record> {
    let base = honest_base();
    vec![
        record(1, b"en,de-CH"),
        record(
            2,
            &base.context().compile(&[]).expect("the wording compiles"),
        ),
        named(3, b"t1", &layer(&base, T1)),
    ]
}

fn types(given: &[(&str, &str)]) -> Keyed<TransactionType<'static>, String> {
    Keyed::new(
        given
            .iter()
            .map(|(name, source)| Entry::new(kind(name), (*source).to_owned()))
            .collect(),
    )
    .expect("distinct types")
}

/// The request whose `transaction_data` names `kinds`.
fn request_naming(kinds: &[&str]) -> String {
    let entries: Vec<String> = kinds
        .iter()
        .map(|kind| {
            let entry = format!(r#"{{"type":"{kind}","credential_ids":["q"]}}"#);
            format!("\"{}\"", encode(&entry).expect("an entry"))
        })
        .collect();
    parameters(
        QUERY,
        &format!(r#""transaction_data":[{}]"#, entries.join(",")),
    )
}

/// The text `context` resolves for the message `id` that names no argument.
fn resolved(context: &Context<'_>, id: &'static str) -> Result<String, ResolveError> {
    context.resolve(&Bare(id)).map(|text| text.to_string())
}

/// The writer writes the README's layout, equal inputs equal bytes, and the reader gives back
/// what was written: the priority list, and the types ascending; a request naming every type
/// opens each type's layer.
#[test]
fn the_reader_gives_back_what_the_writer_writes() {
    let written = write(&honest_base(), &types(&[("t1", T1)]), &[]).expect("written");
    assert_eq!(
        written,
        laid_out(&honest(), &[]),
        "the writer writes the README's layout"
    );
    let base = base_of(
        "zh-Hant-TW",
        &["zh-Hant-TW", "en", "de-CH-x-phonebk"],
        Bidi::None,
        &[
            "@locale zh-Hant-TW\n---\n",
            "@locale zh-Hant-TW\n---\n[first]\nlabel = first\n",
            "@locale zh-Hant-TW\n---\n[third]\nlabel = third, بالعربية\n",
        ],
    );
    // Given out of order: the directory lists them ascending by their UTF-8 bytes.
    let given = [
        ("urn:example:payment", "a payment"),
        ("", "the empty type"),
        ("Ünicode", "a type past ASCII"),
        ("t1", "t1's source"),
    ];
    let mut ascending: Vec<&str> = given.iter().map(|(name, _)| *name).collect();
    ascending.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let sources: Vec<(&str, String)> = given
        .iter()
        .enumerate()
        .map(|(at, (name, label))| {
            (
                *name,
                format!("@locale zh-Hant-TW\n---\n[type{at}]\nlabel = {label}\n"),
            )
        })
        .collect();
    let keyed: Vec<(&str, &str)> = sources
        .iter()
        .map(|(name, source)| (*name, source.as_str()))
        .collect();
    let blob = write(&base, &types(&keyed), &[]).expect("written");
    assert_eq!(
        write(&base, &types(&keyed), &[]).expect("written"),
        blob,
        "equal inputs write equal bytes"
    );
    let registration = Registration::open(&blob, functions()).expect("opened");
    assert_eq!(registration.priority(), base.priority());
    let listed: Vec<&str> = registration
        .transactions()
        .map(TransactionType::as_str)
        .collect();
    assert_eq!(listed, ascending);
    let text = request_naming(&ascending);
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("request");
    let context = registration
        .context(&request)
        .expect("a written registration opens");
    for (at, (_, label)) in given.iter().enumerate() {
        let id: &'static str = ["type0.label", "type1.label", "type2.label", "type3.label"][at];
        assert_eq!(resolved(&context, id), Ok((*label).to_owned()), "{id}");
    }
    assert_eq!(
        resolved(&context, "third.label"),
        Ok("third, بالعربية".to_owned())
    );
}

/// The README's name limit: the writer writes a type of 65,535 bytes, which reads back, and
/// refuses a type of 65,536.
#[test]
fn a_type_longer_than_a_name_holds_is_not_written() {
    let written = |name: &str| write(&honest_base(), &types(&[(name, SOURCE)]), &[]);
    let longest = "t".repeat(65_535);
    let blob = written(&longest).expect("written");
    let registration = Registration::open(&blob, functions()).expect("opened");
    assert!(
        registration
            .transactions()
            .map(TransactionType::as_str)
            .eq([longest.as_str()])
    );
    assert_eq!(
        written(&"t".repeat(65_536)).map(drop),
        Err(RegisterError::Name { length: 65_536 })
    );
}

/// A reader whose blob holds `size` bytes it never reads.
struct Huge {
    size: u64,
}

impl ReadAt for Huge {
    fn size(&self) -> io::Result<u64> {
        Ok(self.size)
    }

    fn read_at(&self, _: u64, _: &mut [u8]) -> io::Result<()> {
        Err(io::Error::other("a sized blob holds no bytes"))
    }
}

/// The rule a blob breaks, which opening it names.
fn broken(blob: &[u8]) -> Malformed {
    match Registration::open(&blob.to_vec(), functions()) {
        Err(ReadError::Malformed(rule)) => rule,
        other => panic!("no rule of the format: {other:?}"),
    }
}

/// One fixture per rule of the README's "Reading", each a change to the honest registration,
/// refused with the rule's error; and a transaction entry that shares an earlier transaction
/// entry's bytes opens.
#[test]
fn a_registration_that_breaks_a_rule_is_refused_with_the_rule() {
    let honest_blob = laid_out(&honest(), &[]);
    let size = u32::try_from(honest_blob.len()).expect("a u32");
    assert!(
        Registration::open(&honest_blob, functions()).is_ok(),
        "the honest registration opens"
    );
    let names: [&[u8]; 3] = [b"", b"", b"t1"];
    let offset = |entry: usize| u32_at(&honest_blob, start_of(&names, entry) + 1);
    let length = |entry: usize| u32_at(&honest_blob, start_of(&names, entry) + 5);
    let changed = |position: usize, bytes: &[u8]| {
        let mut blob = honest_blob.clone();
        blob[position..position + bytes.len()].copy_from_slice(bytes);
        blob
    };
    let with = |change: &dyn Fn(&mut Vec<Record>)| {
        let mut records = honest();
        change(&mut records);
        laid_out(&records, &[])
    };
    // A second type whose entry points at `entry`'s bytes; `t2` lists after `t1`.
    let sharing = |entry: usize| {
        let mut records = honest();
        records.push(named(3, b"t2", b""));
        let mut blob = laid_out(&records, &[]);
        let names: [&[u8]; 4] = [b"", b"", b"t1", b"t2"];
        let field = start_of(&names, 3) + 1;
        let start = start_of(&names, entry) + 1;
        let span: Vec<u8> = blob[start..start + 8].to_vec();
        blob[field..field + 8].copy_from_slice(&span);
        blob
    };
    let shared = sharing(2);
    let opened = Registration::open(&shared, functions()).expect("a shared layer opens");
    assert!(
        opened
            .transactions()
            .map(TransactionType::as_str)
            .eq(["t1", "t2"])
    );
    let span = changed(start_of(&names, 2) + 5, &(length(2) + 1).to_le_bytes());
    let tiling = {
        let mut blob = honest_blob.clone();
        let (priority, wording) = (start_of(&names, 0) + 1, start_of(&names, 1) + 1);
        blob[priority..priority + 4].copy_from_slice(&offset(1).to_le_bytes());
        blob[wording..wording + 4].copy_from_slice(&offset(0).to_le_bytes());
        blob
    };
    let mut trailing = honest_blob.clone();
    trailing.push(0);
    let fixtures: Vec<(&str, Vec<u8>, Malformed)> = vec![
        (
            "a truncated header",
            honest_blob[..15].to_vec(),
            Malformed::Header { size: 15 },
        ),
        ("another magic", changed(3, b"m"), Malformed::Magic),
        (
            "an unknown version",
            changed(8, &2_u32.to_le_bytes()),
            Malformed::Version { version: 2 },
        ),
        (
            "a directory past the blob's end",
            changed(12, &(size - 15).to_le_bytes()),
            Malformed::Directory {
                length: size - 15,
                size,
            },
        ),
        (
            "a directory that ends inside a record",
            laid_out(&honest(), &[3]),
            Malformed::Entry { entry: 3 },
        ),
        (
            "an unknown kind",
            with(&|records| records[2].code = 4),
            Malformed::Kind { entry: 2, code: 4 },
        ),
        (
            "a name that is no UTF-8",
            with(&|records| records[2].name = vec![0xFF]),
            Malformed::Name { entry: 2 },
        ),
        (
            "a named wording",
            with(&|records| records[1].name = b"x".to_vec()),
            Malformed::Named {
                entry: 1,
                kind: Kind::Wording,
            },
        ),
        (
            "a span past the blob's end",
            span,
            Malformed::Span {
                entry: 2,
                offset: offset(2),
                length: length(2) + 1,
                size,
            },
        ),
        (
            "entries out of their bytes' order",
            tiling,
            Malformed::Tiling {
                entry: 0,
                offset: offset(1),
                end: offset(0),
            },
        ),
        (
            "a transaction entry over the wording's bytes",
            sharing(1),
            Malformed::Tiling {
                entry: 3,
                offset: u32_at(&shared, start_of(&[b"", b""], 1) + 1),
                end: u32::try_from(shared.len()).expect("a u32"),
            },
        ),
        (
            "a byte after the last entry",
            trailing,
            Malformed::Trailing {
                end: size,
                size: size + 1,
            },
        ),
        (
            "a kind before the previous entry's",
            with(&|records| records.swap(0, 1)),
            Malformed::Order { entry: 1 },
        ),
        (
            "a transaction type before the previous one",
            with(&|records| records.insert(2, named(3, b"t2", SOURCE.as_bytes()))),
            Malformed::Order { entry: 3 },
        ),
        (
            "a second priority list",
            with(&|records| records.insert(1, record(1, b"de"))),
            Malformed::Repeated {
                entry: 1,
                kind: Kind::Priority,
            },
        ),
        (
            "a transaction type twice",
            with(&|records| records.push(named(3, b"t1", SOURCE.as_bytes()))),
            Malformed::Repeated {
                entry: 3,
                kind: Kind::Transaction,
            },
        ),
        (
            "no wording",
            with(&|records| drop(records.remove(1))),
            Malformed::Missing {
                kind: Kind::Wording,
            },
        ),
        (
            "an empty tag in the priority list",
            with(&|records| records[0].bytes = b"en,,de".to_vec()),
            Malformed::Priority { entry: 0 },
        ),
        (
            "a tag outside its canonical case",
            with(&|records| records[0].bytes = b"en,DE".to_vec()),
            Malformed::Priority { entry: 0 },
        ),
    ];
    for (case, blob, want) in fixtures {
        assert_eq!(broken(&blob), want, "{case}");
    }
    let past = 1_u64 << 32;
    assert!(
        matches!(
            Registration::open(&Huge { size: past }, functions()),
            Err(ReadError::Malformed(Malformed::Size { size })) if size == past
        ),
        "a blob past 4294967295 bytes"
    );
}

/// Sources that do not load and catalogs that do not open: [`Base::load`] refuses a base source
/// that does not load and sources of another locale; the writer refuses a type's source that
/// configures a formatter, and two types' sources that word one id; the reader refuses a
/// wording that is no base catalog, and the layer of a named type compiled over another base.
#[test]
fn sources_that_do_not_load_and_catalogs_that_do_not_open_are_refused() {
    let base = |locale: &str, sources: &[&str]| {
        Base::load(
            tag(locale),
            AllOf::one(tag("en")),
            Bidi::Default,
            builder(),
            AllOf::new(sources.iter().map(|source| (*source).to_owned()).collect())
                .expect("sources"),
        )
    };
    let broken = "@locale en\n---\nbroken = {\n";
    assert!(
        matches!(
            base("en", &[SOURCE, broken]),
            Err(ContextError::Source {
                at: 1,
                cause: LoadError::Syntax { .. }
            })
        ),
        "a base source that does not load"
    );
    assert_eq!(
        base("de", &[SOURCE]).map(|_| ()),
        Err(ContextError::Locale {
            locale: tag("de"),
            declared: Some(tag("en")),
        }),
        "sources of another locale"
    );

    // The test app's CLDR source configures `Numbers`, which a layer over the base cannot.
    let [cldr, ..] = Language::English.sources();
    assert!(
        matches!(
            write(&honest_base(), &types(&[("t0", cldr)]), &[]),
            Err(RegisterError::Transaction {
                ref kind,
                cause: LoadError::Configured { .. },
            }) if kind.as_str() == "t0"
        ),
        "a source that configures a formatter"
    );
    let zero = "@locale en\n---\n[gate]\nlabel = Zero\n";
    let one = "@locale en\n---\n[gate]\nlabel = One\n";
    assert_eq!(
        write(&honest_base(), &types(&[("t0", zero), ("t1", one)]), &[]).map(drop),
        Err(RegisterError::Transaction {
            kind: kind("t1"),
            cause: LoadError::Repeated {
                id: "gate.label".to_owned(),
            },
        }),
        "two sources that word one id"
    );

    let mut records = honest();
    records[1].bytes = layer(&honest_base(), SOURCE);
    assert!(
        matches!(
            Registration::open(&laid_out(&records, &[]), functions()),
            Err(ReadError::Catalog {
                entry: 1,
                cause: CatalogError::Kind { expected: "base" }
            })
        ),
        "a wording that is a layer"
    );
    let german = base_of("de", &["de"], Bidi::Default, &["@locale de\n---\n"]);
    let mut records = honest();
    records[2].bytes = layer(&german, "@locale de\n---\n[gate]\nt1 = Typ eins\n");
    let blob = laid_out(&records, &[]);
    let text = request_naming(&["t1"]);
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("request");
    let registration = Registration::open(&blob, functions()).expect("the wording opens");
    assert!(
        matches!(
            registration.context(&request),
            Err(ReadError::Catalog {
                entry: 2,
                cause: CatalogError::Layer
            })
        ),
        "the layer of a named type compiled over another base"
    );
}

/// The source of the catalog fixtures' message `gate.read`, whose declared calls read the
/// variables `a` and `b`, in that order.
const READ: &str = "@locale en\n---\n[gate]\nread = .local $a = {1 :number} .local $b = {2 \
     :number minimumFractionDigits=$a} .local $c = {3 :number minimumFractionDigits=$b} {{{$c}}}\n";

/// What a fixture reads of a context: the catalog rule its reads break, if any.
type Check = dyn Fn(&Context<'_>) -> Option<CatalogError>;

/// Writes `value` at `offset` of `bytes`.
fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// The start of each record of the catalog `catalog`'s table `table`, in record order.
fn records_of(catalog: &[u8], table: usize) -> Vec<usize> {
    let offset = usize::try_from(u32_at(catalog, 20 + 8 * table)).expect("a usize");
    let count = usize::try_from(u32_at(catalog, 24 + 8 * table)).expect("a usize");
    (0..count)
        .map(|at| offset + at * 4 * RECORD_WORDS[table])
        .collect()
}

/// The bytes at the offset and length of the two words at `record` of `catalog`.
fn span_at(catalog: &[u8], record: usize) -> std::ops::Range<usize> {
    let offset = usize::try_from(u32_at(catalog, record)).expect("a usize");
    offset..offset + usize::try_from(u32_at(catalog, record + 4)).expect("a usize")
}

/// The record of `catalog`'s table `table` whose key is `key`.
fn record_keyed(catalog: &[u8], table: usize, key: &[u8]) -> usize {
    records_of(catalog, table)
        .into_iter()
        .find(|record| &catalog[span_at(catalog, *record)] == key)
        .expect("a record of the key")
}

/// Replaces the one occurrence of `from` within `range` of `catalog` by `to`, of its length.
fn replaced(catalog: &mut [u8], range: std::ops::Range<usize>, from: &[u8], to: &[u8]) {
    let at: Vec<usize> = catalog[range.clone()]
        .windows(from.len())
        .enumerate()
        .filter(|(_, window)| *window == from)
        .map(|(at, _)| range.start + at)
        .collect();
    assert_eq!(at.len(), 1, "one occurrence of {from:?}");
    catalog[at[0]..at[0] + to.len()].copy_from_slice(to);
}

/// One fixture per rule of the catalog format the reader checks, each a change to a wording of
/// the test app's English sources and [`READ`] or to its layers, refused with the rule's error:
/// when the registration opens, when a request's layers open, when a schema is asked for, when
/// a module over the context loads, and when a message resolves from its body.
#[test]
fn a_catalog_that_breaks_a_rule_is_refused_with_the_rule() {
    use siros_i18n::{Part, Table, Undecoded};
    let mut sources = Language::English.sources().to_vec();
    sources.push(READ);
    let base = base_of("en", &["en", "de-CH"], Bidi::Default, &sources);
    let wording = base.context().compile(&[]).expect("the wording compiles");
    let blob = |wording: &[u8], layers: &[(&[u8], Vec<u8>)]| {
        let mut records = vec![record(1, b"en,de-CH"), record(2, wording)];
        records.extend(layers.iter().map(|(name, layer)| named(3, name, layer)));
        laid_out(&records, &[])
    };
    let opened = |wording: &[u8]| match Registration::open(&blob(wording, &[]), functions()) {
        Err(ReadError::Catalog { entry: 1, cause }) => cause,
        other => panic!("the wording opens: {other:?}"),
    };
    let messages = records_of(&wording, 0);
    let mut table = wording.clone();
    put_u32(&mut table, 24, u32::MAX);
    let mut span = wording.clone();
    put_u32(&mut span, messages[0] + 4, u32::MAX - 1);
    let mut order = wording.clone();
    let (first, second) = (messages[0], messages[1]);
    let swapped: Vec<u8> = [&wording[second..second + 20], &wording[first..first + 20]].concat();
    order[first..first + 40].copy_from_slice(&swapped);
    let mut head = wording.clone();
    let head_start = usize::try_from(u32_at(&wording, 12)).expect("a usize");
    // The head: the kind byte, the locale `en` as an option of a text, then the bidi byte.
    head[head_start + 5] = 7;
    let past = u32::from(u16::MAX);
    let first_word = |table: usize, word: usize, value: u32| {
        let mut broken = wording.clone();
        put_u32(
            &mut broken,
            records_of(&wording, table)[0] + 4 * word,
            value,
        );
        broken
    };
    let format_named = first_word(3, 2, past);
    let schema_named = first_word(5, 2, past);
    let defaulted_past = first_word(4, 2, past);
    let named_twice = first_word(5, 2, u32_at(&wording, records_of(&wording, 5)[1] + 8));
    let tables = records_of(&wording, 6);
    let mut tables_swapped = wording.clone();
    let swapped: Vec<u8> = [
        &wording[tables[1]..tables[1] + 16],
        &wording[tables[0]..tables[0] + 16],
    ]
    .concat();
    tables_swapped[tables[0]..tables[0] + 32].copy_from_slice(&swapped);
    // The first table searched by key: its first key moved past the second.
    let keyed = tables
        .iter()
        .map(|record| usize::try_from(u32_at(&wording, record + 4)).expect("a usize"))
        .find(|index| wording[index + 4] == 0)
        .expect("a keyed table");
    let entries = usize::try_from(u32_at(&wording, keyed)).expect("a usize");
    let keys = keyed + 6 + entries * 2 * usize::from(wording[keyed + 5]);
    let mut unordered_keys = wording.clone();
    unordered_keys[keys] = b'~';
    for (broken, want, rule) in [
        (
            &table,
            CatalogError::Table {
                table: Table::Messages,
                offset: u32_at(&wording, 20),
                count: u32::MAX,
            },
            "a table past the catalog",
        ),
        (
            &span,
            CatalogError::Span {
                offset: u32_at(&wording, messages[0]),
                length: u32::MAX - 1,
                size: u32::try_from(wording.len()).expect("a u32"),
            },
            "a key past the catalog",
        ),
        (
            &order,
            CatalogError::Order {
                table: Table::Messages,
            },
            "keys that do not ascend",
        ),
        (
            &head,
            CatalogError::Undecoded {
                part: Part::Head,
                rule: Undecoded::Value,
            },
            "a head that breaks a rule of its encoding",
        ),
        (
            &format_named,
            CatalogError::Number {
                table: Table::Names,
                number: usize::from(u16::MAX),
            },
            "a format number past the formats",
        ),
        (
            &schema_named,
            CatalogError::Number {
                table: Table::SchemaNames,
                number: usize::from(u16::MAX),
            },
            "a schema number past the schemas",
        ),
        (
            &defaulted_past,
            CatalogError::Number {
                table: Table::Schemas,
                number: usize::from(u16::MAX),
            },
            "a default format number past the formats",
        ),
        (
            &named_twice,
            CatalogError::Named {
                table: Table::SchemaNames,
            },
            "a part named twice",
        ),
        (
            &tables_swapped,
            CatalogError::Order {
                table: Table::Tables,
            },
            "tables whose numbers do not ascend",
        ),
        (
            &unordered_keys,
            CatalogError::Undecoded {
                part: Part::Table,
                rule: Undecoded::Order,
            },
            "a table whose keys do not ascend",
        ),
    ] {
        assert_eq!(opened(broken), want, "{rule}");
    }

    // Rules a request's layers break: a layer that words an id its base words, two layers
    // that word one id, and a layer over a base of other formats and schemas.
    let plain = base_of(
        "en",
        &["en", "de-CH"],
        Bidi::Default,
        &Language::English.sources(),
    );
    let read_again = layer(&plain, "@locale en\n---\n[gate]\nread = Again\n");
    let label = "@locale en\n---\n[gate]\nlabel = Label\n";
    let schema = "@locale en\n---\n[schemas.extra]\nread = {n:2}\n";
    let mut extra = sources.clone();
    extra.push(schema);
    let other = base_of("en", &["en", "de-CH"], Bidi::Default, &extra);
    let layered = |layers: &[(&[u8], Vec<u8>)], kinds: &[&str]| {
        let blob = blob(&wording, layers);
        let registration = Registration::open(&blob, functions()).expect("the wording opens");
        let text = request_naming(kinds);
        let received = unsigned(&text).expect("received");
        let request = request_of(&received).expect("request");
        registration.context(&request).map(drop)
    };
    let repeated = |id: &str, entry| ReadError::Catalog {
        entry,
        cause: CatalogError::Repeated { id: id.to_owned() },
    };
    for (layers, kinds, want, rule) in [
        (
            vec![(&b"t1"[..], read_again)],
            &["t1"][..],
            repeated("gate.read", 2),
            "a layer that words an id of its base",
        ),
        (
            vec![
                (&b"t0"[..], layer(&base, label)),
                (&b"t1"[..], layer(&base, label)),
            ],
            &["t0", "t1"][..],
            repeated("gate.label", 3),
            "two layers that word one id",
        ),
        (
            vec![(&b"t1"[..], layer(&other, T1))],
            &["t1"][..],
            ReadError::Catalog {
                entry: 2,
                cause: CatalogError::Layer,
            },
            "a layer over a base of other schemas",
        ),
    ] {
        assert!(
            matches!(
                (layered(&layers, kinds), &want),
                (
                    Err(ReadError::Catalog { entry, cause }),
                    ReadError::Catalog { entry: wanted, cause: rule }
                ) if entry == *wanted && cause == *rule
            ),
            "{rule}"
        );
    }

    // Rules of the parts a resolution or a reader of values reads: a schema number, a read
    // schema's number and a table number past those the catalog holds, a format the default of
    // a schema it does not read, a format that needs fewer fields than a format it applies, and
    // a message's variables read without one an option names or out of order.
    let format_of = |name: &[u8]| {
        let named = record_keyed(&wording, 3, name);
        let at = usize::try_from(u32_at(&wording, named + 8)).expect("a usize");
        records_of(&wording, 2)[at]
    };
    let schema_number = |name: &[u8]| u32_at(&wording, record_keyed(&wording, 5, name) + 8);
    let (date, datetime) = (format_of(b"date"), format_of(b"datetime"));
    let needs_of = |record: usize| span_at(&wording, record);
    let body_of = |record: usize| {
        let start = usize::try_from(u32_at(&wording, record) + u32_at(&wording, record + 4))
            .expect("a usize");
        start..start + usize::try_from(u32_at(&wording, record + 8)).expect("a usize")
    };
    // A format's body starts with the number of its schema, one byte below 128.
    let mut schema_past = wording.clone();
    schema_past[body_of(date).start] = 0x7f;
    // `datetime`'s option `timeZone`: no listed value, no function's values, then the number of
    // the schema `time_zone`, one byte below 128.
    let zone = u8::try_from(schema_number(b"time_zone")).expect("a byte");
    let mut read_past = wording.clone();
    replaced(
        &mut read_past,
        body_of(datetime),
        &[b"\x08timeZone\x00\x00\x01".as_slice(), &[zone]].concat(),
        b"\x08timeZone\x00\x00\x01\x7f",
    );
    let mut table_past = wording.clone();
    put_u32(&mut table_past, *tables.last().expect("a table"), past);
    let offset_time =
        records_of(&wording, 4)[usize::try_from(schema_number(b"offset_time")).expect("a usize")];
    let date_number = u32_at(&wording, record_keyed(&wording, 3, b"date") + 8);
    let mut defaulted = wording.clone();
    put_u32(&mut defaulted, offset_time + 8, date_number);
    let mut needs_less = wording.clone();
    replaced(
        &mut needs_less,
        needs_of(datetime),
        b"\x04year",
        b"\x04yeaz",
    );
    let body = |from: &[u8], to: &[u8]| {
        let mut read = wording.clone();
        put_u32(&mut read, 32, 0);
        let record = record_keyed(&wording, 0, b"gate.read");
        let start = usize::try_from(u32_at(&wording, record + 8)).expect("a usize");
        let length = u32_at(&wording, record + 12) + u32_at(&wording, record + 16);
        let end = start + usize::try_from(length).expect("a usize");
        replaced(&mut read, start..end, from, to);
        read
    };
    let unread = body(b"\x02\x01a\x01b", b"\x02\x01c\x01b");
    let unordered = body(b"\x02\x01a\x01b", b"\x02\x01b\x01a");
    let resolving = |wording: &[u8], check: &Check| {
        let blob = blob(wording, &[]);
        let registration = Registration::open(&blob, functions()).expect("the wording opens");
        let text = request_naming(&["t1"]);
        let received = unsigned(&text).expect("received");
        let request = request_of(&received).expect("request");
        let context = registration.context(&request).expect("the context");
        check(&context)
    };
    let loaded = |module: &'static str| {
        move |context: &Context<'_>| match Context::over(context).module(module) {
            Err(LoadError::Catalog { cause }) => Some(cause),
            _ => None,
        }
    };
    let resolved_from = |context: &Context<'_>| match resolved(context, "gate.read") {
        Err(ResolveError::Catalog { cause, .. }) => Some(cause),
        _ => None,
    };
    let undecoded = |part, rule| CatalogError::Undecoded { part, rule };
    let literal_date = loaded("@locale en\n---\n[x]\nm = {|2026-01-02| :date}\n");
    let literal_datetime = loaded("@locale en\n---\n[x]\nm = {|2026-01-02T10:15:30Z| :datetime}\n");
    let rows: [(&[u8], &Check, CatalogError, &str); 7] = [
        (
            &schema_past,
            &literal_date,
            undecoded(Part::Format, Undecoded::Number),
            "a format's schema number past the schemas",
        ),
        (
            &read_past,
            &literal_datetime,
            undecoded(Part::Format, Undecoded::Number),
            "an option's read schema number past the schemas",
        ),
        (
            &table_past,
            &literal_date,
            undecoded(Part::Format, Undecoded::Number),
            "a table number the catalog lacks",
        ),
        (
            &defaulted,
            &literal_date,
            undecoded(Part::Format, Undecoded::Value),
            "a format the default of a schema it does not read",
        ),
        (
            &needs_less,
            &literal_datetime,
            undecoded(Part::Format, Undecoded::Value),
            "a format that needs fewer fields than a format it applies",
        ),
        (
            &unread,
            &resolved_from,
            undecoded(Part::Message, Undecoded::Value),
            "a variable an option names that the message does not read",
        ),
        (
            &unordered,
            &resolved_from,
            undecoded(Part::Message, Undecoded::Order),
            "a variable read before one its options name",
        ),
    ];
    for (broken, check, want, rule) in rows {
        assert_eq!(
            resolving(&wording, check),
            None,
            "the honest wording: {rule}"
        );
        assert_eq!(resolving(broken, check), Some(want), "{rule}");
    }
}

/// Two types whose metadata is one object convert to one source: the writer writes its layer
/// once, under both types, and a request naming both types opens it.
#[test]
fn one_source_under_two_types_is_written_once_and_opens() {
    let one = "@locale en\n---\n[gate]\nlabel = One\n";
    let base = honest_base();
    let blob = write(&base, &types(&[("t0", one), ("t1", one)]), &[]).expect("written");
    let names: [&[u8]; 4] = [b"", b"", b"t0", b"t1"];
    let span = |entry: usize| {
        let start = start_of(&names, entry) + 1;
        (u32_at(&blob, start), u32_at(&blob, start + 4))
    };
    assert_eq!(span(2), span(3), "one layer's bytes");
    let (offset, length) = span(3);
    assert_eq!(
        usize::try_from(offset + length).expect("a usize"),
        blob.len(),
        "the layer ends the blob"
    );
    assert_eq!(
        &blob[usize::try_from(offset).expect("a usize")..],
        layer(&base, one).as_slice()
    );
    let registration = Registration::open(&blob, functions()).expect("opened");
    let text = request_naming(&["t0", "t1"]);
    let received = unsigned(&text).expect("received");
    let request = request_of(&received).expect("request");
    let context = registration
        .context(&request)
        .expect("a request naming both types opens");
    assert_eq!(resolved(&context, "gate.label"), Ok("One".to_owned()));
}

/// A reader over bytes that sends each range of bytes it reads.
struct Counting {
    bytes: Vec<u8>,
    reads: mpsc::Sender<(u64, u64)>,
}

impl ReadAt for Counting {
    fn size(&self) -> io::Result<u64> {
        self.bytes.size()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> io::Result<()> {
        self.bytes.read_at(offset, into)?;
        let end = offset + u64::try_from(into.len()).expect("a length");
        self.reads.send((offset, end)).map_err(io::Error::other)
    }
}

/// The ranges, adjacent ones joined.
fn joined(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

/// The bytes of a range list.
fn length_of(ranges: &[(u64, u64)]) -> u64 {
    ranges.iter().map(|(start, end)| end - start).sum()
}

/// The bytes of the catalog header and head at `offset` of `blob`: the catalog format's 76
/// header bytes, then the head, whose length the header's u32 at 16 gives.
fn head_of(blob: &[u8], offset: u32) -> (u64, u64) {
    let start = usize::try_from(offset).expect("a usize");
    let head = u32_at(blob, start + 16);
    (u64::from(offset), u64::from(offset) + 76 + u64::from(head))
}

/// The words of a record of each of a catalog's tables, in the header's order: messages, held
/// texts, formats, format names, schemas, schema names and tables.
const RECORD_WORDS: [usize; 7] = [5, 4, 3, 3, 3, 3, 4];

/// The word of a record of each table of the header's order where the span of bytes a catalog
/// reads when it opens starts, the offset and the length of a key or of a table's index; `None`
/// for a table whose records alone it reads.
const SPANS: [Option<usize>; 7] = [Some(0), Some(0), None, Some(0), None, Some(0), Some(1)];

/// The bytes a catalog at `offset` of `blob` reads when it opens beside its header and head:
/// each table's records, and for the tables of [`SPANS`] the span from the first key's or
/// index's start to the last one's end.
fn indexes_of(blob: &[u8], offset: u32) -> Vec<(u64, u64)> {
    let start = usize::try_from(offset).expect("a usize");
    let mut ranges = Vec::new();
    for (table, (words, spans)) in RECORD_WORDS.iter().zip(SPANS).enumerate() {
        let at = start + 20 + 8 * table;
        let (records, count) = (u32_at(blob, at), u32_at(blob, at + 4));
        if count == 0 {
            continue;
        }
        let size = 4 * u32::try_from(*words).expect("a u32");
        ranges.push((
            u64::from(offset + records),
            u64::from(offset + records + count * size),
        ));
        let Some(word) = spans else {
            continue;
        };
        let spanned = (0..count).map(|record| {
            let at = start + usize::try_from(records + record * size).expect("a usize") + 4 * word;
            let key = u32_at(blob, at);
            (key, key + u32_at(blob, at + 4))
        });
        let from = spanned.clone().map(|(key, _)| key).min().expect("a record");
        let to = spanned.map(|(_, end)| end).max().expect("a record");
        ranges.push((u64::from(offset + from), u64::from(offset + to)));
    }
    ranges
}

/// The span of each schema's value in the catalog at `offset` of `blob`.
fn schema_values_of(blob: &[u8], offset: u32) -> Vec<(u64, u64)> {
    let start = usize::try_from(offset).expect("a usize");
    let (records, count) = (u32_at(blob, start + 52), u32_at(blob, start + 56));
    (0..count)
        .map(|record| {
            let at = start + usize::try_from(records + record * 12).expect("a usize");
            let value = offset + u32_at(blob, at);
            (u64::from(value), u64::from(value + u32_at(blob, at + 4)))
        })
        .collect()
}

/// The bytes-read gate (I37): over a registration of the test app's English sources and the
/// types `t0` and `t1`, opening reads the header, the directory, the priority list and the
/// wording's header, head and indexes, each once; a request that names `t1` reads `t1`'s
/// layer's header, head and indexes; resolving reads records of the two catalogs, and no byte
/// of `t0`'s layer nor of a schema the resolutions do not read.
#[test]
fn a_request_reads_the_heads_and_the_records_its_texts_need() {
    let t0 = "@locale en\n---\n[gate]\nt0 = Type zero\n";
    let base = base_of(
        "en",
        &["en", "de"],
        Bidi::None,
        &Language::English.sources(),
    );
    let blob = write(&base, &types(&[("t1", T1), ("t0", t0)]), &[]).expect("written");
    let names: [&[u8]; 4] = [b"", b"", b"t0", b"t1"];
    let span = |entry: usize| {
        let start = start_of(&names, entry) + 1;
        let offset = u32_at(&blob, start);
        (offset, offset + u32_at(&blob, start + 4))
    };
    let directory_end = u64::try_from(start_of(&names, 4)).expect("a u64");
    let (priority, wording, zero, one) = (span(0), span(1), span(2), span(3));
    assert_eq!(
        u64::from(priority.0),
        directory_end,
        "the entries follow the directory"
    );

    let (sender, reads) = mpsc::channel();
    let counting = Counting {
        bytes: blob.clone(),
        reads: sender,
    };
    let registration = Registration::open(&counting, functions()).expect("opened");
    let opening: Vec<(u64, u64)> = reads.try_iter().collect();
    let wording_head = head_of(&blob, wording.0);
    let mut opened = vec![(0, u64::from(priority.1)), wording_head];
    opened.extend(indexes_of(&blob, wording.0));
    assert_eq!(
        joined(opening.clone()),
        joined(opened),
        "the header, the directory, the priority list and the wording's head and indexes"
    );
    assert_eq!(
        length_of(&opening),
        length_of(&joined(opening.clone())),
        "each byte once"
    );

    let text = request_naming(&["t1"]);
    let received = unsigned(&text).expect("received");
    let request: Request<'_> = request_of(&received).expect("request");
    let context = registration.context(&request).expect("the context");
    let layering: Vec<(u64, u64)> = reads.try_iter().collect();
    let mut layered = vec![head_of(&blob, one.0)];
    layered.extend(indexes_of(&blob, one.0));
    assert_eq!(
        joined(layering.clone()),
        joined(layered),
        "t1's layer's head and indexes"
    );
    assert_eq!(
        length_of(&layering),
        length_of(&joined(layering.clone())),
        "each byte once"
    );

    assert_eq!(resolved(&context, "gate.t1"), Ok("Type one".to_owned()));
    assert!(matches!(
        resolved(&context, "gate.t0"),
        Err(ResolveError::Unknown { .. })
    ));
    assert_eq!(
        context
            .resolve(&siros_openid4vp::rows::WalletText::None)
            .map(|text| text.to_string()),
        Ok("None".to_owned())
    );
    let resolving: Vec<(u64, u64)> = reads.try_iter().collect();
    let within = |(start, end): (u64, u64), (from, to): (u32, u32)| {
        start >= u64::from(from) && end <= u64::from(to)
    };
    assert!(
        resolving
            .iter()
            .all(|read| within(*read, wording) || within(*read, one)),
        "resolutions read the wording and t1's layer: {resolving:?}"
    );
    let (opened, layered) = (length_of(&opening), length_of(&layering));
    let every: Vec<(u64, u64)> = [opening, layering, resolving.clone()].concat();
    assert!(
        every
            .iter()
            .all(|(start, end)| *end <= u64::from(zero.0) || *start >= u64::from(zero.1)),
        "no byte of t0's layer"
    );
    let schemas = schema_values_of(&blob, wording.0);
    assert!(!schemas.is_empty(), "the wording holds schemas");
    assert!(
        every
            .iter()
            .all(|(start, end)| schemas.iter().all(|(from, to)| end <= from || start >= to)),
        "no byte of a schema"
    );
    let read = length_of(&joined(every));
    println!(
        "read {read} of {} bytes: directory end {directory_end}, priority {}, wording {} \
         (head {}), t0 {} unread, t1 {} (head {}); opening read {opened}, the layer {layered}; \
         three resolutions read {} bytes in {} reads",
        blob.len(),
        priority.1 - priority.0,
        wording.1 - wording.0,
        wording_head.1 - wording_head.0,
        zero.1 - zero.0,
        one.1 - one.0,
        head_of(&blob, one.0).1 - u64::from(one.0),
        length_of(&resolving),
        resolving.len(),
    );
}

/// A message with an id and no arguments.
struct Bare(&'static str);

impl siros_i18n::Message for Bare {
    fn id(&self) -> &str {
        self.0
    }

    fn arg(&self, _: &str) -> Option<&dyn siros_i18n::Arg> {
        None
    }
}
