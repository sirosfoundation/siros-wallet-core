//! The registration's format, as the crate README's "Format" lays it out: the writer writes that
//! layout and the reader gives back what was written; a registration that breaks a rule is
//! refused with that rule's error; sources that do not load are refused by the base, a wording
//! that is no catalog by the reader; opening reads the header, the directory, the priority list
//! and the head of the wording, and resolving reads the records its texts need.

use std::io;
use std::sync::mpsc;

use siros_credman::register::write;
use siros_credman::{Base, ContextError, Kind, Malformed, ReadError, Registration};
use siros_i18n::{
    Bidi, Builder, CatalogError, Context, Functions, LoadError, LocaleTag, ReadAt, ResolveError,
};
use siros_openid4vp::rows::{Choice, Preselection};
use siros_syntax::AllOf;
use siros_testkit::render::Language;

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

/// A record of the directory and its entry's bytes.
struct Record {
    code: u8,
    bytes: Vec<u8>,
}

fn record(code: u8, bytes: &[u8]) -> Record {
    Record {
        code,
        bytes: bytes.to_vec(),
    }
}

/// A directory record's bytes.
const RECORD: usize = 9;

/// The header's bytes.
const HEADER: usize = 18;

/// The honest base's offer shape and preselection, and the README's codes of them.
const SETTINGS: (Choice, Preselection) = (Choice::LetChoose, Preselection::All);
const CODES: [u8; 2] = [2, 3];

/// The README's layout of `records`, with `tail` after the last record inside the directory: the
/// header with [`CODES`], the directory, then the entries back to back.
fn laid_out(records: &[Record], tail: &[u8]) -> Vec<u8> {
    let directory = records.len() * RECORD + tail.len();
    let mut blob = vec![0x89, 0x53, 0x43, 0x4D, 0x0D, 0x0A, 0x1A, 0x0A];
    blob.extend(2_u32.to_le_bytes());
    blob.extend(u32::try_from(directory).expect("a u32").to_le_bytes());
    blob.extend(CODES);
    let mut offset = HEADER + directory;
    for r in records {
        blob.push(r.code);
        blob.extend(u32::try_from(offset).expect("a u32").to_le_bytes());
        blob.extend(u32::try_from(r.bytes.len()).expect("a u32").to_le_bytes());
        offset += r.bytes.len();
    }
    blob.extend(tail);
    for r in records {
        blob.extend(&r.bytes);
    }
    blob
}

/// Where the directory record at position `entry` starts.
const fn start_of(entry: usize) -> usize {
    HEADER + entry * RECORD
}

/// The u32 at `offset` of `blob`.
fn u32_at(blob: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(blob[offset..offset + 4].try_into().expect("four bytes"))
}

fn tag(text: &str) -> LocaleTag {
    LocaleTag::parse(text).expect("a tag")
}

/// The base of `sources` in `locale` under `bidi`, the priority list `priority`, the offer shape
/// and preselection `settings`.
fn base_of(
    locale: &str,
    priority: &[&str],
    settings: (Choice, Preselection),
    bidi: Bidi,
    sources: &[&str],
) -> Base {
    Base::load(
        tag(locale),
        AllOf::new(priority.iter().map(|text| tag(text)).collect()).expect("tags"),
        settings.0,
        settings.1,
        bidi,
        builder(),
        AllOf::new(sources.iter().map(|source| (*source).to_owned()).collect()).expect("sources"),
    )
    .expect("the base loads")
}

/// The base of the honest registration: locale `en`, priority `en,de-CH`, [`SETTINGS`], the
/// Default Bidi Strategy and one source.
fn honest_base() -> Base {
    base_of("en", &["en", "de-CH"], SETTINGS, Bidi::Default, &[SOURCE])
}

/// The records of a registration that keeps every rule: the honest base's priority list and
/// wording.
fn honest() -> Vec<Record> {
    vec![
        record(1, b"en,de-CH"),
        record(
            2,
            &honest_base()
                .context()
                .compile(&[])
                .expect("the wording compiles"),
        ),
    ]
}

/// The text `context` resolves for the message `id` that names no argument.
fn resolved(context: &Context<'_>, id: &str) -> Result<String, ResolveError> {
    context.resolve(&Bare(id)).map(|text| text.to_string())
}

/// The text `context` resolves for the message `id`, each argument of `keys` given as `1`.
fn given(context: &Context<'_>, id: &str, keys: &[String]) -> Result<String, ResolveError> {
    context
        .resolve(&Arguments { id, keys })
        .map(|text| text.to_string())
}

/// The argument keys each message of `catalog` names, in record order: its head's keys, after
/// the byte that says whether a text is held, a text of a varint length, each key and a space.
fn arguments_of(catalog: &[u8]) -> Vec<Vec<String>> {
    records_of(catalog, 0)
        .into_iter()
        .map(|record| {
            let mut at = usize::try_from(u32_at(catalog, record + 8)).expect("a usize") + 1;
            let (mut length, mut shift) = (0, 0);
            loop {
                let byte = catalog[at];
                at += 1;
                length |= usize::from(byte & 0x7f) << shift;
                shift += 7;
                if byte & 0x80 == 0 {
                    break;
                }
            }
            std::str::from_utf8(&catalog[at..at + length])
                .expect("UTF-8 keys")
                .split_terminator(' ')
                .map(str::to_owned)
                .collect()
        })
        .collect()
}

/// The writer writes the README's layout, equal inputs equal bytes, and the reader gives back
/// what was written: the priority list, the settings, and the wording of every source.
#[test]
fn the_reader_gives_back_what_the_writer_writes() {
    let written = write(&honest_base(), &[]).expect("written");
    assert_eq!(
        written,
        laid_out(&honest(), &[]),
        "the writer writes the README's layout"
    );
    let honest = Registration::open(&written, functions()).expect("opened");
    assert_eq!((honest.choice(), honest.preselection()), SETTINGS);
    let settings = (Choice::First, Preselection::First);
    let base = base_of(
        "zh-Hant-TW",
        &["zh-Hant-TW", "en", "de-CH-x-phonebk"],
        settings,
        Bidi::None,
        &[
            "@locale zh-Hant-TW\n---\n",
            "@locale zh-Hant-TW\n---\n[first]\nlabel = first\n",
            "@locale zh-Hant-TW\n---\n[third]\nlabel = third, بالعربية\n",
        ],
    );
    let blob = write(&base, &[]).expect("written");
    assert_eq!(
        write(&base, &[]).expect("written"),
        blob,
        "equal inputs write equal bytes"
    );
    let registration = Registration::open(&blob, functions()).expect("opened");
    assert_eq!(registration.priority(), base.priority());
    assert_eq!(
        (registration.choice(), registration.preselection()),
        settings
    );
    let context = registration.context();
    assert_eq!(resolved(context, "first.label"), Ok("first".to_owned()));
    assert_eq!(
        resolved(context, "third.label"),
        Ok("third, بالعربية".to_owned())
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
/// refused with the rule's error.
#[test]
fn a_registration_that_breaks_a_rule_is_refused_with_the_rule() {
    let honest_blob = laid_out(&honest(), &[]);
    let size = u32::try_from(honest_blob.len()).expect("a u32");
    assert!(
        Registration::open(&honest_blob, functions()).is_ok(),
        "the honest registration opens"
    );
    let offset = |entry: usize| u32_at(&honest_blob, start_of(entry) + 1);
    let length = |entry: usize| u32_at(&honest_blob, start_of(entry) + 5);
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
    let span = changed(start_of(1) + 5, &(length(1) + 1).to_le_bytes());
    let tiling = {
        let mut blob = honest_blob.clone();
        let (priority, wording) = (start_of(0) + 1, start_of(1) + 1);
        blob[priority..priority + 4].copy_from_slice(&offset(1).to_le_bytes());
        blob[wording..wording + 4].copy_from_slice(&offset(0).to_le_bytes());
        blob
    };
    let mut trailing = honest_blob.clone();
    trailing.push(0);
    let fixtures: Vec<(&str, Vec<u8>, Malformed)> = vec![
        (
            "a truncated header",
            honest_blob[..HEADER - 1].to_vec(),
            Malformed::Header { size: 17 },
        ),
        ("another magic", changed(3, b"m"), Malformed::Magic),
        (
            "a version-1 blob",
            changed(8, &1_u32.to_le_bytes()),
            Malformed::Version { version: 1 },
        ),
        (
            "an unknown offer shape",
            changed(16, &[3]),
            Malformed::Choice { code: 3 },
        ),
        (
            "an unknown preselection",
            changed(17, &[0]),
            Malformed::Preselection { code: 0 },
        ),
        (
            "a directory past the blob's end",
            changed(12, &(size - 17).to_le_bytes()),
            Malformed::Directory {
                length: size - 17,
                size,
            },
        ),
        (
            "a directory that ends inside a record",
            laid_out(&honest(), &[3]),
            Malformed::Entry { entry: 2 },
        ),
        (
            "an unknown kind",
            with(&|records| records.push(record(3, SOURCE.as_bytes()))),
            Malformed::Kind { entry: 2, code: 3 },
        ),
        (
            "a span past the blob's end",
            span,
            Malformed::Span {
                entry: 1,
                offset: offset(1),
                length: length(1) + 1,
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
            "a second priority list",
            with(&|records| records.insert(1, record(1, b"de"))),
            Malformed::Repeated {
                entry: 1,
                kind: Kind::Priority,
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
/// that does not load and sources of another locale; the reader refuses a wording that is no
/// catalog.
#[test]
fn sources_that_do_not_load_and_catalogs_that_do_not_open_are_refused() {
    let base = |locale: &str, sources: &[&str]| {
        Base::load(
            tag(locale),
            AllOf::one(tag("en")),
            SETTINGS.0,
            SETTINGS.1,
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
    let mut records = honest();
    records[1].bytes = b"en,de-CH".to_vec();
    assert!(
        matches!(
            Registration::open(&laid_out(&records, &[]), functions()),
            Err(ReadError::Catalog {
                entry: 1,
                cause: CatalogError::Header { size: 8 }
            })
        ),
        "a wording that is no catalog"
    );
}

/// The source of the catalog fixtures' messages: `gate.read`, whose declared calls read the
/// variables `a` and `b`, in that order, and `gate.date` and `gate.datetime`, which format a
/// literal.
const READ: &str = "@locale en\n---\n[gate]\nread = .local $a = {1 :number} .local $b = {2 \
     :number minimumFractionDigits=$a} .local $c = {3 :number minimumFractionDigits=$b} {{{$c}}}\n\
     date = {|2026-01-02| :date}\ndatetime = {|2026-01-02T10:15:30Z| :datetime}\n\
     chained = .local $a = {$x :string} .local $b = {$a :string} {{{$b}}}\n";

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

/// One fixture per rule of the catalog format, each a change to a wording of the test app's
/// English sources and [`READ`], refused with the rule's error: by the reader when the
/// registration opens or when a message resolves from its body, for a rule that keeps a read
/// within the bytes; by the writer's check ([`Context::verify`]) for a rule the reader trusts.
#[test]
fn a_catalog_that_breaks_a_rule_is_refused_with_the_rule() {
    use siros_i18n::{Part, Table, Undecoded};
    let mut sources = Language::English.sources().to_vec();
    sources.push(READ);
    let base = base_of("en", &["en", "de-CH"], SETTINGS, Bidi::Default, &sources);
    let wording = base.context().compile(&[]).expect("the wording compiles");
    let blob = |wording: &[u8]| laid_out(&[record(1, b"en,de-CH"), record(2, wording)], &[]);
    let opened = |wording: &[u8]| match Registration::open(&blob(wording), functions()) {
        Err(ReadError::Catalog { entry: 1, cause }) => cause,
        other => panic!("the wording opens: {other:?}"),
    };
    let verified = |wording: &[u8]| Context::verify(&wording, functions()).err();
    assert_eq!(verified(&wording), None, "the honest wording");
    let messages = records_of(&wording, 0);
    let mut table = wording.clone();
    put_u32(&mut table, 24, u32::MAX);
    let mut span = wording.clone();
    put_u32(&mut span, messages[0] + 4, u32::MAX - 1);
    let mut order = wording.clone();
    let (first, second) = (messages[0], messages[1]);
    let swapped: Vec<u8> = [&wording[second..second + 20], &wording[first..first + 20]].concat();
    order[first..first + 40].copy_from_slice(&swapped);
    let mut unwritten = wording.clone();
    let last_id = span_at(&wording, *messages.last().expect("a message"));
    unwritten[last_id.end - 1] = 0xff;
    let mut head = wording.clone();
    let head_start = usize::try_from(u32_at(&wording, 12)).expect("a usize");
    // The head: the locale `en` as an option of a text, then the bidi byte.
    head[head_start + 4] = 7;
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
    // The first table searched by key: its first key moved past the second.
    let keyed = tables
        .iter()
        .map(|record| usize::try_from(u32_at(&wording, *record)).expect("a usize"))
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
            &head,
            CatalogError::Undecoded {
                part: Part::Head,
                rule: Undecoded::Value,
            },
            "a head that breaks a rule of its encoding",
        ),
    ] {
        assert_eq!(opened(broken), want, "{rule}");
        assert_eq!(verified(broken), Some(want), "the writer: {rule}");
    }
    for (broken, want, rule) in [
        (
            &order,
            CatalogError::Order {
                table: Table::Messages,
            },
            "keys that do not ascend",
        ),
        (
            &unwritten,
            CatalogError::Undecoded {
                part: Part::Message,
                rule: Undecoded::Text,
            },
            "an id that is no UTF-8",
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
            &unordered_keys,
            CatalogError::Undecoded {
                part: Part::Table,
                rule: Undecoded::Order,
            },
            "a table whose keys do not ascend",
        ),
    ] {
        assert_eq!(verified(broken), Some(want), "{rule}");
    }

    // Rules of the parts a resolution or a reader of values reads: the reader's, a schema
    // number, a read schema's number and a table number past those the catalog holds; the
    // writer's, a format the default of a schema it does not read, a format that needs fewer
    // fields than a format it applies, and a message's variables read without one an option
    // names or out of order.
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
    // No table record: each table a schema names is past them.
    let mut table_past = wording.clone();
    put_u32(&mut table_past, 24 + 8 * 6, 0);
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
    let body_of_message = |id: &[u8], from: &[u8], to: &[u8]| {
        let mut read = wording.clone();
        put_u32(&mut read, 32, 0);
        let record = record_keyed(&wording, 0, id);
        let start = usize::try_from(u32_at(&wording, record + 8)).expect("a usize");
        let length = u32_at(&wording, record + 12) + u32_at(&wording, record + 16);
        let end = start + usize::try_from(length).expect("a usize");
        replaced(&mut read, start..end, from, to);
        read
    };
    let body = |from: &[u8], to: &[u8]| body_of_message(b"gate.read", from, to);
    let unread = body(b"\x02\x01a\x01b", b"\x02\x01c\x01b");
    let unordered = body(b"\x02\x01a\x01b", b"\x02\x01b\x01a");
    // `$b`'s operand, the call declared at 0, made its own place.
    let cycle = body_of_message(b"gate.chained", b"\x01b\x03\x00", b"\x01b\x03\x01");
    // Each resolution reads its message's body: the held table counts no text.
    let resolving = |wording: &[u8], check: &Check| {
        let mut bodies = wording.to_vec();
        put_u32(&mut bodies, 32, 0);
        let blob = blob(&bodies);
        let registration = Registration::open(&blob, functions()).expect("the wording opens");
        check(registration.context())
    };
    let resolved_of = |id: &'static str| {
        move |context: &Context<'_>| match resolved(context, id) {
            Err(ResolveError::Catalog { cause, .. }) => Some(cause),
            _ => None,
        }
    };
    let undecoded = |part, rule| CatalogError::Undecoded { part, rule };
    let literal_date = resolved_of("gate.date");
    let literal_datetime = resolved_of("gate.datetime");
    let chained = resolved_of("gate.chained");
    let rows: [(&[u8], &Check, CatalogError, &str); 4] = [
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
            undecoded(Part::Table, Undecoded::Number),
            "a table number the catalog lacks",
        ),
        (
            &cycle,
            &chained,
            undecoded(Part::Message, Undecoded::Order),
            "a declaration's operand at or after its own place",
        ),
    ];
    for (broken, check, want, rule) in rows {
        assert_eq!(
            resolving(&wording, check),
            None,
            "the honest wording: {rule}"
        );
        assert_eq!(resolving(broken, check), Some(want.clone()), "{rule}");
        assert_eq!(verified(broken), Some(want), "the writer: {rule}");
    }
    for (broken, want, rule) in [
        (
            &defaulted,
            undecoded(Part::Format, Undecoded::Value),
            "a format the default of a schema it does not read",
        ),
        (
            &needs_less,
            undecoded(Part::Format, Undecoded::Value),
            "a format that needs fewer fields than a format it applies",
        ),
        (
            &unread,
            undecoded(Part::Message, Undecoded::Value),
            "a variable an option names that the message does not read",
        ),
        (
            &unordered,
            undecoded(Part::Message, Undecoded::Order),
            "a variable read before one its options name",
        ),
    ] {
        assert_eq!(verified(broken), Some(want), "{rule}");
    }
}

/// The keys of `catalog`'s table `table`, as texts.
fn keys_of(catalog: &[u8], table: usize) -> Vec<String> {
    records_of(catalog, table)
        .into_iter()
        .map(|record| String::from_utf8(catalog[span_at(catalog, record)].to_vec()).expect("UTF-8"))
        .collect()
}

/// Whatever the writer's check accepts, the reader resolves as the model does. Of 300 changes
/// of one byte to a wording of the test app's English sources and [`READ`], half within its
/// header and table records, and the change of `gate.chained`'s argument key `x` to `y`, each
/// that [`Context::verify`] accepts opens and resolves each message, each argument the
/// wording's message names given, as the context its sources loaded does: the same text or
/// error where the resolution reads no changed byte, and a text where the model's is a text
/// where it reads one. Each schema reads a value.
#[test]
fn what_the_writer_accepts_the_reader_resolves_as_the_model() {
    let mut sources = Language::English.sources().to_vec();
    sources.push(READ);
    let base = base_of("en", &["en", "de-CH"], SETTINGS, Bidi::Default, &sources);
    let wording = base.context().compile(&[]).expect("the wording compiles");
    let ids = keys_of(&wording, 0);
    let keys = arguments_of(&wording);
    let model: Vec<Result<String, ResolveError>> = ids
        .iter()
        .zip(&keys)
        .map(|(id, keys)| given(base.context(), id, keys))
        .collect();
    // The records end where the data starts: after the last table's records.
    let records = usize::try_from(u32_at(&wording, 20 + 8 * 6)).expect("a usize")
        + 4 * RECORD_WORDS[6] * usize::try_from(u32_at(&wording, 24 + 8 * 6)).expect("a usize");
    // xorshift64: a fixed sequence of changes.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut changes: Vec<(usize, u8)> = (0..300)
        .map(|change| {
            let within = if change % 2 == 0 {
                records
            } else {
                wording.len()
            };
            let at = next() % u64::try_from(within).expect("a u64");
            let flip = u8::try_from(next() % 255).expect("a byte") + 1;
            (usize::try_from(at).expect("a usize"), flip)
        })
        .collect();
    // The head of `gate.chained`: whether a text is held, the keys' length, then the key `x`.
    let chained = record_keyed(&wording, 0, b"gate.chained");
    let key = usize::try_from(u32_at(&wording, chained + 8)).expect("a usize") + 2;
    assert_eq!(&wording[key..key + 2], b"x ", "the key of gate.chained");
    changes.push((key, b'x' ^ b'y'));
    let (mut accepted, mut refused, mut compared) = (0, 0, 0);
    for (at, flip) in changes {
        let mut changed = wording.clone();
        changed[at] ^= flip;
        if Context::verify(&changed.as_slice(), functions()).is_err() {
            refused += 1;
            continue;
        }
        accepted += 1;
        let (sender, reads) = mpsc::channel();
        let counting = Counting {
            bytes: changed.clone(),
            reads: sender,
        };
        let changed_at = u64::try_from(at).expect("a u64");
        let read = |reads: &mpsc::Receiver<(u64, u64)>| {
            reads
                .try_iter()
                .any(|(start, end)| (start..end).contains(&changed_at))
        };
        let window = siros_i18n::Window::whole(&counting).expect("a window");
        let context = Context::open(window, functions())
            .unwrap_or_else(|cause| panic!("byte {at} ^ {flip}: the wording opens: {cause:?}"));
        let opening = read(&reads);
        // A change the check accepts may rename a message: its ids are the changed catalog's,
        // each in its record's place.
        let renamed = keys_of(&changed, 0);
        assert_eq!(renamed.len(), ids.len(), "byte {at} ^ {flip}: the messages");
        for (((id, wanted), held), keys) in renamed.iter().zip(&model).zip(&ids).zip(&keys) {
            let got = given(&context, id, keys);
            if opening || read(&reads) {
                assert!(
                    got.is_ok() || wanted.is_err(),
                    "byte {at} ^ {flip}: {held} as {id} resolves: {got:?}, the model {wanted:?}"
                );
            } else {
                compared += 1;
                assert_eq!(&got, wanted, "byte {at} ^ {flip}: {held} as {id}");
            }
        }
        // A change the check accepts may rename a schema: its names are the changed catalog's.
        for name in &keys_of(&changed, 5) {
            let schema = context.schemas().named(name).expect("a schema of the name");
            let read = schema.value("2026-01-02").map(drop);
            assert_eq!(read, Ok(()), "byte {at} ^ {flip}: {name} reads a value");
        }
    }
    assert!(
        accepted > 0 && refused > 0 && compared > 0,
        "{accepted} accepted, {refused} refused, {compared} compared"
    );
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
const RECORD_WORDS: [usize; 7] = [5, 4, 3, 3, 3, 3, 3];

/// The word of a record of each table of the header's order where the span of bytes a catalog
/// reads when it opens starts, the offset and the length of a key; `None` for a table whose
/// records alone it reads.
const SPANS: [Option<usize>; 7] = [Some(0), Some(0), None, Some(0), None, Some(0), None];

/// The bytes a catalog at `offset` of `blob` reads when it opens beside its header and head:
/// each table's records, and for the tables of [`SPANS`] the span from the first key's start to
/// the last one's end.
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

/// The bytes-read gate (I37): over a registration of the test app's English sources, opening
/// reads the header, the directory, the priority list and the wording's header, head and
/// indexes, each once; resolving reads records of the wording alone, and no byte of a schema
/// the resolutions do not read.
#[test]
fn a_request_reads_the_heads_and_the_records_its_texts_need() {
    let base = base_of(
        "en",
        &["en", "de"],
        SETTINGS,
        Bidi::None,
        &Language::English.sources(),
    );
    let blob = write(&base, &[]).expect("written");
    let span = |entry: usize| {
        let start = start_of(entry) + 1;
        let offset = u32_at(&blob, start);
        (offset, offset + u32_at(&blob, start + 4))
    };
    let directory_end = u64::try_from(start_of(2)).expect("a u64");
    let (priority, wording) = (span(0), span(1));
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

    let context = registration.context();
    assert_eq!(
        context
            .resolve(&siros_openid4vp::rows::WalletText::None)
            .map(|text| text.to_string()),
        Ok("None".to_owned())
    );
    assert!(matches!(
        resolved(context, "gate.t0"),
        Err(ResolveError::Unknown { .. })
    ));
    let resolving: Vec<(u64, u64)> = reads.try_iter().collect();
    let within = |(start, end): (u64, u64), (from, to): (u32, u32)| {
        start >= u64::from(from) && end <= u64::from(to)
    };
    assert!(
        resolving.iter().all(|read| within(*read, wording)),
        "resolutions read the wording: {resolving:?}"
    );
    let opened = length_of(&opening);
    let every: Vec<(u64, u64)> = [opening, resolving.clone()].concat();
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
         (head {}); opening read {opened}; two resolutions read {} bytes in {} reads",
        blob.len(),
        priority.1 - priority.0,
        wording.1 - wording.0,
        wording_head.1 - wording_head.0,
        length_of(&resolving),
        resolving.len(),
    );
}

/// A message with an id and no arguments.
struct Bare<'a>(&'a str);

/// A message that gives each argument of `keys` as `1`.
struct Arguments<'a> {
    id: &'a str,
    keys: &'a [String],
}

impl siros_i18n::Message for Arguments<'_> {
    fn id(&self) -> &str {
        self.id
    }

    fn arg(&self, key: &str) -> Option<&dyn siros_i18n::Arg> {
        self.keys
            .iter()
            .any(|held| held == key)
            .then_some(&1_u64 as &dyn siros_i18n::Arg)
    }
}

impl siros_i18n::Message for Bare<'_> {
    fn id(&self) -> &str {
        self.0
    }

    fn arg(&self, _: &str) -> Option<&dyn siros_i18n::Arg> {
        None
    }
}
