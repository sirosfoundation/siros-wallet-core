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

/// The README's layout of `records`, with `tail` after the last record inside the directory: the
/// header, the directory, then the entries back to back.
fn laid_out(records: &[Record], tail: &[u8]) -> Vec<u8> {
    let directory = records.len() * RECORD + tail.len();
    let mut blob = vec![0x89, 0x53, 0x43, 0x4D, 0x0D, 0x0A, 0x1A, 0x0A];
    blob.extend(1_u32.to_le_bytes());
    blob.extend(u32::try_from(directory).expect("a u32").to_le_bytes());
    let mut offset = 16 + directory;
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
    16 + entry * RECORD
}

/// The u32 at `offset` of `blob`.
fn u32_at(blob: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(blob[offset..offset + 4].try_into().expect("four bytes"))
}

fn tag(text: &str) -> LocaleTag {
    LocaleTag::parse(text).expect("a tag")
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
fn resolved(context: &Context<'_>, id: &'static str) -> Result<String, ResolveError> {
    context.resolve(&Bare(id)).map(|text| text.to_string())
}

/// The writer writes the README's layout, equal inputs equal bytes, and the reader gives back
/// what was written: the priority list, and the wording of every source.
#[test]
fn the_reader_gives_back_what_the_writer_writes() {
    let written = write(&honest_base(), &[]).expect("written");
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
    let blob = write(&base, &[]).expect("written");
    assert_eq!(
        write(&base, &[]).expect("written"),
        blob,
        "equal inputs write equal bytes"
    );
    let registration = Registration::open(&blob, functions()).expect("opened");
    assert_eq!(registration.priority(), base.priority());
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

/// The bytes of the catalog header and head at `offset` of `blob`: the catalog format's 60
/// header bytes, then the head, whose length the header's u32 at 16 gives.
fn head_of(blob: &[u8], offset: u32) -> (u64, u64) {
    let start = usize::try_from(offset).expect("a usize");
    let head = u32_at(blob, start + 16);
    (u64::from(offset), u64::from(offset) + 60 + u64::from(head))
}

/// The bytes-read gate (I37): over a registration of the test app's English sources, opening
/// reads the header, the directory, the priority list and the wording's header and head, each
/// once; resolving reads records of the wording alone.
#[test]
fn a_request_reads_the_heads_and_the_records_its_texts_need() {
    let base = base_of(
        "en",
        &["en", "de"],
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
    assert_eq!(
        joined(opening.clone()),
        joined(vec![(0, u64::from(priority.1)), wording_head]),
        "the header, the directory, the priority list and the wording's head"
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
    let every: Vec<(u64, u64)> = [opening, resolving.clone()].concat();
    let read = length_of(&joined(every));
    println!(
        "read {read} of {} bytes: directory end {directory_end}, priority {}, wording {} \
         (head {}); two resolutions read {} bytes in {} reads",
        blob.len(),
        priority.1 - priority.0,
        wording.1 - wording.0,
        wording_head.1 - wording_head.0,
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
