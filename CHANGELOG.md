# Changelog

All notable changes to this workspace. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security

- **The DPoP per-request proof is verified (wmp-core §4.4.8)**:
  - The ES256 signature must verify under the key of the `x5c` leaf.
  - The `x5c` chain holds at most 4 certificates. It needs an RFC 5280 path to a certificate in `ENGINE_DPOP_TRUST_ANCHORS_PEM`.
  - The leaf's keyUsage must assert `digitalSignature`, and its extKeyUsage must name `clientAuth` or `anyExtendedKeyUsage` (RFC 5280 §4.2.1.3, §4.2.1.12).
  - The principal is the one SAN URI of the leaf.
  - The server checks `htm`, `htu`, `iat` within 30 s, and `jti` replay within one process.
  - `sid` names the session the request names. A create proof carries no `sid`.
  - A failed check answers `401` with the RFC 9449 §7.1 `DPoP` challenge. Its `error_description` names the check.
  - A deployment without anchors or without `ENGINE_PUBLIC_URL` refuses every DPoP proof.
- **One session per request (wmp-transport §4.5)**: the `Wmp-Session-Id` header and the body must name the same session, else `-32602`.
- **`params` and its `wmp` member are objects (wmp-core §3.1, §3.2)**: the peer answers `-32602` to either one by position.
- **A bearer token that fails validation answers `401` (wmp-transport §4.3.1)**, with the RFC 6750 `invalid_token` challenge. So does an `Authorization` header with neither scheme. A create that carries an invitation nonce stays anonymous instead, because the nonce authenticates it (wmp-invitation §4.2 step 6).

### Added

- `siros-openid4vp::cbor::Written` reads a data item by `decode`'s rules and keeps each part's
  encoding as written (`Written::encoding`, `Content`). `distinct_map` takes its pairs too.
- `siros-openid4vp::cbor::Composed` writes a data item around held `Item`s, each in its
  encoding, its maps in their pairs' order. `Item::from(&Written)` holds a part as written.
- `siros-x509` implements `x509_san_uri` (OpenID4VP draft 22 §5.10.4), which `main`'s engine
  serves and wmp-openid4x §7.5 lists. A uniformResourceIdentifier of the leaf names the
  identifier, compared as RFC 5280 §7.4 requires, an IDN host in its ACE form (RFC 5891). Without
  `endpoints` in the decision, the `response_uri` is that URI (draft 22 §7.2). `X509Refusal::SanUriSyntax` and `X509Refusal::SanUri` name its
  rules (A5).
- `siros-testkit`'s `x509::Leaf` holds uniformResourceIdentifier entries (`uris`).
- `siros-did` implements the `decentralized_identifier` Client Identifier Prefix (OpenID4VP 1.0
  §5.9.3). The trust service resolves the DID through the Trust Registry Profile's resolution
  request, and its trust decision states the DID document. The request verifies under the
  `publicKeyJwk` of the verification method its `kid` names, which `authentication` or
  `assertionMethod` references (DID Core §5.3). `DidRefusal`
  names each refused rule (A5, A6).
- `siros-did`'s feature `mls` adds `DecentralizedIdentifierMls`, which reads `did:mls` (wmp-mls §9).
  The request verifies under its `x5c` leaf, and the trust service evaluates the leaf's
  `x509_hash`. `DidMls` reads WMP's Client Identifier `did:mls:<group>`, whose prefix is the
  drafts' `did`.
- `siros-attestation` implements the `verifier_attestation` Client Identifier Prefix (OpenID4VP 1.0
  §5.9.3, §12). The attestation verifies under its issuer's `x5c` leaf or the key the issuer's
  decision states, and the request under its `cnf` key. A decision on the Verifier, with the
  `cnf` key as its resource, gives its name and facts. `AttestationRefusal` names each refused
  rule (A5, A6).
- `siros-federation` implements the `openid_federation` Client Identifier Prefix (OpenID4VP 1.0
  §5.9.3). The trust service resolves the Entity. Its trust decision states the final metadata at
  `trust_metadata.metadata.openid_credential_verifier`, and that metadata replaces
  `client_metadata`. The request verifies under the metadata's key. Its `request_uris`,
  `response_uris` and `redirect_uris` constrain the endpoints. The Request Object holds OpenID
  Federation 1.0 §12.1.1.1's `sub`, `jti` and `exp` rules. `FederationRefusal` names each
  refused rule (A5, A6). Without its default feature `signed`, the crate declares the
  prefix alone, for a matcher's `RegistryBuilder::declared_prefix`.
- `siros-paso::scheme`, behind the feature `scheme`, renders another scheme's transaction data
  with PaSO's engine. A `Scheme` holds the scheme's settings: its type prefix, its registration
  document's key, its `LabelLimits`, the Key Binding JWT claims or mdoc elements its presentation
  carries, the request rules it adds to PaSO's (`Rule::{Hashes, OneEntry, OneCredential,
  OnePresentation, Reserves}`, refused as `SchemeRule`), and its payment types
  (`SchemePayment`). `SchemeProfile` is the scheme's profile: PaSO's entry rules, the
  scheme's rules, each type the document lists rendered with PaSO's coverage under the Payment
  rulebook for a payment type and View's rulebook otherwise, and, under `resolve`, phase 2's https
  images. A matcher registers `SchemeProfile::new(Scheme { .. })` from literal settings.
- `siros-paso::scheme`'s metadata may give a claim a `value_template`, which interpolates the
  claim's own payload value as data: a placeholder naming a claim without a value type inserts a
  string as written and a JSON number as its exact decimal literal, and an
  `iso_currency_amount` writes each number at its currency's minor digits, refusing one with more
  (`NotCompatible::NumberDigits`, `NotCompatible::ValueTemplate`).
- `Number::decimal` reads a JSON number's exact decimal value (`Decimal`, with `literal` and
  `at_scale`); the claims kit writes a claim's number through it.
- `siros-paso`'s Payment rulebook carries its claims (`PaymentClaims`: the counterparty and amount
  its header shows, the claims its payload holds); PaSO's are `PAYMENT_CLAIMS`.
- `siros-ts12` does the wallet's part of TS12's `urn:eudi:sca:payment:1` and
  `urn:eudi:sca:login_risk_transaction:1`. `compose` writes the registration document `ts12` of an
  SCA attestation (TS12 §3) of a configured `AttestationType`: each served type's display
  definitions as PaSO metadata, its `_uri` members replaced by the documents fetched.
  `MetadataError` and `ComposeError` name the rule a definition breaks. `SCHEME` holds TS12's
  settings, a payment's header showing `payee.name` and `amount`; `Ts12Profile` is
  `SchemeProfile::new(SCHEME)` with phase 2's `jti`, `response_mode`, `amr` (`AmrMethod`) and
  hashes. The matcher links no siros-ts12. TS12's amounts, JSON numbers, show with the payment's
  `currency` at its minor digits through value templates, and `recurrence.number`,
  `initial_amount_number` and `apr` as their exact decimal values.
- `checked!` takes a type with a destructor; `DocumentKey::new` and `TypePrefix::new` are `const`.
- `siros-integration` holds the WE BUILD build beside HAIP's: `x509_hash` alone,
  `DcApiProtocols::SIGNED`, siros-paso and siros-ts12, CS-02's rules, a host without `CoseEncrypt`
  or `DeviceMac`, over F11 and F12.
- `siros-paso`'s `Typed` holds a type's metadata with its rulebook and `LabelLimits`.
- `Profile::reserves`: a credential a profile reserves answers only a query its own entries name.
- `cargo xtask layout` reads the sources' syntax trees and refuses test code under `src/`, a
  message source outside a crate's `tests/` and siros-testkit, and, in the shipped crates, an error
  without `Explain`, a statement that implements `Display` and a statement field given a string
  literal, a `format!` included.
- `cargo xtask layout` refuses, under `feature = "test-util"`, an inherent `impl`
  of a type outside the gate, any item that makes a value of a type with private
  fields, and a free `pub fn`, a `pub const` or a `pub static`, and refuses the
  gate on anything but a whole item. The types the gate declares are the
  doubles'.
- `siros-testkit`'s `x509` holds the test certificates and chains; `siros-x509`
  has no `test-util` feature.
- A refusal's message and a claim's display name a received number as written.
- The JSON writer writes RFC 8259 text: a number goes out as received, so `1e400`
  stays `1e400` in a response, a wallet metadata text and a metadata digest's input.
- A PaSO rule's `path`, `claim`, `field` and `member` arguments name a claim path as
  its JSON array: `null` for a wildcard, an index beyond `usize` by its digits.
- `siros-openid4vp`'s `text::DisplayText` refuses the characters of Unicode's
  General Categories Cc, Cf, Zl, Zp, Co and Cn and text over `LABEL_MAX`,
  `VALUE_MAX`, `TEMPLATE_MAX` or `CARD_TEXT_MAX`. The claims kit reads every
  metadata text through it, in every language; a text it refuses excludes the
  credential for the query (`FormatQuery::displayable`, `ExcludedBy::Display`).
  A label or a card text with no visible character, one that is neither
  White_Space nor Default_Ignorable_Code_Point (`DisplayText::visible`), is
  `TextError::Empty`, and the kit takes its fallback.
- `siros-openid4vp`'s `claims::kit::merge_metadata` writes a credential's view
  `metadata` from the format's display document and `IssuedMetadata`: the
  format's entries first, OpenID4VCI's `credential_metadata` per language after
  them, `auxiliary_data` left out at every depth of every input. Both claims
  formats' registration calls it over their `Resolved`'s `issued`, and
  `RegistrationError::Metadata` holds the `MergeError`.
- A card's subtitle is the name of the Credential Issuer's display entry
  (`IssuedMetadata::issuer_display`, the view's `issuer_display`), else the
  view's `issuer`. A text there is read through `DisplayText`.
- A byte string shows by its length: `ClaimText::Bytes`, over the mdoc view's
  `byte_strings`.
- General categories come from `icu_properties`, in place of
  `unicode-general-category`: Unicode 18 in place of 16, so a text may show the 17,810 code points
  assigned since.
- An mdoc's `full-date` (tag 1004) and `tdate` (tag 0) elements show as
  `ClaimText::Date` and `ClaimText::DateTime`, over the view's `dates`.
  `RegistrationError::FullDate` and `Tdate` refuse a value outside RFC 8943's
  `full-date` and ISO/IEC 18013-5's `YYYY-MM-DDThh:mm:ssZ`, each on a day of the
  proleptic Gregorian calendar. An MSO's `validityInfo` refuses a `+` in a number
  of its times. A card's date reads by the context's `date` and `date_time`
  schemas as the card resolves (`DrawError::Unread`).
- `siros-wallet-state` chooses a batch's instance (`WalletState::least_used`,
  C5). `Built::used` and `Built::audience` give the app what it fills a
  `PresentationRecord` with, beside the `vp_token`.
- `siros-trust` writes the core's `Facts` from an issuer chain and the trust
  store (`IssuerFacts`): `aki` with the chain's keyIdentifiers in base64url, and
  each admitting store type with its values. The admission rule is the core's
  `Facts::admits`, which the matcher, phase 2 and `AdmittedIssuer::resolve` run.
- The presentation core: `siros-openid4vp`, `siros-x509`, `siros-mdoc`,
  `siros-sdjwt`, `siros-paso`, `siros-qes`, `siros-testkit`, `siros-explain`,
  `siros-explain-derive`, `siros-i18n`, `siros-cldr` and `siros-integration`,
  from the design's reference implementation, and `siros-syntax`,
  `siros-i18n-derive` and `siros-derive-internals`. Each is edition 2024 and
  unpublished. `siros-mdoc` and `siros-sdjwt` replace the earlier crates of
  those names.
- `siros-explain` is the error contract: `Explain` gives an error's stable id,
  `err.<scope>.<id>`, and each named argument by its key: the field, which a
  reader takes by its type or by its `Display`.
  `#[derive(Explain)]` sits beside thiserror's derive: each struct or variant
  carries `#[explain(id = "…")]` or `#[error(transparent)]`, a named field is an
  argument, a cause is `#[source]` or `#[explain(skip)]`, a tuple argument and a
  field spelled `r#source` are refused, and an id given twice in a crate fails
  the build. `scope!` names a crate's scope once, at its root. A plug-in's error
  crosses the core as `Box<dyn Explain>`, and a contract breach is a
  `Fault(Box<dyn Explain>)` over the crate's own fault error.
- `siros-syntax` holds the checked texts and the value kinds: `checked!`,
  `Keyed` with `Entry` and `Repeated`, the non-empty `AllOf`, and `Schemas`.
  A `[schemas.<name>]` section of a source reads a text into fields by read
  patterns, computes fields (`let`) and checks them (`check`) in one
  expression language over the fields and the `[tables]`; a text outside the
  form is `Malformed` at the byte where it leaves it, and a source that breaks
  a rule fails to load (`SchemaError`). `ISO` is the source of `count`,
  `digits`, `decimal`, `currency`, `currency_code`, `amount`, `date`,
  `seconds_clock`, `clock`, `time`, `offset`, `rfc3339_offset`,
  `offset_time`, `date_time` and `time_zone`, with ISO 4217 List One (SIX's
  `list-one.xml`, published 2026-09-17, vendored and written into the table
  `iso4217` by the build script). Seconds take a fraction of any number of
  digits (RFC 3339 `time-secfrac`). `offset` reads `Z` and `+00:00` as offset
  0 and refuses `-00:00` (ISO 8601). RFC 3339's `date-time` and `full-time`
  hold seconds and an offset (§5.6): they take `t` for `T` and `z` for `Z`,
  and read `-00:00` as an instant in UTC without a local offset (§4.3).
  `currency_code` reads a
  currency code in either case as List One writes it, through the
  expression `key(table, text)`. `time_zone` reads MF2's `timeZone` values
  `input`, `UTC` and `±hh:mm`. `Schemas::rules` loads a caller's `let` lines,
  a line naming a field the schema reads replacing it in one block, after
  which the schema's lets and checks apply again, and `Rules::checked` its
  `check` lines; a check that fails is `Refused`, with the given fields it
  reads through the rules. `Rules::constant` refuses a check that reads no
  given field and refuses every value.
  `source` reads the message resource syntax
  every configuration text uses.
- `siros-i18n` resolves the wallet's texts. A `Context` holds the
  MessageFormat 2 sources of one locale, each loaded whole and checked
  (`LoadError`); `Context::resolve` makes a `Text` from an error or a statement
  (`ResolveError`), styled spans under `styled` and its characters otherwise,
  and `TextWriter` composes one of resolved texts and given text. A statement
  derives `Message` (`siros-i18n-derive`). The core defines `:string`, which
  writes its operand's `Display` as given; every other function comes from a
  `Formatter`, which `Context::builder()` takes with the app's bidi strategy. A
  formatter reads the module sections it claims (`LoadError::Format`), defines
  functions, checks each call's options, literal operand and variant keys when
  the module loads (`LoadError::Call`), and formats and selects values. A
  context's modules give it `[tables]`, `[schemas.<name>]` and
  `[formats.<name>]` sections: a format defines `:<name>` as an MF2 message
  over the fields of its schema's values, the call's options and the fields
  its `let` computes, and a call without an operand applies an earlier format
  to the same value. `default` names the schemas whose values take the format
  where the wording names no function; `inherits` names the options a call
  takes from its operand's value; an option value `{:schema}` reads the
  option's text into fields, and feeds only a format's option of the same
  schema; a `field.` option gives the operand a field it lacks, and a call's
  option equal to the field the operand holds or its value carries; `check`
  lines refuse a value, with Bad Option when options alone reach the fields
  a check reads and Bad Operand when the operand does. Lines that replace a
  schema's fields pass the schema's checks again (`ResolveError::Operand`),
  and a load refuses a check that refuses every value. A section that names a table, schema, field, option or
  variable nothing defines fails to load (`LoadError::Format`,
  `LoadError::Variable`). A placeholder and a declaration that name no
  function take the default format of the argument's schema when the argument
  is a schema's value, else `:string`; a selector reads a variable a
  declaration annotates with a function (MF2's Missing Selector Annotation); a
  call whose operand the format's schema refuses fails
  (`ResolveError::Operand`), as does an argument value of a schema the format
  does not read. A call's resolved value is its operand's value and the
  options the call applies, and a later call applies those the format
  inherits under its own. An option's value is a literal or a variable's value: an argument's
  text, a literal, or the operand text of a declared call. `u:dir` sets a
  placeholder's direction and isolates it, a call drops `u:id`, markup takes
  `u:id` alone, and the load refuses any other `u:` option. Names, identifiers,
  variant keys and selector literals compare code point by code point. A load takes memory in proportion to its source,
  and time in proportion to its source and, for each use of a call, to the
  calls its operand's value applies. `derive`, the default, gives
  `#[derive(Message)]`; `load` holds `Context::module`, the resource reader,
  the MF2 parser and the compiler; `styled` holds `Style`, `Styles`, `Span` and
  `Text::spans`; `check` holds `Context::check`.
- siros-i18n's `check` feature is the wallet's one completeness test: each
  derive registers its id and argument names, and `Context::check` refuses an
  id two crates share, an id no source words, a message that names an
  argument its row lacks, and a wording that writes a variable name, an
  identifier of a function, an option, a markup or an attribute, a variant key
  or a literal outside Unicode NFC (icu_normalizer, under `check` alone).
- siros-i18n's catalogs: `Context::compile` (feature `write`) writes a context its modules loaded
  as bytes that `Context::open` reads in place through `ReadAt`. A catalog holds the text of every
  message that names no argument and of each given message. Opening reads the head, each table's
  records and the keys of the tables searched by key; a resolution reads the text, or the
  compiled message and the formats it calls, each with the schemas it reads and the index and
  texts of each table their rules and schemas read: sorted tables searched by bisection (gettext
  `.mo`), formats, schemas and tables by number (`resources.arsc`), read in place (ICU4X zerovec).
  Each part is read into one buffer and walked where its bytes lie: a message's declared calls,
  variables read and variants, a held text's spans, a format's options and rules, a schema's
  patterns, lets and checks, and each expression's nodes. The writer resolves every name a format
  or a schema reads to a number and writes each schema and table once. It stores what a reader
  would derive from the catalog alone: a format's body begins with its bind (its schema's number,
  the numbers of the other schemas it reads, its rules), schema and table numbers are
  little-endian `u16`s, a table's number is its record's place, and a part's names and a
  message's argument keys are one text, each name followed by a space. `Context::schemas` gives a
  `Schemas` handle that reads the schema asked for, `Schemas::from` (feature `schemas`) one over
  a `siros_syntax::Schemas` its sources loaded, and `Schemas::named` a `Named` schema, whose
  `value` and `field` read it where they read a value. A context resolves alike from its modules and from its
  catalog, and equal contexts compile to equal bytes. `CatalogError` names the rule a catalog
  breaks. The writer checks each part's shape, and the reader trusts it: `Context::verify`
  (feature `write`) checks every rule of the catalog format, among them a message's id of UTF-8,
  its argument keys, among them each argument it reads, its declarations, each operand naming a
  declaration before its own, its options, variables read, selectors and markup, a held text's
  spans, and formats that apply formats at most 16 deep and 256 in all (`Undecoded::Depth`,
  `Undecoded::Size`), and
  `Context::compile` refuses a catalog it refuses (`CompileError::Catalog`); the reader refuses
  what would take a read past the catalog, a tag past its kinds, a number past its parts and a
  slot past its fields, and stops a format that applies formats past 16 deep. siros-syntax's `Schema::new`, `Rules::new` and `Conditions::new` read
  their bytes in place; `Schema::check`, `RuleSet::check`, `Conditions::check` and
  `Index::check` (feature `write`) check what they trust, and refuse every shape the parser never
  gives (`Undecoded`, `Undecoded::Depth` past 64 levels). An expression evaluates each node once,
  in order, from the values of the nodes before it. A schema, rules and conditions name their
  tables by number; `Tables` walks the records of those a part reads where their bytes lie and
  bisects each `Index` there, and `HeldTables` (feature `write`) holds a set of schemas' tables. `Words` gives the
  space-ended words of a part's names and a message's argument keys. A formatter restores its
  state from the catalog (`Formatter::restore`); its loading half is `Load`, under `write`.
  `Formatter::select` fails with `Refused`, the function's `Refusal` or the `CatalogError` of
  its state.
- `siros-openid4vp`'s `register`: `plugins::Statements`, the statements of a format's card before
  any request, which siros-sdjwt and siros-mdoc give through the claims kit's `statements` under
  their own `register`, and `matching::statements` over a wallet's credentials.
- `siros-i18n-derive`: `#[derive(Message)]` on a statement, its id under the crate's scope and
  its named fields as arguments. A repeated id fails the build; under `check` each id registers a
  row for `Context::check`.
- `siros-i18n-formats`: `Numbers`, the formatter of `:number`, `:integer`,
  `:offset` and `:percent`, configured by a module's `[number]` section:
  digits, signs, separators, grouping and CLDR plural rules as `category:
  expression` lines over the operands `i`, `v`, `w`, `f`, `t` and `e`. Each
  function takes the options MF2 gives it and `siros:part = sign | integer |
  fraction`, rounds a number once and selects by its plural category.
  `:number` writes its fraction digits but trailing zeros (`{-4.20 :number}`
  writes `-4.2`), `:integer` resolves to its integer, `:percent` writes its
  number times 100 by the `[number]` section's `percent` text (`{0}%`), and
  `select` takes a literal alone. Every other value is written by a `[formats.<name>]`
  section of siros-i18n: an MF2 message over the fields of a schema's value.
  ICU4X 2.4 over CLDR 49.0.0 is the oracle for English, German, Spanish,
  French and Hebrew. The Unicode MessageFormat 2 test suite (message-format-wg
  16372a6a, vendored under its license) is a test gate: every case passes but
  those its list names, each failing as its class says.
- `siros-cldr` writes a language's formats from CLDR's JSON release 49.0.0:
  its `[tables]`, its `[number]` section and the formats `currency`, `date`,
  `time`, `siros:offset` and `datetime` as MF2 messages. `:currency` takes an
  amount, or a number with the `currency` option in either case, and MF2's
  options, and inherits each of them; a `currency` other than the value's
  gives Bad Option. Currency
  spacing is
  resolved into the `currency.symbol.tight` and `currency.narrow.tight`
  tables. `:date`, `:time` and `:datetime` take MF2's options, each set by a
  literal: `fields` and `length`, `precision` and `timeZoneStyle`, and
  `dateFields`, `dateLength`, `timePrecision` and `timeZoneStyle`. Each
  combination writes ICU4X 2.4's pattern for its field set. `:date` and
  `:time` read a date and time, and `:time` and `:datetime` read a date as
  00:00:00. `{$v :time}` and `{$v :datetime}` write minutes. The override
  options take a literal or a variable, each format's resolved value carries
  them all, and a later call inherits them alone: `hour12` (`:time`,
  `:datetime`) writes ICU4X's `h12` or `h23` cycle, with CLDR's flexible day
  periods (`dayPeriods.json`) where a pattern writes `B`; `timeZone` (all
  three) moves a value with an offset and its date to `UTC` or `±hh:mm`,
  gives a value without one the zone, and keeps the value's offset for
  `input`, which a value without an offset refuses (Bad Operand). A named
  IANA zone gives Bad Option.
- `siros-derive-internals`: the field rules `#[derive(Explain)]` and `#[derive(Message)]` share,
  which siros-explain-derive and siros-i18n-derive call through its `Derive` trait.
- `siros-mdoc::stored` reads a stored mdoc: its items against the MSO's
  digests, the MSO, `issuerAuth`, and the data the device key signs.
  ISO/IEC 18013-5 Annex D's DeviceResponse is its known answer, and each
  construction rule refuses its fixture.
- `siros-sdjwt`'s `Registered` reads an issued SD-JWT (RFC 9901 §7.1) into
  the `dc+sd-jwt` document and its view: the processed payload at its issued
  array positions, the issuer's and holder key's algorithms and curves, and
  `validity`, each number as the issuer wrote it. It holds SD-JWT VC's rules:
  `typ` is `dc+sd-jwt`, no disclosure reveals a registered claim, `cnf` is a
  `jwk` of its curve. `Registered::holder` gives `Facts::holder`. Phase 2
  presents from the document: the option's disclosures with their parents and
  descendants, and a compact Key Binding JWT whose `sd_hash` covers the SD-JWT
  as sent; `PresentFault` is a presentation fault's source. RFC 9901 A.1 to A.4
  and §5 are its known answers.
- A credential's display metadata, SD-JWT VC Type Metadata's `display` and
  `claims[].display` and OpenID4VCI's claims display, shows as written: the
  claims kit picks the entry by `Env.priority` (`format_entry`) and shows its
  text through `ClaimText::Label`.
- `ClaimsFormat::withheld` names an array element that holds no value, which a
  claims path walks past at its issued position.
- `siros-mdoc::registration` builds the view from a stored mdoc, with
  `validityInfo`. ISO/IEC 18013-5 Annex D is its known answer.
- `siros-credman` lays out the core's consent entries as Android Credential
  Manager's Standard and Payment entries, and decides each set's delegation:
  `Full` when the set needs no wallet display (A9, K4). `siros-openid4vp`
  composes the consent entry as platform-neutral data (`consent`), its
  transaction header filled by the profile.
- `siros-credman` holds the registration, versioned and read in place: a header, a directory of
  entries each checked against the blob's size, then the entries: the End-User's ranked locale
  tags and the wording. The writer precomputes everything but the request. Under `register`,
  `Base::load` loads the wallet's sources into one context built by the wallet's `Builder`, and
  `register::write` compiles it into the wording, a siros-i18n catalog holding the texts of the
  statements the wallet's cards show before any request
  (`siros_openid4vp::matching::statements`). `Registration::open(&dyn ReadAt, Functions)` reads
  the header, the directory and the priority list and opens the wording over the matcher's
  formatters, reading its head and its tables' records and keys; `Registration::context` gives
  that context for every request. The matcher links siros-i18n without `load`, `write`,
  `schemas` and `styled`, and siros-paso without `styled`: `cargo xtask builds` forbids those
  features in every matcher row, and siros-ts12 in WE BUILD's. The matcher compiles no source and parses no schema source. The
  wallet registers again when its language changes.
- `siros-credman::emit` is the matcher's entry emission: every choice of a display as Credential
  Manager draws it, each text resolved through the registration's context. It fails as a whole on
  the first choice that does not emit (`NotEmitted`, naming the entry and holding the cause). A
  field name needs a visible character (`NoName`). A field's text is cut at the longest
  extended-grapheme-cluster boundary that keeps the text, a closer for each bidi isolate or
  embedding the cut leaves open, and the ellipsis within 80 characters (`FIELD_MAX`).
- `siros-webuild` holds WE BUILD's CS-02 rules: `Cs02Claims` requires a
  Request Object's `exp` and `aud` (CS-02 §8.2), `Cs02ErrorAnswer` reads the
  Verifier's error answer from the Response URI (CS-02 §8.3).
- `siros-openid4vp`'s extension points, each implemented by the core's own
  cases as peers: response types and response modes (`ResponseType`, `Mode`,
  `ModeHost`; `vp_token` and the modes `dc_api`, `dc_api.jwt`,
  `direct_post.jwt`, `direct_post`), transaction data hash algorithms
  (`HashAlgorithm`; `Sha2`, `Sha3`, `Blake2`, `K12`), scope
  queries (`ScopeQuery`, §5.5), rules on a Request Object's claims
  (`ObjectRule`, A14), the `request_uri` POST and encrypted Request Objects
  (`RequestPost`, `EncryptedRequests`). The registry refuses each conflict:
  a name twice, an error mode over the DC API, a DC API mode declaring
  `wallet_metadata` members, a transaction data profile without `sha-256`, a
  scope query the DCQL reader refuses or whose ids another shares.
- `siros-openid4vp`'s features put each mechanism behind the feature its users
  turn on: `match`, `resolve`, `dc-api`, `uri`, `signed`,
  `request-decryption`, `cbor`, `transaction-data`, `sha3`, `blake2`, `k12`,
  `sri` and `claims`. A build compiles what it registers: an
  SD-JWT DC API build links no CBOR, COSE, form encoding, curve arithmetic or
  hash beyond SHA-2. `siros-paso`'s `sealed-signals` holds its `COSE_Encrypt`
  sealing, `siros-qes`'s `sha3` its SHA-3 approval hashes. A feature changes
  no signature: a crate compiles the same when another turns it on. The
  registry's host fixes what it takes of each plug-in (`Build`): `NoHost` takes
  phase 1's `Format`, `Profile` and `Mode` in every build, and under `resolve`
  a host holding a `Platform` takes plug-ins with their phase 2 over it.
- A crate's `test-util` feature holds doubles of the extension points the crate
  defines, written with its public API alone. `siros-testkit`'s `probe` hands a
  test what the core's flow gives a plug-in: a `QueryContext`, an
  `AnsweredContext`, a `Session` and a `FetchedRecord`.
- `cargo xtask builds` checks that each build of the design's section 4.11
  compiles none of the crates its row excludes and siros-i18n with the features
  its row names alone, its matcher (the core and the plug-ins without
  `resolve`, siros-credman) included, and that the SD-JWT and the mdoc DC API
  builds each compile fewer than 96 crates, two different sets; `cargo xtask
  alone` checks each crate alone, with and without its default features, and
  the workspace crates it names. CI runs both.
- `siros-testkit`'s doubles of the extension points: `TestMode`,
  `TestResponseType`, `TestHash`, `TestScope`, `TestObjectRule`,
  `TestPostContribution` and `TestAnswerReader`.
- Statements derive `Message`: the core's `WalletText`, `ClaimText` and
  `BooleanText`; siros-paso's Mandate labels, rulebook titles, actions and
  sections, ISO 20022 frequencies, the places a refusal names (`ArrayAt`,
  `RenderedAt`) and its values shown alone (`ValueText`); siros-qes's QES
  approval (`QesTitle`, `QesText`). Each statement's documentation names the
  situation it reports and its arguments. The crates ship no message source:
  the wallet's sources word every id. `siros-testkit`'s test app words every
  statement the workspace's tests link, in English and German (`locales/`), over
  siros-cldr's en and de modules.
- `siros-paso` classifies the inherence facts the platform reports as Risk
  Signal Registry §2.8's `bio_strong` and `bio_weak` (`BiometricClass`).
- `HttpsUrl` holds one form in ASCII, which every build shows and a caller fetches: a host beyond
  ASCII has each label in UTS #46's case and each label beyond ASCII written `xn--` and its Punycode,
  with no Unicode tables. `NotHttpsUrl` refuses a label whose Punycode overflows (`LabelOverflow`)
  and an ASCII form that is no registered name (`NotRegName`). `RemoteImage` holds an
  `HttpsUrl`. Two texts with one ASCII form are one URL: one `Resource`, one answer, one key of
  `with_resource` and `with_resources`; `FailedImage::url` and a parsed URL's
  `NotCompatible::Image` hold that form, and its `Display`, which an argument
  carries, writes it.
- A host UTS #46 refuses parses. A PaSO `url` value, a TS12 `payee.website` and a QES document link
  without a checksum at such a host show its Punycode and take no fetch. A PaSO image, a TS12 logo
  and a checksummed QES document reach the caller's GET and fail there: phase 2's outcome stands.
- `claims::kit::format_entry` is RFC 4647 Lookup over the priority list, then
  filtering, then the entry without a locale; an array answering none gives no
  entry, and the row or the card takes its next choice.
- `siros-mdoc`: a device key's label 3 stating a signature algorithm its curve does not make is refused (`DeviceKeyFault::Algorithm`; RFC 9052 §7.1): X25519 and X448 make none, Ed25519 and Ed448 EdDSA and their own fully-specified identifier, the EC2 curves ES256, ES384, ES512 and their own fully-specified identifier (RFC 9053 §2.1, §2.2, §7.1; RFC 9864 §2). The view read holds the same rule.
- `siros-mdoc`: a device key signs with a `SignatureAlgorithm` alone. X25519 and X448 are for ECDH only (RFC 9053 §7.1), and a label 3 of no signature algorithm restricts any key to something other than signing (RFC 9052 §7.1): `DeviceKey::algorithm` is `None`, the view omits `device_alg`, and the key authenticates by device MAC alone, or is refused (`DeviceAuthRefused::KeyAgreementOnly`). `deviceauth_alg_values` matches a device MAC by header `alg` 5 and over the whole of OpenID4VP B.2.2's table, the four brainpool rows included; a refusal's clause names the identifiers of the credential's keys (`Constraint::also` holds the 5).
- `siros-mdoc`'s and `siros-sdjwt`'s registration take typed input (`Resolved`) and refuse only what can happen: `RegistrationError::Metadata` holds the merge's rules. `merge_metadata`'s format document and `IssuedMetadata::{configuration, response}` are `json::Object`.
- `siros-mdoc` and `siros-sdjwt` type what their public signatures name: `Registered::{view, document}` return `ViewBytes` and `DocumentBytes`; `CertificateChain` and `SdJwt::x5c` give `DerCertificate`; `IssuerAuth::signature` an `IssuerSignature`; `Resolved::issuer` is an `IssuerName`; `Handover::Redirect::response_uri` a `HandoverUri`; `SdJwt::{issuer_jwt, typ}` return `IssuerJwt` and `JwtType`; `KeyBinding` takes a `KbSignature` from a `KbSigningInput` and assembles an `SdJwtKb`; `RegistrationError::IssuerCurve` names a `ResolvedCurve`.
- `siros-paso`'s label limits are a parameter: `LabelText::parse` takes the limit, and
  `render::Request` holds `LabelLimits`.
- `siros-paso` refuses a label with no visible character (`LabelViolation::Invisible`), which
  Credential Manager's field name needs. A fixed label without one, a `mini_markdown` label judged by
  its text (`LabelText::markdown`), leaves the metadata unsupported; a template label whose
  rendered text shows none leaves the entry not compatible
  (`NotCompatible::RenderedLabel`). `siros-ts12` renders through the same rules.
- `siros-mdoc::stored`'s `Mso::device_key` returns a `DeviceKey` on any curve
  of ISO/IEC 18013-5 Table 22, and `KeyAuthorizations` keeps the issuer's
  order.
- `siros-testkit`'s issuers write what registration reads: `sd_jwt_issuer`
  issues the SD-JWT, `issuer` the view's validity, `keyAuthorizations` and
  device key algorithm. `sd_jwt_reading` reads a presentation back.
- `siros-openid4vp`'s `Presentation` is made by `Presentation::text` or
  `Presentation::object` alone (§8.1). A format states a credential's types
  (`ViewAdditions`), which a profile reads in its `Binding`; `siros-sdjwt`'s
  `vct_values` matches a type the credential's `extends` chain names (B.3.5).
- `siros-openid4vp` composes `wallet_metadata` from what each registered part
  contributes: the formats, the prefixes (`client_id_prefixes_supported`), the
  prefix's verifying module, the URI modes, encrypted Request Objects and each
  `PostContribution`, whose parameters the POST carries beside it. The
  Response URI's answer reads through registered `AnswerReader`s. The registry
  refuses a name two parts declare and one the core writes. A deployment that
  requires a Request Object's claims registers an `ObjectRule`.
- `ErrorCode` is open: a code in RFC 6749 Appendix A.7's syntax, checked by
  `ErrorCode::new` or `checked!`; a plug-in's rule returns its
  specification's code.
- The host's modules state the algorithms they implement (`Haip::verifies`,
  `Haip::agreements`, `RequestDecryption::decrypts`), and the core accepts
  exactly those: A7 refuses an `alg` the module does not state before the
  caller is asked. `VerificationKey` and `EphemeralKey` are public JWKs, the
  secret behind a `KeyHandle`; the core links no curve arithmetic.
- `CoreHost` is `Platform` alone; each registration that makes the core call
  another module bounds it (`client_prefix` and `jwe_mode`: `Haip`;
  `request_encryption`: `RequestDecryption`). `RandomIds` and `CoseEncrypt`
  are `siros-paso`'s modules.
- The session holds the facts a presentation binds; `siros-mdoc` builds
  B.2.6's handover, the RFC 7638 thumbprint and ISO/IEC 18013-5's
  `SessionTranscript` from them, and decodes a transcript a Verifier holds.
- A format states how its proof carries a profile's members
  (`Format::placement`), and a profile places its members by it
  (`Profile::members(placement)`), naming no format.
- `Profile`'s phase-2 methods (`wanted`, `informed`, `authentication`) are
  `ProfileHost`'s; each plug-in gates its phase 2 on its own `resolve`.
- The core refuses a mode's JWE choice whose key the request does not name
  (`RouteBreach::Foreign`), whose key or `enc` the sealing module does not
  state, or whose `enc` the Verifier does not list (§5.1). `siros-testkit`'s
  `TestChoice::Foreign` chooses a key of other metadata.
- Phase 2 answers with `Built`: the Authorization Response
  (`AuthorizationResponse`, §8.1's object, its parameters beside `vp_token`
  and `state` each a `ResponseMember`) and its `Delivery`, the
  DigitalCredential's `data` (`DcApiData`, a JSON object the core reads back)
  or a `PostBody` POSTed to the `response_uri`. `FormBody::of` writes any flat
  members, each name once (`NotForm`); `PostBody::of` refuses the form media
  type (`FormMedia`), which `MediaType::form` names and `MediaType::is_form`
  finds. An error response (`ErrorResponse`) carries its code,
  its description and `state` as received; `ErrorDescription::sanitized`
  writes a refusal's text with `?` for each character outside RFC 6749
  Appendix A.8.
- A response mode writes the body around an answer (`ModeHost::answer`): the
  core seals the Authorization Response to the route's key through
  `Haip::encrypt_jwe` and hands the mode the `SealedJwe` alone
  (`AnswerContent`, `ModeRoute`), and refuses a body of another channel than
  the request's (`RouteBreach::BodyChannel`). `dc_api` writes the response,
  `dc_api.jwt` `{"response": JWE}`, `direct_post.jwt` `response=<JWE>`
  (`ResponseForm::of`). `siros-testkit`'s `TestMode` writes a body of either
  channel (`TestBody`), and `JweHaip` seals with ECDH-ES.
- A URI response mode writes the form around an error (`ErrorModeHost::error`,
  `ErrorContent`), which `error_mode` registers through `HostedErrorMode`; a
  mode answering under the name is of the same type (`ModeTwice` otherwise).
  `direct_post` and `direct_post.jwt` write §8.2's plain form (`ErrorForm::of`),
  `direct_post.jwt` `response=<JWE>` for an error the core sealed. A
  rejection's error goes in the clear on its route (`Rejected::reply`): A.4's
  `{"error": code}` over the DC API, or a cancelled flow (`DcApiErrors`,
  `Reply`), and §8.2's plain form by URI.
- Phase 2 answers an authenticated request through its route.
  `Prepared::prepare` takes the `Authenticated` and the ids the End-User
  chose, none when every credential set is optional (§6.4.2), and reads the
  request from the authenticated envelope. `Route::new` binds the authenticated endpoint, the
  registered modes the request names and the key the answering mode chose,
  checked; `Route::answering` gives the `AnswerRoute`, whose `answer` seals,
  has the mode wrap the content and delivers to the bound endpoint, and whose
  `session` holds the binding facts and the `RouteKey`. By URI a request whose
  mode names no registered error mode is `Unroutable`
  (`Outcome::Unroutable`). `Route::refusal`, `Route::unmet` and
  `Route::unavailable` send a refusal, an unmet request under its `UnmetCode`
  and `wallet_unavailable` on the route: A.4's error over the DC API, the
  error mode's body by URI, sealed by the core when the route bound a key.
  `Match::unmet` derives the code from the exclusions' plug-in
  (`ExcludedBy`). A candidate holds its query's transaction and the
  profile's binding as one value (`Candidate::bound`,
  `TransactionBinding`), from which phase 2 reads a record's transaction.
  The envelope holds `client_metadata` as read
  (`Envelope::client_metadata`), and `Authenticated` the Verifier's keys.
- An extension adds Authorization Response parameters (`ResponseParameters`,
  `ResponseParametersHost`, `HostedResponseParameters`,
  `RegistryBuilder::response_parameters`) under names the registry checks
  (`NamePlace::ResponseParameter`, `CORE_RESPONSE`); phase 2 writes them
  after `vp_token` and `state`, and a member of another name or a name written
  twice is a `Fault` caused by `ParameterBreach`. `siros-testkit`'s
  `TestResponseParameters` is the double; its `fixtures::authenticate` and
  `fixtures::trust_config` give a test an authenticated request.
- The consent entry's icon is of any image media type; `siros-credman` draws
  PNG and JPEG and the card's icon otherwise.
- `siros-openid4vp` encodes CBOR deterministically (RFC 8949 §4.2.1), reads
  CBOR with definite lengths alone under a nesting bound, and reads a
  `dcql_query`'s Credential Queries alone (`Query::read_all`).
- `siros-openid4vp::text::lookup` is RFC 4647 §3.3.1 basic filtering: a range
  matches the tag equal to it, else the first tag extending it (`en` matches
  `en-GB`, `en-US` matches no `en`) over received tags, through
  `LocaleTag::filters`; a text outside RFC 4647's grammar matches no range. A
  credential's display entry matches by it. `Env::new` takes the End-User's
  priority list as given; its documentation states the app's practice of
  putting each tag's generic form after it. The wallet's wording shows an amount
  through `:currency` or as written. `ids::LocaleTag` is `siros-i18n`'s.
- The texts of a consent entry, a header, a row and Credential Manager's
  entries are siros-i18n's `Text`, resolved through the wallet's `Context`:
  `Card`'s title and subtitle, `Overlay`'s hint, `TransactionHeader`'s
  counterparty and amount, `Header`'s actions, a row's label, value and
  section, `StaticEntry`, and `siros-credman`'s Standard and Payment entries.
  Every extension point that writes a text takes the `Context`
  (`FormatQuery::draw`, `Profile::bind`, the claims kit, `PrefixClaim::bind`),
  and so do `Match::run`, `Views::of` and `Prepared::prepare`; the wallet picks
  the locale by the context it passes. The wallet's, PaSO's and QES's own
  texts are statements; a value shown alone is a `ClaimText` in its literal
  form (a date, a time, an amount, a claim's JSON number as written, QES's
  `numSignatures`); a boolean, a claim's `null` and a frequency are
  statements; an issuer's, a Verifier's or a credential's text shows as
  written, the Verifier's name for the consent included (`ClientBinding::name`,
  `Verifier::name`). A row's value is an image or a `Text`. Credential
  Manager's fields show a `Text`'s plain text.
- `siros-paso` selects a transaction's locale as PaSO View §4 writes it, over
  `Env`'s priority list as given: for each tag in order, every display array
  takes the entry RFC 4647 §3.4's Lookup finds over its tagged entries, else its
  first entry without a locale, the entries a template with an absent claim
  discards left out; the first tag whose every array matches is
  `display_locale`, and none excludes the credential. Two entries of an array
  whose tags are equal without ASCII case leave the metadata unsupported
  (`Unsupported::LocaleRepeated`), and so does a locale outside RFC 4647 §2.1's grammar or of
  another kind (`Unsupported::InvalidLocale`). It renders a type's
  display rules, stored or ad-hoc, through the wallet's context: each label as
  the metadata writes it, a `mini_markdown` label with its emphasis, strong and
  underline spans under the default feature `styled` and as its text without
  the markers otherwise (View §3 lets mini_markdown render as plain text), a
  template label's `{n}` the referenced value as it shows alone, a referenced string as text.
  The payload's conformance reads each displayed value by its value type once
  (`conform`), and rendering looks up labels and shows the values it read: a
  date, a time, a date and time and an amount through the context's `:date`,
  `:time`, `:datetime` and `:currency`, a currency as its code, a frequency and
  a boolean as their statements' resolved texts. A formatted value holding a
  directional embedding, an override or an unterminated isolate leaves the
  entry not compatible (`NotCompatible::FormattedDirectional`, View §2).
  PaSO's value
  types are schemas (`value::SCHEMAS`:
  `paso_date`, `paso_time`, `paso_date_time`, `paso_currency`,
  `paso_currency_amount`) over siros-syntax's `ISO`, which the wallet's context
  loads; `value::Kinds::of` names them among the context's, each decoded where
  a value of its kind is read, and a context without them, or a schema that
  fails to read, is a fault. A `mini_markdown` value and a `template:mini_markdown` value render as labels
  do. A time of day holds seconds 00 to
  59; a date-time's second 60 is RFC 3339's leap second. A value's refusal names the rule it breaks
  (`value::Breach`).
- `siros-paso` reads a credential's PaSO document once per binding and parses each listed type's
  metadata as it reads it (`document::Listed`): a type whose stored metadata breaks a rule keeps
  that outcome for every entry of the type. `adhoc::Verified::of` reads each credential's document
  once. `Rulebook::Generic` and `Rulebook::Mandate` hold `GenericSubtype` and `MandateSubtype`.
- `siros-paso` parses a template against the claims it names (`template::Template`): a template
  label with the metadata, a template value with the payload's conformance, which reads it by its
  inner value type before View §4 picks a locale. A placeholder naming an `image`, a `label_only`
  or a template claim, or one with more `null`s than the referencing claim, is refused whatever
  the payload holds (`NotCompatible::ForbiddenReference`, `NotCompatible::MoreNulls`).
  `template:boolean` is unsupported (`NotCompatible::ValueType`). A template label's own text
  meets Proof Metadata §3.3's character rules in every locale (`Unsupported::ClaimLabel`,
  `Unsupported::UiLabel`), and the text it shows meets the limit and the visible character
  (`NotCompatible::RenderedLabel`).
- PaSO View's vocabulary is `siros-paso`'s: its value types (`value`:
  `ValueKind`, `FormattedKind`, `Parsed`, `Written`, `BadValue`,
  `formatted`), the ISO 20022 frequencies (`frequency`) and the
  `mini_markdown` parser (`markdown`), which pairs a line's emphasis in time linear in its
  length (CommonMark's openers bottom) and without recursion. The core keeps RFC 4647 matching and
  Python's whitespace in `text`. A PaSO rendering's row states its value's
  kind (`ViewRow::kind`).
- A library's diagnostic stays out of its error's message arguments
  (`#[explain(skip)]`), kept in the log line: JSON's syntax, a URI's and a
  form's cause, a certificate's DER reason, an mdoc's CBOR shape, an image
  fetch's and an ad-hoc JWT's encoding failure.
- The matcher offers an entry with ad-hoc PaSO metadata (Proof Metadata §5):
  `siros-paso::adhoc::Read::parse` reads an entry's `metadata` JWT as a signed
  request is read, unverified, and the renderer reads its display rules as it
  reads stored metadata, through the registration's context. The wallet verifies the JWT as §5.3 states before it
  relies on it: the `typ`, the key (the `x5c` chain anchored in the trust
  store through the required `IssuerTrust` module, or the `kid` in the
  issuer's key set), the ES256 signature through `Haip::verify`, `iss`, `exp`,
  the credential binding of §7 step 6 and the type. In the URI flow
  `adhoc::Verified::of` verifies each JWT for each credential, and first match
  relies on a JWT for a credential
  once `PasoProfile::with_verified` holds it verified for it
  (`AdhocFailure::Unverified` otherwise); `PasoProfile::render` takes the
  request's channel. In phase 2 `ProfileHost::wanted` and `Prepared::prepare`
  take the host, and PaSO verifies the JWT before it lists the images to fetch;
  the revalidation finds a refused JWT alone (`PasoFinding::refused`). A JWT
  that fails is incompatible for the credential, the stored metadata never
  standing in, and the informed profile (`PasoProfile::with_refusals`) moves
  past its entry. The PaSO document records the issuer's key set as public
  JWKs, or the credential's chain root and leaf subject as DER.
- A record commits to the texts its entry showed: its id's last item is
  `shown`, the hexadecimal SHA-256 of every `Text` of the entry's card, header
  and overlay under an injective encoding of their characters, the styles left
  out, so a matcher drawing plain text and a wallet drawing styled text derive
  one record. Phase 2 derives its records with its
  own context, answers only byte-equal records, and refuses a pick whose
  `shown` differs (`Finding::Rendered`).

### Changed

- `siros-openid4vp::cbor::cose::read_sign1` reads a COSE_Sign1 with own code by the rules of RFC
  9052 §3, §3.1 and §4.2. It returns a `Sign1`, and `Sign1Fault` names the rule a value breaks,
  as a `LayoutRule` or a `ParameterRule`.
  - It reads an empty `kid`, `IV` or `Partial IV`, and a label outside `i64`, which coset 0.4.2
    refuses.
  - It refuses `crit` in the unprotected bucket, and a `crit` label that the protected bucket
    lacks (`Sign1Fault::Critical`). A `crit` label may lie from -1 to -65536 (RFC 8152 §16.2).
  - A counter signature's protected bucket decodes within the COSE_Sign1's one depth bound.
  - `Sign1::sig_structure` writes RFC 9052 §4.4's Sig_structure through coset.
- `siros-mdoc::stored::IssuerAuth` reads through `read_sign1`.
  - `IssuerAuthFault::Cose(CoseFault)` names the rule of `Sign1Fault`, a label with it.
  - `IssuerAuthFault::Detached` (id `stored.issuer_auth_fault.detached`) is a nil payload.
  - `AlgorithmFault::NotI64` (id `stored.algorithm_fault.not_i64`) is an `alg` that is a `tstr`
    or an integer outside `i64`. `AlgorithmFault::Absent` is an absent `alg`.
  - `IssuerAuthFault::{NotSign1, Protected, Payload, Signature}` and `AlgorithmFault::Header`
    leave.
- Phase 2's `IssuerSigned::read` reads IssuerAuth and its MSO as the stored mdoc does.
  `IssuedError::Stored(MdocError)` (id `issued.stored`) takes the place of
  `IssuedError::IssuerAuth`.
- Phase 2's `IssuerSigned` holds the `StoredMdoc` of its document, and `IssuedError::{Shape,
  Twice}` leave. `IssuerSignedItem` holds its bytes as an `Item`.
  - `StoredMdoc::parse` reads past a member of IssuerSigned or of an IssuerSignedItem under
    another text key, as the second edition's DIS admits (§8.3, §10.3.3). It refuses a member
    keyed by no text: `EnvelopeFault::Key` and `ItemFault::Key`.
  - `EnvelopeFault::NotMap` and `ItemFault::NotMap` are an IssuerSigned and an item that are no
    map.
  - `MdocError::RepeatedElement` names the namespace and the element.
- `stored::device_signing_input` signs the DeviceAuthenticationBytes the presentation writes,
  through coset's `sig_structure_data`. `stored::DeviceNameSpaces` is the presentation's
  DeviceNameSpacesBytes. A `SessionTranscript` holds an `Item`.
- `siros-mdoc`'s presentation carries the issuer's IssuerSignedItemBytes and IssuerAuth as
  written. The DeviceResponse keeps the CDDL's member order, as ISO/IEC 18013-5:2021 §8.1 admits
  and Annex D's example writes. `IssuerSigned::disclose` returns a `Composed`, and
  `IssuedError::Encode` leaves.
- `siros-mdoc::stored` reads an mdoc whose heads are longer than RFC 8949 §4.1's shortest. Each
  item's digest, `IssuerSignedItem::bytes`, `IssuerAuth::as_cbor` and `StoredMdoc::issuer_signed`
  take the issuer's bytes as written (ISO/IEC 18013-5:2021 §8.1, §9.1.2.5).
- `siros-mdoc::stored` reads a `validityInfo` time before 1970: `Validity` holds `UnixTime`, the
  seconds from 1970-01-01T00:00:00Z, negative before it (RFC 8949 §3.4.2). The view's
  `not_before` and `not_after` and `siros-zkp-catalogues`' `NymAuthMdoc` take the signed second.
- `sri::Integrity::parse` follows W3C SRI, the Recommendation of 2016-06-23 (§3.3.3, §3.3.4).
  It splits the metadata at ASCII white space and passes over each token that is no valid
  metadata. The strongest algorithm decides alone, so a weaker algorithm's malformed digest
  refuses nothing. `parse` keeps the strongest algorithm's digests that decode as RFC 4648 §4's
  base64 of its length, and refuses the metadata when none does. `matches` compares bytes.
- `siros-openid4vp`'s `Evaluation` is an enum of the AuthZEN Trust Registry Profile's two
  requests: `Resolve`, whose `Permit` grants nothing, and `Decide`, an access evaluation (AuthZEN
  1.0 §6.1). The core refuses a `Deny` on any of a claim's evaluations as A6, and a claim
  without a `Decide` ends with `PrefixFault::Undecided`. `Unbound::Rule` carries a prefix's own
  A6 cause (`Unauthenticated::Binding`).
- `ClientBinding::key` is a `BoundKey`, which only the core makes from a claim's access
  decisions. `Decided::stated` reads a member of an access decision's context: a resolution's
  `Permit` grants nothing. `Decided::derived` reads a permitted resource's key by its type: the
  first certificate of an `x5c` (RFC 7515 §4.1.6), the `jwk` of a `jwk`. `Verifier::key`
  records its `KeySource`.
- `Decided::replies::<N>` gives a claim's `N` decisions, and another count ends with
  `PrefixFault::Miscounted`.
- `Vocabulary::read` refuses a decision's `name` that breaks the rule of display text
  (`Unbound::Name`, A6), for every prefix that reads the vocabulary.
- `PrefixClaim::bind` receives `Verifying`, the `Haip`'s `verifies` and `verify` alone.
  `Verifying::verify` checks a JWS under a `BoundKey`, and `Verified::key` binds a key its claims
  state (`KeySource::Attested`).
- `ClientPrefix` declares its metadata source (`MetadataSource`) and compiles in every build;
  `PrefixName` moves to `ids`. A `Framework` prefix binds the Verifier's metadata
  (`ClientBinding::metadata`), which replaces `client_metadata` (OpenID4VP 1.0 §5.9.3
  `openid_federation`). Phase 1 reads no `client_metadata` under it, and a matcher declares it
  through `RegistryBuilder::declared_prefix`. A binding against the declaration is
  `PrefixFault::Unresolved` or `PrefixFault::Unsolicited`. `Decided::metadata` makes the
  binding's `StatedMetadata` from an access decision's context. `Request::authenticated` reads
  the request with the Verifier's metadata, and `Request::metadata` gives it.
  `Verifier::metadata_source` names the metadata's source. `Envelope::client_metadata` is
  crate-private.
- `siros-consent-ui`'s `VerifierRule::NotString` and `VerifierRule::ClientName` carry the
  metadata's source, and their texts name it: `client_metadata` or the framework's metadata.
- `ClientBinding::redirect_uris` carries the Redirect URIs a framework lists (OpenID Federation
  for Wallet Architectures draft 06 §6.4.1). `Delivery::Post` carries them as `Redirects`.
  `ResponseUriAnswer::parse` takes them, and refuses another `redirect_uri`
  (`AnswerError::Unlisted`).
- `siros-zkp-catalogues`: nym_auth's transcript reads the authenticated Verifier's metadata.
  `check_request` takes the route's encryption keys as an argument.
- `SessionStore::get` answers `Result<Option<Session>, StoreError>`. So do `Peer::session` and
  `PeerContext::session`. `PeerContext::version_for` answers `Result<String, HandlerError>`.
  A request whose session the store fails to read answers `-32603`. An absent session answers
  `-31000`.
  `GET /readyz` answers `503` when the session store fails a read, or when
  `InvitationStore::probe` fails. Each invitation store implements `probe`.
- `wmp_core::session::StoreError::Backend` reports a failed store: a poisoned lock, a failed file
  write or a failed Valkey command. `StoreError::Unsupported` reports only an operation that the
  store lacks, so `SessionService` and the peer run their in-process fallbacks only then.
- `SessionStore::rotate_resumption_token` takes the session id and a `wmp_core::session::Rotation`.
  `Rotation::new` refuses a replacement token that breaks single use. `Rotation::apply` checks the
  session expiry, the old token in constant time and the token's own expiry (core §4.5.2).
- `FileSessionStore` rotates under the same rule. It refuses an expired session or token, and it
  answers `NoSuchSession` and `TokenMismatch` where the rule names them.
- `wmp_core::authzen::Decision::parse` reads an AuthZEN evaluation response (Authorization API 1.0
  §5.5, §6.2). It refuses an answer without a boolean `decision` or with a non-object `context`.
  `BackendProxyPdp` and wmp-member's `SpocpPdp` read their PDP through it. `BackendProxyPdp`
  answers a `PdpError` where it read a missing decision as untrusted. `SpocpPdp` denies on an HTTP
  error status.
- `wmp_core::binding::prove_leaf_key`, behind the feature `binding`, proves that a signer holds a
  leaf certificate's key (RFC 9420 §5.3). The signer signs a probe that the certificate's key
  verifies.
- wmp-mls's `OpenMlsProvider::for_identity_with_certificate_and_key` refuses a key that is not the
  leaf's, and a chain without a key. `for_identity_with_certificate` leaves: it signed with a fresh
  Ed25519 key beside the certificate. `OpenMlsProvider::cipher_suite` names the suite of the signer.
- wmp-member reads the binding from the provider. `key_public`, `leaf_public_key` and `PublicKey`
  leave.
- The server's participant credentials, PEM and PKCS#11, prove their key through
  `wmp_core::binding`.
- The server signs an invitation as the detached JWS of wmp-invitation §2.3: compact
  `protected..signature`, `b64: false`, `crit: ["b64"]`, and the `kid` of its `/wmp/jwks` entry.
  `Invitation::signing_payload` answers the RFC 8785 form of every field except `signature`. The
  server refuses to sign for an `x509:san:dns` or `x509:san:uri` sender, whose header needs `x5c`.
  `InvitationKey::verify` answers a `SignatureRefusal` that names the failed check.
- `FileSessionStore::open` and `FileInvitationStore::open` answer an error, naming the path, for a
  file that does not read or parse. An absent file is the empty store. The server stops its start
  on that error, on a persistence directory it cannot create, and on an invitation key that does
  not generate.
- `InvitationStore::consume` answers `Result<Option<Invitation>, InvitationError>`. The file store
  keeps the nonce when its removal does not reach the file, and the Valkey store answers a failed
  `GETDEL` or an undecodable record. `validate_invitation_nonce` answers `-32603` for either.
- `wmp_core::sessionservice::Clock` answers `Result<i64, ClockError>`. `SessionHandler`, the peer's
  session-expiry gate and the MCP tools' gate answer `-32603` when the clock fails.
  `sessionservice::system_now` and `system_clock` read the system time and refuse one before the
  unix epoch. The engine server and the SDK use them. The wasm engine refuses a `now` callback that
  throws or answers no finite number.
- `InvitationError::Nonce` gives way to typed variants: `NonceTaken`, `NoExpiry`, `Poisoned`, `Load`,
  `Encode` and `Store`. `NeedsX5c` names a sender whose header needs `x5c`. Every invitation store
  refuses an invitation without a readable `expires_at` (wmp-invitation §2.1).
- `Profile::on_session_close` runs after `wmp.session.close` closed the session. A refused close
  runs no hook.
- A flow id is scoped to its session (wmp-core §6.2). The engine runtime keys its flows, its KV
  registry, the authorization-code stash and the notification contexts by the session and the flow
  id. `engine_ports::Host::for_session` answers the host that asks the client of one session, and
  `RemoteHost` implements it. `host_bridge::FlowSessions` goes. `EngineHandler::new`,
  `EngineHandler::new_with_invitations` and `RemoteHost::new` take no `FlowSessions`.
  `NotificationContexts::endpoint_for` takes the session.
- `siros-wallet-state` refuses a repeated member name in every object it reads, a `presentations` entry included. `CredentialEntry::format` is optional: the empty string reads as unknown. `PresentationRecord::new` takes `PresentationData` and `Audience`.
- `siros-trust`: `Certificate::p256_key` and `p384_key` return `P256Point` and `P384Point`.
- `siros-zkp-catalogues` refuses a device key off P-256 for the nym_auth form
  (`FormError::DeviceKey`).
- A malformed `aki` value of a Trusted Authorities Query equals no held value
  (OpenID4VP section 6.1.1): `siros-trust` no longer refuses its form.
- `siros-zkp-req`, `siros-zkp-catalogues`, `siros-trust` and `proving/` read
  DCQL, CBOR, JSON, identifiers, sessions and authenticated requests through
  `siros-openid4vp`. `siros-zkp-req` holds its member faults and value macros,
  and refuses an indefinite length through the core's definite reading.
- `siros-zkp-catalogues` reads the semantics identifier from the trust
  service's facts and its stored mdocs through `siros-mdoc::stored`, and holds
  its calendar dates and ES256 signatures. Its session binds the key that
  `siros-openid4vp`'s key rule chooses for the response.
- `siros-zkp-req`'s `ReturnHandle` holds the core's `ids::DcqlIdentifier`, which holds OpenID4VP
  1.0 §6.1's identifier rule. `ReturnHandle::parse` gives the core's `InvalidId`.
  `ReturnFault::Syntax` takes no payload, and `ReturnHandleError` leaves.
- `ZkpReqQuery::parse` reads the query as the core's DCQL reader holds it, a `json::Node` tree.
  That reader refuses a repeated member name at any depth (`DcqlRule::NotObject`). `ReqItem::params`
  and `CredentialType::Profiled`'s `meta` are the core's `json::Object`. The query keeps a number
  beyond f64's range, such as `1e400`, as the core's token: a member that no rule converts accepts
  it. An `_req_sets` entry that is an unsigned integer beyond `u64` is `OptionFault::OutOfRange`.
  A `ver` that is an integer other than 1, of any size, is `ParamFault::Value`.
- `siros-zkp-catalogues`' `policy::encrypted_mode` is nym_auth's Response Mode rule: a mode the
  rulebook names on the request's channel, whose answers the core's `Registry` seals
  (`Registry::seals`). `check_request`, `signed_and_encrypted`, `admitted` and
  `NymAuthRequest::new` take the `Registry` and call it. `direct_post.cwt` passes once a
  registration seals it; the core registers none (design doc, decision 14).
- `siros-zkp-catalogues` reads a registration certificate through the trust service's verdict
  (design doc, reading 22). A request whose `verifier_info` carries a `registration_cert` needs
  a `registration_cert` verdict in the decision's facts. Without one it is
  `VerifierIdRule::RegistrationCertificate`. The `x509_san_dns` form refuses a
  verdict that names an intermediary. The `semantic` form takes the verdict's semantics
  identifier, else the access certificate's. `policy::admitted` gives the `verifier_id` of both
  forms, `PolicyRequest::facts` reads the decision's facts, and `SEMANTICS_IDENTIFIER` moves to
  `verifier_id`. `PolicyRule::VerifierInfo` follows OpenID4VP 1.0, Section 5.1: a non-empty
  array, each attestation with a string `format` and an object or string `data`.
- `siros-zkp-req` names `siros-mdoc` without its default features, and
  `CredentialType::MsoMdoc` holds `siros-mdoc`'s `DocType`. `siros-zkp-req`'s own `DocType`
  leaves, and `siros_zkp_req::DocType` re-exports `siros-mdoc`'s. `siros_mdoc::DocType` builds
  without `resolve`; `siros_mdoc::stored::DocType` re-exports it.
- `siros-trust` takes the core's `Timestamp` and identifiers. Its chain
  reader is part of the crate, without a feature, on the workspace's
  `x509-cert`, `der`, `p256` and `p384`.
- `siros-wallet-state` holds its own errors and timestamp.
- `clippy.toml` disallows `BTreeMap` and `BTreeSet`, and `split_off` and
  `split_at` on vectors, strings, slices and `str`. `wmp-core` and
  `engine-conformance` keep their ordered maps under `#[expect]`.
- `scripts/check_panic_sites.py` reads a `const` item's initialiser and an
  inline `const` block as build-time code.
- `engine-adapter-wasm`'s mini host builds its presentations itself. The
  PID's holds the disclosures the match named and the KB-JWT over `iat`,
  `aud`, `nonce` and `sd_hash` (RFC 9901 §4.3), with `base64` for the
  segments. The mDL's is the DeviceResponse of the selected items with the
  device signature over the OpenID4VPHandover's session transcript
  (OpenID4VP B.2.6.1); `ciborium` writes its CBOR in the core deterministic
  encoding (RFC 8949 §4.2.1).
- Rust 1.89 is the floor of every crate. The msrv job checks the workspace on
  1.89, then each crate with and without its default features. The workspace
  resolves with resolver 3. Both container images build on Rust 1.99.1, the
  pinned toolchain.
- CI builds the documentation with warnings denied, runs clippy over the
  libraries without default features, and denies warnings when it checks each
  crate alone.
- `proving/Cargo.lock` holds what proving's manifests name. AGENTS.md's gates and CI's proving
  job run `cargo metadata --locked` on proving, which refuses a lock that lags the manifests.
- `engine-core`'s OpenID4VCI flow carries `main`'s fixes up to `e441a7b8`:
  - The resume checks the authorization response's `iss` before the token
    exchange (RFC 9207). `require_authorization_response_issuer` makes it
    required. The browser page forwards the callback's `iss` and refuses two.
  - An auxiliary-data claims path reads by OpenID4VCI 1.0 Appendix C for the
    credential's format. An unrecognised `to_wallet` or required `to_issuer`
    entry refuses the credential. An unrecognised optional `to_issuer` entry
    is left out.
  - The flow issues every configuration of the selected set, under one token.
  - `credential_response_encryption` reads at the issuer level (§12.2.4). A
    configuration's member overrides it. An auxiliary-data delivery forces
    the encryption offer.
  - The Credential Request is a JWE when the issuer publishes
    `credential_request_encryption` (§11.3).
  - The host may hold the response-encryption key and open the response. Its
    ask carries the negotiated `alg` and `enc`.
  - An ask made for one configuration names its `credential_configuration_id`.
    The completion carries each entry's format, the flow's
    `credential_issuer`, the response's `credential_metadata` and the
    encrypted flag.
  - The wallet's notification flow is the only §10 sender.
  - The runtime routes an `authorization_complete` to the flow its `state`
    names.
  - `engine-adapter-server`'s response-encryption asks wait 90 seconds.
  - `engine-adapter-wasm` forwards the `signingKey` host callback.
  - The engine logs each credential response's status.
    `ENGINE_LOG_REFUSAL_BODIES=1` logs a refusal's first 256 bytes.
  - The engine decrypts a credential response JWE of up to 4 MiB, the fetch
    cap, on jose-rs 0.13.1.
- `engine-core`'s OpenID4VCI tests live in `tests/`. `engine-adapter-server`'s
  tests live in `tests/`, apart from four tests of private functions in
  `ports.rs`.

### Removed

- `siros-trust`'s `QueryAuthorities`, `Admission`, `Issuer`, `Ground`, `Refusal`,
  `FactRefusal`, `Authority`, `AkiError`, `AuthorityError`, `EntryError::Id` and
  the generic parameter of `Unadmitted`: the core's `Facts::admits` and `Query`
  replace them.
- `siros-codec`, `siros-dcql` and `siros-oid4vp`: `siros-openid4vp` reads
  DCQL, CBOR, JSON and requests, and the crates that read them name it.
  `direct_post.cwt` waits for the `zkp_req` plug-in (the design's Appendix A).
  crates.io's `siros-dcql` stays as siros-dc-matcher published it.
- `siros-credential`, `siros-display`, `siros-transaction-data` and
  `siros-presentation`. `docs/wallet-core-design.md`, section 10.3, names the
  crate and milestone that takes each of their capabilities; `zkp_req`
  matching and its phase 2 wait for the `zkp_req` plug-in (Appendix A). The
  generated Unicode tables and `scripts/gen_unicode_tables.py` leave with them.
- `docs/wallet-core-architecture.md`: `docs/wallet-core-design.md` is the
  contract of the presentation core.

### Fixed

- The Valkey stores work inside a Tokio runtime of either flavour. They run each command through
  `Valkey::run`.
- The engine server sweeps the expired sessions and nonces every `sweep_interval_secs`
  (`ENGINE_SWEEP_INTERVAL_SECS`, default 60). It removes the nonces at their expiry
  (wmp-invitation §2.4). Each store is swept whatever the other one answers, and the error names
  each store that failed. `EngineServer::spawn_sweeper` starts it. A deployment that builds the
  server with `EngineServer::with_stores` calls it once.
- `ValkeySessionStore` indexes its sessions in the sorted set `engine:session-expiry`, scored by
  expiry. A score only rises. `cleanup` removes the expired entries with one `ZREMRANGEBYSCORE`.
  A sweep holds no session lock, unless the store lacks an atomic token rotation.
- `wmp_core::jcs::canonical_bytes` computes the RFC 8785 form with serde_jcs. It refuses a
  duplicate key (wmp-core §5.4).
- `ChallengeSignaturePayload::canonical_bytes` answers the RFC 8785 form that wmp-core §4.4.3
  signs. Its members sort by key.
- `ProofPayload::canonical_bytes` answers the RFC 8785 form of the DPoP proof payload (§4.4.8).
- `ValkeySessionStore` rotates a resumption token through a compare-and-set script. Of the
  rotations that present one token at once, exactly one succeeds (core §4.5.2).
- `ValkeySessionStore::create_if_absent` writes with `SET NX` and refuses a taken identifier as
  `SessionExists`. `update_if_present` writes with `SET XX`.
- `ValkeyInvitationStore::put` writes with `SET NX` and refuses a taken nonce (wmp-invitation
  §2.4). It refuses an invitation without a readable `expires_at` (§2.1).
- Each Valkey key expires one second after its record's expiry. A session key kept its full
  lifetime from each write, and every nonce key lived 86400 s.
- wmp-mls writes each certificate length of the X.509 credential as RFC 9420 §2.1.2's
  variable-size integer: one byte to 63, two to 16383, four beyond. A length from 64 to 127 took
  one byte, and a length beyond 16383 was clamped. The provider refuses an empty chain.
- `POST /wmp/invitation` reads its body once, as an object of optional members. It refuses what
  it cannot read, where it minted a default invitation:
  - a body that is not JSON answers `-32700`;
  - a member of the wrong type answers `-32602`;
  - a `ttl_secs` that is not positive answers `-32602`.

  A request without valid credentials answers `401` (wmp-transport §4.3.1). A server failure
  answers `500`.
- `InvitationKey::jwk` answers the key's JWKS entry, built once when the key generates.
  `InvitationKey::public_jwk_json` is gone. `GET /wmp/jwks` served no JWKS when that JSON did not
  parse.
- The MCP tools answer `-32602` for a `wmp.session_id` that is not a string.
- `FileSessionStore` and `FileInvitationStore` survive a power loss. Each write syncs the temporary
  file, renames it over the store file and, on unix, syncs the directory. The store answers only
  after that. A write that fails leaves the memory as the file holds it: the old records, or the
  new ones when only the directory sync failed. An edit that changes nothing writes nothing.

## [0.1.2] — 2026-11-06

The first release whose run completed: the 0.1.0 and 0.1.1 tags' runs
failed at their packaging jobs (the AAR action's v4 line, then the
image job's action pins - both fixed on main by then) and produced no
GitHub releases. This cut carries the fixes and the complete artifact
set: the
AAR, the XCFramework, the bindings, and the engine server's container
image (ghcr.io/sirosfoundation/engine-server, this release's new
publish).

### Added (since the 0.1.0 cut)

- The engine server's container image: built by the release workflow
  on tags (ghcr, the version tag + latest) and verified on every push
  by CI - a static musl binary on distroless, built with the pinned
  toolchain (rust-toolchain.toml, the single source of truth).
- The engine server's environment configuration
  (`Config::from_env`): the `ENGINE_*` variables over the defaults -
  the container platform's deployment shape (the compose file, the
  chart), beside the `ENGINE_CONFIG`-named JSON file. Includes the AS
  trust knobs the dev stacks need: `ENGINE_AS_JWKS_URL` (the Go
  backend's own AS publishes under `/auth/.well-known/`),
  `ENGINE_AS_ISSUER` (its configured issuer) and
  `ENGINE_AS_AUDIENCES` (set-but-empty accepts every audience).
- CI: the AAR/XCFramework recipes verified on every push (was:
  release-time only), the engine image build with its health probe
  asserted.

## [0.1.0] — 2026-11-05

The first release: the wallet core (presentation side, imported
unchanged) and the WMP engine — `siros-wallet-core` as the primary WMP
engine across the deployment models (wasm, cloud, native), the
drop-in replacement of `go-wallet-backend --mode=engine` and the
legacy WebSocket protocol (the plan and its record:
`docs/engine-parity.md`).

### Added

- Initial import of the wallet core, presentation side, ported unchanged from
  the siros-dc-matcher workspace (pull requests
  [#54](https://github.com/sirosfoundation/siros-dc-matcher/pull/54) and
  [#55](https://github.com/sirosfoundation/siros-dc-matcher/pull/55), closed
  2026-11-01 for placement, not content): `siros-codec`, `siros-credential`,
  `siros-dcql`, `siros-display`, `siros-mdoc`, `siros-oid4vp`,
  `siros-presentation`, `siros-sdjwt`, `siros-transaction-data`, `siros-trust`,
  `siros-wallet-state`, `siros-zkp-req`, `siros-zkp-catalogues`, with the
  architecture contract and the `zkp_req` specifications under `docs/`.
- The WMP engine core, on the go-wmp v0.13.0 mechanics:
  - `wmp-core`: the peer (dispatch, sessions, sub-flow routing), the session
    service (single-use rotating tokens, owner binding, capability
    negotiation), the typed JSON-RPC error codes, `wmp.resolve` (the vctm
    lookup), typed protocol version negotiation.
  - `engine-ports`: the port traits — the engine core's only interface with
    the world (`Host`, `HttpClient`, `Clock`, `Rng`, `Pdp`, `KeyValue`,
    `Telemetry`) — including the verifier attestation, client-held DPoP and
    credential-selection asks, the DID resolution and the eval context of
    the trust port, and the issuer entitlement (ARF 6.6.2.3) with its
    bounded wire shapes.
  - `engine-core`: the flow runtime (the capability gate) and the OpenID4
    flow family — OpenID4VCI (both grants, PKCE, PAR + the RFC 7523
    assertion, tx_code, deferred, §10/§11 notifications, DPoP, response
    encryption, the credential selection, the issuer entitlement check)
    and OpenID4VP (request parsing with the per-scheme rules — the signed
    + x5c form of `x509_san_dns`, the constant-time `x509_hash` binding,
    the `verifier_attestation` extraction and `cnf.jwk` verification —
    the four response modes, JARM, the DCQL assembly, the consent vetting
    with its modes, the sign-stage refusals) — plus the
    `credential_notification` flow over its single-use, TTL-bounded
    notification context store (WMP OpenID4x 3.4).
  - The adapters: `engine-adapter-server` (the drop-in engine server: the
    HTTP+SSE WMP binding with the outbox and `Last-Event-ID` replay, the
    host bridge — the engine's asks as child flows — the TAC principal and
    the lifecycle gate, the backend proxy PDP), `engine-adapter-wasm` (the
    in-page dispatcher for the browser wallet), `engine-adapter-sdk` (the
    UniFFI bindings for Kotlin and Swift: `createEngine` over the full
    ports, the `WmpEngine` transport handle), and `engine-conformance`
    (the OIDF-suite runner).
  - The mobile packaging: the AAR (the native `.so` per ABI, the empty
    classes.jar — the Kotlin bindings are vendored source) and the
    XCFramework (the iOS device + simulator static slices), published per
    tag as the Maven coordinate `org.siros:siros-wallet-core` (GitHub
    Packages) and as release assets; the packaging recipes verified on
    every push by CI.

### Changed

- `siros-zkp-req-nym-auth` is renamed to `siros-zkp-catalogues` on import. The
  ZK stack is two crates permanently: `siros-zkp-req` (protocol) and
  `siros-zkp-catalogues` (every rulebook as modules and features). nym_auth is
  the first rulebook in the catalogue crate; further rulebooks, credential
  forms and systems land in it rather than in new crates.

### Not ported

The Android credential picker and its registration (`siros-picker`,
  `siros-registration`, `siros-picker-testhost`, `android-credman`,
  `siros-dc-matcher-ffi`) remain in siros-dc-matcher, which consumes this core.
