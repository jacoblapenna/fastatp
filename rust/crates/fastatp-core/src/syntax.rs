//! The Lexicon string formats and the grapheme count behind
//! `maxGraphemes`: did, handle, at-identifier, nsid, tid, record-key, space-ref, uri,
//! datetime, language, cid and at-uri.
//!
//! Each check answers `Ok(())` or the reason the string is not of that
//! format. The reasons are the words a caller already sees: the Python
//! front end raises them as `ValueError`, inside Pydantic's validation
//! error, unchanged from when the checks were Python.
//!
//! Lengths are counted in characters where the Python counted `len(str)`,
//! so a string of the wrong shape and the wrong length gets the same reason
//! it always did. A whole string must match: a trailing newline is part of
//! the string, and a digit is an ASCII digit.

use std::collections::BTreeSet;

use unicode_segmentation::UnicodeSegmentation;

use crate::tid::validate_tid;

/// Why a string is not of the format asked for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SyntaxError(pub &'static str);

type Check = Result<(), SyntaxError>;

fn fail(reason: &'static str) -> Check {
    Err(SyntaxError(reason))
}

fn longer_than(v: &str, limit: usize) -> bool {
    // no string of fewer bytes than the limit has more characters than it
    v.len() > limit && v.chars().count() > limit
}

/// The characters a URI may not hold: the ones Python's `\s` matches, which
/// is what these checks were written against.
fn is_space(c: char) -> bool {
    matches!(
        c as u32,
        9..=13 | 28..=32 | 133 | 160 | 5760 | 8192..=8202 | 8232 | 8233 | 8239 | 8287 | 12288
    )
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

// --- did, handle, at-identifier ------------------------------------------------

/// `did:<method>:<identifier>`: a lower-case method, and an identifier of
/// letters, digits and `._:%-` that does not end in `:` or `%`.
pub fn did(v: &str) -> Check {
    if longer_than(v, 2048) {
        return fail("DID is too long (2048 chars max)");
    }
    let ok = (|| {
        let rest = v.strip_prefix("did:")?;
        let (method, identifier) = rest.split_once(':')?;
        let last = *identifier.as_bytes().last()?;
        let shaped = !method.is_empty()
            && method.bytes().all(|b| b.is_ascii_lowercase())
            && identifier
                .bytes()
                .all(|b| alnum(b) || matches!(b, b'.' | b'_' | b':' | b'%' | b'-'))
            && !matches!(last, b':' | b'%');
        shaped.then_some(())
    })();
    match ok {
        Some(()) => Ok(()),
        None => fail("DID syntax not valid"),
    }
}

fn label(part: &str) -> bool {
    let bytes = part.as_bytes();
    (1..=63).contains(&bytes.len())
        && alnum(bytes[0])
        && alnum(bytes[bytes.len() - 1])
        && bytes.iter().all(|&b| alnum(b) || b == b'-')
}

/// A domain name of at least two labels, the last starting with a letter.
pub fn handle(v: &str) -> Check {
    if longer_than(v, 253) {
        return fail("handle is too long (253 chars max)");
    }
    let labels: Vec<&str> = v.split('.').collect();
    let ok = labels.len() >= 2
        && labels.iter().all(|part| label(part))
        && labels[labels.len() - 1].as_bytes()[0].is_ascii_alphabetic();
    if ok {
        Ok(())
    } else {
        fail("handle syntax not valid")
    }
}

/// A DID or a handle.
pub fn at_identifier(v: &str) -> Check {
    if did(v).is_ok() || handle(v).is_ok() {
        Ok(())
    } else {
        fail("not a valid DID or handle")
    }
}

// --- nsid, tid, record-key, space-ref, uri, cid --------------------------------------------

/// A reversed domain and a name: `com.example.thing`.
pub fn nsid(v: &str) -> Check {
    if longer_than(v, 253 + 1 + 63) {
        return fail("NSID is too long (317 chars max)");
    }
    if !v.bytes().all(|b| alnum(b) || b == b'.' || b == b'-') {
        return fail("disallowed characters in NSID");
    }
    let segments: Vec<&str> = v.split('.').collect();
    if segments.len() < 3 {
        return fail("NSID needs at least three parts");
    }
    for segment in &segments {
        if segment.is_empty() {
            return fail("NSID parts can not be empty");
        }
        if segment.len() > 63 {
            return fail("NSID part too long (max 63 chars)");
        }
        if segment.starts_with('-') || segment.ends_with('-') {
            return fail("NSID parts can not start or end with hyphen");
        }
    }
    if segments[0].as_bytes()[0].is_ascii_digit() {
        return fail("NSID first part may not start with a digit");
    }
    let name = segments[segments.len() - 1];
    if name.as_bytes()[0].is_ascii_digit() || name.contains('-') {
        return fail("NSID name must be letters/digits with no leading digit");
    }
    Ok(())
}

/// A timestamp identifier: 13 characters of the sortable base32 alphabet.
pub fn tid(v: &str) -> Check {
    validate_tid(v).or_else(|_| fail("TID syntax not valid"))
}

/// A record key: 1 to 512 of letters, digits and `_~.:-`, and not `.` or `..`.
pub fn record_key(v: &str) -> Check {
    let ok = v != "."
        && v != ".."
        && (1..=512).contains(&v.len())
        && v.bytes()
            .all(|b| alnum(b) || matches!(b, b'_' | b'~' | b'.' | b':' | b'-'));
    if ok {
        Ok(())
    } else {
        fail("record key syntax not valid")
    }
}

/// A reference to a permissioned space: `at:space/`, then the DID of the
/// space's authority, the NSID of its type and its key (a record key),
/// each after a slash and with nothing after the key.
pub fn space_ref(v: &str) -> Check {
    if longer_than(v, 8192) {
        return fail("space ref is too long (8192 chars max)");
    }
    let ok = (|| {
        let mut parts = v.strip_prefix("at:space/")?.split('/');
        let (authority, kind, key) = (parts.next()?, parts.next()?, parts.next()?);
        let whole = parts.next().is_none()
            && did(authority).is_ok()
            && nsid(kind).is_ok()
            && record_key(key).is_ok();
        whole.then_some(())
    })();
    match ok {
        Some(()) => Ok(()),
        None => fail("space ref syntax not valid"),
    }
}

/// A scheme, a colon, and something after it with no whitespace anywhere.
pub fn uri(v: &str) -> Check {
    if longer_than(v, 8192) {
        return fail("URI is too long (8192 chars max)");
    }
    let ok = (|| {
        let (scheme, rest) = v.split_once(':')?;
        let mut scheme_bytes = scheme.bytes();
        if !scheme_bytes.next()?.is_ascii_alphabetic()
            || !scheme_bytes.all(|b| alnum(b) || matches!(b, b'+' | b'.' | b'-'))
        {
            return None;
        }
        // an optional `//`, then one character that is neither a space nor a
        // slash; `//` followed by a slash has no reading that fits
        let rest = rest.strip_prefix("//").unwrap_or(rest);
        let first = rest.chars().next()?;
        (first != '/' && !rest.chars().any(is_space)).then_some(())
    })();
    match ok {
        Some(()) => Ok(()),
        None => fail("URI syntax not valid"),
    }
}

/// The loose check the interop vectors ask of a CID in a string: its
/// characters and length, and that it is not a CIDv0. Decoding one is
/// [`crate::cid`]'s.
pub fn cid(v: &str) -> Check {
    if v.starts_with("Qm") {
        return fail("CIDv0 is not supported");
    }
    let ok =
        (8..=256).contains(&v.len()) && v.bytes().all(|b| alnum(b) || matches!(b, b'+' | b'='));
    if ok {
        Ok(())
    } else {
        fail("CID syntax not valid")
    }
}

// --- datetime ---------------------------------------------------------------

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 0000-03-01 in the proleptic Gregorian calendar (Howard
/// Hinnant's algorithm), exact for every year from 0.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    /// Exactly `count` ASCII digits, as a number.
    fn digits(&mut self, count: usize) -> Option<i64> {
        let digits = self.bytes.get(self.at..self.at + count)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        self.at += count;
        Some(
            digits
                .iter()
                .fold(0, |number, digit| number * 10 + i64::from(digit - b'0')),
        )
    }

    fn byte(&mut self, wanted: u8) -> Option<()> {
        (self.bytes.get(self.at) == Some(&wanted)).then(|| self.at += 1)
    }
}

/// `(year, month, day, hour, minute, second, offset seconds)` when `v` has
/// the shape `YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)` with each field in the
/// range its two digits can name (a day of `00` to `31`, a second up to `60`).
fn datetime_fields(v: &str) -> Option<[i64; 7]> {
    let mut read = Reader {
        bytes: v.as_bytes(),
        at: 0,
    };
    let year = read.digits(4)?;
    read.byte(b'-')?;
    let month = read.digits(2)?;
    read.byte(b'-')?;
    let day = read.digits(2)?;
    read.byte(b'T')?;
    let hour = read.digits(2)?;
    read.byte(b':')?;
    let minute = read.digits(2)?;
    read.byte(b':')?;
    let second = read.digits(2)?;
    if !(1..=12).contains(&month) || day > 31 || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    if read.byte(b'.').is_some() {
        let start = read.at;
        while read.bytes.get(read.at).is_some_and(u8::is_ascii_digit) {
            read.at += 1;
        }
        if read.at == start {
            return None;
        }
    }
    let offset = if read.byte(b'Z').is_some() {
        0
    } else {
        let sign = match read.bytes.get(read.at)? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        read.at += 1;
        let hours = read.digits(2)?;
        read.byte(b':')?;
        let minutes = read.digits(2)?;
        if hours > 23 || minutes > 59 {
            return None;
        }
        sign * (hours * 3600 + minutes * 60)
    };
    (read.at == read.bytes.len()).then_some([year, month, day, hour, minute, second, offset])
}

/// The atproto datetime: RFC 3339 and ISO 8601 at once, with a zone, on a
/// day that exists, between year 0 and year 9999 once the zone is applied.
pub fn datetime(v: &str) -> Check {
    if longer_than(v, 64) {
        return fail("datetime is too long (64 chars max)");
    }
    if v.ends_with("-00:00") {
        return fail("datetime can not use \"-00:00\" for UTC timezone");
    }
    let Some([year, month, day, hour, minute, second, offset]) = datetime_fields(v) else {
        return fail("datetime syntax not valid");
    };
    if second == 60 {
        // RFC 3339's grammar allows :60, but the network reference
        // (datetime.ts) refuses a leap second when it parses the date
        return fail("datetime leap second not allowed");
    }
    if day == 0 || day > days_in_month(year, month) {
        return fail("datetime day out of range for month");
    }
    let year_zero = days_from_civil(0, 1, 1);
    let days = days_from_civil(year, month, day) - year_zero;
    let total = days * 86_400 + hour * 3600 + minute * 60 + second - offset;
    if total < 0 {
        return fail("datetime normalized to a negative time");
    }
    if total >= (days_from_civil(10_000, 1, 1) - year_zero) * 86_400 {
        return fail("datetime year is too far in the future");
    }
    Ok(())
}

/// The moment an atproto datetime names, in microseconds since the Unix
/// epoch, digits past the sixth of a fraction dropped. A string that is
/// not an atproto datetime is an error, as [`datetime`] says it.
pub fn datetime_micros(v: &str) -> Result<i64, SyntaxError> {
    datetime(v)?;
    let Some([year, month, day, hour, minute, second, offset]) = datetime_fields(v) else {
        return Err(SyntaxError("datetime syntax not valid"));
    };
    let days = days_from_civil(year, month, day) - days_from_civil(1970, 1, 1);
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset;
    let mut fraction = 0;
    if let Some((_, after)) = v.split_once('.') {
        let mut digits = after.bytes().take_while(u8::is_ascii_digit);
        for _ in 0..6 {
            fraction = fraction * 10 + digits.next().map_or(0, |digit| i64::from(digit - b'0'));
        }
    }
    Ok(seconds * 1_000_000 + fraction)
}

// --- language (BCP 47) -------------------------------------------------------

const GRANDFATHERED: [&str; 26] = [
    "en-GB-oed",
    "i-ami",
    "i-bnn",
    "i-default",
    "i-enochian",
    "i-hak",
    "i-klingon",
    "i-lux",
    "i-mingo",
    "i-navajo",
    "i-pwn",
    "i-tao",
    "i-tay",
    "i-tsu",
    "sgn-BE-FR",
    "sgn-BE-NL",
    "sgn-CH-DE",
    "art-lojban",
    "cel-gaulish",
    "no-bok",
    "no-nyn",
    "zh-guoyu",
    "zh-hakka",
    "zh-min",
    "zh-min-nan",
    "zh-xiang",
];

fn all(part: &str, test: fn(&u8) -> bool) -> bool {
    part.bytes().all(|b| test(&b))
}

fn is_private(part: &str) -> bool {
    part == "x" || part == "X"
}

/// An extended-language subtag: three letters, in either case.
fn is_extended(part: &str) -> bool {
    part.len() == 3 && all(part, u8::is_ascii_alphabetic)
}

fn is_script(part: &str) -> bool {
    part.len() == 4 && all(part, u8::is_ascii_alphabetic)
}

fn is_region(part: &str) -> bool {
    (part.len() == 2 && all(part, u8::is_ascii_alphabetic))
        || (part.len() == 3 && all(part, u8::is_ascii_digit))
}

fn is_variant(part: &str) -> bool {
    all(part, u8::is_ascii_alphanumeric)
        && ((5..=8).contains(&part.len())
            || (part.len() == 4 && part.as_bytes()[0].is_ascii_digit()))
}

/// The one character that opens an extension: anything alphanumeric but `x`.
fn is_singleton(part: &str) -> bool {
    part.len() == 1 && all(part, u8::is_ascii_alphanumeric) && !is_private(part)
}

fn is_extension_part(part: &str) -> bool {
    (2..=8).contains(&part.len()) && all(part, u8::is_ascii_alphanumeric)
}

/// Everything after a private-use `x`: one or more parts of 1 to 8.
fn is_private_tail(parts: &[&str]) -> bool {
    !parts.is_empty()
        && parts
            .iter()
            .all(|part| (1..=8).contains(&part.len()) && all(part, u8::is_ascii_alphanumeric))
}

/// Whether the subtags are a language tag as the reference's strict
/// `parseLanguageString` reads one (`packages/syntax/src/language.ts`): a
/// lower-case language of 2 or 3 letters, up to three extended-language
/// subtags of 3 letters in either case, then an optional script, an
/// optional region, variants, extensions and a private-use tail.
///
/// The reference's pattern also takes a language of 4 to 8 letters, or of
/// upper case, and `parseLanguageString` then refuses it
/// (`hasStrictPrimarySubtag`); both are refused here in one step.
///
/// No subtag fits two of those places, so reading each one into the first
/// place it fits finds the reading if there is one.
fn is_language_tag(parts: &[&str]) -> bool {
    let primary = parts[0];
    if !matches!(primary.len(), 2 | 3) || !all(primary, u8::is_ascii_lowercase) {
        return false;
    }
    let mut at = 1;
    let mut extended = 0;
    while extended < 3 && parts.get(at).is_some_and(|part| is_extended(part)) {
        at += 1;
        extended += 1;
    }
    if parts.get(at).is_some_and(|part| is_script(part)) {
        at += 1;
    }
    if parts.get(at).is_some_and(|part| is_region(part)) {
        at += 1;
    }
    while parts.get(at).is_some_and(|part| is_variant(part)) {
        at += 1;
    }
    while parts.get(at).is_some_and(|part| is_singleton(part)) {
        at += 1;
        let start = at;
        while parts.get(at).is_some_and(|part| is_extension_part(part)) {
            at += 1;
        }
        if at == start {
            return false;
        }
    }
    match parts.get(at) {
        None => true,
        Some(part) if is_private(part) => is_private_tail(&parts[at + 1..]),
        Some(_) => false,
    }
}

/// Whether a variant or an extension's opening character comes twice,
/// whatever its case.
fn repeats_a_variant_or_singleton(parts: &[&str]) -> bool {
    // the language is 2 or 3 letters by now, so extended subtags may follow
    let mut at = 1;
    let mut extended = 0;
    while extended < 3 && parts.get(at).is_some_and(|part| is_extended(part)) {
        at += 1;
        extended += 1;
    }
    if parts.get(at).is_some_and(|part| is_script(part)) {
        at += 1;
    }
    if parts.get(at).is_some_and(|part| is_region(part)) {
        at += 1;
    }
    // a tag has no length limit, so the variants are looked up, not scanned
    let mut variants: BTreeSet<String> = BTreeSet::new();
    while let Some(part) = parts.get(at).filter(|part| is_variant(part)) {
        if !variants.insert(part.to_ascii_lowercase()) {
            return true;
        }
        at += 1;
    }
    // at most 35 of these: one per letter or digit but `x`
    let mut singletons: Vec<String> = Vec::new();
    while let Some(part) = parts.get(at).filter(|part| is_singleton(part)) {
        let singleton = part.to_ascii_lowercase();
        if singletons.contains(&singleton) {
            return true;
        }
        singletons.push(singleton);
        at += 1;
        while parts.get(at).is_some_and(|part| is_extension_part(part)) {
            at += 1;
        }
    }
    false
}

/// A BCP 47 language tag, as the reference's strict `parseLanguageString`
/// reads one (`packages/syntax/src/language.ts` in `bluesky-social/atproto`).
///
/// The reference has two readings. `parseLanguageString` is the one its
/// current lexicon validator uses for the `language` format
/// (`isLanguageString` in `packages/lex/lex-schema/src/core/string-format.ts`)
/// and the one the interop vectors hold a validator to: it refuses a repeated
/// variant, and a language that is not 2 or 3 lower-case letters. The lenient
/// `isValidLanguage`, which the older `packages/lexicon` validator calls,
/// takes both, and so fails `language_parse_invalid.txt` and two lines of
/// `language_syntax_invalid.txt`. This is the strict one.
pub fn language(v: &str) -> Check {
    if GRANDFATHERED.contains(&v) {
        return Ok(());
    }
    let parts: Vec<&str> = v.split('-').collect();
    if is_private(parts[0]) {
        // private use from the start: nothing else to read
        return if is_private_tail(&parts[1..]) {
            Ok(())
        } else {
            fail("language tag syntax not valid (BCP 47)")
        };
    }
    if !is_language_tag(&parts) {
        return fail("language tag syntax not valid (BCP 47)");
    }
    if repeats_a_variant_or_singleton(&parts) {
        return fail("language tag has duplicate variant or singleton subtags");
    }
    Ok(())
}

// --- at-uri -------------------------------------------------------------------

fn at_uri_char(b: u8) -> bool {
    alnum(b) || b"._~:@!$&'()*+,;=%/\\[]#?-".contains(&b)
}

/// `%XX` must be two hex digits, and the string with them decoded must be
/// UTF-8: what `decodeURIComponent` asks.
fn percent_encoding_is_sound(v: &str) -> bool {
    let bytes = v.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'%' {
            out.push(bytes[at]);
            at += 1;
            continue;
        }
        let hex = |index: usize| {
            bytes
                .get(index)
                .and_then(|&b| (b as char).to_digit(16))
                .map(|digit| digit as u8)
        };
        let (Some(high), Some(low)) = (hex(at + 1), hex(at + 2)) else {
            return false;
        };
        out.push(high * 16 + low);
        at += 3;
    }
    std::str::from_utf8(&out).is_ok()
}

/// The parts after an AT URI's prefix: its path, its fragment, whether it
/// has a query, and whether it ends in a slash.
struct UriTail<'a> {
    path: &'a str,
    hash: Option<&'a str>,
    query: bool,
    trailing_slash: bool,
}

fn uri_tail(rest: &str) -> UriTail<'_> {
    let (rest, hash) = match rest.split_once('#') {
        Some((rest, hash)) => (rest, Some(hash)),
        None => (rest, None),
    };
    let (path, query) = match rest.split_once('?') {
        Some((path, _)) => (path, true),
        None => (rest, false),
    };
    let (path, trailing_slash) = match path.strip_suffix('/') {
        Some(path) => (path, true),
        None => (path, false),
    };
    UriTail {
        path,
        hash,
        query,
        trailing_slash,
    }
}

/// A fragment is a JSON pointer: a slash, then the characters an AT URI
/// allows, soundly percent-encoded.
fn at_uri_fragment(hash: &str) -> Check {
    let pointer = hash.starts_with('/')
        && hash
            .bytes()
            .all(|b| at_uri_char(b) && !matches!(b, b'\\' | b'#' | b'?'));
    if !pointer {
        return fail("AT-URI has invalid fragment");
    }
    if !percent_encoding_is_sound(hash) {
        return fail("invalid percent-encoding");
    }
    Ok(())
}

/// What `strict` refuses in either form of AT URI.
fn at_uri_strict(tail: &UriTail<'_>) -> Check {
    if tail.trailing_slash {
        return fail("AT-URI can not have a trailing slash");
    }
    if tail.query {
        return fail("AT-URI query part is not allowed");
    }
    Ok(())
}

/// An AT URI in either of its forms, with a fragment allowed:
///
/// - `at://<authority>[/<collection>[/<record key>]]`, a public repo's;
/// - `at:space/<space DID>/<space type>/<space key>`, a space, and the same
///   followed by `/<author DID>/<collection>/<record key>`, a record in
///   one (atproto's spaces, atproto #6031).
///
/// `strict` is the form a record reference takes: no trailing slash, no
/// query, and a record key (and space key) that is one. Reading the space
/// form is syntax only: FastATP does not join spaces.
pub fn at_uri(v: &str, strict: bool) -> Check {
    if longer_than(v, 8192) {
        return fail("AT-URI exceeds maximum length");
    }
    if !v.bytes().all(at_uri_char) {
        return fail("disallowed characters in AT-URI");
    }
    if let Some(rest) = v.strip_prefix("at:space/") {
        return space_at_uri(rest, strict);
    }
    let shape = "AT-URI does not match expected format";
    let Some(rest) = v.strip_prefix("at://") else {
        return fail(shape);
    };
    let tail = uri_tail(rest);
    let mut segments = tail.path.split('/');
    let authority = segments.next().unwrap_or_default();
    let collection = segments.next();
    let rkey = segments.next();
    if authority.is_empty()
        || collection == Some("")
        || rkey == Some("")
        || segments.next().is_some()
    {
        return fail(shape);
    }
    at_identifier(authority)?;
    if let Some(collection) = collection {
        nsid(collection)?;
    }
    if let Some(hash) = tail.hash {
        at_uri_fragment(hash)?;
    }
    if strict {
        at_uri_strict(&tail)?;
        if let Some(rkey) = rkey {
            record_key(rkey)?;
        }
    }
    Ok(())
}

/// The space form, after `at:space/`. Its authority and author are DIDs,
/// never handles: a space's membership is keyed on DIDs.
// FASTATP-CONFLICT: the Go reference also takes a space URI that stops
// after the author DID, or after the collection; the TypeScript reference
// and the spaces spec name only the space and a whole record in it, and
// that is what is taken here.
fn space_at_uri(rest: &str, strict: bool) -> Check {
    let shape = "space AT-URI does not match expected format";
    let tail = uri_tail(rest);
    let segments: Vec<&str> = tail.path.split('/').collect();
    if !(segments.len() == 3 || segments.len() == 6) || segments.iter().any(|s| s.is_empty()) {
        return fail(shape);
    }
    if did(segments[0]).is_err() {
        return fail("space AT-URI authority must be a DID");
    }
    if nsid(segments[1]).is_err() {
        return fail("space AT-URI has invalid space type");
    }
    if segments.len() == 6 {
        if did(segments[3]).is_err() {
            return fail("space AT-URI author must be a DID");
        }
        if nsid(segments[4]).is_err() {
            return fail("space AT-URI has invalid collection");
        }
    }
    if let Some(hash) = tail.hash {
        at_uri_fragment(hash)?;
    }
    if strict {
        at_uri_strict(&tail)?;
        if record_key(segments[2]).is_err() {
            return fail("space AT-URI has invalid space key");
        }
        if segments.len() == 6 && record_key(segments[5]).is_err() {
            return fail("space AT-URI has invalid record key");
        }
    }
    Ok(())
}

// --- graphemes ------------------------------------------------------------------

/// How many grapheme clusters a string holds: what `maxGraphemes` and
/// `minGraphemes` count (Unicode's extended grapheme clusters, UAX #29).
pub fn grapheme_len(v: &str) -> usize {
    v.graphemes(true).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datetime_names_a_moment_in_microseconds() {
        assert_eq!(datetime_micros("1970-01-01T00:00:00Z"), Ok(0));
        assert_eq!(datetime_micros("1970-01-01T00:00:00.5Z"), Ok(500_000));
        assert_eq!(
            datetime_micros("1970-01-01T00:00:01.1234567899Z"),
            Ok(1_123_456)
        );
        assert_eq!(datetime_micros("1970-01-01T01:00:00+01:00"), Ok(0));
        assert_eq!(datetime_micros("1969-12-31T23:59:59.25Z"), Ok(-750_000));
        assert_eq!(
            datetime_micros("2026-12-05T12:00:00-08:00"),
            Ok(1_796_500_800_000_000)
        );
        assert!(datetime_micros("2026-12-05").is_err());
    }

    #[test]
    fn a_whole_string_must_match() {
        // Python's `$` let a trailing newline through
        assert!(did("did:web:example.com").is_ok());
        assert!(did("did:web:example.com\n").is_err());
        assert!(nsid("com.example.thing\n").is_err());
        assert!(record_key("self\n").is_err());
        assert!(uri("https://example.com\n").is_err());
        assert!(cid("bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a\n").is_err());
        assert!(datetime("2024-01-01T00:00:00Z\n").is_err());
        assert!(language("en\n").is_err());
    }

    #[test]
    fn a_digit_is_an_ascii_digit() {
        assert!(datetime("2024-01-01T00:00:00Z").is_ok());
        assert_eq!(
            datetime("２０２４-01-01T00:00:00Z"),
            fail("datetime syntax not valid")
        );
    }

    #[test]
    fn datetimes_are_bounded_once_the_zone_is_applied() {
        assert!(datetime("0000-01-01T00:00:00Z").is_ok());
        assert_eq!(
            datetime("0000-01-01T00:00:00+01:00"),
            fail("datetime normalized to a negative time")
        );
        assert!(datetime("9999-12-31T23:59:59Z").is_ok());
        assert_eq!(
            datetime("9999-12-31T23:59:59-01:00"),
            fail("datetime year is too far in the future")
        );
        assert_eq!(
            datetime("2023-02-29T00:00:00Z"),
            fail("datetime day out of range for month")
        );
        assert_eq!(
            datetime("2024-01-00T00:00:00Z"),
            fail("datetime day out of range for month")
        );
        assert_eq!(
            datetime("2016-12-31T23:59:60Z"),
            fail("datetime leap second not allowed")
        );
    }

    #[test]
    fn at_uris_split_where_the_pattern_did() {
        for good in [
            "at://did:plc:asdf123",
            "at://user.bsky.social/com.example.thing/self",
            "at://did:plc:asdf123#/frag",
        ] {
            assert!(at_uri(good, true).is_ok(), "{good}");
        }
        assert_eq!(
            at_uri("at://did:plc:asdf123/", true),
            fail("AT-URI can not have a trailing slash")
        );
        assert!(at_uri("at://did:plc:asdf123/", false).is_ok());
        assert_eq!(
            at_uri("at://did:plc:asdf123?x=1", true),
            fail("AT-URI query part is not allowed")
        );
        for shapeless in [
            "at://",
            "at:///com.example.thing",
            "at://did:plc:asdf123//",
            "at://did:plc:asdf123/com.example.thing/a/b",
            "at://did:plc:asdf123//self",
        ] {
            assert_eq!(
                at_uri(shapeless, false),
                fail("AT-URI does not match expected format"),
                "{shapeless}"
            );
        }
    }

    #[test]
    fn a_space_at_uri_names_a_space_or_a_whole_record_in_one() {
        // the TypeScript reference's cases (`@atproto/syntax`, `lex-schema`)
        let space = "at:space/did:plc:abc123/com.example.group/default";
        let record = "at:space/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.group/default/\
                      did:plc:44ybard66vv44zksje25o7dz/app.bsky.feed.post/3jui7kd54zh2y";
        for good in [space, record, &format!("{space}#/frag")] {
            assert!(at_uri(good, true).is_ok(), "{good}");
        }
        assert_eq!(
            at_uri(&format!("{space}/"), true),
            fail("AT-URI can not have a trailing slash")
        );
        assert!(at_uri(&format!("{space}/"), false).is_ok());
        assert_eq!(
            at_uri(&format!("{space}?x=1"), true),
            fail("AT-URI query part is not allowed")
        );
        assert_eq!(
            at_uri("at:space/alice.example/com.example.group/default", true),
            fail("space AT-URI authority must be a DID")
        );
        assert_eq!(
            at_uri(
                &format!("{space}/alice.example/com.example.thing/self"),
                true
            ),
            fail("space AT-URI author must be a DID")
        );
        // the space key and record key are checked as record keys when strict
        assert_eq!(
            at_uri("at:space/did:plc:abc123/com.example.group/..", true),
            fail("space AT-URI has invalid space key")
        );
        // a space alone, or a whole record: nothing in between
        for partial in [
            "at:space/did:plc:abc123/com.example.group",
            &format!("{space}/did:plc:xyz"),
            &format!("{space}/did:plc:xyz/com.example.thing"),
            &format!("{record}/more"),
        ] {
            assert_eq!(
                at_uri(partial, true),
                fail("space AT-URI does not match expected format"),
                "{partial}"
            );
        }
    }

    #[test]
    fn graphemes_are_counted_as_clusters() {
        assert_eq!(grapheme_len(""), 0);
        assert_eq!(grapheme_len("abc"), 3);
        assert_eq!(grapheme_len("e\u{301}"), 1);
        assert_eq!(grapheme_len("👨‍👩‍👧‍👦"), 1);
        assert_eq!(grapheme_len("🇳🇱🇧🇪"), 2);
        assert_eq!(grapheme_len("\r\n"), 1);
    }
}
