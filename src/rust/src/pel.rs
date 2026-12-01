//! PEL strict parsing, canonicalization, hashing and key identifiers
//! (PEL sections 2 to 4.2).
//!
//! - [`parse_strict`] implements the reject rules of PEL 2.2 with the rank
//!   order of PEL 2.5 (`invalid_json`, `limit_exceeded`, `duplicate_key`,
//!   `number_not_finite`, `integer_out_of_range`, `lone_surrogate`). The
//!   parser is iterative, so no input depth can overflow the stack.
//! - [`canonicalize`] serializes a [`Value`] per RFC 8785 (JCS): members
//!   sorted by UTF-16 code units, ECMAScript string escaping and the
//!   ECMAScript Number-to-String algorithm ([`number_to_string`]).
//! - [`hash_bytes`], [`content_hash`], [`parameters_hash`], [`record_hash`]
//!   and [`prompt_hash`] implement PEL section 3; [`key_id`] is PEL 4.2.

use std::collections::HashSet;
use std::fmt::Write as _;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::error::{ErrorCode, PelError};
use crate::value::{Map, Value};

/// The largest `max_nesting_depth` (CPL 4.4, PEL 2.2).
pub const MAX_NESTING_DEPTH: usize = 256;

/// H(empty byte string), PEL 3.1.
pub const EMPTY_HASH: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// 2^53 - 1, the largest integer literal accepted (PEL 2.2 rule 4).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Whether the finite double `value` canonicalizes to an out-of-range
/// integer: JCS writes every double of magnitude above 2^53-1 and below 1e21
/// as an integer literal, which PEL 2.2 rule 4 rejects
/// (`integer_out_of_range`), whatever token it was parsed from (`1e16`,
/// `9007199254740992.0`).
pub fn is_unsafe_integral_float(value: f64) -> bool {
    let magnitude = value.abs();
    magnitude > MAX_SAFE_INTEGER as f64 && magnitude < 1e21
}

/// Minimum HMAC key length of the keyed prompt-hash mode (PEL 3.6).
pub const MIN_HMAC_KEY_BYTES: usize = 32;

/// A validated nesting-depth limit: 1 to [`MAX_NESTING_DEPTH`] (CPL 4.4 lets
/// a verifier lower the limit, never raise it). A value outside that range
/// is a configuration error, reported by [`MaxDepth::new`] returning `None`
/// before any document is examined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaxDepth(usize);

impl MaxDepth {
    /// The default and largest limit, 256.
    pub const DEFAULT: MaxDepth = MaxDepth(MAX_NESTING_DEPTH);

    /// `Some` for 1 to 256, `None` otherwise.
    pub fn new(depth: usize) -> Option<MaxDepth> {
        if (1..=MAX_NESTING_DEPTH).contains(&depth) {
            Some(MaxDepth(depth))
        } else {
            None
        }
    }

    /// The limit.
    pub fn get(self) -> usize {
        self.0
    }
}

impl Default for MaxDepth {
    fn default() -> Self {
        MaxDepth::DEFAULT
    }
}

// ---------------------------------------------------------------------------
// Strict parsing (PEL 2.2)
// ---------------------------------------------------------------------------

/// Parse one JSON document per PEL 2.2 with the default depth limit (256).
///
/// Returns the first applicable code in PEL 2.5 rank order as
/// `PelError { code, path: Some("") }`:
///
/// - `invalid_json`: bytes that are not valid UTF-8, a leading byte order
///   mark, or a text that is not exactly one JSON text per RFC 8259
///   (whitespace is only space, tab, line feed and carriage return; the
///   tokens `NaN`, `Infinity` and `-Infinity` are accepted in value position
///   here and reported as `number_not_finite`);
/// - `limit_exceeded`: nesting depth (CPL 4.4) above the limit;
/// - `duplicate_key`: two member names equal after unescaping;
/// - `number_not_finite`: `NaN`, `Infinity`, `-Infinity`, or a number that
///   overflows a double;
/// - `integer_out_of_range`: an integer literal outside +/-(2^53-1), or a
///   number with a fraction or exponent whose value canonicalizes to one;
/// - `lone_surrogate`: an unpaired `\uD800`-`\uDFFF` escape.
///
/// Never panics, for any input.
pub fn parse_strict(data: impl AsRef<[u8]>) -> Result<Value, PelError> {
    parse_strict_with_depth(data, MaxDepth::DEFAULT)
}

/// [`parse_strict`] with a lowered nesting-depth limit.
pub fn parse_strict_with_depth(
    data: impl AsRef<[u8]>,
    max_depth: MaxDepth,
) -> Result<Value, PelError> {
    let bytes = data.as_ref();
    if std::str::from_utf8(bytes).is_err() {
        return Err(parse_error(ErrorCode::InvalidJson, "not valid UTF-8"));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(parse_error(
            ErrorCode::InvalidJson,
            "document begins with a byte order mark",
        ));
    }
    let mut parser = Parser {
        bytes,
        pos: 0,
        max_depth: max_depth.get(),
        stack: Vec::new(),
        flags: Flags::default(),
    };
    let value = match parser.parse_document() {
        Ok(value) => value,
        Err(Syntax(message)) => return Err(parse_error(ErrorCode::InvalidJson, message)),
    };
    let flags = parser.flags;
    let failing = [
        (flags.limit_exceeded, ErrorCode::LimitExceeded),
        (flags.duplicate_key, ErrorCode::DuplicateKey),
        (flags.number_not_finite, ErrorCode::NumberNotFinite),
        (flags.integer_out_of_range, ErrorCode::IntegerOutOfRange),
        (flags.lone_surrogate, ErrorCode::LoneSurrogate),
    ];
    for (set, code) in failing {
        if set {
            return Err(parse_error(code, code.as_str()));
        }
    }
    Ok(value)
}

fn parse_error(code: ErrorCode, message: &str) -> PelError {
    PelError::at(code, "", message)
}

/// A rule-1 failure (the text is not exactly one JSON text).
struct Syntax(&'static str);

/// The rules 2 to 5 and the depth rule, recorded instead of failing so the
/// highest-ranked code is reported whatever its position in the text.
#[derive(Default, Clone, Copy)]
struct Flags {
    limit_exceeded: bool,
    duplicate_key: bool,
    number_not_finite: bool,
    integer_out_of_range: bool,
    lone_surrogate: bool,
}

enum Frame {
    Array {
        items: Vec<Value>,
        keep: bool,
    },
    Object {
        map: Map,
        names: HashSet<Vec<u8>>,
        key: String,
        keep: bool,
    },
}

impl Frame {
    fn is_array(&self) -> bool {
        matches!(self, Frame::Array { .. })
    }

    fn into_value(self) -> Value {
        match self {
            Frame::Array { items, .. } => Value::Array(items),
            Frame::Object { map, .. } => Value::Object(map),
        }
    }

    fn push(&mut self, value: Value) {
        match self {
            Frame::Array { items, keep } => {
                if *keep {
                    items.push(value);
                }
            }
            Frame::Object { map, key, keep, .. } => {
                if *keep {
                    map.push_unchecked(std::mem::take(key), value);
                }
            }
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
    stack: Vec<Frame>,
    flags: Flags,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    fn starts_with(&self, word: &[u8]) -> bool {
        self.bytes[self.pos..].starts_with(word)
    }

    /// Parse the whole text: one value surrounded by optional whitespace.
    fn parse_document(&mut self) -> Result<Value, Syntax> {
        self.skip_ws();
        let mut result = self.parse_value()?;
        loop {
            let value = match result.take() {
                Some(value) => value,
                None => {
                    // A container was just opened.
                    self.skip_ws();
                    let is_array = self.stack.last().map_or(true, Frame::is_array);
                    let close = if is_array { b']' } else { b'}' };
                    if self.peek() == Some(close) {
                        self.pos += 1;
                        result = Some(self.pop());
                    } else {
                        if !is_array {
                            self.read_name()?;
                        }
                        result = self.parse_value()?;
                    }
                    continue;
                }
            };
            let Some(frame) = self.stack.last_mut() else {
                result = Some(value);
                break;
            };
            frame.push(value);
            let is_array = frame.is_array();
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if !is_array {
                        self.read_name()?;
                    }
                    result = self.parse_value()?;
                }
                Some(b']') if is_array => {
                    self.pos += 1;
                    result = Some(self.pop());
                }
                Some(b'}') if !is_array => {
                    self.pos += 1;
                    result = Some(self.pop());
                }
                _ => return Err(Syntax("expected a comma or a closing bracket")),
            }
        }
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(Syntax("extra data after the JSON text"));
        }
        Ok(result.unwrap_or(Value::Null))
    }

    fn pop(&mut self) -> Value {
        self.stack.pop().map_or(Value::Null, Frame::into_value)
    }

    fn open(&mut self, array: bool) {
        self.pos += 1;
        let parent_keeps = match self.stack.last() {
            None => true,
            Some(Frame::Array { keep, .. }) | Some(Frame::Object { keep, .. }) => *keep,
        };
        let depth = self.stack.len() + 1;
        if depth > self.max_depth {
            self.flags.limit_exceeded = true;
        }
        // Values below the limit are not built: the document fails anyway,
        // and a deep value would make dropping it recursive.
        let keep = parent_keeps && depth <= self.max_depth;
        self.stack.push(if array {
            Frame::Array {
                items: Vec::new(),
                keep,
            }
        } else {
            Frame::Object {
                map: Map::new(),
                names: HashSet::new(),
                key: String::new(),
                keep,
            }
        });
    }

    /// Parse a scalar, or open a container (then `None`).
    fn parse_value(&mut self) -> Result<Option<Value>, Syntax> {
        let Some(c) = self.peek() else {
            return Err(Syntax("unexpected end of input"));
        };
        match c {
            b'[' => {
                self.open(true);
                return Ok(None);
            }
            b'{' => {
                self.open(false);
                return Ok(None);
            }
            b'"' => {
                let (raw, lone) = self.parse_string()?;
                if lone {
                    self.flags.lone_surrogate = true;
                }
                return Ok(Some(Value::String(into_string(raw, lone))));
            }
            _ => {}
        }
        for (word, value) in [
            (&b"true"[..], Value::Bool(true)),
            (&b"false"[..], Value::Bool(false)),
            (&b"null"[..], Value::Null),
        ] {
            if self.starts_with(word) {
                self.pos += word.len();
                return Ok(Some(value));
            }
        }
        for word in [&b"NaN"[..], &b"Infinity"[..], &b"-Infinity"[..]] {
            if self.starts_with(word) {
                self.pos += word.len();
                self.flags.number_not_finite = true;
                return Ok(Some(Value::Null));
            }
        }
        self.parse_number().map(Some)
    }

    /// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?` (RFC 8259).
    fn parse_number(&mut self) -> Result<Value, Syntax> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => self.skip_digits(),
            _ => return Err(Syntax("unexpected character")),
        }
        let int_end = self.pos;
        let mut is_integer = true;
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Syntax("a fraction needs a digit"));
            }
            self.skip_digits();
            is_integer = false;
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.pos += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Syntax("an exponent needs a digit"));
            }
            self.skip_digits();
            is_integer = false;
        }
        // The token is ASCII, so this cannot fail.
        let token = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("0");
        if is_integer {
            let digits = int_end - start - usize::from(token.starts_with('-'));
            let value = if digits > 16 {
                None
            } else {
                token
                    .parse::<i64>()
                    .ok()
                    .filter(|v| v.unsigned_abs() <= MAX_SAFE_INTEGER as u64)
            };
            match value {
                Some(v) => Ok(Value::Int(v)),
                None => {
                    self.flags.integer_out_of_range = true;
                    Ok(Value::Int(0))
                }
            }
        } else {
            match token.parse::<f64>() {
                Ok(v) if is_unsafe_integral_float(v) => {
                    self.flags.integer_out_of_range = true;
                    Ok(Value::Float(0.0))
                }
                Ok(v) if v.is_finite() => Ok(Value::Float(v)),
                _ => {
                    self.flags.number_not_finite = true;
                    Ok(Value::Float(0.0))
                }
            }
        }
    }

    fn skip_digits(&mut self) {
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
    }

    fn hex4(&self, at: usize) -> Option<u16> {
        let digits = self.bytes.get(at..at + 4)?;
        let mut value: u16 = 0;
        for &d in digits {
            let nibble = match d {
                b'0'..=b'9' => d - b'0',
                b'a'..=b'f' => d - b'a' + 10,
                b'A'..=b'F' => d - b'A' + 10,
                _ => return None,
            };
            value = (value << 4) | u16::from(nibble);
        }
        Some(value)
    }

    /// Parse the string at `pos` (a `"`). Returns its unescaped text as
    /// generalized UTF-8 (a lone surrogate is written as its 3-byte
    /// encoding, so two names compare equal exactly when their code point
    /// sequences are equal) and whether it holds a lone surrogate.
    fn parse_string(&mut self) -> Result<(Vec<u8>, bool), Syntax> {
        self.pos += 1;
        let mut out = Vec::new();
        let mut lone = false;
        loop {
            let Some(c) = self.peek() else {
                return Err(Syntax("unterminated string"));
            };
            match c {
                b'"' => {
                    self.pos += 1;
                    return Ok((out, lone));
                }
                0x00..=0x1F => return Err(Syntax("control character in string")),
                b'\\' => {
                    let escape = self.bytes.get(self.pos + 1).copied();
                    let simple = match escape {
                        Some(b'"') => Some(b'"'),
                        Some(b'\\') => Some(b'\\'),
                        Some(b'/') => Some(b'/'),
                        Some(b'b') => Some(0x08),
                        Some(b'f') => Some(0x0C),
                        Some(b'n') => Some(b'\n'),
                        Some(b'r') => Some(b'\r'),
                        Some(b't') => Some(b'\t'),
                        Some(b'u') => None,
                        _ => return Err(Syntax("invalid escape")),
                    };
                    if let Some(byte) = simple {
                        out.push(byte);
                        self.pos += 2;
                        continue;
                    }
                    let unit = self
                        .hex4(self.pos + 2)
                        .ok_or(Syntax("invalid unicode escape"))?;
                    self.pos += 6;
                    let code_point = if (0xD800..=0xDBFF).contains(&unit) {
                        let low = if self.starts_with(b"\\u") {
                            self.hex4(self.pos + 2)
                                .filter(|u| (0xDC00..=0xDFFF).contains(u))
                        } else {
                            None
                        };
                        match low {
                            Some(low) => {
                                self.pos += 6;
                                0x10000
                                    + ((u32::from(unit) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00)
                            }
                            None => {
                                lone = true;
                                u32::from(unit)
                            }
                        }
                    } else {
                        if (0xDC00..=0xDFFF).contains(&unit) {
                            lone = true;
                        }
                        u32::from(unit)
                    };
                    push_code_point(&mut out, code_point);
                }
                _ => {
                    // Copy a run of plain bytes (the input is valid UTF-8).
                    let start = self.pos;
                    while let Some(b) = self.peek() {
                        if b == b'"' || b == b'\\' || b < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    out.extend_from_slice(&self.bytes[start..self.pos]);
                }
            }
        }
    }

    /// Read `"name"`, whitespace, `:`, whitespace in the innermost object.
    fn read_name(&mut self) -> Result<(), Syntax> {
        if self.peek() != Some(b'"') {
            return Err(Syntax("expected a member name"));
        }
        let (raw, lone) = self.parse_string()?;
        if lone {
            self.flags.lone_surrogate = true;
        }
        if let Some(Frame::Object {
            names, key, keep, ..
        }) = self.stack.last_mut()
        {
            if *keep && !names.insert(raw.clone()) {
                self.flags.duplicate_key = true;
            }
            *key = into_string(raw, lone);
        }
        self.skip_ws();
        if self.peek() != Some(b':') {
            return Err(Syntax("expected a colon"));
        }
        self.pos += 1;
        self.skip_ws();
        Ok(())
    }
}

/// Encode `cp` as (generalized) UTF-8; surrogates get their 3-byte form.
fn push_code_point(out: &mut Vec<u8>, cp: u32) {
    // The casts below keep the low bits on purpose.
    if cp < 0x80 {
        out.push(cp as u8);
    } else if cp < 0x800 {
        out.push(0xC0 | (cp >> 6) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    } else if cp < 0x10000 {
        out.push(0xE0 | (cp >> 12) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    } else {
        out.push(0xF0 | (cp >> 18) as u8);
        out.push(0x80 | ((cp >> 12) & 0x3F) as u8);
        out.push(0x80 | ((cp >> 6) & 0x3F) as u8);
        out.push(0x80 | (cp & 0x3F) as u8);
    }
}

/// The `String` of a parsed string. With a lone surrogate the parse fails
/// anyway (`lone_surrogate`), so a lossy conversion is enough there.
fn into_string(raw: Vec<u8>, lone: bool) -> String {
    if lone {
        return String::from_utf8_lossy(&raw).into_owned();
    }
    match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

// ---------------------------------------------------------------------------
// Value checks and canonicalization (PEL 2.1, 2.2)
// ---------------------------------------------------------------------------

/// Apply the value-level PEL 2.2 rules to `value` and return the first
/// failing code in rank order, or `None`: nesting depth above `max_depth`
/// (`limit_exceeded`), a NaN or infinite float (`number_not_finite`), an
/// integer outside +/-(2^53-1), or a float that canonicalizes to one
/// (`integer_out_of_range`). (A Rust `String`
/// cannot hold a lone surrogate, and a [`Value`] holds only JSON types, so
/// `invalid_json` and `lone_surrogate` cannot occur.) Iterative.
pub fn check_value(value: &Value, max_depth: MaxDepth) -> Option<ErrorCode> {
    let limit = max_depth.get();
    let mut flags = Flags::default();
    let mut stack: Vec<(&Value, usize)> = vec![(value, 1)];
    while let Some((item, depth)) = stack.pop() {
        match item {
            Value::Array(items) => {
                if depth > limit {
                    flags.limit_exceeded = true;
                    continue;
                }
                stack.extend(items.iter().map(|v| (v, depth + 1)));
            }
            Value::Object(map) => {
                if depth > limit {
                    flags.limit_exceeded = true;
                    continue;
                }
                stack.extend(map.iter().map(|(_, v)| (v, depth + 1)));
            }
            Value::Int(i) => {
                if i.unsigned_abs() > MAX_SAFE_INTEGER as u64 {
                    flags.integer_out_of_range = true;
                }
            }
            Value::Float(f) => {
                if !f.is_finite() {
                    flags.number_not_finite = true;
                } else if is_unsafe_integral_float(*f) {
                    flags.integer_out_of_range = true;
                }
            }
            Value::Null | Value::Bool(_) | Value::String(_) => {}
        }
    }
    if flags.limit_exceeded {
        Some(ErrorCode::LimitExceeded)
    } else if flags.number_not_finite {
        Some(ErrorCode::NumberNotFinite)
    } else if flags.integer_out_of_range {
        Some(ErrorCode::IntegerOutOfRange)
    } else {
        None
    }
}

/// Return the RFC 8785 canonical serialization of `value` as UTF-8 bytes
/// (PEL 2.1).
///
/// Fails, before writing anything, with the first code of [`check_value`]:
/// `limit_exceeded` for a value deeper than [`MAX_NESTING_DEPTH`] (PEL 2.2:
/// a canonicalizer accepts exactly what a conforming parser accepts),
/// `number_not_finite` or `integer_out_of_range`.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>, PelError> {
    if let Some(code) = check_value(value, MaxDepth::DEFAULT) {
        return Err(PelError::new(code, "value cannot be canonicalized"));
    }
    let mut out = Vec::new();
    write_value(value, &mut out);
    Ok(out)
}

/// Serialize a checked value (recursion is bounded by the depth check).
fn write_value(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Value::Float(f) => out.extend_from_slice(number_to_string(*f).as_bytes()),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (i, (key, item)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(key, out);
                out.push(b':');
                write_value(item, out);
            }
            out.push(b'}');
        }
    }
}

/// ECMAScript `JSON.stringify` string escaping (PEL 2.1).
fn write_string(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    let bytes = text.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let escape: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x0C => Some(b"\\f"),
            b'\n' => Some(b"\\n"),
            b'\r' => Some(b"\\r"),
            b'\t' => Some(b"\\t"),
            0x00..=0x1F => Some(b""),
            _ => None,
        };
        if let Some(escape) = escape {
            out.extend_from_slice(&bytes[start..i]);
            if escape.is_empty() {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(b >> 4)]);
                out.push(HEX[usize::from(b & 0x0F)]);
            } else {
                out.extend_from_slice(escape);
            }
            start = i + 1;
        }
    }
    out.extend_from_slice(&bytes[start..]);
    out.push(b'"');
}

/// The ECMAScript Number-to-String of a double (RFC 8785 section 3.2.2.3):
/// the shortest digits that round-trip (when two such digit strings are
/// equally close to the exact value, the even one, as ECMAScript requires),
/// plain notation when the decimal exponent is in -7 < e < 21, otherwise
/// `d[.ddd]e+N` / `d[.ddd]e-N`; both zeros are `"0"`. NaN and infinities
/// (which JCS never emits; [`canonicalize`] rejects them) give `"NaN"`,
/// `"Infinity"` and `"-Infinity"` as in ECMAScript.
///
/// The digits and layout come from `ryu-js`, a Ryu port that implements
/// ECMAScript Number-to-String. (Rust's own `{:e}` shortest formatting
/// breaks ties differently: it writes 1424953923781206.25, an RFC 8785
/// Appendix B case, as `...206.3` instead of `...206.2`.)
pub fn number_to_string(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.to_owned();
    }
    if value == 0.0 {
        return "0".to_owned();
    }
    ryu_js::Buffer::new().format_finite(value).to_owned()
}

// ---------------------------------------------------------------------------
// Hashing (PEL 3) and key identifiers (PEL 4.2)
// ---------------------------------------------------------------------------

/// Lowercase hexadecimal of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// H(b) (PEL 3.1): `"sha256:"` plus the lowercase hex SHA-256 of `data`.
pub fn hash_bytes(data: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(data)))
}

/// The content hash (PEL 3.2): H of the exact bytes (a `&str` is hashed as
/// its UTF-8 bytes, with no normalization of any kind). Empty content gives
/// [`EMPTY_HASH`].
pub fn content_hash(content: impl AsRef<[u8]>) -> String {
    hash_bytes(content.as_ref())
}

/// The parameters hash (PEL 3.3): [`EMPTY_HASH`] when `parameters` is
/// absent, otherwise H(JCS(parameters)) of the object exactly as given
/// (`{}` is not absence). Fails only when the object cannot be
/// canonicalized.
pub fn parameters_hash(parameters: Option<&Map>) -> Result<String, PelError> {
    match parameters {
        None => Ok(EMPTY_HASH.to_owned()),
        Some(map) => Ok(hash_bytes(&canonicalize_map(map)?)),
    }
}

fn canonicalize_map(map: &Map) -> Result<Vec<u8>, PelError> {
    // Wrapping in a Value needs a copy; records are small, and this keeps a
    // single canonicalization code path.
    canonicalize(&Value::Object(map.clone()))
}

/// R' of PEL 3.4: the record with exactly `integrity.record_hash` and
/// `integrity.signature` deleted (`integrity` itself stays, even if empty).
pub fn record_hash_input(record: &Map) -> Result<Map, PelError> {
    let mut stripped = record.clone();
    if let Some(integrity) = stripped.get_mut("integrity") {
        let Some(integrity) = integrity.as_object_mut() else {
            return Err(PelError::at(
                ErrorCode::InvalidField,
                "/integrity",
                "integrity must be an object",
            ));
        };
        integrity.remove("record_hash");
        integrity.remove("signature");
    }
    Ok(stripped)
}

/// The record hash (PEL 3.4): H(JCS(R')) with R' from
/// [`record_hash_input`]. Fails with `invalid_field` (path `/integrity`)
/// when `integrity` is present and not an object, or with the code of
/// [`canonicalize`].
pub fn record_hash(record: &Map) -> Result<String, PelError> {
    let stripped = record_hash_input(record)?;
    Ok(hash_bytes(&canonicalize(&Value::Object(stripped))?))
}

/// The prompt hash (PEL 3.6). Without a key (mode `sha256`): H of the
/// exact bytes. With a key (mode `hmac-sha256`): `"hmac-sha256:"` plus the
/// lowercase hex HMAC-SHA256 keyed with `key` over the same bytes; a key
/// shorter than 32 bytes fails with `invalid_argument`.
pub fn prompt_hash(prompt: impl AsRef<[u8]>, key: Option<&[u8]>) -> Result<String, PelError> {
    let data = prompt.as_ref();
    let Some(key) = key else {
        return Ok(hash_bytes(data));
    };
    if key.len() < MIN_HMAC_KEY_BYTES {
        return Err(PelError::new(
            ErrorCode::InvalidArgument,
            format!("HMAC key must be at least {MIN_HMAC_KEY_BYTES} bytes"),
        ));
    }
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|_| PelError::new(ErrorCode::InvalidArgument, "unusable HMAC key"))?;
    mac.update(data);
    Ok(format!("hmac-sha256:{}", hex(&mac.finalize().into_bytes())))
}

/// The key identifier (PEL 4.2): `"ed25519:"` plus the unpadded base64url
/// of SHA-256(`public_key`), all 43 characters (51 in total).
pub fn key_id(public_key: &[u8; 32]) -> String {
    format!(
        "ed25519:{}",
        crate::signing::b64url_encode(&Sha256::digest(public_key))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generalized_utf8_encoding() {
        for cp in [0x24u32, 0xA2, 0x20AC, 0x10348, 0xFFFF, 0x10FFFF] {
            let mut out = Vec::new();
            push_code_point(&mut out, cp);
            let expected = char::from_u32(cp).unwrap().to_string();
            assert_eq!(out, expected.as_bytes());
        }
        // A lone surrogate gets its 3-byte form (never valid UTF-8).
        let mut out = Vec::new();
        push_code_point(&mut out, 0xD800);
        assert_eq!(out, [0xED, 0xA0, 0x80]);
        assert_eq!(into_string(out, true), "\u{fffd}\u{fffd}\u{fffd}");
    }

    #[test]
    fn string_escaping() {
        let mut out = Vec::new();
        write_string("a\"b\\c\u{8}\u{c}\n\r\t\u{1f}\u{7f}é", &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u001f\u{7f}é\""
        );
    }

    #[test]
    fn hex_and_hashes() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(hash_bytes(b""), EMPTY_HASH);
        assert_eq!(
            hash_bytes(b"{}"),
            "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
    }

    #[test]
    fn max_depth_bounds() {
        assert_eq!(MaxDepth::new(1).map(MaxDepth::get), Some(1));
        assert_eq!(MaxDepth::default(), MaxDepth::DEFAULT);
        assert!(MaxDepth::new(MAX_NESTING_DEPTH + 1).is_none());
    }
}
