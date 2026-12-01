# PEL Specification (v0.2)

> **Status:** Draft (v0.2) — created 2026-09-22 per HCPL-10-1.
> This file is the normative home for *how a record is made exact and
> tamper-evident*: canonicalization, hashing, signing, registries and
> verification. What a record *says* (the record model, chaining, bundles,
> validation and privacy) is normative in [`CPL.md`](./CPL.md) so that each
> normative statement appears in exactly one file.
>
> Keywords **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT** and **MAY** are to be
> interpreted as described in RFC 2119.
>
> Operator decisions D1–D18 ([`DECISIONS.md`](./DECISIONS.md)) are applied throughout
> this document; no section still awaits a v0.2 rewrite.

## 1. Purpose

The Provenance Encoding Layer (PEL) makes CPL records exact and tamper-evident. It
defines the canonical bytes that hashing and signing operate on, the hashes a record
carries, the signing input and encodings, and the verification procedure.

## 2. Canonicalization

### 2.1 Canonical Form

The canonical form of a JSON value `v`, written `JCS(v)`, is the UTF-8 encoding of the
serialization of `v` defined by RFC 8785 (JSON Canonicalization Scheme). All hashing
(section 3) and signing (section 4) MUST operate on the JCS bytes, never on received,
raw or pretty-printed text.

The following summarizes the RFC 8785 rules as reminders; where this summary and the
RFC differ, RFC 8785 governs:

- No insignificant whitespace.
- Object members are sorted by member name, where names are compared as sequences of
  UTF-16 code units (not code points and not UTF-8 bytes), and sorting is applied
  recursively; the order of array elements is preserved.
- Strings are serialized as ECMAScript `JSON.stringify` does: only the quotation mark,
  the reverse solidus and U+0000 through U+001F are escaped, using the short forms
  `\b`, `\f`, `\n`, `\r` and `\t` where they exist and `\u00xx` with lowercase hex
  otherwise; every other character, including non-ASCII characters, U+2028, U+2029 and
  `/`, is emitted as raw UTF-8.
- Numbers are IEEE-754 double values serialized with the ECMAScript Number-to-String
  algorithm: the shortest digits that round-trip, no trailing `.0`, exponent notation
  exactly when the decimal exponent is >= 21 or <= -7, written with an explicit sign
  (as in `e+21` and `e-7`), and `-0` serialized as `0`.
- The literals `true`, `false` and `null` are serialized as themselves.

### 2.2 Parsing and Reject Rules

Every document that is hashed, signed or verified (a record, a bundle, or a key file)
MUST be parsed by a strict parser before canonicalization, and MUST be rejected with
the code shown when:

1. the bytes are not valid UTF-8, begin with a byte order mark (U+FEFF), or are not
   exactly one JSON text as defined by RFC 8259: `invalid_json`;
2. an object has two members whose names are equal after unescaping: `duplicate_key`.
   Parsers that silently keep the first or the last duplicate MUST NOT be used;
3. a number is one of the non-JSON tokens `NaN`, `Infinity` or `-Infinity`, or its
   magnitude overflows an IEEE-754 double to infinity (for example `1e400`):
   `number_not_finite`. Implementations whose parser accepts these tokens MUST report
   `number_not_finite`, not `invalid_json`;
4. a number written as an integer literal (an optional minus sign followed by digits,
   with no fraction part and no exponent part) has a value outside `-(2^53-1)` to
   `2^53-1`, that is outside -9007199254740991 to 9007199254740991:
   `integer_out_of_range`. Number tokens with a fraction or exponent part are parsed
   as IEEE-754 doubles, and the same code applies when the double's magnitude is
   greater than `2^53-1` and less than `10^21`: JCS (2.1) writes such a double as an
   integer literal outside that range, so accepting it would produce canonical bytes
   that this rule rejects. So `1e16` and `9007199254740992.0` are
   `integer_out_of_range`, `9007199254740991.0` is accepted and canonicalizes to
   `9007199254740991`, and `1e21` is accepted and canonicalizes to `1e+21`. The rule
   applies to the parsed value: a token that rounds into the range (for example
   `9007199254740991.5`, which rounds to `2^53`) is rejected;
5. a string or member name contains a `\uD800` to `\uDFFF` escape that is not part of
   a valid high-surrogate/low-surrogate pair: `lone_surrogate`.

When more than one applies, the code reported MUST be the first in the order listed.
Producers MUST NOT emit such values; a value that cannot round-trip through an
IEEE-754 double (for example a 64-bit identifier or seed) MUST be carried as a string.

A document whose nesting depth (CPL section 4.4) exceeds `max_nesting_depth` MUST be
rejected with `limit_exceeded` before it is canonicalized. This check ranks after rule 1
and before rules 2 to 5: a text that is not exactly one JSON text is `invalid_json`
whatever its depth (a text that fails rule 1 only because of the tokens of rule 3 counts
as passing rule 1 here), and a text that passes rule 1 and is too deep is
`limit_exceeded` whatever else it contains. A canonicalizer given a value directly MUST
reject a value deeper than `max_nesting_depth` in the same way, so that conforming
parsers and canonicalizers accept exactly the same documents.

### 2.3 Canonicalize What Was Received

- Verifiers MUST compute every hash input and signature input from the JSON value
  obtained by parsing the received document under 2.2, including every member it
  contains (unknown members and `extensions` members too).
- They MUST NOT first convert the value through a typed data model, add default values,
  drop, rename or reorder members, apply Unicode normalization, or re-format
  timestamps or numbers other than as JCS prescribes.
- The received text need not itself be canonical (whitespace and member order are
  free). Implementations MUST NOT hash or verify the received record text directly;
  they MUST hash the JCS bytes of its parsed value.
- Implementations that re-serialize records (SDKs) MUST preserve members they do not
  understand, so that a round-tripped record has identical JCS bytes and still
  verifies.
- The bytes of referenced content (output content, documents, tool results, artifacts)
  are the exception: section 3 hashes them exactly as received, with no parsing or
  canonicalization.

### 2.4 Worked Examples

Each example is given as input JSON text (written with JSON escape sequences so the
file contains no raw control characters), its canonical output, and the lowercase hex
of the canonical UTF-8 bytes where shown here. These MUST be exactly the following
(they are the cases of the reference canonicalizer tests):

- **E1 numbers:** the input `[1.0,1e21,1e15,1e-7,0.000001,-0.0,5e-324,0.30000000000000004,123.456,2e-3,4.5,-1.5e300]`
  has canonical output `[1,1e+21,1000000000000000,1e-7,0.000001,0,5e-324,0.30000000000000004,123.456,0.002,4.5,-1.5e+300]`.
- **E2 member order by UTF-16 code units:** the input
  `{"€":1,"\r":2,"ö":3,"😀":4,"\ufb33":5,"a":{"z":null,"b":[true,false]}}`
  has canonical output bytes (hex)
  `7b225c72223a322c2261223a7b2262223a5b747275652c66616c73655d2c227a223a6e756c6c7d2c22c3b6223a332c22e282ac223a312c22f09f9880223a342c22efacb3223a357d`,
  that is the members in the order `"\r"`, `"a"`, U+00F6, U+20AC, U+1F600, U+FB33.
  U+1F600 (the UTF-16 surrogates D83D DE00) sorts before U+FB33 although its code
  point is higher, because UTF-16 code units are compared first, unit by unit.

The input uses the escape \ufb33 because U+FB33 is excluded from Unicode composition: NFC
normalization would decompose a raw U+FB33 and change the canonical bytes. Canonicalization
never applies Unicode normalization.

- **E3 string escapes:** the input string `"\u000f\n\t\"\\\u2028/"` has canonical
  output bytes (hex) `225c75303030665c6e5c745c225c5ce280a82f22`: U+000F becomes
  `\u000f`, the newline becomes `\n`, the tab becomes `\t`, the quotation mark and the
  reverse solidus are escaped, U+2028 is emitted raw (the UTF-8 bytes `e2 80 a8`) and
  `/` is not escaped.
- **E4 booleans are not numbers:** `{"a":true,"b":1}` canonicalizes to `{"a":true,"b":1}`.
- **E5 UTF-8 output:** `{"k":"é"}` canonicalizes to bytes (hex) `7b226b223a22c3a9227d`.
- **E6 largest accepted integer:** `{"x":9007199254740991}` canonicalizes to
  `{"x":9007199254740991}`.

Rejections:

- `{"x":NaN}`, `{"x":Infinity}` and `{"x":-Infinity}`: `number_not_finite`
- `{"x":9007199254740992}` and `{"x":-9007199254740992}`: `integer_out_of_range`
- `{"x":1e16}` and `{"x":9007199254740992.0}`: `integer_out_of_range` (their canonical
  form is an integer literal outside the range)
- `{"x":"\ud800"}`: `lone_surrogate`
- `{"x":1,"x":2}`: `duplicate_key`

### 2.5 Error Codes

These are the parse-stage codes of the verification procedure (section 5). They apply
to records, bundles and key files, and their error path is the empty JSON Pointer `""`.

| Code | Condition |
|------|-----------|
| `invalid_json` | The bytes are not valid UTF-8, begin with a byte order mark (U+FEFF), or are not exactly one JSON text as defined by RFC 8259. |
| `limit_exceeded` | The nesting depth exceeds `max_nesting_depth` (CPL section 4.4); ranked after `invalid_json` and before `duplicate_key` (2.2). |
| `duplicate_key` | An object has two members whose names are equal after unescaping. |
| `number_not_finite` | A number is one of the non-JSON tokens `NaN`, `Infinity` or `-Infinity`, or its magnitude overflows an IEEE-754 double to infinity. |
| `integer_out_of_range` | An integer literal (no fraction part, no exponent part) has a value outside -9007199254740991 to 9007199254740991, or any other number has a magnitude greater than 9007199254740991 and less than 10^21 (JCS would write it as such an integer literal). |
| `lone_surrogate` | A string or member name contains a `\uD800` to `\uDFFF` escape that is not part of a valid high-surrogate/low-surrogate pair. |

## 3. Hashing

### 3.1 Hash Values

H(b) is `"sha256:"` followed by the 64 lowercase hexadecimal digits of the SHA-256
(FIPS 180-4) digest of the byte string b. Every hash value in a record MUST match
`^sha256:[0-9a-f]{64}$`; uppercase hex, other lengths or a missing prefix are
invalid, and record validation MUST report them (CPL section 6).

EMPTY_HASH = H(empty byte string) =
`sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

A producer that omits a hash field MUST NOT substitute a placeholder string; the field
is either present with a well-formed hash or absent per the field's own rules.

Other hash prefixes are governed by the registry in section 6; v0.2 implements only
sha256, plus the keyed hmac-sha256 prompt-hash form of 3.6.

### 3.2 Content Hash

integrity.content_hash = H(the exact bytes of the output content).

Text content is hashed as its UTF-8 bytes exactly as delivered: no Unicode
normalization, no line-ending translation, no byte order mark added or removed, no
trailing newline added or removed, no trimming. Binary content is hashed as its exact
bytes. Structured content (for example a JSON document) is hashed as the bytes
delivered, never re-serialized; producers that want structural stability MAY deliver
JCS bytes.

Empty content MUST hash to EMPTY_HASH.

A verifier given content bytes MUST hash them exactly as received and MUST NOT
normalize, translate line endings, or strip the byte order mark.

Worked example: the 38-byte text `"Release 0.2 binds every input by hash."` (no
trailing newline) hashes to
`sha256:81257cfded38b375d5ed057ff0aacf47b2ff991751eae65b128d62cc6e381d55`
(Example A).

### 3.3 Parameters Hash

When transformation.parameters is present,
parameters_hash = H(JCS(parameters)) of the object exactly as it appears in the record:
all members including provider_specific, no defaults added, nothing removed.

When parameters is absent, parameters_hash MUST equal EMPTY_HASH.

An empty object `{}` is not absence: it hashes to `H("{}")` =
`sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`.

Worked examples: `{"temperature":1.0,"max_tokens":256}` has JCS
`{"max_tokens":256,"temperature":1}` and parameters_hash
`sha256:296d422e1cf1acee027d1f0dc3c72e0eb85c822137673a6ef75e401653f7f814`
(1.0 and 1 are the same value); Example A's `{"temperature":0.7,"max_tokens":256}`
has JCS `{"max_tokens":256,"temperature":0.7}` and parameters_hash
`sha256:4efc543d232404524c3a985c097b25b4601811b0f824244122e678f12c34580f`.

> **Important**: LLM outputs are non-deterministic. The same parameters will not
> produce the same output. The parameters hash supports **audit evidence** (e.g.,
> "Was temperature=0 used as required?"), not reproduction.

### 3.4 Record Hash

integrity.record_hash = H(JCS(R')) where R' is the record (its parsed value as
received, section 2.3) with exactly two members removed: `integrity.record_hash` and
`integrity.signature`.

Members are deleted, not set to null; integrity itself remains, with content_hash.
Every other member, including extensions and unknown members, is covered.

So record_hash MUST cover the content hash, all input references, the transformation,
context and extensions, but MUST NOT cover the signature; the signature (section 4)
covers record_hash. A signer MUST compute record_hash over exactly R' and MUST NOT
omit or add any member.

Worked examples: Example A has record_hash
`sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b` and
Example B has record_hash
`sha256:2cc6fcffb3e210324ecd972e31fa416c8c2ae8b98549cd43aaec2fcb83289832`.

### 3.5 Input Reference Hash

For `input_refs[]` entries with `ref_type` `cpl_record`, hash MUST equal the
referenced record's integrity.record_hash (3.4).

For every other `ref_type` (`user_input`, `memory`, `document`, `tool_result`,
`artifact`, `attestation` and extension types), hash = H(exact bytes of the referenced
input), with the byte rules of 3.2.

For `ref_type` `cpl_record`, a producer MUST NOT fabricate the hash of the referenced
record; it MUST copy the referenced record's integrity.record_hash (3.4).

Worked examples: the user input text `"Summarize the release notes."` hashes to
`sha256:75f0c25f4b15c766fb42220b45d3208ee62b0a3938c86daa05bdb3ab890d961a`
(Example A); the tool-result bytes `{"results":[]}` hash to
`sha256:5021e624e752b001ce3e3846e8f158ed4aeb93a4c9a72fdb35a0c5b14a0eea84`
(Example B).

### 3.6 Prompt Hashes

system_prompt_hash and input_hash are computed in the mode selected by
transformation.hash_alg (CPL section 3.4).

Mode `sha256` (the default): H(the UTF-8 bytes of the prompt exactly, with the rules
of 3.2).

Mode `hmac-sha256` (D15): `"hmac-sha256:"` followed by the 64 lowercase hex digits of
HMAC-SHA256 (RFC 2104 with SHA-256) keyed with the producer's key K named by
transformation.hash_key_id, over the same bytes. K MUST be at least 32 bytes from a
cryptographically secure random source and MUST NOT appear in any record or bundle.

When a prompt does not exist the field is omitted; EMPTY_HASH means an empty prompt
existed.

Security (D5): an unkeyed hash of guessable text (short prompts, templates, personal
data) can be recovered by a dictionary attack, so producers SHOULD use `hmac-sha256`
whenever prompts may contain personal data or low-entropy text. Destroying K makes the
keyed hashes unlinkable (crypto-shredding) while the records stay immutable and
verifiable.

Verifiers do not recompute prompt hashes (prompts are never in a record); only their
format is checked (CPL section 6).

### 3.7 Hash Verification

The verification procedure (section 5) checks, in this order: parameters_hash
(`parameters_hash_mismatch`, path `/transformation/parameters_hash`), record_hash
(`record_hash_mismatch`, path `/integrity/record_hash`), and, only when the verifier
is given the content bytes, content_hash (`content_hash_mismatch`, path
`/integrity/content_hash`). Comparison is exact string equality.

| Code | Path |
|------|------|
| `parameters_hash_mismatch` | `/transformation/parameters_hash` |
| `record_hash_mismatch` | `/integrity/record_hash` |
| `content_hash_mismatch` | `/integrity/content_hash` |

## 4. Signing

### 4.1 Signature Object

The shape of the `signature` object is defined in [CPL.md](./CPL.md) section 3.6, which
this specification MUST NOT duplicate. The encoding rules are:

- `algorithm`: a v0.2 signer MUST use `"ed25519"`, the only algorithm implemented in
  v0.2; the reserved identifiers listed in section 6 MUST NOT be produced.
- `key_id`: the key identifier, per 4.2.
- `signer_id`: the signing party, which MAY differ from the producer (`origin.
  producer_id`); the signer attests that it observed `origin.producer_id` produce the
  record.
- `signed_at`: the signer's claimed signing time, which MUST be in the
  [CPL section 3.1](./CPL.md) timestamp format, and which is not a trusted time.
- `value`: the signature value, per 4.4.
- `timestamp_token` (optional): an RFC 3161 time-stamp token over the signature,
  defined in section 7.

A record carries at most one signature; a record MUST NOT carry a second signature.

### 4.2 Key Identifier

`key_id` MUST be computed as `"ed25519:"` followed by `base64url-without-padding(SHA-256(pk))`,
where `pk` is the 32-byte Ed25519 public key encoding of RFC 8032 section 5.1.5. The
full 43-character encoding of the digest MUST be used (no truncation), so a `key_id`
has 51 characters. A worked example: the RFC 8032 section 7.1 TEST 1 public key
`d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` encodes as
`11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo` in base64url and has `key_id`
`ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk`. A `key_id` is a lookup handle,
not a trust anchor: trust comes only from the verifier's pinned keys (5.1). A public key
that is not a canonical point encoding or that matches the small-order table of 4.6 is
rejected when the key file is loaded (5.1); the TEST 1 key above is neither.

Note (informative): v0.1 SDKs used a *legacy key identifier*: `"ed25519:"` followed by
only the first 16 characters of the same encoding, so the legacy identifier is the
first 24 characters of the `key_id` (`ed25519:If4x36FUomFia_hU` for the TEST 1 key). A
v0.2 verifier looks keys up by exact `key_id` (5.2, step 9) and never matches a legacy
identifier. A registry that still holds legacy identifiers derives each `key_id` from
the row's public key; a legacy identifier alone cannot be mapped forward. The SDKs
provide the legacy identifier of a public key and the lookup of a legacy identifier
among loaded keys for this migration (`hornet-cpl key-id --legacy-compat`).

### 4.3 Signing Input

The signing input `M` MUST be `JCS(R'')`, where `R''` is the complete record with exactly two members
removed: `integrity.signature.value` and, when present, `integrity.signature.timestamp_token`. So
`algorithm`, `key_id`, `signer_id`, `signed_at`, `integrity.record_hash`,
`integrity.content_hash`, `extensions` and every other member are signed. The signature is
pure Ed25519 (RFC 8032 section 5.1.6) over `M`: no pre-hashing (not Ed25519ph) and no
context (not Ed25519ctx). The signing procedure, in order: (1) fill every member except
`integrity.record_hash` and `integrity.signature`; (2) compute `content_hash`,
`parameters_hash` and the input hashes (section 3); (3) compute `record_hash` (3.4); (4)
add the signature object with `algorithm`, `key_id`, `signer_id` and `signed_at`; (5)
compute `M`; (6) sign `M`; (7) set `value`; (8) optionally obtain a time-stamp token
(section 7) and set `integrity.signature.timestamp_token`. Signers MUST NOT modify the
record after step 5, except to add `integrity.signature.timestamp_token` after step 7
(section 7); any other change to the record after step 5 MUST cause verification to fail.

### 4.4 Signature Encoding

`value` is the base64url encoding (RFC 4648 section 5) of the 64-byte signature without
padding: exactly 86 characters from `A-Z a-z 0-9 '-' '_'`. Decoding MUST be strict and
MUST fail (`malformed_signature`) when: any character is outside that alphabet
(including `=`, `+`, `/`, whitespace and line breaks); the length is not 86; or
re-encoding the decoded bytes does not reproduce the input exactly (non-zero trailing
bits). The same strict rules apply to the public keys in key files (32 bytes,
43 characters), where failures are `invalid_key_file`. Worked example: the RFC 8032
TEST 1 signature of the empty message (hex
`e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b`)
encodes as `5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc-bRr0lv18FlbviRlUUFDjnoQCw`.

### 4.5 Worked Example

Example A ([CPL.md](./CPL.md) section 3.8) signed with the RFC 8032 TEST 1 key (the
secret key is published in the RFC and is not reproduced here). The signing input `M`
MUST be exactly the following, shown on a single line:

```
{"context":{"models_used":["qwen3:30b@q4_k_m"]},"cpl_version":"0.2","input_refs":[{"hash":"sha256:75f0c25f4b15c766fb42220b45d3208ee62b0a3938c86daa05bdb3ab890d961a","ref_id":"request:abc123","ref_type":"user_input"}],"integrity":{"content_hash":"sha256:81257cfded38b375d5ed057ff0aacf47b2ff991751eae65b128d62cc6e381d55","record_hash":"sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b","signature":{"algorithm":"ed25519","key_id":"ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk","signed_at":"2026-01-19T10:30:00.250Z","signer_id":"example-signer"}},"origin":{"execution_environment":"local","producer_id":"ollama:qwen3:30b","producer_type":"local_llm","producer_version":"q4_k_m"},"record_id":"cpl:550e8400-e29b-41d4-a716-446655440000","timestamp_utc":"2026-01-19T10:30:00.000Z","transformation":{"operation":"generate","parameters":{"max_tokens":256,"temperature":0.7},"parameters_hash":"sha256:4efc543d232404524c3a985c097b25b4601811b0f824244122e678f12c34580f"}}
```

and its signature value is
`zN1N1TfqX3LWscSncfjteMYmGyMi27nC3H-9VvgsybTahy7CGJNveHSi2I3QmBD8xUjoyo9sUrrPhJcqL8AjDA`.

### 4.6 Ed25519 Verification Equation

The base point is the RFC 8032 base point, written `B`; the group order is
`L = 2^252 + 27742317777372353535851937790883648493`; and `p = 2^255 - 19`. A 64-byte
signature is `R`, its first 32 bytes, followed by `S`, its last 32 bytes read as a
little-endian integer; `A` is the public key. The scalar `k = SHA-512(R || A || M) mod L`
uses `R` and `A` as their 32-byte encodings, with `M` the signing input of 4.3; the
signature is pure Ed25519 as in 4.3.

A 32-byte string is a canonical point encoding when its y coordinate (the string with
the high bit of the last byte cleared, read as a little-endian integer) is less than
p = 2^255 - 19 and it decodes to a curve point per RFC 8032 section 5.1.3 (which also
fails when x is 0 and the high bit is set).

Verifiers MUST use the cofactorless equation [S]B = R + [k]A and MUST NOT use the
cofactored equation [8][S]B = [8]R + [8][k]A. The check is performed by computing the
point [S]B - [k]A, encoding it per RFC 8032 section 5.1.2 and comparing the 32 bytes
with the encoding of R; this is the cofactorless check that RFC 8032 section 5.1.7
permits. A verifier MUST reject a signature when S is not less than L, when the encoding
of R is not a canonical point encoding, or when the encoding of R matches the small-order
table below. One equation is pinned so that two conforming verifiers return the same
result for every signature: RFC 8032 section 5.1.7 permits either check, and the two
disagree on crafted signatures whose R or A has a small-order component.

The table lists the encodings of the points of small order (order 1, 2, 4 or 8):

| Encoding (hex, high bit of the last byte cleared) | Point order | Canonical |
|---|---|---|
| `0000000000000000000000000000000000000000000000000000000000000000` | 4 | yes |
| `0100000000000000000000000000000000000000000000000000000000000000` | 1 | yes |
| `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05` | 8 | yes |
| `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a` | 8 | yes |
| `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` | 2 | yes |
| `edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` | 4 | no (y = p) |
| `eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` | 1 | no (y = p + 1) |

A 32-byte encoding matches the table when its first 31 bytes equal those of an entry and
its last byte, with the high bit cleared, equals the last byte of that entry; each entry
therefore stands for two encodings, and the table covers every 32-byte string that
decodes, canonically or not, to a point whose order divides 8. This is the same list that
libsodium uses to reject small-order points, and the sign-bit-set forms of the `01...`
and `ec...` entries are also rejected by the RFC 8032 section 5.1.3 decoding because x is
0 there.

## 5. Verification

### 5.1 Trust Store (Pinned Keys)

Trust comes only from a key file supplied by the verifier; keys carried inside
records or bundles MUST NOT confer trust. The key file is a JSON array (parsed per 2.2)
of entries; each entry MUST be an object with exactly these members:

- `key_id` (required, string).
- `algorithm` (required, the string `"ed25519"`).
- `public_key` (required, base64url without padding of the 32-byte public key).
- `signer_id` (optional; when present, the only `signer_id` this key may sign as).
- `not_before` and `not_after` (optional, [CPL section 3.1](./CPL.md) timestamps,
  inclusive bounds).

Loading a key file MUST fail with `invalid_key_file` when: the file fails 2.2 or is
not an array; an entry is not an object, lacks a required member, has any other
member, or has a member of the wrong type or format; `algorithm` is not `"ed25519"`;
`public_key` fails strict decoding (4.4) or is not 32 bytes; `public_key` is not a
canonical point encoding or matches the small-order table (4.6); `key_id` differs from
the value derived from `public_key` (4.2); two entries have the same `key_id`; or
`not_before` is later than `not_after`. A present optional member with the wrong type,
including `null`, is a member of the wrong type; `null` never stands for an absent
member. An empty array is valid and trusts nothing.
Example key file (the RFC 8032 TEST 1 key):

```json
[
  {
    "key_id": "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk",
    "algorithm": "ed25519",
    "public_key": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    "signer_id": "example-signer"
  }
]
```

### 5.2 Verification Procedure

Inputs: the record document; a trust store (optional); optional content bytes; and a
`require_signature` flag (false for standalone record verification unless the caller
sets it; chain verification, CPL section 4, sets it). The verifier MUST run the steps
below in order. The first failing step MUST end verification with `valid = false` and that
step's code; later steps are not run (fail closed). Implementations MUST NOT throw or
abort on malformed input: they return a result. Any condition that does not explicitly
pass, including an internal error, MUST yield `valid = false`, never `valid = true`.

1. Step 0: If a trust store is supplied, the verifier MUST load it per 5.1; on
   failure, `invalid_key_file`.
2. Step 1: The verifier MUST parse the record per 2.2, reporting the codes of 2.5.
3. Step 2: The verifier MUST validate the record model per [CPL section 6](./CPL.md),
   reporting the CPL record-model codes; warnings are recorded and do not fail
   verification.
4. Step 3: The verifier MUST check `parameters_hash` (3.3): `parameters_hash_mismatch`.
5. Step 4: The verifier MUST check `record_hash` (3.4): `record_hash_mismatch`.
6. Step 5: The verifier MUST check `content_hash` (3.2), only if content bytes were
   supplied: `content_hash_mismatch`.
7. Step 6: If `integrity.signature` is absent, the verifier reads the signing profile
   the record declares (`extensions["x-hcpl-profile"].signing`,
   [CPL section 3.14](./CPL.md); step 2 has checked its form) and:
   - when it is `"signed"`, MUST fail with `signature_missing`, whether or not
     `require_signature` is set;
   - otherwise, when `require_signature` is set, MUST fail with `profile_not_accepted`
     if it is `"chained-only"`, and with `signature_missing` if the record declares no
     signing profile;
   - otherwise MUST stop with `valid = true` and `signed = false`.
8. Step 7: If `algorithm` is not `"ed25519"` (reserved identifiers included), the
   verifier MUST fail with `unsupported_algorithm`.
9. Step 8: The verifier MUST strictly decode `value` (4.4): `malformed_signature`.
10. Step 9: The verifier MUST look up `key_id` by exact string match in the trust
    store; with no trust store or no entry, `unknown_key`.
11. Step 10: If the entry has `signer_id` and it differs from
    `signature.signer_id`, the verifier MUST fail with `signer_mismatch`.
12. Step 11: If the entry has `not_before` or `not_after` and `signed_at` is outside
    `[not_before, not_after]`, the verifier MUST fail with `key_outside_validity`
    (timestamps in the [CPL section 3.1](./CPL.md) format compare correctly as
    strings).
13. Step 12: The verifier MUST verify the decoded signature over `M` (4.3) with the
    entry's public key per 4.6 (the cofactorless check of RFC 8032 section 5.1.7),
    rejecting any signature whose `S` is not less than the group order `L`, whose `R`
    is not a canonical point encoding, or whose `R` matches the small-order table of
    4.6: `signature_invalid`.
14. Step 13: the verifier MUST return `valid = true`, `signed = true`.

Verifiers MUST NOT treat `signed_at` as a trusted time: key validity windows bound it but do not
make it a trusted time. In v0.2, revocation MUST be performed only by removing the key from the
key file.

### 5.3 Verification Result

The result MUST be an object with exactly these members:

- `valid` (boolean).
- `error_code` (string, or null when `valid`).
- `error_path` (an RFC 6901 JSON Pointer string into the record, or null when
  `valid` or when the code is `invalid_key_file`).
- `record_hash` (the record hash of section 3.4 recomputed over the parsed record
  whenever step 1 passed and the record is an object whose `integrity`, if present, is
  an object, including when a later step fails; otherwise null. The verifier MUST
  recompute it and MUST report this value).
- `signed` (true only when step 12 passed).
- `key_id` (`integrity.signature.key_id` of the parsed record whenever it is a string,
  including when verification fails; otherwise null).
- `warnings` (array of objects `{code, path}` in the order of CPL section 6; reported
  whenever step 2 ran, including when it failed, and empty when it did not run).

When step 0 fails (`invalid_key_file`), the record has not been parsed: `record_hash`
and `key_id` are null, `signed` is false and `warnings` is empty.

`error_path` per step: parse codes `""`; hash codes as in 3.7;
`signature_missing` `/integrity/signature`; `profile_not_accepted`
`/extensions/x-hcpl-profile/signing`; `unsupported_algorithm`
`/integrity/signature/algorithm`; `malformed_signature` and `signature_invalid`
`/integrity/signature/value`; `unknown_key` `/integrity/signature/key_id`;
`signer_mismatch` `/integrity/signature/signer_id`; `key_outside_validity`
`/integrity/signature/signed_at`.

### 5.4 Error Codes

| Code | Step | Condition |
|------|------|-----------|
| `invalid_key_file` | 0 | The key file fails 2.2 or an entry violates the entry rules of 5.1. |
| `signature_missing` | 6 | `integrity.signature` is absent and `require_signature` is set, or the record declares the signing profile `signed` (CPL section 3.14). |
| `profile_not_accepted` | 6 | `integrity.signature` is absent, the record declares the signing profile `chained-only` (CPL section 3.14) and `require_signature` is set. |
| `unsupported_algorithm` | 7 | `algorithm` is not `"ed25519"` (reserved identifiers included). |
| `malformed_signature` | 8 | `value` fails strict decoding (4.4). |
| `unknown_key` | 9 | `key_id` has no entry in the trust store, or no trust store is supplied. |
| `signer_mismatch` | 10 | The entry's `signer_id` differs from `signature.signer_id`. |
| `key_outside_validity` | 11 | `signed_at` is outside `[not_before, not_after]`. |
| `signature_invalid` | 12 | The decoded signature does not verify over `M` (4.3) under 4.6, including any signature whose `S` is not less than `L`, whose `R` is not a canonical point encoding, or whose `R` matches the small-order table of 4.6. |

The complete precedence of error codes is: `invalid_key_file`, the parse codes (2.5),
the record-model codes (CPL 6.3), the hash codes (3.7), then the remaining eight codes
in table order (`signature_missing` and `profile_not_accepted` are exclusive: both are
step 6).

## 6. Algorithm and Hash Registries

### 6.1 Signature Algorithm Registry

| Identifier | Status | Specification | Public key | Signature |
|---|---|---|---|---|
| `ed25519` | `mandatory-to-implement` | RFC 8032 | 32 bytes | 64 bytes |
| `ecdsa-p256` | `reserved` | defined at registration | defined at registration | defined at registration |
| `ecdsa-p384` | `reserved` | defined at registration | defined at registration | defined at registration |
| `ecdsa-brainpoolP256r1` | `reserved` | defined at registration | defined at registration | defined at registration |
| `ed448` | `reserved` | defined at registration | defined at registration | defined at registration |
| `ml-dsa-65` | `reserved` | FIPS 204 (encodings defined at registration) | defined at registration | defined at registration |
| `ed25519+ml-dsa-65` | `reserved` | defined at registration | defined at registration | defined at registration |

Identifiers are case-sensitive and are compared by exact string equality. A v0.2 signer
MUST use `ed25519` (4.1). A verifier that meets any other identifier, reserved
identifiers included, MUST report `unsupported_algorithm` (5.2, step 7). A hybrid
signature is valid only when both component signatures verify.

### 6.2 Hash Algorithm Registry

| Identifier | Prefix | Status | Use |
|---|---|---|---|
| `sha256` | `sha256:` | `mandatory-to-implement` | every hash in a record |
| `hmac-sha256` | `hmac-sha256:` | `implemented` | prompt hashes only (section 3.6) |
| `sha384` | defined at registration | `reserved` | defined at registration |
| `sha3-256` | defined at registration | `reserved` | defined at registration |

In v0.2 a hash value with any other prefix, reserved ones included, is invalid
(`invalid_field`, CPL section 6). The prefix makes each value self-describing, so new
hashes need no new field.

### 6.3 Registration Procedure

Registration is by specification: a new entry is added only by a revision of this
document that gives the identifier, its status, its reference specification, its key and
signature encodings, its `key_id` derivation (the identifier, a colon, then base64url
without padding of SHA-256 of the public-key encoding, as 4.2 does for ed25519), and
conformance vectors. A reserved identifier becomes implementable only through such a
revision. Identifiers are never reused or reassigned; a withdrawn entry stays listed as
`deprecated`. Registering an algorithm or hash does not change `cpl_version`, because
`algorithm` and the hash prefixes already carry the identifier; regional suites such as
SM2/SM3 or GOST can be added this way.

### 6.4 Post-Quantum Migration

Provenance records are retained for years for audit and record-keeping. A
cryptographically relevant quantum computer could forge Ed25519 signatures, so an
attacker could fabricate records with any chosen `signed_at` under a pinned key; long
retention is what makes the threat real. The reserved ML-DSA (FIPS 204) identifier
`ml-dsa-65` and the hybrid `ed25519+ml-dsa-65` provide the migration path: records are
re-signed with a post-quantum or hybrid algorithm, which does not break child links
because `record_hash` does not cover the signature (3.4). Trusted time-stamp tokens
(section 7) obtained while Ed25519 is still secure show that a signature existed before
it became forgeable. SHA-256 remains adequate: it provides about 128-bit security
against quantum search, and `sha384` / `sha3-256` are reserved for agility, not because
SHA-256 is broken.

## 7. Trusted Timestamps

### 7.1 Purpose

`signed_at` is the signer's claim and not a trusted time (5.2). D17 adds an optional
RFC 3161 time-stamp token from a time-stamping authority (TSA), including eIDAS
qualified trust service providers, as the source of trusted time.

### 7.2 Placement

The token is carried in `integrity.signature.timestamp_token`, outside both `record_hash` (3.4) and the signing input (4.3).

It is not an extension: `extensions` is covered by `record_hash` and the signing input,
so a token placed there would change the bytes it attests. The imprint is over the
signature rather than `record_hash` because it dates the signature; the signature covers
`record_hash`, so the token also dates the record content. The member exists only inside
a signature; an unsigned record carries no token.

### 7.3 Token Format

`timestamp_token` MUST be the base64url encoding without padding (strict, as in 4.4 but
with no fixed length) of the DER encoding of an RFC 3161 `TimeStampToken` (a CMS
`ContentInfo` with `SignedData`, RFC 5652). Its `TSTInfo.messageImprint` MUST use
`hashAlgorithm` id-sha256 (OID 2.16.840.1.101.3.4.2.1), and `hashedMessage` MUST be the
SHA-256 digest of the 64 raw signature bytes obtained by decoding `value` (4.4) — not of
the base64url text and not of `record_hash`. The pattern and the 64-character minimum
that record validation checks are in CPL section 3.6.

### 7.4 Producing a Token

After step 7 of 4.3, the signer computes the imprint, sends an RFC 3161 request
(requesters SHOULD set `certReq` to true and SHOULD include a `nonce`), checks the
response, and sets the member. A signer that re-signs a record (a new `value`) MUST
remove any existing token, because its imprint no longer matches.

### 7.5 Verifying a Token

The presence, absence or content of a `timestamp_token` that satisfies the syntax of
CPL section 3.6 MUST NOT change `valid`, `error_code` or `signed` in the result of 5.2. A
`timestamp_token` that violates that syntax (not a string, not matching the pattern, or
shorter than 64 characters) is `invalid_field` at
`/integrity/signature/timestamp_token` in step 2 (record model validation).

v0.2 verifiers are not required to evaluate tokens (token verification is implemented in
a later release); CPL section 3.6 checks only the member's shape. A verifier that
evaluates a token strictly decodes it, verifies the TSA's CMS signature per RFC 3161 and
RFC 5652 against TSA trust anchors configured by the relying party (separate from the
key file of 5.1, which holds signer keys only), checks that the TSA certificate has the
extended key usage `id-kp-timeStamping`, checks the message imprint against the decoded
`value`, and reports `genTime` as a trusted upper bound on when the signature existed.
This version defines no error code for token evaluation; outcomes are reported outside
the result of 5.3.

### 7.6 Limitations

A token is not covered by the signature, so anyone can strip it without detection: a
relying party that needs trusted time MUST require a valid token by its own policy. A
token proves existence at a time, not correctness or authorship. A token from an eIDAS
qualified TSA is a qualified electronic time stamp only in the legal sense defined by
that regulation, and does not make the CPL signature a qualified signature or seal.
