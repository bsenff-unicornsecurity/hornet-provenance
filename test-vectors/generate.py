"""Generate the HCPL conformance vector corpus.

Part 1 (HCPL-20-4a) holds the generator skeleton and the PEL canonicalization
vectors; part 2 (HCPL-20-4b) adds the record vectors (``gen_records``); part 3
(HCPL-20-4c) adds the chain and bundle vectors (``gen_chains``). Record and chain
vectors for the registered extensions follow: state transitions (``gen_transitions``), input relations and iterations
(``gen_relations``) and profiles with their negotiation (``gen_profiles``).

Determinism: the output is a pure function of the inputs and the SDK under
test. No wall clock, environment state, or unseeded pseudo-random source is
consulted; if pseudo-random values are ever needed the only permitted source
is a fixed-seed ``random.Random`` constructed from an integer literal. Two
runs over the same tree are therefore byte-identical. Expected values are
computed with the in-repo ``hornet_cpl`` SDK. The generator refuses (with
``SystemExit``) any vector whose SDK result differs from the code (and
error path) its id declares. ``docs/specs/PEL.md`` and ``docs/specs/CPL.md``
are normative: if the SDK and the spec disagree, stop and report.

Usage::

    python test-vectors/generate.py [--out DIR]
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import re
import shutil
import sys
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if os.path.join(ROOT, "src", "python") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "src", "python"))

import hornet_cpl.chain as C
import hornet_cpl.pel as P
import hornet_cpl.signing as G
import hornet_cpl.validator as V

#: Vectors keyed by id. Value is (kind, polarity, object).
VECTORS: dict[str, tuple[str, str, dict[str, Any]]] = {}


def spec_blocks(name: str, a: str, b: str) -> list[str]:
    """Return the ```json code blocks between the headings ``### a`` and
    ``### b`` of ``docs/specs/<name>``.

    Later cards use this to pull normative examples out of the spec.
    """
    path = os.path.join(ROOT, "docs", "specs", name)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    section = text.split("### " + a)[1].split("### " + b)[0]
    return re.findall(r"```json\n(.*?)```", section, re.DOTALL)


def blob(data: bytes | None) -> dict[str, str] | None:
    """Encode a byte string for a vector file.

    ``None`` maps to ``None``; valid UTF-8 maps to ``{"utf8": ...}``;
    anything else maps to ``{"base64": ...}`` (standard alphabet, padded).
    """
    if data is None:
        return None
    try:
        return {"utf8": data.decode("utf-8")}
    except UnicodeDecodeError:
        return {"base64": base64.b64encode(data).decode("ascii")}


def add(
    kind: str, vid: str, desc: str, body: dict[str, Any], valid: bool, code: str | None
) -> None:
    """Register one vector.

    ``vid`` must start with ``<kind>-valid-`` when ``code`` is ``None`` and
    with ``<kind>-<code with - for _>-`` otherwise. ``valid`` must equal
    ``code is None``. Duplicate ids are refused with ``SystemExit``.
    """
    prefix = f"{kind}-valid-" if code is None else f"{kind}-{code.replace('_', '-')}-"
    if not vid.startswith(prefix):
        raise SystemExit(f"vector id {vid!r} does not match its declared code {code!r}")
    if valid != (code is None):
        raise SystemExit(f"vector {vid!r}: valid flag disagrees with code {code!r}")
    if vid in VECTORS:
        raise SystemExit(f"duplicate vector id {vid!r}")
    polarity = "positive" if valid else "negative"
    VECTORS[vid] = (kind, polarity, {"id": vid, "description": desc, **body})


def pel_vec(slug: str, desc: str, data: bytes, code: str | None = None) -> None:
    """Register one PEL canonicalization vector.

    Runs the input through ``V.parse_strict`` then ``P.canonicalize`` and
    refuses the vector if the SDK's outcome differs from the code declared
    by ``code``.
    """
    try:
        hex_ = P.canonicalize(V.parse_strict(data)).hex()
        got_code: str | None = None
    except G.PELError as exc:
        hex_ = None
        got_code = exc.code
    if got_code != code:
        raise SystemExit(
            f"pel vector {slug!r}: SDK reports code {got_code!r} but the id declares {code!r}"
        )
    vid = f"pel-valid-{slug}" if code is None else f"pel-{code.replace('_', '-')}-{slug}"
    add(
        "pel",
        vid,
        desc,
        {
            "input": blob(data),
            "expected": {"canonical_hex": hex_, "error_code": code},
        },
        valid=(code is None),
        code=code,
    )


def gen_pel() -> None:
    """Produce every PEL canonicalization vector (PEL 2.1-2.5)."""
    # --- positives (PEL 2.4 worked examples and canonicalization edges) ---
    pel_vec(
        "e1-numbers",
        "PEL 2.4 E1: number canonicalization (shortest round-trip, exponent "
        "boundaries, -0 becomes 0).",
        b"[1.0,1e21,1e15,1e-7,0.000001,-0.0,5e-324,0.30000000000000004,123.456,2e-3,4.5,-1.5e300]",
    )
    pel_vec(
        "e2-utf16-member-order",
        "PEL 2.4 E2: object members sorted by UTF-16 code units.",
        '{"\u20ac":1,"\\r":2,"\u00f6":3,"\U0001f600":4,"\\ufb33":5,"a":{"z":null,"b":[true,false]}}'.encode(
            "utf-8"
        ),
    )
    pel_vec(
        "e3-string-escapes",
        "PEL 2.4 E3: string escaping (short forms, \\u00xx, raw U+2028, raw /).",
        '"\\u000f\\n\\t\\"\\\\\\u2028/"'.encode("ascii"),
    )
    pel_vec("e4-booleans", "PEL 2.4 E4: booleans are not numbers.", b'{"a":true,"b":1}')
    pel_vec(
        "e5-utf8-output",
        "PEL 2.4 E5: non-ASCII emitted as raw UTF-8.",
        '{"k":"\u00e9"}'.encode("utf-8"),
    )
    pel_vec(
        "e6-max-integer", "PEL 2.4 E6: largest accepted integer literal.", b'{"x":9007199254740991}'
    )
    pel_vec(
        "exp-uppercase",
        "Uppercase E exponent normalizes to lowercase e with explicit sign.",
        b"[1E30]",
    )
    pel_vec("exp-plus", "Explicit + exponent collapses to the plain number.", b"[1e+2]")
    pel_vec("trailing-zeros", "Trailing zeros in a fraction are dropped.", b"[4.50]")
    pel_vec("neg-zero-int", "-0 as an integer literal canonicalizes to 0.", b"[-0]")
    pel_vec("small-exp", "123e-2 round-trips as 1.23.", b"[123e-2]")
    pel_vec(
        "boundary-1e21",
        "Exponent boundary at e+21 (decimal exponent >= 21 stays in exponent form); the "
        "largest integral double below it that is accepted, 2**53-1, is written plainly.",
        b"[1e21,9007199254740991e0]",
    )
    pel_vec(
        "boundary-1e-7",
        "Exponent boundary at e-7 (decimal exponent <= -7 stays in exponent form).",
        b"[0.0000001,0.000001]",
    )
    pel_vec(
        "shortest-roundtrip",
        "Shortest digits that round-trip an IEEE-754 double.",
        b"[333333333.33333329]",
    )
    pel_vec(
        "round-to-even",
        "A tie between two doubles just past 2**52 rounds to the even neighbor.",
        b"[4503599627370496.5]",
    )
    pel_vec(
        "large-double",
        "Largest finite double keeps its exponent form.",
        b"[1.7976931348623157e308]",
    )
    pel_vec(
        "int-as-double",
        "A number with a fraction or exponent part parses as a double; an integral value "
        "within +/-(2**53-1) canonicalizes as an integer.",
        b"[9007199254740991.0,1e15,-9007199254740991e0]",
    )
    pel_vec("negative-exp-double", "Negative sub-1 double keeps its exponent form.", b"[-1.5e-9]")
    pel_vec(
        "surrogate-pair",
        "A valid high/low surrogate escape pair is accepted and emitted raw.",
        b'"\\ud83d\\ude00"',
    )
    pel_vec(
        "escaped-ascii",
        "\\u0041 unescapes to A and / is not escaped; \\u00e9 stays raw UTF-8.",
        b'"\\u0041/\\u00e9"',
    )
    pel_vec(
        "control-chars",
        "Control characters use short forms where they exist, \\u00xx otherwise.",
        b'"\\u0000\\u0008\\u000c\\u001f\\r"',
    )
    pel_vec(
        "raw-line-separator",
        "Raw U+2028 and U+2029 inside a string are emitted raw (not escaped).",
        '"\u2028\u2029"'.encode("utf-8"),
    )
    pel_vec("top-level-scalar", "A top-level string scalar with surrounding whitespace.", b' "x" ')
    pel_vec(
        "whitespace",
        "Insignificant whitespace between tokens is allowed.",
        b" \t[ \n 1 , 2 ] \r",
    )
    pel_vec(
        "depth-256",
        "Nesting depth exactly max_nesting_depth (256) is accepted.",
        b"[" * 256 + b"0" + b"]" * 256,
    )
    pel_vec(
        "depth-256-empty",
        "Nesting depth exactly max_nesting_depth (256) of empty arrays is accepted.",
        b"[" * 256 + b"]" * 256,
    )
    # --- negatives ---
    pel_vec("nan", "PEL 2.4: the non-JSON token NaN.", b'{"x":NaN}', "number_not_finite")
    pel_vec(
        "infinity", "PEL 2.4: the non-JSON token Infinity.", b'{"x":Infinity}', "number_not_finite"
    )
    pel_vec(
        "minus-infinity",
        "PEL 2.4: the non-JSON token -Infinity.",
        b'{"x":-Infinity}',
        "number_not_finite",
    )
    pel_vec(
        "exponent-form",
        "PEL 2.2 rule 4: 1e16 canonicalizes to the integer literal 10000000000000000, "
        "outside +/-(2**53-1).",
        b"[1e16]",
        "integer_out_of_range",
    )
    pel_vec(
        "fraction-form",
        "PEL 2.2 rule 4: 9007199254740992.0 canonicalizes to an integer literal above 2**53-1.",
        b'{"x":9007199254740992.0}',
        "integer_out_of_range",
    )
    pel_vec(
        "negative-exponent-form",
        "PEL 2.2 rule 4: -1e20 canonicalizes to an integer literal below -(2**53-1).",
        b"[-1e20]",
        "integer_out_of_range",
    )
    pel_vec(
        "just-below-1e21",
        "PEL 2.2 rule 4: the largest double below 1e21 is still written as an integer literal.",
        b"[9.999999999999999e20]",
        "integer_out_of_range",
    )
    pel_vec(
        "rounds-past-max",
        "PEL 2.2 rule 4: 9007199254740991.5 rounds to 2**53, an integer literal out of range.",
        b"[9007199254740991.5]",
        "integer_out_of_range",
    )
    pel_vec(
        "rank-integral-double-before-surrogate",
        "PEL 2.2: integer_out_of_range (rule 4, from an exponent form) outranks lone_surrogate.",
        b'["\\udc00",1e16]',
        "integer_out_of_range",
    )
    pel_vec(
        "rank-before-integral-double",
        "PEL 2.2: number_not_finite outranks integer_out_of_range from an exponent form.",
        b"[1e16,1e400]",
        "number_not_finite",
    )
    pel_vec(
        "max-plus-one",
        "PEL 2.4: integer literal above 2**53-1.",
        b'{"x":9007199254740992}',
        "integer_out_of_range",
    )
    pel_vec(
        "min-minus-one",
        "PEL 2.4: integer literal below -(2**53-1).",
        b'{"x":-9007199254740992}',
        "integer_out_of_range",
    )
    pel_vec("high", "PEL 2.4: a lone high-surrogate escape.", b'{"x":"\\ud800"}', "lone_surrogate")
    pel_vec(
        "raw-repeat",
        "PEL 2.4: two members equal after unescaping.",
        b'{"x":1,"x":2}',
        "duplicate_key",
    )
    pel_vec(
        "overflow", "A number whose magnitude overflows a double.", b"[1e400]", "number_not_finite"
    )
    pel_vec(
        "negative-overflow",
        "A negative number whose magnitude overflows a double.",
        b"[-1e400]",
        "number_not_finite",
    )
    pel_vec(
        "long-integer",
        "A 400-digit integer literal is out of range.",
        b"[" + b"9" * 400 + b"]",
        "integer_out_of_range",
    )
    pel_vec("low", "A lone low-surrogate escape.", b'{"x":"\\udfff"}', "lone_surrogate")
    pel_vec(
        "reversed-pair",
        "A low surrogate followed by a high surrogate is not a valid pair.",
        b'"\\udc00\\ud800"',
        "lone_surrogate",
    )
    pel_vec(
        "in-member-name",
        "A lone surrogate escape in a member name.",
        b'{"\\ud800":1}',
        "lone_surrogate",
    )
    pel_vec(
        "after-unescape",
        "Duplicate detected only after unescaping (a and \\u0061).",
        b'{"a":1,"\\u0061":2}',
        "duplicate_key",
    )
    pel_vec(
        "nested",
        "Duplicate keys in a nested object.",
        b'{"a":{"b":1,"b":2}}',
        "duplicate_key",
    )
    pel_vec(
        "rank-duplicate-before-nan",
        "duplicate_key outranks number_not_finite regardless of position.",
        b'{"a":NaN,"a":1}',
        "duplicate_key",
    )
    pel_vec(
        "rank-range-before-surrogate",
        "integer_out_of_range outranks lone_surrogate regardless of position.",
        b'[9007199254740992,"\\ud800"]',
        "integer_out_of_range",
    )
    pel_vec(
        "rank-nan-before-range",
        "number_not_finite outranks integer_out_of_range regardless of position.",
        b"[9007199254740992,1e400]",
        "number_not_finite",
    )
    pel_vec(
        "depth-257",
        "Nesting depth 257 exceeds max_nesting_depth.",
        b"[" * 257 + b"]" * 257,
        "limit_exceeded",
    )
    pel_vec(
        "depth-257-with-nan",
        "Depth outranks number_not_finite: too deep before the token is read.",
        b"[" * 257 + b"NaN" + b"]" * 257,
        "limit_exceeded",
    )
    pel_vec(
        "depth-257-objects",
        "Nesting depth 257 of nested objects exceeds max_nesting_depth.",
        b'{"a":' * 257 + b'"x"' + b"}" * 257,
        "limit_exceeded",
    )
    pel_vec(
        "unclosed-deep",
        "300 open brackets, never closed: not one JSON text; invalid_json outranks the depth rule.",
        b"[" * 300,
        "invalid_json",
    )
    # PEL 2.2 rule 1: only space, tab, LF and CR may surround the text;
    # other Unicode whitespace is not JSON whitespace.
    pel_vec(
        "form-feed-prefix",
        "A form feed (U+000C) before the text is not JSON whitespace.",
        b"\x0c1",
        "invalid_json",
    )
    pel_vec(
        "form-feed-prefix-array",
        "A form feed (U+000C) before an array, no byte order mark.",
        b"\x0c[1]",
        "invalid_json",
    )
    pel_vec(
        "line-separator-trailer",
        "A trailing LINE SEPARATOR (U+2028) after the text is not JSON whitespace.",
        "1 \u2028".encode(),
        "invalid_json",
    )
    pel_vec(
        "nbsp-trailer",
        "A trailing NO-BREAK SPACE (U+00A0) after the text is not JSON whitespace.",
        "[1]\u00a0".encode(),
        "invalid_json",
    )
    pel_vec(
        "depth-257-raw-control",
        "A raw U+0001 in a string at depth 257: invalid_json outranks limit_exceeded.",
        b"[" * 257 + b'"\x01"' + b"]" * 257,
        "invalid_json",
    )
    pel_vec(
        "depth-257-non-ascii-digit",
        "A fullwidth digit U+FF11 as a value at depth 257: not a JSON number, so "
        "invalid_json outranks limit_exceeded.",
        b"[" * 257 + "\uff11".encode("utf-8") + b"]" * 257,
        "invalid_json",
    )
    pel_vec(
        "bom",
        "A document beginning with a byte order mark.",
        b"\xef\xbb\xbf" + b"[]",
        "invalid_json",
    )
    pel_vec("bad-utf8", "Bytes that are not valid UTF-8.", b"\xff\xfe" + b"[]", "invalid_json")
    pel_vec(
        "overlong-utf8",
        "An overlong (2-byte) UTF-8 encoding of a code point < 0x80.",
        b"\xc0\xaf",
        "invalid_json",
    )
    pel_vec(
        "utf8-surrogate",
        "UTF-8 bytes of a surrogate code point (CESU-8) are not valid UTF-8.",
        b"\xed\xa0\x80",
        "invalid_json",
    )
    pel_vec("empty", "An empty document is not one JSON text.", b"", "invalid_json")
    pel_vec("two-texts", "Two JSON texts are not exactly one.", b"[] []", "invalid_json")
    pel_vec("trailing-comma", "A trailing comma in an array.", b"[1,]", "invalid_json")
    pel_vec("leading-zero", "A leading zero in an integer literal.", b"[01]", "invalid_json")
    pel_vec(
        "raw-control",
        "A raw control character inside a string literal.",
        b'["\x01"]',
        "invalid_json",
    )
    pel_vec("single-quotes", "Single-quoted strings are not JSON.", b"['a']", "invalid_json")


# ---------------------------------------------------------------------------
# Record vector helpers (PEL 4.6, 5.1-5.3; CPL 3, 6)
# ---------------------------------------------------------------------------
# RFC 8032 section 7.1 TEST 1, 2 and 3 secret keys (seeds).
SEEDS = {
    1: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    2: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    3: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
}

SIGNER = {1: "example-signer", 2: "second-signer", 3: "third-signer"}

ORDER8 = bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")

MIXED_PK = bytes.fromhex("3e5106c5c3d133e32f6ec8667de152a5ec4b45ca12067491ada76ddc2534dda8")

MIXED_VALUE = (
    "JuiVj8KyJ7BFw_SJ8u-Y8NXfrAXTxjM5sTgCiG1T_AXSZS-bvaBK-YBjHDL8FyuPr9qZNIJAQ0uF5vxkoO17Aw"
)

NONCANON_R = bytes.fromhex("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")

HMAC_KEY = bytes(range(32))

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

TS0 = "2026-03-01T12:00:00.000Z"

SIGNED_AT = "2026-03-01T12:00:00.500Z"


def b64u(data: bytes) -> str:
    """Unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def seed(n: int) -> str:
    """The base64url seed of RFC 8032 TEST n."""
    return b64u(bytes.fromhex(SEEDS[n]))


def pub(n: int) -> str:
    """The base64url public key of RFC 8032 TEST n."""
    return G.derive_public_key(seed(n))


def kid(n: int) -> str:
    """The PEL 4.2 key_id of RFC 8032 TEST n."""
    return G.key_id_for(pub(n))


def entry(n: int, signer: bool = True, **extra: Any) -> dict[str, Any]:
    """A key-file entry for TEST key n."""
    out: dict[str, Any] = {"key_id": kid(n), "algorithm": "ed25519", "public_key": pub(n)}
    if signer:
        out["signer_id"] = SIGNER[n]
    out.update(extra)
    return out


def keyfile(*entries: dict[str, Any]) -> bytes:
    """Key-file bytes (pretty-printed JSON array)."""
    return (json.dumps(list(entries), indent=2) + "\n").encode("utf-8")


KF1 = keyfile(entry(1))

KF12 = keyfile(entry(1), entry(2))


def text(value: Any, indent: int | None = 2) -> bytes:
    """JSON text bytes of a value (non-ASCII kept raw; compact when indent is None)."""
    sep = (",", ":") if indent is None else (",", ": ")
    return json.dumps(value, indent=indent, separators=sep, ensure_ascii=False).encode("utf-8")


def rid(n: int) -> str:
    """A fixed version-4 record_id."""
    return f"cpl:{n:08x}-0000-4000-8000-{n:012x}"


def content_of(n: int) -> bytes:
    """The content bytes of generated record n."""
    return f"Generated output {n}.".encode()


def base(n: int, parents: tuple[dict[str, Any], ...] = (), **kw: Any) -> dict[str, Any]:
    """An unsigned, unhashed record n referencing *parents* (records)."""
    refs = [
        {"ref_type": "cpl_record", "ref_id": p["record_id"], "hash": p["integrity"]["record_hash"]}
        for p in parents
    ]
    if not parents:
        refs.append(
            {
                "ref_type": "user_input",
                "ref_id": f"request:{n}",
                "hash": P.hash_bytes(f"Request {n}.".encode()),
            }
        )
    rec: dict[str, Any] = {
        "cpl_version": "0.2",
        "record_id": rid(n),
        "timestamp_utc": TS0,
        "origin": {
            "producer_type": "local_llm",
            "producer_id": "ollama:qwen3:30b",
            "producer_version": "q4_k_m",
            "execution_environment": "local",
        },
        "input_refs": refs,
        "transformation": {
            "operation": "generate" if not parents else "compose",
            "parameters": {"temperature": 0.2, "max_tokens": 512},
        },
        "integrity": {"content_hash": P.hash_bytes(content_of(n))},
    }
    rec.update(kw)
    return rec


def finish(
    rec: dict[str, Any], key: int | None = 1, signed_at: str = SIGNED_AT, signer: str | None = None
) -> dict[str, Any]:
    """Set parameters_hash and record_hash, then sign with TEST key *key* (None: unsigned)."""
    r = copy.deepcopy(rec)
    t = r["transformation"]
    t["parameters_hash"] = P.parameters_hash(t["parameters"]) if "parameters" in t else P.EMPTY_HASH
    r["integrity"].pop("signature", None)
    r["integrity"]["record_hash"] = P.record_hash(r)
    if key is None:
        return r
    return G.sign_record(r, seed(key), signer or SIGNER[key], signed_at)


def rehash(rec: dict[str, Any]) -> dict[str, Any]:
    """Recompute record_hash, keeping the (now stale) signature."""
    r = copy.deepcopy(rec)
    r["integrity"]["record_hash"] = P.record_hash(r)
    return r


def at(rec: dict[str, Any], path: str, value: Any = None, delete: bool = False) -> dict[str, Any]:
    """Copy of *rec* with the member at slash-separated *path* set (or deleted)."""
    r = copy.deepcopy(rec)
    toks = path.strip("/").split("/")
    cur: Any = r
    for t in toks[:-1]:
        cur = cur[int(t)] if isinstance(cur, list) else cur[t]
    last: Any = int(toks[-1]) if isinstance(cur, list) else toks[-1]
    if delete:
        del cur[last]
    else:
        cur[last] = value
    return r


EX_A_TEXT, EX_B_TEXT = spec_blocks("CPL.md", "3.8", "3.9")

EX_A, EX_B = json.loads(EX_A_TEXT), json.loads(EX_B_TEXT)

KEYFILE_TEXT = spec_blocks("PEL.md", "5.1", "5.2")[0]

BUNDLE_TEXT = spec_blocks("CPL.md", "5.1", "5.2")[0]

CONTENT_A = b"Release 0.2 binds every input by hash."

CONTENT_B = b"Release 0.2 binds every input by hash. No search results were found."


def rec_vec(
    slug: str,
    desc: str,
    data: bytes | dict[str, Any],
    code: str | None = None,
    keys: bytes | None = KF1,
    content: bytes | None = None,
    require_signature: bool = False,
    path: str | None = "?",
) -> dict[str, Any]:
    """A record vector; the expected report is the SDK's PEL 5.3 result."""
    raw = text(data) if isinstance(data, dict) else data
    rep = V.validate_record_bytes(raw, keys, content, require_signature).to_dict()
    if rep["error_code"] != code or (path != "?" and rep["error_path"] != path):
        raise SystemExit(
            f"record {slug}: SDK says {rep['error_code']} {rep['error_path']}, "
            f"intended {code} {path}"
        )
    vid = f"record-valid-{slug}" if code is None else f"record-{code.replace('_', '-')}-{slug}"
    add(
        "record",
        vid,
        desc,
        {
            "input": blob(raw),
            "keys": blob(keys),
            "content": blob(content),
            "require_signature": require_signature,
            "expected": rep,
        },
        rep["valid"],
        code,
    )
    return rep


def chain_vec(
    slug: str,
    desc: str,
    bundle: bytes | dict[str, Any],
    code: str | None = None,
    keys: bytes | None = KF12,
    artifact: bytes | None = None,
    limits: dict[str, int] | None = None,
    path: str | None = "?",
    accept_profiles: list[str] | None = None,
) -> dict[str, Any]:
    """A chain vector; the expected report is the SDK's CPL 4.6 report.

    *accept_profiles*, when given, becomes the optional ``accept_profiles``
    member (CPL 4.5); vectors without it are written exactly as before.
    """
    raw = text(bundle, None) if isinstance(bundle, dict) else bundle
    rep = C.verify_bundle(raw, keys, artifact, limits, accept_profiles).to_dict()
    if rep["error_code"] != code or (path != "?" and rep["error_path"] != path):
        raise SystemExit(
            f"chain {slug}: SDK says {rep['error_code']} {rep['error_path']}, "
            f"intended {code} {path}"
        )
    vid = f"chain-valid-{slug}" if code is None else f"chain-{code.replace('_', '-')}-{slug}"
    add(
        "chain",
        vid,
        desc,
        {
            "bundle": blob(raw),
            "keys": blob(keys),
            "artifact": blob(artifact),
            "limits": limits,
            **({} if accept_profiles is None else {"accept_profiles": accept_profiles}),
            "expected": rep,
        },
        rep["valid"],
        code,
    )
    return rep


def bundle(
    records: list[dict[str, Any]],
    name: str = "artifact.txt",
    content_hash: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """A bundle over *records* whose subject is the last record's content."""
    b: dict[str, Any] = {
        "bundle_version": "0.2",
        "subject": {
            "name": name,
            "content_hash": content_hash or records[-1]["integrity"]["content_hash"],
        },
        "records": records,
    }
    b.update(extra)
    return b


# ---------------------------------------------------------------------------
# Record vectors
# ---------------------------------------------------------------------------
def forge_small_order() -> dict[str, Any]:
    """A record whose signature is R = A = the order-8 point, S = 0, with k = 7 mod 8."""
    for i in range(100000):
        r = finish(base(900), key=None)
        r["integrity"]["signature"] = {
            "algorithm": "ed25519",
            "key_id": P.key_id(ORDER8),
            "signer_id": f"forger-{i}",
            "signed_at": SIGNED_AT,
            "value": b64u(ORDER8 + bytes(32)),
        }
        m = G.signing_input(r)
        k = int.from_bytes(hashlib.sha512(ORDER8 + ORDER8 + m).digest(), "little") % G.ED25519_L
        if k % 8 == 7:
            return r
    raise SystemExit("no forgery message found")


MIXED_KF = keyfile(
    {
        "key_id": P.key_id(MIXED_PK),
        "algorithm": "ed25519",
        "public_key": b64u(MIXED_PK),
        "signer_id": "mixed-10",
    }
)


def mixed_record() -> dict[str, Any]:
    """Example A carrying the mixed-order signature (R of order 8, key with a small component)."""
    r = copy.deepcopy(EX_A)
    r["integrity"]["signature"] = {
        "algorithm": "ed25519",
        "key_id": P.key_id(MIXED_PK),
        "signer_id": "mixed-10",
        "signed_at": "2026-01-19T10:30:00.250Z",
        "value": MIXED_VALUE,
    }
    return r


def gen_records() -> None:
    """Record vectors (PEL 5.2 / 5.3)."""
    a = EX_A
    ua = finish(a, key=None)
    g = finish(base(1))
    # ---- positives
    kf = KEYFILE_TEXT.encode()
    rec_vec("example-a", "CPL 3.8 Example A as printed", EX_A_TEXT.encode(), keys=kf)
    rec_vec("example-b", "CPL 3.8 Example B as printed (retroactive)", EX_B_TEXT.encode(), keys=kf)
    rec_vec(
        "example-a-content",
        "Example A with its content bytes",
        EX_A_TEXT.encode(),
        keys=kf,
        content=CONTENT_A,
    )
    rec_vec(
        "example-b-reordered",
        "Example B re-serialized: member order and whitespace free",
        json.dumps(dict(reversed(list(EX_B.items()))), separators=(",", ":")).encode(),
        keys=kf,
    )
    rec_vec("unsigned-no-trust", "unsigned record, no trust store", text(ua), keys=None)
    rec_vec("unsigned-with-trust", "unsigned record, key file supplied", text(ua))
    rec_vec("generated", "generated signed root record", g, content=content_of(1))
    rec_vec("require-signature", "signed record with require_signature", g, require_signature=True)
    e = finish(base(2, integrity={"content_hash": P.EMPTY_HASH}))
    rec_vec("empty-content", "empty content hashes to EMPTY_HASH", e, content=b"")
    binc = bytes(range(256))
    rec_vec(
        "binary-content",
        "binary content hashed exactly",
        finish(base(3, integrity={"content_hash": P.hash_bytes(binc)})),
        content=binc,
    )
    for i, pt in enumerate(
        ("external_llm", "tool", "orchestrator", "agent", "human", "x-acme-bot")
    ):
        rec_vec(
            f"producer-{pt.replace('_', '-')}",
            f"producer_type {pt}",
            finish(at(base(10 + i), "/origin/producer_type", pt)),
        )
    x = base(20)
    x["transformation"]["operation"] = "x-acme-op"
    x["input_refs"] = [
        {"ref_type": t, "ref_id": "same-id", "hash": P.hash_bytes(t.encode())}
        for t in ("document", "x-acme-ref", "attestation", "artifact")
    ]
    rec_vec(
        "extension-vocabulary",
        "extension operation and ref_type; same ref_id, other types",
        finish(x),
    )
    p = base(21)
    p["transformation"]["parameters"] = {
        "temperature": 2,
        "top_p": 0,
        "top_k": 0,
        "max_tokens": 1,
        "seed": -9007199254740991,
        "stop_sequences": ["\n\n", "\u00e9"],
        "provider_specific": {"\u20ac": [1e21, 5e-324, -0.0], "nested": {"b": None, "a": True}},
    }
    rec_vec("parameters-full", "every parameters member, boundary values", finish(p))
    rec_vec(
        "parameters-empty",
        "parameters {} hashes to H({})",
        finish(at(base(22), "/transformation/parameters", {})),
    )
    rec_vec(
        "parameters-absent",
        "no parameters: EMPTY_HASH",
        finish(at(base(23), "/transformation/parameters", delete=True)),
    )
    rec_vec(
        "temperature-one-point-zero",
        "temperature 1.0 canonicalizes to 1",
        finish(at(base(24), "/transformation/parameters", {"temperature": 1.0, "max_tokens": 256})),
    )
    h = base(25)
    h["transformation"].update(
        hash_alg="hmac-sha256",
        hash_key_id="prompt-key:2026.1",
        system_prompt_hash=P.prompt_hash("You are terse.", HMAC_KEY),
        input_hash=P.prompt_hash("Summarize.", HMAC_KEY),
    )
    rec_vec("hmac-prompt-hashes", "hmac-sha256 prompt hashes (key bytes 00..1f)", finish(h))
    s = base(26)
    s["transformation"].update(
        hash_alg="sha256", system_prompt_hash=P.EMPTY_HASH, input_hash=P.prompt_hash("Summarize.")
    )
    rec_vec("sha256-prompt-hashes", "explicit sha256 mode; empty system prompt", finish(s))
    c = base(
        27,
        context={
            "models_used": ["m@1"],
            "datasets": [],
            "planning_docs": ["p"],
            "memory_sources": ["vector:x"],
            "tools_invoked": ["t@2"],
            "provider_refs": [{"provider": "acme", "request_id": "req-1"}],
        },
    )
    rec_vec("context-full", "every context member", finish(c))
    retro = base(
        28,
        extensions={
            "x-hcpl-retroactive": {"source": "git+board", "recorded_at": "2026-03-02T00:00:00.000Z"}
        },
    )
    rec_vec("retroactive", "retroactive record (x-hcpl-retroactive)", finish(retro))
    unk = base(
        29,
        extensions={
            "x-zeta-note": {"k": [1]},
            "x-alpha-note": "a",
            "x-hcpl-retroactive": {"source": "s", "recorded_at": "2026-03-02T00:00:00.000Z"},
        },
    )
    rec_vec(
        "unknown-extensions-warn", "unknown extensions are warnings, in document order", finish(unk)
    )
    tok = finish(base(30))
    tok["integrity"]["signature"]["timestamp_token"] = "A" * 64
    rec_vec(
        "timestamp-token-64", "timestamp_token of 64 characters does not change the result", tok
    )
    tok2 = at(tok, "/integrity/signature/timestamp_token", "Zm9v" * 50)
    rec_vec("timestamp-token-200", "timestamp_token garbage of valid shape is ignored", tok2)
    rec_vec(
        "second-key", "signed by RFC 8032 TEST 2, two-key file", finish(base(31), key=2), keys=KF12
    )
    rec_vec(
        "key-without-signer-id",
        "key entry without signer_id accepts any signer",
        finish(base(32), signer="anyone"),
        keys=keyfile(entry(1, signer=False)),
    )
    rec_vec(
        "validity-inclusive",
        "signed_at equal to both window bounds",
        finish(base(33)),
        keys=keyfile(entry(1, not_before=SIGNED_AT, not_after=SIGNED_AT)),
    )
    rec_vec(
        "non-ascii",
        "non-ASCII and U+2028 in strings",
        finish(at(base(34), "/transformation/description", "caf\u00e9 \u2028 \U0001f600 \ufb33")),
    )
    deep: Any = 0
    for _ in range(254):
        deep = [deep]
    rec_vec(
        "depth-256",
        "record whose extension value makes depth exactly 256",
        finish(base(35, extensions={"x-acme-deep": deep})),
    )
    rec_vec(
        "root-no-inputs",
        "root record with empty input_refs",
        finish(at(base(36), "/input_refs", [])),
    )
    many = base(37)
    many["input_refs"] = [
        {"ref_type": "document", "ref_id": f"doc-{i}", "hash": P.hash_bytes(str(i).encode())}
        for i in range(64)
    ]
    rec_vec("many-inputs", "64 input references", finish(many))
    rec_vec(
        "leap-day",
        "valid leap-day timestamps",
        finish(
            at(base(38), "/timestamp_utc", "2028-02-29T23:59:59.999Z"),
            signed_at="2028-02-29T23:59:59.999Z",
        ),
    )
    esc = text(finish(base(39))).replace(b'"cpl_version"', b'"\\u0063pl_version"')
    rec_vec("escaped-member-name", "member names are compared after unescaping", esc)
    # ---- negatives: step 0
    ik = "invalid_key_file"
    rec_vec("not-json", "key file is not JSON", g, ik, keys=b"not json", path=None)
    rec_vec("not-array", "key file is an object", g, ik, keys=text(entry(1)), path=None)
    rec_vec(
        "missing-public-key",
        "entry lacks public_key",
        g,
        ik,
        keys=keyfile({"key_id": kid(1), "algorithm": "ed25519"}),
        path=None,
    )
    rec_vec(
        "extra-member",
        "entry has an unknown member",
        g,
        ik,
        keys=keyfile(entry(1, comment="x")),
        path=None,
    )
    rec_vec(
        "wrong-algorithm",
        "algorithm is not ed25519",
        g,
        ik,
        keys=keyfile(entry(1, algorithm="Ed25519")),
        path=None,
    )
    rec_vec(
        "padded-public-key",
        "public_key with padding",
        g,
        ik,
        keys=keyfile(entry(1, public_key=pub(1) + "=")),
        path=None,
    )
    rec_vec(
        "key-id-mismatch",
        "key_id not derived from public_key",
        g,
        ik,
        keys=keyfile(entry(1, key_id=kid(2))),
        path=None,
    )
    rec_vec(
        "duplicate-key-id",
        "two entries with the same key_id",
        g,
        ik,
        keys=keyfile(entry(1), entry(1, signer=False)),
        path=None,
    )
    rec_vec(
        "window-inverted",
        "not_before later than not_after",
        g,
        ik,
        keys=keyfile(
            entry(1, not_before="2026-03-02T00:00:00.000Z", not_after="2026-03-01T00:00:00.000Z")
        ),
        path=None,
    )
    rec_vec(
        "bad-bound",
        "not_after is not a CPL timestamp",
        g,
        ik,
        keys=keyfile(entry(1, not_after="2026-03-01")),
        path=None,
    )
    rec_vec(
        "bom",
        "key file starts with a byte order mark",
        g,
        ik,
        keys=b"\xef\xbb\xbf" + KF1,
        path=None,
    )
    rec_vec(
        "duplicate-member",
        "key file with a duplicate member name",
        g,
        ik,
        keys=KF1.replace(
            b'"algorithm": "ed25519",', b'"algorithm": "ed25519", "algorithm": "ed25519",'
        ),
        path=None,
    )
    rec_vec("deep", "key file nesting depth 257", g, ik, keys=b"[" * 257 + b"]" * 257, path=None)
    rec_vec(
        "null-signer-id",
        "key file entry with signer_id null (a present member of the wrong type)",
        g,
        ik,
        keys=keyfile(entry(1, signer=False, signer_id=None)),
        path=None,
    )
    rec_vec(
        "nbsp-trailer",
        "key file followed by a NO-BREAK SPACE (U+00A0), not JSON whitespace",
        g,
        ik,
        keys=KF1 + "\u00a0".encode(),
        path=None,
    )
    rec_vec(
        "form-feed-prefix",
        "key file preceded by a form feed (U+000C), not JSON whitespace",
        g,
        ik,
        keys=b"\x0c" + KF1,
        path=None,
    )
    rec_vec(
        "before-parse",
        "precedence: key file before a record that is not JSON",
        b"{",
        ik,
        keys=b"[1]",
        path=None,
    )
    for enc in G.SMALL_ORDER_ENCODINGS:
        for hi in (0, 128):
            k = enc[:31] + bytes([enc[31] | hi])
            rec_vec(
                f"small-order-{k.hex()[:8]}-{k.hex()[-2:]}",
                "PEL 4.6 small-order table key " + k.hex(),
                g,
                ik,
                keys=keyfile(
                    {"key_id": P.key_id(k), "algorithm": "ed25519", "public_key": b64u(k)}
                ),
                path=None,
            )
    forged = forge_small_order()
    rec_vec(
        "forgery-small-order",
        "R = A = order-8 point, S = 0, k = 7 mod 8: OpenSSL accepts; " "the key cannot be loaded",
        forged,
        ik,
        keys=keyfile(
            {"key_id": P.key_id(ORDER8), "algorithm": "ed25519", "public_key": b64u(ORDER8)}
        ),
        path=None,
    )
    rec_vec(
        "forgery-small-order-untrusted",
        "the same forgery with the TEST 1 key file",
        forged,
        "unknown_key",
    )
    # ---- negatives: step 1
    rec_vec("not-utf8", "record bytes not UTF-8", b'{"cpl_version":"\xff"}', "invalid_json")
    rec_vec("bom", "record with a byte order mark", b"\xef\xbb\xbf" + text(g), "invalid_json")
    rec_vec("trailing-text", "two JSON texts", text(g) + b" {}", "invalid_json")
    rec_vec("truncated", "truncated record", text(g)[:-2], "invalid_json")
    d257 = text(finish(base(40, extensions={"x-acme-deep": 0})))
    d257 = d257.replace(b'"x-acme-deep": 0', b'"x-acme-deep": ' + b"[" * 255 + b"0" + b"]" * 255)
    rec_vec("depth-257", "record nesting depth 257", d257, "limit_exceeded", path="")
    gt = text(g)
    rec_vec(
        "record-id",
        "duplicate raw record_id member",
        gt.replace(b'"cpl_version": "0.2",', b'"cpl_version": "0.2", "cpl_version": "0.2",'),
        "duplicate_key",
        path="",
    )
    rec_vec(
        "temperature-nan",
        "NaN temperature",
        gt.replace(b'"temperature": 0.2', b'"temperature": NaN'),
        "number_not_finite",
    )
    rec_vec(
        "overflow",
        "temperature 1e400",
        gt.replace(b'"temperature": 0.2', b'"temperature": 1e400'),
        "number_not_finite",
    )
    rec_vec(
        "seed",
        "seed 2^53",
        gt.replace(b'"max_tokens": 512', b'"max_tokens": 512, "seed": 9007199254740992'),
        "integer_out_of_range",
    )
    rec_vec(
        "description",
        "lone surrogate in a string",
        text(at(base(41), "/transformation/description", "x")).replace(b'"x"', b'"\\udfff"'),
        "lone_surrogate",
    )
    # ---- negatives: step 2
    rec_vec(
        "v01",
        "cpl_version 0.1",
        finish(at(base(42), "/cpl_version", "0.1")),
        "unsupported_version",
        path="/cpl_version",
    )
    rec_vec(
        "number",
        "cpl_version as a number, also missing origin",
        finish(at(at(base(43), "/cpl_version", 0.2), "/origin", delete=True)),
        "unsupported_version",
        path="/cpl_version",
    )
    rec_vec(
        "producer-version",
        "origin.producer_version absent",
        finish(at(base(44), "/origin/producer_version", delete=True)),
        "missing_field",
        path="/origin/producer_version",
    )
    rec_vec(
        "input-refs",
        "input_refs absent",
        finish(at(base(45), "/input_refs", delete=True)),
        "missing_field",
        path="/input_refs",
    )
    sk = at(g, "/integrity/signature/key_id", delete=True)
    rec_vec(
        "key-id",
        "signature.key_id stripped",
        sk,
        "missing_field",
        path="/integrity/signature/key_id",
    )
    rec_vec(
        "before-unknown",
        "precedence: missing_field before unknown_field",
        finish(at(at(base(46), "/zzz", 1), "/origin/producer_id", delete=True)),
        "missing_field",
        path="/origin/producer_id",
    )
    ph = rehash(at(ua, "/integrity/parent_hashes", []))
    rec_vec(
        "parent-hashes",
        "v0.1 integrity.parent_hashes",
        ph,
        "unknown_field",
        path="/integrity/parent_hashes",
    )
    cc = at(g, "/integrity/signature/certificate_chain", [])
    rec_vec(
        "certificate-chain",
        "v0.1 signature.certificate_chain",
        cc,
        "unknown_field",
        path="/integrity/signature/certificate_chain",
    )
    rec_vec(
        "retroactive-extra",
        "unknown member in x-hcpl-retroactive",
        finish(at(retro, "/extensions/x-hcpl-retroactive/by", "me")),
        "unknown_field",
        path="/extensions/x-hcpl-retroactive/by",
    )
    rec_vec(
        "document-order",
        "two unknown members: the first in JCS order is reported",
        finish(at(at(base(47), "/origin/zz", 1), "/context", {"aa": 1})),
        "unknown_field",
        path="/context/aa",
    )
    inv = [
        ("record-id-uppercase", "/record_id", "cpl:550E8400-E29B-41D4-A716-446655440000"),
        ("producer-type", "/origin/producer_type", "robot"),
        ("environment-extension", "/origin/execution_environment", "x-acme-env"),
        ("temperature-range", "/transformation/parameters/temperature", 2.5),
        ("temperature-bool", "/transformation/parameters/temperature", True),
        ("top-k-negative", "/transformation/parameters/top_k", -1),
        ("max-tokens-zero", "/transformation/parameters/max_tokens", 0),
        ("seed-fraction", "/transformation/parameters/seed", 1.5),
        ("stop-sequences", "/transformation/parameters/stop_sequences", ["a", 1]),
        ("input-hash-uppercase", "/input_refs/0/hash", "sha256:" + "A" * 64),
        ("extensions-empty", "/extensions", {}),
        ("extension-name", "/extensions", {"x_bad": 1}),
        ("description-type", "/transformation/description", 7),
        ("input-refs-null", "/input_refs", None),
    ]
    for slug, pth, val in inv:
        want = pth + {"extension-name": "/x_bad", "stop-sequences": "/1"}.get(slug, "")
        rec_vec(
            slug,
            f"invalid_field at {pth}",
            finish(at(base(48), pth, val)),
            "invalid_field",
            path=want,
        )
    rec_vec(
        "signer-id-empty",
        "empty signer_id",
        at(finish(base(49)), "/integrity/signature/signer_id", ""),
        "invalid_field",
        path="/integrity/signature/signer_id",
    )
    rec_vec(
        "context-element",
        "context list element of the wrong type",
        finish(at(base(50), "/context", {"models_used": ["a", 2]})),
        "invalid_field",
        path="/context/models_used/1",
    )
    hm = copy.deepcopy(h)
    del hm["transformation"]["hash_key_id"]
    rec_vec(
        "hmac-without-key-id",
        "hmac-sha256 without hash_key_id",
        finish(hm),
        "invalid_field",
        path="/transformation/hash_key_id",
    )
    hs = at(s, "/transformation/hash_key_id", "k1")
    rec_vec(
        "key-id-in-sha256-mode",
        "hash_key_id with hash_alg sha256",
        finish(hs),
        "invalid_field",
        path="/transformation/hash_key_id",
    )
    hp = at(h, "/transformation/input_hash", P.prompt_hash("Summarize."))
    rec_vec(
        "sha256-prefix-in-hmac-mode",
        "sha256 prompt hash in hmac mode",
        finish(hp),
        "invalid_field",
        path="/transformation/input_hash",
    )
    rec_vec(
        "hash-alg",
        "unregistered hash_alg",
        finish(at(base(51), "/transformation/hash_alg", "sha384")),
        "invalid_field",
        path="/transformation/hash_alg",
    )
    rec_vec(
        "timestamp-token-short",
        "timestamp_token of 63 characters",
        at(g, "/integrity/signature/timestamp_token", "A" * 63),
        "invalid_field",
        path="/integrity/signature/timestamp_token",
    )
    rec_vec("top-level-array", "top-level value is not an object", b"[]", "invalid_field", path="")
    wf = finish(
        at(
            at(base(52, extensions={"x-acme-note": 1}), "/origin/producer_id", ""),
            "/cpl_version",
            "0.2",
        )
    )
    rec_vec(
        "with-warnings",
        "warnings are reported when step 2 fails",
        wf,
        "invalid_field",
        path="/origin/producer_id",
    )
    for slug, pth, val in (
        ("feb-30", "/timestamp_utc", "2026-02-30T00:00:00.000Z"),
        ("second-60", "/timestamp_utc", "2026-01-01T00:00:60.000Z"),
        ("no-millis", "/timestamp_utc", "2026-01-01T00:00:00Z"),
        ("offset", "/timestamp_utc", "2026-01-01T00:00:00.000+00:00"),
        ("recorded-at", "/extensions/x-hcpl-retroactive/recorded_at", "2026-13-01T00:00:00.000Z"),
    ):
        rec_vec(
            slug,
            f"invalid timestamp at {pth}",
            finish(at(retro, pth, val)),
            "invalid_timestamp",
            path=pth,
        )
    rec_vec(
        "signed-at",
        "signed_at hour 24",
        at(g, "/integrity/signature/signed_at", "2026-03-01T24:00:00.000Z"),
        "invalid_timestamp",
        path="/integrity/signature/signed_at",
    )
    d = base(53)
    r0 = d["input_refs"][0]
    r1 = {"ref_type": "document", "ref_id": "d", "hash": P.EMPTY_HASH}
    d["input_refs"] = [r0, r1, r1, r0]
    rec_vec(
        "xyyx",
        "input_refs pairs X, Y, Y, X: reported at /input_refs/2",
        finish(d),
        "duplicate_input_ref",
        path="/input_refs/2",
    )
    # ---- negatives: hashes
    rec_vec(
        "temperature",
        "parameters changed after hashing",
        rehash(at(g, "/transformation/parameters/temperature", 0.3)),
        "parameters_hash_mismatch",
        path="/transformation/parameters_hash",
    )
    rec_vec(
        "absent-parameters",
        "parameters absent but parameters_hash of {}",
        rehash(
            at(
                at(g, "/transformation/parameters", delete=True),
                "/transformation/parameters_hash",
                P.hash_bytes(b"{}"),
            )
        ),
        "parameters_hash_mismatch",
    )
    for slug, pth, val in (
        ("producer-id", "/origin/producer_id", "other"),
        ("input-hash", "/input_refs/0/hash", P.EMPTY_HASH),
        ("content-hash", "/integrity/content_hash", P.EMPTY_HASH),
        ("timestamp", "/timestamp_utc", "2026-03-01T12:00:00.001Z"),
        ("record-id", "/record_id", rid(999)),
        ("context", "/context", {"models_used": ["x"]}),
        ("extensions", "/extensions", {"x-acme-n": 1}),
    ):
        rec_vec(
            slug,
            f"signed field {pth} tampered",
            at(g, pth, val),
            "record_hash_mismatch",
            path="/integrity/record_hash",
        )
    rec_vec(
        "trailing-newline",
        "content with an added trailing newline",
        g,
        "content_hash_mismatch",
        content=content_of(1) + b"\n",
    )
    rec_vec(
        "bom-added",
        "content with a byte order mark",
        g,
        "content_hash_mismatch",
        content=b"\xef\xbb\xbf" + content_of(1),
    )
    rec_vec(
        "empty", "empty content against a non-empty hash", g, "content_hash_mismatch", content=b""
    )
    # ---- negatives: signature
    rec_vec(
        "unsigned",
        "unsigned record with require_signature",
        text(ua),
        "signature_missing",
        require_signature=True,
    )
    for alg in ("Ed25519", "ml-dsa-65", "ecdsa-p256"):
        rec_vec(
            alg.lower(),
            f"algorithm {alg}",
            at(g, "/integrity/signature/algorithm", alg),
            "unsupported_algorithm",
        )
    sv = g["integrity"]["signature"]["value"]
    for slug, val in (
        ("padding", sv + "=="),
        ("standard-alphabet", "+" + sv[1:]),
        ("short", sv[:-2]),
        ("empty", ""),
        ("trailing-bits", sv[:-1] + B64[B64.index(sv[-1]) | 1]),
    ):
        rec_vec(
            slug,
            f"signature value {slug}",
            at(g, "/integrity/signature/value", val),
            "malformed_signature",
        )
    rec_vec("no-trust-store", "signed record, no key file", g, "unknown_key", keys=None)
    rec_vec(
        "not-in-file",
        "key_id not in the key file",
        finish(base(54), key=3),
        "unknown_key",
        keys=KF12,
    )
    rec_vec(
        "swapped",
        "signer_id swapped",
        at(g, "/integrity/signature/signer_id", "mallory"),
        "signer_mismatch",
    )
    rec_vec(
        "expired",
        "signed_at after not_after",
        g,
        "key_outside_validity",
        keys=keyfile(entry(1, not_after="2026-03-01T12:00:00.499Z")),
    )
    rec_vec(
        "not-yet-valid",
        "signed_at before not_before",
        g,
        "key_outside_validity",
        keys=keyfile(entry(1, not_before="2026-03-01T12:00:00.501Z")),
    )
    si = "signature_invalid"
    rec_vec(
        "signed-at-changed",
        "signed_at changed (in the signing input)",
        at(g, "/integrity/signature/signed_at", "2026-03-01T12:00:00.501Z"),
        si,
    )
    rec_vec(
        "stale-after-rehash",
        "field tampered and record_hash recomputed",
        rehash(at(g, "/origin/producer_id", "other")),
        si,
    )
    raw = bytearray(G.b64url_decode(sv, 64))
    raw[10] ^= 1
    rec_vec(
        "bit-flip",
        "one bit of R flipped",
        at(g, "/integrity/signature/value", b64u(bytes(raw))),
        si,
    )
    s64 = G.b64url_decode(sv, 64)
    big = s64[:32] + (int.from_bytes(s64[32:], "little") + G.ED25519_L).to_bytes(32, "little")
    rec_vec(
        "s-plus-l", "S + L (S not less than L)", at(g, "/integrity/signature/value", b64u(big)), si
    )
    rec_vec(
        "non-canonical-r",
        "R not a canonical encoding",
        at(g, "/integrity/signature/value", b64u(NONCANON_R + s64[32:])),
        si,
    )
    rec_vec(
        "small-order-r",
        "R is the order-8 point, S = 0, trusted TEST 1 key",
        at(g, "/integrity/signature/value", b64u(ORDER8 + bytes(32))),
        si,
    )
    rec_vec(
        "wrong-key",
        "signed by TEST 2 but names TEST 1",
        at(finish(base(55), key=2), "/integrity/signature/key_id", kid(1)),
        si,
        keys=keyfile(entry(1, signer=False)),
    )
    rec_vec(
        "mixed-order",
        "mixed-order key, R of order 8: OpenSSL accepts, PEL 4.6 rejects",
        mixed_record(),
        si,
        keys=MIXED_KF,
    )
    tampered = at(g, "/integrity/signature/signed_at", "2026-03-01T12:00:00.501Z")
    rec_vec(
        "with-timestamp-token",
        "timestamp_token does not rescue an invalid signature",
        at(tampered, "/integrity/signature/timestamp_token", "B" * 96),
        si,
    )
    # retroactive-specific negatives
    rec_vec(
        "retroactive-no-recorded-at",
        "x-hcpl-retroactive without recorded_at",
        finish(at(retro, "/extensions/x-hcpl-retroactive/recorded_at", delete=True)),
        "missing_field",
        path="/extensions/x-hcpl-retroactive/recorded_at",
    )


# ---------------------------------------------------------------------------
# Chain vectors
# ---------------------------------------------------------------------------
def gen_chains() -> None:
    """Chain and bundle vectors (CPL 4.5, 5.4)."""
    r1 = finish(base(101))
    r2 = finish(base(102, (r1,)))
    r3 = finish(base(103, (r2,)))
    lin = [r1, r2, r3]
    # ---- positives
    chain_vec(
        "spec-example",
        "CPL 5.1 example bundle, PEL 5.1 key file",
        BUNDLE_TEXT.encode(),
        keys=KEYFILE_TEXT.encode(),
    )
    chain_vec(
        "spec-example-artifact",
        "CPL 5.1 example bundle with its artifact",
        BUNDLE_TEXT.encode(),
        keys=KEYFILE_TEXT.encode(),
        artifact=CONTENT_B,
    )
    chain_vec("single-root", "one-record bundle", bundle([r1]), artifact=content_of(101))
    chain_vec("linear-3", "three-record chain", bundle(lin), artifact=content_of(103))
    chain = [finish(base(200))]
    for i in range(1, 64):
        chain.append(finish(base(200 + i, (chain[-1],)), key=1 + i % 2))
    chain_vec("linear-64", "64-record chain signed by two keys", bundle(chain))
    top = finish(base(301))
    left, right = finish(base(302, (top,))), finish(base(303, (top,)))
    term = finish(base(304, (left, right)))
    chain_vec(
        "diamond",
        "diamond: root, two middles, terminal",
        bundle([top, left, right, term]),
        artifact=content_of(304),
    )
    chain_vec(
        "diamond-other-order", "any topological order is accepted", bundle([top, right, left, term])
    )
    l2, r2b = finish(base(305, (term,))), finish(base(306, (term, left)))
    chain_vec(
        "double-diamond",
        "two stacked diamonds with a skip edge",
        bundle([top, left, right, term, l2, r2b, finish(base(307, (l2, r2b)))]),
    )
    roots = [finish(base(400 + i)) for i in range(12)]
    chain_vec(
        "fan-in-12",
        "twelve roots composed into one record",
        bundle(roots + [finish(base(420, tuple(roots)))]),
    )
    old = finish(
        base(
            501,
            extensions={
                "x-hcpl-retroactive": {
                    "source": "git+board",
                    "recorded_at": "2026-03-05T00:00:00.000Z",
                }
            },
        )
    )
    mid = finish(base(502, (old,)))
    chain_vec(
        "retroactive-ancestor",
        "retroactive root below a live record",
        bundle([old, mid, finish(base(503, (mid,)))]),
    )
    twin_a = finish(base(601, integrity={"content_hash": P.hash_bytes(b"same")}))
    twin_b = finish(base(602, integrity={"content_hash": P.hash_bytes(b"same")}))
    chain_vec(
        "identical-content-siblings",
        "siblings with identical content are distinct",
        bundle([twin_a, twin_b, finish(base(603, (twin_a, twin_b)))]),
    )
    chain_vec(
        "informational-keys",
        "bundle.keys lists an untrusted key; it confers no trust",
        bundle(lin, keys=[entry(3), entry(1)]),
    )
    w = finish(base(701, extensions={"x-acme-note": "n"}))
    chain_vec(
        "record-warnings",
        "a record with an unknown extension warns, chain valid",
        bundle([w, finish(base(702, (w,)))]),
    )
    hm = base(801)
    hm["transformation"].update(
        hash_alg="hmac-sha256", hash_key_id="k1", input_hash=P.prompt_hash("q", HMAC_KEY)
    )
    chain_vec(
        "hmac-and-mixed-inputs",
        "keyed prompt hashes and non-CPL inputs",
        bundle([finish(hm), finish(base(802, (finish(hm),)))]),
    )
    chain_vec("pretty-printed", "pretty-printed bundle text", text(bundle(lin)))
    chain_vec(
        "limits-at-boundary",
        "max_records equal to the record count",
        bundle(lin),
        limits={"max_records": 3, "max_input_refs": 1},
    )
    chain_vec(
        "validity-window",
        "keys with validity windows",
        bundle(lin),
        keys=keyfile(
            entry(1, not_before="2026-01-01T00:00:00.000Z", not_after="2026-12-31T23:59:59.999Z")
        ),
    )
    # ---- negatives: 5.4
    b3 = bundle(lin)
    t3 = text(b3, None)
    chain_vec("garbage", "key file not JSON", t3, "invalid_key_file", keys=b"{", path=None)
    chain_vec(
        "small-order",
        "key file lists a small-order key; bundle also broken",
        b"[",
        "invalid_key_file",
        keys=keyfile(
            {"key_id": P.key_id(ORDER8), "algorithm": "ed25519", "public_key": b64u(ORDER8)}
        ),
        path=None,
    )
    chain_vec(
        "bundle-bytes",
        "bundle larger than max_bundle_bytes",
        t3,
        "limit_exceeded",
        limits={"max_bundle_bytes": 100},
        path="",
    )
    chain_vec(
        "bundle-depth",
        "record of depth 255 inside a bundle exceeds 256",
        bundle([finish(base(901, extensions={"x-acme-deep": json.loads("[" * 253 + "]" * 253)}))]),
        "limit_exceeded",
        path="",
    )
    chain_vec("bundle", "bundle is not JSON", t3[:-1], "invalid_json", path="")
    chain_vec("bundle-bom", "bundle with a byte order mark", b"\xef\xbb\xbf" + t3, "invalid_json")
    chain_vec(
        "subject",
        "duplicate subject member",
        t3.replace(b'"bundle_version":"0.2"', b'"bundle_version":"0.2","bundle_version":"0.2"'),
        "duplicate_key",
    )
    chain_vec(
        "nan",
        "NaN inside a record",
        t3.replace(b'"temperature":0.2', b'"temperature":NaN', 1),
        "number_not_finite",
    )
    chain_vec(
        "seed",
        "integer 2^53 inside a record",
        t3.replace(b'"max_tokens":512', b'"max_tokens":9007199254740992', 1),
        "integer_out_of_range",
    )
    chain_vec(
        "name",
        "lone surrogate in subject.name",
        t3.replace(b'"artifact.txt"', b'"\\ud800.txt"'),
        "lone_surrogate",
    )
    chain_vec("top-level-array", "top-level value is an array", b"[]", "invalid_bundle", path="")
    nb = copy.deepcopy(b3)
    del nb["bundle_version"]
    chain_vec(
        "absent", "bundle_version absent", nb, "unsupported_bundle_version", path="/bundle_version"
    )
    chain_vec(
        "v01",
        "bundle_version 0.1 with shape errors too",
        dict(bundle(lin), bundle_version="0.1", extra=1),
        "unsupported_bundle_version",
    )
    chain_vec(
        "number",
        "bundle_version as a number",
        dict(b3, bundle_version=0.2),
        "unsupported_bundle_version",
    )
    ib = "invalid_bundle"
    chain_vec("unknown-member", "unknown top-level member", dict(b3, zzz=1), ib, path="/zzz")
    chain_vec(
        "document-order",
        "several shape errors: first in document order",
        dict(b3, aaa=1, records=[]),
        ib,
        path="/aaa",
    )
    chain_vec(
        "subject-missing",
        "subject absent",
        {k: v for k, v in b3.items() if k != "subject"},
        ib,
        path="/subject",
    )
    chain_vec(
        "name-empty", "subject.name empty", at(b3, "/subject/name", ""), ib, path="/subject/name"
    )
    chain_vec(
        "content-hash",
        "subject.content_hash malformed",
        at(b3, "/subject/content_hash", "sha256:XYZ"),
        ib,
        path="/subject/content_hash",
    )
    chain_vec("records-empty", "records empty", dict(b3, records=[]), ib, path="/records")
    chain_vec(
        "record-not-object",
        "records element not an object",
        dict(b3, records=[r1, "x", r3]),
        ib,
        path="/records/1",
    )
    chain_vec("keys-not-array", "keys is an object", dict(b3, keys={}), ib, path="/keys")
    chain_vec(
        "keys-entry", "keys entry malformed", dict(b3, keys=[entry(1, extra=1)]), ib, path="/keys/0"
    )
    chain_vec(
        "keys-duplicate",
        "keys repeat a key_id: reported at the later entry",
        dict(b3, keys=[entry(1), entry(2), entry(1)]),
        ib,
        path="/keys/2",
    )
    # ---- negatives: 4.5
    le = "limit_exceeded"
    chain_vec(
        "max-records",
        "more records than max_records",
        b3,
        le,
        limits={"max_records": 2},
        path="/records",
    )
    chain_vec(
        "max-input-refs",
        "input_refs longer than max_input_refs",
        bundle([top, left, right, term]),
        le,
        limits={"max_input_refs": 1},
        path="/records/3/input_refs",
    )
    chain_vec(
        "max-record-bytes",
        "record JCS longer than max_record_bytes",
        b3,
        le,
        limits={"max_record_bytes": 600},
        path="/records/0",
    )
    chain_vec(
        "before-record-errors",
        "limits before per-record failures",
        bundle([at(r1, "/origin/producer_id", "x"), r2, r3]),
        le,
        limits={"max_records": 2},
    )
    chain_vec(
        "parent-rewritten",
        "a parent's metadata rewritten",
        bundle([at(r1, "/origin/producer_id", "other"), r2, r3]),
        "record_hash_mismatch",
        path="/records/0/integrity/record_hash",
    )
    chain_vec(
        "unsigned-mid-chain",
        "unsigned record mid-chain",
        bundle([r1, finish(base(102, (r1,)), key=None), r3]),
        "signature_missing",
        path="/records/1/integrity/signature",
    )
    u2 = finish(base(112, (r1,)), key=3)
    chain_vec(
        "untrusted-mid-chain",
        "record signed by an untrusted key mid-chain",
        bundle([r1, u2, finish(base(113, (u2,)))]),
        "unknown_key",
        path="/records/1/integrity/signature/key_id",
    )
    x2 = finish(base(122, (r1,)), key=2)
    chain_vec(
        "expired-mid-chain",
        "key expired before a mid-chain signature",
        bundle([r1, x2, finish(base(123, (x2,)))]),
        "key_outside_validity",
        keys=keyfile(entry(1), entry(2, not_after="2026-02-01T00:00:00.000Z")),
        path="/records/1/integrity/signature/signed_at",
    )
    chain_vec(
        "lowest-index",
        "two failing records: the lowest index is reported",
        bundle(
            [
                r1,
                at(r2, "/integrity/signature/signer_id", "mallory"),
                at(r3, "/origin/producer_id", "x"),
            ]
        ),
        "signer_mismatch",
        path="/records/1/integrity/signature/signer_id",
    )
    chain_vec(
        "forgery-in-chain",
        "mixed-order signature as a chain root",
        bundle([mixed_record()]),
        "signature_invalid",
        keys=MIXED_KF,
        path="/records/0/integrity/signature/value",
    )
    x = finish(base(131))
    y = finish(base(132))
    xp = finish(at(base(131), "/transformation/description", "second X"))
    yx = finish(at(base(132), "/transformation/description", "second Y"))
    chain_vec(
        "xyyx",
        "record_ids X, Y, Y, X: reported at index 2",
        bundle([x, y, yx, xp]),
        "duplicate_record_id",
        path="/records/2/record_id",
    )
    chain_vec(
        "before-missing",
        "duplicate_record_id before missing_ancestor",
        bundle([r1, r1, r3]),
        "duplicate_record_id",
        path="/records/1/record_id",
    )
    chain_vec(
        "dropped",
        "an ancestor dropped",
        bundle([r1, r3]),
        "missing_ancestor",
        path="/records/1/input_refs/0/ref_id",
    )
    fake = {"record_id": rid(141), "integrity": {"record_hash": P.EMPTY_HASH}}
    cy1 = finish(base(142, (fake,)))
    cy0 = finish(base(141, (cy1,)))
    chain_vec("two-cycle", "a 2-cycle", bundle([cy0, cy1]), "cycle_detected", path="/records")
    selfr = finish(
        base(143, ({"record_id": rid(143), "integrity": {"record_hash": P.EMPTY_HASH}},))
    )
    chain_vec("self-loop", "a self-reference", bundle([selfr]), "cycle_detected", path="/records")
    fake2 = {"record_id": rid(999), "integrity": {"record_hash": P.EMPTY_HASH}}
    chain_vec(
        "before-cycle",
        "missing_ancestor before cycle_detected",
        bundle([cy0, cy1, finish(base(144, (fake2, cy0)))]),
        "missing_ancestor",
        path="/records/2/input_refs/0/ref_id",
    )
    chain_vec(
        "before-hash",
        "cycle_detected before input_hash_mismatch (hashes are fake)",
        bundle([finish(base(145, (selfr,))), selfr]),
        "cycle_detected",
    )
    bad_ref = {"record_id": r1["record_id"], "integrity": {"record_hash": P.EMPTY_HASH}}
    s2 = finish(base(152, (bad_ref,)))
    chain_vec(
        "substituted",
        "an input hash substituted",
        bundle([r1, s2]),
        "input_hash_mismatch",
        path="/records/1/input_refs/0/hash",
    )
    chain_vec(
        "before-order",
        "input_hash_mismatch before not_topological",
        bundle([s2, r1]),
        "input_hash_mismatch",
        path="/records/0/input_refs/0/hash",
    )
    chain_vec(
        "child-first",
        "child before its parent",
        bundle([r2, r1, r3]),
        "not_topological",
        path="/records/0",
    )
    orphan = finish(base(161))
    chain_vec(
        "added",
        "an orphan record added",
        bundle([r1, orphan, r2, r3]),
        "orphan_record",
        path="/records/1",
    )
    chain_vec(
        "before-orphan",
        "not_topological before orphan_record",
        bundle([orphan, r2, r1, r3]),
        "not_topological",
        path="/records/1",
    )
    chain_vec(
        "before-subject",
        "orphan_record before subject_mismatch",
        bundle([orphan, r1, r2, r3], content_hash=P.EMPTY_HASH),
        "orphan_record",
    )
    chain_vec(
        "terminal",
        "subject.content_hash differs from the terminal record",
        bundle(lin, content_hash=P.hash_bytes(b"other")),
        "subject_mismatch",
        path="/subject/content_hash",
    )
    chain_vec(
        "before-artifact",
        "subject_mismatch before artifact_mismatch",
        bundle(lin, content_hash=P.hash_bytes(b"other")),
        "subject_mismatch",
        artifact=b"another",
    )
    chain_vec(
        "substituted",
        "the artifact substituted",
        b3,
        "artifact_mismatch",
        artifact=content_of(103) + b"\n",
        path="/subject/content_hash",
    )
    chain_vec(
        "empty-artifact", "empty artifact bytes are checked", b3, "artifact_mismatch", artifact=b""
    )


# ---------------------------------------------------------------------------
# Registered extensions: state transitions (CPL 3.11, 3.12)
# ---------------------------------------------------------------------------
LEASE_ID = "lease:7f3a"


def ident(ref_type: str, ref_id: str) -> dict[str, str]:
    """An identity-binding input reference (CPL 3.11): H of the UTF-8 ref_id."""
    return {"ref_type": ref_type, "ref_id": ref_id, "hash": P.hash_bytes(ref_id.encode())}


def transition_record(
    n: int,
    op: str,
    frm: str | None,
    to: str | None,
    seq: int | None,
    prev: dict[str, Any] | None = None,
    subject: tuple[str, str] = ("x-hcpl-lease", LEASE_ID),
    refs: list[dict[str, str]] | None = None,
) -> tuple[dict[str, Any], bytes]:
    """An unsigned, unhashed transition record n and its content bytes.

    The content is the JCS transition document of CPL 3.12; *prev*, when
    given, is the subject's previous transition, referenced first.
    """
    value: dict[str, Any] = {
        "subject_type": subject[0],
        "subject_id": subject[1],
        "from": frm,
        "to": to,
    }
    if seq is not None:
        value["sequence"] = seq
    doc = {"operation": op, **{k: value[k] for k in ("subject_type", "subject_id", "from", "to")}}
    doc["at"] = TS0
    content = P.canonicalize(doc)
    inputs: list[dict[str, str]] = []
    if prev is not None:
        inputs.append(
            {
                "ref_type": "cpl_record",
                "ref_id": prev["record_id"],
                "hash": prev["integrity"]["record_hash"],
            }
        )
    inputs.append(ident(*subject))
    inputs.extend(refs if refs is not None else [])
    rec = base(
        n,
        origin={
            "producer_type": "orchestrator",
            "producer_id": "lease-broker",
            "producer_version": "1.4.0",
            "execution_environment": "local",
        },
        input_refs=inputs,
        transformation={"operation": op, "description": f"lease {to or 'gone'}"},
        integrity={"content_hash": P.hash_bytes(content)},
        extensions={"x-hcpl-transition": value},
    )
    return rec, content


def gen_transitions() -> None:
    """Record and chain vectors for lifecycle operations, resource reference
    types and state transitions (CPL 3.11, 3.12)."""
    res = [ident("x-hcpl-capability", "capability:gpu-24g"), ident("x-hcpl-lane", "lane:vllm-8010")]
    g_raw, g_content = transition_record(301, "x-hcpl-grant", None, "granted", 1, refs=res)
    grant = finish(g_raw)
    r_raw, r_content = transition_record(302, "x-hcpl-renew", "granted", "granted", 2, grant)
    renew = finish(r_raw)
    e_raw, e_content = transition_record(303, "x-hcpl-release", "granted", None, 3, renew)
    release = finish(e_raw)
    # ---- record positives
    rec_vec(
        "transition-lease-grant",
        "x-hcpl-grant of a lease (subject, capability and lane references), signed, with its"
        " transition document as content",
        grant,
        content=g_content,
        require_signature=True,
    )
    rec_vec(
        "transition-lease-renew",
        "x-hcpl-renew chained to the grant by a cpl_record input",
        renew,
        content=r_content,
    )
    rec_vec(
        "transition-lease-release",
        "x-hcpl-release: the lease no longer exists (to is null)",
        release,
        content=e_content,
    )
    raw, _ = transition_record(304, "x-hcpl-renew", "granted", "granted", None)
    raw["input_refs"].insert(0, ident("x-hcpl-unresolved-record", grant["record_id"]))
    rec_vec(
        "transition-unresolved-previous",
        "previous transition named by x-hcpl-unresolved-record (no record_hash), no sequence",
        finish(raw),
    )
    for n, (op, rt, sid, frm, to) in enumerate(
        (
            ("x-hcpl-create", "x-hcpl-storage-object", "object:run-42/log", None, "open"),
            ("x-hcpl-attach", "x-hcpl-storage-object", "object:run-42/log", "open", "attached"),
            ("x-hcpl-update", "x-hcpl-storage-object", "object:run-42/log", "attached", "attached"),
            ("x-hcpl-retain", "x-hcpl-storage-object", "object:run-42/log", "attached", "retained"),
            ("x-hcpl-delete", "x-hcpl-storage-object", "object:run-42/log", "retained", None),
            ("x-hcpl-provision", "x-hcpl-capability", "capability:gpu-24g", None, "ready"),
            ("x-hcpl-advertise", "x-hcpl-capability", "capability:gpu-24g", "ready", "advertised"),
            ("x-hcpl-transition", "x-hcpl-capability", "capability:gpu-24g", "advertised", "ok"),
            ("x-hcpl-deny", "x-hcpl-lease", "lease:7f3b", None, "denied"),
            ("x-hcpl-expire", "x-hcpl-lease", "lease:7f3c", "granted", "expired"),
            ("x-hcpl-revoke", "x-hcpl-lease", "lease:7f3d", "granted", "revoked"),
            ("x-hcpl-evict", "x-hcpl-lease", "lease:7f3e", "granted", "evicted"),
        )
    ):
        raw, content = transition_record(310 + n, op, frm, to, None, subject=(rt, sid))
        rec_vec(
            f"lifecycle-{op[len('x-hcpl-'):]}",
            f"registered lifecycle operation {op} on an {rt} subject",
            finish(raw),
            content=content,
        )
    raw, _ = transition_record(330, "x-hcpl-transition", "a", "b", 1, subject=("document", "doc:1"))
    rec_vec(
        "transition-vocabulary-subject", "subject_type may be a vocabulary ref_type", finish(raw)
    )
    raw, _ = transition_record(331, "x-hcpl-update", "a", "b", 1)
    raw["extensions"]["x-hcpl-transition"]["sequence"] = 2.0
    rec_vec(
        "transition-sequence-integral-float", "sequence 2.0 is an integer (CPL 3.4)", finish(raw)
    )
    raw, _ = transition_record(332, "x-hcpl-update", "a", "b", 1)
    raw["extensions"]["x-acme-trace"] = {"id": 7}
    rec_vec(
        "transition-with-unknown-extension",
        "a registered and an unknown extension: only the unknown one warns",
        finish(raw),
    )
    # ---- record negatives
    t = "/extensions/x-hcpl-transition"

    def bad(slug: str, desc: str, code: str, path: str, edit: Any) -> None:
        raw, _ = transition_record(340, "x-hcpl-update", "a", "b", 1)
        edit(raw)
        rec_vec(f"transition-{slug}", desc, finish(raw), code, path=path)

    def setv(member: str, value: Any) -> Any:
        return lambda r: r["extensions"]["x-hcpl-transition"].__setitem__(member, value)

    def delv(member: str) -> Any:
        return lambda r: r["extensions"]["x-hcpl-transition"].pop(member)

    bad(
        "not-object",
        "x-hcpl-transition is not an object",
        "invalid_field",
        t,
        lambda r: r["extensions"].__setitem__("x-hcpl-transition", ["x-hcpl-lease", LEASE_ID]),
    )
    for member in ("subject_type", "subject_id", "from", "to"):
        bad(
            f"{member.replace('_', '-')}-missing",
            f"x-hcpl-transition without {member}",
            "missing_field",
            f"{t}/{member}",
            delv(member),
        )
    bad("actor", "unlisted member actor", "unknown_field", f"{t}/actor", setv("actor", "svc"))
    bad(
        "subject-type-bare",
        "subject_type lease is neither vocabulary nor EXT",
        "invalid_field",
        f"{t}/subject_type",
        setv("subject_type", "lease"),
    )
    bad(
        "subject-id-empty",
        "subject_id is empty",
        "invalid_field",
        f"{t}/subject_id",
        setv("subject_id", ""),
    )
    bad(
        "subject-not-referenced",
        "no input reference matches (subject_type, subject_id)",
        "invalid_field",
        f"{t}/subject_id",
        setv("subject_id", "lease:other"),
    )
    bad(
        "subject-type-mismatch",
        "the subject reference has another ref_type",
        "invalid_field",
        f"{t}/subject_id",
        setv("subject_type", "x-hcpl-capability"),
    )
    bad("from-empty", "from is an empty string", "invalid_field", f"{t}/from", setv("from", ""))
    bad("to-number", "to is a number", "invalid_field", f"{t}/to", setv("to", 3))
    bad("sequence-zero", "sequence 0", "invalid_field", f"{t}/sequence", setv("sequence", 0))
    bad(
        "sequence-fraction", "sequence 1.5", "invalid_field", f"{t}/sequence", setv("sequence", 1.5)
    )
    bad(
        "sequence-string",
        "sequence as a string",
        "invalid_field",
        f"{t}/sequence",
        setv("sequence", "1"),
    )

    def missing_and_bad(r: dict[str, Any]) -> None:
        r["extensions"]["x-hcpl-transition"].pop("to")
        r["extensions"]["x-hcpl-transition"]["from"] = ""

    bad(
        "before-invalid",
        "missing to and an invalid from: missing_field ranks first (CPL 6.3)",
        "missing_field",
        f"{t}/to",
        missing_and_bad,
    )
    # ---- chains
    chain_vec(
        "lease-lifecycle",
        "grant, renew and release of one lease, each chained to the previous transition",
        bundle([grant, renew, release], name="lease-7f3a.json"),
        keys=KF1,
    )
    raw, _ = transition_record(305, "x-hcpl-renew", "granted", "granted", None)
    raw["input_refs"].insert(0, ident("x-hcpl-unresolved-record", rid(9999)))
    lone = finish(raw)
    chain_vec(
        "unresolved-record-not-an-edge",
        "an x-hcpl-unresolved-record reference to an absent record is not an edge",
        bundle([lone], name="lease-7f3a.json"),
        keys=KF1,
    )


# ---------------------------------------------------------------------------
# Registered extensions: input relations and iterations (CPL 3.13)
# ---------------------------------------------------------------------------
def step(
    n: int,
    op: str,
    parents: tuple[dict[str, Any], ...],
    rels: dict[str, str] | None = None,
    it: tuple[str, int] | None = None,
) -> dict[str, Any]:
    """An unsigned, unhashed record n of a reviewed loop, with optional
    ``x-hcpl-relations`` (record_id to relation) and ``x-hcpl-iteration``."""
    ext: dict[str, Any] = {}
    if it is not None:
        ext["x-hcpl-iteration"] = {"loop_id": it[0], "iteration": it[1]}
    if rels is not None:
        ext["x-hcpl-relations"] = rels
    rec = base(n, parents, transformation={"operation": op})
    if ext:
        rec["extensions"] = ext
    return rec


def gen_relations() -> None:
    """Record and chain vectors for input relations and loop iterations
    (CPL 3.13): a plan, then three execute/review passes of one loop."""
    loop = "review-loop"
    plan = finish(step(401, "plan", ()))
    ex1 = finish(step(402, "generate", (plan,), it=(loop, 1)))
    rv1 = finish(step(403, "review", (ex1,), it=(loop, 1)))
    ex2 = finish(
        step(
            404,
            "generate",
            (plan, ex1, rv1),
            {ex1["record_id"]: "supersedes", rv1["record_id"]: "triggered_by"},
            (loop, 2),
        )
    )
    rv2 = finish(step(405, "review", (ex2,), it=(loop, 2)))
    ex3 = finish(
        step(
            406,
            "generate",
            (plan, ex2, rv2),
            {
                plan["record_id"]: "derived_from",
                ex2["record_id"]: "supersedes",
                rv2["record_id"]: "triggered_by",
            },
            (loop, 3),
        )
    )
    rv3 = finish(step(407, "review", (ex3,), it=(loop, 3)))
    pub = finish(step(408, "publish", (rv3, ex3), {rv3["record_id"]: "triggered_by"}))
    # ---- record positives
    rec_vec(
        "relations-loop-iteration",
        "second pass of a loop: supersedes the first execution, triggered by its rejecting"
        " review, plan implicitly derived_from",
        ex2,
        require_signature=True,
    )
    rec_vec("relations-explicit-derived-from", "every relation explicit", ex3)
    rec_vec("iteration-first-pass", "x-hcpl-iteration without relations", ex1)
    raw = step(409, "generate", (plan,), {plan["record_id"]: "x-acme-retry-of"})
    rec_vec("relations-extension-value", "a relation may be an extension value", finish(raw))
    raw = step(410, "generate", (plan,), it=(loop, 1))
    raw["extensions"]["x-hcpl-iteration"]["iteration"] = 4.0
    rec_vec("iteration-integral-float", "iteration 4.0 is an integer (CPL 3.4)", finish(raw))
    # ---- record negatives
    r = "/extensions/x-hcpl-relations"
    i = "/extensions/x-hcpl-iteration"
    plan_id = plan["record_id"]

    def bad(slug: str, desc: str, code: str, path: str, ext: dict[str, Any]) -> None:
        raw = step(420, "generate", (plan,))
        raw["input_refs"].append(
            {"ref_type": "tool_result", "ref_id": "search:q1", "hash": P.hash_bytes(b"[]")}
        )
        raw["extensions"] = ext
        rec_vec(slug, desc, finish(raw), code, path=path)

    bad(
        "relations-not-object",
        "relations is an array",
        "invalid_field",
        r,
        {"x-hcpl-relations": [plan_id]},
    )
    bad("relations-empty", "relations has no member", "invalid_field", r, {"x-hcpl-relations": {}})
    bad(
        "relations-not-a-parent",
        "member names a record that is not an input",
        "invalid_field",
        f"{r}/{rid(999)}",
        {"x-hcpl-relations": {plan_id: "derived_from", rid(999): "triggered_by"}},
    )
    bad(
        "relations-non-record-input",
        "member names a tool_result input, not a cpl_record one",
        "invalid_field",
        f"{r}/search:q1",
        {"x-hcpl-relations": {"search:q1": "triggered_by"}},
    )
    bad(
        "relations-bare-value",
        "relation parent is neither registered nor EXT",
        "invalid_field",
        f"{r}/{plan_id}",
        {"x-hcpl-relations": {plan_id: "parent"}},
    )
    bad(
        "relations-null-value",
        "relation null",
        "invalid_field",
        f"{r}/{plan_id}",
        {"x-hcpl-relations": {plan_id: None}},
    )
    bad(
        "relations-escaped-name",
        "a member name with / and ~ is reported RFC 6901-escaped",
        "invalid_field",
        f"{r}/a~1b~0c",
        {"x-hcpl-relations": {"a/b~c": "supersedes"}},
    )
    bad(
        "iteration-not-object", "iteration is a number", "invalid_field", i, {"x-hcpl-iteration": 2}
    )
    bad(
        "iteration-loop-id-missing",
        "x-hcpl-iteration without loop_id",
        "missing_field",
        f"{i}/loop_id",
        {"x-hcpl-iteration": {"iteration": 2}},
    )
    bad(
        "iteration-number-missing",
        "x-hcpl-iteration without iteration",
        "missing_field",
        f"{i}/iteration",
        {"x-hcpl-iteration": {"loop_id": loop}},
    )
    bad(
        "iteration-unknown-member",
        "unlisted member max",
        "unknown_field",
        f"{i}/max",
        {"x-hcpl-iteration": {"loop_id": loop, "iteration": 2, "max": 3}},
    )
    bad(
        "iteration-loop-id-empty",
        "loop_id empty",
        "invalid_field",
        f"{i}/loop_id",
        {"x-hcpl-iteration": {"loop_id": "", "iteration": 2}},
    )
    bad(
        "iteration-zero",
        "iteration 0",
        "invalid_field",
        f"{i}/iteration",
        {"x-hcpl-iteration": {"loop_id": loop, "iteration": 0}},
    )
    bad(
        "iteration-fraction",
        "iteration 1.5",
        "invalid_field",
        f"{i}/iteration",
        {"x-hcpl-iteration": {"loop_id": loop, "iteration": 1.5}},
    )
    bad(
        "iteration-before-relations",
        "an invalid iteration and an invalid relation: document order puts"
        " x-hcpl-iteration first (CPL 6.2)",
        "invalid_field",
        f"{i}/iteration",
        {
            "x-hcpl-relations": {plan_id: "parent"},
            "x-hcpl-iteration": {"loop_id": loop, "iteration": 0},
        },
    )
    # ---- chains
    chain_vec(
        "review-loop-relations",
        "plan and three execute/review passes of one loop, then publish: every relation"
        " is an edge, superseded iterations stay in the bundle",
        bundle([plan, ex1, rv1, ex2, rv2, ex3, rv3, pub], name="answer.txt"),
        keys=KF1,
    )
    raw = step(411, "generate", (plan,), {plan["record_id"]: "supersedes"})
    raw["input_refs"][0]["hash"] = P.hash_bytes(b"not the plan")
    chain_vec(
        "input-hash-mismatch-superseded-parent",
        "a supersedes parent is still hash-bound: a wrong hash fails linkage",
        bundle([plan, finish(raw)], name="answer.txt"),
        "input_hash_mismatch",
        keys=KF1,
        path="/records/1/input_refs/0/hash",
    )


# ---------------------------------------------------------------------------
# Registered extensions: profiles and profile negotiation (CPL 3.14, 4.5)
# ---------------------------------------------------------------------------
def profiled(n: int, prof: dict[str, Any], parents: tuple[dict[str, Any], ...] = ()) -> dict:
    """An unsigned, unhashed record n declaring the profile *prof*."""
    return base(n, parents, extensions={"x-hcpl-profile": prof})


def gen_profiles() -> None:
    """Record and chain vectors for the chained-only and digest-only profiles
    and their negotiation (CPL 3.14; PEL 5.2 step 6; CPL 4.5 step 2)."""
    chained = {"signing": "chained-only"}
    c1 = finish(profiled(501, chained), key=None)
    c2 = finish(profiled(502, chained, (c1,)), key=None)
    s3 = finish(base(503, (c2,)))
    declared_signed = finish(profiled(504, {"signing": "signed"}))
    stripped = copy.deepcopy(declared_signed)
    del stripped["integrity"]["signature"]
    withheld = finish(
        profiled(505, {"content": "digest-only", "content_reason": "policy"}), key=None
    )
    # ---- record positives
    rec_vec(
        "profile-chained-only",
        "chained-only record without a signature, signature not required: valid, unsigned",
        c1,
    )
    rec_vec(
        "profile-signed-declared",
        "a record that declares the signed profile and is signed",
        declared_signed,
        require_signature=True,
    )
    rec_vec(
        "profile-digest-only-withheld",
        "digest-only content, no content supplied (withheld by design)",
        withheld,
        keys=None,
    )
    rec_vec(
        "profile-digest-only-content-supplied",
        "digest-only content whose bytes are supplied anyway are checked",
        withheld,
        keys=None,
        content=content_of(505),
    )
    rec_vec(
        "profile-full-content",
        "content full and signing signed together",
        finish(profiled(506, {"signing": "signed", "content": "full"})),
        content=content_of(506),
    )
    # ---- record negatives
    p = "/extensions/x-hcpl-profile"
    rec_vec(
        "profile-chained-only-signature-required",
        "chained-only record under require_signature: refused by name",
        c1,
        "profile_not_accepted",
        require_signature=True,
        path=f"{p}/signing",
    )
    rec_vec(
        "profile-signed-stripped",
        "declares the signed profile, signature removed (record_hash unchanged):"
        " detected without require_signature",
        stripped,
        "signature_missing",
        path="/integrity/signature",
    )
    rec_vec(
        "profile-digest-only-wrong-content",
        "digest-only content: supplied bytes that do not match still fail",
        withheld,
        "content_hash_mismatch",
        keys=None,
        content=b"other",
        path="/integrity/content_hash",
    )
    signed_chained = finish(profiled(507, chained))
    rec_vec(
        "profile-chained-only-signed",
        "a chained-only record must not carry a signature",
        signed_chained,
        "invalid_field",
        path=f"{p}/signing",
    )
    for slug, desc, prof, code, path in (
        ("profile-not-object", "x-hcpl-profile is a string", "chained-only", "invalid_field", p),
        ("profile-empty", "x-hcpl-profile has no member", {}, "invalid_field", p),
        (
            "profile-signing-unknown",
            "signing none",
            {"signing": "none"},
            "invalid_field",
            f"{p}/signing",
        ),
        (
            "profile-content-unknown",
            "content redacted",
            {"content": "redacted"},
            "invalid_field",
            f"{p}/content",
        ),
        (
            "profile-reason-without-digest-only",
            "content_reason with full content",
            {"content": "full", "content_reason": "size"},
            "invalid_field",
            f"{p}/content_reason",
        ),
        (
            "profile-reason-empty",
            "content_reason empty",
            {"content": "digest-only", "content_reason": ""},
            "invalid_field",
            f"{p}/content_reason",
        ),
        (
            "profile-unknown-member",
            "unlisted member key_id",
            {"signing": "signed", "key_id": "k"},
            "unknown_field",
            f"{p}/key_id",
        ),
    ):
        raw = base(508, extensions={"x-hcpl-profile": prof})
        rec_vec(slug, desc, finish(raw, key=None), code, path=path)
    # ---- chains: negotiation
    lin = [c1, c2, s3]
    chain_vec(
        "profile-chained-only-accepted",
        "two chained-only records under a signed terminal; the verifier accepts"
        " chained-only: valid, the unsigned records are reported signed false",
        bundle(lin),
        accept_profiles=["chained-only"],
    )
    chain_vec(
        "profile-chained-only-default-verifier",
        "the same bundle under a verifier that accepts only signed records",
        bundle(lin),
        "profile_not_accepted",
        path="/records/0/extensions/x-hcpl-profile/signing",
    )
    chain_vec(
        "profile-signed-only-listed",
        "accept_profiles listing signed is the default",
        bundle(lin),
        "profile_not_accepted",
        accept_profiles=["signed"],
        path="/records/0/extensions/x-hcpl-profile/signing",
    )
    u1 = finish(base(509), key=None)
    u2 = finish(base(510, (u1,)))
    chain_vec(
        "profile-undeclared-not-downgraded",
        "accepting chained-only does not accept an unsigned record that did not declare it",
        bundle([u1, u2]),
        "signature_missing",
        accept_profiles=["chained-only"],
        path="/records/0/integrity/signature",
    )
    t = finish(base(511, (stripped,)))
    chain_vec(
        "profile-stripped-signature",
        "a declared-signed ancestor whose signature was removed, chained-only accepted",
        bundle([stripped, t]),
        "signature_missing",
        accept_profiles=["chained-only"],
        path="/records/0/integrity/signature",
    )
    w = finish(profiled(512, {"signing": "chained-only", "content": "digest-only"}), key=None)
    chain_vec(
        "profile-chained-digest-only-terminal",
        "a chained-only, digest-only terminal record: valid when chained-only is accepted",
        bundle([w]),
        accept_profiles=["chained-only"],
    )


def dump(obj: Any) -> bytes:
    """Serialize *obj* as deterministic pretty-printed ASCII JSON."""
    return (json.dumps(obj, indent=2) + "\n").encode("ascii")


def write(out: str) -> None:
    """Write the vector tree and MANIFEST.json under *out*."""
    if os.path.isdir(out):
        shutil.rmtree(out)
    counts: dict[str, int] = {}
    for vid, (kind, polarity, obj) in VECTORS.items():
        path = os.path.join(out, kind, polarity, vid + ".json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(dump(obj))
        key = f"{kind}/{polarity}"
        counts[key] = counts.get(key, 0) + 1
    vectors = []
    for vid in sorted(VECTORS):
        kind, polarity, obj = VECTORS[vid]
        rel = f"{kind}/{polarity}/{vid}.json"
        with open(os.path.join(out, rel), "rb") as fh:
            digest = P.hash_bytes(fh.read())
        vectors.append(
            {
                "id": vid,
                "kind": kind,
                "polarity": polarity,
                "path": rel,
                "sha256": digest,
            }
        )
    vectors.sort(key=lambda r: r["path"])
    manifest = {
        "corpus": "hornet-cpl-conformance",
        "cpl_version": "0.2",
        "generator": "test-vectors/generate.py",
        "counts": {k: counts[k] for k in sorted(counts)},
        "vectors": vectors,
    }
    with open(os.path.join(out, "MANIFEST.json"), "wb") as fh:
        fh.write(dump(manifest))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=os.path.join(HERE, "v0.2"), help="output directory")
    args = parser.parse_args()
    gen_pel()
    gen_records()
    gen_chains()
    gen_transitions()
    gen_relations()
    gen_profiles()
    write(args.out)
    counts: dict[str, int] = {}
    for kind, polarity, _ in VECTORS.values():
        key = f"{kind}/{polarity}"
        counts[key] = counts.get(key, 0) + 1
    print("wrote", len(VECTORS), "vectors to", args.out)
    for key in sorted(counts):
        print(f"  {key}: {counts[key]}")


if __name__ == "__main__":
    main()
