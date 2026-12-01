"""
Canonical output is always accepted input (PEL 2.2 rule 4, 2.3, 2.4).

JCS writes every double of magnitude above 2**53-1 and below 1e21 as an
integer literal, and rule 4 rejects such a literal. So rule 4 applies to the
parsed value: ``1e16`` or ``9007199254740992.0`` is ``integer_out_of_range``
at parse time, at the value level and in the canonicalizer, and no SDK can
emit a record whose own JCS bytes fail verification (PEL 2.3: a round-tripped
record "still verifies").
"""

from __future__ import annotations

import pytest

from hornet_cpl import CPLEmitter, pel
from hornet_cpl.signing import PELError
from hornet_cpl.validator import check_value, parse_strict, validate_record, validate_record_bytes

#: Integral doubles whose canonical form is an out-of-range integer literal
#: (every finite double of magnitude above 2^53-1 and below 1e21 is integral).
OUT_OF_RANGE = [
    "[9007199254740992.0,1e16]",
    '{"n":1e16}',
    "[-1e20]",
    "[1.5e16]",
    "[9.999999999999999e20]",
    "[9007199254740991.5]",
]

#: Accepted documents at the edges of the range.
IN_RANGE = [
    "[9007199254740991.0]",
    "[-9007199254740991e0]",
    "[1e21]",
    "[4503599627370495.5]",
    "[0.5]",
]


def _emit(provider_specific: dict[str, object]) -> dict[str, object]:
    record = CPLEmitter("local").emit(
        producer_type="local_llm",
        producer_id="m",
        operation="generate",
        content="out",
        parameters={"provider_specific": provider_specific},
    )
    return record.to_dict()


@pytest.mark.parametrize("text", IN_RANGE)
def test_canonical_output_reparses(text: str) -> None:
    canonical = pel.canonicalize(parse_strict(text))
    assert pel.canonicalize(parse_strict(canonical)) == canonical


@pytest.mark.parametrize("text", OUT_OF_RANGE)
def test_integral_double_out_of_range_is_rejected(text: str) -> None:
    with pytest.raises(PELError) as info:
        parse_strict(text)
    assert info.value.code == "integer_out_of_range"


@pytest.mark.parametrize("value", [1e16, -1e20, 9007199254740992.0, 9.999999999999999e20])
def test_value_level_rules_match_text(value: float) -> None:
    assert check_value({"n": value}) == "integer_out_of_range"
    with pytest.raises(ValueError):
        pel.canonicalize({"n": value})


def test_emitted_record_verifies_from_its_jcs() -> None:
    record = _emit({"n": 9007199254740991.0})
    assert validate_record_bytes(pel.canonicalize(record)).valid


def test_emitter_refuses_integral_double_out_of_range() -> None:
    with pytest.raises(ValueError):
        _emit({"n": 1e16})


def test_value_and_text_validation_agree() -> None:
    # The same record as a value holding the float 1e16 and as text holding
    # the token 1e16 gets the same report (the TypeScript and Rust SDKs too).
    record = _emit({"n": 1})
    text = pel.canonicalize(record).replace(b'{"n":1}', b'{"n":1e16}')
    record["transformation"]["parameters"]["provider_specific"]["n"] = 1e16  # type: ignore[index]
    by_value = validate_record(record)
    assert by_value.error_code == "integer_out_of_range"
    assert validate_record_bytes(text).to_dict() == by_value.to_dict()
