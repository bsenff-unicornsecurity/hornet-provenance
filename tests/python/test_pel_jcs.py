import math
from typing import Any

import pytest
from hornet_cpl.pel import canonicalize


def c(v: Any) -> str:
    return canonicalize(v).decode("utf-8")


def test_numbers() -> None:
    assert (
        c([1.0, 1e21, 1e15, 1e-7, 0.000001, -0.0, 5e-324, 0.1 + 0.2, 123.456, 2e-3, 4.5, -1.5e300])
        == "[1,1e+21,1000000000000000,1e-7,0.000001,0,5e-324,0.30000000000000004,123.456,0.002,4.5,-1.5e+300]"
    )


@pytest.mark.parametrize("value", [1e16, -1e20, 9007199254740992.0, 9.999999999999999e20])
def test_integral_double_out_of_range(value: float) -> None:
    # JCS would write it as an integer literal outside +/-(2**53-1) (PEL 2.2 rule 4).
    with pytest.raises(ValueError):
        canonicalize([value])


def test_key_order_utf16() -> None:
    v = {
        "\u20ac": 1,
        "\r": 2,
        "\u00f6": 3,
        "\U0001f600": 4,
        "\ufb33": 5,
        "a": {"z": None, "b": [True, False]},
    }
    assert (
        c(v)
        == '{"\\r":2,"a":{"b":[true,false],"z":null},"\u00f6":3,"\u20ac":1,"\U0001f600":4,"\ufb33":5}'
    )


def test_string_escapes() -> None:
    assert c('\u000f\n\t"\\\u2028/') == '"\\u000f\\n\\t\\"\\\\\u2028/"'


def test_bool_not_int() -> None:
    assert c({"a": True, "b": 1}) == '{"a":true,"b":1}'


@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf, 2**53, -(2**53)])
def test_rejects_bad_numbers(bad: float) -> None:
    with pytest.raises(ValueError):
        canonicalize({"x": bad})


def test_rejects_lone_surrogate() -> None:
    with pytest.raises(ValueError):
        canonicalize({"x": "\ud800"})


def test_rejects_non_str_key() -> None:
    with pytest.raises(TypeError):
        canonicalize({1: "a"})


def test_returns_bytes_utf8() -> None:
    assert canonicalize({"k": "\u00e9"}) == '{"k":"\u00e9"}'.encode("utf-8")
