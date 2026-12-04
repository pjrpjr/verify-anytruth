"""RFC 8785 JSON Canonicalization Scheme (JCS) tests including Appendix B vectors."""

from __future__ import annotations

import json
import math

import pytest

from verify_anytruth.canonical import canonical_sha256, canonicalize, canonicalize_bytes


def test_rfc8785_appendix_b_sorting_utf16_code_units() -> None:
    """RFC 8785 Section 3.2.3 & Appendix B UTF-16 code unit key sorting vector."""
    # Supplementary plane U+1F600 encodes in UTF-16 as 0xD83D 0xDE00,
    # which MUST sort BEFORE U+FB33 (0xFB33) in UTF-16 code unit order!
    obj = {
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "1": "One",
        "\u0080": "Control",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "\U0001f600": "Emoji: Grinning Face",
        "\u00f6": "Latin Small Letter O With Diaeresis",
    }
    expected = (
        '{"\\r":"Carriage Return",'
        '"1":"One",'
        '"\u0080":"Control",'
        '"\u00f6":"Latin Small Letter O With Diaeresis",'
        '"\u20ac":"Euro Sign",'
        '"\U0001f600":"Emoji: Grinning Face",'
        '"\ufb33":"Hebrew Letter Dalet With Dagesh"}'
    )
    assert canonicalize(obj) == expected


def test_rfc8785_appendix_b_numbers() -> None:
    """RFC 8785 Appendix B IEEE-754 / ECMAScript number serialization vectors."""
    vectors: list[tuple[int | float, str]] = [
        (0.0, "0"),
        (-0.0, "0"),
        (5e-324, "5e-324"),
        (1e-6, "0.000001"),
        (1e-7, "1e-7"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (1.0, "1"),
        (4.50, "4.5"),
        (2e-3, "0.002"),
        (0.000000000000000000000000001, "1e-27"),
        (333333333.33333329, "333333333.3333333"),
        (1e30, "1e+30"),
        (-1e-7, "-1e-7"),
        (-1e21, "-1e+21"),
        (9007199254740991, "9007199254740991"),
        (-9007199254740991, "-9007199254740991"),
    ]
    for val, expected in vectors:
        assert canonicalize(val) == expected, f"Failed for {val!r}"


def test_rfc8785_appendix_b_structure_vector() -> None:
    """RFC 8785 Section 3.2.2.3 & Appendix B combined structure test."""
    raw = json.loads(
        """
        {
          "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
          "string": "\\u20ac$\\u000F\\u000aA'\\u0042\\u0022\\u005c\\\\\\/",
          "literals": [null, true, false]
        }
        """
    )
    expected = (
        '{"literals":[null,true,false],'
        '"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
        '"string":"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\/"}'
    )
    assert canonicalize(raw) == expected


def test_rfc8785_rejects_non_finite_and_surrogates() -> None:
    with pytest.raises(ValueError):
        canonicalize(math.nan)
    with pytest.raises(ValueError):
        canonicalize(math.inf)
    with pytest.raises(ValueError):
        canonicalize(-math.inf)
    with pytest.raises(ValueError):
        canonicalize("\ud800")
    with pytest.raises(ValueError):
        canonicalize({"\udfff": 1})


def test_canonical_sha256_deterministic_across_key_order() -> None:
    a = {"z": [1, 2.0, True], "a": {"k2": "v", "k1": -0.0}}
    b = {"a": {"k1": 0, "k2": "v"}, "z": [1.0, 2, True]}
    assert canonicalize_bytes(a) == canonicalize_bytes(b)
    assert canonical_sha256(a) == canonical_sha256(b)
    assert len(canonical_sha256(a)) == 64
