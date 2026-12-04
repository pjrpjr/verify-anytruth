"""Strict RFC 8785 JSON Canonicalization Scheme (JCS) implementation.

Implements:
- UTF-16 code unit lexicographical sorting of object property names (RFC 8785 §3.2.3)
- ECMAScript / IEEE-754 binary64 number serialization (RFC 8785 §3.2.2.3)
- Minimal UTF-8 string escaping with lowercase hex escapes for U+0000..U+001F (RFC 8785 §3.2.2.2)
- Zero insignificant whitespace (RFC 8785 §3.2.1)
- SHA-256 canonical digest helper
"""

from __future__ import annotations

import hashlib
import math
from typing import Any

_MAX_SAFE_INT = (1 << 53) - 1  # 9007199254740991

_STRING_ESCAPES: dict[int, str] = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def _serialize_string(value: str) -> str:
    """Serialize a JSON string per RFC 8785 Section 3.2.2.2."""
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"Lone surrogate U+{code:04X} is not valid in RFC 8785 JCS")
        escaped = _STRING_ESCAPES.get(code)
        if escaped is not None:
            out.append(escaped)
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _serialize_float(value: float) -> str:
    """Serialize an IEEE-754 double per ECMA-262 Number::toString / RFC 8785 §3.2.2.3."""
    if not math.isfinite(value):
        raise ValueError(f"Non-finite IEEE-754 number not permitted in JCS: {value!r}")
    if value == 0.0:
        return "0"

    negative = value < 0.0
    abs_val = -value if negative else value

    # Python's repr(float) uses David Gay's shortest round-trip dtoa algorithm,
    # matching ECMA-262 6.1.6.1.20 step 5 (shortest decimal representation).
    raw = repr(abs_val)
    if "e" in raw or "E" in raw:
        mantissa_str, exp_str = raw.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mantissa_str = raw
        exp = 0

    if "." in mantissa_str:
        int_part, frac_part = mantissa_str.split(".", 1)
        exp -= len(frac_part)
        combined = int_part + frac_part
    else:
        combined = mantissa_str

    # Strip leading zeros (e.g. "000123" from "0.00123") and trailing zeros
    stripped_leading = combined.lstrip("0")
    stripped_both = stripped_leading.rstrip("0")
    trailing_zeros = len(stripped_leading) - len(stripped_both)
    exp += trailing_zeros

    digits = stripped_both
    k = len(digits)
    n = exp + k  # 10^(n-1) <= abs_val < 10^n

    if k <= n <= 21:
        formatted = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        formatted = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        formatted = f"0.{'0' * (-n)}{digits}"
    else:
        e_val = n - 1
        e_sign = "+" if e_val >= 0 else "-"
        e_digits = str(abs(e_val))
        if k == 1:
            formatted = f"{digits}e{e_sign}{e_digits}"
        else:
            formatted = f"{digits[0]}.{digits[1:]}e{e_sign}{e_digits}"

    return f"-{formatted}" if negative else formatted


def _utf16_sort_key(key: str) -> bytes:
    """Return UTF-16BE bytes for RFC 8785 §3.2.3 UTF-16 code unit ordering."""
    for ch in key:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"Lone surrogate U+{code:04X} in object key is invalid in JCS")
    return key.encode("utf-16-be")


def _canonicalize_value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT:
            return str(value)
        return _serialize_float(float(value))
    if isinstance(value, float):
        return _serialize_float(value)
    if isinstance(value, str):
        return _serialize_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canonicalize_value(item) for item in value) + "]"
    if isinstance(value, dict):
        items: list[tuple[str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"JSON object keys must be strings, got {type(k).__name__}")
            items.append((k, v))
        items.sort(key=lambda pair: _utf16_sort_key(pair[0]))
        parts = [f"{_serialize_string(k)}:{_canonicalize_value(v)}" for k, v in items]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS serialization: {type(value).__name__}")


def canonicalize(obj: Any) -> str:
    """Serialize a JSON-compatible Python value into an RFC 8785 JCS string."""
    return _canonicalize_value(obj)


def canonicalize_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible Python value into UTF-8 RFC 8785 JCS bytes."""
    return canonicalize(obj).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    """Compute lowercase hex SHA-256 digest over RFC 8785 canonical UTF-8 bytes."""
    return hashlib.sha256(canonicalize_bytes(obj)).hexdigest()
