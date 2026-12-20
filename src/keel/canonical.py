"""RFC 8785-compatible canonical JSON and content digests (keel/v1)."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any


def _utf16_key(text: str) -> bytes:
    return text.encode("utf-16-be")


def _number(value: int | float) -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if not math.isfinite(value):
        raise ValueError("non-finite numbers are not valid JSON")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    magnitude = abs(value)
    text = repr(magnitude)
    if 1e-6 <= magnitude < 1e21:
        if "e" in text or "E" in text:
            from decimal import Decimal

            text = format(Decimal(text), "f")
        if text.endswith(".0"):
            text = text[:-2]
        if "." in text:
            text = text.rstrip("0").rstrip(".")
        return sign + text
    mantissa, exponent = text.lower().split("e", 1)
    if mantissa.endswith(".0"):
        mantissa = mantissa[:-2]
    exponent_value = int(exponent)
    sign_exp = "+" if exponent_value >= 0 else "-"
    return f"{sign}{mantissa}e{sign_exp}{abs(exponent_value)}"


def _string(value: str) -> str:
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda item: _utf16_key(item[0]))
        return "{" + ",".join(f"{_string(key)}:{canonical_json(val)}" for key, val in items) + "}"
    raise TypeError(f"cannot canonicalize {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")


def manifest_without_provenance(manifest: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in manifest.items() if key != "provenance"}


def digest_manifest(manifest: dict[str, Any]) -> str:
    """Return sha256:<hex> of the manifest without its top-level provenance."""
    raw = canonical_bytes(manifest_without_provenance(manifest))
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)
