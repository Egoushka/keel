"""Convert validator messages into structured agent diagnostics."""

from __future__ import annotations

from typing import Any

_RULES: list[tuple[str, str]] = [
    ("missing required field", "keel.missing_field"),
    ("unknown field", "keel.unknown_field"),
    ("duplicate", "keel.duplicate_name"),
    ("undefined capability alias", "keel.unknown_capability"),
    ("unknown type reference", "keel.unknown_type"),
    ("unknown tool or action", "keel.unknown_reference"),
    ("unknown event", "keel.unknown_event"),
    ("must be relative", "keel.invalid_path"),
    ("must not contain '..'", "keel.invalid_path"),
    ("path must be", "keel.invalid_path"),
    ("digest", "keel.invalid_digest"),
    ("signature", "keel.invalid_signature"),
    ("base64url", "keel.invalid_signature"),
    ("must be SemVer", "keel.invalid_version"),
    ("must be an absolute URI", "keel.invalid_uri"),
    ("must be a positive", "keel.invalid_number"),
    ("must not be empty", "keel.invalid_schema"),
    ("must be 'v1'", "keel.unsupported_version"),
    ("must be a JSON object", "keel.invalid_json"),
]


def _code_for(message: str) -> str:
    lowered = message.lower()
    for needle, code in _RULES:
        if needle.lower() in lowered:
            return code
    return "keel.invalid_manifest"


def diagnostics_from_errors(errors: list[str], file: str = "keel.json") -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for raw in errors:
        message = raw.strip()
        if not message:
            continue
        code = _code_for(message)
        key = (code, message)
        if key in seen:
            continue
        seen.add(key)
        diagnostics.append(
            {
                "code": code,
                "severity": "error",
                "message": message,
                "file": file,
            }
        )
    return diagnostics
