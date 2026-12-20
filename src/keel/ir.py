"""Deterministic keel/v1 -> IR normalization."""

from __future__ import annotations

import copy
import hashlib
from typing import Any

from .canonical import canonical_bytes, digest_manifest

IR_VERSION = "v1"
GENERATOR_ID = "keelgen"
GENERATOR_VERSION = "0.1.0"


def _sorted_by_name(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted((copy.deepcopy(item) for item in items), key=lambda item: item["name"])


def build_ir(manifest: dict[str, Any]) -> dict[str, Any]:
    types: dict[str, Any] = {}
    for name in sorted(manifest.get("types", {}).keys()):
        types[name] = copy.deepcopy(manifest["types"][name])
    return {
        "ir": IR_VERSION,
        "manifest": digest_manifest(manifest),
        "id": manifest["id"],
        "name": manifest["name"],
        "version": manifest["version"],
        "summary": manifest["summary"],
        "types": types,
        "tools": _sorted_by_name(manifest.get("tools", [])),
        "actions": _sorted_by_name(manifest.get("actions", [])),
        "artifacts": _sorted_by_name(manifest.get("artifacts", [])),
        "capabilities": {
            name: copy.deepcopy(manifest.get("capabilities", {})[name])
            for name in sorted(manifest.get("capabilities", {}).keys())
        },
        "agent": copy.deepcopy(manifest.get("agent", {})),
        "policy": copy.deepcopy(manifest.get("policy", {})),
    }


def ir_digest(ir: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(ir)).hexdigest()


def resolve_type(ir: dict[str, Any], type_ref: Any) -> dict[str, Any]:
    if isinstance(type_ref, dict):
        return type_ref
    if isinstance(type_ref, str) and type_ref in ir["types"]:
        return ir["types"][type_ref]["schema"]
    primitive = {
        "string": {"type": "string"},
        "integer": {"type": "integer"},
        "number": {"type": "number"},
        "boolean": {"type": "boolean"},
        "array": {"type": "array"},
        "object": {"type": "object"},
        "json": {},
        "none": {"type": "null"},
    }
    return primitive.get(type_ref, {})
