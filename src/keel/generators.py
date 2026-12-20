"""Deterministic code generation from the keel/v1 typed IR."""

from __future__ import annotations

import copy
import json
import re
from typing import Any

from .canonical import canonical_json
from .ir import GENERATOR_ID, GENERATOR_VERSION, build_ir, ir_digest

LANGUAGES = ("typescript", "python", "rust", "csharp", "go")
TARGETS = (
    "map",
    "types",
    "clients",
    "mocks",
    "cli",
    "mcp",
    "tests",
    "docs",
    "evals",
    "forms",
    "storage",
)
DEFAULT_TARGETS = [target for target in TARGETS if target != "storage"]
DEFAULT_LANGUAGES = ["typescript", "python"]
PRIMITIVE_SCHEMAS: dict[str, Any] = {
    "string": {"type": "string"},
    "integer": {"type": "integer"},
    "number": {"type": "number"},
    "boolean": {"type": "boolean"},
    "array": {"type": "array"},
    "object": {"type": "object"},
    "json": {},
    "none": {"type": "null"},
}
_TS_IDENT = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
_PY_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RUST_KEYWORDS = {
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn",
    "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
    "return", "self", "Self", "static", "struct", "super", "trait", "true", "type", "unsafe",
    "use", "where", "while", "async", "await", "dyn", "abstract", "become", "box", "do",
    "final", "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try",
}
_PY_KEYWORDS = {
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
    "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
    "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return",
    "try", "while", "with", "yield",
}
_CS_KEYWORDS = {
    "abstract", "as", "base", "bool", "break", "byte", "case", "catch", "char", "checked",
    "class", "const", "continue", "decimal", "default", "delegate", "do", "double", "else",
    "enum", "event", "explicit", "extern", "false", "finally", "fixed", "float", "for",
    "foreach", "goto", "if", "implicit", "in", "int", "interface", "internal", "is", "lock",
    "long", "namespace", "new", "null", "object", "operator", "out", "override", "params",
    "private", "protected", "public", "readonly", "ref", "return", "sbyte", "sealed", "short",
    "sizeof", "stackalloc", "static", "string", "struct", "switch", "this", "throw", "true",
    "try", "typeof", "uint", "ulong", "unchecked", "unsafe", "ushort", "using", "virtual",
    "void", "volatile", "while",
}


def _json_text(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def _header(ir_hash: str, comment: str = "//") -> str:
    return (
        f"{comment} @generated keel {GENERATOR_ID} {GENERATOR_VERSION} "
        f"from {ir_hash}\n"
    )


def _generated_by(ir_hash: str) -> dict[str, str]:
    return {"generator": GENERATOR_ID, "version": GENERATOR_VERSION, "ir": ir_hash}


def _ref_name(ref: str) -> str | None:
    for prefix in ("#/$defs/", "#/definitions/"):
        if ref.startswith(prefix):
            return ref[len(prefix) :]
    return None


def _schema_for_ref(ir: dict[str, Any], type_ref: Any) -> Any:
    if isinstance(type_ref, str):
        if type_ref in ir["types"]:
            return ir["types"][type_ref]["schema"]
        if type_ref in PRIMITIVE_SCHEMAS:
            return PRIMITIVE_SCHEMAS[type_ref]
        return {}
    if isinstance(type_ref, dict):
        return type_ref
    return {}


def _collect_refs(value: Any, out: set[str]) -> None:
    if isinstance(value, dict):
        ref = value.get("$ref")
        if isinstance(ref, str):
            name = _ref_name(ref)
            if name:
                out.add(name)
        for key, item in value.items():
            if key == "$ref":
                continue
            _collect_refs(item, out)
    elif isinstance(value, list):
        for item in value:
            _collect_refs(item, out)


def _standalone_schema(ir: dict[str, Any], schema: Any) -> Any:
    if isinstance(schema, bool):
        return schema
    if not isinstance(schema, dict):
        return {}
    result = copy.deepcopy(schema)
    existing = result.get("$defs") if isinstance(result.get("$defs"), dict) else {}
    closure: set[str] = set()
    pending: list[str] = sorted(_refs_in(result))
    while pending:
        name = pending.pop()
        if name in closure:
            continue
        node = existing.get(name)
        if node is None and name in ir["types"]:
            node = ir["types"][name]["schema"]
        if node is None:
            continue
        closure.add(name)
        pending.extend(sorted(_refs_in(node)))
    if closure:
        defs = dict(existing)
        for name in sorted(closure):
            if name not in defs and name in ir["types"]:
                defs[name] = copy.deepcopy(ir["types"][name]["schema"])
        result["$defs"] = defs
    return result


def _refs_in(value: Any) -> set[str]:
    refs: set[str] = set()
    _collect_refs(value, refs)
    return refs


def _schema_types(schema: dict[str, Any]) -> list[str]:
    declared = schema.get("type")
    if isinstance(declared, list):
        return [str(item) for item in declared]
    if isinstance(declared, str):
        return [declared]
    if "properties" in schema or "additionalProperties" in schema:
        return ["object"]
    if "items" in schema:
        return ["array"]
    return []


def _json_literal(value: Any) -> str:
    return canonical_json(value)


def _js_key(name: str) -> str:
    return name if _TS_IDENT.match(name) else json.dumps(name)


# --- TypeScript -----------------------------------------------------------


def ts_type(ir: dict[str, Any], schema: Any, depth: int = 0) -> str:
    if depth > 12:
        return "unknown"
    if schema is True:
        return "unknown"
    if schema is False:
        return "never"
    if not isinstance(schema, dict):
        return "unknown"
    if "$ref" in schema and isinstance(schema["$ref"], str):
        name = _ref_name(schema["$ref"])
        return name if name and name in ir["types"] else "unknown"
    if "const" in schema:
        return _json_literal(schema["const"])
    if isinstance(schema.get("enum"), list):
        variants = [_json_literal(item) for item in schema["enum"]]
        return " | ".join(variants) if variants else "never"
    for union_key in ("oneOf", "anyOf"):
        if isinstance(schema.get(union_key), list) and schema[union_key]:
            parts = [ts_type(ir, item, depth + 1) for item in schema[union_key]]
            return " | ".join(dict.fromkeys(parts))
    if isinstance(schema.get("allOf"), list) and schema["allOf"]:
        parts = [ts_type(ir, item, depth + 1) for item in schema["allOf"]]
        unique = list(dict.fromkeys(parts))
        return " & ".join(f"({part})" if "|" in part else part for part in unique)
    types = _schema_types(schema)
    if len(types) > 1:
        return " | ".join(
            ts_type(ir, {**schema, "type": item}, depth + 1) for item in types
        )
    kind = types[0] if types else ""
    if kind == "object" or (not kind and "properties" in schema):
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        required = set(schema.get("required") or [])
        if props:
            members = []
            for name in sorted(props):
                prop = props[name] if isinstance(props[name], dict) else {}
                optional = "" if name in required else "?"
                members.append(f"{_js_key(name)}{optional}: {ts_type(ir, prop, depth + 1)};")
            obj = "{ " + " ".join(members) + " }"
            additional = schema.get("additionalProperties")
            if additional is True:
                return f"({obj} & Record<string, unknown>)"
            if isinstance(additional, dict):
                return f"({obj} & Record<string, {ts_type(ir, additional, depth + 1)}>)"
            return obj
        additional = schema.get("additionalProperties")
        if additional is False:
            return "Record<string, never>"
        if isinstance(additional, dict):
            return f"Record<string, {ts_type(ir, additional, depth + 1)}>"
        return "Record<string, unknown>"
    if kind == "array":
        items = schema.get("items")
        if items is None:
            return "unknown[]"
        return f"Array<{ts_type(ir, items, depth + 1)}>"
    return {
        "string": "string",
        "integer": "number",
        "number": "number",
        "boolean": "boolean",
        "null": "null",
    }.get(kind, "unknown")


def _ts_interface_members(ir: dict[str, Any], schema: dict[str, Any]) -> list[str] | None:
    if not isinstance(schema, dict) or "$ref" in schema:
        return None
    if any(key in schema for key in ("oneOf", "anyOf", "allOf", "enum", "const")):
        return None
    types = _schema_types(schema)
    if types != ["object"]:
        return None
    props = schema.get("properties")
    additional = schema.get("additionalProperties")
    if not isinstance(props, dict) or not props:
        return None
    if additional is not False:
        return None
    required = set(schema.get("required") or [])
    lines: list[str] = []
    for name in sorted(props):
        prop = props[name] if isinstance(props[name], dict) else {}
        description = prop.get("description")
        if isinstance(description, str) and description:
            lines.append(f"  /** {description.replace('*/', '* /')} */")
        optional = "" if name in required else "?"
        lines.append(f"  {_js_key(name)}{optional}: {ts_type(ir, prop, 1)};")
    return lines


def _ts_ref(ir: dict[str, Any], ref: Any) -> str:
    if isinstance(ref, str):
        if ref in ir["types"]:
            return ref
        return ts_type(ir, _schema_for_ref(ir, ref))
    return ts_type(ir, ref)


def gen_typescript_types(ir: dict[str, Any], ir_hash: str) -> str:
    lines = [_header(ir_hash).rstrip(), "", "/* eslint-disable */", ""]
    for name in sorted(ir["types"]):
        definition = ir["types"][name]
        schema = definition.get("schema")
        description = definition.get("description") or (
            schema.get("description") if isinstance(schema, dict) else None
        )
        if isinstance(description, str) and description:
            lines.append(f"/** {description.replace('*/', '* /')} */")
        members = _ts_interface_members(ir, schema) if isinstance(schema, dict) else None
        if members is not None:
            lines.append(f"export interface {name} {{")
            lines.extend(members)
            lines.append("}")
        else:
            lines.append(f"export type {name} = {ts_type(ir, schema)};")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# --- Python ---------------------------------------------------------------


def py_type(ir: dict[str, Any], schema: Any, depth: int = 0) -> str:
    if depth > 12:
        return "Any"
    if schema is True or not isinstance(schema, dict):
        return "Any"
    if schema is False:
        return "Never" if False else "Any"
    if "$ref" in schema and isinstance(schema["$ref"], str):
        name = _ref_name(schema["$ref"])
        return name if name and name in ir["types"] else "Any"
    if "const" in schema:
        value = schema["const"]
        if isinstance(value, (str, int, float, bool)) or value is None:
            return f"Literal[{value!r}]"
        return "Any"
    if isinstance(schema.get("enum"), list):
        values = schema["enum"]
        if values and all(isinstance(v, (str, int, bool)) or v is None for v in values):
            return "Literal[" + ", ".join(repr(v) for v in values) + "]"
        return "Any"
    for union_key in ("oneOf", "anyOf"):
        if isinstance(schema.get(union_key), list) and schema[union_key]:
            parts = [py_type(ir, item, depth + 1) for item in schema[union_key]]
            return " | ".join(dict.fromkeys(parts))
    if isinstance(schema.get("allOf"), list) and schema["allOf"]:
        merged: dict[str, Any] = {"type": "object", "properties": {}, "required": []}
        for item in schema["allOf"]:
            resolved = item
            if isinstance(item, dict) and "$ref" in item:
                name = _ref_name(str(item["$ref"]))
                if name and name in ir["types"]:
                    resolved = ir["types"][name]["schema"]
            if isinstance(resolved, dict):
                props = resolved.get("properties")
                if isinstance(props, dict):
                    merged["properties"].update(props)
                    merged["required"].extend(resolved.get("required") or [])
        if merged["properties"]:
            return "dict[str, Any]"
        return "Any"
    types = _schema_types(schema)
    if len(types) > 1:
        parts = [py_type(ir, {**schema, "type": item}, depth + 1) for item in types]
        return " | ".join(dict.fromkeys(parts))
    kind = types[0] if types else ""
    if kind == "object" or (not kind and "properties" in schema):
        props = schema.get("properties")
        additional = schema.get("additionalProperties")
        if isinstance(props, dict) and props:
            return "dict[str, Any]"
        if isinstance(additional, dict):
            return f"dict[str, {py_type(ir, additional, depth + 1)}]"
        return "dict[str, Any]"
    if kind == "array":
        items = schema.get("items")
        return f"list[{py_type(ir, items, depth + 1)}]" if items is not None else "list[Any]"
    return {
        "string": "str",
        "integer": "int",
        "number": "float",
        "boolean": "bool",
        "null": "None",
    }.get(kind, "Any")


def _py_typed_dict_entry(
    ir: dict[str, Any], schema: dict[str, Any]
) -> str | None:
    if not isinstance(schema, dict) or "$ref" in schema:
        return None
    if any(key in schema for key in ("oneOf", "anyOf", "allOf", "enum", "const")):
        return None
    if _schema_types(schema) != ["object"]:
        return None
    props = schema.get("properties")
    if not isinstance(props, dict) or not props:
        return None
    required = set(schema.get("required") or [])
    lines = []
    for name in sorted(props):
        prop = props[name] if isinstance(props[name], dict) else {}
        value_type = py_type(ir, prop, 1)
        if name not in required:
            value_type = f"NotRequired[{value_type}]"
        lines.append(f"        {name!r}: {value_type},")
    return "\n".join(lines)


def gen_python_types(ir: dict[str, Any], ir_hash: str) -> str:
    lines = [
        _header(ir_hash, "#").rstrip(),
        "",
        "from __future__ import annotations",
        "",
        "from typing import Any, Literal, NotRequired, TypedDict",
        "",
        "",
    ]
    for name in sorted(ir["types"]):
        definition = ir["types"][name]
        schema = definition.get("schema")
        description = definition.get("description") or (
            schema.get("description") if isinstance(schema, dict) else None
        )
        if isinstance(description, str) and description:
            lines.append(f"# {description}")
        entry = _py_typed_dict_entry(ir, schema) if isinstance(schema, dict) else None
        if entry is not None:
            lines.extend([f"{name} = TypedDict(", f'    "{name}",', "    {", entry, "    },", ")"])
        else:
            lines.append(f"{name} = {py_type(ir, schema)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# --- Rust -----------------------------------------------------------------


def _snake(name: str) -> str:
    step = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    step = re.sub(r"[^A-Za-z0-9_]+", "_", step).lower()
    step = re.sub(r"_+", "_", step).strip("_")
    if not step:
        step = "field"
    if step[0].isdigit():
        step = "_" + step
    if step in _RUST_KEYWORDS:
        step += "_"
    return step


def rust_type(ir: dict[str, Any], schema: Any, depth: int = 0, optional: bool = False) -> str:
    def base_type() -> str:
        if depth > 12:
            return "serde_json::Value"
        if schema is True or not isinstance(schema, dict):
            return "serde_json::Value"
        if schema is False:
            return "serde_json::Value"
        if "$ref" in schema and isinstance(schema["$ref"], str):
            name = _ref_name(schema["$ref"])
            return name if name and name in ir["types"] else "serde_json::Value"
        if "const" in schema or isinstance(schema.get("enum"), list):
            values = schema.get("enum")
            if isinstance(values, list) and values and all(isinstance(v, str) for v in values):
                return "String"
            return "serde_json::Value"
        for union_key in ("oneOf", "anyOf"):
            if isinstance(schema.get(union_key), list) and schema[union_key]:
                options = schema[union_key]
                nullable = any(isinstance(o, dict) and o.get("type") == "null" for o in options)
                non_null = [
                    o for o in options if not (isinstance(o, dict) and o.get("type") == "null")
                ]
                if nullable and len(non_null) == 1:
                    return rust_type(ir, non_null[0], depth + 1, True)
                return "serde_json::Value"
        if isinstance(schema.get("allOf"), list) and schema["allOf"]:
            return "serde_json::Value"
        types = _schema_types(schema)
        if "null" in types and len(types) > 1:
            rest = {**schema, "type": [t for t in types if t != "null"]}
            return rust_type(ir, rest, depth + 1, True)
        if len(types) > 1:
            return "serde_json::Value"
        kind = types[0] if types else ""
        if kind == "object" or (not kind and "properties" in schema):
            return "serde_json::Value"
        if kind == "array":
            items = schema.get("items")
            inner = rust_type(ir, items, depth + 1) if items is not None else "serde_json::Value"
            return f"Vec<{inner}>"
        return {
            "string": "String",
            "integer": "i64",
            "number": "f64",
            "boolean": "bool",
            "null": "()",
        }.get(kind, "serde_json::Value")

    result = base_type()
    if optional and not result.startswith("Option<"):
        return f"Option<{result}>"
    return result


def _rust_struct_fields(ir: dict[str, Any], schema: dict[str, Any]) -> list[str] | None:
    if not isinstance(schema, dict) or "$ref" in schema:
        return None
    if any(key in schema for key in ("oneOf", "anyOf", "allOf", "enum", "const")):
        return None
    if _schema_types(schema) != ["object"]:
        return None
    props = schema.get("properties")
    if not isinstance(props, dict) or not props:
        return None
    required = set(schema.get("required") or [])
    taken: set[str] = set()
    lines: list[str] = []
    for name in sorted(props):
        prop = props[name] if isinstance(props[name], dict) else {}
        field_name = _snake(name)
        if field_name in taken:
            index = 2
            while f"{field_name}_{index}" in taken:
                index += 1
            field_name = f"{field_name}_{index}"
        taken.add(field_name)
        optional = name not in required
        rust_ty = rust_type(ir, prop, 1, optional)
        lines.append(f'    #[serde(rename = "{name}")]')
        if optional:
            lines.append('    #[serde(default, skip_serializing_if = "Option::is_none")]')
        lines.append(f"    pub {field_name}: {rust_ty},")
    return lines


def gen_rust_types(ir: dict[str, Any], ir_hash: str) -> str:
    lines = [
        _header(ir_hash).rstrip(),
        "",
        "#![allow(dead_code, clippy::all)]",
        "",
        "use serde::{Deserialize, Serialize};",
        "",
    ]
    body: list[str] = []
    for name in sorted(ir["types"]):
        schema = ir["types"][name].get("schema")
        description = ir["types"][name].get("description")
        if isinstance(description, str) and description:
            body.extend([f"/// {description}", ""])
        fields = _rust_struct_fields(ir, schema) if isinstance(schema, dict) else None
        if fields is not None:
            body.extend(
                [
                    "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]",
                    f"pub struct {name} {{",
                    *fields,
                    "}",
                    "",
                ]
            )
            continue
        if (
            isinstance(schema, dict)
            and isinstance(schema.get("enum"), list)
            and schema["enum"]
            and all(isinstance(v, str) and v for v in schema["enum"])
        ):
            variants = []
            taken: set[str] = set()
            for value in schema["enum"]:
                parts = [p for p in re.split(r"[^A-Za-z0-9]+", value) if p]
                variant = "".join(p[0].upper() + p[1:] for p in parts) or "Empty"
                if variant[0].isdigit():
                    variant = "V" + variant
                base = variant
                index = 2
                while variant in taken:
                    variant = f"{base}{index}"
                    index += 1
                taken.add(variant)
                variants.append(f'    #[serde(rename = "{value}")]')
                variants.append(f"    {variant},")
            body.extend(
                [
                    "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]",
                    f"pub enum {name} {{",
                    *variants,
                    "}",
                    "",
                ]
            )
            continue
        body.append(f"pub type {name} = {rust_type(ir, schema)};")
        body.append("")
    return "\n".join(lines + body).rstrip() + "\n"


# --- C# -------------------------------------------------------------------


def _pascal_ident(name: str) -> str:
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", name) if part]
    if not parts:
        return "P"
    value = "".join(part[0].upper() + part[1:] for part in parts)
    if value[0].isdigit():
        value = "P" + value
    if value in _CS_KEYWORDS:
        value = "@" + value
    return value


def cs_type(ir: dict[str, Any], schema: Any, depth: int = 0, optional: bool = False) -> str:
    def base() -> str:
        if depth > 12 or schema is True or not isinstance(schema, dict) or schema is False:
            return "System.Text.Json.JsonElement"
        if "$ref" in schema and isinstance(schema["$ref"], str):
            name = _ref_name(schema["$ref"])
            return name if name and name in ir["types"] else "System.Text.Json.JsonElement"
        if "const" in schema or isinstance(schema.get("enum"), list):
            return "string"
        for union_key in ("oneOf", "anyOf"):
            if isinstance(schema.get(union_key), list) and schema[union_key]:
                options = schema[union_key]
                nullable = any(isinstance(o, dict) and o.get("type") == "null" for o in options)
                non_null = [
                    o for o in options if not (isinstance(o, dict) and o.get("type") == "null")
                ]
                if nullable and len(non_null) == 1:
                    inner = cs_type(ir, non_null[0], depth + 1, False)
                    return f"{inner}?"
                return "System.Text.Json.JsonElement"
        if isinstance(schema.get("allOf"), list) and schema["allOf"]:
            return "System.Text.Json.JsonElement"
        types = _schema_types(schema)
        if "null" in types and len(types) > 1:
            rest = {**schema, "type": [t for t in types if t != "null"]}
            return cs_type(ir, rest, depth + 1, True)
        if len(types) > 1:
            return "System.Text.Json.JsonElement"
        kind = types[0] if types else ""
        if kind == "object" or (not kind and "properties" in schema):
            props = schema.get("properties")
            additional = schema.get("additionalProperties")
            if isinstance(props, dict) and props:
                return "System.Text.Json.JsonElement"
            if isinstance(additional, dict):
                return f"Dictionary<string, {cs_type(ir, additional, depth + 1)}>"
            return "Dictionary<string, System.Text.Json.JsonElement>"
        if kind == "array":
            items = schema.get("items")
            inner = cs_type(ir, items, depth + 1) if items is not None else "System.Text.Json.JsonElement"
            return f"List<{inner}>"
        value = {
            "string": "string",
            "integer": "long",
            "number": "double",
            "boolean": "bool",
            "null": "object",
        }.get(kind, "System.Text.Json.JsonElement")
        return value

    value = base()
    if optional:
        if value == "string":
            return "string?"
        if value.endswith("?"):
            return value
        if value in {"long", "double", "bool"}:
            return f"{value}?"
        if value.startswith(("List<", "Dictionary<")):
            return f"{value}?"
        return f"{value}?"
    return value


def _cs_record_members(ir: dict[str, Any], schema: dict[str, Any]) -> list[str] | None:
    if not isinstance(schema, dict) or "$ref" in schema:
        return None
    if any(key in schema for key in ("oneOf", "anyOf", "allOf", "enum", "const")):
        return None
    if _schema_types(schema) != ["object"]:
        return None
    props = schema.get("properties")
    if not isinstance(props, dict) or not props:
        return None
    required = set(schema.get("required") or [])
    taken: set[str] = set()
    lines: list[str] = []
    for name in sorted(props):
        prop = props[name] if isinstance(props[name], dict) else {}
        member = _pascal_ident(name)
        if member in taken:
            index = 2
            while f"{member}{index}" in taken:
                index += 1
            member = f"{member}{index}"
        taken.add(member)
        optional = name not in required
        cs_ty = cs_type(ir, prop, 1, optional)
        lines.append(f'    [JsonPropertyName("{name}")]')
        if optional:
            lines.append(f"    public {cs_ty} {member} {{ get; init; }}")
        else:
            lines.append(f"    public required {cs_ty} {member} {{ get; init; }}")
    return lines


def gen_csharp_types(ir: dict[str, Any], ir_hash: str) -> str:
    lines = [
        _header(ir_hash).rstrip(),
        "",
        "#nullable enable",
        "",
        "using System.Collections.Generic;",
        "using System.Text.Json.Serialization;",
        "",
        "namespace Keel.Generated;",
        "",
    ]
    for name in sorted(ir["types"]):
        definition = ir["types"][name]
        schema = definition.get("schema")
        description = definition.get("description")
        if isinstance(description, str) and description:
            lines.extend([f"/// <summary>{description}</summary>"])
        members = _cs_record_members(ir, schema) if isinstance(schema, dict) else None
        if members is not None:
            lines.extend(
                [
                    f"public sealed record {name}",
                    "{",
                    *members,
                    "}",
                    "",
                ]
            )
            continue
        if (
            isinstance(schema, dict)
            and isinstance(schema.get("enum"), list)
            and schema["enum"]
            and all(isinstance(v, str) and v for v in schema["enum"])
        ):
            variants = []
            taken: set[str] = set()
            for value in schema["enum"]:
                variant = _pascal_ident(value)
                if variant in taken:
                    index = 2
                    while f"{variant}{index}" in taken:
                        index += 1
                    variant = f"{variant}{index}"
                taken.add(variant)
                variants.append(f"    {variant},")
            lines.extend(
                [
                    "[JsonConverter(typeof(JsonStringEnumConverter))]",
                    f"public enum {name}",
                    "{",
                    *variants,
                    "}",
                    "",
                ]
            )
            continue
        lines.extend([f"public sealed record {name}({cs_type(ir, schema)} Value);", ""])
    return "\n".join(lines).rstrip() + "\n"


# --- Go -------------------------------------------------------------------


def go_type(ir: dict[str, Any], schema: Any, depth: int = 0) -> str:
    if depth > 12 or schema is True or not isinstance(schema, dict) or schema is False:
        return "any"
    if "$ref" in schema and isinstance(schema["$ref"], str):
        name = _ref_name(schema["$ref"])
        return name if name and name in ir["types"] else "any"
    if "const" in schema or isinstance(schema.get("enum"), list):
        return "string"
    for union_key in ("oneOf", "anyOf"):
        if isinstance(schema.get(union_key), list) and schema[union_key]:
            options = schema[union_key]
            non_null = [
                o for o in options if not (isinstance(o, dict) and o.get("type") == "null")
            ]
            if len(non_null) == 1 and len(options) == 2:
                return go_type(ir, non_null[0], depth + 1)
            return "any"
    if isinstance(schema.get("allOf"), list) and schema["allOf"]:
        return "any"
    types = _schema_types(schema)
    if len(types) > 1:
        return "any"
    kind = types[0] if types else ""
    if kind == "object" or (not kind and "properties" in schema):
        props = schema.get("properties")
        additional = schema.get("additionalProperties")
        if isinstance(props, dict) and props:
            return "map[string]any"
        if isinstance(additional, dict):
            return f"map[string]{go_type(ir, additional, depth + 1)}"
        return "map[string]any"
    if kind == "array":
        items = schema.get("items")
        return f"[]{go_type(ir, items, depth + 1)}" if items is not None else "[]any"
    return {
        "string": "string",
        "integer": "int64",
        "number": "float64",
        "boolean": "bool",
        "null": "any",
    }.get(kind, "any")


def _go_struct_fields(ir: dict[str, Any], schema: dict[str, Any]) -> list[str] | None:
    if not isinstance(schema, dict) or "$ref" in schema:
        return None
    if any(key in schema for key in ("oneOf", "anyOf", "allOf", "enum", "const")):
        return None
    if _schema_types(schema) != ["object"]:
        return None
    props = schema.get("properties")
    if not isinstance(props, dict) or not props:
        return None
    required = set(schema.get("required") or [])
    taken: set[str] = set()
    lines: list[str] = []
    for name in sorted(props):
        prop = props[name] if isinstance(props[name], dict) else {}
        field = _pascal_ident(name)
        if field in taken:
            index = 2
            while f"{field}{index}" in taken:
                index += 1
            field = f"{field}{index}"
        taken.add(field)
        optional = name not in required
        ty = go_type(ir, prop, 1)
        if optional and not ty.startswith(("[]", "map[", "*")):
            ty = "*" + ty
        tag = f'json:"{name},omitempty"' if optional else f'json:"{name}"'
        lines.append(f"\t{field} {ty} `{tag}`")
    return lines


def gen_go_types(ir: dict[str, Any], ir_hash: str) -> str:
    lines = [_header(ir_hash).rstrip(), "", "package keel", ""]
    for name in sorted(ir["types"]):
        definition = ir["types"][name]
        schema = definition.get("schema")
        description = definition.get("description")
        if isinstance(description, str) and description:
            lines.append(f"// {description}")
        fields = _go_struct_fields(ir, schema) if isinstance(schema, dict) else None
        if fields is not None:
            lines.extend([f"type {name} struct {{", *fields, "}"])
        else:
            lines.append(f"type {name} = {go_type(ir, schema)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# --- Clients --------------------------------------------------------------


def _tool_schema_paths(tool_name: str) -> tuple[str, str]:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", tool_name)
    return f"schemas/tools/{safe}.input.json", f"schemas/tools/{safe}.output.json"


def _ts_method(name: str) -> str:
    value = re.sub(r"[^A-Za-z0-9_$]", "_", name)
    if not value or value[0].isdigit():
        value = "_" + value
    if value in {"constructor", "call", "bind", "apply"}:
        value = "tool_" + value
    return value


def _py_method(name: str) -> str:
    value = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if not value or value[0].isdigit():
        value = "_" + value
    if value in _PY_KEYWORDS:
        value = value + "_"
    return value


def gen_typescript_client(ir: dict[str, Any], ir_hash: str) -> str:
    named_refs: set[str] = set()
    for tool in ir["tools"]:
        for key in ("input", "output"):
            ref = tool.get(key)
            if isinstance(ref, str) and ref in ir["types"]:
                named_refs.add(ref)
            elif isinstance(ref, dict):
                _collect_refs(ref, named_refs)
    lines = [_header(ir_hash).rstrip(), "", "/* eslint-disable */", ""]
    if named_refs:
        lines.append(
            "import type { "
            + ", ".join(sorted(named_refs))
            + ' } from "./types";'
        )
        lines.append("")
    lines.extend(
        [
            "export interface KeelTransport {",
            "  call(tool: string, input: unknown): Promise<unknown>;",
            "}",
            "",
            "export interface KeelBinding {",
            "  readonly kind: string;",
            "  readonly [key: string]: unknown;",
            "}",
            "",
        ]
    )
    used_methods: set[str] = set()
    methods: list[str] = []
    bindings_map: list[str] = []
    for tool in ir["tools"]:
        name = tool["name"]
        method = _ts_method(name)
        if method in used_methods:
            index = 2
            while f"{method}_{index}" in used_methods:
                index += 1
            method = f"{method}_{index}"
        used_methods.add(method)
        input_type = _ts_ref(ir, tool.get("input"))
        output_type = _ts_ref(ir, tool.get("output"))
        methods.extend(
            [
                f"  /** {tool.get('summary', '')} */",
                f"  async {method}(input: {input_type}): Promise<{output_type}> {{",
                f'    return (await this.transport.call("{name}", input)) as {output_type};',
                "  }",
                "",
            ]
        )
        binding_values = ", ".join(_json_literal(binding) for binding in tool.get("bindings", []))
        bindings_map.append(f'  "{name}": [{binding_values}],')
    lines.extend(
        [
            "export const toolBindings: Readonly<Record<string, readonly KeelBinding[]>> = {",
            *bindings_map,
            "};",
            "",
            "export class KeelClient {",
            "  constructor(private readonly transport: KeelTransport) {}",
            "",
            *methods,
            "}",
            "",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"


def gen_python_client(ir: dict[str, Any], ir_hash: str) -> str:
    named_refs: set[str] = set()
    for tool in ir["tools"]:
        for key in ("input", "output"):
            ref = tool.get(key)
            if isinstance(ref, str) and ref in ir["types"]:
                named_refs.add(ref)
            elif isinstance(ref, dict):
                _collect_refs(ref, named_refs)
    lines = [
        _header(ir_hash, "#").rstrip(),
        "",
        "from __future__ import annotations",
        "",
        "from typing import Any, Protocol",
        "",
    ]
    if named_refs:
        lines.extend(
            [
                "try:",
                "    from .keel_types import " + ", ".join(sorted(named_refs)),
                "except ImportError:  # standalone module import",
                "    from keel_types import " + ", ".join(sorted(named_refs)),
                "",
            ]
        )
    lines.extend(
        [
            "",
            "class KeelTransport(Protocol):",
            "    def call(self, tool: str, data: dict[str, Any]) -> Any: ...",
            "",
            "",
            "class KeelClient:",
            "    def __init__(self, transport: KeelTransport) -> None:",
            "        self.transport = transport",
            "",
        ]
    )
    used_methods: set[str] = set()
    for tool in ir["tools"]:
        name = tool["name"]
        method = _py_method(name)
        if method in used_methods:
            index = 2
            while f"{method}_{index}" in used_methods:
                index += 1
            method = f"{method}_{index}"
        used_methods.add(method)
        input_ref = tool.get("input")
        output_ref = tool.get("output")
        if isinstance(input_ref, str) and input_ref in ir["types"]:
            input_type = input_ref
        else:
            input_type = py_type(ir, _schema_for_ref(ir, input_ref))
        if isinstance(output_ref, str) and output_ref in ir["types"]:
            output_type = output_ref
        else:
            output_type = py_type(ir, _schema_for_ref(ir, output_ref))
        lines.extend(
            [
                f"    def {method}(self, data: {input_type}) -> {output_type}:",
                f"        return self.transport.call({name!r}, data)",
                "",
            ]
        )
    lines.extend(
        [
            "BINDINGS: dict[str, list[dict[str, Any]]] = {",
            *[
                f"    {tool['name']!r}: {tool.get('bindings', [])!r},"
                for tool in ir["tools"]
            ],
            "}",
            "",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"


# --- Mocks, tests, docs ---------------------------------------------------


def sample_schema(ir: dict[str, Any], schema: Any, depth: int = 0) -> Any:
    if depth > 10 or not isinstance(schema, dict):
        return None
    if "$ref" in schema and isinstance(schema["$ref"], str):
        name = _ref_name(schema["$ref"])
        if name and name in ir["types"]:
            return sample_schema(ir, ir["types"][name]["schema"], depth + 1)
        return None
    if "examples" in schema and isinstance(schema["examples"], list) and schema["examples"]:
        return copy.deepcopy(schema["examples"][0])
    if "default" in schema:
        return copy.deepcopy(schema["default"])
    if "const" in schema:
        return copy.deepcopy(schema["const"])
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return copy.deepcopy(schema["enum"][0])
    for union_key in ("oneOf", "anyOf"):
        if isinstance(schema.get(union_key), list) and schema[union_key]:
            return sample_schema(ir, schema[union_key][0], depth + 1)
    if isinstance(schema.get("allOf"), list) and schema["allOf"]:
        samples = [sample_schema(ir, item, depth + 1) for item in schema["allOf"]]
        if all(isinstance(item, dict) for item in samples):
            merged: dict[str, Any] = {}
            for item in samples:
                merged.update(item)
            return merged
        return samples[0] if samples else None
    types = _schema_types(schema)
    if "null" in types and len(types) > 1:
        types = [item for item in types if item != "null"]
    if len(types) > 1:
        return sample_schema(ir, {**schema, "type": types[0]}, depth + 1)
    kind = types[0] if types else ""
    if kind == "object" or (not kind and "properties" in schema):
        props = schema.get("properties")
        if isinstance(props, dict) and props:
            return {
                name: sample_schema(ir, prop if isinstance(prop, dict) else {}, depth + 1)
                for name, prop in sorted(props.items())
            }
        additional = schema.get("additionalProperties")
        if isinstance(additional, dict):
            return {}
        return {}
    if kind == "array":
        minimum = schema.get("minItems") if isinstance(schema.get("minItems"), int) else 0
        if minimum > 0:
            return [
                sample_schema(ir, schema.get("items", {}), depth + 1)
                for _ in range(minimum)
            ]
        return []
    if kind == "string":
        fmt = schema.get("format")
        pattern = schema.get("pattern")
        if pattern == "^sha256:[0-9a-f]{64}$":
            return "sha256:" + "0" * 64
        if fmt == "date-time":
            return "1970-01-01T00:00:00Z"
        if fmt == "date":
            return "1970-01-01"
        if fmt in {"uri", "url"}:
            return "https://example.org/"
        if fmt == "email":
            return "user@example.org"
        min_length = schema.get("minLength") if isinstance(schema.get("minLength"), int) else 0
        return "x" * min_length if min_length > 0 else "string"
    if kind == "integer":
        if isinstance(schema.get("exclusiveMinimum"), (int, float)):
            return int(schema["exclusiveMinimum"]) + 1
        if isinstance(schema.get("minimum"), (int, float)):
            return int(schema["minimum"])
        return 0
    if kind == "number":
        if isinstance(schema.get("exclusiveMinimum"), (int, float)):
            return float(schema["exclusiveMinimum"]) + 1.0
        if isinstance(schema.get("minimum"), (int, float)):
            return float(schema["minimum"])
        return 0.0
    if kind == "boolean":
        return False
    return None


def _tool_mock(ir: dict[str, Any], tool: dict[str, Any]) -> dict[str, Any]:
    examples = tool.get("examples")
    input_value = None
    output_value = None
    if isinstance(examples, list) and examples and isinstance(examples[0], dict):
        input_value = copy.deepcopy(examples[0].get("input"))
        output_value = copy.deepcopy(examples[0].get("output"))
    agent = ir.get("agent") or {}
    for example in agent.get("examples", []) or []:
        if isinstance(example, dict) and example.get("tool") == tool["name"]:
            if input_value is None:
                input_value = copy.deepcopy(example.get("input"))
            if output_value is None and "output" in example:
                output_value = copy.deepcopy(example.get("output"))
    if input_value is None:
        input_value = sample_schema(ir, _schema_for_ref(ir, tool.get("input")))
    if output_value is None:
        output_value = sample_schema(ir, _schema_for_ref(ir, tool.get("output")))
    return {"input": input_value, "output": output_value}


def gen_typescript_mocks(ir: dict[str, Any], ir_hash: str) -> str:
    mocks = {
        tool["name"]: _tool_mock(ir, tool) for tool in sorted(ir["tools"], key=lambda t: t["name"])
    }
    return (
        _header(ir_hash)
        + "\n/* eslint-disable */\n\nexport const mocks = "
        + json.dumps(mocks, indent=2, ensure_ascii=False, sort_keys=True)
        + " as const;\n"
    )


def _py_literal(value: Any, indent: int = 0) -> str:
    if value is None:
        return "None"
    if value is True:
        return "True"
    if value is False:
        return "False"
    if isinstance(value, str):
        return repr(value)
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, list):
        return "[" + ", ".join(_py_literal(item) for item in value) + "]"
    if isinstance(value, dict):
        items = ", ".join(
            f"{key!r}: {_py_literal(item)}" for key, item in sorted(value.items())
        )
        return "{" + items + "}"
    return "None"


def gen_python_mocks(ir: dict[str, Any], ir_hash: str) -> str:
    mocks = {
        tool["name"]: _tool_mock(ir, tool) for tool in sorted(ir["tools"], key=lambda t: t["name"])
    }
    lines = [
        _header(ir_hash, "#").rstrip(),
        "",
        "from __future__ import annotations",
        "",
        "from typing import Any",
        "",
        f"MOCKS: dict[str, dict[str, Any]] = {_py_literal(mocks)}",
        "",
    ]
    return "\n".join(lines)


def _vectors(ir: dict[str, Any]) -> dict[str, Any]:
    vectors: dict[str, Any] = {"tools": {}, "types": {}, "evals": []}
    for tool in sorted(ir["tools"], key=lambda t: t["name"]):
        examples: list[dict[str, Any]] = []
        for example in tool.get("examples", []) or []:
            if isinstance(example, dict) and "input" in example:
                examples.append({"input": example["input"], "output": example.get("output")})
        for example in (ir.get("agent") or {}).get("examples", []) or []:
            if isinstance(example, dict) and example.get("tool") == tool["name"]:
                examples.append(
                    {"input": example.get("input"), "output": example.get("output")}
                )
        vectors["tools"][tool["name"]] = {"examples": examples}
    for name in sorted(ir["types"]):
        definition = ir["types"][name]
        examples = definition.get("examples")
        if isinstance(examples, list):
            vectors["types"][name] = examples
    for item in (ir.get("agent") or {}).get("evals", []) or []:
        if isinstance(item, dict):
            vectors["evals"].append(item)
    return vectors


def gen_python_tests(ir: dict[str, Any], ir_hash: str) -> str:
    vectors = _vectors(ir)
    lines = [
        _header(ir_hash, "#").rstrip(),
        "",
        "from __future__ import annotations",
        "",
        "import json",
        "import re",
        "import unittest",
        "from pathlib import Path",
        "from typing import Any",
        "",
        "ROOT = Path(__file__).resolve().parents[1]",
        f"VECTORS: dict[str, Any] = {_py_literal(vectors)}",
        "",
        "",
        "def _load(path: str) -> Any:",
        '    return json.loads((ROOT / path).read_text(encoding="utf-8"))',
        "",
        "",
        "def _resolve(root: dict[str, Any], ref: str) -> dict[str, Any]:",
        '    name = ref.rsplit("/", 1)[-1]',
        '    defs = root.get("$defs", {})',
        "    if name in defs:",
        "        return defs[name]",
        "    raise KeyError(f\"unresolved $ref {ref}\")",
        "",
        "",
        "def validate(schema: Any, value: Any, root: dict[str, Any], path: str = \"$\") -> list[str]:",
        "    if schema is True:",
        "        return []",
        "    if schema is False:",
        "        return [f\"{path}: denied by false schema\"]",
        "    if not isinstance(schema, dict):",
        "        return []",
        '    if "$ref" in schema:',
        '        return validate(_resolve(root, schema["$ref"]), value, root, path)',
        "    errors: list[str] = []",
        '    if "const" in schema and value != schema["const"]:',
        '        errors.append(f"{path}: expected const {schema[\'const\']!r}")',
        '    if isinstance(schema.get("enum"), list) and value not in schema["enum"]:',
        '        errors.append(f"{path}: not in enum")',
        '    for key in ("oneOf", "anyOf"):',
        "        if isinstance(schema.get(key), list):",
        "            matches = [",
        "                item",
        "                for item in schema[key]",
        "                if not validate(item, value, root, path)",
        "            ]",
        '            if key == "oneOf" and len(matches) != 1:',
        '                errors.append(f"{path}: expected exactly one match for oneOf")',
        '            if key == "anyOf" and not matches:',
        '                errors.append(f"{path}: no anyOf branch matched")',
        '    if isinstance(schema.get("allOf"), list):',
        '        for item in schema["allOf"]:',
        "            errors.extend(validate(item, value, root, path))",
        '    if "type" in schema:',
        '        expected = schema["type"]',
        "        allowed = expected if isinstance(expected, list) else [expected]",
        "        def matches(kind: str) -> bool:",
        '            if kind == "null":',
        "                return value is None",
        '            if kind == "boolean":',
        "                return isinstance(value, bool)",
        '            if kind == "integer":',
        "                return isinstance(value, int) and not isinstance(value, bool)",
        '            if kind == "number":',
        "                return isinstance(value, (int, float)) and not isinstance(value, bool)",
        '            if kind == "string":',
        "                return isinstance(value, str)",
        '            if kind == "array":',
        "                return isinstance(value, list)",
        '            if kind == "object":',
        "                return isinstance(value, dict)",
        "            return True",
        "        if not any(matches(kind) for kind in allowed):",
        '            errors.append(f"{path}: expected {allowed}, got {type(value).__name__}")',
        "            return errors",
        "    if isinstance(value, dict):",
        '        for name in schema.get("required", []) or []:',
        "            if name not in value:",
        '                errors.append(f"{path}: missing required property {name}")',
        '        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}',
        '        for name, sub in props.items():',
        "            if name in value:",
        "                errors.extend(validate(sub, value[name], root, f\"{path}.{name}\"))",
        '        additional = schema.get("additionalProperties", True)',
        "        if additional is False:",
        "            for name in value:",
        "                if name not in props:",
        '                    errors.append(f"{path}: unexpected property {name}")',
        "        elif isinstance(additional, dict):",
        "            for name, item in value.items():",
        "                if name not in props:",
        "                    errors.extend(validate(additional, item, root, f\"{path}.{name}\"))",
        "    if isinstance(value, list):",
        '        items = schema.get("items")',
        "        if isinstance(items, (dict, bool)):",
        "            for index, item in enumerate(value):",
        "                errors.extend(validate(items, item, root, f\"{path}[{index}]\"))",
        '        if isinstance(schema.get("minItems"), int) and len(value) < schema["minItems"]:',
        '            errors.append(f"{path}: too few items")',
        '        if isinstance(schema.get("maxItems"), int) and len(value) > schema["maxItems"]:',
        '            errors.append(f"{path}: too many items")',
        "    if isinstance(value, str):",
        '        if isinstance(schema.get("minLength"), int) and len(value) < schema["minLength"]:',
        '            errors.append(f"{path}: string too short")',
        '        if isinstance(schema.get("maxLength"), int) and len(value) > schema["maxLength"]:',
        '            errors.append(f"{path}: string too long")',
        '        pattern = schema.get("pattern")',
        "        if isinstance(pattern, str) and re.search(pattern, value) is None:",
        '            errors.append(f"{path}: string does not match pattern")',
        "    if isinstance(value, (int, float)) and not isinstance(value, bool):",
        '        if isinstance(schema.get("minimum"), (int, float)) and value < schema["minimum"]:',
        '            errors.append(f"{path}: below minimum")',
        '        if isinstance(schema.get("maximum"), (int, float)) and value > schema["maximum"]:',
        '            errors.append(f"{path}: above maximum")',
        "    return errors",
        "",
        "",
        "class GeneratedTests(unittest.TestCase):",
        "    def test_examples_conform(self) -> None:",
        "        for tool, vectors in VECTORS[\"tools\"].items():",
        "            safe = re.sub(r\"[^A-Za-z0-9._-]\", \"_\", tool)",
        "            input_schema = _load(f\"schemas/tools/{safe}.input.json\")",
        "            output_schema = _load(f\"schemas/tools/{safe}.output.json\")",
        "            for example in vectors[\"examples\"]:",
        "                with self.subTest(tool=tool, example=example):",
        "                    self.assertEqual(validate(input_schema, example[\"input\"], input_schema), [])",
        "                    if example.get(\"output\") is not None:",
        "                        self.assertEqual(validate(output_schema, example[\"output\"], output_schema), [])",
        "",
        "    def test_type_examples_conform(self) -> None:",
        "        for name, examples in VECTORS[\"types\"].items():",
        "            schema = _load(f\"schemas/{name}.json\")",
        "            for example in examples:",
        "                with self.subTest(type=name, example=example):",
        "                    self.assertEqual(validate(schema, example, schema), [])",
        "",
        "    def test_eval_inputs_conform(self) -> None:",
        "        for item in VECTORS[\"evals\"]:",
        "            tool = item.get(\"tool\")",
        "            if not tool:",
        "                continue",
        "            safe = re.sub(r\"[^A-Za-z0-9._-]\", \"_\", tool)",
        "            schema = _load(f\"schemas/tools/{safe}.input.json\")",
        "            with self.subTest(eval=item.get(\"name\")):",
        "                self.assertEqual(validate(schema, item.get(\"input\"), schema), [])",
        "",
        "    def test_source_manifest_is_checked_in(self) -> None:",
        "        self.assertTrue((ROOT / \"agent-map.json\").exists())",
        "",
        "",
        'if __name__ == "__main__":',
        "    unittest.main()",
        "",
    ]
    return "\n".join(lines)


def gen_agent_map(
    ir: dict[str, Any], ir_hash: str, targets: list[str], generated_root: str
) -> dict[str, Any]:
    tools: dict[str, Any] = {}
    for tool in ir["tools"]:
        input_path, output_path = _tool_schema_paths(tool["name"])
        entry: dict[str, Any] = {
            "summary": tool.get("summary", ""),
            "input": tool.get("input"),
            "output": tool.get("output"),
            "purity": tool.get("purity", "effectful"),
            "effects": tool.get("effects", []),
            "idempotent": tool.get("idempotent", False),
            "requires": tool.get("requires", []),
            "bindings": [binding.get("kind") for binding in tool.get("bindings", [])],
            "inputSchema": input_path,
            "outputSchema": output_path,
        }
        if tool.get("errors"):
            entry["errors"] = [error.get("code") for error in tool["errors"]]
        tools[tool["name"]] = entry
    types: dict[str, Any] = {}
    for name in sorted(ir["types"]):
        entry = {"schemaRef": f"schemas/{name}.json"}
        if ir["types"][name].get("description"):
            entry["description"] = ir["types"][name]["description"]
        types[name] = entry
    actions: dict[str, Any] = {}
    for action in ir["actions"]:
        actions[action["name"]] = {
            "summary": action.get("summary", ""),
            "command": action.get("command", []),
            "inputs": action.get("inputs", []),
            "outputs": action.get("outputs", []),
            "purity": action.get("purity"),
            "cache": action.get("cache"),
            "proof": action.get("proof", "none"),
            "requires": action.get("requires", []),
            "toolchain": action.get("toolchain", []),
        }
    proofs = sorted(
        action["name"] for action in ir["actions"] if action.get("proof") == "required"
    )
    agent = {
        "instructions": ir.get("agent", {}).get("instructions", ""),
        "useWhen": ir.get("agent", {}).get("useWhen", []),
        "avoidWhen": ir.get("agent", {}).get("avoidWhen", []),
        "context": ir.get("agent", {}).get("context", []),
    }
    return {
        "generatedBy": _generated_by(ir_hash),
        "manifest": ir["manifest"],
        "ir": ir_hash,
        "id": ir["id"],
        "name": ir["name"],
        "version": ir["version"],
        "summary": ir["summary"],
        "types": types,
        "tools": tools,
        "actions": actions,
        "capabilities": ir["capabilities"],
        "artifacts": ir["artifacts"],
        "proofs": proofs,
        "agent": agent,
        "paths": {"generated": [generated_root], "handwritten": ["src/"]},
        "targets": list(targets),
    }


def gen_mcp_tools(ir: dict[str, Any], ir_hash: str) -> dict[str, Any]:
    tools = []
    used: set[str] = set()
    for tool in sorted(ir["tools"], key=lambda item: item["name"]):
        remote_name = tool["name"]
        for binding in tool.get("bindings", []):
            if binding.get("kind") == "mcp" and isinstance(binding.get("tool"), str):
                remote_name = binding["tool"]
                break
        if remote_name in used:
            index = 2
            while f"{remote_name}_{index}" in used:
                index += 1
            remote_name = f"{remote_name}_{index}"
        used.add(remote_name)
        tools.append(
            {
                "name": remote_name,
                "description": tool.get("description") or tool.get("summary", ""),
                "inputSchema": _standalone_schema(ir, _schema_for_ref(ir, tool.get("input"))),
                "outputSchema": _standalone_schema(ir, _schema_for_ref(ir, tool.get("output"))),
                "annotations": {"readOnlyHint": tool.get("purity") == "read"},
            }
        )
    return {"generatedBy": _generated_by(ir_hash), "tools": tools}


def gen_cli_spec(ir: dict[str, Any], ir_hash: str) -> dict[str, Any]:
    commands = []
    for tool in sorted(ir["tools"], key=lambda item: item["name"]):
        for binding in tool.get("bindings", []):
            if binding.get("kind") == "cli":
                commands.append(
                    {
                        "tool": tool["name"],
                        "command": binding.get("command", []),
                        "inputMode": binding.get("inputMode", "stdin-json"),
                    }
                )
    return {"generatedBy": _generated_by(ir_hash), "commands": commands}


def gen_evals(ir: dict[str, Any], ir_hash: str) -> dict[str, Any]:
    evals = []
    for item in (ir.get("agent") or {}).get("evals", []) or []:
        if isinstance(item, dict):
            evals.append(copy.deepcopy(item))
    return {"generatedBy": _generated_by(ir_hash), "evals": evals}


def gen_forms(ir: dict[str, Any], ir_hash: str) -> dict[str, Any]:
    forms: dict[str, Any] = {}
    for name in sorted(ir["types"]):
        schema = ir["types"][name].get("schema")
        if not isinstance(schema, dict) or _schema_types(schema) != ["object"]:
            continue
        props = schema.get("properties")
        if not isinstance(props, dict):
            continue
        required = set(schema.get("required") or [])
        fields = []
        for prop_name in sorted(props):
            prop = props[prop_name] if isinstance(props[prop_name], dict) else {}
            field: dict[str, Any] = {
                "name": prop_name,
                "required": prop_name in required,
                "type": _schema_types(prop)[0] if _schema_types(prop) else "json",
                "title": prop.get("title", prop_name),
            }
            for key in ("description", "default", "enum", "format", "pattern", "minimum", "maximum"):
                if key in prop:
                    field[key] = prop[key]
            fields.append(field)
        forms[name] = {
            "title": schema.get("title", name),
            "description": ir["types"][name].get("description", schema.get("description", "")),
            "fields": fields,
        }
    return {"generatedBy": _generated_by(ir_hash), "forms": forms}


def gen_docs(ir: dict[str, Any], ir_hash: str) -> tuple[str, str]:
    lines = [
        f"<!-- @generated keel {GENERATOR_ID} {GENERATOR_VERSION} from {ir_hash} -->",
        "",
        f"# {ir['name']} reference",
        "",
        ir["summary"],
        "",
        f"- id: `{ir['id']}`",
        f"- version: `{ir['version']}`",
        f"- manifest digest: `{ir['manifest']}`",
        "",
        "## Tools",
        "",
        "| Tool | Input | Output | Purity | Effects | Requires |",
        "|---|---|---|---|---|---|",
    ]
    for tool in ir["tools"]:
        lines.append(
            "| `{}` | `{}` | `{}` | {} | {} | {} |".format(
                tool["name"],
                tool.get("input"),
                tool.get("output"),
                tool.get("purity", "effectful"),
                ", ".join(tool.get("effects", [])) or "-",
                ", ".join(tool.get("requires", [])) or "-",
            )
        )
    lines.append("")
    for tool in ir["tools"]:
        lines.extend(
            [
                f"### `{tool['name']}`",
                "",
                tool.get("summary", ""),
                "",
            ]
        )
        if tool.get("description"):
            lines.extend([tool["description"], ""])
        if tool.get("bindings"):
            lines.append("Bindings:")
            for binding in tool["bindings"]:
                lines.append(f"- `{canonical_json(binding)}`")
            lines.append("")
        if tool.get("errors"):
            lines.append("Errors:")
            for error in tool["errors"]:
                retry = " retryable" if error.get("retryable") else ""
                lines.append(f"- `{error.get('code')}`:{retry} {error.get('summary', '')}")
            lines.append("")
        if tool.get("examples"):
            lines.extend(
                [
                    "```json",
                    json.dumps(tool["examples"][0], indent=2, ensure_ascii=False, sort_keys=True),
                    "```",
                    "",
                ]
            )
    lines.extend(["## Types", ""])
    for name in sorted(ir["types"]):
        definition = ir["types"][name]
        lines.append(f"### `{name}`")
        lines.append("")
        if definition.get("description"):
            lines.extend([definition["description"], ""])
        lines.extend(
            [
                "```json",
                json.dumps(
                    definition.get("schema"), indent=2, ensure_ascii=False, sort_keys=True
                ),
                "```",
                "",
            ]
        )
    if ir["actions"]:
        lines.extend(["## Actions", "", "| Action | Command | Purity | Cache | Proof | Requires |", "|---|---|---|---|---|---|"])
        for action in ir["actions"]:
            lines.append(
                "| `{}` | `{}` | {} | {} | {} | {} |".format(
                    action["name"],
                    " ".join(action.get("command", [])),
                    action.get("purity", ""),
                    action.get("cache", "default"),
                    action.get("proof", "none"),
                    ", ".join(action.get("requires", [])) or "-",
                )
            )
        lines.append("")
    if ir["capabilities"]:
        lines.extend(["## Capabilities", "", "| Alias | Kind | Scope | Max |", "|---|---|---|---|"])
        for alias in sorted(ir["capabilities"]):
            cap = ir["capabilities"][alias]
            lines.append(
                f"| `{alias}` | `{cap.get('kind')}` | {cap.get('scope', '-')} | {cap.get('max', '-')} |"
            )
        lines.append("")
    if ir["artifacts"]:
        lines.extend(["## Artifacts", ""])
        for artifact in ir["artifacts"]:
            lines.append(
                f"- `{artifact['name']}`"
                + (f" ({artifact['mediaType']})" if artifact.get("mediaType") else "")
                + (f" produced by `{artifact['producedBy']}`" if artifact.get("producedBy") else "")
                + (f" at `{artifact['path']}`" if artifact.get("path") else "")
            )
        lines.append("")
    agent = ir.get("agent") or {}
    if agent.get("instructions"):
        lines.extend(["## Agent guidance", "", agent["instructions"], ""])
    if agent.get("useWhen"):
        lines.extend(["Use when: " + "; ".join(agent["useWhen"]), ""])
    if agent.get("avoidWhen"):
        lines.extend(["Avoid when: " + "; ".join(agent["avoidWhen"]), ""])
    if agent.get("context"):
        lines.extend(["Context files: " + ", ".join(f"`{p}`" for p in agent["context"]), ""])
    reference = "\n".join(lines).rstrip() + "\n"

    context = [
        f"<!-- @generated keel {GENERATOR_ID} {GENERATOR_VERSION} from {ir_hash} -->",
        "",
        f"# {ir['name']} context pack",
        "",
        f"{ir['summary']} (v{ir['version']})",
        "",
        "## Callable tools",
    ]
    for tool in ir["tools"]:
        context.append(
            f"- `{tool['name']}`: {tool.get('summary', '')} "
            f"`{tool.get('input')} -> {tool.get('output')}` "
            f"[{tool.get('purity', 'effectful')}]"
        )
    context.extend(["", "## Types"])
    for name in sorted(ir["types"]):
        context.append(f"- `{name}`: {ir['types'][name].get('description', '')}".rstrip())
    if agent.get("instructions"):
        context.extend(["", "## Instructions", "", agent["instructions"]])
    context.extend(["", "## Proof obligations"])
    required_actions = [a for a in ir["actions"] if a.get("proof") == "required"]
    if required_actions:
        for action in required_actions:
            context.append(f"- `{action['name']}`: `{' '.join(action.get('command', []))}`")
    else:
        context.append("- none")
    context.append("")
    return reference, "\n".join(context)


def _standalone_for_ref(ir: dict[str, Any], ref: Any) -> Any:
    if isinstance(ref, str) and ref in ir["types"]:
        return _standalone_schema(ir, ir["types"][ref]["schema"])
    if isinstance(ref, str) and ref in PRIMITIVE_SCHEMAS:
        return copy.deepcopy(PRIMITIVE_SCHEMAS[ref])
    if isinstance(ref, dict):
        return _standalone_schema(ir, ref)
    return {}


def generate_outputs(
    manifest: dict[str, Any],
    *,
    targets: list[str] | None = None,
    languages: list[str] | None = None,
    generated_root: str = "generated/",
) -> dict[str, str]:
    """Return deterministic output files keyed by relative path."""
    selected_targets = list(targets) if targets else list(DEFAULT_TARGETS)
    selected_languages = list(languages) if languages else list(DEFAULT_LANGUAGES)
    for target in selected_targets:
        if target not in TARGETS:
            raise ValueError(f"unknown generator target: {target}")
    for language in selected_languages:
        if language not in LANGUAGES:
            raise ValueError(f"unknown generator language: {language}")
    ir = build_ir(manifest)
    ir_hash = ir_digest(ir)
    outputs: dict[str, str] = {}

    if "map" in selected_targets:
        outputs["agent-map.json"] = _json_text(
            gen_agent_map(ir, ir_hash, selected_targets, generated_root)
        )
    if any(target in selected_targets for target in ("map", "types", "tests")):
        for name in sorted(ir["types"]):
            outputs[f"schemas/{name}.json"] = _json_text(
                _standalone_schema(ir, ir["types"][name]["schema"])
            )
        for tool in ir["tools"]:
            input_path, output_path = _tool_schema_paths(tool["name"])
            outputs[input_path] = _json_text(_standalone_for_ref(ir, tool.get("input")))
            outputs[output_path] = _json_text(_standalone_for_ref(ir, tool.get("output")))

    if "types" in selected_targets:
        generators = {
            "typescript": ("types.ts", gen_typescript_types),
            "python": ("keel_types.py", gen_python_types),
            "rust": ("types.rs", gen_rust_types),
            "csharp": ("Types.cs", gen_csharp_types),
            "go": ("types.go", gen_go_types),
        }
        for language in selected_languages:
            path, function = generators[language]
            outputs[path] = function(ir, ir_hash)
        if "python" in selected_languages:
            outputs["__init__.py"] = _header(ir_hash, "#") + "\n"
    if "clients" in selected_targets:
        if "typescript" in selected_languages:
            outputs["client.ts"] = gen_typescript_client(ir, ir_hash)
        if "python" in selected_languages:
            outputs["client.py"] = gen_python_client(ir, ir_hash)
    if "mocks" in selected_targets:
        outputs["mocks.ts"] = gen_typescript_mocks(ir, ir_hash)
        outputs["mocks.py"] = gen_python_mocks(ir, ir_hash)
    if "cli" in selected_targets:
        outputs["cli.json"] = _json_text(gen_cli_spec(ir, ir_hash))
    if "mcp" in selected_targets:
        outputs["mcp-tools.json"] = _json_text(gen_mcp_tools(ir, ir_hash))
    if "tests" in selected_targets:
        outputs["tests/test_generated.py"] = gen_python_tests(ir, ir_hash)
    if "docs" in selected_targets:
        reference, context = gen_docs(ir, ir_hash)
        outputs["reference.md"] = reference
        outputs["context-pack.md"] = context
    if "evals" in selected_targets:
        outputs["evals.json"] = _json_text(gen_evals(ir, ir_hash))
    if "forms" in selected_targets:
        outputs["forms.json"] = _json_text(gen_forms(ir, ir_hash))
    if "storage" in selected_targets:
        for name in sorted(ir["types"]):
            annotation = ir["types"][name].get("x-storage")
            if annotation is not None:
                outputs[f"storage/{name}.json"] = _json_text(
                    {
                        "generatedBy": _generated_by(ir_hash),
                        "type": name,
                        "storage": annotation,
                        "schema": _standalone_schema(ir, ir["types"][name]["schema"]),
                    }
                )
    return {path: outputs[path] for path in sorted(outputs)}
