"""Import OpenAPI 3.x and MCP tool lists into keel/v1; export HTTP tools to OpenAPI."""

from __future__ import annotations

import copy
import re
from typing import Any

PRIMITIVES = {"string", "integer", "number", "boolean", "array", "object", "json", "none"}
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$"
)
_SCHEMA_KEYS = {
    "type",
    "format",
    "pattern",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minProperties",
    "maxProperties",
    "required",
    "enum",
    "const",
    "default",
    "title",
    "description",
    "examples",
    "$schema",
    "$id",
}
_NESTED_SCHEMA_KEYS = {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
_LIST_SCHEMA_KEYS = {"allOf", "anyOf", "oneOf", "prefixItems"}
_SINGLE_SCHEMA_KEYS = {"items", "additionalProperties", "contains", "not", "propertyNames"}


def _truncate(text: str, limit: int = 240) -> str:
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut[: limit - 1].rstrip(" ,;:") + "…"


def _first_sentence(text: str, fallback: str) -> str:
    line = " ".join((text or "").split())
    if not line:
        return fallback
    sentence = line.split(". ", 1)[0].rstrip()
    if not sentence.endswith(".") and len(sentence) < 240:
        sentence += "."
    return _truncate(sentence)


def _pascal(name: str) -> str:
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", name) if part]
    if not parts:
        return "Type"
    result = "".join(part[0].upper() + part[1:] for part in parts)
    if not result[0].isalpha():
        result = "T" + result
    return result


def _identifier(name: str) -> str:
    if not name:
        return "tool"
    if "." in name and re.match(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$", name):
        return name
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    snake = re.sub(r"[^A-Za-z0-9_]+", "_", snake).lower()
    snake = re.sub(r"_+", "_", snake).strip("_")
    if not snake:
        snake = "tool"
    if not snake[0].isalpha():
        snake = "t_" + snake
    return snake


def _unique(base: str, taken: set[str], separator: str = "_") -> str:
    if base not in taken:
        taken.add(base)
        return base
    index = 2
    while f"{base}{separator}{index}" in taken:
        index += 1
    value = f"{base}{separator}{index}"
    taken.add(value)
    return value


def _unique_type(base: str, taken: set[str]) -> str:
    return _unique(base, taken, separator="")


def _copy_schema(schema: Any) -> Any:
    if isinstance(schema, bool) or not isinstance(schema, dict):
        return {}
    return copy.deepcopy(schema)


def _convert_schema(
    schema: Any,
    ref_names: dict[str, str],
    refs_used: set[str] | None = None,
    rewrite_defs: bool = False,
) -> Any:
    """Convert OpenAPI/JSON Schema into the portable Keel schema subset."""
    if isinstance(schema, bool):
        return schema
    if not isinstance(schema, dict):
        return {}
    if "$ref" in schema and isinstance(schema["$ref"], str):
        ref = schema["$ref"]
        prefix = "#/components/schemas/"
        if ref.startswith(prefix):
            original = ref[len(prefix) :]
            target = ref_names.get(original)
            if target is not None:
                if refs_used is not None:
                    refs_used.add(target)
                return {"$ref": f"#/$defs/{target}"}
            return {}
        if rewrite_defs and ref.startswith("#/$defs/"):
            return {"$ref": "#/components/schemas/" + ref[len("#/$defs/") :]}
        if ref.startswith("#/$defs/") or ref.startswith("#/definitions/"):
            return {"$ref": ref if ref.startswith("#/$defs/") else "#/$defs/" + ref[len("#/definitions/") :]}
        return {}
    nullable = schema.get("nullable") is True
    result: dict[str, Any] = {}
    for key, value in schema.items():
        if key.startswith("x-"):
            result[key] = copy.deepcopy(value)
            continue
        if key in _SCHEMA_KEYS:
            if key == "examples" and isinstance(value, list):
                result[key] = copy.deepcopy(value)
            else:
                result[key] = copy.deepcopy(value)
        elif key in _NESTED_SCHEMA_KEYS and isinstance(value, dict):
            converted = {
                str(prop): _convert_schema(sub, ref_names, refs_used, rewrite_defs)
                for prop, sub in value.items()
            }
            if rewrite_defs and key in ("$defs", "definitions"):
                result["$defs"] = converted
            else:
                result[key] = converted
        elif key in _LIST_SCHEMA_KEYS and isinstance(value, list):
            result[key] = [_convert_schema(item, ref_names, refs_used, rewrite_defs) for item in value]
        elif key in _SINGLE_SCHEMA_KEYS:
            result[key] = (
                value
                if isinstance(value, bool)
                else _convert_schema(value, ref_names, refs_used, rewrite_defs)
            )
        elif key == "example":
            if "examples" not in result:
                result["examples"] = [copy.deepcopy(value)]
        elif key in ("readOnly", "writeOnly", "deprecated", "xml", "externalDocs", "discriminator"):
            continue
    if nullable:
        if "type" in result and isinstance(result["type"], str):
            result["type"] = [result["type"], "null"]
        elif "anyOf" in result:
            result["anyOf"] = list(result["anyOf"]) + [{"type": "null"}]
        else:
            result = {"anyOf": [result, {"type": "null"}]}
    return result


def _attach_defs(
    schema: Any,
    refs: set[str],
    converted: dict[str, Any],
) -> Any:
    if not refs or not isinstance(schema, dict):
        return schema
    result = copy.deepcopy(schema)
    closure: set[str] = set()
    pending = list(refs)
    while pending:
        name = pending.pop()
        if name in closure or name not in converted:
            continue
        closure.add(name)
        pending.extend(converted[name]["refs"])
    if closure:
        result["$defs"] = {
            name: copy.deepcopy(converted[name]["schema"]) for name in sorted(closure)
        }
    return result


def _resolve_document_ref(document: dict[str, Any], value: Any, limit: int = 8) -> Any:
    """Resolve a local OpenAPI component pointer for parameters/bodies/responses."""
    current = value
    for _ in range(limit):
        if not isinstance(current, dict):
            return current
        ref = current.get("$ref")
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return current
        node: Any = document
        for part in ref[2:].split("/"):
            key = part.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and key in node:
                node = node[key]
            else:
                return current
        if node is value:
            return current
        current = node
    return current


def _media_name(key: Any) -> str:
    return str(key).split(";", 1)[0].strip().lower()


def _first_media(content: dict[str, Any], preferred: tuple[str, ...]) -> Any:
    for wanted in preferred:
        for key in sorted(content, key=str):
            if _media_name(key) == wanted:
                return key
    return None


def _semver(value: Any) -> str:
    text = str(value or "").strip()
    if SEMVER_RE.match(text):
        return text
    match = re.match(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", text)
    if not match:
        return "0.1.0"
    major, minor, patch = match.groups()
    return f"{int(major)}.{int(minor or 0)}.{int(patch or 0)}"


def _base_manifest(
    *,
    manifest_id: str | None,
    name: str | None,
    version: str,
    summary: str,
    license_name: str | None = None,
) -> dict[str, Any]:
    slug = _identifier(name or "tool")
    manifest: dict[str, Any] = {
        "keel": "v1",
        "id": manifest_id or f"urn:keel:openapi:{slug}",
        "name": name or slug,
        "version": _semver(version),
        "summary": _truncate(summary, 240) or "Imported Keel manifest.",
    }
    if license_name:
        manifest["license"] = license_name
    return manifest


def import_openapi(
    document: dict[str, Any],
    *,
    manifest_id: str | None = None,
    name: str | None = None,
    version: str | None = None,
    summary: str | None = None,
    source: str | None = None,
    operations: list[str] | None = None,
) -> dict[str, Any]:
    """Convert an OpenAPI 3.x document into a keel/v1 manifest.

    ``operations`` optionally selects operationIds or ``"METHOD /path"`` keys
    before import; an unknown entry is an error rather than a silent omission.
    """
    if not isinstance(document, dict):
        raise ValueError("OpenAPI document must be a JSON object")
    requested: set[str] | None = None
    matched: set[str] = set()
    if operations is not None:
        if isinstance(operations, str):
            operations = [operations]
        cleaned = [item.strip() for item in operations if isinstance(item, str) and item.strip()]
        if not cleaned:
            raise ValueError("operations allowlist is empty")
        requested = set(cleaned)
    info = document.get("info") if isinstance(document.get("info"), dict) else {}
    title = str(info.get("title") or "OpenAPI service")
    slug_name = _identifier(name or title)
    if "." in slug_name:
        slug_name = slug_name.replace(".", "_")
    manifest = _base_manifest(
        manifest_id=manifest_id,
        name=_identifier(name or slug_name),
        version=version or info.get("version") or "0.1.0",
        summary=summary or _first_sentence(str(info.get("description") or ""), title),
        license_name=(info.get("license") or {}).get("identifier")
        or (info.get("license") or {}).get("name"),
    )
    if source:
        manifest["x-openapi"] = source

    components = (document.get("components") or {}).get("schemas") or {}
    ref_names: dict[str, str] = {}
    taken_type_names: set[str] = set()
    converted_components: dict[str, dict[str, Any]] = {}
    for original in components:
        base = _pascal(original)
        if base.lower() in PRIMITIVES:
            base += "Type"
        keel_name = _unique_type(base, taken_type_names)
        ref_names[original] = keel_name
    for original, schema in components.items():
        refs: set[str] = set()
        converted = _convert_schema(schema, ref_names, refs)
        converted_components[ref_names[original]] = {"schema": converted, "refs": refs}

    types: dict[str, Any] = {}
    for original, schema in components.items():
        keel_name = ref_names[original]
        entry = converted_components[keel_name]
        type_def: dict[str, Any] = {
            "schema": _attach_defs(entry["schema"], entry["refs"], converted_components)
        }
        if isinstance(schema, dict) and schema.get("description"):
            type_def["description"] = str(schema["description"])
        types[keel_name] = type_def

    capabilities: dict[str, Any] = {}
    tools: list[dict[str, Any]] = []
    taken_tools: set[str] = set()
    taken_types = set(types.keys())
    component_types = set(ref_names.values())
    used_component_refs: set[str] = set()

    paths = document.get("paths") if isinstance(document.get("paths"), dict) else {}
    for path, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        for method, operation in sorted(path_item.items()):
            method_upper = method.upper()
            if method_upper not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                continue
            if not isinstance(operation, dict):
                continue
            op_id = operation.get("operationId")
            op_key = f"{method_upper} {path}"
            if requested is not None:
                hit = False
                if isinstance(op_id, str) and op_id in requested:
                    matched.add(op_id)
                    hit = True
                if op_key in requested:
                    matched.add(op_key)
                    hit = True
                if not hit:
                    continue
            base_tool = _identifier(str(op_id) if op_id else f"{method_upper}_{path}")
            tool_name = _unique(base_tool, taken_tools)
            pascal = _pascal(op_id or f"{method_upper} {path}")

            param_map: dict[tuple[str, str], dict[str, Any]] = {}
            parameters_in = list(path_item.get("parameters") or []) + list(
                operation.get("parameters") or []
            )
            for parameter in parameters_in:
                parameter = _resolve_document_ref(document, parameter)
                if not isinstance(parameter, dict):
                    continue
                parameter_in = parameter.get("in")
                if parameter_in not in {"path", "query", "header", "cookie"}:
                    continue
                wire_name = parameter.get("name")
                if not isinstance(wire_name, str) or not wire_name:
                    continue
                schema = parameter.get("schema") or {"type": "string"}
                entry: dict[str, Any] = {
                    "in": parameter_in,
                    "name": wire_name,
                    "field": wire_name,
                    "schema": schema,
                    "required": bool(parameter.get("required")) or parameter_in == "path",
                }
                if parameter_in == "query":
                    style = parameter.get("style")
                    if isinstance(style, str) and style:
                        entry["style"] = style
                    explode = parameter.get("explode")
                    if isinstance(explode, bool):
                        entry["explode"] = explode
                param_map[(parameter_in, wire_name)] = entry

            props: dict[str, Any] = {}
            required: list[str] = []
            input_refs: set[str] = set()
            parameter_entries: list[dict[str, Any]] = []
            for (parameter_in, wire_name) in sorted(param_map):
                item = param_map[(parameter_in, wire_name)]
                field_name = str(item["field"])
                props[field_name] = _convert_schema(item["schema"], ref_names, input_refs)
                if item["required"]:
                    required.append(field_name)
                binding_parameter: dict[str, Any] = {
                    "in": parameter_in,
                    "name": wire_name,
                    "field": field_name,
                }
                if "style" in item:
                    binding_parameter["style"] = item["style"]
                if "explode" in item:
                    binding_parameter["explode"] = item["explode"]
                parameter_entries.append(binding_parameter)

            request_body = _resolve_document_ref(document, operation.get("requestBody"))
            body_schema = None
            if isinstance(request_body, dict):
                content = request_body.get("content") or {}
                if isinstance(content, dict):
                    media_key = _first_media(content, ("application/json",))
                    media = content[media_key] if media_key is not None else None
                    if media is None and content:
                        media = content[next(iter(content))]
                    if isinstance(media, dict) and "schema" in media:
                        body_schema = media["schema"]
            body_binding: dict[str, Any]
            if body_schema is not None:
                converted_body = _convert_schema(body_schema, ref_names, input_refs)
                body_props = (
                    converted_body.get("properties")
                    if isinstance(converted_body, dict)
                    and converted_body.get("type") == "object"
                    else None
                )
                if (
                    isinstance(body_props, dict)
                    and body_props
                    and not (set(body_props) & set(props))
                ):
                    props.update(body_props)
                    for name in converted_body.get("required") or []:
                        if isinstance(name, str) and name not in required:
                            required.append(name)
                    body_binding = {"mode": "json"}
                else:
                    props["body"] = converted_body
                    if isinstance(request_body, dict) and request_body.get("required"):
                        required.append("body")
                    body_binding = {"mode": "json", "field": "body"}
            else:
                body_binding = {"mode": "none"}

            if props:
                used_component_refs.update(input_refs)
                input_type = _unique_type(pascal + "Input", taken_types)
                input_schema: dict[str, Any] = {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": props,
                }
                unique_required = sorted(set(required))
                if unique_required:
                    input_schema["required"] = unique_required
                types[input_type] = {
                    "schema": _attach_defs(input_schema, input_refs, converted_components)
                }
                tool_input: Any = input_type
            else:
                tool_input = "none"

            responses = operation.get("responses") if isinstance(operation.get("responses"), dict) else {}
            status = next((code for code in ("200", "201", "202", "204") if code in responses), None)
            if status is None:
                status = next((code for code in sorted(responses) if str(code).startswith("2")), None)
            response = _resolve_document_ref(document, responses.get(status)) if status else None
            output_schema = None
            streaming_kind: str | None = None
            if isinstance(response, dict):
                content = response.get("content") or {}
                if isinstance(content, dict) and content:
                    sse_key = _first_media(content, ("text/event-stream",))
                    if sse_key is not None:
                        chosen_key = sse_key
                        streaming_kind = "sse"
                    else:
                        chosen_key = _first_media(
                            content,
                            ("application/json", "application/x-ndjson"),
                        )
                        if chosen_key is None:
                            chosen_key = sorted(content, key=str)[0]
                    media = content[chosen_key]
                    if isinstance(media, dict) and "schema" in media:
                        output_schema = media["schema"]
            if output_schema is None and status == "204":
                tool_output: Any = "none"
            elif output_schema is None:
                tool_output = "json"
            else:
                output_refs: set[str] = set()
                output_type = _unique_type(pascal + "Output", taken_types)
                output_converted = _convert_schema(output_schema, ref_names, output_refs)
                used_component_refs.update(output_refs)
                types[output_type] = {
                    "schema": _attach_defs(output_converted, output_refs, converted_components)
                }
                tool_output = output_type

            summary_text = operation.get("summary") or operation.get("description") or f"{method_upper} {path}"
            effects = ["net.connect"]
            purity = "read" if method_upper in {"GET", "HEAD"} else "effectful"
            capabilities["net.http"] = {"kind": "net.connect"}
            binding: dict[str, Any] = {
                "kind": "http",
                "method": method_upper,
                "url": path,
            }
            if isinstance(op_id, str) and op_id:
                binding["operationId"] = op_id
            if source:
                binding["openapi"] = source
            if parameter_entries:
                binding["parameters"] = parameter_entries
            binding["body"] = body_binding
            if streaming_kind == "sse":
                binding["streaming"] = {"kind": "sse"}
            tool: dict[str, Any] = {
                "name": tool_name,
                "summary": _truncate(str(summary_text), 240),
                "input": tool_input,
                "output": tool_output,
                "effects": effects,
                "purity": purity,
                "idempotent": method_upper in {"GET", "HEAD", "PUT", "DELETE"},
                "requires": ["net.http"],
                "bindings": [binding],
            }
            if operation.get("description"):
                description = _truncate(str(operation["description"]), 2000)
                if description and description != tool["summary"]:
                    tool["description"] = description
            tools.append(tool)

    if requested is not None:
        closure: set[str] = set()
        pending_refs = list(used_component_refs)
        while pending_refs:
            name = pending_refs.pop()
            if name in closure or name not in converted_components:
                continue
            closure.add(name)
            pending_refs.extend(converted_components[name]["refs"])
        types = {
            name: definition
            for name, definition in types.items()
            if name not in component_types or name in closure
        }

    if requested is not None and matched != requested:
        missing = ", ".join(sorted(requested - matched))
        raise ValueError(f"unknown operations: {missing}")
    if not types:
        types["Empty"] = {
            "description": "Placeholder for a schema-less API.",
            "schema": {"type": "object", "additionalProperties": False},
        }
    if not tools:
        raise ValueError("OpenAPI document declares no operations")
    if capabilities:
        manifest["capabilities"] = capabilities
    manifest["types"] = types
    manifest["tools"] = tools
    return manifest


def _mcp_tools(document: Any) -> list[dict[str, Any]]:
    if isinstance(document, list):
        return [tool for tool in document if isinstance(tool, dict)]
    if isinstance(document, dict):
        if isinstance(document.get("tools"), list):
            return [tool for tool in document["tools"] if isinstance(tool, dict)]
        result = document.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            return [tool for tool in result["tools"] if isinstance(tool, dict)]
    raise ValueError("MCP input must contain a tools array")


def import_mcp(
    document: Any,
    *,
    manifest_id: str | None = None,
    name: str | None = None,
    version: str | None = None,
    summary: str | None = None,
    source: str | None = None,
) -> dict[str, Any]:
    """Convert an MCP tools/list result into a keel/v1 manifest."""
    entries = _mcp_tools(document)
    if not entries:
        raise ValueError("MCP input declares no tools")
    manifest = _base_manifest(
        manifest_id=manifest_id or f"urn:keel:mcp:{_identifier(name or 'tools')}",
        name=_identifier(name or "mcp_tools"),
        version=version or "0.1.0",
        summary=summary or "MCP tools imported into Keel.",
    )
    if source:
        manifest["x-mcp"] = source
    types: dict[str, Any] = {}
    taken_types: set[str] = set()
    taken_tools: set[str] = set()
    tools: list[dict[str, Any]] = []
    for entry in entries:
        remote_name = entry.get("name")
        if not isinstance(remote_name, str) or not remote_name:
            continue
        tool_name = _unique(_identifier(remote_name), taken_tools)
        pascal = _pascal(remote_name)
        input_schema = entry.get("inputSchema")
        if isinstance(input_schema, dict) and input_schema:
            input_type = _unique_type(pascal + "Input", taken_types)
            types[input_type] = {"schema": _convert_schema(input_schema, {})}
            tool_input: Any = input_type
        else:
            tool_input = "json"
        output_schema = entry.get("outputSchema")
        if isinstance(output_schema, dict) and output_schema:
            output_type = _unique_type(pascal + "Output", taken_types)
            types[output_type] = {"schema": _convert_schema(output_schema, {})}
            tool_output: Any = output_type
        else:
            tool_output = "json"
        annotations = entry.get("annotations") if isinstance(entry.get("annotations"), dict) else {}
        purity = "read" if annotations.get("readOnlyHint") is True else "effectful"
        description = entry.get("description") if isinstance(entry.get("description"), str) else ""
        tool: dict[str, Any] = {
            "name": tool_name,
            "summary": _first_sentence(description, f"Call {remote_name} over MCP."),
            "input": tool_input,
            "output": tool_output,
            "purity": purity,
            "bindings": [{"kind": "mcp", "tool": remote_name}],
        }
        if description:
            truncated = _truncate(description, 2000)
            if truncated != tool["summary"]:
                tool["description"] = truncated
        tools.append(tool)
    if not tools:
        raise ValueError("MCP input has no usable tools")
    if not types:
        types["Empty"] = {
            "description": "Placeholder for tools without named schemas.",
            "schema": {"type": "object", "additionalProperties": False},
        }
    manifest["types"] = types
    manifest["tools"] = tools
    return manifest


def _rewrite_refs_for_export(schema: Any) -> Any:
    if isinstance(schema, dict):
        result: dict[str, Any] = {}
        for key, value in schema.items():
            if key == "$defs" and isinstance(value, dict):
                continue
            if key == "$ref" and isinstance(value, str) and value.startswith("#/$defs/"):
                result[key] = "#/components/schemas/" + value[len("#/$defs/") :]
            elif isinstance(value, dict):
                result[key] = _rewrite_refs_for_export(value)
            elif isinstance(value, list):
                result[key] = [_rewrite_refs_for_export(item) for item in value]
            else:
                result[key] = copy.deepcopy(value)
        return result
    if isinstance(schema, list):
        return [_rewrite_refs_for_export(item) for item in schema]
    return schema


def _schema_for_ref(manifest: dict[str, Any], type_ref: Any) -> dict[str, Any]:
    types = manifest.get("types", {})
    if isinstance(type_ref, str):
        if type_ref in types:
            schema = types[type_ref]["schema"]
            if isinstance(schema, bool):
                return {}
            return _rewrite_refs_for_export(copy.deepcopy(schema))
        primitives = {
            "string": {"type": "string"},
            "integer": {"type": "integer"},
            "number": {"type": "number"},
            "boolean": {"type": "boolean"},
            "array": {"type": "array"},
            "object": {"type": "object"},
            "json": {},
            "none": {"type": "null"},
        }
        return primitives.get(type_ref, {})
    if isinstance(type_ref, dict):
        return _rewrite_refs_for_export(copy.deepcopy(type_ref))
    return {}


def _export_parameters(
    binding: dict[str, Any],
    input_schema: dict[str, Any],
) -> tuple[list[dict[str, Any]], set[str]]:
    props = input_schema.get("properties") if isinstance(input_schema.get("properties"), dict) else {}
    required = set(input_schema.get("required") or [])
    parameters: list[dict[str, Any]] = []
    used_fields: set[str] = set()
    for parameter in binding.get("parameters") or []:
        if not isinstance(parameter, dict):
            continue
        location = parameter.get("in")
        wire = parameter.get("name")
        if location not in {"path", "query", "header", "cookie"}:
            continue
        if not isinstance(wire, str) or not wire:
            continue
        field = parameter.get("field", wire)
        if not isinstance(field, str) or not field:
            field = wire
        used_fields.add(field)
        entry: dict[str, Any] = {
            "name": wire,
            "in": location,
            "required": location == "path" or field in required,
            "schema": copy.deepcopy(props.get(field, {"type": "string"})),
        }
        if location == "query":
            if "style" in parameter:
                entry["style"] = parameter["style"]
            if "explode" in parameter:
                entry["explode"] = parameter["explode"]
        parameters.append(entry)
    return parameters, used_fields


def _export_request_body(
    binding: dict[str, Any],
    method: str,
    input_schema: dict[str, Any],
    used_fields: set[str],
) -> dict[str, Any] | None:
    if method in {"get", "head"} or not input_schema:
        return None
    body = binding.get("body")
    props = input_schema.get("properties") if isinstance(input_schema.get("properties"), dict) else {}
    required = set(input_schema.get("required") or [])
    if body is None:
        return {
            "required": True,
            "content": {"application/json": {"schema": copy.deepcopy(input_schema)}},
        }
    if not isinstance(body, dict) or body.get("mode") != "json":
        return None
    field = body.get("field")
    if isinstance(field, str) and field:
        schema = copy.deepcopy(props.get(field, {}))
        required_body = field in required
    else:
        schema = copy.deepcopy(input_schema)
        if props:
            schema["properties"] = {
                key: copy.deepcopy(value) for key, value in props.items() if key not in used_fields
            }
            remaining_required = sorted(
                name for name in required if name not in used_fields and name in schema["properties"]
            )
            if remaining_required:
                schema["required"] = remaining_required
            else:
                schema.pop("required", None)
        required_body = bool(required - used_fields)
    return {
        "required": required_body,
        "content": {"application/json": {"schema": schema}},
    }


def export_openapi(manifest: dict[str, Any]) -> dict[str, Any]:
    """Export the HTTP-binding tools of a keel/v1 manifest as OpenAPI 3.1."""
    paths: dict[str, Any] = {}
    for tool in manifest.get("tools", []):
        for binding in tool.get("bindings", []):
            if binding.get("kind") != "http":
                continue
            url = binding["url"]
            method = binding["method"].lower()
            operation: dict[str, Any] = {
                "operationId": binding.get("operationId") or tool["name"],
                "summary": tool.get("summary", ""),
                "responses": {},
            }
            if tool.get("description"):
                operation["description"] = tool["description"]
            input_schema = _schema_for_ref(manifest, tool.get("input"))
            parameters, used_fields = _export_parameters(binding, input_schema)
            if parameters:
                operation["parameters"] = parameters
            request_body = _export_request_body(binding, method, input_schema, used_fields)
            if request_body is not None:
                operation["requestBody"] = request_body
            output_schema = _schema_for_ref(manifest, tool.get("output"))
            response: dict[str, Any] = {"description": "Successful response"}
            if output_schema:
                streaming = binding.get("streaming")
                media_type = (
                    "text/event-stream"
                    if isinstance(streaming, dict) and streaming.get("kind") == "sse"
                    else "application/json"
                )
                response["content"] = {media_type: {"schema": output_schema}}
            operation["responses"]["200"] = response
            paths.setdefault(url, {})[method] = operation
    components: dict[str, Any] = {}
    for name, definition in sorted((manifest.get("types") or {}).items()):
        schema = definition.get("schema")
        if isinstance(schema, dict):
            components[name] = _rewrite_refs_for_export(copy.deepcopy(schema))
    document: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {
            "title": manifest.get("name", "keel"),
            "version": manifest.get("version", "0.1.0"),
            "summary": manifest.get("summary", ""),
        },
        "paths": paths,
    }
    if manifest.get("license"):
        document["info"]["license"] = {"name": manifest["license"]}
    if components:
        document["components"] = {"schemas": components}
    return document
