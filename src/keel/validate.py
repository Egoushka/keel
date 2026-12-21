"""Structural and semantic validation for keel/v1 manifests."""

from __future__ import annotations

import base64
import re
from typing import Any

from . import ed25519
from .canonical import digest_manifest

CORE_EFFECTS = {
    "fs.read",
    "fs.write",
    "fs.list",
    "net.connect",
    "net.listen",
    "secret.use",
    "process.exec",
    "env.read",
    "time.read",
    "random.read",
    "spend.charge",
    "model.infer",
    "model.train",
    "model.publish",
    "dataset.read",
    "dataset.write",
    "gpu.rent",
}
BUDGET_KINDS = {"spend.usd", "time.seconds", "spend.charge"}
READ_EFFECTS = {
    "fs.read",
    "fs.list",
    "env.read",
    "time.read",
    "random.read",
    "net.connect",
    "net.listen",
    "model.infer",
    "dataset.read",
}
PRIMITIVES = {"string", "integer", "number", "boolean", "array", "object", "json", "none"}
NAME_RE = re.compile(r"^[a-z][a-z0-9._-]*$")
TYPE_NAME_RE = re.compile(r"^[A-Z][A-Za-z0-9]*$")
DOTTED_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
VERSION_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$"
)
URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:\S+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TOOLCHAIN_RE = re.compile(r"^[A-Za-z0-9_.+-]+@\S+$")
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
SIG_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")
METHOD_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$")
SECRET_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,127}$")
HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
STATUS_KEY_RE = re.compile(r"^(?:[1-5]xx|default)$")
PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class Validator:
    def __init__(self, manifest: dict[str, Any]):
        self.m = manifest
        self.errors: list[str] = []
        self.type_names: set[str] = set()
        self.cap_names: set[str] = set()
        self.tool_names: set[str] = set()
        self.action_names: set[str] = set()
        self.action_dependencies: dict[str, list[str]] = {}
        self.artifact_names: set[str] = set()

    def err(self, path: str, message: str) -> None:
        self.errors.append(f"{path}: {message}" if path else message)

    def check_keys(self, obj: dict[str, Any], allowed: set[str], path: str) -> None:
        for key in obj:
            if key not in allowed and not key.startswith("x-"):
                self.err(path, f"unknown field {key!r}")

    def require_string(self, obj: dict[str, Any], key: str, path: str, *, nonempty: bool = True) -> str | None:
        value = obj.get(key)
        if not isinstance(value, str) or (nonempty and not value):
            self.err(f"{path}.{key}", "must be a non-empty string" if nonempty else "must be a string")
            return None
        return value

    def run(self) -> None:
        m = self.m
        if not isinstance(m, dict):
            self.err("", "manifest must be a JSON object")
            return
        allowed = {
            "keel",
            "id",
            "name",
            "version",
            "summary",
            "description",
            "license",
            "source",
            "homepage",
            "types",
            "tools",
            "actions",
            "artifacts",
            "capabilities",
            "agent",
            "policy",
            "provenance",
        }
        self.check_keys(m, allowed, "")
        for key in ("keel", "id", "name", "version", "summary", "types", "tools"):
            if key not in m:
                self.err("", f"missing required field {key!r}")
        if m.get("keel") != "v1":
            self.err("keel", "must be 'v1'")
        manifest_id = m.get("id")
        if not isinstance(manifest_id, str) or not URI_RE.match(manifest_id):
            self.err("id", "must be an absolute URI without a fragment")
        elif "#" in manifest_id:
            self.err("id", "must not contain a fragment")
        name = m.get("name")
        if not isinstance(name, str) or not NAME_RE.match(name):
            self.err("name", "must match [a-z][a-z0-9._-]*")
        version = m.get("version")
        if not isinstance(version, str) or not VERSION_RE.match(version):
            self.err("version", "must be SemVer 2.0.0")
        summary = m.get("summary")
        if not isinstance(summary, str) or not (1 <= len(summary) <= 240):
            self.err("summary", "must be 1..240 characters")
        for key in ("description", "license"):
            if key in m and not isinstance(m[key], str):
                self.err(key, "must be a string")
        for key in ("source", "homepage"):
            if key in m:
                value = m[key]
                if not isinstance(value, str) or not URI_RE.match(value):
                    self.err(key, "must be an absolute URI")

        self.check_types()
        self.check_capabilities()
        self.check_tools()
        self.check_actions()
        self.check_artifacts()
        self.check_policy()
        self.check_agent()
        self.check_provenance()

    def check_types(self) -> None:
        types = self.m.get("types")
        if not isinstance(types, dict) or not types:
            self.err("types", "must be a non-empty object")
            return
        for name, definition in types.items():
            path = f"types.{name}"
            if not isinstance(name, str) or not TYPE_NAME_RE.match(name) or name.lower() in PRIMITIVES:
                self.err(path, "type name must start uppercase and not be a primitive")
                continue
            self.type_names.add(name)
            if not isinstance(definition, dict):
                self.err(path, "must be an object")
                continue
            self.check_keys(definition, {"description", "schema", "mediaType", "examples"}, path)
            if "schema" not in definition:
                self.err(path, "missing required field 'schema'")
            elif not isinstance(definition["schema"], (dict, bool)):
                self.err(f"{path}.schema", "must be an object or boolean")
            for key in ("description", "mediaType"):
                if key in definition and not isinstance(definition[key], str):
                    self.err(f"{path}.{key}", "must be a string")
            if "examples" in definition and not isinstance(definition["examples"], list):
                self.err(f"{path}.examples", "must be an array")

    def check_capabilities(self) -> None:
        caps = self.m.get("capabilities", {})
        if not isinstance(caps, dict):
            self.err("capabilities", "must be an object")
            return
        for alias, definition in caps.items():
            path = f"capabilities.{alias}"
            if not isinstance(alias, str) or not DOTTED_RE.match(alias):
                self.err(path, "alias must be a lowercase dotted identifier")
                continue
            self.cap_names.add(alias)
            if not isinstance(definition, dict):
                self.err(path, "must be an object")
                continue
            self.check_keys(definition, {"kind", "scope", "max"}, path)
            kind = definition.get("kind")
            if not self.valid_effect_kind(kind) and kind not in BUDGET_KINDS:
                self.err(f"{path}.kind", "must be a core effect, budget kind, or x- extension")
            if "scope" in definition and (not isinstance(definition["scope"], str) or not definition["scope"]):
                self.err(f"{path}.scope", "must be a non-empty string")
            max_value = definition.get("max")
            if max_value is not None:
                if isinstance(max_value, bool) or not isinstance(max_value, (int, float)) or max_value <= 0:
                    self.err(f"{path}.max", "must be a positive number")
            if kind in BUDGET_KINDS and max_value is None:
                self.err(path, "budget capability requires max")

    def valid_effect_kind(self, kind: Any) -> bool:
        if not isinstance(kind, str):
            return False
        return kind in CORE_EFFECTS or bool(re.match(r"^x-[a-z][a-z0-9_.-]*$", kind))

    def check_type_ref(self, value: Any, path: str) -> None:
        if isinstance(value, str):
            if value in PRIMITIVES or value in self.type_names:
                return
            self.err(path, f"unknown type reference {value!r}")
        elif isinstance(value, dict):
            if not value:
                self.err(path, "inline schema must not be empty")
        else:
            self.err(path, "must be a primitive, named type, or inline schema")

    def check_requires(self, obj: dict[str, Any], path: str) -> None:
        requires = obj.get("requires")
        if requires is None:
            return
        if not isinstance(requires, list) or not all(isinstance(item, str) for item in requires):
            self.err(f"{path}.requires", "must be an array of capability aliases")
            return
        if len(set(requires)) != len(requires):
            self.err(f"{path}.requires", "must not contain duplicates")
        for alias in requires:
            if alias not in self.cap_names:
                self.err(f"{path}.requires", f"undefined capability alias {alias!r}")

    def check_tools(self) -> None:
        tools = self.m.get("tools")
        if not isinstance(tools, list) or not tools:
            self.err("tools", "must be a non-empty array")
            return
        for index, tool in enumerate(tools):
            path = f"tools[{index}]"
            if not isinstance(tool, dict):
                self.err(path, "must be an object")
                continue
            self.check_keys(
                tool,
                {
                    "name",
                    "summary",
                    "description",
                    "input",
                    "output",
                    "errors",
                    "effects",
                    "purity",
                    "idempotent",
                    "requires",
                    "bindings",
                    "examples",
                },
                path,
            )
            name = tool.get("name")
            if not isinstance(name, str) or not DOTTED_RE.match(name):
                self.err(f"{path}.name", "must be a lowercase dotted identifier")
            elif name in self.tool_names:
                self.err(f"{path}.name", f"duplicate tool name {name!r}")
            else:
                self.tool_names.add(name)
            summary = tool.get("summary")
            if not isinstance(summary, str) or not (1 <= len(summary) <= 240):
                self.err(f"{path}.summary", "must be 1..240 characters")
            if "description" in tool and not isinstance(tool["description"], str):
                self.err(f"{path}.description", "must be a string")
            for key in ("input", "output"):
                if key not in tool:
                    self.err(path, f"missing required field {key!r}")
                else:
                    self.check_type_ref(tool[key], f"{path}.{key}")
            effects = tool.get("effects", [])
            if not isinstance(effects, list) or not all(self.valid_effect_kind(eff) for eff in effects):
                self.err(f"{path}.effects", "must be an array of known effects or x- extensions")
                effects = []
            if len(set(effects)) != len(effects):
                self.err(f"{path}.effects", "must not contain duplicates")
            purity = tool.get("purity", "effectful")
            if purity not in {"pure", "read", "effectful"}:
                self.err(f"{path}.purity", "must be pure, read, or effectful")
            if purity == "pure" and effects:
                self.err(f"{path}.effects", "pure tools must declare no effects")
            if purity == "read" and any(eff not in READ_EFFECTS for eff in effects):
                self.err(f"{path}.effects", "read tools may only declare read effects")
            if "idempotent" in tool and not isinstance(tool["idempotent"], bool):
                self.err(f"{path}.idempotent", "must be a boolean")
            self.check_requires(tool, path)
            if "errors" in tool:
                self.check_errors(tool["errors"], f"{path}.errors")
            if "bindings" in tool:
                self.check_bindings(tool["bindings"], f"{path}.bindings", tool)
            if "examples" in tool:
                self.check_examples(tool["examples"], f"{path}.examples")

    def check_errors(self, errors: Any, path: str) -> None:
        if not isinstance(errors, list):
            self.err(path, "must be an array")
            return
        for index, item in enumerate(errors):
            item_path = f"{path}[{index}]"
            if not isinstance(item, dict):
                self.err(item_path, "must be an object")
                continue
            self.check_keys(item, {"code", "summary", "retryable"}, item_path)
            code = item.get("code")
            if not isinstance(code, str) or not DOTTED_RE.match(code):
                self.err(f"{item_path}.code", "must be a lowercase dotted identifier")
            summary = item.get("summary")
            if not isinstance(summary, str) or not (1 <= len(summary) <= 240):
                self.err(f"{item_path}.summary", "must be 1..240 characters")
            if "retryable" in item and not isinstance(item["retryable"], bool):
                self.err(f"{item_path}.retryable", "must be a boolean")

    def _type_ref_properties(self, type_ref: Any) -> set[str] | None:
        schema: Any = None
        if isinstance(type_ref, str) and type_ref in self.m.get("types", {}):
            definition = self.m["types"][type_ref]
            if isinstance(definition, dict):
                schema = definition.get("schema")
        elif isinstance(type_ref, dict):
            schema = type_ref
        if not isinstance(schema, dict):
            return None
        props = schema.get("properties")
        if not isinstance(props, dict):
            return None
        return set(props.keys())

    def check_binding_http(self, binding: dict[str, Any], item_path: str, tool: dict[str, Any] | None) -> None:
        self.check_keys(
            binding,
            {"kind", "method", "url", "operationId", "openapi", "parameters", "body", "streaming"},
            item_path,
        )
        method = binding.get("method")
        if not isinstance(method, str) or not METHOD_RE.match(method):
            self.err(f"{item_path}.method", "must be an HTTP method")
        url = binding.get("url")
        if not isinstance(url, str) or not url:
            self.err(f"{item_path}.url", "must be a non-empty string")
        for key in ("operationId", "openapi"):
            if key in binding and (not isinstance(binding[key], str) or not binding[key]):
                self.err(f"{item_path}.{key}", "must be a non-empty string")
        input_props = self._type_ref_properties(tool.get("input")) if tool else None
        placeholders = set(PLACEHOLDER_RE.findall(url)) if isinstance(url, str) else set()

        path_names: set[str] = set()
        param_fields: set[str] = set()
        if "parameters" in binding:
            parameters = binding["parameters"]
            if not isinstance(parameters, list):
                self.err(f"{item_path}.parameters", "must be an array")
            else:
                seen_params: set[tuple[str, str]] = set()
                for index, parameter in enumerate(parameters):
                    p_path = f"{item_path}.parameters[{index}]"
                    if not isinstance(parameter, dict):
                        self.err(p_path, "must be an object")
                        continue
                    self.check_keys(parameter, {"in", "name", "field", "style", "explode"}, p_path)
                    location = parameter.get("in")
                    if location not in {"path", "query", "header", "cookie"}:
                        self.err(f"{p_path}.in", "must be path, query, header, or cookie")
                    name = parameter.get("name")
                    if not isinstance(name, str) or not name:
                        self.err(f"{p_path}.name", "must be a non-empty string")
                        name = None
                    field = parameter.get("field", name)
                    if not isinstance(field, str) or not field:
                        self.err(f"{p_path}.field", "must be a non-empty string")
                        field = None
                    if name is not None and location is not None:
                        pair = (str(location), name)
                        if pair in seen_params:
                            self.err(p_path, f"duplicate {location} parameter {name!r}")
                        seen_params.add(pair)
                    if field is not None:
                        param_fields.add(field)
                        if input_props is not None and field not in input_props:
                            self.err(f"{p_path}.field", f"input has no property {field!r}")
                    if location == "path" and name is not None:
                        path_names.add(name)
                    if location == "query":
                        if "style" in parameter and parameter["style"] not in {"form", "deepObject"}:
                            self.err(f"{p_path}.style", "must be form or deepObject")
                        if "explode" in parameter and not isinstance(parameter["explode"], bool):
                            self.err(f"{p_path}.explode", "must be a boolean")
                    else:
                        if "style" in parameter:
                            self.err(f"{p_path}.style", "only query parameters carry a style")
                        if "explode" in parameter:
                            self.err(f"{p_path}.explode", "only query parameters carry explode")
            if "parameters" in binding:
                for placeholder in sorted(placeholders):
                    if placeholder not in path_names:
                        self.err(f"{item_path}.url", f"placeholder {{{placeholder}}} has no path parameter")
                for path_name in sorted(path_names):
                    if path_name not in placeholders:
                        self.err(f"{item_path}.parameters", f"path parameter {path_name!r} is not in the URL")

        if "body" in binding:
            body = binding["body"]
            if not isinstance(body, dict):
                self.err(f"{item_path}.body", "must be an object")
            else:
                self.check_keys(body, {"mode", "field"}, f"{item_path}.body")
                mode = body.get("mode")
                if mode not in {"none", "json"}:
                    self.err(f"{item_path}.body.mode", "must be none or json")
                if "field" in body:
                    field = body["field"]
                    if mode == "none":
                        self.err(f"{item_path}.body.field", "field is only valid when mode is json")
                    if not isinstance(field, str) or not field:
                        self.err(f"{item_path}.body.field", "must be a non-empty string")
                    elif input_props is not None and field not in input_props:
                        self.err(f"{item_path}.body.field", f"input has no property {field!r}")
                    else:
                        param_fields.add(field)

        if "streaming" in binding:
            streaming = binding["streaming"]
            if not isinstance(streaming, dict):
                self.err(f"{item_path}.streaming", "must be an object")
            else:
                self.check_keys(streaming, {"kind"}, f"{item_path}.streaming")
                if streaming.get("kind") != "sse":
                    self.err(f"{item_path}.streaming.kind", "must be sse")

    def check_bindings(self, bindings: Any, path: str, tool: dict[str, Any] | None = None) -> None:
        if not isinstance(bindings, list):
            self.err(path, "must be an array")
            return
        for index, binding in enumerate(bindings):
            item_path = f"{path}[{index}]"
            if not isinstance(binding, dict):
                self.err(item_path, "must be an object")
                continue
            kind = binding.get("kind")
            if kind == "cli":
                self.check_keys(binding, {"kind", "command", "inputMode"}, item_path)
                command = binding.get("command")
                if not isinstance(command, list) or not command or not all(isinstance(c, str) and c for c in command):
                    self.err(f"{item_path}.command", "must be a non-empty string array")
                if "inputMode" in binding and binding["inputMode"] not in {"stdin-json", "arg-json", "file-json"}:
                    self.err(f"{item_path}.inputMode", "unknown input mode")
            elif kind == "http":
                self.check_binding_http(binding, item_path, tool)
            elif kind == "mcp":
                self.check_keys(binding, {"kind", "tool"}, item_path)
                if not isinstance(binding.get("tool"), str) or not binding["tool"]:
                    self.err(f"{item_path}.tool", "must be a non-empty string")
            elif kind == "wasm":
                self.check_keys(binding, {"kind", "world"}, item_path)
                if not isinstance(binding.get("world"), str) or not binding["world"]:
                    self.err(f"{item_path}.world", "must be a non-empty string")
            else:
                self.err(f"{item_path}.kind", "must be cli, http, mcp, or wasm")

    def check_examples(self, examples: Any, path: str) -> None:
        if not isinstance(examples, list):
            self.err(path, "must be an array")
            return
        for index, example in enumerate(examples):
            item_path = f"{path}[{index}]"
            if not isinstance(example, dict):
                self.err(item_path, "must be an object")
                continue
            self.check_keys(example, {"input", "output", "note"}, item_path)
            if "input" not in example:
                self.err(item_path, "missing required field 'input'")
            if "note" in example and not isinstance(example["note"], str):
                self.err(f"{item_path}.note", "must be a string")

    def check_relative_path(self, value: Any, path: str) -> None:
        if not isinstance(value, str) or not value:
            self.err(path, "must be a non-empty relative path")
            return
        if value.startswith("/") or value.startswith("\\") or re.match(r"^[A-Za-z]:", value):
            self.err(path, "must be relative")
            return
        if any(part == ".." for part in re.split(r"[/\\]", value)):
            self.err(path, "must not contain '..'")

    def check_actions(self) -> None:
        actions = self.m.get("actions", [])
        if not isinstance(actions, list):
            self.err("actions", "must be an array")
            return
        for index, action in enumerate(actions):
            path = f"actions[{index}]"
            if not isinstance(action, dict):
                self.err(path, "must be an object")
                continue
            self.check_keys(
                action,
                {
                    "name",
                    "summary",
                    "description",
                    "command",
                    "cwd",
                    "inputs",
                    "outputs",
                    "purity",
                    "cache",
                    "proof",
                    "requires",
                    "toolchain",
                    "environment",
                    "dependsOn",
                    "timeoutSeconds",
                    "limits",
                },
                path,
            )
            name = action.get("name")
            if not isinstance(name, str) or not DOTTED_RE.match(name):
                self.err(f"{path}.name", "must be a lowercase dotted identifier")
            elif name in self.action_names:
                self.err(f"{path}.name", f"duplicate action name {name!r}")
            else:
                self.action_names.add(name)
            for key in ("name", "command", "inputs", "purity"):
                if key not in action:
                    self.err(path, f"missing required field {key!r}")
            if "summary" in action and (not isinstance(action["summary"], str) or not (1 <= len(action["summary"]) <= 240)):
                self.err(f"{path}.summary", "must be 1..240 characters")
            command = action.get("command")
            if not isinstance(command, list) or not command or not all(isinstance(c, str) and c for c in command):
                self.err(f"{path}.command", "must be a non-empty argv string array")
            if "cwd" in action:
                self.check_relative_path(action["cwd"], f"{path}.cwd")
            for key in ("inputs", "outputs"):
                values = action.get(key, [])
                if not isinstance(values, list):
                    self.err(f"{path}.{key}", "must be an array")
                    continue
                for idx, value in enumerate(values):
                    self.check_relative_path(value, f"{path}.{key}[{idx}]")
            if action.get("purity") not in {"pure", "read", "effectful"}:
                self.err(f"{path}.purity", "must be pure, read, or effectful")
            if "cache" in action and action["cache"] not in {"content", "none"}:
                self.err(f"{path}.cache", "must be content or none")
            if "proof" in action and action["proof"] not in {"required", "optional", "none"}:
                self.err(f"{path}.proof", "must be required, optional, or none")
            self.check_requires(action, path)
            if "toolchain" in action:
                toolchain = action["toolchain"]
                if not isinstance(toolchain, list) or not all(
                    isinstance(item, str) and TOOLCHAIN_RE.match(item) for item in toolchain
                ):
                    self.err(f"{path}.toolchain", "must be name@version strings")
            self.check_action_environment(action, path)
            self.check_action_dependencies(action, path)
            if "timeoutSeconds" in action:
                value = action["timeoutSeconds"]
                if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                    self.err(f"{path}.timeoutSeconds", "must be a positive integer")
            if "limits" in action:
                self.check_resource_limits(action["limits"], f"{path}.limits")

        self.check_action_graph()

    def check_resource_limits(self, limits: Any, path: str) -> None:
        if not isinstance(limits, dict):
            self.err(path, "must be an object")
            return
        allowed = {
            "cpuSeconds",
            "memoryBytes",
            "fileSizeBytes",
            "openFiles",
            "processes",
        }
        self.check_keys(limits, allowed, path)
        if not limits:
            self.err(path, "must declare at least one limit")
        for key, value in limits.items():
            if key not in allowed:
                continue
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                self.err(f"{path}.{key}", "must be a positive integer")

    def check_action_environment(self, action: dict[str, Any], path: str) -> None:
        if "environment" not in action:
            return
        environment = action["environment"]
        if not isinstance(environment, dict):
            self.err(f"{path}.environment", "must be an object")
            return
        for name, binding in environment.items():
            binding_path = f"{path}.environment.{name}"
            if not isinstance(name, str) or not ENV_NAME_RE.match(name):
                self.err(binding_path, "environment names must match [A-Za-z_][A-Za-z0-9_]*")
                continue
            if not isinstance(binding, dict):
                self.err(binding_path, "must be an object with value or secret")
                continue
            self.check_keys(binding, {"value", "secret"}, binding_path)
            has_value = "value" in binding
            has_secret = "secret" in binding
            if has_value == has_secret:
                self.err(binding_path, "must declare exactly one of value or secret")
            if has_value and not isinstance(binding["value"], str):
                self.err(f"{binding_path}.value", "must be a string")
            if has_secret:
                secret = binding["secret"]
                if not isinstance(secret, str) or not SECRET_NAME_RE.match(secret):
                    self.err(f"{binding_path}.secret", "must be a logical secret name")

    def check_action_dependencies(self, action: dict[str, Any], path: str) -> None:
        name = action.get("name")
        if "dependsOn" not in action:
            return
        depends_on = action["dependsOn"]
        if not isinstance(depends_on, list) or not all(
            isinstance(item, str) and DOTTED_RE.match(item) for item in depends_on
        ):
            self.err(f"{path}.dependsOn", "must be an array of action names")
            return
        if len(set(depends_on)) != len(depends_on):
            self.err(f"{path}.dependsOn", "must not contain duplicates")
        if isinstance(name, str):
            self.action_dependencies[name] = list(depends_on)

    def check_action_graph(self) -> None:
        for name, dependencies in self.action_dependencies.items():
            for dependency in dependencies:
                if dependency not in self.action_names:
                    self.err(
                        f"actions.{name}.dependsOn",
                        f"unknown action {dependency!r}",
                    )
                elif dependency == name:
                    self.err(f"actions.{name}.dependsOn", "action may not depend on itself")
        visiting: set[str] = set()
        visited: set[str] = set()

        def has_cycle(name: str) -> bool:
            if name in visiting:
                return True
            if name in visited:
                return False
            visiting.add(name)
            for dependency in self.action_dependencies.get(name, []):
                if dependency in self.action_names and has_cycle(dependency):
                    return True
            visiting.remove(name)
            visited.add(name)
            return False

        for name in sorted(self.action_dependencies):
            if has_cycle(name):
                self.err(f"actions.{name}.dependsOn", "action dependency graph contains a cycle")
                break

    def check_artifacts(self) -> None:
        artifacts = self.m.get("artifacts", [])
        if not isinstance(artifacts, list):
            self.err("artifacts", "must be an array")
            return
        for index, artifact in enumerate(artifacts):
            path = f"artifacts[{index}]"
            if not isinstance(artifact, dict):
                self.err(path, "must be an object")
                continue
            self.check_keys(artifact, {"name", "mediaType", "producedBy", "path", "description"}, path)
            name = artifact.get("name")
            if not isinstance(name, str) or not DOTTED_RE.match(name):
                self.err(f"{path}.name", "must be a lowercase dotted identifier")
            elif name in self.artifact_names:
                self.err(f"{path}.name", f"duplicate artifact name {name!r}")
            else:
                self.artifact_names.add(name)
            for key in ("mediaType", "description"):
                if key in artifact and not isinstance(artifact[key], str):
                    self.err(f"{path}.{key}", "must be a string")
            if "producedBy" in artifact:
                producer = artifact["producedBy"]
                if producer not in self.tool_names and producer not in self.action_names:
                    self.err(f"{path}.producedBy", f"unknown tool or action {producer!r}")
            if "path" in artifact:
                self.check_relative_path(artifact["path"], f"{path}.path")

    def check_policy(self) -> None:
        policy = self.m.get("policy")
        if policy is None:
            return
        if not isinstance(policy, dict):
            self.err("policy", "must be an object")
            return
        self.check_keys(policy, {"http"}, "policy")
        if "http" not in policy:
            return
        http = policy["http"]
        if not isinstance(http, dict):
            self.err("policy.http", "must be an object")
            return
        self.check_keys(http, {"timeoutMs", "auth", "retry", "errorMap", "allowTools"}, "policy.http")
        if "timeoutMs" in http:
            value = http["timeoutMs"]
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                self.err("policy.http.timeoutMs", "must be a positive integer")
        if "auth" in http:
            self.check_http_auth(http["auth"])
        if "retry" in http:
            self.check_http_retry(http["retry"])
        if "errorMap" in http:
            self.check_http_error_map(http["errorMap"])
        if "allowTools" in http:
            allow = http["allowTools"]
            if (
                not isinstance(allow, list)
                or not allow
                or not all(isinstance(value, str) and value for value in allow)
            ):
                self.err("policy.http.allowTools", "must be a non-empty array of tool names")
            else:
                if len(set(allow)) != len(allow):
                    self.err("policy.http.allowTools", "must not contain duplicates")
                for index, name in enumerate(allow):
                    if name not in self.tool_names:
                        self.err(f"policy.http.allowTools[{index}]", f"unknown tool {name!r}")
                    else:
                        has_http = False
                        for tool in self.m.get("tools", []):
                            if isinstance(tool, dict) and tool.get("name") == name:
                                has_http = any(
                                    isinstance(binding, dict) and binding.get("kind") == "http"
                                    for binding in tool.get("bindings", []) or []
                                )
                                break
                        if not has_http:
                            self.err(
                                f"policy.http.allowTools[{index}]",
                                f"tool {name!r} has no HTTP binding",
                            )

    def check_http_auth(self, auth: Any) -> None:
        if not isinstance(auth, dict):
            self.err("policy.http.auth", "must be an object")
            return
        self.check_keys(
            auth, {"kind", "secret", "username", "header", "prefix"}, "policy.http.auth"
        )
        kind = auth.get("kind")
        if kind not in {"bearer", "basic", "header"}:
            self.err("policy.http.auth.kind", "must be bearer, basic, or header")
        secret = auth.get("secret")
        if not isinstance(secret, str) or not SECRET_NAME_RE.match(secret):
            self.err(
                "policy.http.auth.secret",
                "must be a logical secret-store name, never a secret value",
            )
        if kind == "basic":
            username = auth.get("username")
            if not isinstance(username, str) or not username:
                self.err("policy.http.auth.username", "required for basic auth")
        elif "username" in auth:
            self.err("policy.http.auth.username", "only valid for basic auth")
        if kind == "header":
            header = auth.get("header")
            if not isinstance(header, str) or not HEADER_NAME_RE.match(header):
                self.err("policy.http.auth.header", "required for header auth")
            if "prefix" in auth and not isinstance(auth["prefix"], str):
                self.err("policy.http.auth.prefix", "must be a string")
        else:
            if "header" in auth:
                self.err("policy.http.auth.header", "only valid for header auth")
            if "prefix" in auth:
                self.err("policy.http.auth.prefix", "only valid for header auth")

    def check_http_retry(self, retry: Any) -> None:
        if not isinstance(retry, dict):
            self.err("policy.http.retry", "must be an object")
            return
        self.check_keys(
            retry,
            {"maxAttempts", "backoffMs", "maxBackoffMs", "retryOnStatuses", "retryUnsafe"},
            "policy.http.retry",
        )
        max_attempts = retry.get("maxAttempts")
        if (
            isinstance(max_attempts, bool)
            or not isinstance(max_attempts, int)
            or not (1 <= max_attempts <= 10)
        ):
            self.err("policy.http.retry.maxAttempts", "must be an integer from 1 to 10")
        backoff: int | None = None
        max_backoff: int | None = None
        if "backoffMs" in retry:
            value = retry["backoffMs"]
            if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 600000):
                self.err("policy.http.retry.backoffMs", "must be an integer from 0 to 600000")
            else:
                backoff = value
        if "maxBackoffMs" in retry:
            value = retry["maxBackoffMs"]
            if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 600000):
                self.err("policy.http.retry.maxBackoffMs", "must be an integer from 0 to 600000")
            else:
                max_backoff = value
        if backoff is not None and max_backoff is not None and max_backoff < backoff:
            self.err("policy.http.retry.maxBackoffMs", "must not be less than backoffMs")
        if "retryOnStatuses" in retry:
            statuses = retry["retryOnStatuses"]
            if (
                not isinstance(statuses, list)
                or not all(
                    isinstance(value, int)
                    and not isinstance(value, bool)
                    and 100 <= value <= 599
                    for value in statuses
                )
            ):
                self.err("policy.http.retry.retryOnStatuses", "must be HTTP status codes 100..599")
            elif len(set(statuses)) != len(statuses):
                self.err("policy.http.retry.retryOnStatuses", "must not contain duplicates")
        if "retryUnsafe" in retry and not isinstance(retry["retryUnsafe"], bool):
            self.err("policy.http.retry.retryUnsafe", "must be a boolean")

    def check_http_error_map(self, entries: Any) -> None:
        if not isinstance(entries, list):
            self.err("policy.http.errorMap", "must be an array")
            return
        seen: set[str] = set()
        for index, entry in enumerate(entries):
            path = f"policy.http.errorMap[{index}]"
            if not isinstance(entry, dict):
                self.err(path, "must be an object")
                continue
            self.check_keys(entry, {"status", "code", "retryable"}, path)
            status = entry.get("status")
            valid_status = (
                isinstance(status, int)
                and not isinstance(status, bool)
                and 100 <= status <= 599
            ) or (isinstance(status, str) and bool(STATUS_KEY_RE.match(status)))
            if not valid_status:
                self.err(f"{path}.status", "must be an HTTP status code, 4xx..5xx, or default")
            else:
                key = str(status)
                if key in seen:
                    self.err(f"{path}.status", f"duplicate mapping for {key!r}")
                seen.add(key)
            code = entry.get("code")
            if not isinstance(code, str) or not DOTTED_RE.match(code):
                self.err(f"{path}.code", "must be a lowercase dotted identifier")
            if "retryable" in entry and not isinstance(entry["retryable"], bool):
                self.err(f"{path}.retryable", "must be a boolean")

    def check_agent(self) -> None:
        agent = self.m.get("agent")
        if agent is None:
            return
        if not isinstance(agent, dict):
            self.err("agent", "must be an object")
            return
        self.check_keys(agent, {"instructions", "useWhen", "avoidWhen", "examples", "evals", "context"}, "agent")
        if "instructions" in agent and not isinstance(agent["instructions"], str):
            self.err("agent.instructions", "must be a string")
        for key in ("useWhen", "avoidWhen"):
            if key in agent:
                values = agent[key]
                if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
                    self.err(f"agent.{key}", "must be an array of non-empty strings")
        if "examples" in agent:
            examples = agent["examples"]
            if not isinstance(examples, list):
                self.err("agent.examples", "must be an array")
            else:
                for index, example in enumerate(examples):
                    path = f"agent.examples[{index}]"
                    if not isinstance(example, dict):
                        self.err(path, "must be an object")
                        continue
                    self.check_keys(example, {"tool", "input", "output", "note"}, path)
                    tool = example.get("tool")
                    if not isinstance(tool, str) or tool not in self.tool_names:
                        self.err(f"{path}.tool", "must name a declared tool")
                    if "input" not in example:
                        self.err(path, "missing required field 'input'")
                    for key in ("output", "note"):
                        if key == "note" and key in example and not isinstance(example[key], str):
                            self.err(f"{path}.{key}", "must be a string")
        if "evals" in agent:
            evals = agent["evals"]
            if not isinstance(evals, list):
                self.err("agent.evals", "must be an array")
            else:
                for index, item in enumerate(evals):
                    path = f"agent.evals[{index}]"
                    if not isinstance(item, dict):
                        self.err(path, "must be an object")
                        continue
                    self.check_keys(item, {"name", "tool", "input", "expect"}, path)
                    if not isinstance(item.get("name"), str) or not item["name"]:
                        self.err(f"{path}.name", "must be a non-empty string")
                    if "tool" in item and item["tool"] not in self.tool_names:
                        self.err(f"{path}.tool", "must name a declared tool")
                    if "input" not in item:
                        self.err(path, "missing required field 'input'")
        if "context" in agent:
            values = agent["context"]
            if not isinstance(values, list):
                self.err("agent.context", "must be an array")
            else:
                for index, value in enumerate(values):
                    self.check_relative_path(value, f"agent.context[{index}]")

    def check_provenance(self) -> None:
        provenance = self.m.get("provenance")
        if provenance is None:
            return
        if not isinstance(provenance, dict):
            self.err("provenance", "must be an object")
            return
        self.check_keys(provenance, {"digest", "signatures"}, "provenance")
        digest = provenance.get("digest")
        if digest is not None:
            if not isinstance(digest, str) or not digest.startswith("sha256:") or not HEX64_RE.match(digest[7:]):
                self.err("provenance.digest", "must be sha256:<64 lowercase hex>")
            else:
                expected = digest_manifest(self.m)
                if digest != expected:
                    self.err("provenance.digest", f"does not match manifest digest {expected}")
        signatures = provenance.get("signatures", [])
        if not isinstance(signatures, list):
            self.err("provenance.signatures", "must be an array")
            return
        if signatures and digest is None:
            self.err("provenance.digest", "required when signatures are present")
        for index, sig in enumerate(signatures):
            path = f"provenance.signatures[{index}]"
            if not isinstance(sig, dict):
                self.err(path, "must be an object")
                continue
            self.check_keys(sig, {"alg", "key", "sig", "publisher", "signedAt"}, path)
            if sig.get("alg") != "ed25519":
                self.err(f"{path}.alg", "must be ed25519")
            if not isinstance(sig.get("key"), str) or not KEY_RE.match(sig["key"]):
                self.err(f"{path}.key", "must be base64url raw 32-byte key without padding")
            if not isinstance(sig.get("sig"), str) or not SIG_RE.match(sig["sig"]):
                self.err(f"{path}.sig", "must be base64url raw 64-byte signature without padding")
            for key in ("publisher", "signedAt"):
                if key in sig and not isinstance(sig[key], str):
                    self.err(f"{path}.{key}", "must be a string")
            if (
                digest is not None
                and isinstance(digest, str)
                and digest.startswith("sha256:")
                and isinstance(sig.get("key"), str)
                and isinstance(sig.get("sig"), str)
                and KEY_RE.match(sig["key"])
                and SIG_RE.match(sig["sig"])
            ):
                try:
                    public = _b64url_decode(sig["key"])
                    signature = _b64url_decode(sig["sig"])
                    message = b"keel/v1/manifest\n" + digest[7:].encode("ascii")
                    if not ed25519.verify(public, message, signature):
                        self.err(f"{path}.sig", "ed25519 signature does not verify")
                except Exception:
                    self.err(f"{path}.sig", "ed25519 signature is malformed")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def validate_manifest(manifest: dict[str, Any]) -> list[str]:
    validator = Validator(manifest)
    validator.run()
    return validator.errors


def conformance(manifest: dict[str, Any]) -> dict[str, Any]:
    """Report which Keel conformance levels a valid manifest meets."""
    errors = validate_manifest(manifest)
    levels: list[str] = []
    reasons: dict[str, str] = {}
    if errors:
        return {"valid": False, "errors": errors, "levels": [], "highest": None}
    levels.append("core")

    tools = manifest.get("tools", [])
    actions = manifest.get("actions", [])
    artifacts = manifest.get("artifacts", [])
    capabilities = manifest.get("capabilities", {})

    if any(tool.get("bindings") for tool in tools):
        levels.append("bound")
    else:
        reasons["bound"] = "no tool declares a binding"

    cached_ok = bool(actions) and all(
        action.get("command") and action.get("inputs") is not None and action.get("purity")
        for action in actions
    )
    missing_for_cache = [
        action.get("name", "?")
        for action in actions
        if action.get("cache") == "content"
        and (not action.get("outputs") or not action.get("toolchain"))
    ]
    if cached_ok and not missing_for_cache:
        levels.append("cached")
    elif not cached_ok:
        reasons["cached"] = "no complete action with command, inputs, and purity"
    else:
        reasons["cached"] = (
            "cache:content actions lack outputs or toolchain: "
            + ", ".join(str(name) for name in missing_for_cache)
        )

    provenance = manifest.get("provenance") or {}
    has_proof_action = any(action.get("proof") == "required" for action in actions)
    has_signed_provenance = bool(provenance.get("digest") and provenance.get("signatures"))
    if "cached" in levels and has_proof_action and has_signed_provenance:
        levels.append("verified")
    else:
        if "cached" not in levels:
            reasons["verified"] = "requires cached"
        elif not has_proof_action:
            reasons["verified"] = "no proof:required action"
        else:
            reasons["verified"] = "missing digest or signature in provenance"

    tool_governed = all(not tool.get("effects") or tool.get("requires") for tool in tools)
    action_governed = all(
        action.get("purity") == "pure" or action.get("requires") for action in actions
    )
    if capabilities and tool_governed and action_governed:
        levels.append("governed")
    else:
        if not capabilities:
            reasons["governed"] = "no capabilities declared"
        elif not tool_governed:
            reasons["governed"] = "a tool with effects does not list requires"
        else:
            reasons["governed"] = "an effectful/read action does not list requires"

    # Highest is the most advanced met level by ladder position; governed is a
    # side grade that requires core only per spec section 9.
    order = ["core", "bound", "cached", "verified", "governed"]
    highest = max(levels, key=order.index)
    return {"valid": True, "levels": levels, "highest": highest, "reasons": reasons}
