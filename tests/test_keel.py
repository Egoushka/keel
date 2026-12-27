from __future__ import annotations

import base64
import copy
import importlib.util
import io
import json
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from keel.actionkey import action_key, action_key_fields, tree_digest, tree_entries  # noqa: E402
from keel import ed25519  # noqa: E402
from keel.canonical import canonical_json, digest_manifest  # noqa: E402
from keel.cli import main as cli_main  # noqa: E402
from keel.contracts import (  # noqa: E402
    contract_digest,
    contract_kind,
    sign_contract,
    validate_contract,
    verify_contract,
)
from keel.diagnostics import diagnostics_from_errors  # noqa: E402
from keel.generators import generate_outputs  # noqa: E402
from keel.importers import export_openapi, import_mcp, import_openapi  # noqa: E402
from keel.ir import build_ir, ir_digest  # noqa: E402
from keel.signing import keygen, seed_from_text, sign_manifest  # noqa: E402
from keel.validate import conformance, validate_manifest  # noqa: E402

DIAGNOSTIC_CODE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")


def load_example(name: str) -> dict:
    return json.loads((ROOT / "examples" / name).read_text(encoding="utf-8"))


def assert_diagnostics_shape(test: unittest.TestCase, diagnostics: list[dict]) -> None:
    test.assertIsInstance(diagnostics, list)
    for item in diagnostics:
        test.assertIn("code", item)
        test.assertIn("severity", item)
        test.assertIn("message", item)
        test.assertIn(item["severity"], {"error", "warning", "info"})
        test.assertRegex(item["code"], DIAGNOSTIC_CODE_RE)
        test.assertTrue(item["message"])
        test.assertLessEqual(
            set(item),
            {"code", "severity", "message", "file", "span", "expected", "found", "fix", "related"},
        )
        if "file" in item:
            test.assertTrue(item["file"])


class CanonicalJsonTests(unittest.TestCase):
    def test_key_order_numbers_and_escapes(self) -> None:
        value = {"b": 1, "a": [True, None, -0.0, 1e21, 1e-7, 0.000001, 1.0]}
        self.assertEqual(
            canonical_json(value),
            '{"a":[true,null,0,1e+21,1e-7,0.000001,1],"b":1}',
        )
        self.assertEqual(canonical_json({"s": "a\"b\\c\n\t\x01"}), '{"s":"a\\"b\\\\c\\n\\t\\u0001"}')
        self.assertEqual(canonical_json({"😀": 1, "\ue000": 2}), '{"😀":1,"\ue000":2}')

    def test_digest_ignores_provenance_and_key_order(self) -> None:
        manifest = load_example("minimal.keel.json")
        reordered = dict(reversed(list(manifest.items())))
        self.assertEqual(digest_manifest(manifest), digest_manifest(reordered))
        signed = copy.deepcopy(manifest)
        signed["provenance"] = {"digest": digest_manifest(manifest), "signatures": []}
        self.assertEqual(digest_manifest(signed), digest_manifest(manifest))


class ActionKeyTests(unittest.TestCase):
    def test_tree_entries_digest_and_action_key_are_stable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.txt").write_text("hello\n", encoding="utf-8")
            script = root / "src" / "run.sh"
            script.write_text("#!/bin/sh\n", encoding="utf-8")
            script.chmod(0o755)
            (root / "src" / ".git").mkdir()
            (root / "src" / ".git" / "ignored").write_text("no", encoding="utf-8")
            entries = tree_entries(root, ["src/**"])
            self.assertEqual([entry["path"] for entry in entries], ["src/a.txt", "src/run.sh"])
            self.assertTrue(entries[1]["executable"])
            self.assertEqual(
                tree_digest(root, ["src/**"]),
                "sha256:abd706510564c75bac30966229feaed5684db93675715f54ed6c8c5df214a3cc",
            )
            manifest = load_example("scanner.keel.json")
            action = manifest["actions"][0]
            self.assertEqual(
                action_key(manifest, action, tree_digest(root, ["src/**"])),
                "sha256:18461703daa66ef47e8440b47e475fcc408a9ef635f2541f699e527dabc8643c",
            )
            manifest["actions"][0]["command"] = ["sh", "other.sh"]
            self.assertNotEqual(
                action_key(manifest, action, tree_digest(root, ["src/**"])),
                "sha256:18461703daa66ef47e8440b47e475fcc408a9ef635f2541f699e527dabc8643c",
            )

    def test_action_environment_and_dependencies(self) -> None:
        manifest = copy.deepcopy(load_example("scanner.keel.json"))
        action = manifest["actions"][0]
        tree = "sha256:" + "0" * 64
        base_key = action_key(manifest, action, tree)
        action["environment"] = {
            "TOKEN": {"secret": "scanner.api_token"},
            "MODE": {"value": "check"},
        }
        env_key = action_key(manifest, action, tree)
        self.assertNotEqual(env_key, base_key)
        fields = action_key_fields(manifest, action, tree)
        self.assertEqual(
            fields["environment"],
            {"MODE": {"value": "check"}, "TOKEN": {"secret": "scanner.api_token"}},
        )
        self.assertNotIn("secretValue", json.dumps(fields))
        action["environment"]["TOKEN"] = {"secret": "scanner.api_token_v2"}
        self.assertNotEqual(action_key(manifest, action, tree), env_key)
        self.assertEqual(validate_manifest(manifest), [])

        action["environment"]["BAD-NAME"] = {"value": "x"}
        action["environment"]["BOTH"] = {"value": "x", "secret": "y"}
        action["environment"]["NEITHER"] = {}
        errors = validate_manifest(manifest)
        self.assertTrue(any("environment" in error for error in errors), errors)

        graph = copy.deepcopy(load_example("scanner.keel.json"))
        second = copy.deepcopy(graph["actions"][0])
        second["name"] = "build"
        graph["actions"].append(second)
        graph["actions"][0]["dependsOn"] = ["build"]
        self.assertEqual(validate_manifest(graph), [])
        self.assertNotEqual(
            action_key(graph, graph["actions"][0], tree),
            action_key(load_example("scanner.keel.json"), second, tree),
        )
        graph["actions"][1]["dependsOn"] = ["test"]
        errors = validate_manifest(graph)
        self.assertTrue(any("cycle" in error for error in errors), errors)
        graph["actions"][1]["dependsOn"] = ["missing"]
        errors = validate_manifest(graph)
        self.assertTrue(any("unknown action" in error for error in errors), errors)
        graph["actions"][1]["dependsOn"] = ["build"]
        errors = validate_manifest(graph)
        self.assertTrue(any("itself" in error for error in errors), errors)

    def test_tree_rejects_symlinks_escapes_and_hashes_empty_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("a", encoding="utf-8")
            (root / "link").symlink_to(root / "a.txt")
            with self.assertRaisesRegex(ValueError, "symlink"):
                tree_digest(root, ["**"])
            with self.assertRaisesRegex(ValueError, "must not contain"):
                tree_digest(root, ["../a.txt"])
            self.assertEqual(
                tree_digest(root, ["missing/**"]),
                "sha256:" + __import__("hashlib").sha256(b"[]").hexdigest(),
            )

    def test_action_key_cli_reports_tree_and_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.txt").write_text("hello\n", encoding="utf-8")
            manifest = copy.deepcopy(load_example("scanner.keel.json"))
            manifest["actions"][0]["inputs"] = ["src/**"]
            path = root / "keel.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli_main(["action-key", str(path), "--action", "test"])
            self.assertEqual(code, 0)
            result = json.loads(out.getvalue())
            self.assertEqual(result["action"], "test")
            self.assertEqual(result["tree"], tree_digest(root, ["src/**"]))
            self.assertEqual(
                result["key"], action_key(manifest, manifest["actions"][0], result["tree"])
            )
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli_main(["action-key", str(path), "--action", "missing"])
            self.assertEqual(code, 1)
            self.assertIn("keel.unknown_action", out.getvalue())


class ValidatorTests(unittest.TestCase):
    def test_examples_validate_and_report_conformance(self) -> None:
        minimal = load_example("minimal.keel.json")
        scanner = load_example("scanner.keel.json")
        self.assertEqual(validate_manifest(minimal), [])
        self.assertEqual(validate_manifest(scanner), [])
        self.assertEqual(conformance(minimal)["levels"], ["core", "bound"])
        self.assertEqual(
            conformance(scanner)["levels"], ["core", "bound", "cached", "governed"]
        )
        self.assertEqual(conformance(scanner)["highest"], "governed")

    def test_action_resource_limits_validate(self) -> None:
        manifest = copy.deepcopy(load_example("scanner.keel.json"))
        manifest["actions"][0]["limits"] = {
            "cpuSeconds": 2,
            "memoryBytes": 67108864,
            "fileSizeBytes": 1048576,
            "openFiles": 64,
            "processes": 16,
        }
        self.assertEqual(validate_manifest(manifest), [])
        for limits in (
            {},
            {"cpuSeconds": 0},
            {"memoryBytes": True},
            {"fileSizeBytes": -1},
            {"openFiles": "16"},
            {"processes": 1.5},
            {"bogus": 1},
        ):
            bad = copy.deepcopy(manifest)
            bad["actions"][0]["limits"] = limits
            with self.subTest(limits=limits):
                self.assertTrue(validate_manifest(bad))

    def test_http_policy_and_binding_validation(self) -> None:
        manifest = copy.deepcopy(load_example("scanner.keel.json"))
        manifest["policy"] = {
            "http": {
                "timeoutMs": 5000,
                "auth": {"kind": "bearer", "secret": "example.api_token"},
                "retry": {
                    "maxAttempts": 3,
                    "backoffMs": 50,
                    "maxBackoffMs": 2000,
                    "retryOnStatuses": [429, 503],
                    "retryUnsafe": False,
                },
                "errorMap": [
                    {"status": 422, "code": "scan.invalid", "retryable": False},
                    {"status": "5xx", "code": "scan.unavailable"},
                    {"status": "default", "code": "scan.error"},
                ],
                "allowTools": ["scan_diff"],
            }
        }
        self.assertEqual(validate_manifest(manifest), [])

        base = load_example("scanner.keel.json")
        cases: list[dict] = []

        def add_policy(http: dict) -> None:
            case = copy.deepcopy(base)
            case["policy"] = {"http": http}
            cases.append(case)

        add_policy({"auth": {"kind": "bearer", "secret": "not a name!"}})
        add_policy({"auth": {"kind": "basic", "secret": "example.token"}})
        add_policy({"auth": {"kind": "header", "secret": "example.token"}})
        add_policy({"retry": {"maxAttempts": 0}})
        add_policy({"retry": {"maxAttempts": 2, "backoffMs": 20, "maxBackoffMs": 10}})
        add_policy({"retry": {"maxAttempts": 2, "retryOnStatuses": [503, 503]}})
        add_policy({"errorMap": [{"status": 422, "code": "bad code"}]})
        add_policy(
            {
                "errorMap": [
                    {"status": 422, "code": "scan.bad"},
                    {"status": 422, "code": "scan.other"},
                ]
            }
        )
        add_policy({"allowTools": []})
        add_policy({"allowTools": ["missing"]})

        no_http = copy.deepcopy(base)
        tool = copy.deepcopy(no_http["tools"][0])
        tool["name"] = "scan_local"
        tool["bindings"] = [{"kind": "cli", "command": ["scanner", "scan"]}]
        no_http["tools"].append(tool)
        no_http["policy"] = {"http": {"allowTools": ["scan_local"]}}
        cases.append(no_http)

        def add_binding(binding_change: dict) -> None:
            case = copy.deepcopy(base)
            case["tools"][0]["bindings"][-1].update(binding_change)
            cases.append(case)

        add_binding(
            {"url": "/scan/{id}", "parameters": [{"in": "query", "name": "q", "field": "diff"}]}
        )
        add_binding(
            {
                "url": "/scan",
                "parameters": [
                    {"in": "header", "name": "X-Diff", "field": "diff", "style": "form"}
                ],
            }
        )
        add_binding(
            {"url": "/scan", "parameters": [{"in": "query", "name": "q", "field": "missing"}]}
        )
        add_binding({"body": {"mode": "json", "field": "missing"}})
        add_binding({"body": {"mode": "none", "field": "diff"}})
        add_binding({"streaming": {"kind": "ndjson"}})
        for index, case in enumerate(cases):
            with self.subTest(case=index):
                self.assertTrue(validate_manifest(case))

    def test_rejections(self) -> None:
        base = load_example("scanner.keel.json")
        cases = []
        duplicate = copy.deepcopy(base)
        duplicate["tools"].append(copy.deepcopy(duplicate["tools"][0]))
        cases.append(duplicate)
        missing_cap = copy.deepcopy(base)
        missing_cap["tools"][0]["requires"] = ["nope"]
        cases.append(missing_cap)
        abs_path = copy.deepcopy(base)
        abs_path["actions"][0]["inputs"] = ["/etc/passwd"]
        cases.append(abs_path)
        dotdot = copy.deepcopy(base)
        dotdot["actions"][0]["outputs"] = ["../out"]
        cases.append(dotdot)
        bad_version = copy.deepcopy(base)
        bad_version["version"] = "1.0"
        cases.append(bad_version)
        unknown_field = copy.deepcopy(base)
        unknown_field["surprise"] = True
        cases.append(unknown_field)
        bad_digest = copy.deepcopy(base)
        bad_digest["provenance"] = {"digest": "sha256:" + "0" * 64}
        cases.append(bad_digest)
        bad_sig = copy.deepcopy(base)
        bad_sig["provenance"] = {
            "digest": digest_manifest(base),
            "signatures": [{"alg": "ed25519", "key": "A" * 43, "sig": "A" * 86}],
        }
        cases.append(bad_sig)
        for case in cases:
            with self.subTest(case=len(case)):
                self.assertTrue(validate_manifest(case))

    def test_diagnostics_shape(self) -> None:
        manifest = load_example("scanner.keel.json")
        manifest["tools"][0]["requires"] = ["missing.cap"]
        manifest["actions"][0]["inputs"] = ["../escape"]
        diagnostics = diagnostics_from_errors(validate_manifest(manifest), "keel.json")
        assert_diagnostics_shape(self, diagnostics)
        codes = {item["code"] for item in diagnostics}
        self.assertIn("keel.unknown_capability", codes)
        self.assertIn("keel.invalid_path", codes)


class Ed25519AndSigningTests(unittest.TestCase):
    def test_rfc8032_test_one(self) -> None:
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        public = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        signature = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(ed25519.public_key(seed), public)
        self.assertEqual(ed25519.sign(seed, b""), signature)
        self.assertTrue(ed25519.verify(public, b"", signature))
        self.assertFalse(ed25519.verify(public, b"x", signature))

    def test_manifest_sign_and_tamper(self) -> None:
        manifest = load_example("scanner.keel.json")
        keys = keygen()
        seed = seed_from_text(keys["seedHex"])
        signed = sign_manifest(manifest, seed, publisher="example.org")
        self.assertEqual(validate_manifest(signed), [])
        self.assertIn("verified", conformance(signed)["levels"])
        self.assertIn("governed", conformance(signed)["levels"])
        tampered = copy.deepcopy(signed)
        tampered["summary"] = tampered["summary"] + "!"
        self.assertTrue(validate_manifest(tampered))
        bad_sig = copy.deepcopy(signed)
        sig = bad_sig["provenance"]["signatures"][0]
        sig["sig"] = ("A" if sig["sig"][0] != "A" else "B") + sig["sig"][1:]
        self.assertTrue(validate_manifest(bad_sig))
        self.assertTrue(any("does not verify" in e for e in validate_manifest(bad_sig)))


class IrTests(unittest.TestCase):
    def test_ir_is_deterministic_and_sorted(self) -> None:
        manifest = load_example("scanner.keel.json")
        reordered = {
            "tools": manifest["tools"],
            "types": dict(reversed(list(manifest["types"].items()))),
            **{k: v for k, v in manifest.items() if k not in {"tools", "types"}},
        }
        ir1 = build_ir(manifest)
        ir2 = build_ir(reordered)
        self.assertEqual(ir_digest(ir1), ir_digest(ir2))
        self.assertEqual(canonical_json(ir1), canonical_json(ir2))
        self.assertEqual(
            [t["name"] for t in ir1["tools"]],
            sorted(t["name"] for t in ir1["tools"]),
        )
        self.assertIn("ScanInput", ir1["types"])


class ImporterTests(unittest.TestCase):
    OPENAPI = {
        "openapi": "3.1.0",
        "info": {"title": "Scan API", "version": "1.2.3", "description": "Scans diffs."},
        "components": {
            "schemas": {
                "Finding": {
                    "type": "object",
                    "required": ["rule"],
                    "properties": {"rule": {"type": "string"}},
                    "additionalProperties": False,
                },
                "ScanRequest": {
                    "type": "object",
                    "required": ["diff"],
                    "properties": {"diff": {"type": "string"}},
                    "additionalProperties": False,
                },
                "ScanResponse": {
                    "type": "object",
                    "required": ["findings", "inputDigest"],
                    "properties": {
                        "findings": {"type": "array", "items": {"$ref": "#/components/schemas/Finding"}},
                        "inputDigest": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
                    },
                    "additionalProperties": False,
                },
            }
        },
        "paths": {
            "/scan": {
                "post": {
                    "operationId": "scanDiff",
                    "summary": "Scan a unified diff.",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/ScanRequest"}
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/ScanResponse"}
                                }
                            },
                        }
                    },
                }
            },
            "/items/{id}": {
                "get": {
                    "operationId": "getItem",
                    "summary": "Get one item.",
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["id"],
                                        "properties": {"id": {"type": "string"}},
                                    }
                                }
                            },
                        }
                    },
                }
            },
        },
    }

    def test_openapi_import_and_export(self) -> None:
        manifest = import_openapi(self.OPENAPI, name="scan_api", source="scan.openapi.json")
        self.assertEqual(validate_manifest(manifest), [])
        self.assertEqual(manifest["name"], "scan_api")
        self.assertEqual(manifest["version"], "1.2.3")
        tools = {tool["name"]: tool for tool in manifest["tools"]}
        self.assertIn("scan_diff", tools)
        self.assertIn("get_item", tools)
        binding = tools["scan_diff"]["bindings"][0]
        self.assertEqual(binding["kind"], "http")
        self.assertEqual(binding["method"], "POST")
        self.assertEqual(binding["url"], "/scan")
        self.assertEqual(binding["operationId"], "scanDiff")
        self.assertIn("net.http", tools["scan_diff"]["requires"])
        self.assertEqual(tools["scan_diff"]["purity"], "effectful")
        self.assertEqual(tools["get_item"]["purity"], "read")
        self.assertIn("ScanDiffInput", manifest["types"])
        self.assertIn("ScanResponse", manifest["types"])
        exported = export_openapi(manifest)
        self.assertIn("/scan", exported["paths"])
        self.assertIn("post", exported["paths"]["/scan"])
        self.assertIn("/items/{id}", exported["paths"])

    def test_openapi_generated_type_names_are_valid_on_collision(self) -> None:
        document = {
            "openapi": "3.1.0",
            "info": {"title": "Collision API", "version": "0.1.0"},
            "components": {
                "schemas": {
                    "Form.Fields_1": {
                        "type": "object",
                        "properties": {"value": {"type": "string"}},
                    },
                    "ThingCreateInput": {
                        "type": "object",
                        "properties": {"name": {"type": "string"}},
                    },
                }
            },
            "paths": {
                "/thing": {
                    "post": {
                        "operationId": "thing.create",
                        "summary": "Create a thing.",
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["name"],
                                        "properties": {"name": {"type": "string"}},
                                    }
                                }
                            },
                        },
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {"ok": {"type": "boolean"}},
                                        }
                                    }
                                },
                            }
                        },
                    }
                }
            },
        }
        manifest = import_openapi(document, name="collision_api")
        self.assertEqual(validate_manifest(manifest), [])
        self.assertIn("FormFields1", manifest["types"])
        for name in manifest["types"]:
            self.assertRegex(name, r"^[A-Z][A-Za-z0-9]*$")
        tool = manifest["tools"][0]
        self.assertIn(tool["input"], manifest["types"])
        self.assertIn(tool["output"], manifest["types"])

    def test_openapi_allowlist_and_http_metadata(self) -> None:
        document = {
            "openapi": "3.1.0",
            "info": {"title": "Meta API", "version": "1.0.0", "description": "Metadata test."},
            "components": {
                "parameters": {
                    "ItemId": {
                        "name": "item_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                },
                "requestBodies": {
                    "ItemBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["name"],
                                    "properties": {"name": {"type": "string"}},
                                }
                            }
                        },
                    }
                },
            },
            "paths": {
                "/items/{item_id}": {
                    "parameters": [{"$ref": "#/components/parameters/ItemId"}],
                    "get": {
                        "operationId": "items.get",
                        "summary": "Get an item.",
                        "parameters": [
                            {
                                "in": "query",
                                "name": "filter",
                                "style": "deepObject",
                                "explode": True,
                                "schema": {"type": "object"},
                            },
                            {
                                "in": "header",
                                "name": "X-Trace",
                                "schema": {"type": "string"},
                            },
                            {
                                "in": "cookie",
                                "name": "session",
                                "schema": {"type": "string"},
                            },
                        ],
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "required": ["id"],
                                            "properties": {
                                                "id": {"type": "string"},
                                                "name": {"type": "string"},
                                            },
                                        }
                                    }
                                },
                            }
                        },
                    },
                    "put": {
                        "operationId": "items.put",
                        "summary": "Replace an item.",
                        "requestBody": {"$ref": "#/components/requestBodies/ItemBody"},
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {"id": {"type": "string"}},
                                        }
                                    }
                                },
                            }
                        },
                    },
                },
                "/collide/{value}": {
                    "post": {
                        "operationId": "collide.put",
                        "summary": "Collide body and path names.",
                        "parameters": [
                            {
                                "in": "path",
                                "name": "value",
                                "required": True,
                                "schema": {"type": "string"},
                            }
                        ],
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["value", "name"],
                                        "properties": {
                                            "value": {"type": "string"},
                                            "name": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        },
                        "responses": {"204": {"description": "empty"}},
                    }
                },
                "/events": {
                    "get": {
                        "operationId": "events.stream",
                        "summary": "Stream events.",
                        "responses": {
                            "200": {
                                "description": "events",
                                "content": {
                                    "text/event-stream": {
                                        "schema": {
                                            "type": "object",
                                            "required": ["id", "event", "data"],
                                            "properties": {
                                                "id": {"type": "string"},
                                                "event": {"type": "string"},
                                                "data": {
                                                    "type": "object",
                                                    "properties": {"payload": {"type": "string"}},
                                                },
                                            },
                                        }
                                    }
                                },
                            }
                        },
                    }
                },
                "/extra": {
                    "post": {
                        "operationId": "extra.create",
                        "summary": "Extra operation.",
                        "responses": {"204": {"description": "empty"}},
                    }
                },
            },
        }
        manifest = import_openapi(document, name="meta_api", source="meta.openapi.json")
        self.assertEqual(validate_manifest(manifest), [])
        tools = {tool["name"]: tool for tool in manifest["tools"]}
        types = manifest["types"]

        get_binding = tools["items.get"]["bindings"][0]
        self.assertEqual(get_binding["body"], {"mode": "none"})
        params = {(p["in"], p["name"]): p for p in get_binding["parameters"]}
        self.assertEqual(params[("path", "item_id")]["field"], "item_id")
        self.assertEqual(params[("query", "filter")]["style"], "deepObject")
        self.assertTrue(params[("query", "filter")]["explode"])
        self.assertEqual(params[("header", "X-Trace")]["field"], "X-Trace")
        self.assertEqual(params[("cookie", "session")]["field"], "session")
        get_input = types[tools["items.get"]["input"]]["schema"]
        self.assertEqual(
            set(get_input["properties"]), {"item_id", "filter", "X-Trace", "session"}
        )

        put_binding = tools["items.put"]["bindings"][0]
        self.assertEqual(put_binding["body"], {"mode": "json"})
        put_input = types[tools["items.put"]["input"]]["schema"]
        self.assertEqual(set(put_input["properties"]), {"item_id", "name"})

        collide_binding = tools["collide.put"]["bindings"][0]
        self.assertEqual(collide_binding["body"], {"mode": "json", "field": "body"})
        self.assertEqual(tools["collide.put"]["output"], "none")
        collide_input = types[tools["collide.put"]["input"]]["schema"]
        self.assertEqual(set(collide_input["properties"]), {"value", "body"})
        self.assertEqual(set(collide_input["required"]), {"value", "body"})

        stream = tools["events.stream"]
        self.assertEqual(stream["bindings"][0]["streaming"], {"kind": "sse"})
        stream_schema = types[stream["output"]]["schema"]
        self.assertEqual(
            set(stream_schema["properties"]), {"id", "event", "data"}
        )
        self.assertIn("payload", stream_schema["properties"]["data"]["properties"])

        self.assertEqual(tools["extra.create"]["output"], "none")
        self.assertEqual(tools["extra.create"]["bindings"][0]["body"], {"mode": "none"})

        exported = export_openapi(manifest)
        exported_get = exported["paths"]["/items/{item_id}"]["get"]
        exported_params = {
            (p["in"], p["name"]): p for p in exported_get["parameters"]
        }
        self.assertEqual(exported_params[("query", "filter")]["style"], "deepObject")
        exported_put = exported["paths"]["/items/{item_id}"]["put"]
        body_schema = exported_put["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(set(body_schema["properties"]), {"name"})
        collide_body = exported["paths"]["/collide/{value}"]["post"]["requestBody"]
        collide_schema = collide_body["content"]["application/json"]["schema"]
        self.assertEqual(set(collide_schema["properties"]), {"value", "name"})
        event_response = exported["paths"]["/events"]["get"]["responses"]["200"]
        self.assertIn("text/event-stream", event_response["content"])

        with self.assertRaises(ValueError):
            import_openapi(
                document, name="meta_api", operations=["items.get", "DELETE /nothing"]
            )
        selected = import_openapi(
            document, name="meta_api", operations=["items.get", "GET /events"]
        )
        self.assertEqual(
            sorted(t["name"] for t in selected["tools"]), ["events.stream", "items.get"]
        )
        self.assertEqual(validate_manifest(selected), [])
        with self.assertRaises(ValueError):
            import_openapi(document, name="meta_api", operations=[])
        with self.assertRaises(ValueError):
            import_openapi(document, name="meta_api", operations="")

    def test_mcp_import(self) -> None:
        document = {
            "tools": [
                {
                    "name": "echo",
                    "description": "Return the input value.",
                    "inputSchema": {
                        "type": "object",
                        "required": ["value"],
                        "properties": {"value": {"type": "string"}},
                    },
                    "outputSchema": {
                        "type": "object",
                        "required": ["value"],
                        "properties": {"value": {"type": "string"}},
                    },
                    "annotations": {"readOnlyHint": True},
                },
                {
                    "name": "weird-name",
                    "description": "Does useful things.",
                    "inputSchema": {"type": "object", "properties": {"n": {"type": "integer"}}},
                },
            ]
        }
        manifest = import_mcp({"result": document}, name="mcp_tools")
        self.assertEqual(validate_manifest(manifest), [])
        tools = {tool["name"]: tool for tool in manifest["tools"]}
        self.assertIn("echo", tools)
        self.assertIn("weird_name", tools)
        self.assertEqual(tools["echo"]["bindings"][0], {"kind": "mcp", "tool": "echo"})
        self.assertEqual(tools["weird_name"]["bindings"][0], {"kind": "mcp", "tool": "weird-name"})
        self.assertEqual(tools["echo"]["purity"], "read")
        self.assertEqual(tools["weird_name"]["purity"], "effectful")
        self.assertIn("EchoInput", manifest["types"])
        self.assertIn("EchoOutput", manifest["types"])


class GeneratorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = load_example("scanner.keel.json")
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "generated"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_generation_is_deterministic_and_covers_targets(self) -> None:
        args = {"targets": None, "languages": ["typescript", "python", "rust", "csharp", "go"]}
        first = generate_outputs(self.manifest, **args)
        second = generate_outputs(self.manifest, **args)
        self.assertEqual(first, second)
        expected_some = {
            "agent-map.json",
            "types.ts",
            "keel_types.py",
            "types.rs",
            "Types.cs",
            "types.go",
            "client.ts",
            "client.py",
            "mocks.ts",
            "mocks.py",
            "cli.json",
            "mcp-tools.json",
            "tests/test_generated.py",
            "reference.md",
            "context-pack.md",
            "evals.json",
            "forms.json",
            "schemas/ScanInput.json",
            "schemas/tools/scan_diff.input.json",
        }
        self.assertTrue(expected_some.issubset(first.keys()))
        self.assertTrue(
            all(
                "@generated keel keelgen 0.1.0 from sha256:" in text
                for path, text in first.items()
                if path.endswith((".py", ".ts", ".rs", ".cs", ".go", ".md"))
            )
        )
        for path, text in first.items():
            if path.endswith(".json"):
                json.loads(text)
        agent_map = json.loads(first["agent-map.json"])
        self.assertEqual(agent_map["tools"]["scan_diff"]["input"], "ScanInput")
        self.assertEqual(agent_map["proofs"], ["test"])
        self.assertEqual(agent_map["paths"]["generated"], ["generated/"])
        mcp = json.loads(first["mcp-tools.json"])
        self.assertEqual(mcp["tools"][0]["name"], "scan_diff")
        forms = json.loads(first["forms.json"])
        self.assertIn("ScanInput", forms["forms"])
        evals = json.loads(first["evals.json"])
        self.assertEqual(evals["evals"][0]["name"], "empty-diff")
        cli_spec = json.loads(first["cli.json"])
        self.assertEqual(cli_spec["commands"][0]["command"], ["scanner", "scan"])

    def test_generated_python_runs(self) -> None:
        outputs = generate_outputs(self.manifest)
        for rel, text in outputs.items():
            path = self.out / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        subprocess.run(
            [sys.executable, "-m", "py_compile", "keel_types.py", "client.py", "mocks.py", "tests/test_generated.py"],
            cwd=self.out,
            check=True,
        )
        result = subprocess.run(
            [sys.executable, "-m", "unittest", "tests.test_generated"],
            cwd=self.out,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        imported = subprocess.run(
            [
                sys.executable,
                "-c",
                "import keel_types, client, mocks; assert 'scan_diff' in mocks.MOCKS; assert hasattr(client, 'KeelClient')",
            ],
            cwd=self.out,
            text=True,
            capture_output=True,
        )
        self.assertEqual(imported.returncode, 0, imported.stderr)

    def test_storage_only_from_annotations(self) -> None:
        manifest = copy.deepcopy(load_example("minimal.keel.json"))
        manifest["types"]["EchoInput"]["x-storage"] = {"table": "echoes"}
        outputs = generate_outputs(manifest, targets=["storage"])
        self.assertIn("storage/EchoInput.json", outputs)
        storage = json.loads(outputs["storage/EchoInput.json"])
        self.assertEqual(storage["storage"], {"table": "echoes"})
        self.assertNotIn("Pure", outputs)
        no_storage = generate_outputs(load_example("minimal.keel.json"), targets=["storage"])
        self.assertEqual(no_storage, {})

    def test_cli_gen_check_and_validate(self) -> None:
        manifest_path = ROOT / "examples" / "scanner.keel.json"
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli_main(
                ["gen", str(manifest_path), "--out", str(self.out), "--langs", "typescript,python"]
            )
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(buffer.getvalue())["ok"])
        with redirect_stdout(io.StringIO()):
            code = cli_main(["gen", str(manifest_path), "--out", str(self.out), "--check"])
        self.assertEqual(code, 0)
        changed = self.out / "client.ts"
        changed.write_text(changed.read_text(encoding="utf-8") + "\n// edit\n", encoding="utf-8")
        extra = self.out / "stale.txt"
        extra.write_text("stale", encoding="utf-8")
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli_main(["gen", str(manifest_path), "--out", str(self.out), "--check"])
        self.assertEqual(code, 1)
        report = json.loads(buffer.getvalue())
        self.assertEqual(report["changed"], ["client.ts"])
        self.assertEqual(report["extra"], ["stale.txt"])
        with redirect_stdout(io.StringIO()):
            code = cli_main(["gen", str(manifest_path), "--out", str(self.out)])
        self.assertEqual(code, 0)
        self.assertFalse(extra.exists())
        self.assertTrue(changed.read_text(encoding="utf-8").startswith("// @generated keel"))

    def test_cli_validate_json_diagnostics(self) -> None:
        manifest = load_example("minimal.keel.json")
        manifest["version"] = "bad"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.keel.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = cli_main(["validate", "--json", str(path)])
            self.assertEqual(code, 1)
            diagnostics = json.loads(buffer.getvalue())
            assert_diagnostics_shape(self, diagnostics)
            self.assertTrue(any(d["code"] == "keel.invalid_version" for d in diagnostics))


class _KeelTestHandler(BaseHTTPRequestHandler):
    requests: list[dict] = []

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _record(self) -> tuple[urllib.parse.SplitResult, bytes]:
        parsed = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        entry = {
            "method": self.command,
            "raw_path": self.path,
            "path": parsed.path,
            "query": urllib.parse.parse_qs(parsed.query, keep_blank_values=True),
            "headers": {key.lower(): value for key, value in self.headers.items()},
            "body": raw.decode("utf-8", "replace"),
        }
        type(self).requests.append(entry)
        return parsed, raw

    def _json(self, status: int, payload: object, headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def _empty(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        parsed, _ = self._record()
        path = parsed.path
        if path.startswith("/items/"):
            item_id = urllib.parse.unquote(path[len("/items/") :])
            self._json(200, {"id": item_id, "name": "item"})
        elif path == "/retry":
            count = sum(
                1
                for request in type(self).requests
                if urllib.parse.urlsplit(request["raw_path"]).path == "/retry"
            )
            if count < 3:
                self._json(503, {"error": "busy"}, {"Retry-After": "0"})
            else:
                self._json(200, {"ok": True})
        elif path == "/mapped":
            self._json(422, {"error": "bad"})
        elif path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/items/moved")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/slow":
            threading.Event().wait(0.4)
            self._empty(200)
        elif path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            chunks = [
                b": comment\n\n",
                b'data: {"id":"1","event":"a","data":"one"}\n\n',
                b'data: {"id":"2","event":"b",',
                b'"data":"two"}\r\n\r\n',
            ]
            for chunk in chunks:
                self.wfile.write(chunk)
                self.wfile.flush()
            self.close_connection = True
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        parsed, raw = self._record()
        path = parsed.path
        if path == "/items":
            try:
                body = json.loads(raw.decode("utf-8"))
            except ValueError:
                body = {}
            self._json(200, {"id": "created", "name": body.get("name")})
        elif path.startswith("/wrap/"):
            key = urllib.parse.unquote(path[len("/wrap/") :])
            self._json(200, {"id": key, "name": "wrapped"})
        elif path == "/unsafe":
            self._json(503, {"error": "busy"})
        else:
            self._json(404, {"error": "not found"})

    def do_DELETE(self) -> None:
        parsed, _ = self._record()
        if parsed.path == "/empty":
            self._empty(204)
        else:
            self._json(404, {"error": "not found"})


def _transport_manifest() -> dict:
    return {
        "keel": "v1",
        "id": "https://example.org/acme/transport_proof",
        "name": "transport_proof",
        "version": "0.1.0",
        "summary": "Exercise generated HTTP transport policy against a local server.",
        "policy": {
            "http": {
                "timeoutMs": 1000,
                "auth": {"kind": "bearer", "secret": "api_token"},
                "retry": {
                    "maxAttempts": 3,
                    "backoffMs": 5,
                    "maxBackoffMs": 20,
                    "retryOnStatuses": [429, 503],
                },
                "errorMap": [
                    {"status": 422, "code": "item.invalid", "retryable": False},
                    {"status": "5xx", "code": "item.unavailable"},
                ],
                "allowTools": [
                    "fetch_item",
                    "create_item",
                    "wrap_op",
                    "stream_events",
                    "retry_op",
                    "unsafe_op",
                    "mapped_op",
                    "redirect_op",
                    "slow_op",
                    "empty_op",
                ],
            }
        },
        "capabilities": {"net.http": {"kind": "net.connect"}},
        "types": {
            "FetchItemInput": {
                "schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["id"],
                    "properties": {
                        "id": {"type": "string"},
                        "filter": {"type": "object"},
                        "trace": {"type": "string"},
                        "session": {"type": "string"},
                    },
                }
            },
            "CreateItemInput": {
                "schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["name"],
                    "properties": {
                        "name": {"type": "string"},
                        "count": {"type": "integer"},
                    },
                }
            },
            "WrapInput": {
                "schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["key", "payload"],
                    "properties": {
                        "key": {"type": "string"},
                        "payload": {"type": "object"},
                    },
                }
            },
            "UnsafeInput": {
                "schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"flag": {"type": "string"}},
                }
            },
            "Item": {
                "schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "id": {"type": "string"},
                        "name": {"type": "string"},
                    },
                }
            },
            "Ok": {
                "schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"ok": {"type": "boolean"}},
                }
            },
            "Event": {
                "schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "id": {"type": "string"},
                        "event": {"type": "string"},
                        "data": {"type": "string"},
                    },
                }
            },
        },
        "tools": [
            {
                "name": "fetch_item",
                "summary": "Fetch one item.",
                "input": "FetchItemInput",
                "output": "Item",
                "effects": ["net.connect"],
                "purity": "read",
                "idempotent": True,
                "requires": ["net.http"],
                "bindings": [
                    {
                        "kind": "http",
                        "method": "GET",
                        "url": "/items/{id}",
                        "parameters": [
                            {"in": "path", "name": "id", "field": "id"},
                            {
                                "in": "query",
                                "name": "filter",
                                "field": "filter",
                                "style": "deepObject",
                                "explode": True,
                            },
                            {"in": "header", "name": "X-Trace", "field": "trace"},
                            {"in": "cookie", "name": "session", "field": "session"},
                        ],
                        "body": {"mode": "none"},
                    }
                ],
            },
            {
                "name": "create_item",
                "summary": "Create one item.",
                "input": "CreateItemInput",
                "output": "Item",
                "effects": ["net.connect"],
                "purity": "effectful",
                "idempotent": False,
                "requires": ["net.http"],
                "bindings": [
                    {
                        "kind": "http",
                        "method": "POST",
                        "url": "/items",
                        "body": {"mode": "json"},
                    }
                ],
            },
            {
                "name": "wrap_op",
                "summary": "Send one field as the JSON body.",
                "input": "WrapInput",
                "output": "Item",
                "effects": ["net.connect"],
                "purity": "effectful",
                "idempotent": False,
                "requires": ["net.http"],
                "bindings": [
                    {
                        "kind": "http",
                        "method": "POST",
                        "url": "/wrap/{key}",
                        "parameters": [{"in": "path", "name": "key", "field": "key"}],
                        "body": {"mode": "json", "field": "payload"},
                    }
                ],
            },
            {
                "name": "stream_events",
                "summary": "Stream events over SSE.",
                "input": "none",
                "output": "Event",
                "effects": ["net.connect"],
                "purity": "read",
                "idempotent": True,
                "requires": ["net.http"],
                "bindings": [
                    {
                        "kind": "http",
                        "method": "GET",
                        "url": "/events",
                        "body": {"mode": "none"},
                        "streaming": {"kind": "sse"},
                    }
                ],
            },
            {
                "name": "retry_op",
                "summary": "Retry an idempotent request.",
                "input": "none",
                "output": "Ok",
                "effects": ["net.connect"],
                "purity": "read",
                "idempotent": True,
                "requires": ["net.http"],
                "bindings": [
                    {
                        "kind": "http",
                        "method": "GET",
                        "url": "/retry",
                        "body": {"mode": "none"},
                    }
                ],
            },
            {
                "name": "unsafe_op",
                "summary": "Attempt an idempotent retry on an unsafe request.",
                "input": "UnsafeInput",
                "output": "none",
                "effects": ["net.connect"],
                "purity": "effectful",
                "idempotent": False,
                "requires": ["net.http"],
                "bindings": [
                    {
                        "kind": "http",
                        "method": "POST",
                        "url": "/unsafe",
                        "body": {"mode": "json"},
                    }
                ],
            },
            {
                "name": "mapped_op",
                "summary": "Return a mapped error.",
                "input": "none",
                "output": "none",
                "effects": ["net.connect"],
                "purity": "read",
                "idempotent": True,
                "requires": ["net.http"],
                "bindings": [
                    {
                        "kind": "http",
                        "method": "GET",
                        "url": "/mapped",
                        "body": {"mode": "none"},
                    }
                ],
            },
            {
                "name": "redirect_op",
                "summary": "Return a redirect.",
                "input": "none",
                "output": "none",
                "effects": ["net.connect"],
                "purity": "read",
                "idempotent": True,
                "requires": ["net.http"],
                "bindings": [
                    {
                        "kind": "http",
                        "method": "GET",
                        "url": "/redirect",
                        "body": {"mode": "none"},
                    }
                ],
            },
            {
                "name": "slow_op",
                "summary": "Exceed the request timeout.",
                "input": "none",
                "output": "none",
                "effects": ["net.connect"],
                "purity": "read",
                "idempotent": True,
                "requires": ["net.http"],
                "bindings": [
                    {
                        "kind": "http",
                        "method": "GET",
                        "url": "/slow",
                        "body": {"mode": "none"},
                    }
                ],
            },
            {
                "name": "empty_op",
                "summary": "Delete and return no content.",
                "input": "none",
                "output": "none",
                "effects": ["net.connect"],
                "purity": "effectful",
                "idempotent": True,
                "requires": ["net.http"],
                "bindings": [
                    {
                        "kind": "http",
                        "method": "DELETE",
                        "url": "/empty",
                        "body": {"mode": "none"},
                    }
                ],
            },
        ],
    }


class GeneratedTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        manifest = _transport_manifest()
        assert validate_manifest(manifest) == [], validate_manifest(manifest)
        outputs = generate_outputs(manifest, targets=["types", "clients"], languages=["python"])
        cls.tmp = tempfile.TemporaryDirectory()
        out = Path(cls.tmp.name)
        for relative, text in outputs.items():
            path = out / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        cls.client_source = outputs["client.py"]
        cls.manifest_text = json.dumps(manifest, sort_keys=True)
        cls._saved_types = sys.modules.pop("keel_types", None)
        types_spec = importlib.util.spec_from_file_location("keel_types", out / "keel_types.py")
        assert types_spec is not None and types_spec.loader is not None
        types_module = importlib.util.module_from_spec(types_spec)
        sys.modules["keel_types"] = types_module
        types_spec.loader.exec_module(types_module)
        client_spec = importlib.util.spec_from_file_location(
            "keel_generated_transport_client", out / "client.py"
        )
        assert client_spec is not None and client_spec.loader is not None
        client_module = importlib.util.module_from_spec(client_spec)
        sys.modules["keel_generated_transport_client"] = client_module
        client_spec.loader.exec_module(client_module)
        cls.client_module = client_module
        _KeelTestHandler.requests = []
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _KeelTestHandler)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)
        sys.modules.pop("keel_generated_transport_client", None)
        sys.modules.pop("keel_types", None)
        if cls._saved_types is not None:
            sys.modules["keel_types"] = cls._saved_types
        cls.tmp.cleanup()

    def setUp(self) -> None:
        _KeelTestHandler.requests = []
        self.secrets = {
            "api_token": "test-secret",
            "basic_secret": "s3cret",
            "header_secret": "hk",
        }
        self.transport = self.client_module.KeelHttpTransport(self.base_url, secrets=self.secrets)
        self.client = self.client_module.KeelClient(self.transport)

    def _item_input(self, **updates: object) -> dict:
        data: dict = {"id": "item-1", "filter": {}, "trace": "t", "session": "s"}
        data.update(updates)
        return data

    def test_parameter_mapping_and_bearer_auth(self) -> None:
        result = self.client.fetch_item(
            self._item_input(
                id="a/b c",
                filter={
                    "directory": "/tmp/x",
                    "tags": ["x", "y"],
                    "nested": {"k": 1},
                },
                trace="t1",
                session="s1",
            )
        )
        self.assertEqual(result, {"id": "a/b c", "name": "item"})
        request = _KeelTestHandler.requests[-1]
        raw_path, _, raw_query = request["raw_path"].partition("?")
        self.assertEqual(raw_path, "/items/a%2Fb%20c")
        self.assertIn("filter%5Bdirectory%5D=%2Ftmp%2Fx", raw_query)
        self.assertEqual(request["headers"]["authorization"], "Bearer test-secret")
        self.assertEqual(request["headers"]["x-trace"], "t1")
        self.assertEqual(request["headers"]["cookie"], "session=s1")
        self.assertEqual(request["headers"]["accept"], "application/json")
        self.assertNotIn("content-type", request["headers"])
        query = request["query"]
        self.assertEqual(query["filter[directory]"], ["/tmp/x"])
        self.assertEqual(query["filter[tags]"], ["x", "y"])
        self.assertEqual(query["filter[nested][k]"], ["1"])
        self.assertNotIn("test-secret", self.client_source)
        self.assertNotIn("test-secret", self.manifest_text)
        self.assertIn("api_token", self.client_source)

    def test_auth_kinds_and_missing_secret(self) -> None:
        basic = self.client_module.KeelHttpTransport(
            self.base_url,
            secrets=self.secrets,
            policy={
                "auth": {
                    "kind": "basic",
                    "secret": "basic_secret",
                    "username": "alice",
                }
            },
        )
        self.client_module.KeelClient(basic).fetch_item(self._item_input())
        expected = "Basic " + base64.b64encode(b"alice:s3cret").decode("ascii")
        self.assertEqual(_KeelTestHandler.requests[-1]["headers"]["authorization"], expected)

        custom = self.client_module.KeelHttpTransport(
            self.base_url,
            secrets=self.secrets,
            policy={
                "auth": {
                    "kind": "header",
                    "secret": "header_secret",
                    "header": "X-API-Key",
                    "prefix": "Token ",
                }
            },
        )
        self.client_module.KeelClient(custom).fetch_item(self._item_input())
        self.assertEqual(_KeelTestHandler.requests[-1]["headers"]["x-api-key"], "Token hk")

        missing = self.client_module.KeelHttpTransport(self.base_url, secrets={})
        with self.assertRaises(self.client_module.KeelHttpError) as raised:
            self.client_module.KeelClient(missing).fetch_item(self._item_input())
        self.assertEqual(raised.exception.code, "keel.http.secret_missing")

    def test_body_modes_and_empty_response(self) -> None:
        created = self.client.create_item({"name": "widget", "count": 2})
        self.assertEqual(created, {"id": "created", "name": "widget"})
        request = _KeelTestHandler.requests[-1]
        self.assertEqual(request["headers"]["content-type"], "application/json")
        self.assertEqual(json.loads(request["body"]), {"name": "widget", "count": 2})

        wrapped = self.client.wrap_op({"key": "k/1", "payload": {"x": 1}})
        self.assertEqual(wrapped, {"id": "k/1", "name": "wrapped"})
        request = _KeelTestHandler.requests[-1]
        self.assertEqual(request["raw_path"], "/wrap/k%2F1")
        self.assertEqual(json.loads(request["body"]), {"x": 1})

        empty = self.client.empty_op(None)
        self.assertIsNone(empty)
        request = _KeelTestHandler.requests[-1]
        self.assertEqual(request["method"], "DELETE")
        self.assertEqual(request["raw_path"], "/empty")
        self.assertNotIn("content-type", request["headers"])

    def test_retries_idempotency_and_error_mapping(self) -> None:
        result = self.client.retry_op(None)
        self.assertEqual(result, {"ok": True})
        retry_requests = [r for r in _KeelTestHandler.requests if r["path"] == "/retry"]
        self.assertEqual(len(retry_requests), 3)

        with self.assertRaises(self.client_module.KeelHttpError) as raised:
            self.client.unsafe_op({"flag": "x"})
        error = raised.exception
        self.assertEqual(error.code, "item.unavailable")
        self.assertEqual(error.status, 503)
        self.assertTrue(error.retryable)
        self.assertEqual(len([r for r in _KeelTestHandler.requests if r["path"] == "/unsafe"]), 1)

        _KeelTestHandler.requests = []
        unsafe_retry = self.client_module.KeelHttpTransport(
            self.base_url,
            secrets=self.secrets,
            policy={
                "retry": {
                    "maxAttempts": 2,
                    "backoffMs": 1,
                    "maxBackoffMs": 5,
                    "retryOnStatuses": [503],
                    "retryUnsafe": True,
                }
            },
        )
        with self.assertRaises(self.client_module.KeelHttpError):
            self.client_module.KeelClient(unsafe_retry).unsafe_op({"flag": "x"})
        self.assertEqual(
            len([r for r in _KeelTestHandler.requests if r["path"] == "/unsafe"]), 2
        )

        with self.assertRaises(self.client_module.KeelHttpError) as raised:
            self.client.mapped_op(None)
        error = raised.exception
        self.assertEqual(error.code, "item.invalid")
        self.assertEqual(error.status, 422)
        self.assertFalse(error.retryable)
        self.assertEqual(error.body, {"error": "bad"})
        self.assertEqual(len([r for r in _KeelTestHandler.requests if r["path"] == "/mapped"]), 1)

        with self.assertRaises(self.client_module.KeelHttpError) as raised:
            self.client.redirect_op(None)
        self.assertEqual(raised.exception.code, "keel.http.redirect")
        self.assertEqual(raised.exception.status, 302)

    def test_timeout(self) -> None:
        timed = self.client_module.KeelHttpTransport(
            self.base_url,
            secrets=self.secrets,
            policy={"timeoutMs": 100, "retry": {"maxAttempts": 1}},
        )
        with self.assertRaises(self.client_module.KeelHttpError) as raised:
            self.client_module.KeelClient(timed).slow_op(None)
        self.assertEqual(raised.exception.code, "keel.http.timeout")

    def test_allowlist_unknown_tool_and_sse_streaming(self) -> None:
        restricted = self.client_module.KeelHttpTransport(
            self.base_url,
            secrets=self.secrets,
            policy={"allowTools": ["fetch_item"]},
        )
        with self.assertRaises(self.client_module.KeelHttpError) as raised:
            self.client_module.KeelClient(restricted).create_item({"name": "x"})
        self.assertEqual(raised.exception.code, "keel.http.blocked")
        self.assertEqual(_KeelTestHandler.requests, [])

        unrestricted = self.client_module.KeelHttpTransport(
            self.base_url,
            secrets=self.secrets,
            policy={"allowTools": None},
        )
        with self.assertRaises(self.client_module.KeelHttpError) as raised:
            unrestricted.call("nope", {})
        self.assertEqual(raised.exception.code, "keel.http.unknown_tool")

        events = list(self.client.stream_events_stream(None))
        self.assertEqual(
            events,
            [
                {"id": "1", "event": "a", "data": "one"},
                {"id": "2", "event": "b", "data": "two"},
            ],
        )
        request = _KeelTestHandler.requests[-1]
        self.assertEqual(request["headers"]["accept"], "text/event-stream")
        self.assertNotIn("content-type", request["headers"])

        with self.assertRaises(self.client_module.KeelHttpError) as raised:
            self.client.stream_events(None)
        self.assertEqual(raised.exception.code, "keel.http.streaming_required")
        with self.assertRaises(self.client_module.KeelHttpError) as raised:
            self.transport.stream("fetch_item", self._item_input())
        self.assertEqual(raised.exception.code, "keel.http.not_streaming")


class ContractTests(unittest.TestCase):
    def test_examples_validate_and_kind_is_inferred(self) -> None:
        card = load_example("model-card.json")
        trace = load_example("trace.json")
        block = load_example("block.json")
        part = load_example("part.json")
        shelf = load_example("shelf.json")
        self.assertEqual(validate_contract(card), [])
        self.assertEqual(validate_contract(trace), [])
        self.assertEqual(validate_contract(block), [])
        self.assertEqual(validate_contract(part), [])
        self.assertEqual(validate_contract(shelf), [])
        self.assertEqual(contract_kind(card), "model-card")
        self.assertEqual(contract_kind(trace), "trace")
        self.assertEqual(contract_kind(block), "block")
        self.assertEqual(contract_kind(part), "part")
        self.assertEqual(contract_kind(shelf), "shelf")
        self.assertEqual(validate_contract({"keel": "v1"}), [
            "keel: must be 'model-card/v1', 'trace/v1', 'block/v1', 'part/v1', 'shelf/v1'"
        ])
        self.assertEqual(
            validate_contract(trace, "model-card")[0],
            "keel: document is a trace contract, not model-card",
        )

    def test_model_card_rejects_bad_fields(self) -> None:
        base = load_example("model-card.json")
        cases = [
            (lambda d: d.update({"role": "chatbot"}), "role"),
            (lambda d: d.update({"status": "live"}), "status"),
            (lambda d: d.pop("artifact"), "artifact"),
            (lambda d: d["artifact"].update({"bytes": 0}), "artifact.bytes"),
            (lambda d: d["artifact"].update({"digest": "sha256:abc"}), "artifact.digest"),
            (lambda d: d["interface"].update({"labels": ["a", "a"]}), "labels"),
            (lambda d: d["interface"]["features"].update({"dimension": 0}), "dimension"),
            (lambda d: d["evaluation"]["golden"].update({"value": 1.2}), "golden.value"),
            (lambda d: d["privacy"].update({"label": "world"}), "privacy.label"),
            (lambda d: d.update({"extra": 1}), "unknown field"),
        ]
        for mutate, needle in cases:
            document = copy.deepcopy(base)
            mutate(document)
            errors = validate_contract(document)
            self.assertTrue(any(needle in error for error in errors), (needle, errors))
        extended = copy.deepcopy(base)
        extended["x-note"] = "allowed"
        self.assertEqual(validate_contract(extended), [])

    def test_trace_rejects_bad_fields(self) -> None:
        base = load_example("trace.json")
        cases = [
            (lambda d: d.update({"at": "yesterday"}), "at"),
            (lambda d: d["actor"].update({"role": "bot"}), "actor.role"),
            (lambda d: d["decision"].update({"score": -0.1}), "decision.score"),
            (lambda d: d["decision"].update({"source": "magic"}), "decision.source"),
            (lambda d: d["outcome"].update({"costUsd": -1}), "outcome.costUsd"),
            (lambda d: d.pop("outcome"), "outcome"),
            (lambda d: d.update({"extra": 1}), "unknown field"),
            (lambda d: d["decision"].pop("abstained"), "abstained"),
        ]
        for mutate, needle in cases:
            document = copy.deepcopy(base)
            mutate(document)
            errors = validate_contract(document)
            self.assertTrue(any(needle in error for error in errors), (needle, errors))

    def test_block_rejects_bad_fields(self) -> None:
        base = load_example("block.json")
        cases = [
            (lambda d: d.update({"purity": "magic"}), "purity"),
            (lambda d: d["effects"].append("fs.read"), "pure blocks must declare no effects"),
            (lambda d: d.update({"purity": "read", "effects": ["fs.write"]}), "read blocks may only declare read effects"),
            (lambda d: d.update({"purity": "read", "effects": ["fs.read", "fs.read"]}), "duplicates"),
            (lambda d: d.update({"examples": []}), "examples"),
            (lambda d: d["examples"][0].pop("output"), "output"),
            (lambda d: d["interface"].update({"input": "Missing"}), "unknown type"),
            (lambda d: d["interface"].pop("output"), "missing required field"),
            (lambda d: d.update({"extra": 1}), "unknown field"),
            (lambda d: d["properties"].append(dict(d["properties"][0])), "duplicate property id"),
            (lambda d: d.update({"consumers": ["a", "a"]}), "duplicate consumer"),
            (lambda d: d["implementations"].append(dict(d["implementations"][0])), "duplicate language and entrypoint"),
            (lambda d: d.update({"types": {"token": {"schema": {"type": "string"}}}}), "type names"),
            (lambda d: d.update({"types": {"Token": {"schema": {}}}}), "non-empty JSON Schema"),
            (lambda d: d.update({"summary": "x" * 241}), "at most 240 characters"),
        ]
        for mutate, needle in cases:
            document = copy.deepcopy(base)
            mutate(document)
            errors = validate_contract(document)
            self.assertTrue(any(needle in error for error in errors), (needle, errors))
        good = copy.deepcopy(base)
        good["types"] = {"Token": {"schema": {"type": "object"}, "description": "a token"}}
        good["interface"] = {"input": "Token", "output": "Token"}
        good["purity"] = "read"
        good["effects"] = ["fs.read"]
        self.assertEqual(validate_contract(good), [])
        good["x-note"] = "allowed"
        self.assertEqual(validate_contract(good), [])

    def test_block_sign_and_domain_separation(self) -> None:
        seed = seed_from_text(keygen()["seedHex"])
        block = load_example("block.json")
        card = load_example("model-card.json")
        digest = contract_digest("block", block)
        self.assertTrue(digest.startswith("sha256:"))
        self.assertNotEqual(digest, contract_digest("model-card", card))
        signed = sign_contract("block", block, seed, publisher="local", signed_at="2026-12-22T12:00:00Z")
        self.assertEqual(validate_contract(signed), [])
        self.assertTrue(verify_contract(signed)["ok"])
        self.assertEqual(verify_contract(signed)["kind"], "block")
        self.assertEqual(contract_digest("block", signed), digest)
        tampered = copy.deepcopy(signed)
        tampered["intent"] = "something else"
        errors = validate_contract(tampered)
        self.assertTrue(any("does not match contract digest" in error for error in errors), errors)
        cross = validate_contract(signed, "model-card")
        self.assertTrue(any("not model-card" in error for error in cross), cross)
        self.assertFalse(verify_contract(signed, "model-card")["ok"])
        with self.assertRaises(ValueError):
            sign_contract("block", load_example("trace.json"), seed)

    def test_part_rejects_bad_fields(self) -> None:
        base = load_example("part.json")
        cases = [
            (lambda d: d.update({"keel": "part/v2"}), "keel"),
            (lambda d: d.pop("contract"), "contract"),
            (lambda d: d["contract"].update({"digest": "sha256:abc"}), "contract.digest"),
            (lambda d: d["contract"].update({"purity": "pure", "effects": ["fs.read"]}), "pure parts must declare no effects"),
            (lambda d: d["contract"].update({"purity": "read", "effects": ["fs.write"]}), "read parts may only declare read effects"),
            (lambda d: d["contract"].update({"purity": "read", "effects": ["fs.read", "fs.read"]}), "duplicates"),
            (lambda d: d["contract"]["interface"].pop("input"), "contract.interface.input"),
            (lambda d: d["contract"]["interface"].update({"input": "Missing"}), "unknown type"),
            (lambda d: d["implementation"].update({"digest": "sha256:abc"}), "implementation.digest"),
            (lambda d: d["implementation"].pop("entrypoint"), "implementation"),
            (lambda d: d["admission"].update({"admitted": False}), "must be true"),
            (lambda d: d["admission"].pop("behaviour_fingerprint"), "admission"),
            (lambda d: d["admission"]["sandbox"].update({"abi": -1}), "abi"),
            (lambda d: d.update({"extra": 1}), "unknown field"),
            (lambda d: d.update({"summary": "x" * 241}), "at most 240 characters"),
        ]
        for mutate, needle in cases:
            document = copy.deepcopy(base)
            mutate(document)
            errors = validate_contract(document)
            self.assertTrue(any(needle in error for error in errors), (needle, errors))

    def test_shelf_rejects_bad_fields(self) -> None:
        base = load_example("shelf.json")
        cases = [
            (lambda d: d.update({"purity": "magic"}), "purity"),
            (lambda d: d["effects"].append("fs.read"), "pure shelves must declare no effects"),
            (lambda d: d.update({"purity": "read", "effects": ["fs.write"]}), "read shelves may only declare read effects"),
            (lambda d: d.update({"steps": []}), "steps"),
            (lambda d: d["steps"].append(dict(d["steps"][0])), "duplicate step id"),
            (lambda d: d["steps"][0].update({"input": "$later"}), "earlier step"),
            (lambda d: d["steps"][0].update({"input": "count"}), "input"),
            (lambda d: d.update({"output": "$missing"}), "output"),
            (lambda d: d["ports"].update({"input": "Missing"}), "unknown type"),
            (lambda d: d.update({"examples": []}), "examples"),
            (lambda d: d["steps"][0].update({"digest": "sha256:abc"}), "digest"),
            (lambda d: d["steps"][0].pop("part"), "part"),
            (lambda d: d.update({"extra": 1}), "unknown field"),
        ]
        for mutate, needle in cases:
            document = copy.deepcopy(base)
            mutate(document)
            errors = validate_contract(document)
            self.assertTrue(any(needle in error for error in errors), (needle, errors))

    def test_part_and_shelf_sign_with_domain_separation(self) -> None:
        seed = seed_from_text(keygen()["seedHex"])
        part = load_example("part.json")
        shelf = load_example("shelf.json")
        for kind, doc in (("part", part), ("shelf", shelf)):
            digest = contract_digest(kind, doc)
            signed = sign_contract(kind, doc, seed, publisher="local", signed_at="2026-12-27T12:00:00Z")
            self.assertEqual(validate_contract(signed), [])
            self.assertEqual(contract_digest(kind, signed), digest)
            self.assertEqual(verify_contract(signed)["kind"], kind)
        with self.assertRaises(ValueError):
            sign_contract("part", shelf, seed)
        with self.assertRaises(ValueError):
            sign_contract("shelf", part, seed)

    def test_sign_tamper_and_cross_kind_rejection(self) -> None:
        seed = seed_from_text(keygen()["seedHex"])
        card = load_example("model-card.json")
        trace = load_example("trace.json")
        digest = contract_digest("model-card", card)
        signed = sign_contract("model-card", card, seed, publisher="local", signed_at="2026-12-21T10:00:00Z")
        self.assertEqual(validate_contract(signed), [])
        result = verify_contract(signed)
        self.assertTrue(result["ok"])
        self.assertEqual(result["validSignatures"], 1)
        self.assertEqual(result["digest"], digest)
        self.assertEqual(contract_digest("model-card", signed), digest)

        tampered = copy.deepcopy(signed)
        tampered["summary"] = "changed summary"
        errors = validate_contract(tampered)
        self.assertTrue(any("does not match contract digest" in error for error in errors), errors)

        bad_sig = copy.deepcopy(signed)
        bad_sig["provenance"]["signatures"][0]["sig"] = "A" * 86
        errors = validate_contract(bad_sig)
        self.assertTrue(any("signature does not verify" in error for error in errors), errors)

        signed_trace = sign_contract("trace", trace, seed, publisher="local")
        self.assertEqual(validate_contract(signed_trace), [])
        self.assertTrue(verify_contract(signed_trace)["ok"])
        self.assertNotEqual(contract_digest("trace", trace), contract_digest("model-card", card))
        with self.assertRaises(ValueError):
            sign_contract("model-card", trace, seed)
        with self.assertRaises(ValueError):
            sign_contract("unknown", card, seed)

    def test_contract_cli_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / "key.json"
            key_path.write_text(keygen()["seedHex"] + "\n", encoding="utf-8")
            unsigned = root / "card.json"
            unsigned.write_text(json.dumps(load_example("model-card.json")), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli_main(["contract", "validate", str(unsigned), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["kind"], "model-card")

            out = io.StringIO()
            with redirect_stdout(out):
                code = cli_main(["contract", "digest", str(unsigned)])
            self.assertEqual(code, 0)
            self.assertEqual(out.getvalue().strip(), contract_digest("model-card", load_example("model-card.json")))

            signed_path = root / "signed.json"
            with redirect_stdout(io.StringIO()):
                code = cli_main([
                    "contract", "sign", str(unsigned), "--key", str(key_path),
                    "--out", str(signed_path), "--publisher", "local",
                ])
            self.assertEqual(code, 0)
            saved = json.loads(signed_path.read_text(encoding="utf-8"))
            self.assertEqual(validate_contract(saved), [])

            out = io.StringIO()
            with redirect_stdout(out):
                code = cli_main(["contract", "verify", str(signed_path)])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out.getvalue())["ok"])

            broken = root / "broken.json"
            saved["role"] = "nope"
            broken.write_text(json.dumps(saved), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = cli_main(["contract", "validate", str(broken), "--json"])
            self.assertEqual(code, 1)
            diagnostics = json.loads(out.getvalue())
            assert_diagnostics_shape(self, diagnostics)
            self.assertTrue(any("role" in item["message"] for item in diagnostics))

    def test_model_capability_kinds(self) -> None:
        manifest = copy.deepcopy(load_example("minimal.keel.json"))
        manifest["capabilities"] = {
            "models.local": {"kind": "model.infer", "scope": "models/*"},
            "traces.read": {"kind": "dataset.read", "scope": "traces/*"},
            "foundry.train": {"kind": "model.train", "scope": "foundry/*"},
            "foundry.publish": {"kind": "model.publish", "scope": "models/*"},
            "gpu.rented": {"kind": "gpu.rent", "scope": "rentals/*", "max": 5},
        }
        manifest["tools"][0]["purity"] = "read"
        manifest["tools"][0]["effects"] = ["model.infer", "dataset.read"]
        manifest["tools"][0]["requires"] = ["models.local", "traces.read"]
        self.assertEqual(validate_manifest(manifest), [])

        manifest["tools"][0]["effects"] = ["model.infer", "model.train"]
        errors = validate_manifest(manifest)
        self.assertTrue(any("read" in error for error in errors), errors)

        manifest["tools"][0]["purity"] = "effectful"
        manifest["tools"][0]["requires"] = ["foundry.train", "foundry.publish", "gpu.rented"]
        self.assertEqual(validate_manifest(manifest), [])

        schema = json.loads((ROOT / "schemas" / "keel" / "v1" / "keel.schema.json").read_text(encoding="utf-8"))
        effect_enum = schema["$defs"]["effect"]["anyOf"][0]["enum"]
        for kind in ("model.infer", "model.train", "model.publish", "dataset.read", "dataset.write", "gpu.rent"):
            self.assertIn(kind, effect_enum)


if __name__ == "__main__":
    unittest.main()
