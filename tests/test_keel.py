from __future__ import annotations

import copy
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from keel import ed25519  # noqa: E402
from keel.canonical import canonical_json, digest_manifest  # noqa: E402
from keel.cli import main as cli_main  # noqa: E402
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


if __name__ == "__main__":
    unittest.main()
