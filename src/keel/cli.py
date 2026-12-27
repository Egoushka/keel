"""Command line interface for the Keel reference tooling."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .actionkey import tree_digest
from .canonical import canonical_json, digest_manifest
from .contracts import (
    CONTRACT_KINDS,
    contract_body,
    contract_digest,
    contract_kind,
    sign_contract,
    validate_contract,
    verify_contract,
)
from .diagnostics import diagnostics_from_errors
from .generators import DEFAULT_TARGETS, LANGUAGES, TARGETS, generate_outputs
from .actionkey import action_key as compute_action_key
from .importers import export_openapi, import_mcp, import_openapi
from .ir import build_ir, ir_digest
from .signing import keygen, seed_from_text, sign_manifest
from .validate import conformance, validate_manifest


def _read_text(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8")


def _load_json(path: str) -> Any:
    text = _read_text(path)
    try:
        return json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON: {error}") from error


def _emit_json(value: Any) -> None:
    sys.stdout.write(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n")


def _write_output(value: Any, out: str | None) -> None:
    text = json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if out:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _print_diagnostics(diagnostics: list[dict[str, Any]]) -> None:
    for item in diagnostics:
        file_name = item.get("file", "")
        prefix = f"{file_name}: " if file_name else ""
        sys.stdout.write(f"{item['severity']} {item['code']}: {prefix}{item['message']}\n")


def _validate_file(path: str) -> tuple[Any, list[str], list[dict[str, Any]]]:
    try:
        value = _load_json(path)
    except ValueError as error:
        diagnostics = [
            {
                "code": "keel.invalid_json",
                "severity": "error",
                "message": str(error),
                "file": "stdin" if path == "-" else os.path.basename(path),
            }
        ]
        return None, [str(error)], diagnostics
    errors = validate_manifest(value) if isinstance(value, dict) else ["manifest must be a JSON object"]
    file_label = "stdin" if path == "-" else os.path.basename(path)
    diagnostics = diagnostics_from_errors(errors, file_label)
    return value, errors, diagnostics


def command_validate(args: argparse.Namespace) -> int:
    manifest, errors, diagnostics = _validate_file(args.manifest)
    if args.json:
        if args.conformance:
            _emit_json(
                {
                    "diagnostics": diagnostics,
                    "conformance": conformance(manifest) if not errors else None,
                }
            )
        else:
            _emit_json(diagnostics)
    else:
        _print_diagnostics(diagnostics)
        if not errors:
            result = conformance(manifest)
            sys.stdout.write(
                f"ok: conforms at highest level {result['highest']} ({', '.join(result['levels'])})\n"
            )
    if errors:
        return 1
    if args.conformance and not args.json:
        _emit_json(conformance(manifest))
    return 0


def command_conformance(args: argparse.Namespace) -> int:
    manifest, errors, diagnostics = _validate_file(args.manifest)
    if errors:
        if getattr(args, "json", False):
            _emit_json(diagnostics)
        else:
            _print_diagnostics(diagnostics)
        return 1
    _emit_json(conformance(manifest))
    return 0


def command_digest(args: argparse.Namespace) -> int:
    manifest, errors, diagnostics = _validate_file(args.manifest)
    if errors:
        if getattr(args, "json", False):
            _emit_json(diagnostics)
        else:
            _print_diagnostics(diagnostics)
        return 1
    sys.stdout.write(digest_manifest(manifest) + "\n")
    return 0


def command_ir(args: argparse.Namespace) -> int:
    manifest, errors, diagnostics = _validate_file(args.manifest)
    if errors:
        if getattr(args, "json", False):
            _emit_json(diagnostics)
        else:
            _print_diagnostics(diagnostics)
        return 1
    ir = build_ir(manifest)
    if args.digest:
        sys.stdout.write(ir_digest(ir) + "\n")
        return 0
    text = canonical_json(ir)
    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text + "\n")
    return 0


def _parse_operations(value: str | None) -> list[str] | None:
    if value is None:
        return None
    text = _read_text(value[1:]) if value.startswith("@") else value
    stripped = text.strip()
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as error:
            raise ValueError(f"invalid operations JSON: {error}") from error
        if not isinstance(data, list) or not all(isinstance(item, str) for item in data):
            raise ValueError("operations JSON must be an array of strings")
        items = [item.strip() for item in data if item.strip()]
    else:
        items = [
            part.strip()
            for line in stripped.splitlines()
            for part in line.split(",")
            if part.strip()
        ]
    if not items:
        raise ValueError("operations allowlist is empty")
    return items


def _import_common(kind: str, args: argparse.Namespace) -> int:
    try:
        document = _load_json(args.file)
        if kind == "openapi":
            manifest = import_openapi(
                document,
                manifest_id=args.id,
                name=args.name,
                version=args.version,
                summary=args.summary,
                source=args.source,
                operations=_parse_operations(getattr(args, "ops", None)),
            )
        else:
            if getattr(args, "ops", None) is not None:
                raise ValueError("--ops is only valid when importing openapi")
            manifest = import_mcp(
                document,
                manifest_id=args.id,
                name=args.name,
                version=args.version,
                summary=args.summary,
                source=args.source,
            )
    except ValueError as error:
        _print_diagnostics(
            [
                {
                    "code": f"keel.import_{kind}",
                    "severity": "error",
                    "message": str(error),
                    "file": os.path.basename(args.file) if args.file != "-" else "stdin",
                }
            ]
        )
        return 1
    errors = validate_manifest(manifest)
    if errors:
        _print_diagnostics(diagnostics_from_errors(errors, args.out or "keel.json"))
        return 1
    _write_output(manifest, args.out)
    return 0


def command_import(args: argparse.Namespace) -> int:
    return _import_common(args.kind, args)


def command_export(args: argparse.Namespace) -> int:
    manifest, errors, diagnostics = _validate_file(args.manifest)
    if errors:
        _print_diagnostics(diagnostics)
        return 1
    document = export_openapi(manifest)
    if not document.get("paths"):
        _print_diagnostics(
            [
                {
                    "code": "keel.no_http_bindings",
                    "severity": "error",
                    "message": "manifest declares no http bindings to export",
                    "file": os.path.basename(args.manifest),
                }
            ]
        )
        return 1
    _write_output(document, args.out)
    return 0


def command_gen(args: argparse.Namespace) -> int:
    manifest, errors, diagnostics = _validate_file(args.manifest)
    if errors:
        _print_diagnostics(diagnostics)
        return 1
    targets = (
        [item.strip() for item in args.targets.split(",") if item.strip()]
        if args.targets
        else list(DEFAULT_TARGETS)
    )
    languages = (
        [item.strip() for item in args.langs.split(",") if item.strip()]
        if args.langs
        else ["typescript", "python"]
    )
    for target in targets:
        if target not in TARGETS:
            sys.stderr.write(f"unknown target {target}; choose from {', '.join(TARGETS)}\n")
            return 2
    for language in languages:
        if language not in LANGUAGES:
            sys.stderr.write(f"unknown language {language}; choose from {', '.join(LANGUAGES)}\n")
            return 2
    out_dir = Path(args.out or "generated")
    generated_root = args.root or (out_dir.name.rstrip("/") + "/")
    outputs = generate_outputs(
        manifest,
        targets=targets,
        languages=languages,
        generated_root=generated_root,
    )
    if args.check:
        expected = outputs
        on_disk: dict[str, bytes] = {}
        if out_dir.exists():
            for path in sorted(out_dir.rglob("*")):
                if path.is_file():
                    on_disk[path.relative_to(out_dir).as_posix()] = path.read_bytes()
        missing = sorted(path for path in expected if path not in on_disk)
        changed = sorted(
            path
            for path in expected
            if path in on_disk and on_disk[path] != expected[path].encode("utf-8")
        )
        extra = sorted(path for path in on_disk if path not in expected)
        ok = not (missing or changed or extra)
        _emit_json({"ok": ok, "out": str(out_dir), "missing": missing, "changed": changed, "extra": extra})
        return 0 if ok else 1
    out_dir.mkdir(parents=True, exist_ok=True)
    expected_set = set(outputs)
    removed: list[str] = []
    if out_dir.exists():
        for path in sorted(out_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(out_dir).as_posix()
                if rel not in expected_set:
                    path.unlink()
                    removed.append(rel)
    for rel, text in outputs.items():
        path = out_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _emit_json(
        {
            "ok": True,
            "out": str(out_dir),
            "ir": ir_digest(build_ir(manifest)),
            "files": len(outputs),
            "removed": removed,
        }
    )
    return 0


def command_action_key(args: argparse.Namespace) -> int:
    manifest, errors, diagnostics = _validate_file(args.manifest)
    if errors:
        if getattr(args, "json", False):
            _emit_json(diagnostics)
        else:
            _print_diagnostics(diagnostics)
        return 1
    action = next(
        (item for item in manifest.get("actions", []) if item.get("name") == args.action),
        None,
    )
    if action is None:
        _print_diagnostics(
            [
                {
                    "code": "keel.unknown_action",
                    "severity": "error",
                    "message": f"manifest has no action named {args.action!r}",
                    "file": os.path.basename(args.manifest),
                }
            ]
        )
        return 1
    default_root = (
        None if args.manifest == "-" else str(Path(args.manifest).resolve().parent)
    )
    root = Path(args.root or default_root or ".")
    try:
        tree = tree_digest(root, action.get("inputs", []))
    except ValueError as error:
        _print_diagnostics(
            [
                {
                    "code": "keel.invalid_tree",
                    "severity": "error",
                    "message": str(error),
                    "file": os.path.basename(args.manifest),
                }
            ]
        )
        return 1
    key = compute_action_key(manifest, action, tree)
    _emit_json({"action": args.action, "key": key, "tree": tree})
    return 0


def command_keygen(args: argparse.Namespace) -> int:
    keys = keygen()
    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(keys["seedHex"] + "\n", encoding="utf-8")
        try:
            path.chmod(0o600)
        except OSError:
            pass
        _emit_json({"publicKey": keys["publicKey"], "keyFile": str(path)})
    else:
        _emit_json(keys)
    return 0


def command_sign(args: argparse.Namespace) -> int:
    try:
        manifest = _load_json(args.manifest)
    except ValueError as error:
        file_label = "stdin" if args.manifest == "-" else os.path.basename(args.manifest)
        diagnostics = [
            {
                "code": "keel.invalid_json",
                "severity": "error",
                "message": str(error),
                "file": file_label,
            }
        ]
        _print_diagnostics(diagnostics)
        return 1
    if not isinstance(manifest, dict):
        _print_diagnostics(diagnostics_from_errors(["manifest must be a JSON object"]))
        return 1
    # Strip stale provenance before validating and signing the body.
    body = {key: value for key, value in manifest.items() if key != "provenance"}
    errors = validate_manifest(body)
    if errors:
        _print_diagnostics(diagnostics_from_errors(errors, os.path.basename(args.manifest)))
        return 1
    try:
        seed = seed_from_text(_read_text(args.key))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        sys.stderr.write(f"cannot read key: {error}\n")
        return 1
    signed = sign_manifest(
        body, seed, publisher=args.publisher, signed_at=args.signed_at
    )
    errors = validate_manifest(signed)
    if errors:
        _print_diagnostics(diagnostics_from_errors(errors, "keel.json"))
        return 1
    _write_output(signed, args.out)
    return 0


def command_verify(args: argparse.Namespace) -> int:
    manifest, errors, diagnostics = _validate_file(args.manifest)
    signatures = 0
    digest = None
    if isinstance(manifest, dict):
        provenance = manifest.get("provenance")
        if isinstance(provenance, dict):
            if isinstance(provenance.get("digest"), str):
                digest = provenance["digest"]
            if isinstance(provenance.get("signatures"), list):
                signatures = len(provenance["signatures"])
    _emit_json(
        {
            "ok": not errors,
            "digest": digest,
            "signatures": signatures,
            "diagnostics": diagnostics,
        }
    )
    return 1 if errors else 0


def _load_contract_file(path: str) -> tuple[Any, str]:
    try:
        document = _load_json(path)
    except ValueError as error:
        raise ValueError(str(error)) from error
    return document, "stdin" if path == "-" else os.path.basename(path)


def _contract_kind_arg(kind: str | None, document: Any) -> str | None:
    if kind:
        return kind
    return contract_kind(document)


def _print_contract_errors(errors: list[str], label: str, json_output: bool) -> int:
    diagnostics = diagnostics_from_errors(errors, label)
    if json_output:
        _emit_json(diagnostics)
    else:
        _print_diagnostics(diagnostics)
    return 1


def command_contract_validate(args: argparse.Namespace) -> int:
    try:
        document, label = _load_contract_file(args.path)
    except ValueError as error:
        return _print_contract_errors([str(error)], args.path, args.json)
    kind = _contract_kind_arg(args.kind, document)
    errors = validate_contract(document, kind)
    if errors:
        return _print_contract_errors(errors, label, args.json)
    if args.json:
        _emit_json({"ok": True, "kind": kind, "diagnostics": []})
    else:
        sys.stdout.write(f"ok: valid {kind} contract\n")
    return 0


def command_contract_digest(args: argparse.Namespace) -> int:
    try:
        document, label = _load_contract_file(args.path)
    except ValueError as error:
        return _print_contract_errors([str(error)], args.path, args.json)
    kind = _contract_kind_arg(args.kind, document)
    errors = validate_contract(document, kind)
    if errors:
        return _print_contract_errors(errors, label, args.json)
    assert kind is not None
    sys.stdout.write(contract_digest(kind, document) + "\n")
    return 0


def command_contract_sign(args: argparse.Namespace) -> int:
    try:
        document, label = _load_contract_file(args.path)
    except ValueError as error:
        return _print_contract_errors([str(error)], args.path, args.json)
    if not isinstance(document, dict):
        return _print_contract_errors(["contract must be a JSON object"], label, args.json)
    kind = _contract_kind_arg(args.kind, document)
    if kind not in CONTRACT_KINDS:
        return _print_contract_errors(
            ["keel: must be 'model-card/v1', 'trace/v1', 'block/v1', 'part/v1', or 'shelf/v1'"], label, args.json
        )
    body = contract_body(document)
    errors = validate_contract(body, kind)
    if errors:
        return _print_contract_errors(errors, label, args.json)
    try:
        seed = seed_from_text(_read_text(args.key))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        sys.stderr.write(f"cannot read key: {error}\n")
        return 1
    try:
        signed = sign_contract(
            kind, body, seed, publisher=args.publisher, signed_at=args.signed_at
        )
    except ValueError as error:
        return _print_contract_errors([str(error)], label, args.json)
    _write_output(signed, args.out)
    return 0


def command_contract_verify(args: argparse.Namespace) -> int:
    try:
        document, _ = _load_contract_file(args.path)
    except ValueError as error:
        _emit_json({"ok": False, "kind": args.kind, "digest": None, "signatures": 0, "validSignatures": 0, "errors": [str(error)]})
        return 1
    result = verify_contract(document, args.kind)
    _emit_json(result)
    return 0 if result["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keel",
        description="Reference CLI for the Keel v1 manifest standard.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate", help="validate a keel.json manifest")
    validate.add_argument("manifest")
    validate.add_argument("--json", action="store_true", help="emit structured diagnostics")
    validate.add_argument("--conformance", action="store_true")
    validate.set_defaults(func=command_validate)

    conf = sub.add_parser("conformance", help="report conformance levels")
    conf.add_argument("manifest")
    conf.add_argument("--json", action="store_true")
    conf.set_defaults(func=command_conformance)

    digest = sub.add_parser("digest", help="print the manifest content digest")
    digest.add_argument("manifest")
    digest.add_argument("--json", action="store_true")
    digest.set_defaults(func=command_digest)

    ir = sub.add_parser("ir", help="normalize a manifest into canonical IR")
    ir.add_argument("manifest")
    ir.add_argument("--out")
    ir.add_argument("--digest", action="store_true")
    ir.add_argument("--json", action="store_true")
    ir.set_defaults(func=command_ir)

    imp = sub.add_parser("import", help="import OpenAPI or MCP tool definitions")
    imp.add_argument("kind", choices=["openapi", "mcp"])
    imp.add_argument("file")
    imp.add_argument("--out")
    imp.add_argument("--id")
    imp.add_argument("--name")
    imp.add_argument("--version")
    imp.add_argument("--summary")
    imp.add_argument("--source")
    imp.add_argument("--ops", help="OpenAPI operation allowlist: ids, 'METHOD /path', or @file")
    imp.set_defaults(func=command_import)

    exp = sub.add_parser("export", help="export HTTP bindings as OpenAPI 3.1")
    exp.add_argument("kind", choices=["openapi"])
    exp.add_argument("manifest")
    exp.add_argument("--out")
    exp.set_defaults(func=command_export)

    gen = sub.add_parser("gen", help="generate deterministic code from a manifest")
    gen.add_argument("manifest")
    gen.add_argument("--out", default="generated")
    gen.add_argument("--targets", "--target", dest="targets")
    gen.add_argument("--langs", "--lang", dest="langs")
    gen.add_argument("--root", help="declared generated directory label in agent-map.json")
    gen.add_argument("--check", action="store_true")
    gen.set_defaults(func=command_gen)

    action_key_parser = sub.add_parser(
        "action-key", help="compute a content tree digest and action cache key"
    )
    action_key_parser.add_argument("manifest")
    action_key_parser.add_argument("--action", required=True)
    action_key_parser.add_argument("--root", help="repository root (default: manifest directory)")
    action_key_parser.add_argument("--json", action="store_true")
    action_key_parser.set_defaults(func=command_action_key)

    keygen_parser = sub.add_parser("keygen", help="generate an Ed25519 signing key")
    keygen_parser.add_argument("--out")
    keygen_parser.set_defaults(func=command_keygen)

    sign = sub.add_parser("sign", help="sign a manifest with an Ed25519 key")
    sign.add_argument("manifest")
    sign.add_argument("--key", required=True)
    sign.add_argument("--out")
    sign.add_argument("--publisher")
    sign.add_argument("--signed-at")
    sign.set_defaults(func=command_sign)

    verify = sub.add_parser("verify", help="verify a manifest digest and signatures")
    verify.add_argument("manifest")
    verify.set_defaults(func=command_verify)

    contract = sub.add_parser("contract", help="validate, sign, and verify model cards, traces, blocks, parts, and shelves")
    csub = contract.add_subparsers(dest="contract_command", required=True)

    c_validate = csub.add_parser("validate", help="validate a model-card/v1, trace/v1, block/v1, part/v1, or shelf/v1 document")
    c_validate.add_argument("path")
    c_validate.add_argument("--kind", choices=list(CONTRACT_KINDS), default=None)
    c_validate.add_argument("--json", action="store_true")
    c_validate.set_defaults(func=command_contract_validate)

    c_digest = csub.add_parser("digest", help="print the contract content digest")
    c_digest.add_argument("path")
    c_digest.add_argument("--kind", choices=list(CONTRACT_KINDS), default=None)
    c_digest.add_argument("--json", action="store_true")
    c_digest.set_defaults(func=command_contract_digest)

    c_sign = csub.add_parser("sign", help="sign a model-card/v1, trace/v1, block/v1, part/v1, or shelf/v1 document")
    c_sign.add_argument("path")
    c_sign.add_argument("--key", required=True)
    c_sign.add_argument("--out")
    c_sign.add_argument("--kind", choices=list(CONTRACT_KINDS), default=None)
    c_sign.add_argument("--publisher")
    c_sign.add_argument("--signed-at")
    c_sign.add_argument("--json", action="store_true")
    c_sign.set_defaults(func=command_contract_sign)

    c_verify = csub.add_parser("verify", help="verify a contract digest and signatures")
    c_verify.add_argument("path")
    c_verify.add_argument("--kind", choices=list(CONTRACT_KINDS), default=None)
    c_verify.set_defaults(func=command_contract_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
