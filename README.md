# Keel

**keel/v1** is a small, transport-neutral manifest for everything a repository, tool, or service exposes to the rest of a computing estate: types, tools, actions, artifacts, capabilities, proof obligations, bindings, and agent guidance.

One `keel.json` describes one independently versioned thing. Keep the file short enough to read; put long prose in linked docs.

## Why

OpenAPI describes HTTP endpoints. MCP lists callable tools. JSON Schema describes values. None of them says what a thing costs, what it may touch, which action produces which artifact, what must be proved, or how an agent should use it.

Keel combines those pieces in one signed, content-addressed document and can wrap existing specs:

- **transport-neutral**: CLI, HTTP/OpenAPI, MCP, WASM, native
- **effect-aware**: purity, effects, idempotency, cacheability
- **capability-aware**: declared requests, runtime grants intersected at execution
- **proof-aware**: checks and signed records keyed by exact inputs
- **agent-first**: descriptions, examples, evals, and a compact context pack source
- **registry-free**: a URL or git path plus a digest is enough

It is not an RPC framework, a package registry, or a new programming language.

## Layout

- [docs/spec.md](docs/spec.md) — normative `keel/v1` specification
- [docs/ir-codegen.md](docs/ir-codegen.md) — typed IR, agent context, diagnostics, and code generation targets
- [schemas/keel/v1/keel.schema.json](schemas/keel/v1/keel.schema.json) — JSON Schema 2020-12
- [schemas/agent/v1/diagnostics.schema.json](schemas/agent/v1/diagnostics.schema.json) — structured feedback for agents
- [examples/minimal.keel.json](examples/minimal.keel.json) — smallest complete manifest
- [examples/scanner.keel.json](examples/scanner.keel.json) — tools, actions, capabilities, proofs, bindings
- [src/keel/](src/keel/) — zero-dependency Python reference validator, importers, generators, and signing CLI
- [tests/test_keel.py](tests/test_keel.py) — reference tooling tests (`scripts/check.sh`)

## Reference CLI

Python 3.11+ standard library only; no install step is required from a checkout:

```bash
PYTHONPATH=src python3 -m keel validate examples/scanner.keel.json --json
PYTHONPATH=src python3 -m keel conformance examples/scanner.keel.json
PYTHONPATH=src python3 -m keel action-key examples/scanner.keel.json --action test --root examples
PYTHONPATH=src python3 -m keel ir examples/scanner.keel.json --digest
PYTHONPATH=src python3 -m keel gen examples/scanner.keel.json --out generated --langs typescript,python
PYTHONPATH=src python3 -m keel gen examples/scanner.keel.json --out generated --check
PYTHONPATH=src python3 -m keel import openapi openapi.json --name my_api --out keel.json
PYTHONPATH=src python3 -m keel import openapi openapi.json --name my_api --ops "METHOD /path,operationId" --out keel.json
PYTHONPATH=src python3 -m keel import mcp tools.json --name my_tools --out keel.json
PYTHONPATH=src python3 -m keel keygen --out signing.key
PYTHONPATH=src python3 -m keel sign keel.json --key signing.key --out keel.signed.json
PYTHONPATH=src python3 -m keel verify keel.signed.json
```

`gen` writes deterministic files and `--check` fails when the generated tree differs. Targets: `map`, `types`, `clients`, `mocks`, `cli`, `mcp`, `tests`, `docs`, `evals`, `forms`, `storage` (only with explicit `x-storage` annotations). Languages: `typescript`, `python`, `rust`, `csharp`, `go`. Generated Python types use `keel_types.py` to avoid shadowing the standard library `types` module.

`import openapi` and `import mcp` lift operations/tools into Keel tools with typed input/output definitions and bindings. `import openapi --ops` filters to an allowlist of operationIds or `"METHOD /path"` keys, preserving parameter/body mappings and SSE response metadata. `export openapi` emits an OpenAPI 3.1 document from HTTP bindings with those fields restored. Generated TypeScript/Python HTTP clients enforce top-level `policy.http` (auth by logical secret name, timeout, idempotent retries, error mapping, and `allowTools`). Signing uses Ed25519 over `keel/v1/manifest\n<hex digest>` with base64url raw keys.

## Conformance levels

| Level | Adds | Useful for |
|---|---|---|
| `core` | identity, types, tools | describing what a thing is |
| `bound` | a callable binding | generating clients, CLI, MCP tools |
| `cached` | actions with purity, inputs, outputs, toolchain | reproducible builds and cache |
| `verified` | proof action, manifest digest/signature | proof lookups instead of reruns |
| `governed` | capabilities and `requires` | safe delegation to agents and workers |

Levels are cumulative from `core`.

## Status

Draft v1. Additive changes only within `v1`; breaking changes get a new major. The zero-dependency reference CLI lives in this repository under `src/keel/`. The separate [weft](https://github.com/Egoushka/weft) repository is an optional kernel that consumes manifests, and [loom](https://github.com/Egoushka/loom) runs their actions with content cache and signed proofs.
