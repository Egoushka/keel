<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/banner-dark.svg">
  <img alt="keel: One keel.json describes what a repository, tool or service exposes to other software and agents: types, tools, actions, capabilities, proofs and bindings." src=".github/readme/banner-light.svg" width="100%">
</picture>

<p>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-5f5a51"></a>
</p>

One keel.json describes what a repository, tool or service exposes to other software and agents: types, tools, actions, capabilities, proofs and bindings.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/demo-dark.svg">
  <img alt="Terminal recording: validate a manifest, print an action key, and generate types" src=".github/readme/demo-light.svg">
</picture>

<sub>Recorded from the reference CLI on <code>examples/scanner.keel.json</code>.</sub>

## Quickstart

Python 3.11 or later and git; the reference tooling uses only the standard library, so there is no install step.

```sh
git clone --depth 1 https://github.com/Egoushka/keel
cd keel
PYTHONPATH=src python3 -m keel validate examples/scanner.keel.json
PYTHONPATH=src python3 -m keel action-key examples/scanner.keel.json --action test --root examples
bash scripts/check.sh
```

### Install a release

Each [release](https://github.com/Egoushka/keel/releases) attaches the wheel, the sdist and `SHA256SUMS`. Install the latest wheel into your Python 3.11+ environment:

```sh
wheel=$(curl -fsSL https://api.github.com/repos/Egoushka/keel/releases/latest \
  | sed -n 's/.*"browser_download_url": *"\([^"]*\.whl\)".*/\1/p' | head -n 1)
python3 -m pip install "$wheel"
```

## What it does

**keel/v1** is a small, transport-neutral manifest for everything a repository, tool, or service exposes to the rest of a computing estate: types, tools, actions, artifacts, capabilities, proof obligations, bindings, and agent guidance.

One `keel.json` describes one independently versioned thing. Keep the file short enough to read; put long prose in linked docs.

- Describes values with JSON Schema and declares callable tools with input/output types.
- Declares actions with purity, effects, idempotency, inputs, outputs, toolchain, timeout, resource limits, capabilities and proof rules.
- Computes deterministic content trees and normalized action keys, including declared environment bindings and dependency edges.
- Imports OpenAPI and MCP specifications and exports OpenAPI 3.1 from HTTP bindings.
- Generates deterministic maps, types, clients, mocks, CLIs, MCP tools, tests, docs, evals, forms and storage types from the manifest.
- Signs and verifies manifests with Ed25519 over a canonical digest.

## What it does not do

- It is not an RPC framework, a package registry, or a new programming language.
- It has no hosted registry service: a manifest is shared by URL or checkout path plus a digest.
- It does not schedule or sandbox work itself; separate projects such as [Weft](https://github.com/Egoushka/weft) and [Loom](https://github.com/Egoushka/loom) consume manifests and execute actions.
- The reference CLI requires Python 3.11+; generated code targets TypeScript, Python, Rust, C#, and Go.

## Why

OpenAPI describes HTTP endpoints. MCP lists callable tools. JSON Schema describes values. None of them says what a thing costs, what it may touch, which action produces which artifact, what must be proved, or how an agent should use it.

Keel combines those pieces in one signed, content-addressed document and can wrap existing specs:

- **transport-neutral**: CLI, HTTP/OpenAPI, MCP, WASM, native
- **effect-aware**: purity, effects, idempotency, cacheability
- **capability-aware**: declared requests, runtime grants intersected at execution
- **proof-aware**: checks and signed records keyed by exact inputs
- **agent-first**: descriptions, examples, evals, and a compact context pack source
- **registry-free**: a URL or git path plus a digest is enough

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

## Help and feedback

Questions, bug reports and ideas go to [issues](https://github.com/Egoushka/keel/issues). Paste the command you ran, the manifest if it is public, and the full output; the CLI's `--json` flag gives machine-readable diagnostics. There is no separate `doctor` command; run `scripts/check.sh` from a checkout or validate a manifest with `--json` as a diagnostic.
