# Typed IR and code generation for agents

Status: draft. Companion to `keel/v1`.

Keel's wire manifest is intentionally easy for a person to write. Compilers and
generators should not work from hand-written JSON strings; they first normalize
the manifest into a small typed IR, then generate from that IR.

## 1. Normalization into the typed IR

Input: one `keel.json` plus optional `keelgen.v1.json` config.

The normalizer:

1. Validates the manifest against the schema and the normative rules.
2. Resolves local JSON Pointers (`#/$defs/...`) inside schemas and type refs.
3. Assigns each type a stable symbol: `<manifest-id>#<TypeName>`.
4. Normalizes schemas into a portable node graph (record, enum, array, map,
   scalar, reference, union) with constraints and descriptions attached.
5. Collects tools and actions by name, sorted lexicographically by name for
   generation. The original order is not semantically meaningful.
6. Collects `requires` edges from tools/actions to capability declarations.
7. Emits a content-addressed `ir.json` (RFC 8785 canonical JSON). Its digest
   is the IR hash, never the raw file hash.

Minimal IR model:

```
Ir      = { ir: "v1", manifest: Digest, id, version, types, tools, actions,
            artifacts, capabilities, policy, agent, diagnostics }
Type    = { name, kind, fields?, variants?, items?, constraints?, description?,
            examples?, mediaType? }
Tool    = { name, input, output, purity, effects, idempotent, requires,
            errors, bindings, examples, summary, description? }
Action  = { name, command, cwd?, inputs, outputs, purity, cache, proof,
            requires, toolchain?, environment?, dependsOn?, timeoutSeconds?,
            limits?, summary? }
```

A consumer MUST reject a manifest whose IR hash changes on two normalizations
of the same input. Normalization is pure: no timestamps, no absolute paths, no
environment reads, no unordered iteration.

## 2. Generated versus handwritten code

Code generation exists to remove plumbing, not decisions.

- Generated files live under a declared output directory (default
  `generated/`) and begin with:
  `// @generated keel <generator-id> <generator-version> from sha256:<ir>`
  (comment syntax follows the target language).
- Generated files are never edited by hand. Regeneration overwrites them.
- Handwritten implementation lives in separate modules and imports generated
  types and interfaces.
- Regeneration is checked in CI: `keelgen --check` fails if the on-disk
  generated tree differs from the deterministic output.
- A generator MUST be a pure function of `(IR hash, generator version, config)`.
  It MUST NOT read the clock, network, environment, or random source, and MUST
  sort every output path and collection. Same inputs mean byte-identical bytes.
- Generator output is cacheable by that tuple and can be recorded as an action
  in the manifest's proof system.

## 3. Generation targets

Order of priority. Every target should be implementable from the IR alone.

| Target | What is generated | Why agents benefit |
|---|---|---|
| `map` | `agent-map.json`: surfaces, type names, tool signatures, action names, proof requirements, source ownership paths | small retrieval target instead of the whole repo |
| `types` | typed records/enums/unions in C#, TypeScript, Rust, Python, Go; JSON Schema validators | no hand-written model drift |
| `clients` | typed tool clients (CLI, HTTP/OpenAPI, MCP, WASM bindings) | callers never guess argument shapes |
| `mocks` | deterministic fake tools and fixtures from examples/schemas | agents test behavior without paid tools |
| `cli` | subcommands, argv parsing, structured errors | one command surface from the manifest |
| `mcp` | MCP tool definitions and input/output schemas | agents call tools through a standard transport |
| `tests` | schema round-trip tests, property tests, example golden tests, contract tests for bindings | verification is generated before code is written |
| `docs` | type/tool/action reference and a compact context pack | docs cannot drift from the contract |
| `evals` | evaluation fixtures from `agent.evals` and examples | model behavior gets a stable harness |
| `forms` | UI schema/forms from annotations (`title`, `description`, `enum`, defaults) | one source for web forms and validation |
| `storage` | optional migrations only from explicit `x-` annotations | avoid guessing persistence from data shape |

Target languages listed above are priority, not exclusivity. A generator
adapter is itself identified by name, version, and digest in the generated
header and cache key. The reference Python target writes `keel_types.py`
rather than `types.py` so an output directory on `sys.path` cannot shadow the
Python standard library; JSON Schema files are emitted under `schemas/`
including per-tool input/output schemas.

Generated targets implemented by the reference generator: `map`, `types`
(TypeScript, Python, Rust, C#, Go), `clients` (TypeScript, Python), `mocks`,
`cli`, `mcp`, `tests`, `docs` (reference plus context pack), `evals`, `forms`,
and `storage` only from explicit `x-storage` annotations.

Generated TypeScript and Python HTTP clients implement policy-enforcing
transports from the IR: host-resolved secret references (`bearer`, `basic`,
`header`), parameter mapping (path, query `form`/`deepObject`, header, cookie),
JSON bodies (whole, remaining fields, or a named field), per-attempt timeout,
idempotency-aware retries with `Retry-After` and exponential backoff, structured
`KeelHttpError` codes from `errorMap`, `allowTools` blocking, and SSE streaming
methods (`stream_<method>`). The host supplies the base URL and secret resolver;
the manifest IR contains only logical secret names. TypeScript compilation
requires DOM or Node fetch/AbortController/TextEncoder type libraries.

### Agent map shape

`agent-map.json` is intentionally small and stable:

```
{
  "manifest": "sha256:...",
  "name": "scanner",
  "summary": "...",
  "types": { "ScanInput": { "schemaRef": "types/ScanInput.json" } },
  "tools": { "scan_diff": { "input": "ScanInput", "output": "ScanResult",
             "purity": "read", "effects": ["fs.read"],
             "requires": ["workspace.read"] } },
  "actions": { "test": { "proof": "required", "inputs": ["src/**"] } },
  "paths": { "generated": ["generated/"], "handwritten": ["src/"] },
  "proofs": ["test"]
}
```

It is a retrieval index. Implementations MAY add a symbol index, call graph,
or file ownership map behind MCP/LSP, but the core keys stay stable.

## 4. Typed holes and the agent edit loop

1. Read `agent-map.json` and only the types/tools named by the task.
2. Generate stubs for unimplemented typed functions (a typed hole) with the
   exact input/output types and required effects/capabilities.
3. Fill holes in handwritten files only. Generated files are read-only.
4. Run formatters, generators, tests, and proofs; receive compact structured
   diagnostics; repeat.
5. Successful proof records are keyed by content and reused by later agents.

A typed hole is part of the generated scaffold, not an error in the contract.
A scaffold may throw/panic with code `keel.hole` and the missing symbol; codegen
tracks holes per manifest digest until implementation files define them.

## 5. Structured diagnostics

Agents get JSON records, not raw logs. Every diagnostic conforms to
`schemas/agent/v1/diagnostics.schema.json`:

```
{
  "code": "keel.type_mismatch",
  "severity": "error",
  "message": "expected ScanInput, found bare string",
  "file": "src/scan.ts",
  "span": { "line": 14, "column": 9, "endLine": 14, "endColumn": 26 },
  "expected": "ScanInput",
  "found": "string",
  "fix": { "kind": "replace", "text": "parseScanInput(value)" },
  "related": [{ "file": "types/ScanInput.ts", "line": 4 }]
}
```

Rules:

- `code` is stable and lowercase dotted; message is one actionable sentence.
- `fix` is optional and advisory; agents MAY apply it only if the verifier
  re-runs.
- Output is deduplicated, ordered by file then line, capped by config, and
  scoped to the task's allowed paths.
- Raw compiler/test output stays available separately for humans; the agent
  lane receives the structured projection plus the first failing proof.

## 6. What makes a codebase agent-friendly

- One public API per unit with explicit types; no ambient globals.
- Small files and predictable ownership: generated paths vs handwritten paths.
- A schema/spec source of truth; repeated boilerplate is generated.
- Declarative rules (schemas, state machines, policies) instead of five
  hand-written copies per language.
- Fast deterministic proof checks and content-keyed cache hits.
- One documented command surface (from `actions`) instead of guessing test
  runners.
- Machine-readable errors with stable codes and spans.
- Examples in the manifest, not in an untracked prompt.

These conventions matter more than adding another language. A tiny declarative
surface paired with deterministic codegen and verification gives agents narrow
context, fewer choices, and direct feedback.
