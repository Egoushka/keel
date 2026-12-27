# Keel v1 specification

Status: draft. Version: `keel/v1`.

Normative words: MUST, MUST NOT, SHOULD, SHOULD NOT, MAY.

## 1. Document

A Keel manifest is a JSON object named `keel.json` at the root of the thing it
describes, or served at a stable URL. One manifest describes one independently
versioned thing. A monorepo MAY carry one manifest per package and one at its
root; each MUST stand alone.

The canonical authoring form is JSON. A TOML or YAML source MAY compile to
`keel.json`; only the canonical JSON is validated, hashed, and signed.

Unknown fields are allowed only when prefixed `x-` at the top level or inside a
manifest object. Consumers MUST ignore unknown `x-` fields. Field names outside
`x-` are reserved by this specification.

## 2. Identity and evolution

- `keel` MUST be `"v1"`.
- `id` MUST be an absolute URI without a fragment. It is the durable identity
  of the thing and MUST NOT change between versions. Do not put credentials,
  hostnames, local paths, or secrets in an `id`.
- `name` MUST match `[a-z][a-z0-9._-]*` and SHOULD be the last id segment.
- `version` MUST be SemVer 2.0.0.
- `summary` MUST be one plain sentence of at most 240 characters.
- Optional `license`, `source`, `description`, `homepage`.

Within `keel/v1` only optional fields and list items may be added. Removing a
field, changing its meaning or type, or narrowing an accepted value requires a
new Keel major version. A new package version that breaks callers requires a
new package major version.

## 3. Types

`types` is a map from a named type to a type definition. Named types MUST start
with an uppercase ASCII letter and match `[A-Za-z][A-Za-z0-9]*`. They MUST NOT
use the reserved primitive names: `string`, `integer`, `number`, `boolean`,
`array`, `object`, `json`, `none`.

A type definition is `{ "schema": <JSON Schema 2020-12>, ... }`. Optional
fields: `description`, `mediaType`, `examples`. A schema MUST be an object or
boolean that validates JSON values. Schemas SHOULD stay within the portable
subset: object, array, string (with `pattern`, `minLength`, `maxLength`,
`format`), number/integer (with bounds and `multipleOf`), boolean, null, `enum`,
`const`, `required`, `properties`, `additionalProperties`, `items`,
`oneOf`/`anyOf`/`allOf`, `$ref`, `default`, `title`, `description`, `examples`.

A tool input or output is a type reference: a primitive name, a named type, or
an inline schema object. Inline schemas SHOULD be lifted into `types` when reused.

Canonical JSON values use RFC 8785. Binary values, when represented outside
JSON, are referenced by a content reference: `sha256:` followed by 64 lowercase
hex digits. Implementations MUST NOT infer a binary format from a string.

## 4. Tools

`tools` is a list of callable operations. Tool names MUST be unique and match
`[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*`.

Required fields:

- `name`
- `summary` — one sentence, at most 240 characters
- `input` and `output` — type references; use primitive `none` when absent

Optional fields:

- `description`, `errors`, `effects`, `purity`, `idempotent`, `requires`,
  `bindings`, `examples`

`purity` is one of `pure`, `read`, `effectful` and defaults to `effectful`.
`pure` tools MUST have an empty `effects` list. `read` tools MAY have only
`fs.read`, `fs.list`, `env.read`, `time.read`, `random.read`, `net.connect`,
`net.listen`, `model.infer` and `dataset.read`. `effectful` tools MAY declare
any effect.

Core effects: `fs.read`, `fs.write`, `fs.list`, `net.connect`, `net.listen`,
`secret.use`, `process.exec`, `env.read`, `time.read`, `random.read`,
`spend.charge`, `model.infer`, `model.train`, `model.publish`, `dataset.read`,
`dataset.write`, `gpu.rent`. Extensions MUST be prefixed `x-`.

Model effects are the boundary for Reflex Farm and Foundry: `model.infer`
runs a local model or reflex, `model.train` writes model weights or adapters,
`model.publish` promotes a candidate artifact, `dataset.read` and
`dataset.write` touch trace or evaluation datasets, and `gpu.rent` is a paid
compute lease. Hosts MUST keep credentials and budget caps outside manifests;
a `gpu.rent` capability may carry a `max` spend bound and is denied when a
hard rental cap is not recorded.

`idempotent` defaults to `false`. An idempotent tool MAY be retried with the
same input and returns the same result. It does not promise that effects are
free; pair it with capability grants and cacheability.

Each error is `{ "code", "summary", "retryable" }`; codes are lowercase dotted
names local to the tool. Errors are part of the contract, not prose.

`requires` is a list of capability aliases defined at the top level. A tool
with no `requires` MUST be callable without capabilities only when its effects
are empty; otherwise its requirements are incomplete and the manifest is
invalid at the `governed` level.

### Bindings

A binding tells a runtime how to invoke a tool. A tool MAY have several.

- `cli`: `{ "kind": "cli", "command": [argv...], "inputMode"?: "stdin-json" | "arg-json" | "file-json" }`.
  `stdin-json` is the default. The command is an argv list, never a shell string.
- `http`: `{ "kind": "http", "method": "GET"|..., "url": "<absolute or relative>", "operationId"?: "...", "openapi"?: "<uri or path>", "parameters"?: [...], "body"?: {...}, "streaming"?: {...} }`.
  `method` is one of `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`.
  `parameters` maps input fields to wire parameters:
  `{ "in": "path"|"query"|"header"|"cookie", "name": "<wire name>", "field"?: "<input property>",
  "style"?: "form"|"deepObject", "explode"?: true|false }`. `field` defaults to `name`.
  `style` and `explode` apply to query parameters only. A path placeholder `{name}` MUST
  have a matching `in: "path"` parameter when `parameters` is present; when `parameters`
  is omitted, same-named input properties fill path placeholders and (for `GET`/`HEAD`
  without a body) remaining fields become query parameters.
  `body` is `{ "mode": "none"|"json", "field"?: "<input property>" }`: `json` with
  `field` sends that field as the JSON body; `json` without `field` sends remaining
  fields as the JSON body; `none` sends no body. When `body` is omitted, non-`GET`
  bindings send the whole input as JSON and `GET`/`HEAD` send no body.
  `streaming` is `{ "kind": "sse" }` for a `text/event-stream` response; each event's
  parsed JSON payload is yielded by the stream method.
- `mcp`: `{ "kind": "mcp", "tool": "<remote tool name>" }`.
- `wasm`: `{ "kind": "wasm", "world": "<WIT world or export name>" }`.

Bindings are declarations; a consumer that does not implement a kind MUST
ignore it rather than guess.

### HTTP transport policy

An optional top-level `policy.http` declares host-enforced HTTP client behavior shared
by every HTTP binding. It is policy, not credentials: secrets are referenced by logical
name and MUST be resolved by the host at call time.

- `timeoutMs` — positive integer timeout for one attempt.
- `auth` — `{ "kind": "bearer", "secret": "<name>" }`,
  `{ "kind": "basic", "secret": "<name>", "username": "<user>" }`, or
  `{ "kind": "header", "secret": "<name>", "header": "<header name>", "prefix"?: "<text>" }`.
  `secret` matches `^[A-Za-z][A-Za-z0-9._-]{0,127}$` and is never a secret value.
- `retry` — `{ "maxAttempts": 1..10, "backoffMs"?, "maxBackoffMs"?, "retryOnStatuses"?, "retryUnsafe"? }`.
  Retries apply only to idempotent tools unless `retryUnsafe` is `true`. Backoff is
  exponential from `backoffMs`, bounded by `maxBackoffMs`; `Retry-After` seconds are
  honored when present.
- `errorMap` — list of `{ "status": <100..599>|"4xx"|"5xx"|"default", "code": "<dotted code>", "retryable"?: bool }`.
  Exact status wins over a status class, which wins over `default`. Unmapped failures
  map to `keel.http.redirect`, `keel.http.client_error`, `keel.http.server_error`, or
  `keel.http.error`.
- `allowTools` — non-empty list of tool names; when present, the client refuses every
  tool outside the list with `keel.http.blocked`. Every listed tool MUST have an HTTP
  binding.

## 5. Actions, artifacts, and proofs

`actions` are reproducible operations associated with the thing: build, test,
check, generate. An action MUST have a unique `name`, a `command` argv list,
an `inputs` list of relative path globs (possibly empty), and `purity`.

Optional action fields: `summary`, `description`, `cwd` (relative, no `..`),
`outputs`, `cache`, `proof`, `requires`, `toolchain`, `environment`,
`dependsOn`, `timeoutSeconds`, `limits`.

- `limits` declares per-job positive integer ceilings: `cpuSeconds`,
  `memoryBytes`, `fileSizeBytes`, `openFiles`, and `processes`. At least one
  field is required. Limits constrain execution; they do not change the action
  key or a successful output.

- `command` is an argv list. Running through a shell MUST be explicit:
  `["sh", "-c", "..."]`.
- `inputs` and `outputs` are relative globs; absolute paths and `..` are
  invalid. Inputs are hashed as a content tree. Exclude VCS, caches, secrets.
- `toolchain` names exact tool versions, for example `["dotnet@10.0.100"]`.
- `cache` is `content` or `none`. The default is `content` when `purity` is
  `pure` or `read`, and `none` otherwise.
- `proof` is `required`, `optional`, or `none` (default `none`). An action
  with `proof: required` produces a signed proof record: pass/fail keyed by
  `repo, tree, action name, command, toolchain, relevant environment, purity`.
- `environment` is a map from variable names matching
  `^[A-Za-z_][A-Za-z0-9_]*$` to an object containing exactly one of
  `{ "value": "<public literal>" }` or `{ "secret": "<logical name>" }`.
  `value` is public manifest data. `secret` names a secret-store item matching
  `^[A-Za-z][A-Za-z0-9._-]{0,127}$` and MUST NOT carry a value. A host
  resolves the item at execution time and injects the value only into the
  action process environment; an unresolved secret fails before the process
  starts. Secret values MUST NOT appear in manifests, action keys, proofs,
  logs, or error messages. Only the binding (including the logical secret
  name) enters the action key, so rotating a secret value does not invalidate
  cached content while changing the binding or name does. Hosts MAY supply a
  minimal runtime `PATH`; other variables come from declared bindings.
- `dependsOn` is a unique array of action names in the same manifest. The
  graph MUST be acyclic and MUST NOT reference a missing action or itself.
  Dependencies run to success before the dependent action, and their outputs
  remain in the workspace. Each action keeps its own key, cache, and proof; an
  executor MAY also publish an aggregate graph digest over the ordered steps.

An action key is SHA-256 over RFC 8785 canonical JSON of:
`action`, `command`, `cwd` (default `"."`), `environment` (declared bindings
with public `value` entries and logical `secret` names; `{}` when absent), sorted
`outputs`, `purity`, `repository` (the manifest `id`), sorted `toolchain`, and
`tree`, plus sorted `dependsOn` when the dependency list is non-empty. The
`tree` digest is SHA-256 over RFC 8785
canonical JSON of a sorted
array of entries `{ "executable": bool, "hash": "sha256:<file bytes>",
"path": "<POSIX relative path>", "size": <bytes> }` for every regular file
matched by the action's `inputs` globs. VCS metadata directories (`.git`,
`.hg`, `.svn`) are excluded; symlinks and paths escaping the repository root
are refused. A record MUST NOT be reused when any key field differs. An
infrastructure error is never stored as a verdict.

`artifacts` is a list of `{ "name", "mediaType"?, "producedBy"?, "path"? }`
describing named outputs. Names are unique. `producedBy` names a tool or action.

## 6. Capabilities

Capabilities are requested, never claimed. `capabilities` is a map from an
alias (lowercase dotted identifier) to a request `{ "kind", "scope"?, "max"? }`.
Core kinds are the effect names above; budget kinds are `spend.usd` and
`time.seconds`, which require a positive `max`. Extensions use `x-` kinds.

A tool or action lists capability aliases in `requires`. At execution a host
MUST compute the intersection of requested capabilities, the profile grant, and
the environment policy. A missing or narrower grant denies the call. Scope
matching is prefix-based at a path or authority boundary; `*` grants all scopes
and is forbidden by default profiles.

Manifests MUST NOT contain secrets. Credentials are referenced by capability
kind and resolved by the host, never embedded in `scope`.

Signatures prove who published a manifest, not that its commands are safe.

### Model cards, traces and blocks

Five companion contracts share the same `provenance` envelope and Ed25519
domain separation:

- `model-card/v1` (`schemas/keel/v1/model-card.schema.json`) holds `role`,
  `status`, `artifact`, `interface` (including labels and feature kind),
  optional `training`, required `evaluation` (golden and out-of-distribution
  metrics), `privacy`, and `lineage`.
- `trace/v1` (`schemas/keel/v1/trace.schema.json`) holds `actor`, `task`
  digests, `decision` (label, score, abstention, source), `outcome` (verified,
  verifier, proof digest, cost), optional `feedback`, and `privacy`.
- `block/v1` (`schemas/keel/v1/block.schema.json`) is a content-addressed
  reusable block: `summary` and `intent`, `types` and a WIT-shaped
  `interface` (`input` and `output` as primitive, named or inline schema
  types), `purity` and declared `effects` (a pure block declares none, a read
  block only read effects), runnable `examples` (`input` to expected
  `output`), optional `properties` (id, statement, optional host `check`),
  `consumers`, `implementations` (language, entrypoint, optional digest and
  URI), `privacy` and `provenance`.
- `part/v1` (`schemas/keel/v1/part.schema.json`) records one admitted
  implementation of a `block/v1` contract: `contract` (`id`, `digest`,
  `interface`, optional `types`, `purity`, `effects`), `implementation`
  (language, entrypoint, digest, optional source/files/URI), `admission`
  (`record`, `admitted: true`, `behaviour_fingerprint`, `record_digest`,
  optional `sandbox` and `probes`), optional `links` (for example brickyard
  file/line/qname bindings), `privacy` and `provenance`.
- `shelf/v1` (`schemas/keel/v1/shelf.schema.json`) composes admitted parts:
  `ports` (`input` and `output` types), ordered `steps` (`id`, `part`,
  `digest` binding the exact part record, `input` referencing `$input` or an
  earlier step), final `output` reference, `purity` and declared `effects`
  (the union of the parts used), `examples` (`input` to expected `output`),
  optional executable `properties`, `consumers`, `privacy` and `provenance`.
  Step references MUST resolve to earlier steps, so cycles are rejected at
  validation time. Cross-part type, effect and admission checks belong to a
  shelf resolver because they need the referenced part records.

`keel contract validate|digest|sign|verify` operates on any of the five
contracts; the kind is inferred from the `keel` field. Model cards and traces
are the signed inputs to Foundry training and Sentinel promotion. A block's
`provenance.digest` is the content hash of its contract; its behaviour
fingerprint (outputs on shared probe inputs) belongs to the admission record,
not to the authored contract.

## 7. Agent section

`agent` carries machine-owned guidance that would otherwise drift into a
separate prompt file:

- `instructions` — concise Markdown for agents
- `useWhen`, `avoidWhen` — short strings
- `examples` — `{ "tool", "input", "output"?, "note"? }`
- `evals` — `{ "name", "tool"?, "input", "expect"? }`
- `context` — relative paths to read-only docs an agent may load on demand

This section is data. It MUST NOT contain secrets, private URLs, personal
paths, or instructions that weaken host policy.

## 8. Digest and signatures

The manifest digest is `sha256:` plus the SHA-256 hex of the UTF-8 RFC 8785
canonical JSON of the manifest with the top-level `provenance` member removed.

`provenance.digest`, when present, MUST equal that value. An `ed25519`
signature signs the ASCII bytes `keel/v1/manifest\n` followed by the 64-char
lowercase hex digest (not the `sha256:` prefix). `key` is the raw 32-byte public
key and `sig` the 64-byte signature, both base64url without padding.
Other algorithms are extension-prefixed (`x-`) and optional.

```
keel/v1/manifest
<hex digest>
```

## 9. Conformance

- `core`: valid document; identity, types, and at least one tool.
- `bound`: core plus at least one tool with at least one valid binding.
- `cached`: core plus at least one action with purity, inputs, and command;
  actions with `cache: content` have declared outputs and toolchain.
- `verified`: cached plus at least one `proof: required` action and a valid
  `provenance` signature and digest.
- `governed`: core plus at least one capability declaration and every tool or
  action with non-empty effects lists the capabilities it requires.

Validation MUST reject: duplicate tool/action/artifact/capability names,
undefined capability aliases in `requires`, absolute or `..` paths, invalid
digests/signatures, non-canonical version values, and fields outside `x-`.

## 10. Interoperability

- **OpenAPI 3.1**: each operation becomes a tool; operationId becomes the tool
  name; request/response schemas become types; `http` binding carries `url`,
  `method`, `operationId`, `parameters`, `body`, `streaming`, and the source
  document. `text/event-stream` responses set `streaming: { "kind": "sse" }`;
  query `style`/`explode`, header, cookie, path, and flattened body mappings are
  preserved. An optional operation allowlist selects operationIds or
  `"METHOD /path"` keys before import; an unknown entry is an error. Keel
  extensions may carry effects, capabilities, policy, actions, and proofs. An
  HTTP-only Keel manifest MAY export an OpenAPI document with those binding
  fields restored.
- **MCP**: tools map one-for-one; MCP tool schema maps to `input`; a `mcp`
  binding records the remote name. Resources/prompts are not tools.
- **JSON Schema 2020-12**: type schemas are JSON Schema documents; consumers
  may subset them.
- **WIT/WASM**: a WASM binding names the world or export; types SHOULD use the
  portable subset so bindings can generate component types.
- **Provenance/CI**: a verifier can treat each `proof: required` action as an
  obligation and look up a signed record instead of running it.

Round-tripping is allowed to lose fields that the target format cannot express;
the Keel manifest remains the richer source.
