# Reference CLI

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
