<picture>
  <source media="(max-width: 600px)" srcset=".github/readme/welcome-phone.svg">
  <img alt="A ship named after its keel: one file under your whole project. Each action in keel.json says what it takes, what it may touch, what it costs and what proves it. Out come typed clients for Python and TypeScript, agent tools, test data and docs." src=".github/readme/welcome.svg" width="100%">
</picture>

<p>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-5f5a51"></a>
</p>

One keel.json describes what a repository, tool or service offers to other software and to AI agents: its types, tools, actions, rights and proofs.

## One file in, a whole kit out

- **Turn an API you already have into tools for an AI agent.** `keel import openapi` reads an OpenAPI file; `keel gen` writes Python and TypeScript clients, MCP tool definitions (the format agents use to call tools), test data and docs from it. MCP tool lists go in too: `keel import mcp`.
- **Say what a command may do before anyone runs it.** An action in `keel.json` names the files it reads, the files it writes, the rights it needs and a spending limit. [Loom](https://github.com/Egoushka/loom) runs that action, and [Weft](https://github.com/Egoushka/weft) holds it to those rights.
- **Catch drift in CI.** `keel gen --check` fails when generated code no longer matches the contract, and names the file.
- **Hand someone a contract they can check.** `keel sign` puts an Ed25519 signature on the manifest. Change one word and `keel verify` refuses it.
- **Skip work that is already proved.** `keel action-key` turns an action and the content of its input files into one key. Same key, same work: a cache or a proof can be looked up by it.

## From an OpenAPI file to a working client

[examples/library/openapi.json](examples/library/openapi.json) describes a library with two calls: list books, borrow a book. From a checkout:

```sh
export PYTHONPATH=src
python3 -m keel import openapi examples/library/openapi.json --name library --out /tmp/library.keel.json
python3 -m keel gen /tmp/library.keel.json --out /tmp/library
python3 examples/library/try_client.py /tmp/library
```

`gen` writes 24 files. The last line starts a small server and calls it through the generated client:

```
server got: GET /books?author=Austen
[{'isbn': '9780141439600', 'title': 'Emma'}]
server got: POST /loans
{'isbn': '9780141439600', 'title': 'Emma'}
server got: POST /loans
error: keel.http.client_error 404 retryable: False
```

The same run wrote `mcp-tools.json`, where `list_books` is marked read-only and `borrow_book` is not, so an agent knows which call changes something.

Now sign the contract, then change "Borrow one book" to "Borrow every book" in the signed file:

```sh
python3 -m keel keygen --out /tmp/library.key
python3 -m keel sign /tmp/library.keel.json --key /tmp/library.key --out /tmp/library.signed.json
python3 -m keel verify /tmp/library.signed.json
sed -i.bak 's/Borrow one book/Borrow every book/' /tmp/library.signed.json
python3 -m keel verify /tmp/library.signed.json   # fails: keel.invalid_digest
```

## Quickstart

Python 3.11 or later and git. The tool uses only the standard library, so a checkout needs no install step.

```sh
git clone --depth 1 https://github.com/Egoushka/keel
cd keel
PYTHONPATH=src python3 -m keel validate examples/scanner.keel.json
PYTHONPATH=src python3 -m keel action-key examples/scanner.keel.json --action test --root examples
bash scripts/check.sh
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/demo-dark.svg">
  <img alt="Terminal recording: validate a manifest, print an action key, and generate types" src=".github/readme/demo-light.svg">
</picture>

<sub>Recorded from the reference CLI on <code>examples/scanner.keel.json</code>.</sub>

### Install a release

Each [release](https://github.com/Egoushka/keel/releases) attaches the wheel, the sdist and `SHA256SUMS`. Install the latest wheel into your Python 3.11+ environment:

```sh
wheel=$(curl -fsSL https://api.github.com/repos/Egoushka/keel/releases/latest \
  | sed -n 's/.*"browser_download_url": *"\([^"]*\.whl\)".*/\1/p' | head -n 1)
python3 -m pip install "$wheel"
```

## What it does

OpenAPI describes HTTP calls, MCP lists tools, and JSON Schema describes values. None of them says what a thing costs, what it may touch, which action makes which file, or what must be proved. A `keel.json` holds all of that for one project, next to the types and tools.

The command line tool checks the file, turns it into one normal form, and generates everything from that form. The same manifest always gives the same bytes, which is why `--check` and signatures work. There is no registry: a manifest is shared by URL or path, plus its digest.

### How much to describe

| Level | Adds | Useful for |
|---|---|---|
| `core` | identity, types, tools | describing what a thing is |
| `bound` | a callable binding | generating clients, CLI, MCP tools |
| `cached` | actions with purity, inputs, outputs, toolchain | reproducible builds and cache |
| `verified` | proof action, manifest digest/signature | proof lookups instead of reruns |
| `governed` | capabilities and `requires` | safe delegation to agents and workers |

Start at `core` and add a level when you need it. `keel validate` prints the level a file reaches.

## What it does not do

- It does not run or sandbox anything. [Loom](https://github.com/Egoushka/loom) and [Weft](https://github.com/Egoushka/weft) do that.
- It is not an RPC framework, a package registry or a programming language.
- Full clients come in Python and TypeScript. Rust, C# and Go get types only.
- `cli.json` is a table of commands taken from the manifest, not a finished program. It stays empty for a manifest imported from OpenAPI.

## Where it is going

| | State | Source |
|---|---|---|
| Actions from `keel.json` run with a cache and signed proofs | Works today | [Loom](https://github.com/Egoushka/loom) |
| Weft reads a manifest itself, with no layer between | Planned | [Weft design notes](https://github.com/Egoushka/weft/blob/main/docs/design.md#manifest-relation) |
| The agent map also answers who calls what and who owns which file | Idea | [docs/ir-codegen.md](docs/ir-codegen.md#agent-map-shape) leaves room for it |
| Full clients for Rust, C# and Go | Idea | [docs/ir-codegen.md](docs/ir-codegen.md) generates their types today |

The format is a draft of v1: changes inside v1 only add, and a breaking change gets a new major version.

## Read more

- [docs/cli.md](docs/cli.md): every command
- [docs/spec.md](docs/spec.md): the `keel/v1` specification, and its [JSON Schema](schemas/keel/v1/keel.schema.json)
- [docs/ir-codegen.md](docs/ir-codegen.md): what is generated, and how an agent should use it
- [examples/minimal.keel.json](examples/minimal.keel.json), the smallest complete file, and [examples/scanner.keel.json](examples/scanner.keel.json), one that uses every level

## Help and feedback

Questions, bug reports and ideas go to [issues](https://github.com/Egoushka/keel/issues). Paste the command you ran, the manifest if it is public, and the full output; the CLI's `--json` flag gives machine-readable diagnostics. There is no separate `doctor` command; run `scripts/check.sh` from a checkout or validate a manifest with `--json` as a diagnostic.

## Licence

[MIT](LICENSE)
