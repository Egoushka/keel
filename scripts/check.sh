#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m compileall -q src tests
PYTHONPATH=src python3 -m unittest discover -s tests -v
for manifest in keel.json examples/*.keel.json; do
  PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -m keel validate "$manifest" --json >/dev/null
done
for contract in examples/model-card.json examples/trace.json examples/block.json examples/part.json examples/shelf.json; do
  PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -m keel contract validate "$contract" --json >/dev/null
done
