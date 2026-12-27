"""Model-card, trace and block contracts for keel/v1 (Foundry, Reflex Farm, Library).

Contracts follow the same provenance envelope as manifests: a ``provenance``
object holds the digest of the body (canonical JSON without provenance) and
zero or more Ed25519 signatures. Signature domains are separated per contract
kind so a signature on a manifest can never be replayed as a trace.

No external dependencies: structural validation is implemented here and the
JSON Schemas under ``schemas/keel/v1`` document the same rules.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Callable

from . import ed25519
from .canonical import canonical_bytes
from .signing import b64url_decode, b64url_encode, public_from_seed

MODEL_CARD = "model-card"
TRACE = "trace"
BLOCK = "block"
PART = "part"
SHELF = "shelf"
CONTRACT_KINDS = (MODEL_CARD, TRACE, BLOCK, PART, SHELF)
CONTRACT_VERSIONS = {
    MODEL_CARD: "model-card/v1",
    TRACE: "trace/v1",
    BLOCK: "block/v1",
    PART: "part/v1",
    SHELF: "shelf/v1",
}

ROLES = {
    "conductor",
    "scout",
    "librarian",
    "critic",
    "scribe",
    "smith",
    "residual-prior",
    "teacher",
}
TRACE_ROLES = ROLES | {"human", "runtime"}
PRIVACY_LABELS = {"public", "local", "private", "confidential"}
PRIVACY_EGRESS = {"none", "host", "approved"}
MODEL_STATUSES = {"candidate", "shadow", "canary", "active", "retired", "failed"}
ARTIFACT_FORMATS = {"json", "safetensors", "gguf", "onnx", "custom"}
DECISION_SOURCES = {
    "cache",
    "retrieval",
    "compiled",
    "reflex",
    "model",
    "teacher",
    "human",
}

NAME_RE = re.compile(r"^[a-z][a-z0-9._-]*$")
VERSION_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$"
)
URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:\S+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
SIG_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")
TRACE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$"
)


def contract_kind(document: Any) -> str | None:
    """Return the contract kind declared by a document, or None."""
    if not isinstance(document, dict):
        return None
    version = document.get("keel")
    for kind, declared in CONTRACT_VERSIONS.items():
        if version == declared:
            return kind
    return None


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class _ContractValidator:
    def __init__(self, document: Any):
        self.m = document
        self.errors: list[str] = []

    def err(self, path: str, message: str) -> None:
        self.errors.append(f"{path}: {message}" if path else message)

    def check_keys(self, obj: dict[str, Any], allowed: set[str], path: str) -> None:
        for key in obj:
            if key not in allowed and not key.startswith("x-"):
                self.err(path, f"unknown field {key!r}")

    def string(
        self,
        obj: dict[str, Any],
        key: str,
        path: str,
        *,
        pattern: re.Pattern[str] | None = None,
        nonempty: bool = True,
        max_len: int | None = None,
        required: bool = True,
    ) -> str | None:
        if key not in obj:
            if required:
                self.err(f"{path}.{key}" if path else key, "missing required field")
            return None
        value = obj[key]
        if not isinstance(value, str) or (nonempty and not value):
            self.err(f"{path}.{key}" if path else key, "must be a non-empty string")
            return None
        if max_len is not None and len(value) > max_len:
            self.err(f"{path}.{key}" if path else key, f"must be at most {max_len} characters")
        if pattern is not None and not pattern.match(value):
            self.err(f"{path}.{key}" if path else key, "has an invalid format")
            return None
        return value

    def boolean(self, obj: dict[str, Any], key: str, path: str, *, required: bool = True) -> None:
        if key not in obj:
            if required:
                self.err(f"{path}.{key}" if path else key, "missing required field")
            return
        if not isinstance(obj[key], bool):
            self.err(f"{path}.{key}" if path else key, "must be a boolean")

    def integer(
        self,
        obj: dict[str, Any],
        key: str,
        path: str,
        *,
        minimum: int = 0,
        required: bool = True,
    ) -> None:
        if key not in obj:
            if required:
                self.err(f"{path}.{key}" if path else key, "missing required field")
            return
        value = obj[key]
        if isinstance(value, bool) or not isinstance(value, int):
            self.err(f"{path}.{key}" if path else key, "must be an integer")
        elif value < minimum:
            self.err(f"{path}.{key}" if path else key, f"must be at least {minimum}")

    def number(
        self,
        obj: dict[str, Any],
        key: str,
        path: str,
        *,
        minimum: float = 0.0,
        maximum: float | None = None,
        required: bool = True,
    ) -> None:
        if key not in obj:
            if required:
                self.err(f"{path}.{key}" if path else key, "missing required field")
            return
        value = obj[key]
        if not _is_number(value):
            self.err(f"{path}.{key}" if path else key, "must be a number")
            return
        if value < minimum:
            self.err(f"{path}.{key}" if path else key, f"must be >= {minimum}")
        if maximum is not None and value > maximum:
            self.err(f"{path}.{key}" if path else key, f"must be <= {maximum}")

    def enum(
        self,
        obj: dict[str, Any],
        key: str,
        allowed: set[str],
        path: str,
        *,
        required: bool = True,
    ) -> None:
        if key not in obj:
            if required:
                self.err(f"{path}.{key}" if path else key, "missing required field")
            return
        value = obj[key]
        if not isinstance(value, str) or value not in allowed:
            self.err(
                f"{path}.{key}" if path else key,
                "must be one of: " + ", ".join(sorted(allowed)),
            )

    def object(self, obj: dict[str, Any], key: str, path: str, *, required: bool = True) -> dict[str, Any] | None:
        label = f"{path}.{key}" if path else key
        if key not in obj:
            if required:
                self.err(label, "missing required field")
            return None
        value = obj[key]
        if not isinstance(value, dict):
            self.err(label, "must be an object")
            return None
        return value

    def array(self, obj: dict[str, Any], key: str, path: str, *, required: bool = True) -> list[Any] | None:
        label = f"{path}.{key}" if path else key
        if key not in obj:
            if required:
                self.err(label, "missing required field")
            return None
        value = obj[key]
        if not isinstance(value, list):
            self.err(label, "must be an array")
            return None
        return value

    def privacy(self, obj: dict[str, Any], path: str, *, required: bool = True) -> None:
        privacy = self.object(obj, "privacy", path, required=required)
        if privacy is None:
            return
        p = f"{path}.privacy" if path else "privacy"
        self.check_keys(privacy, {"label", "egress", "retainDays", "redaction"}, p)
        self.enum(privacy, "label", PRIVACY_LABELS, p)
        self.enum(privacy, "egress", PRIVACY_EGRESS, p)
        self.integer(privacy, "retainDays", p, minimum=1, required=False)
        self.string(privacy, "redaction", p, required=False)

    def provenance(self, path: str) -> None:
        if not isinstance(self.m, dict) or "provenance" not in self.m:
            return
        provenance = self.m["provenance"]
        p = f"{path}.provenance" if path else "provenance"
        if not isinstance(provenance, dict):
            self.err(p, "must be an object")
            return
        self.check_keys(provenance, {"digest", "signatures"}, p)
        digest = provenance.get("digest")
        kind = contract_kind(self.m)
        if digest is not None:
            if not isinstance(digest, str) or not SHA256_RE.match(digest):
                self.err(f"{p}.digest", "must be sha256:<64 lowercase hex>")
            elif kind is not None:
                expected = contract_digest(kind, self.m)
                if digest != expected:
                    self.err(f"{p}.digest", f"does not match contract digest {expected}")
        signatures = provenance.get("signatures", [])
        if not isinstance(signatures, list):
            self.err(f"{p}.signatures", "must be an array")
            return
        if signatures and digest is None:
            self.err(f"{p}.digest", "required when signatures are present")
        for index, sig in enumerate(signatures):
            sp = f"{p}.signatures[{index}]"
            if not isinstance(sig, dict):
                self.err(sp, "must be an object")
                continue
            self.check_keys(sig, {"alg", "key", "sig", "publisher", "signedAt"}, sp)
            if sig.get("alg") != "ed25519":
                self.err(f"{sp}.alg", "must be ed25519")
            if not isinstance(sig.get("key"), str) or not KEY_RE.match(sig["key"]):
                self.err(f"{sp}.key", "must be base64url raw 32-byte key without padding")
            if not isinstance(sig.get("sig"), str) or not SIG_RE.match(sig["sig"]):
                self.err(f"{sp}.sig", "must be base64url raw 64-byte signature without padding")
            for key in ("publisher", "signedAt"):
                if key in sig and not isinstance(sig[key], str):
                    self.err(f"{sp}.{key}", "must be a string")
            if (
                kind is not None
                and isinstance(digest, str)
                and SHA256_RE.match(digest)
                and isinstance(sig.get("key"), str)
                and isinstance(sig.get("sig"), str)
                and KEY_RE.match(sig["key"])
                and SIG_RE.match(sig["sig"])
            ):
                try:
                    public = b64url_decode(sig["key"])
                    signature = b64url_decode(sig["sig"])
                    message = _signature_message(kind, digest)
                    if not ed25519.verify(public, message, signature):
                        self.err(f"{sp}.sig", "ed25519 signature does not verify")
                except Exception:
                    self.err(f"{sp}.sig", "ed25519 signature is malformed")


def _signature_message(kind: str, digest: str) -> bytes:
    return b"keel/v1/" + kind.encode("ascii") + b"\n" + digest[7:].encode("ascii")


def _validate_model_card(document: Any) -> list[str]:
    v = _ContractValidator(document)
    if not isinstance(document, dict):
        v.err("", "model card must be a JSON object")
        return v.errors
    allowed = {
        "keel",
        "id",
        "name",
        "version",
        "summary",
        "description",
        "role",
        "status",
        "license",
        "artifact",
        "interface",
        "training",
        "evaluation",
        "privacy",
        "lineage",
        "provenance",
    }
    v.check_keys(document, allowed, "")
    for key in ("keel", "id", "name", "version", "summary", "role", "status", "license", "artifact", "interface", "evaluation", "privacy"):
        if key not in document:
            v.err("", f"missing required field {key!r}")
    if document.get("keel") != CONTRACT_VERSIONS[MODEL_CARD]:
        v.err("keel", f"must be {CONTRACT_VERSIONS[MODEL_CARD]!r}")
    v.string(document, "id", "", pattern=URI_RE)
    v.string(document, "name", "", pattern=NAME_RE)
    v.string(document, "version", "", pattern=VERSION_RE)
    v.string(document, "summary", "", max_len=240)  # derive: model-card/v1 summary cap (240 chars), aligned with Foundry CARD_SUMMARY_MAX
    v.string(document, "description", "", required=False)
    v.string(document, "license", "")
    v.enum(document, "role", ROLES, "")
    v.enum(document, "status", MODEL_STATUSES, "")

    artifact = v.object(document, "artifact", "")
    if artifact is not None:
        v.check_keys(artifact, {"format", "digest", "bytes", "uri", "quantization", "runtime", "entrypoint"}, "artifact")
        v.enum(artifact, "format", ARTIFACT_FORMATS, "artifact")
        v.string(artifact, "digest", "artifact", pattern=SHA256_RE)
        v.integer(artifact, "bytes", "artifact", minimum=1)
        v.string(artifact, "uri", "artifact", required=False)
        v.string(artifact, "quantization", "artifact", required=False)
        v.string(artifact, "runtime", "artifact", required=False)
        v.string(artifact, "entrypoint", "artifact", required=False)

    interface = v.object(document, "interface", "")
    if interface is not None:
        v.check_keys(interface, {"task", "input", "output", "labels", "features"}, "interface")
        v.string(interface, "task", "interface")
        v.string(interface, "input", "interface")
        v.string(interface, "output", "interface")
        labels = v.array(interface, "labels", "interface")
        if labels is not None:
            if not labels:
                v.err("interface.labels", "must not be empty")
            seen: set[str] = set()
            for index, label in enumerate(labels):
                if not isinstance(label, str) or not label:
                    v.err(f"interface.labels[{index}]", "must be a non-empty string")
                elif label in seen:
                    v.err(f"interface.labels[{index}]", "duplicate label")
                else:
                    seen.add(label)
        features = v.object(interface, "features", "interface")
        if features is not None:
            v.check_keys(features, {"kind", "dimension", "version"}, "interface.features")
            v.string(features, "kind", "interface.features")
            v.integer(features, "dimension", "interface.features", minimum=1)
            v.string(features, "version", "interface.features")

    training = v.object(document, "training", "", required=False)
    if training is not None:
        v.check_keys(training, {"recipe", "traces", "datasetDigest", "splits", "baseline", "notes"}, "training")
        v.string(training, "recipe", "training")
        v.integer(training, "traces", "training", minimum=0)
        v.string(training, "datasetDigest", "training", pattern=SHA256_RE, required=False)
        v.string(training, "baseline", "training", required=False)
        v.string(training, "notes", "training", required=False)
        splits = v.object(training, "splits", "training", required=False)
        if splits is not None:
            v.check_keys(splits, {"train", "val", "test"}, "training.splits")
            for key in ("train", "val", "test"):
                v.integer(splits, key, "training.splits", minimum=0, required=False)

    evaluation = v.object(document, "evaluation", "")
    if evaluation is not None:
        v.check_keys(evaluation, {"suite", "golden", "ood", "baseline", "thresholds", "passed"}, "evaluation")
        v.string(evaluation, "suite", "evaluation")
        v.boolean(evaluation, "passed", "evaluation")
        for split in ("golden", "ood"):
            result = v.object(evaluation, split, "evaluation")
            if result is None:
                continue
            rp = f"evaluation.{split}"
            v.check_keys(result, {"items", "metric", "value"}, rp)
            v.integer(result, "items", rp, minimum=1)
            v.string(result, "metric", rp)
            v.number(result, "value", rp, minimum=0.0, maximum=1.0)
        baseline = v.object(evaluation, "baseline", "evaluation", required=False)
        if baseline is not None:
            v.check_keys(baseline, {"metric", "value"}, "evaluation.baseline")
            v.string(baseline, "metric", "evaluation.baseline")
            v.number(baseline, "value", "evaluation.baseline", minimum=0.0, maximum=1.0)
        thresholds = v.object(evaluation, "thresholds", "evaluation", required=False)
        if thresholds is not None:
            for metric, value in thresholds.items():
                if not isinstance(metric, str) or not metric:
                    v.err("evaluation.thresholds", "metric names must be non-empty strings")
                if not _is_number(value):
                    v.err(f"evaluation.thresholds.{metric}", "must be a number")

    v.privacy(document, "")
    lineage = v.object(document, "lineage", "", required=False)
    if lineage is not None:
        v.check_keys(lineage, {"base", "parents", "recipeDigest", "datasetDigest"}, "lineage")
        if "base" in lineage and lineage["base"] is not None and not isinstance(lineage["base"], str):
            v.err("lineage.base", "must be a string or null")
        parents = v.array(lineage, "parents", "lineage", required=False)
        if parents is not None:
            for index, parent in enumerate(parents):
                if not isinstance(parent, str) or not parent:
                    v.err(f"lineage.parents[{index}]", "must be a non-empty string")
        v.string(lineage, "recipeDigest", "lineage", pattern=SHA256_RE, required=False)
        v.string(lineage, "datasetDigest", "lineage", pattern=SHA256_RE, required=False)

    v.provenance("")
    return v.errors


def _validate_trace(document: Any) -> list[str]:
    v = _ContractValidator(document)
    if not isinstance(document, dict):
        v.err("", "trace must be a JSON object")
        return v.errors
    allowed = {
        "keel",
        "id",
        "at",
        "actor",
        "task",
        "decision",
        "outcome",
        "feedback",
        "privacy",
        "provenance",
    }
    v.check_keys(document, allowed, "")
    for key in ("keel", "id", "at", "actor", "task", "decision", "outcome", "privacy"):
        if key not in document:
            v.err("", f"missing required field {key!r}")
    if document.get("keel") != CONTRACT_VERSIONS[TRACE]:
        v.err("keel", f"must be {CONTRACT_VERSIONS[TRACE]!r}")
    v.string(document, "id", "", pattern=TRACE_ID_RE)
    v.string(document, "at", "", pattern=DATETIME_RE)

    actor = v.object(document, "actor", "")
    if actor is not None:
        v.check_keys(actor, {"role", "model", "runtime", "version"}, "actor")
        v.enum(actor, "role", TRACE_ROLES, "actor")
        v.string(actor, "model", "actor")
        v.string(actor, "runtime", "actor")
        v.string(actor, "version", "actor", required=False)

    task = v.object(document, "task", "")
    if task is not None:
        v.check_keys(task, {"id", "promptDigest", "featuresDigest", "tokenCount", "session", "kind"}, "task")
        v.string(task, "id", "task")
        v.string(task, "promptDigest", "task", pattern=SHA256_RE)
        v.string(task, "featuresDigest", "task", pattern=SHA256_RE, required=False)
        v.integer(task, "tokenCount", "task", minimum=0)
        v.string(task, "session", "task", required=False)
        v.string(task, "kind", "task", required=False)

    decision = v.object(document, "decision", "")
    if decision is not None:
        v.check_keys(decision, {"action", "label", "score", "abstained", "source", "latencyMs", "reason", "model"}, "decision")
        v.string(decision, "action", "decision")
        v.string(decision, "label", "decision")
        v.number(decision, "score", "decision", minimum=0.0, maximum=1.0)
        v.boolean(decision, "abstained", "decision")
        v.enum(decision, "source", DECISION_SOURCES, "decision")
        v.number(decision, "latencyMs", "decision", minimum=0.0)
        v.string(decision, "reason", "decision", required=False)
        v.string(decision, "model", "decision", required=False)

    outcome = v.object(document, "outcome", "")
    if outcome is not None:
        v.check_keys(outcome, {"verified", "verifier", "proofDigest", "accepted", "costUsd", "latencyMs", "error"}, "outcome")
        v.boolean(outcome, "verified", "outcome")
        v.string(outcome, "verifier", "outcome")
        v.string(outcome, "proofDigest", "outcome", pattern=SHA256_RE, required=False)
        v.boolean(outcome, "accepted", "outcome", required=False)
        v.number(outcome, "costUsd", "outcome", minimum=0.0)
        v.number(outcome, "latencyMs", "outcome", minimum=0.0, required=False)
        v.string(outcome, "error", "outcome", required=False)

    feedback = v.object(document, "feedback", "", required=False)
    if feedback is not None:
        v.check_keys(feedback, {"accepted", "quality", "labels"}, "feedback")
        v.boolean(feedback, "accepted", "feedback", required=False)
        v.number(feedback, "quality", "feedback", minimum=0.0, maximum=1.0, required=False)
        labels = v.array(feedback, "labels", "feedback", required=False)
        if labels is not None:
            for index, label in enumerate(labels):
                if not isinstance(label, str) or not label:
                    v.err(f"feedback.labels[{index}]", "must be a non-empty string")

    v.privacy(document, "")
    v.provenance("")
    return v.errors


def _validate_block(document: Any) -> list[str]:
    from .validate import CORE_EFFECTS, PRIMITIVES, READ_EFFECTS, TYPE_NAME_RE

    v = _ContractValidator(document)
    if not isinstance(document, dict):
        v.err("", "block must be a JSON object")
        return v.errors
    allowed = {
        "keel",
        "id",
        "name",
        "version",
        "summary",
        "intent",
        "types",
        "interface",
        "purity",
        "effects",
        "examples",
        "properties",
        "consumers",
        "implementations",
        "privacy",
        "provenance",
    }
    v.check_keys(document, allowed, "")
    for key in (
        "keel",
        "id",
        "name",
        "version",
        "summary",
        "intent",
        "interface",
        "purity",
        "effects",
        "examples",
    ):
        if key not in document:
            v.err("", f"missing required field {key!r}")
    if document.get("keel") != CONTRACT_VERSIONS[BLOCK]:
        v.err("keel", f"must be {CONTRACT_VERSIONS[BLOCK]!r}")
    v.string(document, "id", "", pattern=URI_RE)
    v.string(document, "name", "", pattern=NAME_RE)
    v.string(document, "version", "", pattern=VERSION_RE)
    v.string(document, "summary", "", max_len=240)  # derive: model-card/v1 summary cap (240 chars), aligned with Foundry CARD_SUMMARY_MAX
    v.string(document, "intent", "")

    declared_types: set[str] = set()
    types = v.object(document, "types", "", required=False)
    if types is not None:
        for type_name, definition in types.items():
            tp = f"types.{type_name}"
            if not TYPE_NAME_RE.match(type_name) or type_name in PRIMITIVES:
                v.err(tp, "type names must start with an uppercase letter and not be a primitive")
                continue
            declared_types.add(type_name)
            if not isinstance(definition, dict):
                v.err(tp, "must be an object")
                continue
            v.check_keys(definition, {"schema", "description", "examples"}, tp)
            schema = definition.get("schema")
            if not isinstance(schema, dict) or not schema:
                v.err(f"{tp}.schema", "must be a non-empty JSON Schema object")
            if "description" in definition and not isinstance(definition["description"], str):
                v.err(f"{tp}.description", "must be a string")
            if "examples" in definition and not isinstance(definition["examples"], list):
                v.err(f"{tp}.examples", "must be an array")

    def check_type_ref(ref: Any, path: str) -> None:
        if isinstance(ref, str):
            if ref not in PRIMITIVES and ref not in declared_types:
                v.err(path, f"unknown type {ref!r}")
        elif isinstance(ref, dict):
            if not ref:
                v.err(path, "inline schema must be a non-empty object")
        else:
            v.err(path, "must be a type name, primitive, or inline schema object")

    interface = v.object(document, "interface", "")
    if interface is not None:
        v.check_keys(interface, {"input", "output"}, "interface")
        for key in ("input", "output"):
            if key not in interface:
                v.err(f"interface.{key}", "missing required field")
            else:
                check_type_ref(interface[key], f"interface.{key}")

    purity = document.get("purity")
    if "purity" in document and purity not in {"pure", "read", "effectful"}:
        v.err("purity", "must be pure, read, or effectful")

    effects = document.get("effects")
    valid_effects: list[str] = []
    if "effects" in document:
        if not isinstance(effects, list):
            v.err("effects", "must be an array of known effects or x- extensions")
        else:
            for index, effect in enumerate(effects):
                if isinstance(effect, str) and (
                    effect in CORE_EFFECTS or (effect.startswith("x-") and len(effect) > 2)
                ):
                    valid_effects.append(effect)
                else:
                    v.err(
                        f"effects[{index}]",
                        "must be a known effect or x- extension",
                    )
            strings = [effect for effect in effects if isinstance(effect, str)]
            if len(set(strings)) != len(strings):
                v.err("effects", "must not contain duplicates")
            if purity == "pure" and effects:
                v.err("effects", "pure blocks must declare no effects")
            if purity == "read" and any(effect not in READ_EFFECTS for effect in valid_effects):
                v.err("effects", "read blocks may only declare read effects")

    examples = v.array(document, "examples", "")
    if examples is not None:
        if not examples:
            v.err("examples", "must not be empty")
        names: set[str] = set()
        for index, example in enumerate(examples):
            ep = f"examples[{index}]"
            if not isinstance(example, dict):
                v.err(ep, "must be an object")
                continue
            v.check_keys(example, {"name", "input", "output"}, ep)
            for key in ("input", "output"):
                if key not in example:
                    v.err(f"{ep}.{key}", "missing required field")
            if "name" in example:
                name = example["name"]
                if not isinstance(name, str) or not name:
                    v.err(f"{ep}.name", "must be a non-empty string")
                elif name in names:
                    v.err(f"{ep}.name", "duplicate example name")
                else:
                    names.add(name)

    properties = v.array(document, "properties", "", required=False)
    if properties is not None:
        property_ids: set[str] = set()
        for index, prop in enumerate(properties):
            pp = f"properties[{index}]"
            if not isinstance(prop, dict):
                v.err(pp, "must be an object")
                continue
            v.check_keys(prop, {"id", "statement", "check"}, pp)
            v.string(prop, "id", pp, pattern=NAME_RE)
            prop_id = prop.get("id")
            if isinstance(prop_id, str):
                if prop_id in property_ids:
                    v.err(f"{pp}.id", "duplicate property id")
                property_ids.add(prop_id)
            v.string(prop, "statement", pp)
            v.string(prop, "check", pp, required=False)

    consumers = v.array(document, "consumers", "", required=False)
    if consumers is not None:
        seen_consumers: set[str] = set()
        for index, consumer in enumerate(consumers):
            cp = f"consumers[{index}]"
            if not isinstance(consumer, str) or not consumer:
                v.err(cp, "must be a non-empty string")
            elif consumer in seen_consumers:
                v.err(cp, "duplicate consumer")
            else:
                seen_consumers.add(consumer)

    implementations = v.array(document, "implementations", "", required=False)
    if implementations is not None:
        seen_impls: set[tuple[str, str]] = set()
        for index, impl in enumerate(implementations):
            ip = f"implementations[{index}]"
            if not isinstance(impl, dict):
                v.err(ip, "must be an object")
                continue
            v.check_keys(impl, {"language", "entrypoint", "digest", "uri"}, ip)
            v.string(impl, "language", ip)
            v.string(impl, "entrypoint", ip)
            v.string(impl, "digest", ip, pattern=SHA256_RE, required=False)
            v.string(impl, "uri", ip, required=False)
            language = impl.get("language")
            entrypoint = impl.get("entrypoint")
            if isinstance(language, str) and language and isinstance(entrypoint, str) and entrypoint:
                key = (language, entrypoint)
                if key in seen_impls:
                    v.err(ip, "duplicate language and entrypoint")
                seen_impls.add(key)

    v.privacy(document, "", required=False)
    v.provenance("")
    return v.errors


REF_RE = re.compile(r"^\$(?:input|[a-z][a-z0-9_-]*)$")
STEP_ID_RE = re.compile(r"^[a-z][a-z0-9_-]*$")


def _validate_part(document: Any) -> list[str]:
    from .validate import CORE_EFFECTS, PRIMITIVES, READ_EFFECTS, TYPE_NAME_RE

    v = _ContractValidator(document)
    if not isinstance(document, dict):
        v.err("", "part must be a JSON object")
        return v.errors
    allowed = {
        "keel",
        "id",
        "name",
        "version",
        "summary",
        "description",
        "contract",
        "implementation",
        "admission",
        "links",
        "privacy",
        "provenance",
    }
    v.check_keys(document, allowed, "")
    for key in (
        "keel",
        "id",
        "name",
        "version",
        "summary",
        "contract",
        "implementation",
        "admission",
    ):
        if key not in document:
            v.err("", f"missing required field {key!r}")
    if document.get("keel") != CONTRACT_VERSIONS[PART]:
        v.err("keel", f"must be {CONTRACT_VERSIONS[PART]!r}")
    v.string(document, "id", "", pattern=URI_RE)
    v.string(document, "name", "", pattern=NAME_RE)
    v.string(document, "version", "", pattern=VERSION_RE)
    v.string(document, "summary", "", max_len=240)  # derive: part/v1 summary cap (240 chars), aligned with schemas/keel/v1/part.schema.json
    v.string(document, "description", "", required=False)

    contract = v.object(document, "contract", "")
    if contract is not None:
        v.check_keys(contract, {"id", "digest", "interface", "types", "purity", "effects"}, "contract")
        for key in ("id", "digest", "interface", "purity", "effects"):
            if key not in contract:
                v.err("contract", f"missing required field {key!r}")
        v.string(contract, "id", "contract", pattern=URI_RE)
        v.string(contract, "digest", "contract", pattern=SHA256_RE)
        declared_types: set[str] = set()
        types = v.object(contract, "types", "contract", required=False)
        if types is not None:
            for type_name, definition in types.items():
                tp = f"contract.types.{type_name}"
                if not TYPE_NAME_RE.match(type_name) or type_name in PRIMITIVES:
                    v.err(tp, "type names must start with an uppercase letter and not be a primitive")
                    continue
                declared_types.add(type_name)
                if not isinstance(definition, dict):
                    v.err(tp, "must be an object")
                    continue
                v.check_keys(definition, {"schema", "description", "examples"}, tp)
                schema = definition.get("schema")
                if not isinstance(schema, dict) or not schema:
                    v.err(f"{tp}.schema", "must be a non-empty JSON Schema object")
                if "description" in definition and not isinstance(definition["description"], str):
                    v.err(f"{tp}.description", "must be a string")
                if "examples" in definition and not isinstance(definition["examples"], list):
                    v.err(f"{tp}.examples", "must be an array")

        def check_type_ref(ref: Any, path: str) -> None:
            if isinstance(ref, str):
                if ref not in PRIMITIVES and ref not in declared_types:
                    v.err(path, f"unknown type {ref!r}")
            elif isinstance(ref, dict):
                if not ref:
                    v.err(path, "inline schema must be a non-empty object")
            else:
                v.err(path, "must be a type name, primitive, or inline schema object")

        interface = v.object(contract, "interface", "contract")
        if interface is not None:
            v.check_keys(interface, {"input", "output"}, "contract.interface")
            for key in ("input", "output"):
                if key not in interface:
                    v.err(f"contract.interface.{key}", "missing required field")
                else:
                    check_type_ref(interface[key], f"contract.interface.{key}")

        purity = contract.get("purity")
        if "purity" in contract and purity not in {"pure", "read", "effectful"}:
            v.err("contract.purity", "must be pure, read, or effectful")
        effects = contract.get("effects")
        valid_effects: list[str] = []
        if "effects" in contract:
            if not isinstance(effects, list):
                v.err("contract.effects", "must be an array of known effects or x- extensions")
            else:
                for index, effect in enumerate(effects):
                    if isinstance(effect, str) and (
                        effect in CORE_EFFECTS or (effect.startswith("x-") and len(effect) > 2)
                    ):
                        valid_effects.append(effect)
                    else:
                        v.err(f"contract.effects[{index}]", "must be a known effect or x- extension")
                strings = [effect for effect in effects if isinstance(effect, str)]
                if len(set(strings)) != len(strings):
                    v.err("contract.effects", "must not contain duplicates")
                if purity == "pure" and effects:
                    v.err("contract.effects", "pure parts must declare no effects")
                if purity == "read" and any(effect not in READ_EFFECTS for effect in valid_effects):
                    v.err("contract.effects", "read parts may only declare read effects")

    implementation = v.object(document, "implementation", "")
    if implementation is not None:
        v.check_keys(implementation, {"language", "entrypoint", "digest", "source", "files", "uri"}, "implementation")
        for key in ("language", "entrypoint", "digest"):
            if key not in implementation:
                v.err("implementation", f"missing required field {key!r}")
        v.string(implementation, "language", "implementation")
        v.string(implementation, "entrypoint", "implementation")
        v.string(implementation, "digest", "implementation", pattern=SHA256_RE)
        v.string(implementation, "source", "implementation", required=False)
        v.string(implementation, "uri", "implementation", required=False)
        files = v.array(implementation, "files", "implementation", required=False)
        if files is not None:
            for index, item in enumerate(files):
                if not isinstance(item, str) or not item:
                    v.err(f"implementation.files[{index}]", "must be a non-empty string")

    admission = v.object(document, "admission", "")
    if admission is not None:
        v.check_keys(
            admission,
            {"record", "admitted", "behaviour_fingerprint", "record_digest", "sandbox", "probes"},
            "admission",
        )
        for key in ("record", "admitted", "behaviour_fingerprint", "record_digest"):
            if key not in admission:
                v.err("admission", f"missing required field {key!r}")
        v.string(admission, "record", "admission")
        if "admitted" in admission and admission.get("admitted") is not True:
            v.err("admission.admitted", "must be true for an admitted part")
        v.string(admission, "behaviour_fingerprint", "admission", pattern=SHA256_RE)
        v.string(admission, "record_digest", "admission", pattern=SHA256_RE)
        sandbox = v.object(admission, "sandbox", "admission", required=False)
        if sandbox is not None:
            v.check_keys(sandbox, {"requested", "backend", "enforced", "abi", "canaries"}, "admission.sandbox")
            v.string(sandbox, "requested", "admission.sandbox", required=False)
            v.string(sandbox, "backend", "admission.sandbox", required=False)
            v.boolean(sandbox, "enforced", "admission.sandbox", required=False)
            v.integer(sandbox, "abi", "admission.sandbox", minimum=0, required=False)
            if "canaries" in sandbox and not isinstance(sandbox["canaries"], dict):
                v.err("admission.sandbox.canaries", "must be an object")
        probes = v.object(admission, "probes", "admission", required=False)
        if probes is not None:
            v.check_keys(probes, {"set", "digest", "count"}, "admission.probes")
            v.string(probes, "set", "admission.probes", required=False)
            v.string(probes, "digest", "admission.probes", pattern=SHA256_RE, required=False)
            v.integer(probes, "count", "admission.probes", minimum=0, required=False)

    links = v.array(document, "links", "", required=False)
    if links is not None:
        for index, link in enumerate(links):
            lp = f"links[{index}]"
            if not isinstance(link, dict):
                v.err(lp, "must be an object")
                continue
            v.check_keys(link, {"kind", "ref", "repo", "file", "qname", "url", "line", "endLine"}, lp)
            v.string(link, "kind", lp)
            for key in ("ref", "repo", "file", "qname", "url"):
                v.string(link, key, lp, required=False)
            v.integer(link, "line", lp, minimum=1, required=False)
            v.integer(link, "endLine", lp, minimum=1, required=False)

    v.privacy(document, "", required=False)
    v.provenance("")
    return v.errors


def _validate_shelf(document: Any) -> list[str]:
    from .validate import CORE_EFFECTS, PRIMITIVES, READ_EFFECTS, TYPE_NAME_RE

    v = _ContractValidator(document)
    if not isinstance(document, dict):
        v.err("", "shelf must be a JSON object")
        return v.errors
    allowed = {
        "keel",
        "id",
        "name",
        "version",
        "summary",
        "intent",
        "types",
        "ports",
        "steps",
        "output",
        "purity",
        "effects",
        "examples",
        "properties",
        "consumers",
        "privacy",
        "provenance",
    }
    v.check_keys(document, allowed, "")
    for key in (
        "keel",
        "id",
        "name",
        "version",
        "summary",
        "intent",
        "ports",
        "steps",
        "output",
        "purity",
        "effects",
        "examples",
    ):
        if key not in document:
            v.err("", f"missing required field {key!r}")
    if document.get("keel") != CONTRACT_VERSIONS[SHELF]:
        v.err("keel", f"must be {CONTRACT_VERSIONS[SHELF]!r}")
    v.string(document, "id", "", pattern=URI_RE)
    v.string(document, "name", "", pattern=NAME_RE)
    v.string(document, "version", "", pattern=VERSION_RE)
    v.string(document, "summary", "", max_len=240)  # derive: shelf/v1 summary cap (240 chars), aligned with schemas/keel/v1/shelf.schema.json
    v.string(document, "intent", "")

    declared_types: set[str] = set()
    types = v.object(document, "types", "", required=False)
    if types is not None:
        for type_name, definition in types.items():
            tp = f"types.{type_name}"
            if not TYPE_NAME_RE.match(type_name) or type_name in PRIMITIVES:
                v.err(tp, "type names must start with an uppercase letter and not be a primitive")
                continue
            declared_types.add(type_name)
            if not isinstance(definition, dict):
                v.err(tp, "must be an object")
                continue
            v.check_keys(definition, {"schema", "description", "examples"}, tp)
            schema = definition.get("schema")
            if not isinstance(schema, dict) or not schema:
                v.err(f"{tp}.schema", "must be a non-empty JSON Schema object")
            if "description" in definition and not isinstance(definition["description"], str):
                v.err(f"{tp}.description", "must be a string")
            if "examples" in definition and not isinstance(definition["examples"], list):
                v.err(f"{tp}.examples", "must be an array")

    def check_type_ref(ref: Any, path: str) -> None:
        if isinstance(ref, str):
            if ref not in PRIMITIVES and ref not in declared_types:
                v.err(path, f"unknown type {ref!r}")
        elif isinstance(ref, dict):
            if not ref:
                v.err(path, "inline schema must be a non-empty object")
        else:
            v.err(path, "must be a type name, primitive, or inline schema object")

    ports = v.object(document, "ports", "")
    if ports is not None:
        v.check_keys(ports, {"input", "output"}, "ports")
        for key in ("input", "output"):
            if key not in ports:
                v.err(f"ports.{key}", "missing required field")
            else:
                check_type_ref(ports[key], f"ports.{key}")

    steps = v.array(document, "steps", "")
    if steps is not None:
        if not steps:
            v.err("steps", "must not be empty")
        seen_steps: set[str] = set()
        for index, step in enumerate(steps):
            sp = f"steps[{index}]"
            if not isinstance(step, dict):
                v.err(sp, "must be an object")
                continue
            v.check_keys(step, {"id", "part", "digest", "input"}, sp)
            for key in ("id", "part", "digest", "input"):
                if key not in step:
                    v.err(sp, f"missing required field {key!r}")
            step_id = v.string(step, "id", sp, pattern=STEP_ID_RE)
            v.string(step, "part", sp)
            v.string(step, "digest", sp, pattern=SHA256_RE)
            ref = v.string(step, "input", sp, pattern=REF_RE)
            if step_id is not None:
                if step_id in seen_steps:
                    v.err(f"{sp}.id", "duplicate step id")
                seen_steps.add(step_id)
            if ref is not None and ref != "$input":
                target = ref[1:]
                if target not in seen_steps:
                    v.err(f"{sp}.input", f"must reference an earlier step or $input, got {ref!r}")

    out_ref = v.string(document, "output", "", pattern=REF_RE) if "output" in document else None
    if isinstance(document.get("output"), str) and document.get("output") not in ("$input",):
        target = document["output"][1:] if document["output"].startswith("$") else None
        if target is not None and steps is not None:
            ids = {
                step.get("id")
                for step in steps
                if isinstance(step, dict) and isinstance(step.get("id"), str)
            }
            if target not in ids:
                v.err("output", f"must reference a step or $input, got {document['output']!r}")

    purity = document.get("purity")
    if "purity" in document and purity not in {"pure", "read", "effectful"}:
        v.err("purity", "must be pure, read, or effectful")
    effects = document.get("effects")
    valid_effects: list[str] = []
    if "effects" in document:
        if not isinstance(effects, list):
            v.err("effects", "must be an array of known effects or x- extensions")
        else:
            for index, effect in enumerate(effects):
                if isinstance(effect, str) and (
                    effect in CORE_EFFECTS or (effect.startswith("x-") and len(effect) > 2)
                ):
                    valid_effects.append(effect)
                else:
                    v.err(f"effects[{index}]", "must be a known effect or x- extension")
            strings = [effect for effect in effects if isinstance(effect, str)]
            if len(set(strings)) != len(strings):
                v.err("effects", "must not contain duplicates")
            if purity == "pure" and effects:
                v.err("effects", "pure shelves must declare no effects")
            if purity == "read" and any(effect not in READ_EFFECTS for effect in valid_effects):
                v.err("effects", "read shelves may only declare read effects")

    examples = v.array(document, "examples", "")
    if examples is not None:
        if not examples:
            v.err("examples", "must not be empty")
        names: set[str] = set()
        for index, example in enumerate(examples):
            ep = f"examples[{index}]"
            if not isinstance(example, dict):
                v.err(ep, "must be an object")
                continue
            v.check_keys(example, {"name", "input", "output"}, ep)
            for key in ("input", "output"):
                if key not in example:
                    v.err(f"{ep}.{key}", "missing required field")
            if "name" in example:
                name = example["name"]
                if not isinstance(name, str) or not name:
                    v.err(f"{ep}.name", "must be a non-empty string")
                elif name in names:
                    v.err(f"{ep}.name", "duplicate example name")
                else:
                    names.add(name)

    properties = v.array(document, "properties", "", required=False)
    if properties is not None:
        property_ids: set[str] = set()
        for index, prop in enumerate(properties):
            pp = f"properties[{index}]"
            if not isinstance(prop, dict):
                v.err(pp, "must be an object")
                continue
            v.check_keys(prop, {"id", "statement", "check"}, pp)
            v.string(prop, "id", pp, pattern=NAME_RE)
            prop_id = prop.get("id")
            if isinstance(prop_id, str):
                if prop_id in property_ids:
                    v.err(f"{pp}.id", "duplicate property id")
                property_ids.add(prop_id)
            v.string(prop, "statement", pp)
            v.string(prop, "check", pp, required=False)

    consumers = v.array(document, "consumers", "", required=False)
    if consumers is not None:
        seen_consumers: set[str] = set()
        for index, consumer in enumerate(consumers):
            cp = f"consumers[{index}]"
            if not isinstance(consumer, str) or not consumer:
                v.err(cp, "must be a non-empty string")
            elif consumer in seen_consumers:
                v.err(cp, "duplicate consumer")
            else:
                seen_consumers.add(consumer)

    v.privacy(document, "", required=False)
    v.provenance("")
    return v.errors


def validate_model_card(document: Any) -> list[str]:
    return _validate_model_card(document)


def validate_trace(document: Any) -> list[str]:
    return _validate_trace(document)


def validate_block(document: Any) -> list[str]:
    return _validate_block(document)


def validate_part(document: Any) -> list[str]:
    return _validate_part(document)


def validate_shelf(document: Any) -> list[str]:
    return _validate_shelf(document)


def validate_contract(document: Any, kind: str | None = None) -> list[str]:
    """Validate a contract document. Raises ValueError for an unknown kind."""
    if kind is None:
        kind = contract_kind(document)
    if kind == MODEL_CARD:
        errors = _validate_model_card(document)
    elif kind == TRACE:
        errors = _validate_trace(document)
    elif kind == BLOCK:
        errors = _validate_block(document)
    elif kind == PART:
        errors = _validate_part(document)
    elif kind == SHELF:
        errors = _validate_shelf(document)
    else:
        return [
            "keel: must be "
            + ", ".join(repr(CONTRACT_VERSIONS[kind]) for kind in CONTRACT_KINDS)
        ]
    if isinstance(document, dict) and kind is not None:
        declared = contract_kind(document)
        if declared is not None and declared != kind:
            errors.insert(0, f"keel: document is a {declared} contract, not {kind}")
    return errors


def contract_body(document: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in document.items() if key != "provenance"}


def contract_digest(kind: str, document: dict[str, Any]) -> str:
    """Return sha256:<hex> of the canonical body without provenance."""
    import hashlib

    if kind not in CONTRACT_KINDS:
        raise ValueError(f"unknown contract kind {kind!r}")
    raw = canonical_bytes(contract_body(document))
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def sign_contract(
    kind: str,
    document: dict[str, Any],
    seed: bytes,
    *,
    publisher: str | None = None,
    signed_at: str | None = None,
) -> dict[str, Any]:
    """Return a copy of ``document`` with a fresh provenance envelope."""
    if kind not in CONTRACT_KINDS:
        raise ValueError(f"unknown contract kind {kind!r}")
    body = contract_body(document)
    errors = validate_contract(body, kind)
    if errors:
        raise ValueError("; ".join(errors))
    digest = contract_digest(kind, body)
    signature = ed25519.sign(seed, _signature_message(kind, digest))
    record: dict[str, Any] = {
        "alg": "ed25519",
        "key": public_from_seed(seed),
        "sig": b64url_encode(signature),
    }
    if publisher:
        record["publisher"] = publisher
    if signed_at:
        record["signedAt"] = signed_at
    signed = copy.deepcopy(body)
    signed["provenance"] = {"digest": digest, "signatures": [record]}
    return signed


def verify_contract(document: Any, kind: str | None = None) -> dict[str, Any]:
    """Validate a contract and summarize its provenance for CLI output."""
    resolved = kind or contract_kind(document)
    errors = validate_contract(document, resolved)
    digest = None
    signatures = 0
    if isinstance(document, dict):
        provenance = document.get("provenance")
        if isinstance(provenance, dict):
            if isinstance(provenance.get("digest"), str):
                digest = provenance["digest"]
            if isinstance(provenance.get("signatures"), list):
                signatures = len(provenance["signatures"])
    return {
        "ok": not errors,
        "kind": resolved,
        "digest": digest,
        "signatures": signatures,
        "validSignatures": 0 if errors else signatures,
        "errors": errors,
    }
