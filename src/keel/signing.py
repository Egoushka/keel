"""Manifest signing helpers for keel/v1 (Ed25519, base64url raw keys)."""

from __future__ import annotations

import base64
import copy
from typing import Any

from . import ed25519
from .canonical import digest_manifest


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def keygen() -> dict[str, str]:
    seed = ed25519.generate_seed()
    return {
        "publicKey": b64url_encode(ed25519.public_key(seed)),
        "seedHex": seed.hex(),
    }


def seed_from_text(text: str) -> bytes:
    import json

    value = text.strip()
    if value.startswith("{"):
        parsed = json.loads(value)
        if isinstance(parsed, dict):
            if isinstance(parsed.get("seedHex"), str):
                value = parsed["seedHex"]
            elif isinstance(parsed.get("seed_hex"), str):
                value = parsed["seed_hex"]
    seed = bytes.fromhex(value)
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes (64 hex characters)")
    return seed


def public_from_seed(seed: bytes) -> str:
    return b64url_encode(ed25519.public_key(seed))


def sign_manifest(
    manifest: dict[str, Any],
    seed: bytes,
    *,
    publisher: str | None = None,
    signed_at: str | None = None,
) -> dict[str, Any]:
    digest = digest_manifest(manifest)
    message = b"keel/v1/manifest\n" + digest[7:].encode("ascii")
    signature = ed25519.sign(seed, message)
    record: dict[str, Any] = {
        "alg": "ed25519",
        "key": public_from_seed(seed),
        "sig": b64url_encode(signature),
    }
    if publisher:
        record["publisher"] = publisher
    if signed_at:
        record["signedAt"] = signed_at
    signed = copy.deepcopy(manifest)
    signed["provenance"] = {"digest": digest, "signatures": [record]}
    return signed
