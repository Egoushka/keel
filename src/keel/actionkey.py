"""Content-tree digests and action cache keys (keel/v1)."""

from __future__ import annotations

import hashlib
import stat
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes

VCS_DIRS = {".git", ".hg", ".svn"}


def _validate_pattern(pattern: str) -> None:
    if not pattern or pattern.startswith("/") or pattern.startswith("\\"):
        raise ValueError(f"input pattern must be relative: {pattern!r}")
    parts = pattern.replace("\\", "/").split("/")
    if any(part == ".." for part in parts):
        raise ValueError(f"input pattern must not contain '..': {pattern!r}")


def _check_no_symlinks(root: Path, relative: Path) -> None:
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"input tree contains symlink: {relative.as_posix()}")


def tree_entries(root: Path, patterns: list[str]) -> list[dict[str, Any]]:
    """Hash the regular files matched by `patterns` under `root`.

    VCS metadata directories are excluded, symlinks are refused, and entries
    are sorted by POSIX relative path so the result is platform-independent.
    """
    base = Path(root).resolve()
    matched: set[Path] = set()
    for pattern in patterns:
        _validate_pattern(pattern)
        for candidate in base.glob(pattern):
            relative = candidate.relative_to(base)
            if any(part in VCS_DIRS for part in relative.parts):
                continue
            if candidate.is_dir():
                continue
            if candidate.is_symlink():
                raise ValueError(f"input tree contains symlink: {relative.as_posix()}")
            _check_no_symlinks(base, relative)
            resolved = candidate.resolve()
            if not resolved.is_relative_to(base):
                raise ValueError(f"input escapes root: {relative.as_posix()}")
            if not resolved.is_file():
                raise ValueError(f"input is not a regular file: {relative.as_posix()}")
            matched.add(relative)
    entries: list[dict[str, Any]] = []
    for relative in sorted(matched, key=lambda path: path.as_posix()):
        path = base / relative
        data = path.read_bytes()
        mode = path.lstat().st_mode
        entries.append(
            {
                "executable": bool(mode & stat.S_IXUSR),
                "hash": "sha256:" + hashlib.sha256(data).hexdigest(),
                "path": relative.as_posix(),
                "size": len(data),
            }
        )
    return entries


def tree_digest(root: Path, patterns: list[str]) -> str:
    entries = tree_entries(root, patterns)
    return "sha256:" + hashlib.sha256(canonical_bytes(entries)).hexdigest()


def action_key_fields(
    manifest: dict[str, Any], action: dict[str, Any], tree: str
) -> dict[str, Any]:
    return {
        "action": action["name"],
        "command": list(action["command"]),
        "cwd": action.get("cwd", "."),
        "environment": {},  # reserved; {} in v1
        "outputs": sorted(action.get("outputs", [])),
        "purity": action["purity"],
        "repository": manifest["id"],
        "toolchain": sorted(action.get("toolchain", [])),
        "tree": tree,
    }


def action_key(manifest: dict[str, Any], action: dict[str, Any], tree: str) -> str:
    fields = action_key_fields(manifest, action, tree)
    return "sha256:" + hashlib.sha256(canonical_bytes(fields)).hexdigest()
