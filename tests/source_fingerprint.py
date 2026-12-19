"""Fingerprint the regular files in a Git worktree, including non-ignored local additions."""

from __future__ import annotations

import os
import stat
import subprocess
from hashlib import file_digest, sha256
from pathlib import Path


def source_fingerprint(root: Path, *pathspecs: str) -> str:
    root = root.resolve()
    listing = subprocess.check_output(
        ["git", "ls-files", "-v", "-z", "--cached", "--others", "--exclude-standard", "--", *pathspecs],
        cwd=root,
        timeout=60,
    )
    names: set[bytes] = set()
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        tag, _, name = entry.partition(b" ")
        if tag not in (b"H", b"?") or not name:
            raise ValueError(f"Git cannot verify the index entry for {os.fsdecode(name)!r}")
        names.add(name)

    digest = sha256()
    for name in sorted(names):
        source = root / os.fsdecode(name)
        try:
            mode = source.lstat().st_mode
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(mode) or not source.resolve().is_relative_to(root):
            raise ValueError(f"Source is not a regular file inside the worktree: {os.fsdecode(name)!r}")
        with source.open("rb") as handle:
            digest.update(name + b"\0" + (b"x" if mode & stat.S_IXUSR else b"-") + file_digest(handle, "sha256").digest())
    return digest.hexdigest()
