"""Shared 0600 loot-file writer for SAPMAP.

Every SAPMAP module that drops decrypted secrets / tokens / keys /
hashes to disk must route through this helper so loot files are mode
0600 by construction instead of 0644 (per operator's umask).

Historical reason: the project-wide loot-0600 standard is enforced
piecemeal across the codebase today — ``sap_dbcon_probe.py``,
``sap_scc_harvest.py`` and the CUA-hash harvester all 0600 their
output, while ``sapmap_secstore.py`` and a handful of older writers
did not.  Fixing per-site is error-prone (new category rules in
issue #21 keep adding new loot writers), so this single helper
replaces every ``open(path, 'w') + json.dump`` pattern.

Why ``os.open(..., 0o600) + os.fchmod`` instead of ``open() + chmod``:
``open()``-then-``chmod()`` leaves a race window where the file is
world-readable between the two syscalls — a sibling process scanning
``loot/`` can read the plaintext before chmod fires.  ``os.open`` with
an explicit mode creates the file with the right permissions in a
single syscall; the follow-up ``fchmod`` is belt-and-braces for the
case where the file pre-existed (``O_TRUNC`` truncates content but
does NOT reset the mode of an existing file).
"""
from __future__ import annotations

import json
import os
from typing import Any


def write_loot_json(path: str, data: Any, *, indent: int = 2) -> str:
    """Write ``data`` as JSON to ``path`` with file mode 0600.

    Creates the parent directory if missing.  Atomically opens the
    file with ``O_WRONLY | O_CREAT | O_TRUNC`` and mode 0o600, then
    calls ``fchmod`` to force 0o600 on pre-existing files (``O_TRUNC``
    does not reset permissions).  Returns the written path for the
    caller to echo / log.
    """
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=indent)
    return path


def write_loot_bytes(path: str, data: bytes) -> str:
    """Write raw bytes to ``path`` with file mode 0600.

    Same permission guarantees as :func:`write_loot_json` — use for
    binary loot (PSE files, TLV blobs, keystores, pickle dumps).
    """
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path
