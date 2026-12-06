from __future__ import annotations

import hashlib
import math
from pathlib import Path
from typing import Any

from pesentinel.protection.policy_bindings import requires_capability
from pesentinel.protection.types import Right

_MAGIC = [
    (b"MZ", "Windows executable (MZ/PE)"),
    (b"\x7fELF", "ELF executable"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"%PDF", "PDF document"),
    (b"\xd0\xcf\x11\xe0", "OLE2 (legacy Office) document"),
]


def _guess_type(head: bytes) -> str:
    for magic, label in _MAGIC:
        if head.startswith(magic):
            return label
    return "data"


def _byte_entropy(counts: list[int], total: int) -> float:
    if total == 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


@requires_capability("sample_file", Right.READ)
def file_info(path: Path) -> dict[str, Any]:
    """Hashes, size, type and whole-file entropy of a sample.

    Runs under the caller's protection domain and needs READ on
    ``sample_file`` (declarative protection, Ch.14 §9.1).
    """
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    counts = [0] * 256
    size = 0
    head = b""
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            if not head:
                head = chunk[:8]
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            size += len(chunk)
            for b in chunk:
                counts[b] += 1
    return {
        "name": path.name,
        "size": size,
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "type": _guess_type(head),
        "entropy": round(_byte_entropy(counts, size), 3),
        # 16-bucket byte histogram for the report's byte-distribution chart
        "byte_histogram": [sum(counts[i : i + 16]) for i in range(0, 256, 16)],
    }
