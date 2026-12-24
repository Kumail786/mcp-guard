"""Append-only JSONL audit log with a hash chain.

Every decision the proxy makes is one line. Each line carries ``prev`` (the hash of the
line before it) and ``hash`` (SHA-256 over ``prev`` plus the line's canonical JSON without
the ``hash`` field). Editing, deleting or reordering lines breaks the chain, which
``mcp-guard audit verify`` detects. This is tamper-evidence, not tamper-proofing: someone
who can rewrite the whole file can rebuild the chain. Ship the log off the box (or anchor
the latest hash elsewhere) if that matters.

Arguments are never written in clear. The log stores a hash of the canonical JSON of the
arguments (HMAC-SHA256 when a key is configured, which stops guessing low-entropy values
such as a customer ID by hashing candidates) and the argument names.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def args_digest(args: Any, key: bytes | None = None) -> str:
    data = canonical(args).encode()
    if key:
        return "hmac-sha256:" + hmac.new(key, data, hashlib.sha256).hexdigest()
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _entry_hash(prev: str, entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256((prev + canonical(body)).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path, hmac_key: str | None = None, fsync: bool = False):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = hmac_key.encode() if hmac_key else None
        self.fsync = fsync
        self._lock = threading.Lock()
        self._prev, self._seq = self._tail()
        # O_APPEND: every write goes to the end even if another process appends too.
        self._fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)

    def _tail(self) -> tuple[str, int]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return GENESIS, 0
        last = None
        with self.path.open("rb") as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return GENESIS, 0
        d = json.loads(last)
        return d.get("hash", GENESIS), int(d.get("seq", 0))

    def digest(self, args: Any) -> str:
        return args_digest(args, self.key)

    def write(self, entry: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            e = {
                "v": 1,
                "seq": self._seq,
                "ts": datetime.now(UTC).isoformat(timespec="microseconds"),
                **entry,
                "prev": self._prev,
            }
            e["hash"] = _entry_hash(self._prev, e)
            os.write(self._fd, (canonical(e) + "\n").encode())
            if self.fsync:
                os.fsync(self._fd)
            self._prev = e["hash"]
            return e

    def close(self) -> None:
        with contextlib.suppress(OSError):
            os.close(self._fd)


def verify(path: str | Path) -> tuple[bool, int, str]:
    """Check the hash chain. Returns (ok, entries_checked, message)."""
    prev = GENESIS
    n = 0
    expected_seq = None
    with Path(path).open("rb") as f:
        for lineno, raw in enumerate(f, 1):
            if not raw.strip():
                continue
            try:
                e = json.loads(raw)
            except json.JSONDecodeError:
                return False, n, f"line {lineno}: not valid JSON"
            if e.get("prev") != prev:
                return False, n, f"line {lineno}: chain broken (prev does not match the line before)"
            if _entry_hash(prev, e) != e.get("hash"):
                return False, n, f"line {lineno}: hash mismatch (line was modified)"
            if expected_seq is not None and e.get("seq") != expected_seq:
                return False, n, f"line {lineno}: sequence gap"
            expected_seq = int(e.get("seq", 0)) + 1
            prev = e["hash"]
            n += 1
    return True, n, "ok"
