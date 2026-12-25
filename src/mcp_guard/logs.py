"""Structured logging for the proxy's operational events (start-up, upstream failures, errors).

Logs go to stderr, never stdout: in stdio mode stdout carries the MCP protocol. The audit log
(audit.py) is the record of decisions; these logs are for operators. Per-call lines are at
DEBUG so the default level adds no per-call work.

Format ``json`` writes one JSON object per line with ``ts``, ``level``, ``logger``, ``msg`` and
any ``extra`` fields; ``text`` is a plain single-line format.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import UTC, datetime

_STD = set(logging.LogRecord("", 0, "", 0, "", None, None).__dict__) | {"message", "asctime", "taskName"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for k, v in record.__dict__.items():
            if k not in _STD and not k.startswith("_"):
                out[k] = v
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, default=str, ensure_ascii=False)


class TextFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        extras = " ".join(
            f"{k}={v}" for k, v in record.__dict__.items() if k not in _STD and not k.startswith("_")
        )
        base = f"{datetime.fromtimestamp(record.created, UTC).isoformat(timespec='seconds')} {record.levelname:7} {record.name}: {record.getMessage()}"
        s = f"{base} {extras}".rstrip()
        if record.exc_info:
            s += "\n" + self.formatException(record.exc_info)
        return s


def setup_logging(level: str | None = None, fmt: str | None = None) -> None:
    """Configure the ``mcp_guard`` logger. Defaults come from MCP_GUARD_LOG_LEVEL / MCP_GUARD_LOG_FORMAT."""
    level = (level or os.environ.get("MCP_GUARD_LOG_LEVEL") or "info").upper()
    fmt = (fmt or os.environ.get("MCP_GUARD_LOG_FORMAT") or "text").lower()
    if fmt not in ("json", "text"):
        raise ValueError(f"log format must be json or text, not {fmt!r}")
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter() if fmt == "json" else TextFormatter())
    root = logging.getLogger("mcp_guard")
    root.handlers[:] = [handler]
    root.setLevel(getattr(logging, level, logging.INFO))
    root.propagate = False
