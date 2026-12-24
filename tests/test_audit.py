from __future__ import annotations

import json

from mcp_guard.audit import AuditLog, args_digest, verify


def _fill(path, n=5, key=None):
    log = AuditLog(path, hmac_key=key)
    for i in range(n):
        log.write({"event": "tool_call", "tool": f"t{i}", "args_hash": log.digest({"i": i})})
    log.close()


def test_chain_verifies(tmp_path):
    p = tmp_path / "a.jsonl"
    _fill(p)
    assert verify(p) == (True, 5, "ok")


def test_reopen_continues_chain(tmp_path):
    p = tmp_path / "a.jsonl"
    _fill(p, 3)
    _fill(p, 2)
    ok, n, _ = verify(p)
    assert ok and n == 5
    seqs = [json.loads(line)["seq"] for line in p.read_text().splitlines()]
    assert seqs == [1, 2, 3, 4, 5]


def test_tamper_edit_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    _fill(p)
    lines = p.read_text().splitlines()
    e = json.loads(lines[2])
    e["tool"] = "something_else"
    lines[2] = json.dumps(e)
    p.write_text("\n".join(lines) + "\n")
    ok, n, msg = verify(p)
    assert not ok and n == 2 and "line 3" in msg


def test_tamper_delete_and_reorder_detected(tmp_path):
    p = tmp_path / "a.jsonl"
    _fill(p)
    lines = p.read_text().splitlines()
    p.write_text("\n".join(lines[:1] + lines[2:]) + "\n")
    assert not verify(p)[0]
    p.write_text("\n".join([lines[1], lines[0], *lines[2:]]) + "\n")
    assert not verify(p)[0]


def test_args_never_in_clear(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p, hmac_key="k")
    log.write({"args_hash": log.digest({"email": "secret@example.com"})})
    log.close()
    assert "secret@example.com" not in p.read_text()
    assert args_digest({"a": 1}, b"k").startswith("hmac-sha256:")
    assert args_digest({"a": 1}) != args_digest({"a": 1}, b"k")
    # key order must not change the digest
    assert args_digest({"a": 1, "b": 2}) == args_digest({"b": 2, "a": 1})


def test_file_mode_is_private(tmp_path):
    p = tmp_path / "a.jsonl"
    _fill(p, 1)
    assert oct(p.stat().st_mode & 0o777) == "0o600"
