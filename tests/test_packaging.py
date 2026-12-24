"""server.json must stay consistent with the package, and the README must carry the
registry ownership marker (mcp-name) for PyPI verification."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_server_json_matches_package():
    sj = json.loads((ROOT / "server.json").read_text())
    pp = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert sj["version"] == pp["version"]
    pkg = sj["packages"][0]
    assert (
        pkg["registryType"] == "pypi" and pkg["identifier"] == pp["name"] and pkg["version"] == pp["version"]
    )
    assert re.fullmatch(r"[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+", sj["name"])
    assert len(sj["description"]) <= 100
    assert pp["scripts"]["mcp-guard"] == "mcp_guard.cli:main"


def test_readme_has_mcp_name_marker():
    name = json.loads((ROOT / "server.json").read_text())["name"]
    assert f"<!-- mcp-name: {name} -->" in (ROOT / "README.md").read_text()
