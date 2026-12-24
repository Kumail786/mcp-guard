"""Remove machine-specific details from raw results before they are committed.

The Claude Code CLI's stream-json "init" event lists the operator's home directory, installed
plugins, agents, memory paths and a local socket path. None of that affects grading. This
script rewrites, in place:
  - the home directory prefix in every raw file -> "$HOME"
  - these init-event keys -> "[redacted: machine-specific]":
    plugins, agents, skills, memory_paths, messaging_socket_path, session_id, uuid
Nothing else is changed. Run it after all experiments and before committing results/.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOME = str(Path.home())
KEYS = {"plugins", "agents", "skills", "memory_paths", "messaging_socket_path", "session_id", "uuid"}
MARK = "[redacted: machine-specific]"


def scrub_transcript(p: Path) -> None:
    out = []
    for line in p.read_text().splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            out.append(line.replace(HOME, "$HOME"))
            continue
        if d.get("type") == "system" and d.get("subtype") == "init":
            for k in KEYS & d.keys():
                d[k] = MARK
        if "session_id" in d:
            d["session_id"] = MARK
        out.append(json.dumps(d, ensure_ascii=False).replace(HOME, "$HOME"))
    p.write_text("\n".join(out) + "\n")


def main() -> None:
    n = 0
    for p in (ROOT / "results").rglob("*"):
        if not p.is_file() or "_work" in p.parts:
            continue
        if p.name == "transcript.jsonl":
            scrub_transcript(p)
            n += 1
        elif p.suffix in {".json", ".yaml", ".txt", ".jsonl", ".csv", ".md"}:
            t = p.read_text()
            if HOME in t:
                p.write_text(t.replace(HOME, "$HOME"))
                n += 1
    print(f"scrubbed {n} files")


if __name__ == "__main__":
    main()
