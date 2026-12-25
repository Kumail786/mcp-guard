"""Machine etiquette for timed runs on a shared laptop (see ~/Development/BENCH_COORDINATION.md).

- ``cpu_lock()``: hold ``~/Development/.cpu-bench.lock`` (atomic mkdir) for the whole timed run;
  wait and retry every 60 s if another job holds it; always remove it on exit.
- ``wait_for_ac()``: never time anything on battery; pause until the charger is back.
- ``ContentionSampler``: every N seconds record the load average, this machine's busiest
  processes, power source and free disk, so the write-up can say what else was running.
"""

from __future__ import annotations

import atexit
import contextlib
import json
import os
import shutil
import signal
import subprocess
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

LOCK = Path.home() / "Development" / ".cpu-bench.lock"


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def on_ac() -> bool:
    out = subprocess.run(["pmset", "-g", "batt"], capture_output=True, text=True).stdout
    return "AC Power" in out


def wait_for_ac(log=print) -> float:
    """Block until on AC power. Returns seconds waited."""
    t0 = time.time()
    warned = False
    while not on_ac():
        if not warned:
            log(f"{now()} on battery: pausing until the charger is plugged in")
            warned = True
        time.sleep(30)
    return time.time() - t0


@contextlib.contextmanager
def cpu_lock(tag: str, log=print):
    waited = 0
    while True:
        try:
            LOCK.mkdir()
            break
        except FileExistsError:
            if waited % 600 == 0:
                log(f"{now()} cpu lock held by another job; waiting ({waited // 60} min so far)")
            time.sleep(60)
            waited += 60
    (LOCK / "owner").write_text(json.dumps({"tag": tag, "pid": os.getpid(), "since": now()}))

    def release(*_a):
        with contextlib.suppress(FileNotFoundError):
            (LOCK / "owner").unlink()
        with contextlib.suppress(FileNotFoundError, OSError):
            LOCK.rmdir()

    atexit.register(release)
    old = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
    for s in old:
        signal.signal(s, lambda *_: (release(), os._exit(143)))
    log(f"{now()} cpu lock acquired ({tag}) after {waited} s")
    try:
        yield waited
    finally:
        release()
        for s, h in old.items():
            signal.signal(s, h)
        log(f"{now()} cpu lock released ({tag})")


class ContentionSampler:
    def __init__(self, path: Path, interval: float = 15.0, own_pids: callable = lambda: set()):
        self.path = path
        self.interval = interval
        self.own_pids = own_pids
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)

    def sample(self) -> dict:
        ps = subprocess.run(
            ["ps", "-A", "-o", "pid=,%cpu=,rss=,comm="], capture_output=True, text=True
        ).stdout
        own = self.own_pids() | {os.getpid()}
        rows = []
        for line in ps.splitlines():
            parts = line.split(None, 3)
            if len(parts) < 4:
                continue
            try:
                pid, cpu = int(parts[0]), float(parts[1])
            except ValueError:
                continue
            rows.append((cpu, pid, parts[3].strip()))
        others = [r for r in rows if r[1] not in own]
        others.sort(reverse=True)
        return {
            "ts": now(),
            "loadavg": os.getloadavg(),
            "other_cpu_pct_total": round(sum(r[0] for r in others), 1),
            "own_cpu_pct_total": round(sum(r[0] for r in rows if r[1] in own), 1),
            "top_other": [{"cpu": c, "comm": Path(n).name[:40]} for c, _, n in others[:5]],
            "ac_power": on_ac(),
            "disk_free_gb": round(shutil.disk_usage(Path.home()).free / 1e9, 1),
        }

    def _run(self) -> None:
        with self.path.open("a") as f:
            while not self._stop.is_set():
                f.write(json.dumps(self.sample()) + "\n")
                f.flush()
                self._stop.wait(self.interval)

    def __enter__(self):
        self._t.start()
        return self

    def __exit__(self, *a):
        self._stop.set()
        self._t.join(timeout=5)


def pids_matching(pattern: str) -> set[int]:
    out = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True).stdout
    return {int(x) for x in out.split()}


def rss_kb(pid: int) -> int | None:
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return int(out) if out else None
