"""Run every ADAPT unit test file in its own interpreter and print a summary.

Each ``tests/<area>/test_*.py`` file runs in a separate process. This keeps
Qt application objects, Frida sessions, watchdog observers and similar
resources from leaking between areas.

    python tests/run_all.py                 # all areas
    python tests/run_all.py rules post      # only some areas
    python tests/run_all.py -v              # show each test's output
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"


def main(argv: list[str]) -> int:
    verbose = "-v" in argv
    areas = [a for a in argv if not a.startswith("-")]
    files = sorted(p for p in TESTS.glob("*/test_*.py") if not areas or p.parent.name in areas)
    if not files:
        print("no test files found")
        return 1
    env = dict(os.environ, QT_QPA_PLATFORM=os.environ.get("QT_QPA_PLATFORM", "offscreen"),
               PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    results = []
    for path in files:
        rel = path.relative_to(ROOT)
        module = ".".join(rel.with_suffix("").parts)
        start = time.time()
        proc = subprocess.run([sys.executable, "-m", "unittest", module] + (["-v"] if verbose else []),
                              cwd=str(ROOT), env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace")
        elapsed = time.time() - start
        tail = (proc.stderr or proc.stdout).strip().splitlines()
        summary = next((line for line in reversed(tail) if line.startswith(("OK", "FAILED"))), "")
        ran = next((line for line in reversed(tail) if line.startswith("Ran ")), "")
        ok = proc.returncode == 0
        results.append((str(rel), ok, ran, summary, elapsed))
        print(f"{'PASS' if ok else 'FAIL'}  {rel}  {ran}  {summary}  ({elapsed:.1f}s)")
        if verbose or not ok:
            print(proc.stdout[-4000:])
            print(proc.stderr[-8000:])
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} test files passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
