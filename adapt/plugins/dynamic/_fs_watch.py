"""Helpers of the filesystem monitor (``filesystem_monitor.py``).

* :func:`expand_dir`, :func:`can_watch`, :func:`select_watch_dirs` - choose the
  directories to watch (environment variables expanded, unreadable directories
  skipped, nested directories de-duplicated);
* :class:`PathFilter` - fast "is this path inside an ignored directory" test;
* :class:`FsCollector` - thread-safe event collector that collapses event storms
  into one entry per path (small state machine, see ``TRANSITIONS``) plus rename
  records and created directories;
* :class:`CopyWorker` - background thread that preserves copies of dropped files
  (debounced, shared-read, size / count budgets, md5/sha1/sha256 while copying).

Nothing in here executes or "opens" a dropped file other than reading its bytes.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import stat as stat_mod
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional

from adapt.core import filetypes
from adapt.core.utils import safe_filename

try:  # optional (pywin32)
    import pywintypes  # type: ignore
    import win32file  # type: ignore
except Exception:  # pragma: no cover - non-Windows / pywin32 missing
    pywintypes = None
    win32file = None

try:
    import msvcrt
except ImportError:  # pragma: no cover - non-Windows
    msvcrt = None

log = logging.getLogger("adapt.plugins.filesystem")

#: extensions that make a created file a candidate for process adoption (tracker watch path)
EXEC_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".ocx", ".drv", ".bat", ".cmd", ".ps1", ".psm1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".lnk", ".py", ".pyw", ".jar", ".chm",
}

#: categories whose files can start code when opened (process adoption)
RUNNABLE_CATEGORIES = set(filetypes.EXECUTABLE_CATEGORIES) | {"pe_driver"}
#: categories reported as ``FileEvent.is_executable`` (programs / scripts, not documents)
EXECUTABLE_FILE_CATEGORIES = set(filetypes.SCRIPT_CATEGORIES) | {"msi", "lnk", "chm", "jar", "script_hta"}

ERROR_SHARING_VIOLATION = 32
ERROR_LOCK_VIOLATION = 33

# collapsed states: C = created during the run, CD = created and deleted again,
# M = pre-existing file modified, D = pre-existing file deleted
C, CD, M, D = "C", "CD", "M", "D"
TRANSITIONS = {
    (None, "created"): C, (None, "modified"): M, (None, "deleted"): D,
    (C, "created"): C, (C, "modified"): C, (C, "deleted"): CD,
    (CD, "created"): C, (CD, "modified"): C, (CD, "deleted"): CD,
    (M, "created"): M, (M, "modified"): M, (M, "deleted"): D,
    (D, "created"): M, (D, "modified"): M, (D, "deleted"): D,
}
FINAL_ACTION = {C: "created", CD: "created+deleted", M: "modified", D: "deleted"}

_UNRESOLVED_VAR = re.compile(r"%[^%\\/]+%")


def norm(path: str) -> str:
    """Case-folded, normalised path used as dictionary key."""
    return os.path.normcase(os.path.normpath(str(path)))


def is_under(child_key: str, parent_key: str) -> bool:
    """``True`` if normalised ``child_key`` lies strictly below normalised ``parent_key``."""
    parent = parent_key.rstrip("\\/")
    return len(child_key) > len(parent) + 1 and child_key.startswith(parent + os.sep)


# --------------------------------------------------------------------------
# watch directory selection
# --------------------------------------------------------------------------


def expand_dir(spec: str) -> tuple[str, str]:
    """Expand ``%VAR%`` / ``~`` in a directory spec -> ``(path, problem)``."""
    raw = str(spec or "").strip().strip('"')
    if not raw:
        return "", "empty"
    path = os.path.expandvars(os.path.expanduser(raw))
    if _UNRESOLVED_VAR.search(path):
        return "", f"unresolved environment variable in {raw!r}"
    return os.path.abspath(path), ""


def can_watch(path: str) -> tuple[bool, str]:
    """Can ``path`` be opened for ``ReadDirectoryChangesW``?  ``(ok, reason)``.

    The check opens the directory exactly like watchdog does; doing it up front
    avoids a reader thread dying with a traceback (and a 2 s stall) later.
    """
    try:
        if not os.path.isdir(path):
            return False, "does not exist or is not a directory"
    except OSError as exc:
        return False, str(exc)
    if win32file is not None:
        try:
            handle = win32file.CreateFile(path, 0x0001, 0x0007, None, 3, 0x02000000, None)
        except pywintypes.error as exc:  # type: ignore[union-attr]
            return False, f"{exc.strerror} (winerror {exc.winerror})"
        except Exception as exc:  # pragma: no cover - defensive
            return False, str(exc)
        try:
            handle.Close()
        except Exception:
            pass
        return True, ""
    try:
        with os.scandir(path) as it:
            next(it, None)
        return True, ""
    except OSError as exc:
        return False, str(exc)


def select_watch_dirs(candidates: Iterable[str], recursive: bool = True,
                      checker: Callable[[str], tuple[bool, str]] = can_watch
                      ) -> tuple[list[str], list[dict], list[dict]]:
    """Return ``(dirs, skipped[{path, reason}], covered[{path, covered_by}])``.

    Readability is checked first, then nested directories are dropped when an
    ancestor is watched recursively (the outermost one is kept, order preserved).
    """
    readable: list[str] = []
    skipped: list[dict] = []
    seen: set[str] = set()
    for raw in candidates:
        if not raw:
            continue
        path = os.path.abspath(str(raw))
        key = norm(path)
        if key in seen:
            continue
        seen.add(key)
        ok, reason = checker(path)
        if ok:
            readable.append(path)
        else:
            skipped.append({"path": path, "reason": reason or "not watchable"})
    keys = [norm(p) for p in readable]
    dirs: list[str] = []
    covered: list[dict] = []
    for path, key in zip(readable, keys):
        parent = next((readable[i] for i, other in enumerate(keys) if recursive and is_under(key, other)), None)
        if parent is not None:
            covered.append({"path": path, "covered_by": parent})
        else:
            dirs.append(path)
    return dirs, skipped, covered


class PathFilter:
    """Prefix filter for ignored directories (output folder, ADAPT itself, ...).

    ``allow_dirs`` are exceptions: paths inside them are never ignored by the
    directory rules (e.g. this run's staging folder inside the ignored staging
    root).  ``patterns`` (compiled regular expressions searched in the original
    path) are ignored unconditionally.
    """

    def __init__(self, ignore_dirs: Iterable[str] = (), allow_dirs: Iterable[str] = (),
                 patterns: Iterable["re.Pattern[str]"] = ()):
        self.dirs, self._exact, self._prefixes = self._build(ignore_dirs)
        self.allowed, self._allow_exact, self._allow_prefixes = self._build(allow_dirs)
        self.patterns = [p for p in patterns if p is not None]

    @staticmethod
    def _build(dirs: Iterable[str]) -> tuple[list[str], set[str], tuple[str, ...]]:
        """``(display paths, normalised keys, key prefixes)``."""
        exact: dict[str, str] = {}
        for d in dirs:
            if not d:
                continue
            try:
                full = os.path.abspath(str(d))
                key = norm(full).rstrip("\\/")
            except (TypeError, ValueError):
                continue
            if key and key not in exact:
                exact[key] = full
        keys = set(exact)
        return [exact[k] for k in sorted(keys)], keys, tuple(sorted(k + os.sep for k in keys))

    def ignored(self, path: str) -> bool:
        if not path:
            return False
        if self._prefixes:
            key = norm(path)
            if (key in self._exact or key.startswith(self._prefixes)) and not (
                    self._allow_prefixes and (key in self._allow_exact or key.startswith(self._allow_prefixes))):
                return True
        for pattern in self.patterns:
            if pattern.search(path):
                return True
        return False


# --------------------------------------------------------------------------
# event collapsing
# --------------------------------------------------------------------------


@dataclass
class FsEntry:
    path: str
    state: Optional[str] = None
    first: float = 0.0
    last: float = 0.0
    noise: bool = False
    is_sample: bool = False
    counts: dict = field(default_factory=dict)
    baseline: bool = False     # first seen before the sample was launched (background activity)

    @property
    def action(self) -> str:
        return FINAL_ACTION.get(self.state or "", "modified")

    @property
    def raw_count(self) -> int:
        return sum(self.counts.values())

    @property
    def exists_expected(self) -> bool:
        return self.state in (C, M)


class FsCollector:
    """Collapses raw watchdog events (thread-safe).

    ``handle()`` returns the paths whose content should be preserved (created /
    modified / rename-target files that are neither noise, baseline activity nor
    the staged sample).
    """

    def __init__(self, *, ignore: Optional[PathFilter] = None, noise: Optional[Callable[[str], bool]] = None,
                 sample_path: str = "", max_events: int = 5000, max_noise_events: int = 1000,
                 max_dirs: int = 500, max_renames: int = 2000):
        self._lock = threading.Lock()
        self.ignore = ignore or PathFilter()
        self.noise = noise or (lambda _p: False)
        self.sample_key = norm(sample_path) if sample_path else ""
        self.max_events = max(1, int(max_events))
        self.max_noise_events = max(0, int(max_noise_events))
        self.max_dirs = max(0, int(max_dirs))
        self.max_renames = max(0, int(max_renames))
        self.entries: dict[str, FsEntry] = {}
        self.renames: dict[tuple[str, str], dict] = {}
        self.directories: dict[str, dict] = {}
        self.raw_events = 0
        self.raw_counts: dict[str, int] = {}
        self.ignored_events = 0
        self.noise_dropped = 0      # noise paths beyond max_noise_events (not recorded)
        self.dropped_events = 0     # signal paths / renames beyond the caps (not recorded)
        self.noise_dirs = 0
        self.dirs_dropped = 0
        self.lost: list[str] = []   # watch roots that reported a buffer overflow
        self._signal = 0
        self._noisy = 0

    # ------------------------------------------------------------- input
    def handle(self, action: str, path: str, dest: str = "", is_dir: bool = False,
               when: Optional[float] = None, baseline: bool = False) -> list[str]:
        """Feed one raw event (``created|modified|deleted|moved|lost``).

        ``baseline=True`` marks events seen before the sample was launched: such
        paths are background activity (reported with ``baseline`` set, never copied).
        """
        now = time.time() if when is None else when
        with self._lock:
            self.raw_events += 1
            self.raw_counts[action] = self.raw_counts.get(action, 0) + 1
            if action == "lost":
                if len(self.lost) < 100:
                    self.lost.append(path)
                return []
            if action == "moved":
                return self._moved(path, dest, is_dir, now, baseline)
            if action not in ("created", "modified", "deleted"):
                return []
            if self.ignore.ignored(path):
                self.ignored_events += 1
                return []
            key = norm(path)
            if is_dir:
                self._directory(action, path, key, now)
                return []
            if action == "deleted" and key in self.directories:
                self._directory(action, path, key, now)
                return []
            return self._apply(path, key, action, now, count_as=action, baseline=baseline)

    def _apply(self, path: str, key: str, action: str, now: float, count_as: str = "",
               noise: Optional[bool] = None, baseline: bool = False) -> list[str]:
        is_sample = bool(self.sample_key) and key == self.sample_key
        if is_sample and action != "deleted":
            return []  # ADAPT's own staging copy of the sample
        entry = self.entries.get(key)
        if entry is None:
            noisy = bool(self.noise(path)) if noise is None else noise
            base = bool(baseline) and not is_sample
            if noisy or base:
                if self._noisy >= self.max_noise_events:
                    self.noise_dropped += 1
                    return []
                self._noisy += 1
            else:
                if self._signal >= self.max_events:
                    self.dropped_events += 1
                    return []
                self._signal += 1
            entry = FsEntry(path=path, first=now, last=now, noise=noisy or base, is_sample=is_sample, baseline=base)
            self.entries[key] = entry
        entry.state = TRANSITIONS[(entry.state, action)]
        entry.last = now
        if count_as:
            entry.counts[count_as] = entry.counts.get(count_as, 0) + 1
        if entry.noise or entry.is_sample or entry.baseline or action == "deleted":
            return []
        return [path]

    def _moved(self, src: str, dest: str, is_dir: bool, now: float, baseline: bool = False) -> list[str]:
        src_ign = (not src) or self.ignore.ignored(src)
        dst_ign = (not dest) or self.ignore.ignored(dest)
        if src_ign and dst_ign:
            self.ignored_events += 1
            return []
        if is_dir:
            if not src_ign and not dst_ign:
                key = norm(src)
                if key in self.directories or len(self.directories) < self.max_dirs:
                    if self.noise(src) and self.noise(dest):
                        self.noise_dirs += 1
                    else:
                        self.directories[key] = {"path": src, "new_path": dest, "action": "renamed", "first": now}
                else:
                    self.dirs_dropped += 1
            elif dst_ign:
                self._directory("deleted", src, norm(src), now)
            else:
                self._directory("created", dest, norm(dest), now)
            return []
        if src_ign:  # moved in from an ignored / unwatched place -> looks like a creation
            return self._apply(dest, norm(dest), "created", now, count_as="moved_in", baseline=baseline)
        if dst_ign:  # moved away into an ignored place -> looks like a deletion
            return self._apply(src, norm(src), "deleted", now, count_as="moved_out", baseline=baseline)
        skey, dkey = norm(src), norm(dest)
        rec = self.renames.get((skey, dkey))
        if rec is None:
            if len(self.renames) >= self.max_renames:
                self.dropped_events += 1
                return []
            rec = {"src": src, "dest": dest, "first": now, "last": now, "count": 0,
                   "noise": bool(self.noise(src)) and bool(self.noise(dest)), "baseline": bool(baseline)}
            self.renames[(skey, dkey)] = rec
        rec["count"] += 1
        rec["last"] = now
        entry = self.entries.get(skey)
        if entry is not None:  # the old name is gone now
            entry.state = TRANSITIONS[(entry.state, "deleted")]
            entry.last = now
            entry.counts["renamed_away"] = entry.counts.get("renamed_away", 0) + 1
        return self._apply(dest, dkey, "created", now, count_as="renamed_to", noise=rec["noise"] or None,
                           baseline=rec["baseline"])

    def _directory(self, action: str, path: str, key: str, now: float) -> None:
        d = self.directories.get(key)
        if action == "created":
            if d is None:
                if self.noise(path):
                    self.noise_dirs += 1
                    return
                if len(self.directories) >= self.max_dirs:
                    self.dirs_dropped += 1
                    return
                self.directories[key] = {"path": path, "action": "created", "first": now}
            elif d["action"] in ("created+deleted", "deleted"):
                d["action"] = "created"
        elif action == "deleted":
            if d is not None:
                d["action"] = "created+deleted" if d["action"] == "created" else "deleted"
            elif not self.noise(path) and len(self.directories) < self.max_dirs:
                self.directories[key] = {"path": path, "action": "deleted", "first": now}

    # ------------------------------------------------------------ output
    def snapshot(self) -> tuple[list[FsEntry], list[dict], list[dict]]:
        """Copies of ``(entries, renames, directories)``; signal entries first, then by time."""
        with self._lock:
            entries = [FsEntry(e.path, e.state, e.first, e.last, e.noise, e.is_sample, dict(e.counts), e.baseline)
                       for e in self.entries.values()]
            renames = [dict(r) for r in self.renames.values()]
            dirs = [dict(d) for d in self.directories.values()]
        entries.sort(key=lambda e: (e.noise, e.first))
        renames.sort(key=lambda r: (r["noise"], r["first"]))
        dirs.sort(key=lambda d: d["first"])
        return entries, renames, dirs

    def existing_signal_paths(self) -> list[str]:
        """Non-noise files that should still exist (created / modified, not deleted)."""
        with self._lock:
            return [e.path for e in self.entries.values()
                    if not e.noise and not e.is_sample and not e.baseline and e.exists_expected]

    def state(self, path: str) -> Optional[str]:
        """Collapsed state (``C``/``CD``/``M``/``D``) of ``path`` or ``None``."""
        with self._lock:
            entry = self.entries.get(norm(path))
            return entry.state if entry is not None else None

    def stats(self) -> dict:
        with self._lock:
            return {
                "raw_events": self.raw_events,
                "raw_counts": dict(self.raw_counts),
                "ignored_events": self.ignored_events,
                "noise_dropped": self.noise_dropped,
                "dropped_events": self.dropped_events,
                "noise_dirs": self.noise_dirs,
                "dirs_dropped": self.dirs_dropped,
                "events_lost_in": list(self.lost),
            }


# --------------------------------------------------------------------------
# dropped file preservation
# --------------------------------------------------------------------------


def open_shared(path: str):
    """Open ``path`` read-only while letting other processes read, write and delete it."""
    if win32file is not None and msvcrt is not None:
        try:
            handle = win32file.CreateFile(path, 0x80000000, 0x0007, None, 3, 0x08000000, None)
        except pywintypes.error as exc:  # type: ignore[union-attr]
            raise OSError(None, exc.strerror, path, exc.winerror) from None
        try:
            fd = msvcrt.open_osfhandle(handle.Detach(), os.O_RDONLY | getattr(os, "O_BINARY", 0))
        except Exception:
            try:
                handle.Close()
            except Exception:
                pass
            raise
        return os.fdopen(fd, "rb")
    return open(path, "rb")


def classify(original_name: str, head: bytes, copy_path: Path) -> filetypes.FileTypeInfo:
    """File type of a copy, using the *original* extension; zip listings come from the copy."""
    fake = copy_path.parent / f"~adapt_{uuid.uuid4().hex}{Path(original_name).suffix}"  # never exists
    info = filetypes.identify(fake, head=head)
    if head.startswith(b"PK\x03\x04") and info.category == "archive":
        try:
            other = filetypes.identify(copy_path, head=head)
            if other.category in ("office_ooxml", "jar"):
                info = other
        except Exception:
            pass
    return info


def is_runnable(category: str) -> bool:
    """Opening such a file can start code (also documents) -> adopt processes started from it."""
    return category in RUNNABLE_CATEGORIES or category.startswith("pe_")


def is_executable_category(category: str) -> bool:
    """Program / script (PE, scripts, MSI, LNK, CHM, JAR) - documents excluded."""
    return category.startswith("pe_") or category in EXECUTABLE_FILE_CATEGORIES


class _TooLarge(Exception):
    pass


@dataclass
class CopyInfo:
    path: str
    copy: str
    size: int
    md5: str
    sha1: str
    sha256: str
    mtime_ns: int = 0
    file_type: str = ""
    category: str = ""
    is_executable: bool = False
    copied_at: float = 0.0
    superseded: bool = False

    def to_dict(self) -> dict:
        return {"path": self.path, "copy": self.copy, "sha256": self.sha256, "md5": self.md5, "sha1": self.sha1,
                "size": self.size, "file_type": self.file_type, "category": self.category,
                "is_executable": self.is_executable, "superseded": self.superseded}


class CopyWorker:
    """Debounced background copier of dropped / modified files."""

    MAX_COPIES_PER_PATH = 25   # re-copies of one constantly changing file (the final pass may add one more)
    MAX_ATTEMPTS = 6           # retries of locked files before giving up (until the final pass)

    def __init__(self, dest_dir: Callable[[], Path], *, max_file_bytes: int = 50 * 1024 * 1024,
                 max_total_bytes: int = 500 * 1024 * 1024, max_copies: int = 200, debounce: float = 0.5,
                 max_delay: float = 3.0, retry_delay: float = 1.0,
                 on_copied: Optional[Callable[[CopyInfo], None]] = None, max_skipped: int = 200):
        self._dest_factory = dest_dir
        self._dest: Optional[Path] = None
        self.max_file_bytes = max(1, int(max_file_bytes))
        self.max_total_bytes = max(1, int(max_total_bytes))
        self.max_copies = max(0, int(max_copies))
        self.debounce = max(0.0, float(debounce))
        self.max_delay = max(self.debounce, float(max_delay))
        self.retry_delay = max(0.05, float(retry_delay))
        self.on_copied = on_copied
        self.max_skipped = max_skipped
        self._cond = threading.Condition(threading.Lock())
        self._pending: dict[str, dict] = {}
        self._latest: dict[str, CopyInfo] = {}          # norm(path) -> newest copy
        self._all: list[CopyInfo] = []                  # every kept copy (incl. superseded versions)
        self._refs: dict[str, set[str]] = {}            # norm(copy) -> source keys using it
        self._per_path: dict[str, int] = {}
        self._skipped: dict[str, dict] = {}
        self._skipped_overflow = 0
        self._total_bytes = 0
        self._copies = 0
        self._busy = False
        self._flush = False
        self._stop = False
        self._thread: Optional[threading.Thread] = None
        self.errors: list[str] = []

    # ---------------------------------------------------------- control
    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="adapt-fs-copy", daemon=True)
            self._thread.start()

    def request(self, path: str, immediate: bool = False) -> None:
        now = time.monotonic()
        key = norm(path)
        with self._cond:
            if self._stop:
                return
            entry = self._pending.get(key)
            if entry is None:
                due = now if immediate else now + self.debounce
                self._pending[key] = {"path": path, "first": now, "due": due, "attempts": 0}
            else:
                entry["due"] = now if immediate else min(now + self.debounce, entry["first"] + self.max_delay)
            self._cond.notify()

    def finish(self, final_paths: Iterable[str] = (), timeout: float = 60.0) -> bool:
        """Copy ``final_paths`` (if changed) and everything pending, then stop the thread."""
        for p in final_paths:
            self.request(p, immediate=True)
        with self._cond:
            for entry in self._pending.values():
                entry["due"] = 0.0
                entry["final"] = True
            self._flush = True
            self._cond.notify_all()
        done = True
        if self._thread is not None:
            self._thread.join(max(0.1, timeout))
            done = not self._thread.is_alive()
        with self._cond:
            self._stop = True
            leftover = list(self._pending.values())
            self._pending.clear()
            self._cond.notify_all()
        for entry in leftover:
            self._skip(entry["path"], "not copied: time budget for the final copy pass exhausted")
        return done

    # ----------------------------------------------------------- results
    def latest(self, path: str) -> Optional[CopyInfo]:
        with self._cond:
            return self._latest.get(norm(path))

    def copies(self) -> list[CopyInfo]:
        with self._cond:
            return list(self._all)

    def skipped(self) -> list[dict]:
        with self._cond:
            return list(self._skipped.values())

    def stats(self) -> dict:
        with self._cond:
            return {"copies": len(self._all), "bytes": self._total_bytes, "copy_operations": self._copies,
                    "skipped": len(self._skipped) + self._skipped_overflow}

    # ---------------------------------------------------------- internals
    def _run(self) -> None:
        while True:
            with self._cond:
                while True:
                    if self._stop:
                        return
                    now = time.monotonic()
                    ready = [k for k, e in self._pending.items() if e["due"] <= now]
                    if ready:
                        break
                    if self._flush and not self._pending:
                        return
                    nxt = min((e["due"] for e in self._pending.values()), default=None)
                    self._cond.wait(None if nxt is None else max(0.01, nxt - now))
                batch = [self._pending.pop(k) for k in ready]
                self._busy = True
            try:
                for entry in batch:
                    try:
                        self._process(entry)
                    except Exception as exc:  # never let the worker die
                        log.debug("copy of %s failed", entry.get("path"), exc_info=True)
                        self._skip(entry.get("path", "?"), f"copy failed: {exc}")
            finally:
                with self._cond:
                    self._busy = False

    def _skip(self, path: str, reason: str) -> None:
        with self._cond:
            key = norm(path)
            if key in self._skipped:
                self._skipped[key]["reason"] = reason
            elif len(self._skipped) < self.max_skipped:
                self._skipped[key] = {"path": path, "reason": reason}
            else:
                self._skipped_overflow += 1

    def _unskip(self, path: str) -> None:
        with self._cond:
            self._skipped.pop(norm(path), None)

    def _requeue(self, entry: dict, delay: float) -> None:
        with self._cond:
            if self._stop:
                return
            key = norm(entry["path"])
            if key not in self._pending:
                entry["due"] = time.monotonic() + (min(delay, 0.25) if self._flush else delay)
                self._pending[key] = entry
                self._cond.notify()

    def _dest_dir(self) -> Path:
        if self._dest is None:
            self._dest = Path(self._dest_factory())
            self._dest.mkdir(parents=True, exist_ok=True)
        return self._dest

    def _process(self, entry: dict) -> None:
        path = entry["path"]
        key = norm(path)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            if self.latest(path) is None:
                self._skip(path, "deleted before it could be copied")
            return
        except OSError as exc:
            self._skip(path, f"stat failed: {exc}")
            return
        if not stat_mod.S_ISREG(st.st_mode):
            return
        prev = self.latest(path)
        if prev is not None and prev.size == st.st_size and prev.mtime_ns == st.st_mtime_ns:
            return  # unchanged since the last copy
        if st.st_size > self.max_file_bytes:
            self._skip(path, f"larger than max_copy_mb ({st.st_size} bytes)")
            return
        with self._cond:
            n_path = self._per_path.get(key, 0)
            over_count = len(self._all) >= self.max_copies
            over_bytes = self._total_bytes + st.st_size > self.max_total_bytes
        if n_path >= self.MAX_COPIES_PER_PATH and not entry.get("final"):
            return  # constantly changing file: the final pass copies its last state
        if over_count or over_bytes:
            self._skip(path, "copy budget exhausted (max_copies / max_total_copy_mb)")
            return
        try:
            info = self._copy(path, st, prev)
        except _TooLarge:
            self._skip(path, "grew beyond max_copy_mb while copying")
            return
        except FileNotFoundError:
            if prev is None:
                self._skip(path, "deleted before it could be copied")
            return
        except OSError as exc:
            winerror = getattr(exc, "winerror", None)
            if winerror in (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION):
                entry["attempts"] = entry.get("attempts", 0) + 1
                if entry["attempts"] < self.MAX_ATTEMPTS:
                    self._requeue(entry, self.retry_delay)
                    self._skip(path, "locked by another process (will retry)")
                else:
                    self._skip(path, "locked by another process")
                return
            self._skip(path, f"copy failed: {exc}")
            return
        self._unskip(path)
        if self.on_copied is not None:
            try:
                self.on_copied(info)
            except Exception:
                log.debug("on_copied callback failed", exc_info=True)

    def _copy(self, path: str, st: os.stat_result, prev: Optional[CopyInfo]) -> CopyInfo:
        dest = self._dest_dir()
        tmp = dest / f".partial_{uuid.uuid4().hex}"
        md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
        prefix_len = prev.size if prev is not None else 0
        prefix = hashlib.md5()
        size = 0
        head = b""
        try:
            with open_shared(path) as src, open(tmp, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    if size + len(chunk) > self.max_file_bytes:
                        raise _TooLarge()
                    if len(head) < 65536:
                        head += chunk[:65536 - len(head)]
                    if size < prefix_len:
                        prefix.update(chunk[:prefix_len - size])
                    size += len(chunk)
                    md5.update(chunk)
                    sha1.update(chunk)
                    sha256.update(chunk)
                    dst.write(chunk)
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        digest = sha256.hexdigest()
        name = os.path.basename(path.rstrip("\\/")) or "file"
        final = dest / f"{safe_filename(name, 60)}_{digest[:8]}.infected"
        try:
            if final.exists():
                tmp.unlink()
            else:
                os.replace(tmp, final)
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass
            if not final.exists():
                raise
        try:
            ftype = classify(name, head, final)
            file_type, category = ftype.description, ftype.category
        except Exception:
            file_type, category = "", "unknown"
        info = CopyInfo(path=path, copy=str(final), size=size, md5=md5.hexdigest(), sha1=sha1.hexdigest(),
                        sha256=digest, mtime_ns=st.st_mtime_ns, file_type=file_type, category=category,
                        is_executable=is_executable_category(category), copied_at=time.time())
        key = norm(path)
        ckey = norm(str(final))
        with self._cond:
            self._copies += 1
            self._per_path[key] = self._per_path.get(key, 0) + 1
            if ckey not in self._refs:
                self._refs[ckey] = set()
                self._total_bytes += size
                self._all.append(info)
            else:  # identical content already preserved (same name + hash)
                existing = next((c for c in self._all if norm(c.copy) == ckey), None)
                if existing is not None:
                    existing.superseded = False
                    if norm(existing.path) == key:  # same file returned to an earlier state: reuse the record
                        existing.mtime_ns, existing.copied_at = info.mtime_ns, info.copied_at
                        info = existing
            self._refs[ckey].add(key)
            old = self._latest.get(key)
            self._latest[key] = info
            remove = None
            if old is not None and norm(old.copy) != ckey:
                refs = self._refs.get(norm(old.copy))
                if refs is not None:
                    refs.discard(key)
                # the old copy was only a partial state of this one (append / still being written) -> drop it
                partial = prev is not None and old is prev and size >= prev.size and prefix.hexdigest() == prev.md5
                if not refs:
                    if partial:
                        remove = old
                        self._refs.pop(norm(old.copy), None)
                        self._all = [c for c in self._all if c is not old]
                        self._total_bytes -= old.size
                    else:
                        old.superseded = True
        if remove is not None:
            try:
                os.remove(remove.copy)
            except OSError:
                pass
        return info
