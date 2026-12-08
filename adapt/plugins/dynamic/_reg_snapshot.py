"""Registry snapshot / incremental re-scan / diff engine used by the ``registry`` monitor.

Helper module (the leading underscore keeps the plugin loader away from it).

Design
------
* A snapshot is a tree of :class:`KeyNode` objects, one tree per configured root.
* The *before* snapshot reads every key: its values and the list of sub-keys
  together with each sub-key's LastWriteTime (one ``RegEnumKeyExW`` call per
  sub-key returns both, so no extra ``RegQueryInfoKey`` per key is needed).
* *After* snapshots are incremental. For every key the sub-keys are
  re-enumerated; a sub-key whose LastWriteTime did not change keeps its previous
  values (setting/deleting a value or creating/deleting a direct sub-key updates
  a key's LastWriteTime), and unchanged *leaf* keys are re-used without even
  being opened. Untouched sub-trees are shared by reference between snapshots,
  which also lets the diff skip them in O(1).
* Keys that could not be enumerated (depth/time/key budget, access denied) are
  "unknown" (``children is None`` / ``values is None``) and never produce
  created/deleted events, so limits only reduce coverage – they never cause
  false positives.

The module is independent of the rest of ADAPT (easy to unit-test with
synthetic :class:`KeyNode` trees).
"""

from __future__ import annotations

import ctypes
import hashlib
import re
import time
from typing import Callable, Iterable, Optional

try:  # Windows only
    import winreg
    from ctypes import wintypes
except ImportError:  # pragma: no cover - non-Windows
    winreg = None  # type: ignore[assignment]
    wintypes = None  # type: ignore[assignment]

KEY_READ = 0x20019
KEY_WOW64_64KEY = 0x0100
ERROR_MORE_DATA = 234
EPOCH_AS_FILETIME = 116444736000000000
_NAME_BUF = 1024
MAX_VALUES_PER_KEY = 10000

REG_TYPES = {
    0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN", 6: "REG_LINK", 7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST",
    9: "REG_FULL_RESOURCE_DESCRIPTOR", 10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD",
}

_HIVES = {
    "HKLM": "HKEY_LOCAL_MACHINE", "HKEY_LOCAL_MACHINE": "HKEY_LOCAL_MACHINE",
    "HKCU": "HKEY_CURRENT_USER", "HKEY_CURRENT_USER": "HKEY_CURRENT_USER",
    "HKU": "HKEY_USERS", "HKEY_USERS": "HKEY_USERS",
    "HKCR": "HKEY_CLASSES_ROOT", "HKEY_CLASSES_ROOT": "HKEY_CLASSES_ROOT",
    "HKCC": "HKEY_CURRENT_CONFIG", "HKEY_CURRENT_CONFIG": "HKEY_CURRENT_CONFIG",
}
_SHORT = {"HKEY_LOCAL_MACHINE": "HKLM", "HKEY_CURRENT_USER": "HKCU", "HKEY_USERS": "HKU",
          "HKEY_CLASSES_ROOT": "HKCR", "HKEY_CURRENT_CONFIG": "HKCC"}

#: shared empty mapping for leaf keys - NEVER mutate it
_EMPTY: dict = {}


def filetime_to_epoch(ft: int) -> float:
    """Windows FILETIME (100 ns ticks since 1601) -> POSIX epoch seconds (0.0 if unknown)."""
    if not ft or ft <= EPOCH_AS_FILETIME:
        return 0.0
    return (ft - EPOCH_AS_FILETIME) / 10_000_000


def clean_text(text: str) -> str:
    """Make registry strings JSON/UTF-8 safe (lone surrogates, embedded NULs)."""
    if not text:
        return text or ""
    if "\x00" in text:
        text = text.replace("\x00", "\\0")
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8")


def format_value(vtype: int, data, max_binary: int = 64, max_text: int = 1024):
    """Readable, comparable representation of registry value data.

    DWORD/QWORD -> int; strings as-is; MULTI_SZ joined with newlines; binary
    data as hex capped at ``max_binary`` bytes. Truncated data carries length
    and a SHA-1 prefix so that changes beyond the cap are still detected.
    """
    if data is None:
        return ""
    if isinstance(data, bool):
        return int(data)
    if isinstance(data, int):
        return data
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        if vtype == 5 and len(raw) == 4:  # REG_DWORD_BIG_ENDIAN arrives as bytes
            return int.from_bytes(raw, "big")
        if len(raw) <= max_binary:
            return raw.hex()
        return f"{raw[:max_binary].hex()}... ({len(raw)} bytes, sha1:{hashlib.sha1(raw).hexdigest()[:16]})"
    if isinstance(data, (list, tuple)):
        text = "\n".join(str(x) for x in data)
    else:
        text = str(data)
    if len(text) > max_text:
        digest = hashlib.sha1(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]
        text = f"{text[:max_text]}... ({len(text)} chars, sha1:{digest})"
    return text


def type_name(vtype: int) -> str:
    return REG_TYPES.get(vtype, f"REG_TYPE_{vtype}")


def parse_root(spec: str) -> Optional[tuple[str, str, str]]:
    """``"HKEY_CURRENT_USER\\\\Software"`` -> ``("HKCU\\\\Software", "HKEY_CURRENT_USER", "Software")``."""
    if not spec:
        return None
    s = str(spec).strip().replace("/", "\\").strip("\\")
    hive_token, _, sub = s.partition("\\")
    hive = _HIVES.get(hive_token.upper())
    if not hive:
        return None
    sub = sub.strip("\\")
    display = _SHORT[hive] + ("\\" + sub if sub else "")
    return display, hive, sub


class KeyNode:
    """One registry key in a snapshot.

    ``values``: tuple of ``(name, type, data)`` or ``None`` (not read / unknown).
    ``children``: dict lower-case name -> KeyNode, or ``None`` (not enumerated).
    ``partial``: children dict is incomplete (budget hit while enumerating).
    """

    __slots__ = ("name", "lwt", "values", "children", "partial")

    def __init__(self, name: str, lwt: int = 0, values: Optional[tuple] = None,
                 children: Optional[dict] = None, partial: bool = False):
        self.name = name
        self.lwt = lwt
        self.values = values
        self.children = children
        self.partial = partial

    @property
    def known(self) -> bool:
        return self.values is not None or self.children is not None

    def count(self) -> int:
        """Number of keys in this (known part of the) sub-tree."""
        n = 1
        stack = [self]
        while stack:
            node = stack.pop()
            if node.children:
                n += len(node.children)
                stack.extend(node.children.values())
        return n

    def __repr__(self) -> str:  # pragma: no cover
        nkids = "?" if self.children is None else len(self.children)
        nvals = "?" if self.values is None else len(self.values)
        return f"<KeyNode {self.name!r} lwt={self.lwt} values={nvals} children={nkids}>"


class SnapshotStats:
    __slots__ = ("label", "keys", "values", "denied", "skipped_noise", "excluded", "reused",
                 "truncated", "seconds", "missing_roots", "errors", "started")

    def __init__(self, label: str = ""):
        self.label = label
        self.keys = 0
        self.values = 0
        self.denied = 0
        self.skipped_noise = 0
        self.excluded = 0
        self.reused = 0
        self.truncated = ""
        self.seconds = 0.0
        self.missing_roots: list[str] = []
        self.errors: list[str] = []
        self.started = 0.0

    def to_dict(self) -> dict:
        return {
            "label": self.label, "keys": self.keys, "values_read": self.values,
            "access_denied": self.denied, "skipped_noise": self.skipped_noise,
            "excluded": self.excluded, "reused_unchanged": self.reused,
            "truncated": self.truncated, "seconds": round(self.seconds, 3),
        }


class Snapshot:
    def __init__(self, label: str = ""):
        #: display root path -> KeyNode (``None`` = root key does not exist)
        self.roots: dict[str, Optional[KeyNode]] = {}
        self.stats = SnapshotStats(label)
        self.taken = time.time()


class _Enumerator:
    """Sub-key enumeration returning ``(name, LastWriteTime)`` pairs.

    Uses ``RegEnumKeyExW`` through ctypes (the only way to get each sub-key's
    LastWriteTime without opening it); falls back to ``winreg.EnumKey`` with
    unknown (0) timestamps.
    """

    def __init__(self) -> None:
        self._fn = None
        if winreg is None:
            return
        try:
            fn = ctypes.WinDLL("advapi32").RegEnumKeyExW
            fn.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_wchar_p, ctypes.POINTER(wintypes.DWORD),
                           ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.FILETIME)]
            fn.restype = wintypes.LONG
            self._buf = ctypes.create_unicode_buffer(_NAME_BUF)
            self._len = wintypes.DWORD()
            self._ft = wintypes.FILETIME()
            self._fn = fn
        except (OSError, AttributeError):  # pragma: no cover
            self._fn = None

    def subkeys(self, handle) -> list[tuple[str, int]]:
        if self._fn is None:
            return self._fallback(handle)
        fn, buf, ln, ft = self._fn, self._buf, self._len, self._ft
        hv = int(getattr(handle, "handle", handle))
        ref_len, ref_ft = ctypes.byref(ln), ctypes.byref(ft)
        out: list[tuple[str, int]] = []
        index = 0
        while True:
            ln.value = _NAME_BUF
            rc = fn(hv, index, buf, ref_len, None, None, None, ref_ft)
            if rc != 0:
                if rc == ERROR_MORE_DATA:  # cannot happen for valid names (max 255 chars)
                    index += 1
                    continue
                break  # ERROR_NO_MORE_ITEMS, key deleted, ...
            out.append((buf[:ln.value], (ft.dwHighDateTime << 32) | ft.dwLowDateTime))
            index += 1
        return out

    @staticmethod
    def _fallback(handle) -> list[tuple[str, int]]:
        out = []
        index = 0
        while True:
            try:
                out.append((winreg.EnumKey(handle, index), 0))
            except OSError:
                break
            index += 1
        return out


class RegistryScanner:
    """Takes full and incremental snapshots of a set of registry roots."""

    def __init__(self, roots: Iterable[str], *, max_depth: int = 24, max_keys: int = 400000,
                 max_seconds: float = 30.0, noise: Optional[re.Pattern] = None,
                 exclude: Optional[re.Pattern] = None, trust_lastwrite: bool = True,
                 cancelled: Optional[Callable[[], bool]] = None,
                 max_binary: int = 64, max_text: int = 1024):
        self.roots: list[tuple[str, str, str]] = []
        self.invalid_roots: list[str] = []
        seen = set()
        for spec in roots:
            parsed = parse_root(spec)
            if not parsed:
                self.invalid_roots.append(str(spec))
                continue
            if parsed[0].lower() in seen:
                continue
            seen.add(parsed[0].lower())
            self.roots.append(parsed)
        #: roots scanned on their own are skipped when met inside another root
        self._root_paths = seen
        self.max_depth = max(0, int(max_depth))
        self.max_keys = max(1, int(max_keys))
        self.max_seconds = max(0.1, float(max_seconds))
        self.noise = noise
        self.exclude = exclude
        self.trust_lastwrite = bool(trust_lastwrite)
        self.cancelled = cancelled or (lambda: False)
        self.max_binary = max_binary
        self.max_text = max_text
        self.access = KEY_READ | KEY_WOW64_64KEY
        self._enum = _Enumerator()
        self._stats = SnapshotStats()
        self._stop = False
        self._deadline = 0.0

    # ------------------------------------------------------------- public
    def snapshot(self, previous: Optional[Snapshot] = None, label: str = "") -> Snapshot:
        """Full snapshot (``previous is None``) or incremental re-scan of ``previous``."""
        snap = Snapshot(label)
        st = snap.stats
        self._stats = st
        self._stop = False
        t0 = time.perf_counter()
        self._deadline = t0 + self.max_seconds
        for display, hive, sub in self.roots:
            prev = previous.roots.get(display) if previous is not None else None
            had_prev = previous is not None and display in previous.roots
            if self._stop or self._budget_exceeded():
                # out of budget: keep the previous state (unknown -> no events)
                snap.roots[display] = prev if had_prev else KeyNode(display.rsplit("\\", 1)[-1])
                continue
            try:
                handle = winreg.OpenKey(getattr(winreg, hive), sub, 0, self.access)
            except FileNotFoundError:
                snap.roots[display] = None
                st.missing_roots.append(display)
                continue
            except PermissionError:
                st.denied += 1
                snap.roots[display] = prev if (had_prev and prev is not None) else KeyNode(display.rsplit("\\", 1)[-1])
                continue
            except OSError as exc:
                st.errors.append(f"{display}: {exc}")
                snap.roots[display] = prev if (had_prev and prev is not None) else KeyNode(display.rsplit("\\", 1)[-1])
                continue
            try:
                info = winreg.QueryInfoKey(handle)
                name = display.rsplit("\\", 1)[-1]
                if prev is not None and prev.known:
                    snap.roots[display] = self._rescan(handle, prev, display, 0, info[2], info)
                else:
                    snap.roots[display] = self._scan(handle, name, display, 0, info[2], info)
            except OSError as exc:
                st.errors.append(f"{display}: {exc}")
                snap.roots[display] = prev if (had_prev and prev is not None) else KeyNode(display.rsplit("\\", 1)[-1])
            finally:
                handle.Close()
        st.seconds = time.perf_counter() - t0
        return snap

    # ------------------------------------------------------------ helpers
    def _budget_exceeded(self) -> bool:
        st = self._stats
        if st.keys >= self.max_keys:
            st.truncated = st.truncated or "max_keys"
            self._stop = True
        elif time.perf_counter() > self._deadline:
            st.truncated = st.truncated or "max_seconds"
            self._stop = True
        elif self.cancelled():
            st.truncated = st.truncated or "cancelled"
            self._stop = True
        return self._stop

    def _skip(self, path: str) -> bool:
        """True for sub-trees that are never walked (consistently in every snapshot)."""
        if path.lower() in self._root_paths:
            return True  # scanned as its own root
        if self.exclude is not None and self.exclude.search(path):
            self._stats.excluded += 1
            return True
        if self.noise is not None and self.noise.search(path):
            self._stats.skipped_noise += 1
            return True
        return False

    def _read_values(self, handle, count: int) -> Optional[tuple]:
        out = []
        fmt, mb, mt = format_value, self.max_binary, self.max_text
        for index in range(min(count, MAX_VALUES_PER_KEY)):
            try:
                name, data, vtype = winreg.EnumValue(handle, index)
            except OSError:
                break
            out.append((name, vtype, fmt(vtype, data, mb, mt)))
        self._stats.values += len(out)
        return tuple(out)

    def _open(self, parent, name: str):
        """Open a sub-key; returns handle, ``None`` (gone) or ``False`` (denied/unreadable)."""
        try:
            return winreg.OpenKey(parent, name, 0, self.access)
        except FileNotFoundError:
            return None
        except OSError:
            self._stats.denied += 1
            return False

    # ---------------------------------------------------------- full scan
    def _scan(self, handle, name: str, path: str, depth: int, lwt: int, info=None) -> KeyNode:
        st = self._stats
        st.keys += 1
        if (st.keys & 511) == 0:
            self._budget_exceeded()
        try:
            info = info or winreg.QueryInfoKey(handle)
        except OSError:
            return KeyNode(name, lwt)
        values = self._read_values(handle, info[1]) if info[1] else ()
        if depth >= self.max_depth or self._stop:
            return KeyNode(name, lwt, values, None)
        if not info[0]:
            return KeyNode(name, lwt, values, _EMPTY)
        children: dict[str, KeyNode] = {}
        partial = False
        for cname, clwt in self._enum.subkeys(handle):
            cpath = path + "\\" + cname
            if self._skip(cpath):
                continue
            if self._stop:
                partial = True
                break
            low = cname.lower()
            child = self._open(handle, cname)
            if child is None:
                continue
            if child is False:
                children[low] = KeyNode(cname, clwt)  # exists but unreadable
                continue
            try:
                children[low] = self._scan(child, cname, cpath, depth + 1, clwt)
            except OSError:
                children[low] = KeyNode(cname, clwt)
            finally:
                child.Close()
        return KeyNode(name, lwt, values, children or _EMPTY, partial)

    # --------------------------------------------------- incremental scan
    def _rescan(self, handle, prev: KeyNode, path: str, depth: int, lwt: int, info=None) -> KeyNode:
        """Re-scan ``handle`` given its previous state; returns ``prev`` itself if nothing changed."""
        st = self._stats
        st.keys += 1
        if (st.keys & 511) == 0:
            self._budget_exceeded()
        if prev.values is not None and lwt and lwt == prev.lwt and self.trust_lastwrite:
            values = prev.values
            nsub = -1  # unknown, enumerate below
        else:
            try:
                info = info or winreg.QueryInfoKey(handle)
            except OSError:
                return prev
            values = self._read_values(handle, info[1]) if info[1] else ()
            if prev.values is not None and values == prev.values:
                values = prev.values
            nsub = info[0]
        if prev.children is None or depth >= self.max_depth or self._stop:
            # never enumerated before (or no budget left) -> do not enumerate now (no false "created")
            if values is prev.values and lwt == prev.lwt:
                return prev
            return KeyNode(prev.name, lwt, values, prev.children, prev.partial)
        prev_children = prev.children
        children: dict[str, KeyNode] = {}
        changed = values is not prev.values or lwt != prev.lwt
        matched = 0
        kids = self._enum.subkeys(handle) if nsub != 0 else []
        for cname, clwt in kids:
            low = cname.lower()
            old = prev_children.get(low)
            cpath = path + "\\" + cname
            if old is None:
                if prev.partial or self._skip(cpath):
                    continue
                changed = True
                child = self._open(handle, cname)
                if child is None:
                    continue
                if child is False or self._stop:
                    children[low] = KeyNode(cname, clwt)  # new but not scanned -> key_created only
                    if child:
                        child.Close()
                    continue
                try:
                    children[low] = self._scan(child, cname, cpath, depth + 1, clwt)
                except OSError:
                    children[low] = KeyNode(cname, clwt)
                finally:
                    child.Close()
                continue
            matched += 1
            if (self.trust_lastwrite and clwt and clwt == old.lwt and old.values is not None
                    and old.children is not None and not old.children):
                children[low] = old  # unchanged leaf: not even opened
                st.keys += 1
                st.reused += 1
                continue
            if not old.known or self._stop:
                children[low] = old  # unknown before (denied) or out of budget: keep as is
                continue
            child = self._open(handle, cname)
            if child is None:
                matched -= 1  # vanished between enumeration and open -> deleted
                changed = True
                continue
            if child is False:
                children[low] = old
                continue
            try:
                node = self._rescan(child, old, cpath, depth + 1, clwt)
            except OSError:
                node = old
            finally:
                child.Close()
            children[low] = node
            if node is not old:
                changed = True
        if matched != len(prev_children):
            changed = True  # some sub-keys were deleted
        if not changed:
            return prev
        return KeyNode(prev.name, lwt, values, children or _EMPTY, prev.partial)


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------


class DiffResult:
    def __init__(self) -> None:
        self.events: list[dict] = []
        self.truncated = False


def _ev(action: str, key: str, value_name: str = "", data="", old_data="", vtype: Optional[int] = None,
        lwt: int = 0) -> dict:
    return {"action": action, "key": key, "value_name": value_name, "data": data, "old_data": old_data,
            "type": vtype, "lwt": lwt}


def diff_snapshots(before: Snapshot, after: Snapshot, limit: int = 20000) -> DiffResult:
    """Compare two snapshots of the same scanner; returns event dicts.

    Event dict keys: ``action`` (key_created, key_deleted, value_set,
    value_modified, value_deleted), ``key`` (display path), ``value_name``,
    ``data``, ``old_data``, ``type`` (registry value type int or None), ``lwt``
    (FILETIME of the key, or of the parent for deletions).
    """
    res = DiffResult()
    order = list(after.roots.keys()) + [r for r in before.roots.keys() if r not in after.roots]
    for root in order:
        if len(res.events) >= limit:
            res.truncated = True
            break
        diff_nodes(root, before.roots.get(root), after.roots.get(root), res, limit,
                   root_level=True)
    return res


def diff_nodes(path: str, b: Optional[KeyNode], a: Optional[KeyNode], res: DiffResult, limit: int,
               parent_lwt: int = 0, root_level: bool = False) -> None:
    if b is a:
        return
    out = res.events
    if len(out) >= limit:
        res.truncated = True
        return
    if b is None:
        if a is not None:
            _emit_created(path, a, res, limit)
        return
    if a is None:
        _emit_deleted(path, b, res, limit, parent_lwt)
        return
    # values
    if b.values is not None and a.values is not None and b.values is not a.values:
        bv = {n.lower(): (n, t, d) for n, t, d in b.values}
        av = {n.lower(): (n, t, d) for n, t, d in a.values}
        for low, (n, t, d) in av.items():
            old = bv.get(low)
            if old is None:
                out.append(_ev("value_set", path, n, d, "", t, a.lwt))
            elif old[1] != t or old[2] != d:
                out.append(_ev("value_modified", path, n, d, old[2], t, a.lwt))
        for low, (n, t, d) in bv.items():
            if low not in av:
                out.append(_ev("value_deleted", path, n, "", d, t, a.lwt))
    # sub-keys
    bc, ac = b.children, a.children
    if bc is None or ac is None or bc is ac:
        return
    for low, an in ac.items():
        if len(out) >= limit:
            res.truncated = True
            return
        bn = bc.get(low)
        if bn is None:
            if not b.partial:
                _emit_created(path + "\\" + an.name, an, res, limit)
        elif bn is not an:
            diff_nodes(path + "\\" + an.name, bn, an, res, limit, a.lwt)
    if a.partial:
        return
    for low, bn in bc.items():
        if low not in ac:
            if len(out) >= limit:
                res.truncated = True
                return
            _emit_deleted(path + "\\" + bn.name, bn, res, limit, a.lwt)


def _emit_created(path: str, node: KeyNode, res: DiffResult, limit: int) -> None:
    stack = [(path, node)]
    out = res.events
    while stack:
        if len(out) >= limit:
            res.truncated = True
            return
        p, n = stack.pop()
        out.append(_ev("key_created", p, lwt=n.lwt))
        for name, vtype, data in n.values or ():
            out.append(_ev("value_set", p, name, data, "", vtype, n.lwt))
        if n.children:
            for child in sorted(n.children.values(), key=lambda c: c.name.lower(), reverse=True):
                stack.append((p + "\\" + child.name, child))


def _emit_deleted(path: str, node: KeyNode, res: DiffResult, limit: int, parent_lwt: int) -> None:
    stack = [(path, node)]
    out = res.events
    while stack:
        if len(out) >= limit:
            res.truncated = True
            return
        p, n = stack.pop()
        out.append(_ev("key_deleted", p, lwt=parent_lwt))
        if n.children:
            for child in sorted(n.children.values(), key=lambda c: c.name.lower(), reverse=True):
                stack.append((p + "\\" + child.name, child))


def action_class(action: str) -> str:
    return "set" if action in ("value_set", "value_modified") else action


def union_events(*event_lists: Iterable[dict]) -> list[dict]:
    """De-duplicated union; the first occurrence of (action class, key, value) wins."""
    seen: set = set()
    out: list[dict] = []
    for events in event_lists:
        for ev in events:
            ident = (action_class(ev["action"]), ev["key"].lower(), (ev.get("value_name") or "").lower())
            if ident in seen:
                continue
            seen.add(ident)
            out.append(ev)
    return out


def combine_diffs(before: Snapshot, after_alive: Optional[Snapshot], after_final: Optional[Snapshot],
                  limit: int = 20000) -> tuple[list[dict], bool, dict]:
    """Union of before->after_alive and before->after_final (+ deletions of transient keys/values).

    ``after_final`` (taken after the kill) wins on conflicts; changes only seen
    while the tree was alive are kept, and keys/values that existed only
    transiently additionally get their deletion event (after_alive->after_final).
    Returns ``(events, truncated, per-diff counts)``.
    """
    lists = []
    counts = {}
    truncated = False
    if after_final is not None:
        d = diff_snapshots(before, after_final, limit)
        lists.append(d.events)
        counts["before_vs_final"] = len(d.events)
        truncated |= d.truncated
    if after_alive is not None:
        d = diff_snapshots(before, after_alive, limit)
        lists.append(d.events)
        counts["before_vs_alive"] = len(d.events)
        truncated |= d.truncated
        if after_final is not None:
            d = diff_snapshots(after_alive, after_final, limit)
            gone = [e for e in d.events if e["action"] in ("key_deleted", "value_deleted")]
            lists.append(gone)
            counts["alive_vs_final_deletions"] = len(gone)
            truncated |= d.truncated
    return union_events(*lists), truncated, counts


def compile_patterns(patterns: Iterable[str]) -> Optional[re.Pattern]:
    """Combine regular expressions into one case-insensitive pattern (invalid ones are escaped)."""
    parts = []
    for pat in patterns or ():
        if not pat:
            continue
        pat = str(pat)
        try:
            re.compile(pat)
        except re.error:
            pat = re.escape(pat)
        parts.append(f"(?:{pat})")
    if not parts:
        return None
    return re.compile("|".join(parts), re.IGNORECASE)
