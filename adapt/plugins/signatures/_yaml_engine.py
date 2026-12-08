"""YAML behaviour signature engine (parser, validator, field index, matcher).

Format: see ``docs/PLUGIN_DEVELOPMENT.md`` section 5 and the header comment of the bundled
packs in ``adapt/resources/signatures/``. Semantics implemented here:

* a condition tests one ``field``; its operators (``equals``, ``contains``, ``startswith``,
  ``endswith``, ``regex`` - case-insensitive) must all match the *same* value; a list value
  means "any of";
* ``exclude:`` (mapping or list of mappings, same operators) drops a matching value; an
  exclude block may set ``field:`` to test another attribute of the same event
  (``registry.*`` / ``process.*`` siblings);
* ``action:`` filters registry / file events; ``min_count: N`` requires N distinct matching
  values; ``include_noise`` (signature or condition level) also tests noise/whitelisted data;
* ``match: any | all`` combines the conditions; an optional signature-level ``min_count``
  requires N distinct matching values over all satisfied conditions.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Callable, Iterable, Optional

from adapt.plugins.signatures import _sigcommon as C

log = logging.getLogger("adapt.plugin.yaml_signatures")

OPERATORS = ("equals", "contains", "startswith", "endswith", "regex")
REGISTRY_ACTIONS = ("key_created", "key_deleted", "value_set", "value_modified", "value_deleted", "renamed")
FILE_ACTIONS = ("created", "modified", "deleted", "renamed")
IOC_TYPES = ("url", "domain", "ip", "email", "mutex", "file_path", "registry_key", "user_agent", "md5", "sha1",
             "sha256", "pipe", "service", "scheduled_task", "command", "pdb_path", "crypto_wallet", "ja3")
PROCESS_FIELDS = ("process.image", "process.name", "process.command_line", "process.parent_image")
REGISTRY_FIELDS = ("registry.key", "registry.value_name", "registry.data", "registry.path")
NETWORK_FIELDS = ("network.domain", "network.ip", "network.port", "network.url", "network.user_agent",
                  "network.ja3")
FIELDS = PROCESS_FIELDS + ("command",) + REGISTRY_FIELDS + ("file.path",) + NETWORK_FIELDS + (
    "string", "import", "api", "yara")
FIELD_ALIASES = {"mutex": "ioc.mutex", "pipe": "ioc.pipe"}
SIBLINGS = {f: PROCESS_FIELDS for f in PROCESS_FIELDS}
SIBLINGS.update({f: REGISTRY_FIELDS for f in REGISTRY_FIELDS})
CONDITION_KEYS = set(OPERATORS) | {"field", "exclude", "action", "min_count", "include_noise", "comment",
                                   "description"}
EXCLUDE_KEYS = set(OPERATORS) | {"field", "comment"}
SIGNATURE_KEYS = {"id", "name", "description", "severity", "category", "mitre", "match", "conditions",
                  "include_noise", "min_count", "enabled", "author", "references", "tags", "version", "comment",
                  "false_positives", "date", "modified", "status"}
MITRE_RE = re.compile(r"^(T\d{4}(\.\d{3})?|TA\d{4})$")
MAX_FACET_CHARS = 262144
PREFILTER_MIN_ITEMS = 2000
_UNSAFE_PREFILTER = re.compile(r"\(\?[=!<]|\\[AZz]|\(\?[a-zA-Z]*s")
# Registry locations that stay relevant although the whitelist calls them noise - when the sample's own
# process tree wrote them. Single source of truth: the correlation post-processor's helper module.
from adapt.plugins.post._common import SECURITY_RELEVANT_REG  # noqa: E402


class SignatureError(ValueError):
    """A signature (or one of its conditions) is invalid."""


# =========================================================================== compile
def _values(op: str, raw: Any, where: str) -> list[str]:
    items = raw if isinstance(raw, list) else [raw]
    if not items:
        raise SignatureError(f"{where}: '{op}' has an empty list")
    out = []
    for item in items:
        if isinstance(item, bool) or item is None or isinstance(item, (dict, list)):
            raise SignatureError(f"{where}: '{op}' value {item!r} must be a string (quote it)")
        s = str(item)
        if s == "":
            raise SignatureError(f"{where}: '{op}' value must not be empty")
        out.append(s)
    return out


class Matcher:
    """AND of operators; each operator is an OR of values."""

    __slots__ = ("ops",)

    def __init__(self, spec: dict, where: str):
        self.ops: list[tuple[str, list]] = []
        for op in OPERATORS:
            if op not in spec:
                continue
            values = _values(op, spec[op], where)
            if op == "regex":
                compiled = []
                for pattern in values:
                    try:
                        rx = re.compile(pattern, re.IGNORECASE)
                    except re.error as exc:
                        raise SignatureError(f"{where}: invalid regex {pattern!r}: {exc}") from None
                    multi = None
                    if not _UNSAFE_PREFILTER.search(pattern):
                        try:
                            multi = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
                        except re.error:
                            multi = None
                    compiled.append((rx, multi))
                self.ops.append((op, compiled))
            else:
                self.ops.append((op, [v.lower() for v in values]))
        if not self.ops:
            raise SignatureError(f"{where}: needs at least one operator ({', '.join(OPERATORS)})")

    @staticmethod
    def _test(op: str, values: list, raw: str, low: str) -> Optional[int]:
        if op == "equals":
            return 0 if low in values else None
        if op == "contains":
            best = None
            for v in values:
                pos = low.find(v)
                if pos >= 0 and (best is None or pos < best):
                    best = pos
            return best
        if op == "startswith":
            return 0 if low.startswith(tuple(values)) else None
        if op == "endswith":
            return len(low) - 1 if low.endswith(tuple(values)) else None
        for rx, _multi in values:  # regex
            m = rx.search(raw)
            if m:
                return m.start()
        return None

    def match(self, raw: str, low: str, ops: Optional[list] = None) -> Optional[int]:
        """Match position (for evidence snippets) when every operator matches, else ``None``."""
        pos = None
        for op, values in ops if ops is not None else self.ops:
            p = self._test(op, values, raw, low)
            if p is None:
                return None
            if pos is None and op in ("contains", "regex"):
                pos = p
        return pos or 0

    def narrow(self, blob: str) -> Optional[list]:
        """Operators reduced to values that can occur in ``blob``; ``None`` = cannot match."""
        narrowed = []
        for op, values in self.ops:
            if op == "regex":
                keep = [(rx, multi) for rx, multi in values if multi is None or multi.search(blob)]
            elif op == "equals":
                keep = [v for v in values if f"\n{v}\n" in blob]
            elif op == "startswith":
                keep = [v for v in values if f"\n{v}" in blob]
            elif op == "endswith":
                keep = [v for v in values if f"{v}\n" in blob]
            else:
                keep = [v for v in values if v in blob]
            if not keep:
                return None
            narrowed.append((op, keep))
        return narrowed


class ExcludeBlock:
    __slots__ = ("matcher", "field")

    def __init__(self, spec: Any, cond_field: str, where: str):
        if not isinstance(spec, dict):
            raise SignatureError(f"{where}: exclude must be a mapping or a list of mappings")
        unknown = set(spec) - EXCLUDE_KEYS
        if unknown:
            raise SignatureError(f"{where}: unknown exclude key(s) {sorted(unknown)}")
        field = spec.get("field")
        if field is not None:
            field = FIELD_ALIASES.get(str(field).strip().lower(), str(field).strip().lower())
            if field != cond_field and field not in SIBLINGS.get(cond_field, ()):
                allowed = [f for f in SIBLINGS.get(cond_field, ()) if f != cond_field]
                raise SignatureError(f"{where}: exclude field '{field}' is not an attribute of the same event "
                                     f"as '{cond_field}'" + (f" (allowed: {', '.join(allowed)})" if allowed else ""))
            if field == cond_field:
                field = None
        self.field = field
        self.matcher = Matcher({k: v for k, v in spec.items() if k in OPERATORS}, where + " exclude")


def _bool(value: Any, key: str, where: str) -> bool:
    if not isinstance(value, bool):
        raise SignatureError(f"{where}: '{key}' must be true or false")
    return value


def _count(value: Any, key: str, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise SignatureError(f"{where}: '{key}' must be an integer >= 1")
    return value


class Condition:
    __slots__ = ("field", "matcher", "excludes", "actions", "min_count", "include_noise")

    def __init__(self, spec: Any, index: int, notes: list[str]):
        where = f"condition {index + 1}"
        if not isinstance(spec, dict):
            raise SignatureError(f"{where}: must be a mapping")
        unknown = set(spec) - CONDITION_KEYS
        if unknown:
            raise SignatureError(f"{where}: unknown key(s) {sorted(unknown)}")
        raw_field = spec.get("field")
        if not isinstance(raw_field, str) or not raw_field.strip():
            raise SignatureError(f"{where}: 'field' is required")
        field = raw_field.strip().lower()
        field = FIELD_ALIASES.get(field, field)
        if field.startswith("ioc."):
            ioc_type = field[4:]
            if not re.fullmatch(r"[a-z0-9_]+", ioc_type or ""):
                raise SignatureError(f"{where}: invalid IOC field '{raw_field}'")
            if ioc_type not in IOC_TYPES:
                notes.append(f"field '{raw_field}' is not a standard IOC type")
        elif field not in FIELDS:
            raise SignatureError(f"{where}: unknown field '{raw_field}' (valid: {', '.join(FIELDS)}, "
                                 f"ioc.<type>, mutex, pipe)")
        self.field = field
        self.matcher = Matcher(spec, where)
        excl = spec.get("exclude")
        if excl is None:
            self.excludes: list[ExcludeBlock] = []
        else:
            blocks = excl if isinstance(excl, list) else [excl]
            if not blocks:
                raise SignatureError(f"{where}: exclude must not be empty")
            self.excludes = [ExcludeBlock(b, field, where) for b in blocks]
        self.actions: Optional[set[str]] = None
        if "action" in spec:
            if field in REGISTRY_FIELDS:
                allowed = REGISTRY_ACTIONS
            elif field == "file.path":
                allowed = FILE_ACTIONS
            else:
                raise SignatureError(f"{where}: 'action' is only valid for registry.* and file.path")
            acts = {a.lower().strip() for a in _values("action", spec["action"], where)}
            bad = sorted(acts - set(allowed))
            if bad:
                raise SignatureError(f"{where}: unknown action(s) {bad} (valid: {', '.join(allowed)})")
            self.actions = acts
        self.min_count = _count(spec["min_count"], "min_count", where) if "min_count" in spec else 1
        self.include_noise = _bool(spec["include_noise"], "include_noise", where) if "include_noise" in spec else None

    # ------------------------------------------------------------------ matching
    def find(self, index: "FieldIndex", include_noise: bool, cap: int) -> list[tuple[str, str]]:
        """Distinct matching items as ``(key, evidence)``; at most ``cap`` entries."""
        items, blob = index.items(self.field)
        if not items:
            return []
        ops = None
        if blob is not None:
            ops = self.matcher.narrow(blob)
            if ops is None:
                return []
        noise_ok = include_noise if self.include_noise is None else self.include_noise
        found: dict[str, str] = {}
        for item in items:
            if item.noise and not noise_ok:
                continue
            if item.key in found:
                continue
            if self.actions is not None and not (item.actions & self.actions):
                continue
            for raw, low in item.facets:
                pos = self.matcher.match(raw, low, ops)
                if pos is None:
                    continue
                if self._excluded(item, raw, low):
                    continue
                found[item.key] = item.display or C.snippet(raw, pos)
                break
            if len(found) >= cap:
                break
        return list(found.items())

    def _excluded(self, item: "Item", raw: str, low: str) -> bool:
        for block in self.excludes:
            if block.field is None:
                if block.matcher.match(raw, low) is not None:
                    return True
            else:
                for s_raw, s_low in item.siblings.get(block.field, ()):
                    if block.matcher.match(s_raw, s_low) is not None:
                        return True
        return False


class CompiledSignature:
    __slots__ = ("id", "name", "description", "severity", "category", "mitre", "match", "conditions",
                 "include_noise", "min_count", "enabled", "file", "label")

    def __init__(self, sid: str, file: str = "", label: str = ""):
        self.id = sid
        self.name = ""
        self.description = ""
        self.severity = 5
        self.category = ""
        self.mitre: list[str] = []
        self.match = "any"
        self.conditions: list[Condition] = []
        self.include_noise = False
        self.min_count = 0
        self.enabled = True
        self.file = file
        self.label = label

    def evaluate(self, index: "FieldIndex", max_evidence: int = C.MAX_EVIDENCE) -> Optional[list[str]]:
        """Evidence list when the signature fires, else ``None``."""
        if not self.enabled or not self.conditions:
            return None
        satisfied: list[list[tuple[str, str]]] = []
        for cond in self.conditions:
            cap = max(cond.min_count, self.min_count or 0, max_evidence, 1)
            matches = cond.find(index, self.include_noise, cap)
            if len(matches) >= cond.min_count and matches:
                satisfied.append(matches)
            elif self.match == "all":
                return None
        if not satisfied:
            return None
        if self.min_count:
            keys = {(k) for matches in satisfied for k, _ in matches}
            if len(keys) < self.min_count:
                return None
        return C.evidence_list((ev for matches in satisfied for _, ev in matches), limit=max_evidence)


def compile_signature(entry: Any, file: str = "", label: str = "",
                      notes: Optional[list[str]] = None) -> CompiledSignature:
    """Validate one signature mapping; raises :class:`SignatureError`."""
    notes = notes if notes is not None else []
    if not isinstance(entry, dict):
        raise SignatureError("signature must be a mapping")
    sid = entry.get("id")
    if isinstance(sid, bool) or not isinstance(sid, (str, int)) or not str(sid).strip():
        raise SignatureError("'id' is required")
    sig = CompiledSignature(str(sid).strip(), file, label)
    if "enabled" in entry:
        sig.enabled = _bool(entry["enabled"], "enabled", "signature")
        if not sig.enabled:
            return sig  # disabling stub: only the id matters
    name = entry.get("name")
    if not isinstance(name, str) or not name.strip():
        raise SignatureError("'name' is required")
    sig.name = name.strip()
    desc = entry.get("description", "")
    if desc is not None and not isinstance(desc, str):
        raise SignatureError("'description' must be a string")
    sig.description = (desc or "").strip()
    sev = entry.get("severity")
    if isinstance(sev, str) and sev.strip().isdigit():
        sev = int(sev.strip())
    if isinstance(sev, float) and sev.is_integer():
        sev = int(sev)
    if isinstance(sev, bool) or not isinstance(sev, int) or not 1 <= sev <= 10:
        raise SignatureError(f"'severity' must be an integer 1..10 (got {entry.get('severity')!r})")
    sig.severity = sev
    cat = entry.get("category", "")
    if cat is not None and not isinstance(cat, str):
        raise SignatureError("'category' must be a string")
    sig.category = (cat or "").strip()
    mitre = []
    for tid in C.as_list(entry.get("mitre")):
        t = str(tid).strip().upper()
        if not MITRE_RE.match(t):
            raise SignatureError(f"invalid MITRE ATT&CK id {tid!r} (expected e.g. T1547.001)")
        if t not in mitre:
            mitre.append(t)
    sig.mitre = mitre
    match = str(entry.get("match", "any") or "any").strip().lower()
    if match not in ("any", "all"):
        raise SignatureError("'match' must be 'any' or 'all'")
    sig.match = match
    if "include_noise" in entry:
        sig.include_noise = _bool(entry["include_noise"], "include_noise", "signature")
    if "min_count" in entry:
        sig.min_count = _count(entry["min_count"], "min_count", "signature")
    conds = entry.get("conditions")
    if not isinstance(conds, list) or not conds:
        raise SignatureError("'conditions' must be a non-empty list")
    sig.conditions = [Condition(c, i, notes) for i, c in enumerate(conds)]
    unknown = sorted(set(entry) - SIGNATURE_KEYS)
    if unknown:
        notes.append(f"unknown key(s) {unknown} ignored")
    return sig


# =========================================================================== field index
class Item:
    __slots__ = ("key", "facets", "display", "noise", "actions", "siblings")

    def __init__(self, key: str, facets: Iterable[Any], display: str = "", noise: bool = False,
                 actions: Iterable[str] = (), siblings: Optional[dict] = None):
        self.key = key
        seen = set()
        fac = []
        for f in facets:
            s = C.text(f)
            if not s or s in seen:
                continue
            seen.add(s)
            s = s[:MAX_FACET_CHARS]
            fac.append((s, s.lower()))
        self.facets = fac
        self.display = display
        self.noise = noise
        self.actions = set(actions)
        self.siblings = siblings or {}


def _pairs(*values: Any) -> list[tuple[str, str]]:
    out = []
    for v in values:
        s = C.text(v)[:MAX_FACET_CHARS]
        if s:
            out.append((s, s.lower()))
    return out


class FieldIndex:
    """Lazily built, per-evaluation view of the report for each signature field."""

    def __init__(self, report, shared: Optional[dict] = None, whitelist=None, harness_cmd: str = "",
                 max_values: int = 100000):
        self.report = report
        self.shared = shared or {}
        self.wl = whitelist
        self.harness = harness_cmd
        self.max_values = max(100, int(max_values or 100000))
        self._cache: dict[str, tuple[list[Item], Optional[str]]] = {}
        self._tree = C.tree_pids(report)
        self._others = C.other_pids(report)

    # --------------------------------------------------------------- helpers
    def _wl(self, method: str, value: str) -> bool:
        if self.wl is None or not value:
            return False
        try:
            return bool(getattr(self.wl, method)(value))
        except Exception:
            return False

    def items(self, field: str) -> tuple[list[Item], Optional[str]]:
        cached = self._cache.get(field)
        if cached is None:
            try:
                built = self._build(field)
            except Exception as exc:  # never let one broken source kill the engine
                log.warning("Signature field %s could not be built: %s", field, exc)
                built = []
            built = built[: self.max_values]
            blob = None
            if len(built) > PREFILTER_MIN_ITEMS:
                blob = "\n" + "\n".join(low for it in built for _, low in it.facets) + "\n"
            cached = (built, blob)
            self._cache[field] = cached
        return cached

    @staticmethod
    def _merge(items: list[Item]) -> list[Item]:
        """Merge items with the same key (noise only if every source says so)."""
        out: dict[str, Item] = {}
        for it in items:
            prev = out.get(it.key)
            if prev is None:
                out[it.key] = it
                continue
            if prev.noise and not it.noise:
                it.facets = it.facets + [f for f in prev.facets if f not in it.facets]
                out[it.key] = it
            else:
                prev.noise = prev.noise and it.noise
                prev.facets = prev.facets + [f for f in it.facets if f not in prev.facets]
        return list(out.values())

    def _build(self, field: str) -> list[Item]:
        if field in PROCESS_FIELDS:
            return self._processes(field)
        if field == "command":
            return self._commands()
        if field in REGISTRY_FIELDS:
            return self._registry(field)
        if field == "file.path":
            return self._files()
        if field in NETWORK_FIELDS:
            return self._merge(getattr(self, "_net_" + field.split(".", 1)[1])())
        if field.startswith("ioc."):
            return self._iocs(field[4:])
        if field == "string":
            return [Item(s.lower(), [s]) for s in C.collect_strings(self.report, self.shared, self.max_values)]
        if field == "import":
            return self._merge([Item(func.lower(), [func, f"{dll}!{func}"], display=f"{dll}!{func}" if dll else func)
                                for dll, func in C.pe_imports(self.report)])
        if field == "api":
            counts, display, _calls = C.api_info(self.report)
            trace = self.report.dynamic.get("api_trace") if isinstance(self.report.dynamic, dict) else {}
            raw_names = list((trace.get("summary") or {}).keys()) if isinstance(trace, dict) and isinstance(
                trace.get("summary"), dict) else []
            items = [Item(C.canonical_api(n), [n, C.strip_module(n), C._AW_RE.sub("", C.strip_module(n))],
                          display=f"{C.strip_module(n)} ({counts.get(C.canonical_api(n), 1)} call(s))")
                     for n in raw_names if C.canonical_api(n)]
            for canon, name in display.items():
                items.append(Item(canon, [name, C._AW_RE.sub("", name)],
                                  display=f"{name} ({counts.get(canon, 1)} call(s))"))
            return self._merge(items)
        if field == "yara":
            return self._yara()
        return []

    # --------------------------------------------------------------- processes
    def _processes(self, field: str) -> list[Item]:
        out = []
        by_pid = {p.pid: p for p in self.report.processes if p.pid}
        for p in self.report.processes:
            in_tree = p.in_tree or p.is_root
            noise = not in_tree or (not p.is_root and self._wl("process", p.image or p.name))
            harness = p.is_root and self.harness and C.norm_cmd(p.command_line) == self.harness
            parent = p.parent_image or (by_pid[p.ppid].image if p.ppid in by_pid and by_pid[p.ppid] is not p else "")
            siblings = {"process.image": _pairs(p.image), "process.name": _pairs(p.name),
                        "process.command_line": _pairs(p.command_line),
                        "process.parent_image": _pairs(parent) if not p.is_root else []}
            if field == "process.image":
                value, display = p.image, ""
            elif field == "process.name":
                value, display = p.name or C.basename(p.image), ""
            elif field == "process.command_line":
                value, display = p.command_line, ""
                noise = noise or bool(harness)
            else:
                if p.is_root:
                    continue  # the root's parent is ADAPT itself
                value = parent
                display = C.truncate(f"{parent} -> {p.image or p.name}") if parent else ""
            if not C.text(value):
                continue
            key = (f"{C.text(value).lower()}|{(p.image or p.name).lower()}" if field == "process.parent_image"
                   else C.text(value).lower())
            out.append(Item(key, [value], display=display, noise=noise, siblings=siblings))
        return self._merge(out)

    def _commands(self) -> list[Item]:
        out = []
        for cmd in self.report.commands:
            noise = bool(self.harness) and C.norm_cmd(cmd.command) == self.harness
            if cmd.pid and cmd.pid not in self._tree and cmd.pid in self._others:
                noise = True
            key = C.text(cmd.command).strip().lower() or C.text(cmd.decoded).strip().lower()
            if not key:
                continue
            out.append(Item(key, [cmd.command, cmd.decoded], noise=noise))
        return self._merge(out)

    # --------------------------------------------------------------- registry / files
    def _registry(self, field: str) -> list[Item]:
        out = []
        for ev in self.report.registry:
            full = ev.full_path
            attributed = bool(getattr(ev, "attributed", False) or (ev.pid and ev.pid in self._tree))
            listed = self._wl("registry_noise", ev.key) or self._wl("registry_noise", full)
            noise = bool(ev.noise) or (listed and not (attributed and SECURITY_RELEVANT_REG.search(full or "")))
            value = {"registry.key": ev.key, "registry.value_name": ev.value_name, "registry.data": ev.data,
                     "registry.path": full}[field]
            if not C.text(value):
                continue
            siblings = {"registry.key": _pairs(ev.key), "registry.value_name": _pairs(ev.value_name),
                        "registry.data": _pairs(ev.data), "registry.path": _pairs(full)}
            display = f"{full} = {C.text(ev.data)}" if C.text(ev.data) else full
            key = f"{ev.action}|{full.lower()}|{C.text(ev.data).lower()}"
            out.append(Item(key, [value], display=C.truncate(display), noise=noise,
                            actions=C.text(ev.action).lower().split("+"), siblings=siblings))
        return out

    def _files(self) -> list[Item]:
        out = []
        for ev in self.report.files:
            noise = bool(ev.noise) or (self._wl("file_noise", ev.path) and
                                       (not ev.new_path or self._wl("file_noise", ev.new_path)))
            display = f"{ev.path} -> {ev.new_path}" if ev.new_path else ""
            key = f"{C.text(ev.path).lower()}|{C.text(ev.new_path).lower()}"
            out.append(Item(key, [ev.path, ev.new_path], display=C.truncate(display) if display else "",
                            noise=noise, actions=C.text(ev.action).lower().split("+")))
        return out

    # --------------------------------------------------------------- network
    def _net_flag(self, obj) -> bool:
        return bool(getattr(obj, "whitelisted", False) or getattr(obj, "noise", False))

    def _net_domain(self) -> list[Item]:
        net = self.report.network
        out = []
        for rec in net.dns:
            out.append(Item(rec.query.lower(), [rec.query], noise=self._net_flag(rec) or self._wl("domain", rec.query)))
        for req in net.http:
            host = C.text(req.host).split(":")[0] if req.host and req.host.count(":") == 1 else C.text(req.host)
            if host:
                out.append(Item(host.lower(), [host], noise=self._net_flag(req) or self._wl("domain", host)))
        for sess in net.tls:
            if sess.sni:
                out.append(Item(sess.sni.lower(), [sess.sni], noise=self._net_flag(sess) or self._wl("domain", sess.sni)))
        for conn in net.connections:
            if conn.domain:
                out.append(Item(conn.domain.lower(), [conn.domain],
                                noise=self._net_flag(conn) or self._wl("domain", conn.domain)))
        return out

    def _net_ip(self) -> list[Item]:
        net = self.report.network
        out = []
        for obj in list(net.connections) + list(net.http) + list(net.tls):
            ip = C.text(getattr(obj, "dst_ip", ""))
            if ip:
                out.append(Item(ip.lower(), [ip], noise=self._net_flag(obj) or self._wl("ip", ip)))
        return out

    def _net_port(self) -> list[Item]:
        out = []
        for conn in self.report.network.connections:
            if not conn.dst_port:
                continue
            port = str(conn.dst_port)
            out.append(Item(port, [port], display=f"{conn.dst_ip}:{port} ({conn.protocol})",
                            noise=self._net_flag(conn) or self._wl("ip", conn.dst_ip)))
        return out

    def _net_url(self) -> list[Item]:
        return [Item(r.url.lower(), [r.url], noise=self._net_flag(r) or self._wl("url", r.url))
                for r in self.report.network.http if r.url]

    def _net_user_agent(self) -> list[Item]:
        return [Item(r.user_agent.lower(), [r.user_agent],
                     noise=self._net_flag(r) or self._wl("domain", C.text(r.host).split(":")[0]))
                for r in self.report.network.http if r.user_agent]

    def _net_ja3(self) -> list[Item]:
        return [Item(s.ja3.lower(), [s.ja3], display=f"{s.ja3} ({s.sni or s.dst_ip})",
                     noise=self._net_flag(s) or self._wl("domain", s.sni) or self._wl("ip", s.dst_ip))
                for s in self.report.network.tls if getattr(s, "ja3", "")]

    # --------------------------------------------------------------- iocs / yara
    def _iocs(self, ioc_type: str) -> list[Item]:
        out = []
        check = {"domain": "domain", "ip": "ip", "url": "url"}.get(ioc_type)
        for ioc in self.report.iocs:
            if C.text(ioc.type).lower() != ioc_type or not ioc.value:
                continue
            noise = bool(ioc.whitelisted) or (check is not None and self._wl(check, ioc.value))
            out.append(Item(ioc.value.lower(), [ioc.value], noise=noise))
        return self._merge(out)

    def _yara(self) -> list[Item]:
        out = []
        static = self.report.static if isinstance(self.report.static, dict) else {}
        scan = static.get("yara_scan") if isinstance(static.get("yara_scan"), dict) else {}
        for m in scan.get("matches") or []:
            rule = m.get("rule") if isinstance(m, dict) else m
            if C.text(rule):
                out.append(Item(C.text(rule).lower(), [rule]))
        dropped = self.report.dynamic.get("dropped_files") if isinstance(self.report.dynamic, dict) else None
        for entry in dropped if isinstance(dropped, list) else []:
            if not isinstance(entry, dict):
                continue
            for m in entry.get("yara") or []:
                rule = m.get("rule") if isinstance(m, dict) else m
                if C.text(rule):
                    out.append(Item(C.text(rule).lower(), [rule],
                                    display=f"{rule} (dropped file {C.basename(entry.get('path', ''))})"))
        return self._merge(out)


def evaluate_all(signatures: Iterable[CompiledSignature], index: FieldIndex, max_evidence: int,
                 cancelled: Callable[[], bool] = lambda: False):
    """Yield ``(signature, evidence)`` for every firing signature."""
    for sig in signatures:
        if cancelled():
            break
        try:
            evidence = sig.evaluate(index, max_evidence)
        except Exception as exc:  # pragma: no cover - defensive
            log.warning("YAML signature %s failed: %s", sig.id, exc)
            continue
        if evidence is not None:
            yield sig, evidence
