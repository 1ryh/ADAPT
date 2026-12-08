"""Shared helpers of the built-in rule generators (``yara_rules``, ``sigma_rules``, ``snort_rules``).

Not a plugin module (the loader skips modules whose name starts with ``_``).
Everything here works from ``ctx.report`` alone, so rules can be regenerated
later from a saved ``report.json`` (``python -m adapt rules report.json``).

Main entry points
-----------------
* :func:`setting` - global ``rules.*`` settings with the documented defaults.
* :func:`is_common_string` - boilerplate filter backed by
  ``resources/whitelists/common_strings.txt`` (exact, case-insensitive match of
  the trimmed string, plus a few code-level patterns, see the file header).
* :func:`usable_domain` / :func:`usable_ip` / :func:`usable_url` - only
  public, non-local, non-whitelisted indicators end up in rules.
* :func:`prefer_attributed` / :func:`network_view` - drop noise and prefer
  observations attributed to the sample's process tree (observations of other
  known processes - background activity of the host - are never used).
* :func:`mentioned_by_sample` - links PID-less file / registry events to the
  sample when it names them (sample bytes, decoded script layers, command lines
  of its process tree, static strings), so rules built without attribution do not
  describe background activity of the host.
* :func:`dropped_files`, :func:`agnostic_path`, :func:`attack_tags`,
  :func:`script_snippets` - data shared by several generators.
"""

from __future__ import annotations

import bisect
import datetime as _dt
import hashlib
import math
import re
import threading
import weakref
from pathlib import Path, PureWindowsPath
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from adapt.core import paths
from adapt.core.utils import identifier, is_ip, is_public_ip, user_agnostic_path

from adapt.plugins.rules import _mitre

GENERATOR = "ADAPT"

#: documented defaults of the ``rules`` configuration section
DEFAULTS: dict[str, Any] = {
    "author": "ADAPT automated analysis",
    "reference": "",
    "tlp": "TLP:CLEAR",
    "yara.max_strings": 25,
    "yara.min_string_length": 6,
    "yara.validate": True,
    "sigma.status": "experimental",
    "sigma.level": "high",
    "sigma.validate": True,
    "snort.version": "both",
    "snort.sid_base": 1000000,
    "snort.classtype": "trojan-activity",
    "snort.include_ip_rules": True,
}

_MISSING = object()


# --------------------------------------------------------------------------
# settings / option parsing
# --------------------------------------------------------------------------


def setting(ctx: Any, key: str, default: Any = _MISSING) -> Any:
    """Return the global rule setting ``rules.<key>`` (documented default when unset/empty)."""
    fallback = DEFAULTS.get(key) if default is _MISSING else default
    try:
        value = ctx.config.get(f"rules.{key}", None)
    except Exception:  # pragma: no cover - defensive (foreign config objects)
        value = None
    if value is None:
        return fallback
    if isinstance(value, str) and not value.strip() and fallback not in (None, ""):
        return fallback
    return value


def as_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on", "y", "enabled"):
        return True
    if text in ("0", "false", "no", "off", "n", "disabled", "none", ""):
        return False
    return default


def as_int(value: Any, default: int, minimum: Optional[int] = None, maximum: Optional[int] = None) -> int:
    try:
        result = int(float(value))
    except (TypeError, ValueError):
        result = default
    if minimum is not None:
        result = max(minimum, result)
    if maximum is not None:
        result = min(maximum, result)
    return result


def as_float(value: Any, default: float, minimum: Optional[float] = None, maximum: Optional[float] = None) -> float:
    try:
        result = float(value)
        if math.isnan(result):
            raise ValueError
    except (TypeError, ValueError):
        result = default
    if minimum is not None:
        result = max(minimum, result)
    if maximum is not None:
        result = min(maximum, result)
    return result


def as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [v.strip() for v in re.split(r"[,;\n]", value) if v.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value)]


def opt_bool(plugin: Any, key: str, default: bool) -> bool:
    return as_bool(plugin.opt(key, default), default)


def opt_int(plugin: Any, key: str, default: int, minimum: Optional[int] = None,
            maximum: Optional[int] = None) -> int:
    return as_int(plugin.opt(key, default), default, minimum, maximum)


def opt_float(plugin: Any, key: str, default: float, minimum: Optional[float] = None,
              maximum: Optional[float] = None) -> float:
    return as_float(plugin.opt(key, default), default, minimum, maximum)


def warn(ctx: Any, plugin: Any, message: str) -> None:
    """Log a warning and record it in the report (never raises)."""
    try:
        plugin.log.warning("%s", message)
    except Exception:  # pragma: no cover
        pass
    try:
        ctx.report.add_warning(f"{plugin.name}: {message}")
    except Exception:  # pragma: no cover
        pass


# --------------------------------------------------------------------------
# sample helpers
# --------------------------------------------------------------------------

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

PE_CATEGORIES = frozenset({"pe_exe", "pe_dll", "pe_driver"})
SCRIPT_EXTENSIONS = frozenset({".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".bat",
                               ".cmd", ".hta", ".py", ".pyw", ".sct"})


def is_sha256(value: Any) -> bool:
    return bool(_SHA256_RE.match(str(value or "").strip().lower()))


def sample_sha256(report: Any) -> str:
    sha = str(getattr(report.sample, "sha256", "") or "").strip().lower()
    if not is_sha256(sha):
        sha = str((report.static.get("hashes") or {}).get("sha256") or "").strip().lower()
    return sha if is_sha256(sha) else ""


def sha8(report: Any) -> str:
    """First 8 hex digits of the sample's SHA256 (stable substitute when the hash is unknown)."""
    sha = sample_sha256(report)
    if sha:
        return sha[:8]
    s = report.sample
    seed = f"{s.name}|{s.size}|{s.md5}|{s.sha1}|{s.path}"
    return hashlib.sha256(seed.encode("utf-8", "replace")).hexdigest()[:8]


def sample_stem(report: Any) -> str:
    name = str(report.sample.name or "") or PureWindowsPath(str(report.sample.path or "")).name or "sample"
    return PureWindowsPath(name).stem or name


def rule_stem(report: Any, max_length: int = 40) -> str:
    """Sample stem usable inside rule identifiers (``[A-Za-z0-9_]``)."""
    return identifier(sample_stem(report), max_length)


def sample_extension(report: Any) -> str:
    ext = str(report.sample.extension or "") or PureWindowsPath(str(report.sample.name or "")).suffix
    ext = ext.lower().strip()
    if ext and not ext.startswith("."):
        ext = "." + ext
    return ext


def is_pe_sample(report: Any) -> bool:
    cat = str(report.sample.category or "").lower()
    if cat in PE_CATEGORIES:
        return True
    if cat.startswith("script_"):
        return False
    magic = str((report.static.get("fileinfo") or {}).get("magic_hex") or "").lower().replace(" ", "")
    return magic.startswith("4d5a")


def is_script_sample(report: Any) -> bool:
    cat = str(report.sample.category or "").lower()
    if cat.startswith("script_"):
        return True
    if is_pe_sample(report):
        return False
    if sample_extension(report) in SCRIPT_EXTENSIONS:
        return True
    return bool(report.static.get("script"))


def verdict_info(report: Any) -> tuple[str, int]:
    verdict = str(report.verdict or "unknown").strip().lower() or "unknown"
    try:
        score = int(report.score or 0)
    except (TypeError, ValueError):
        score = 0
    return verdict, max(0, min(100, score))


def today() -> _dt.date:
    return _dt.date.today()


def today_iso() -> str:
    return today().isoformat()


def existing_file(*candidates: Any) -> Optional[Path]:
    """First candidate path that exists as a regular file."""
    for cand in candidates:
        if not cand:
            continue
        try:
            p = Path(str(cand))
            if p.is_file():
                return p
        except (OSError, ValueError):
            continue
    return None


def resolve_artifact(ctx: Any, path: Any) -> Optional[Path]:
    """Resolve a (possibly relative) artifact path stored in the report."""
    if not path:
        return None
    p = Path(str(path))
    candidates = [p] if p.is_absolute() else [Path(ctx.output_dir) / p, Path(ctx.artifacts_dir) / p, p]
    return existing_file(*candidates)


def file_sha256(path: Path, limit: int = 512 * 1024 * 1024) -> str:
    try:
        if path.stat().st_size > limit:
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def sample_file(report: Any) -> Optional[Path]:
    """The analysed sample (or its staged copy) when it still exists with the same SHA256."""
    expected = sample_sha256(report)
    for cand in (report.sample.path, report.sample.staged_path):
        p = existing_file(cand)
        if p is None:
            continue
        if not expected:
            return p
        actual = file_sha256(p)
        if not actual or actual == expected:
            return p
    return None


# --------------------------------------------------------------------------
# common (boilerplate) strings
# --------------------------------------------------------------------------

_COMMON_LOCK = threading.Lock()
_COMMON: Optional[tuple[frozenset, tuple, list]] = None

#: always treated as boilerplate (.NET metadata stream names etc.)
_BUILTIN_COMMON = {"#strings", "#blob", "#guid", "#us", "#~", "#-", "#pdb", "#jtd", "#schema"}

#: API names that are deliberately *not* boilerplate (injection / download primitives)
_NEVER_COMMON = {
    "createremotethread", "createremotethreadex", "writeprocessmemory", "readprocessmemory", "virtualallocex",
    "virtualprotectex", "setwindowshookexa", "setwindowshookexw", "urldownloadtofilea", "urldownloadtofilew",
    "ntunmapviewofsection", "zwunmapviewofsection", "queueuserapc", "ntqueueapcthread", "setthreadcontext",
    "ntcreatethreadex", "rtlcreateuserthread", "isdebuggerpresent_", "internetopenurla", "internetopenurlw",
    "winexec", "shellexecutea", "shellexecutew", "cryptencrypt", "cryptdecrypt", "minidumpwritedump",
}

_API_SET_RE = re.compile(r"^(api|ext)-ms-win-[a-z0-9-]+(\.dll)?$", re.I)
_RTTI_RE = re.compile(r"^\.\?A[VUTW].*@(std|stdext|ATL|Concurrency|details|Platform|winrt)@@$")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{3,79}$")
#: .NET compiler-generated names (closures, lambdas, iterators, auto-property backing fields, anonymous
#: types, ``<Module>`` ...): they occur in countless unrelated assemblies, so they make poor rule strings
_DOTNET_GENERATED_RE = re.compile(
    r"^(?:CS\$)?<[^<>\s]{0,80}>[0-9a-z]{1,2}__[\w`=.$]*$"
    r"|^<>[0-9a-z]{1,2}$"
    r"|^<(?:Module|PrivateImplementationDetails|CrtImplementationDetails|StartupCode\$[\w.-]+)>"
    r"(?:\{[0-9a-f-]{36}\})?$"
    r"|^__StaticArrayInitTypeSize=\d+$",
    re.I)


def common_strings_path() -> Path:
    return paths.resource("whitelists", "common_strings.txt")


def _load_common() -> tuple[frozenset, tuple, list]:
    global _COMMON
    if _COMMON is not None:
        return _COMMON
    with _COMMON_LOCK:
        if _COMMON is None:
            exact = set(_BUILTIN_COMMON)
            try:
                text = common_strings_path().read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                text = ""
            for line in text.splitlines():
                entry = line.strip()
                if entry and not entry.startswith("#"):
                    exact.add(entry.lower())
            long_entries = tuple(sorted((e for e in exact if len(e) >= 10), key=len))
            lengths = [len(e) for e in long_entries]
            _COMMON = (frozenset(exact), long_entries, lengths)
    return _COMMON


def common_strings() -> frozenset:
    """Lower-cased boilerplate strings (file entries + built-ins)."""
    return _load_common()[0]


def is_common_string(value: Any) -> bool:
    """True for compiler/runtime/OS boilerplate that must never be used as a rule string."""
    text = str(value or "").strip()
    if not text:
        return True
    low = text.lower()
    if low in _NEVER_COMMON:
        return False
    exact, long_entries, lengths = _load_common()
    if low in exact:
        return True
    if len(set(low)) <= 2:
        return True
    if _API_SET_RE.match(text) or _RTTI_RE.match(text) or _DOTNET_GENERATED_RE.match(text):
        return True
    # DER encoded certificate fields often carry a trailing length/tag byte ("0" / "1")
    if len(low) > 6 and low[-1] in "01" and low[:-1] in exact:
        return True
    if _IDENT_RE.match(text):
        # API name variants: CreateFile <-> CreateFileA/W, GetModuleHandleExW -> GetModuleHandle
        variants = {low + "a", low + "w"}
        if text[-1] in "AW" and len(text) > 4 and (text[-2].islower() or text[-2].isdigit()):
            base = text[:-1]
            variants.update({base.lower(), base.lower() + "a", base.lower() + "w"})
            if base.endswith("Ex"):
                variants.add(base[:-2].lower())
        if any(v in exact for v in variants):
            return True
    # long boilerplate embedded in a slightly longer string (e.g. trailing "\r\n$")
    n = len(low)
    if n >= 11:
        lo = bisect.bisect_left(lengths, max(10, n - 6))
        hi = bisect.bisect_left(lengths, n)
        for entry in long_entries[lo:hi]:
            if entry in low:
                return True
    return False


# --------------------------------------------------------------------------
# network indicator helpers
# --------------------------------------------------------------------------

_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:(?!-)[a-z0-9_-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
#: "TLDs" that are almost always file names mistaken for domains by string extractors
_FILE_EXT_TLDS = frozenset({
    "exe", "dll", "sys", "drv", "ocx", "cpl", "scr", "txt", "log", "dat", "tmp", "ini", "cfg", "bat", "cmd",
    "ps1", "vbs", "js", "jse", "hta", "png", "jpg", "jpeg", "gif", "bmp", "ico", "xml", "json", "htm", "html",
    "php", "asp", "aspx", "jsp", "pdb", "lib", "obj", "cpp", "cs", "vb", "pas", "dcu", "res", "rc", "manifest",
    "config", "resources", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "lnk", "msi", "cab",
    "dmp", "bin", "db", "sqlite", "jar", "class", "pyc", "pyd", "so", "dylib", "tlb", "mui", "nls", "inf",
    "ax", "acm", "efi", "cat", "mof", "wav", "mp3", "mp4", "avi", "ttf", "otf", "fon", "csv", "tar", "gz",
    "rar", "7z", "iso", "vhd", "reg", "key", "crt", "cer", "pem", "pfx", "der", "p7b", "sst", "stl", "chm",
    "hlp", "cnt", "wsf", "wsh", "sct", "url", "local", "invoke", "get", "set", "new", "add", "run", "text",
    "length", "count", "value", "name", "data", "type", "item", "items", "object", "string", "format",
})
_LOCAL_SUFFIXES = (".arpa", ".local", ".localdomain", ".localhost", ".lan", ".internal", ".intranet", ".home",
                   ".corp", ".workgroup", ".domain", ".mshome.net")
_LOCAL_NAMES = frozenset({"localhost", "wpad", "isatap", "local", "workgroup", "localdomain"})


def url_host(url: Any) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        parts = urlsplit(text if "://" in text else "http://" + text)
        return (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def normalize_domain(value: Any) -> str:
    d = str(value or "").strip().strip("[]").lower().rstrip(".")
    if "://" in d or "/" in d:
        d = url_host(d)
    if d.count(":") == 1 and not is_ip(d):
        d = d.split(":", 1)[0]
    return d


def valid_domain(value: Any, strict: bool = False) -> bool:
    d = normalize_domain(value)
    if not d or is_ip(d) or not _DOMAIN_RE.match(d):
        return False
    if strict and d.rsplit(".", 1)[-1] in _FILE_EXT_TLDS:
        return False
    return True


def is_local_domain(value: Any) -> bool:
    d = normalize_domain(value)
    if not d or "." not in d:
        return True
    if d in _LOCAL_NAMES or d.split(".", 1)[0] in ("wpad", "isatap"):
        return True
    return any(d.endswith(sfx) for sfx in _LOCAL_SUFFIXES)


def usable_domain(ctx: Any, value: Any, strict: bool = False) -> str:
    """Normalised domain when it may be used in rules, else ``""``."""
    d = normalize_domain(value)
    if not valid_domain(d, strict) or is_local_domain(d):
        return ""
    try:
        if ctx.whitelist.domain(d):
            return ""
    except Exception:  # pragma: no cover - defensive
        pass
    return d


def usable_ip(ctx: Any, value: Any) -> str:
    ip = str(value or "").strip().strip("[]")
    if not is_public_ip(ip):
        return ""
    try:
        if ctx.whitelist.ip(ip):
            return ""
    except Exception:  # pragma: no cover
        pass
    return ip


def usable_host(ctx: Any, value: Any, strict: bool = False) -> str:
    host = normalize_domain(value)
    if is_ip(host):
        return usable_ip(ctx, host)
    return usable_domain(ctx, host, strict)


def usable_url(ctx: Any, url: Any) -> bool:
    text = str(url or "").strip()
    if not text or len(text) > 2048:
        return False
    if not usable_host(ctx, url_host(text)):
        return False
    try:
        return not ctx.whitelist.url(text)
    except Exception:  # pragma: no cover
        return True


_EMBEDDED_HOST_RE = re.compile(r"(?i)(?:[a-z][a-z0-9+.-]{1,9}://)?((?:[a-z0-9_-]{1,63}\.)+[a-z]{2,63})")


def mentions_whitelisted_host(ctx: Any, text: str) -> bool:
    """True when ``text`` references a whitelisted domain (e.g. Microsoft PKI URLs)."""
    if "." not in text:
        return False
    for match in _EMBEDDED_HOST_RE.finditer(text):
        host = match.group(1).lower()
        if not valid_domain(host, strict=True):
            continue
        try:
            if ctx.whitelist.domain(host):
                return True
        except Exception:  # pragma: no cover
            return False
    return False


# --------------------------------------------------------------------------
# observation filters
# --------------------------------------------------------------------------


def is_noise(item: Any) -> bool:
    return bool(getattr(item, "noise", False) or getattr(item, "whitelisted", False))


def noise_hosts(report: Any) -> frozenset:
    """Domains / IPs that occur *only* in noise or whitelisted network observations.

    Strings that mention such a host (e.g. a telemetry domain found in process memory) are
    background activity, not sample behaviour, and are kept out of rules.
    """
    net = getattr(report, "network", None)
    if net is None:
        return frozenset()
    noisy: set[str] = set()
    clean: set[str] = set()

    def add(item: Any, *values: Any) -> None:
        target = noisy if is_noise(item) else clean
        for value in values:
            host = normalize_domain(value)
            if host:
                target.add(host)

    for r in getattr(net, "dns", None) or []:
        add(r, r.query, *(r.answers or []))
    for h in getattr(net, "http", None) or []:
        add(h, h.host, url_host(h.url), h.dst_ip)
    for t in getattr(net, "tls", None) or []:
        add(t, t.sni, t.dst_ip)
    for c in getattr(net, "connections", None) or []:
        add(c, c.dst_ip, c.domain)
    return frozenset(noisy - clean)


_EMBEDDED_IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def mentions_host(text: Any, hosts: Iterable[str], parents: bool = True) -> bool:
    """True when ``text`` references one of ``hosts`` (IPs or domains; with ``parents`` a
    subdomain of a listed domain counts too)."""
    hosts = hosts if isinstance(hosts, (set, frozenset)) else set(hosts)
    value = str(text or "")
    if not hosts or "." not in value:
        return False
    for match in _EMBEDDED_IP_RE.finditer(value):
        if match.group(1) in hosts:
            return True
    for match in _EMBEDDED_HOST_RE.finditer(value):
        host = match.group(1).lower()
        if not parents:
            if host in hosts:
                return True
            continue
        labels = host.split(".")
        if any(".".join(labels[i:]) in hosts for i in range(len(labels) - 1)):
            return True
    return False


def prefer_attributed(items: Iterable[Any], prefer: bool = True, ctx: Any = None, names: Any = None) -> list:
    """Drop noise/whitelisted items; keep only attributed ones when there are any (``prefer``).

    With ``ctx`` the fallback (nothing attributed) also drops the events of other known processes
    (PID outside the sample's tree, not injected into), so it never describes background activity.
    With ``names`` (item -> candidate names, e.g. :func:`event_mention_tokens`) the fallback keeps
    only the items the sample mentions (:func:`mentioned_by_sample`) or that come from a process it
    injected into - when there are any.
    """
    kept = [i for i in items if not is_noise(i)]
    if prefer:
        attributed = [i for i in kept if getattr(i, "attributed", False)]
        if attributed:
            return attributed
        if ctx is not None:
            tree, injected = sample_pids(ctx)
            if tree:
                kept = [i for i in kept if not _pid(i) or _pid(i) in tree or _pid(i) in injected]
            if names is not None and kept:
                linked = [i for i in kept
                          if (_pid(i) and _pid(i) in injected) or mentioned_by_sample(ctx, names(i))]
                if linked:
                    return linked
    return kept


def ioc_list(report: Any, ioc_type: str, min_confidence: str = "low") -> list:
    order = {"low": 0, "medium": 1, "high": 2}
    floor = order.get(min_confidence, 0)
    return [i for i in report.iocs
            if i.type == ioc_type and not i.whitelisted and order.get(i.confidence or "medium", 1) >= floor]


def is_static_ioc(ioc: Any) -> bool:
    sources = [str(s).lower() for s in (getattr(ioc, "sources", None) or [])]
    return any(s.startswith("static") or s in ("strings", "pe", "script", "ghidra", "floss", "capa")
               for s in sources)


def _pid(item: Any) -> int:
    try:
        return int(getattr(item, "pid", 0) or 0)
    except (TypeError, ValueError):
        return 0


def sample_pids(ctx: Any) -> tuple[set[int], set[int]]:
    """``(tree, injected)``: PIDs of the sample's process tree and of the processes it injected code into.

    Works on a live analysis and on a report loaded from report.json (empty sets when unknown).
    """
    try:
        from adapt.plugins.post._common import injected_pids, tree_pids
        tree = tree_pids(ctx)
        return tree, injected_pids(ctx.report, tree)
    except Exception:  # pragma: no cover - defensive (partial / foreign context objects)
        return set(), set()


def static_hosts(report: Any) -> frozenset:
    """Host names found by static analysis of the sample (non-whitelisted domain IOCs and URL hosts)."""
    found: set[str] = set()
    for ioc in getattr(report, "iocs", None) or []:
        if getattr(ioc, "whitelisted", False) or not is_static_ioc(ioc):
            continue
        if ioc.type == "domain":
            found.add(normalize_domain(ioc.value))
        elif ioc.type == "url":
            found.add(url_host(ioc.value))
    found.discard("")
    return frozenset(found)


# --------------------------------------------------------------------------
# "mentioned by the sample" - links PID-less file / registry events to it
# --------------------------------------------------------------------------

#: folder / registry key names too generic to tie an event to the sample
_GENERIC_NAMES = frozenset({
    "temp", "tmp", "appdata", "local", "roaming", "locallow", "programdata", "windows", "system32", "syswow64",
    "users", "public", "desktop", "documents", "downloads", "startup", "programs", "start menu", "microsoft",
    "program files", "program files (x86)", "common files", "cache", "caches", "logs", "data", "config",
    "settings", "packages", "inetcache", "recent", "prefetch", "tasks", "software", "classes", "currentversion",
    "run", "runonce", "policies", "explorer", "services", "parameters", "control", "currentcontrolset",
    "controlset001", "system", "wow6432node", "shell", "open", "command", "environment", "(default)", "default",
})
_MENTION_MAX_BYTES = 32 * 1024 * 1024
#: ``(weakref to the report, key, sample bytes, text)`` of the last report searched. A single slot:
#: reports are unhashable dataclasses (no WeakKeyDictionary) and only one is turned into rules at a
#: time; the slot is emptied when its report is garbage-collected.
_CORPUS_SLOT: tuple = ()


def _mention_token_ok(token: str, min_len: int) -> bool:
    return len(token) >= min_len and token not in _GENERIC_NAMES and any(ch.isalpha() for ch in token)


def file_mention_tokens(path: Any) -> list[str]:
    """Lower-case names that tie a file path to the sample when it mentions them: the file name
    (5+ characters) and the name of its folder (4+ characters, generic folders excluded)."""
    text = str(path or "").strip().strip('"')
    if not text:
        return []
    p = PureWindowsPath(text)
    tokens: list[str] = []
    name = p.name.lower()
    if _mention_token_ok(name, 5):
        tokens.append(name)
    parent = p.parent.name.lower()
    if parent and parent != name and _mention_token_ok(parent, 4):
        tokens.append(parent)
    return tokens


def registry_mention_tokens(key: Any, value_name: Any = "") -> list[str]:
    """Lower-case names that tie a registry value to the sample: the value name and the last key
    component (4+ characters, generic names such as ``Run`` excluded)."""
    tokens: list[str] = []
    value = str(value_name or "").strip().lower()
    if _mention_token_ok(value, 4):
        tokens.append(value)
    leaf = str(key or "").strip().rstrip("\\").rsplit("\\", 1)[-1].strip().lower()
    if leaf and leaf not in tokens and _mention_token_ok(leaf, 4):
        tokens.append(leaf)
    return tokens


def event_mention_tokens(item: Any) -> list[str]:
    """:func:`registry_mention_tokens` of a registry event, :func:`file_mention_tokens` of a file event."""
    if hasattr(item, "key") and hasattr(item, "value_name"):
        return registry_mention_tokens(item.key, item.value_name)
    tokens = file_mention_tokens(getattr(item, "path", ""))
    for token in file_mention_tokens(getattr(item, "new_path", "")):
        if token not in tokens:
            tokens.append(token)
    return tokens


def _corpus_texts(ctx: Any) -> list[str]:
    """Text the sample carries or ran: command lines of its tree, decoded commands / script layers,
    static strings, FLOSS strings, process-memory strings and static IOC values."""
    report = ctx.report
    tree, injected = sample_pids(ctx)
    texts: list[str] = []
    for cmd in getattr(report, "commands", None) or []:
        pid = _pid(cmd)
        if pid and tree and pid not in tree and pid not in injected:
            continue  # e.g. script blocks of unrelated PowerShell sessions
        texts.append(str(getattr(cmd, "command", "") or ""))
        texts.append(str(getattr(cmd, "decoded", "") or ""))
    for proc in getattr(report, "processes", None) or []:
        if _pid(proc) in tree and not getattr(proc, "noise", False):
            texts.append(str(getattr(proc, "command_line", "") or ""))
    static = getattr(report, "static", None) or {}
    script = static.get("script") if isinstance(static.get("script"), dict) else {}
    for layer in script.get("decoded_layers") or []:
        if isinstance(layer, dict):
            texts.append(str(layer.get("content") or ""))
    strings = static.get("strings") if isinstance(static.get("strings"), dict) else {}
    for cand in strings.get("rule_candidates") or []:
        if isinstance(cand, dict):
            texts.append(str(cand.get("value") or ""))
    floss = static.get("floss") if isinstance(static.get("floss"), dict) else {}
    for kind in ("decoded", "stack", "tight"):
        for s in floss.get(kind) or []:
            texts.append(str(s.get("string") or s.get("value") or "") if isinstance(s, dict) else str(s))
    dynamic = getattr(report, "dynamic", None) or {}
    memory = dynamic.get("memory") if isinstance(dynamic.get("memory"), dict) else {}
    texts.extend(str(s) for s in memory.get("interesting_strings") or [])
    for ioc in getattr(report, "iocs", None) or []:
        if is_static_ioc(ioc) and not getattr(ioc, "whitelisted", False):
            texts.append(str(ioc.value or ""))
    return [t for t in texts if t]


def _sample_bytes(report: Any) -> bytes:
    path = sample_file(report)
    if path is None:
        return b""
    try:
        with open(path, "rb") as fh:
            return fh.read(_MENTION_MAX_BYTES)
    except OSError:
        return b""


def _forget_corpus(ref: Any) -> None:
    global _CORPUS_SLOT
    if _CORPUS_SLOT and _CORPUS_SLOT[0] is ref:
        _CORPUS_SLOT = ()


def _corpus(ctx: Any) -> tuple[bytes, str]:
    """``(sample bytes, text)`` - both lower-cased (ASCII case folding for the bytes), cached for the
    last report (recomputed when the sample or the amount of collected data changes)."""
    global _CORPUS_SLOT
    report = ctx.report
    sample = getattr(report, "sample", None)
    key = (sample_sha256(report), str(getattr(sample, "path", "") or ""),
           len(getattr(report, "commands", None) or []), len(getattr(report, "iocs", None) or []),
           len(getattr(report, "processes", None) or []), len(getattr(report, "static", None) or {}),
           len(getattr(report, "dynamic", None) or {}))
    slot = _CORPUS_SLOT
    if slot and slot[0]() is report and slot[1] == key:
        return slot[2], slot[3]
    data = _sample_bytes(report).lower()
    text = "\n".join(_corpus_texts(ctx)).lower()
    try:
        _CORPUS_SLOT = (weakref.ref(report, _forget_corpus), key, data, text)
    except TypeError:  # pragma: no cover - objects without weak reference support
        _CORPUS_SLOT = ()
    return data, text


def mentioned_by_sample(ctx: Any, tokens: Iterable[str]) -> bool:
    """True when one of the (lower-case) ``tokens`` occurs in the sample file (ASCII / UTF-16LE) or in
    the text it carries or ran (see :func:`_corpus_texts`).

    Without process attribution (no Sysmon / API trace) this is what still ties a file or registry
    event to the sample: a script names the files it writes, a binary carries the names as strings.
    """
    tokens = [str(t).lower() for t in tokens or [] if t]
    if not tokens:
        return False
    data, text = _corpus(ctx)
    for token in tokens:
        if token in text:
            return True
        if data:
            try:
                if token.encode("utf-8") in data or token.encode("utf-16-le") in data:
                    return True
            except UnicodeEncodeError:  # pragma: no cover - lone surrogates
                continue
    return False


def network_view(ctx: Any, prefer: bool = True) -> dict[str, list]:
    """Non-noise, non-whitelisted network observations; attributed (or linked) ones preferred per kind.

    With ``prefer``:

    * HTTP / TLS / connections of other known processes (PID outside the sample's tree, not
      injected into) are dropped - background traffic of the host;
    * an observation counts as *linked* when it is the sample's own (attributed / made by an
      injected process), shares a host/IP with one of its own observations of another kind (DNS
      resolution done by the DNS client service on behalf of the sample is rarely attributable by
      itself) or names a host found by static analysis of the sample. When nothing is the
      sample's own (e.g. the requesting process was too short-lived to be mapped to its traffic),
      the flows of unknown, PID-less processes take that role;
    * per kind, the linked observations are kept when there are any, else all remaining ones -
      except DNS lookups resolved for another known process (normally the DNS client service):
      they are only ever kept when linked.
    """
    net = ctx.report.network
    wl = ctx.whitelist

    def http_ok(h: Any) -> bool:
        host = normalize_domain(h.host) or url_host(h.url)
        if host and not usable_host(ctx, host):
            return False
        if not host and not usable_ip(ctx, h.dst_ip):
            return False
        try:
            return not (h.url and wl.url(h.url))
        except Exception:  # pragma: no cover
            return True

    def conn_ok(c: Any) -> bool:
        if not usable_ip(ctx, c.dst_ip):
            return False
        try:
            return not (c.domain and wl.domain(c.domain))
        except Exception:  # pragma: no cover
            return True

    dns = [r for r in net.dns if not is_noise(r) and usable_domain(ctx, r.query)]
    http = [h for h in net.http if not is_noise(h) and http_ok(h)]
    tls = [t for t in net.tls if not is_noise(t)
           and (usable_domain(ctx, t.sni) if t.sni else usable_ip(ctx, t.dst_ip))]
    conns = [c for c in net.connections if not is_noise(c) and conn_ok(c)]
    view = {"dns": dns, "http": http, "tls": tls, "connections": conns}
    if not prefer:
        return view

    tree, injected = sample_pids(ctx)

    def own(item: Any) -> bool:
        return bool(getattr(item, "attributed", False) or (_pid(item) and _pid(item) in injected))

    def foreign(item: Any) -> bool:
        return not own(item) and bool(_pid(item) and tree and _pid(item) not in tree)

    # DNS records are not dropped for their PID: the DNS client service (svchost.exe) resolves
    # names on behalf of every process, so they are judged by what they link to
    http = [h for h in http if not foreign(h)]
    tls = [t for t in tls if not foreign(t)]
    conns = [c for c in conns if not foreign(c)]
    view.update(http=http, tls=tls, connections=conns)

    anchors = {"dns": [r for r in dns if own(r)], "http": [h for h in http if own(h)],
               "tls": [t for t in tls if own(t)], "connections": [c for c in conns if own(c)]}
    if not any(anchors.values()):
        anchors = {"dns": [], "http": [h for h in http if not _pid(h)], "tls": [t for t in tls if not _pid(t)],
                   "connections": [c for c in conns if not _pid(c)]}
    hosts: set[str] = set(static_hosts(ctx.report))
    ips: set[str] = set()
    for r in anchors["dns"]:
        hosts.add(normalize_domain(r.query))
        ips.update(str(a) for a in (r.answers or []))
    for h in anchors["http"]:
        hosts.add(normalize_domain(h.host) or url_host(h.url))
        if h.dst_ip:
            ips.add(h.dst_ip)
    for t in anchors["tls"]:
        if t.sni:
            hosts.add(normalize_domain(t.sni))
        if t.dst_ip:
            ips.add(t.dst_ip)
    for c in anchors["connections"]:
        if c.dst_ip:
            ips.add(c.dst_ip)
        if c.domain:
            hosts.add(normalize_domain(c.domain))
    hosts.discard("")

    def linked(item: Any, host: str = "", ip_values: Iterable[str] = ()) -> bool:
        if own(item):
            return True
        if host and host in hosts:
            return True
        return any(ip and str(ip) in ips for ip in ip_values)

    def pick(items: list, fn) -> list:
        chosen = [i for i in items if fn(i)]
        return chosen or items

    view["dns"] = ([r for r in dns if linked(r, normalize_domain(r.query), r.answers or [])]
                   or [r for r in dns if not foreign(r)])
    view["http"] = pick(http, lambda h: linked(h, normalize_domain(h.host) or url_host(h.url), [h.dst_ip]))
    view["tls"] = pick(tls, lambda t: linked(t, normalize_domain(t.sni), [t.dst_ip]))
    view["connections"] = pick(conns, lambda c: linked(c, normalize_domain(c.domain), [c.dst_ip]))
    return view


# --------------------------------------------------------------------------
# processes / paths
# --------------------------------------------------------------------------

GENERIC_SYSTEM_BINARIES = frozenset({
    "cmd.exe", "conhost.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "reg.exe", "regedit.exe", "schtasks.exe", "sc.exe", "net.exe",
    "net1.exe", "netsh.exe", "wmic.exe", "whoami.exe", "ipconfig.exe", "systeminfo.exe", "tasklist.exe",
    "taskkill.exe", "timeout.exe", "ping.exe", "nslookup.exe", "certutil.exe", "bitsadmin.exe", "explorer.exe",
    "svchost.exe", "dllhost.exe", "werfault.exe", "wermgr.exe", "msiexec.exe", "attrib.exe", "icacls.exe",
    "cacls.exe", "takeown.exe", "vssadmin.exe", "wevtutil.exe", "bcdedit.exe", "curl.exe", "find.exe",
    "findstr.exe", "more.com", "chcp.com", "mode.com", "tree.com", "choice.exe", "hostname.exe", "tar.exe",
    "expand.exe", "xcopy.exe", "robocopy.exe", "forfiles.exe", "sort.exe", "where.exe", "wmiprvse.exe",
    "searchprotocolhost.exe", "searchfilterhost.exe", "searchindexer.exe", "backgroundtaskhost.exe",
    "runtimebroker.exe", "sihost.exe", "taskhostw.exe", "taskhost.exe", "taskeng.exe", "smartscreen.exe",
    "consent.exe", "mpcmdrun.exe", "msmpeng.exe", "ctfmon.exe", "notepad.exe", "calc.exe", "mspaint.exe",
    "control.exe", "runonce.exe", "userinit.exe", "winlogon.exe", "lsass.exe", "services.exe", "csrss.exe",
    "smss.exe", "wininit.exe", "fontdrvhost.exe", "dwm.exe", "audiodg.exe", "spoolsv.exe", "msdt.exe",
    "sdbinst.exe", "mavinject.exe", "odbcconf.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
    "msbuild.exe", "csc.exe", "vbc.exe", "cvtres.exe", "jsc.exe", "cmstp.exe", "eventvwr.exe", "fodhelper.exe",
    "computerdefaults.exe", "sdclt.exe", "slui.exe", "wusa.exe", "dism.exe", "pnputil.exe", "fsutil.exe",
    "diskpart.exe", "shutdown.exe", "logoff.exe", "quser.exe", "query.exe", "qwinsta.exe", "arp.exe",
    "route.exe", "netstat.exe", "tracert.exe", "pathping.exe", "getmac.exe", "nltest.exe", "dsquery.exe",
    "gpupdate.exe", "gpresult.exe", "klist.exe", "setspn.exe", "cipher.exe", "compact.exe", "makecab.exe",
    "extrac32.exe", "esentutl.exe", "replace.exe", "clip.exe", "openfiles.exe", "auditpol.exe", "secedit.exe",
    "wbadmin.exe", "wsl.exe", "bash.exe", "ssh.exe", "scp.exe", "ftp.exe", "tftp.exe", "telnet.exe", "hh.exe",
    "write.exe", "wordpad.exe", "msinfo32.exe", "mmc.exe", "perfmon.exe", "resmon.exe", "taskmgr.exe",
    "dxdiag.exe", "verclsid.exe", "presentationhost.exe", "ieexec.exe", "iexplore.exe", "msedge.exe",
    "chrome.exe", "firefox.exe", "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "python.exe",
    "pythonw.exe", "py.exe", "node.exe", "java.exe", "javaw.exe", "openwith.exe", "wermgr.exe", "mobsync.exe",
})

SCRIPT_INTERPRETERS = frozenset({
    "powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "python.exe", "pythonw.exe", "py.exe", "node.exe", "java.exe", "javaw.exe", "rundll32.exe", "regsvr32.exe",
    "msiexec.exe", "hh.exe",
})

#: ADAPT's staging folder and the folders of the disposable VM exchange (host side %TEMP%\ADAPT_VM, guest side
#: C:\ADAPT_In, C:\ADAPT_Out, C:\ADAPT_Run and the guest agent in C:\ADAPT)
_STAGING_RE = re.compile(r"(?i)(?:[\\/]ADAPT_(?:Staging|In|Out|Run|VM)|(?<![a-z0-9])[a-z]:[\\/]ADAPT)([\\/]|$)")
_ENV_PREFIXES = (
    ("%localappdata%", "\\AppData\\Local"),
    ("%appdata%", "\\AppData\\Roaming"),
    ("%temp%", "\\Temp"),
    ("%tmp%", "\\Temp"),
    ("%userprofile%", ""),
    ("%homedrive%%homepath%", ""),
    ("%homepath%", ""),
    ("%programdata%", "\\ProgramData"),
    ("%allusersprofile%", "\\ProgramData"),
    ("%public%", "\\Users\\Public"),
    ("%systemroot%", "\\Windows"),
    ("%windir%", "\\Windows"),
    ("%programfiles(x86)%", "\\Program Files (x86)"),
    ("%programfiles%", "\\Program Files"),
    ("%commonprogramfiles%", "\\Program Files\\Common Files"),
    ("%systemdrive%", ""),
    ("%homedrive%", ""),
)


def image_name(path: Any) -> str:
    text = str(path or "").strip().strip('"').replace("/", "\\")
    return text.rsplit("\\", 1)[-1].lower()


def agnostic_path(path: Any) -> str:
    """Machine/user independent form of a Windows path (suitable for ``|endswith`` matching)."""
    p = str(path or "").strip().strip('"').strip()
    if not p:
        return ""
    p = p.replace("/", "\\")
    for prefix in ("\\\\?\\UNC\\", "\\\\?\\", "\\??\\", "\\\\.\\"):
        if p.startswith(prefix):
            p = ("\\\\" + p[len(prefix):]) if prefix.endswith("UNC\\") else p[len(prefix):]
            break
    low = p.lower()
    for var, repl in _ENV_PREFIXES:
        if low.startswith(var):
            p = repl + p[len(var):]
            break
    m = re.match(r"(?i)^\\Device\\HarddiskVolume\d+(\\.*)$", p)
    if m:
        p = "C:" + m.group(1)
    m = re.match(r"(?i)^[a-z]:\\Documents and Settings\\[^\\]+(\\.*)$", p)
    if m:
        p = m.group(1)
    m = re.match(r"(?i)^[a-z]:\\Windows\\System32\\config\\systemprofile(\\.*)$", p)
    if m:
        p = m.group(1)
    m = re.match(r"(?i)^[a-z]:\\users\\[^\\]+(\\.+)$", p)
    if m:
        return m.group(1)
    return user_agnostic_path(p)


#: account / host names too generic to be treated as private markers
_GENERIC_ACCOUNT_NAMES = frozenset({
    "user", "users", "admin", "administrator", "system", "guest", "test", "default", "public", "owner",
    "localhost", "home", "desktop", "windows", "local", "service", "network", "sandbox", "wdagutilityaccount",
})


def private_markers(ctx: Any) -> list[str]:
    """Lower-cased user and host names of the analysis machine (never embedded in rules)."""
    sources: list[Any] = [getattr(ctx, "environment", None)]
    meta = getattr(ctx.report, "meta", None)
    if isinstance(meta, dict):
        # analysis_host: the physical computer when the sample ran in a disposable VM (meta.host is the VM)
        sources.extend([meta.get("host"), meta.get("environment"), meta.get("analysis_host")])
    out: list[str] = []
    for src in sources:
        if src is None:
            continue
        for key in ("username", "hostname"):
            val = src.get(key) if isinstance(src, dict) else getattr(src, key, None)
            val = str(val or "").strip().lower().rsplit("\\", 1)[-1]
            if len(val) >= 4 and val not in _GENERIC_ACCOUNT_NAMES and val not in out:
                out.append(val)
    return out


def contains_private(text: Any, markers: Iterable[str]) -> bool:
    """True when ``text`` contains one of ``markers`` as a separate word (user / host names)."""
    low = str(text or "").lower()
    for marker in markers:
        if marker and marker in low and re.search(
                r"(?<![a-z0-9])" + re.escape(marker) + r"(?![a-z0-9])", low):
            return True
    return False


def is_staging_path(ctx: Any, path: Any) -> bool:
    """Paths of the ADAPT staging copy / output folder (never used in rules)."""
    text = str(path or "")
    if not text:
        return False
    if _STAGING_RE.search(text):
        return True
    low = text.lower().replace("/", "\\")
    sample = ctx.report.sample
    for own in (sample.staged_path, str(getattr(ctx, "output_dir", "") or "")):
        own = str(own or "").lower().replace("/", "\\").rstrip("\\")
        if own and (low == own or low.startswith(own + "\\")):
            return True
    return False


def mentions_analysis_path(ctx: Any, text: Any) -> bool:
    """True when ``text`` contains the staging folder, the staged sample path or the output folder."""
    value = str(text or "")
    if not value:
        return False
    if _STAGING_RE.search(value):
        return True
    low = value.lower().replace("/", "\\")
    for own in (ctx.report.sample.staged_path, str(getattr(ctx, "output_dir", "") or "")):
        own = str(own or "").lower().replace("/", "\\").rstrip("\\")
        if len(own) > 3 and own in low:
            return True
    return False


RUNNABLE_EXTENSIONS = frozenset({
    ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com", ".pif", ".msi", ".msp", ".ps1", ".psm1", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".wsh", ".bat", ".cmd", ".hta", ".lnk", ".jar", ".sct", ".py", ".pyw",
    ".chm", ".drv", ".efi", ".xll", ".wll", ".iso", ".img", ".vhd", ".vhdx", ".appx", ".msix", ".url",
})


def dropped_files(ctx: Any, prefer: bool = True) -> list[dict[str, Any]]:
    """Files written by the sample, merged from ``dynamic.dropped_files``, ``dynamic.filesystem.dropped``
    and hashed ``report.files`` events. Entries: ``path, sha256, size, copy, is_executable, runnable,
    attributed, category``. The sample itself and noise are excluded. With ``prefer`` only the
    attributed files are kept when there are any, else the files the sample mentions
    (:func:`mentioned_by_sample`) when there are any."""
    report = ctx.report
    own = sample_sha256(report)
    merged: dict[str, dict[str, Any]] = {}

    def add(path: Any, sha: Any, size: Any = 0, copy: Any = "", is_exec: Any = False, attributed: Any = False,
            category: Any = "") -> None:
        sha = str(sha or "").strip().lower()
        if not is_sha256(sha) or sha == own:
            return
        path = str(path or "")
        if path and (is_staging_path(ctx, path) or ctx.whitelist.file_noise(path)):
            return
        entry = merged.get(sha)
        if entry is None:
            entry = merged[sha] = {"path": path, "sha256": sha, "size": 0, "copy": "", "is_executable": False,
                                   "attributed": False, "category": ""}
        entry["path"] = entry["path"] or path
        entry["size"] = entry["size"] or as_int(size, 0, 0)
        entry["copy"] = entry["copy"] or str(copy or "")
        entry["is_executable"] = entry["is_executable"] or as_bool(is_exec)
        entry["attributed"] = entry["attributed"] or as_bool(attributed)
        entry["category"] = entry["category"] or str(category or "")

    for item in report.dynamic.get("dropped_files") or []:
        if isinstance(item, dict):
            add(item.get("path"), item.get("sha256"), item.get("size"), item.get("copy") or item.get("dropped_copy"),
                item.get("is_executable"), item.get("attributed"), item.get("category"))
    fs = report.dynamic.get("filesystem") or {}
    for item in (fs.get("dropped") or []) if isinstance(fs, dict) else []:
        if isinstance(item, dict) and not item.get("noise"):
            add(item.get("path"), item.get("sha256"), item.get("size"), item.get("copy") or item.get("dropped_copy"),
                item.get("is_executable"), item.get("attributed"), item.get("category"))
    for ev in report.files:
        if ev.noise or not ev.sha256 or ev.action == "deleted":
            continue
        add(ev.new_path or ev.path, ev.sha256, ev.size, ev.dropped_copy, ev.is_executable, ev.attributed)

    entries = list(merged.values())
    for e in entries:
        ext = PureWindowsPath(e["path"]).suffix.lower() if e["path"] else ""
        cat = e["category"].lower()
        e["runnable"] = bool(e["is_executable"] or ext in RUNNABLE_EXTENSIONS or cat in PE_CATEGORIES
                             or cat.startswith("script_") or cat in ("msi", "lnk", "jar", "chm"))
    if prefer and any(e["attributed"] for e in entries):
        entries = [e for e in entries if e["attributed"]]
    elif prefer and entries:
        # nothing attributed (no Sysmon / API trace): files the sample names, when there are any
        linked = [e for e in entries if mentioned_by_sample(ctx, file_mention_tokens(e["path"]))]
        if linked:
            entries = linked
    entries.sort(key=lambda e: (not e["runnable"], not e["attributed"], e["path"].lower(), e["sha256"]))
    return entries


# --------------------------------------------------------------------------
# MITRE ATT&CK
# --------------------------------------------------------------------------

_TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
#: finding category -> ATT&CK tactic tag (used when a finding carries no technique)
CATEGORY_TACTICS = {
    "persistence": "persistence",
    "execution": "execution",
    "defense_evasion": "stealth",
    "defence_evasion": "stealth",
    "evasion": "stealth",
    "stealth": "stealth",
    "defense_impairment": "defense-impairment",
    "c2": "command-and-control",
    "command_and_control": "command-and-control",
    "network": "command-and-control",
    "discovery": "discovery",
    "credential_access": "credential-access",
    "credentials": "credential-access",
    "privilege_escalation": "privilege-escalation",
    "lateral_movement": "lateral-movement",
    "collection": "collection",
    "exfiltration": "exfiltration",
    "impact": "impact",
    "ransomware": "impact",
    "initial_access": "initial-access",
    "resource_development": "resource-development",
    "reconnaissance": "reconnaissance",
}


def normalize_technique(value: Any) -> str:
    t = str(value or "").strip().upper()
    if t.startswith("ATTACK."):
        t = t[7:]
    return t if _TECH_RE.match(t) else ""


def mitre_techniques(report: Any) -> list[str]:
    out: set[str] = set()
    for f in report.findings:
        for t in f.mitre or []:
            norm = normalize_technique(t)
            if norm:
                out.add(norm)
    return sorted(out)


def technique_tactics(technique: str) -> tuple[str, ...]:
    return _mitre.TECHNIQUE_TACTICS.get(normalize_technique(technique).split(".")[0], ())


def attack_tags(report: Any, extra_techniques: Iterable[str] = (), extra_tactics: Iterable[str] = (),
                limit: int = 20) -> list[str]:
    """Sigma ``attack.*`` tags: tactics first, then techniques (lower case, de-duplicated)."""
    techniques = sorted(set(mitre_techniques(report)) | {normalize_technique(t) for t in extra_techniques} - {""})
    tactics: list[str] = []

    def add_tactic(name: str) -> None:
        if name and name not in tactics:
            tactics.append(name)

    for name in extra_tactics:
        add_tactic(name)
    for tech in techniques:
        for name in technique_tactics(tech):
            add_tactic(name)
    for f in report.findings:
        if not f.mitre:
            add_tactic(CATEGORY_TACTICS.get(str(f.category or "").lower(), ""))
    tags = [f"attack.{t}" for t in tactics] + [f"attack.{t.lower()}" for t in techniques]
    return tags[:limit]


# --------------------------------------------------------------------------
# script snippets (decoded PowerShell, script layers)
# --------------------------------------------------------------------------

_SUSPICIOUS_SCRIPT_RE = re.compile(
    r"(?i)(invoke-expression|\biex\b|downloadstring|downloadfile|downloaddata|frombase64string|net\.webclient|"
    r"invoke-webrequest|\biwr\b|invoke-restmethod|start-bitstransfer|start-process|-encodedcommand|"
    r"reflection\.assembly|virtualalloc|add-mppreference|set-mppreference|-executionpolicy|bypass|hidden|"
    r"wscript\.shell|shell\.application|createobject|activexobject|xmlhttp|adodb\.stream|schtasks|"
    r"currentversion\\run|certutil|bitsadmin|mshta|rundll32|regsvr32|new-itemproperty|set-itemproperty|"
    r"register-scheduledtask|new-service|https?://|\\appdata\\|\\temp\\|\\programdata\\|\.exe\b|\.dll\b|\.ps1\b)")
_URL_IN_TEXT_RE = re.compile(r"(?i)\bhttps?://[^\s'\"<>()]{4,200}")


def script_snippets(ctx: Any, text: str, max_snippets: int = 6, min_len: int = 12, max_len: int = 100) -> list[str]:
    """Distinctive literal fragments of a script (each a verbatim substring of ``text``)."""
    if not text:
        return []
    scored: list[tuple[int, int, str]] = []
    seen: set[str] = set()
    for idx, raw in enumerate(re.split(r"[\r\n;]+", text[:200000])):
        frag = raw.strip()
        if len(frag) < min_len:
            continue
        if len(frag) > max_len:
            anchor = _URL_IN_TEXT_RE.search(frag) or _SUSPICIOUS_SCRIPT_RE.search(frag)
            start = max(0, anchor.start() - 20) if anchor else 0
            frag = frag[start:start + max_len].strip()
            if len(frag) < min_len:
                continue
        if any(ord(ch) < 0x20 and ch != "\t" for ch in frag):
            continue
        key = frag.lower()
        if key in seen or is_common_string(frag):
            continue
        alnum = sum(ch.isalnum() for ch in frag)
        if alnum < len(frag) * 0.4:
            continue
        score = 0
        urls = _URL_IN_TEXT_RE.findall(frag)
        if urls:
            if any(not usable_url(ctx, u.rstrip(".,'\"")) for u in urls):
                continue
            score += 10
        elif mentions_whitelisted_host(ctx, frag):
            continue
        score += min(15, 5 * len(_SUSPICIOUS_SCRIPT_RE.findall(frag)))
        if re.search(r"[\"'][^\"']{8,}[\"']", frag):
            score += 3
        if len(frag) >= 30:
            score += 2
        if score == 0:
            continue
        seen.add(key)
        scored.append((-score, idx, frag))
    scored.sort()
    return [frag for _s, _i, frag in scored[:max_snippets]]


def truncate_text(text: Any, length: int = 200) -> str:
    value = str(text or "")
    return value if len(value) <= length else value[:max(0, length - 3)] + "..."


def ceil_ratio(count: int, ratio: float, minimum: int) -> int:
    """``max(min(count, minimum), ceil(count * ratio))`` clamped to ``[1, count]``."""
    if count <= 0:
        return 0
    return max(1, min(count, max(min(count, minimum), int(math.ceil(count * ratio)))))
