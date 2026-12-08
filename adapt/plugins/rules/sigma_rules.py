"""Sigma rule generator (``sigma_rules``).

One rule (``rule_type`` ``sigma``) per Windows log source that has usable data; all rules of a
sample are rendered into one multi-document YAML file (documents separated by ``---``):

``process_creation``
    ``Image|endswith`` (+ ``CommandLine|contains|all`` with distinctive fragments: URLs,
    domains, base64 blobs, non-system paths, registry keys, unusual words) for the processes of
    the sample's tree.  Plain invocations of generic system binaries (``cmd.exe /c whoami``)
    are skipped.  A separate *hash* rule matches ``Hashes|contains: SHA256=...`` of the sample
    and of executable dropped files (``image_load`` for DLL samples).
``registry_set``
    ``TargetObject|endswith`` (hive-less ``key\\value``) and ``Details``.
``file_event``
    ``TargetFilename|endswith`` (user-agnostic path).
``dns_query``
    ``QueryName``.
``network_connection``
    ``Initiated: 'true'`` and ``DestinationHostname`` / ``DestinationIp``.
``ps_script``
    ``ScriptBlockText|contains|all`` with verbatim snippets of script blocks / decoded commands.
``pipe_created``
    ``PipeName``.

Rule ids are deterministic (uuid5 of ``<sha256>:<rule key>``), so regenerating the rules of a
report (``python -m adapt rules report.json``) keeps the ids stable.  Values are escaped for
Sigma (``*``, ``?`` and backslashes before them).  With ``rules.sigma.validate`` each rule is
parsed and checked with pySigma's built-in validators (when installed); rules pySigma cannot
parse are dropped with a warning.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from pathlib import PureWindowsPath
from typing import Any, Iterable, Optional

from adapt.core.models import GeneratedRule
from adapt.core.plugin import PluginOption, PluginUnavailable, RuleGenerator
from adapt.core.utils import normalize_registry_key, registry_key_without_hive

from adapt.plugins.rules import _common as C

try:  # PyYAML is a core dependency of ADAPT, but never crash at import time
    import yaml  # type: ignore
except Exception:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

#: namespace of the deterministic rule ids: ``uuid5(ID_NAMESPACE, "<sha256>:<rule key>")``
ID_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "urn:adapt:rules:sigma")

#: rule keys in generation order (``categories`` option)
CATEGORY_KEYS = ("process_creation", "process_hashes", "registry_set", "file_event", "dns_query",
                 "network_connection", "ps_script", "pipe_created")

_LABELS = {
    "process_creation": "Process Creation",
    "process_hashes": "Process Hashes",
    "image_load_hashes": "Image Load Hashes",
    "registry_set": "Registry Value Set",
    "file_event": "File Creation",
    "dns_query": "DNS Query",
    "network_connection": "Network Connection",
    "ps_script": "PowerShell Script Block",
    "pipe_created": "Named Pipe Creation",
}
_LOGSOURCE = {
    "process_creation": "process_creation",
    "process_hashes": "process_creation",
    "image_load_hashes": "image_load",
    "registry_set": "registry_set",
    "file_event": "file_event",
    "dns_query": "dns_query",
    "network_connection": "network_connection",
    "ps_script": "ps_script",
    "pipe_created": "pipe_created",
}
_DETAILS = {
    "process_creation": "processes started by the sample's process tree",
    "process_hashes": "executions of the sample or of executable files it dropped (file hashes)",
    "image_load_hashes": "loading of the sample DLL or of DLLs it dropped (file hashes)",
    "registry_set": "registry values written by the sample's process tree",
    "file_event": "files created by the sample's process tree",
    "dns_query": "DNS queries for domains contacted by the sample",
    "network_connection": "outbound connections to hosts contacted by the sample",
    "ps_script": "PowerShell script blocks executed by the sample (requires Script Block Logging)",
    "pipe_created": "named pipes created by the sample's process tree",
}
# wording when the DNS / network values only come from IOCs (no traffic was observed)
_DETAILS_IOC = {
    "dns_query": "DNS queries for domains referenced by the sample (network IOCs; no traffic was observed)",
    "network_connection": ("outbound connections to hosts referenced by the sample "
                           "(network IOCs; no traffic was observed)"),
}
_FALSEPOSITIVES = {
    "process_creation": ["Legitimate software using the same file names or command lines (unlikely)"],
    "process_hashes": ["None expected (exact file hashes)"],
    "image_load_hashes": ["None expected (exact file hashes)"],
    "registry_set": ["Legitimate software writing the same registry values (unlikely)"],
    "file_event": ["Legitimate software creating files with the same names"],
    "dns_query": ["Legitimate use of the same domains"],
    "network_connection": ["Legitimate connections to the same hosts (shared hosting or CDN addresses)"],
    "ps_script": ["Legitimate administrative scripts containing the same code"],
    "pipe_created": ["Legitimate software using the same pipe names"],
}
#: baseline ATT&CK techniques / tactics per rule key
_BASE_TECHNIQUES = {"ps_script": ("T1059.001",)}
_BASE_TACTICS = {
    "process_creation": ("execution",),
    "process_hashes": ("execution",),
    "image_load_hashes": ("execution",),
    "dns_query": ("command-and-control",),
    "network_connection": ("command-and-control",),
    "ps_script": ("execution",),
}
#: rule keys whose rules identify the sample itself (they carry all techniques of the findings)
_SAMPLE_KEYS = frozenset({"process_creation", "process_hashes", "image_load_hashes"})

_VALID_LEVELS = ("informational", "low", "medium", "high", "critical")
_VALID_STATUS = ("stable", "test", "experimental", "deprecated", "unsupported")
_TLP_TAGS = {"clear": "clear", "white": "white", "green": "green", "amber": "amber",
             "amber+strict": "amber-strict", "amber-strict": "amber-strict", "amber_strict": "amber-strict",
             "red": "red"}
#: pySigma validators that are not used: ATT&CK / D3FEND tag validators download data from the
#: internet, TLP v1/v2 validators contradict each other, file name validators need a source file
EXCLUDED_VALIDATORS = frozenset({"attacktag", "d3_fendtag", "tlpv1_tag", "tlpv2_tag", "duplicate_filename",
                                 "filename_length"})

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s'\"<>()`|]{3,500}")
_TOKEN_RE = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")
_FLAG_RE = re.compile(r"^(?:-{1,2}|/)[A-Za-z?][A-Za-z0-9_?-]*(?:[:=].*)?$")
_HIVE_RE = re.compile(r"(?i)^(?:Registry::)?(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+)(?::)?\\")
_SYSTEM_PATH_RE = re.compile(r"(?i)^(?:[a-z]:)?\\(?:windows|program files(?: \(x86\))?|programdata\\microsoft)\\")
_USER_PREFIX_RE = re.compile(r"(?i)^[a-z]:\\(?:users|documents and settings)\\[^\\]+(\\.+)$")
_PATH_START_RE = re.compile(r"(?i)^(?:[a-z]:\\|\\\\|%[a-z_()]+%\\)")
_WORD_RE = re.compile(r"^[A-Za-z0-9_.@$%{}\[\]#~+=-]{6,}$")
_NUMBER_RE = re.compile(r"^[+-]?(?:0x)?[0-9a-fA-F]+[hHlLuU]?$")
_GUID_RE = re.compile(r"^\{?[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}?$")
_RANDOM_FILE_RE = re.compile(r"(?i)^(?:tmp[0-9a-f]{1,8}\.tmp|~\$.*|~df[0-9a-f]+\.tmp|\{[0-9a-f-]{36}\}.*|"
                             r"[0-9a-f]{32,}(?:\.\w{1,4})?|.*\.(?:etl|log|lock|tmp))$")
_PIPE_PREFIX_RE = re.compile(r"(?i)^(?:\\\\[.?]\\pipe\\|\\Device\\NamedPipe\\|\\\\[^\\]+\\pipe\\|pipe\\|\\)")
_GENERIC_PIPE_RE = re.compile(
    r"(?i)^(?:pshost\.|mojo\.|chrome\.|crashpad_|gecko-crash-server-pipe|googlecrashservices|"
    r"winsock2\\catalogchangelistener|dotnet-diagnostic-|vscode-|msfte|local\\|lsass$|lsarpc$|"
    r"ntsvcs$|scerpc$|srvsvc$|wkssvc$|samr$|netlogon$|spoolss$|eventlog$|initshutdown$|atsvc$|epmapper$|"
    r"winreg$|w32time|termsrv_api_service$|ctx_winstation_api_service$|sessenvpublicrpc$|trkwks$|"
    r"protectedprefix\\|rpcproxy\\|pipe_eventroot\\|openssh-ssh-agent$|tsvcpipe-|anonymous pipe|"
    r"microsoft\.|cortana|searchtextharvester|\{[0-9a-f-]{36}\}$|[0-9a-f-]{36}$)")
#: words that are never distinctive inside a command line
_STOP_WORDS = frozenset({
    "onlogon", "onstart", "onidle", "minute", "hourly", "daily", "weekly", "monthly", "highest", "limited",
    "system", "reg_sz", "reg_expand_sz", "reg_dword", "reg_qword", "reg_binary", "reg_multi_sz", "bypass",
    "unrestricted", "remotesigned", "hidden", "normal", "minimized", "maximized", "noprofile", "nologo",
    "noninteractive", "encodedcommand", "command", "execute", "invoke", "invoke-expression", "start-process",
    "start", "true", "false", "$true", "$false", "$null", "null", "force", "silent", "quiet", "verysilent",
    "norestart", "install", "uninstall", "create", "delete", "query", "config", "localsystem", "localservice",
    "networkservice", "administrator", "administrators", "everyone", "users", "auto", "demand", "disabled",
    "enabled", "process", "service", "default", "windows", "microsoft", "current", "currentuser",
    "localmachine", "software", "classes", "explorer", "runonce", "shell32.dll", "javascript", "vbscript",
    "jscript", "new-object", "write-host", "out-null", "get-item", "set-item", "remove-item", "copy-item",
    "foreach-object", "where-object", "select-object", "convertto-json", "invoke-webrequest", "-windowstyle",
    "attrib", "timeout", "nobreak", "shutdown", "restart", "message", "string", "object", "return",
})
_IGNORED_CONN_PORTS = {("udp", 53), ("tcp", 53), ("udp", 123), ("udp", 137), ("udp", 138), ("udp", 5353),
                       ("udp", 1900), ("udp", 67), ("udp", 68), ("udp", 5355), ("tcp", 853)}
_EXE_EXTENSIONS = frozenset({".exe", ".scr", ".com", ".pif"})
_DLL_EXTENSIONS = frozenset({".dll", ".cpl", ".ocx", ".ax", ".xll", ".wll"})


# --------------------------------------------------------------------------
# value helpers (module level: used by the tests as well)
# --------------------------------------------------------------------------


def sigma_escape(value: Any) -> str:
    """Escape a literal for a Sigma string value.

    ``*`` and ``?`` become ``\\*`` / ``\\?``; a backslash is doubled when it is followed by a
    wildcard, another backslash or the end of the string (elsewhere a single backslash is
    literal in Sigma, so ordinary Windows paths stay readable).
    """
    text = str(value if value is not None else "")
    out: list[str] = []
    n = len(text)
    for i, ch in enumerate(text):
        if ch in "*?":
            out.append("\\" + ch)
        elif ch == "\\":
            nxt = text[i + 1] if i + 1 < n else ""
            out.append("\\\\" if nxt in ("", "*", "?", "\\") else "\\")
        else:
            out.append(ch)
    return "".join(out)


def sigma_unescape(value: str) -> str:
    """Inverse of :func:`sigma_escape` for plain (wildcard-free) values (tests / diagnostics)."""
    out: list[str] = []
    i, n = 0, len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n and value[i + 1] in "*?\\":
            out.append(value[i + 1])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def verdict_level(level: str, verdict: str) -> str:
    """Rule level for a sample verdict: the configured ``level`` for malicious samples, one level
    lower for suspicious ones (not below ``low``), ``low`` for unknown and ``informational`` for
    clean samples - never above the configured level."""
    order = list(_VALID_LEVELS)
    idx = order.index(level) if level in order else order.index("high")
    verdict = str(verdict or "").strip().lower()
    if verdict == "malicious":
        target = idx
    elif verdict == "suspicious":
        target = max(idx - 1, min(idx, 1))
    elif verdict in ("clean", "benign"):
        target = 0
    else:
        target = 1
    return order[min(idx, target)]


def clean_value(value: Any) -> str:
    """Longest control-character free segment of ``value`` (stripped)."""
    text = str(value if value is not None else "")
    if _CONTROL_RE.search(text):
        text = max((part.strip() for part in _CONTROL_RE.split(text)), key=len, default="")
    return text.strip()


def fit_value(value: Any, mode: str, max_length: int) -> str:
    """Shorten ``value`` for a ``contains`` (keep prefix), ``endswith`` (keep suffix) or exact match
    (too long values are dropped) and remove control characters."""
    text = clean_value(value)
    if len(text) <= max_length:
        return text
    if mode == "contains":
        return text[:max_length].rstrip()
    if mode == "endswith":
        tail = text[-max_length:]
        cut = tail.find("\\")
        return tail[cut:] if 0 <= cut < len(tail) - 4 else tail
    return ""


def verbatim_tail(path: str) -> str:
    """User independent *substring* of a path as written (``C:\\Users\\bob\\x`` -> ``\\x``)."""
    m = _USER_PREFIX_RE.match(path.strip())
    return m.group(1) if m else path.strip()


def command_tokens(text: str) -> list[tuple[int, str]]:
    """``(position, token)`` pairs of a command line; quoted arguments that are not a single path
    (e.g. ``-Command "..."``) are split into their words."""
    tokens: list[tuple[int, str]] = []
    for m in _TOKEN_RE.finditer(text):
        raw = m.group(0)
        quoted = raw[:1] in "\"'" and len(raw) > 1
        inner = raw[1:-1] if quoted else raw
        if quoted and re.search(r"\s", inner) and not (_PATH_START_RE.match(inner)
                                                       and not re.search(r"\s[-/]", inner)):
            for sub in re.finditer(r"\S+", inner):
                tokens.append((m.start() + 1 + sub.start(), sub.group(0)))
        else:
            tokens.append((m.start(), raw))
    return tokens


def _values(items: list[str]) -> Any:
    return items[0] if len(items) == 1 else list(items)


def _condition(names: list[str], prefix: str) -> str:
    if len(names) == 1:
        return names[0]
    return f"1 of {prefix}*"


class _SigmaDumper(yaml.SafeDumper if yaml is not None else object):  # type: ignore[misc]
    """Safe dumper that indents block sequences (SigmaHQ layout)."""

    def increase_indent(self, flow: bool = False, indentless: bool = False):  # noqa: D401
        return super().increase_indent(flow, False)  # type: ignore[misc]


def dump_rule(doc: dict) -> str:
    """Serialise one rule document (safe YAML, key order preserved, 4-space indentation)."""
    if yaml is None:  # pragma: no cover
        raise PluginUnavailable("PyYAML is not installed")
    return yaml.dump(doc, Dumper=_SigmaDumper, sort_keys=False, allow_unicode=True, default_flow_style=False,
                     indent=4, width=4096)


_VALIDATOR_CLASSES: Optional[list] = None


def _validator_classes() -> Optional[list]:
    global _VALIDATOR_CLASSES
    if _VALIDATOR_CLASSES is None:
        try:
            from sigma.validators.core import validators  # type: ignore
        except Exception:
            _VALIDATOR_CLASSES = []
        else:
            _VALIDATOR_CLASSES = [cls for name, cls in sorted(validators.items()) if name not in EXCLUDED_VALIDATORS]
    return _VALIDATOR_CLASSES


def validate_sigma(text: str) -> tuple[Optional[bool], str]:
    """Parse ``text`` (one or more Sigma YAML documents) and run pySigma's validators.

    Returns ``(None, message)`` when pySigma is not installed, ``(False, "parse error: ...")``
    when a document cannot be parsed, ``(False, message)`` for medium/high severity issues and
    ``(True, message)`` otherwise.  Never raises.
    """
    try:
        from sigma.collection import SigmaCollection  # type: ignore
    except Exception as exc:
        return None, f"not validated: pySigma not available ({exc.__class__.__name__})"
    try:
        collection = SigmaCollection.from_yaml(text, collect_errors=True)
    except Exception as exc:
        return False, f"parse error: {exc}"
    rules = list(getattr(collection, "rules", []) or [])
    errors: list[Any] = list(getattr(collection, "errors", []) or [])
    for rule in rules:
        errors.extend(getattr(rule, "errors", None) or [])
    if errors:
        return False, "parse error: " + "; ".join(str(e) for e in errors[:3])
    if not rules:
        return False, "parse error: no Sigma rule found"
    classes = _validator_classes()
    if not classes:
        return True, "parsed by pySigma (validators unavailable)"
    try:
        from sigma.validation import SigmaValidator  # type: ignore
        issues = list(SigmaValidator(classes).validate_rules(collection))
    except Exception as exc:  # pragma: no cover - validator bug
        return True, f"parsed by pySigma (validators failed: {exc})"
    serious, minor = [], []
    for issue in issues:
        sev = str(getattr(getattr(issue, "severity", None), "name", "LOW")).upper()
        desc = str(getattr(issue, "description", "") or type(issue).__name__)
        (serious if sev in ("HIGH", "MEDIUM", "CRITICAL") else minor).append(f"{sev.lower()}: {desc}")
    if serious:
        return False, "pySigma: " + "; ".join(dict.fromkeys(serious + minor))
    message = "valid (pySigma parser and validators)"
    if minor:
        message += " - notes: " + "; ".join(dict.fromkeys(minor))
    return True, message


# --------------------------------------------------------------------------
# generator
# --------------------------------------------------------------------------


@dataclass
class _Cfg:
    author: str
    reference: str
    tlp_tag: str
    status: str
    level: str
    date: Any
    sha256: str
    sha8: str
    stem: str
    title_stem: str
    sample_name: str
    verdict: str
    score: int
    prefer: bool
    max_items: int
    max_fragments: int
    max_len: int
    include_hash: bool
    ioc_fallback: bool
    system_pipes: bool
    validate: bool
    categories: set[str] = field(default_factory=set)
    markers: list[str] = field(default_factory=list)
    noise: frozenset = field(default_factory=frozenset)


@dataclass
class _Built:
    detection: dict
    based_on: list[str]
    count: int
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)


class SigmaRuleGenerator(RuleGenerator):
    name = "sigma_rules"
    title = "Sigma rules"
    description = ("Sigma rules per Windows log source (process creation and hashes, registry, files, DNS, "
                   "network connections, PowerShell script blocks, named pipes), validated with pySigma.")
    rule_type = "sigma"
    file_extension = ".yml"
    order = 20
    version = "1.0"
    options = [
        PluginOption("prefer_attributed", "bool", True, "Prefer attributed observations",
                     "Use only observations attributed to the sample's process tree when there are any."),
        PluginOption("categories", "list", list(CATEGORY_KEYS), "Rule kinds",
                     "Rule kinds to generate: " + ", ".join(CATEGORY_KEYS) + "."),
        PluginOption("max_items_per_rule", "int", 20, "Maximum values / selections per rule", minimum=1,
                     maximum=200),
        PluginOption("max_fragments", "int", 3, "Fragments per selection",
                     "Maximum CommandLine / ScriptBlockText fragments combined with |all.", minimum=1, maximum=10),
        PluginOption("max_value_length", "int", 120, "Maximum value length",
                     "Longer values are shortened (contains: prefix, endswith: suffix).", minimum=16, maximum=1000),
        PluginOption("include_hash_rule", "bool", True, "Hash rule",
                     "Separate process_creation rule matching Hashes|contains SHA256=... of the sample and of "
                     "executable dropped files."),
        PluginOption("ioc_fallback", "bool", True, "Use network IOCs without traffic",
                     "Use domain / IP IOCs (medium or high confidence) for the DNS and network rules when no "
                     "network traffic was observed (e.g. static-only analysis)."),
        PluginOption("include_system_state_pipes", "bool", False, "Unattributed named pipes",
                     "Also use named pipes that merely appeared during the run (system_state monitor)."),
        PluginOption("level_by_verdict", "bool", True, "Level by verdict",
                     "rules.sigma.level applies to malicious samples; suspicious samples get one level less, "
                     "unknown ones 'low' and clean ones 'informational'."),
    ]

    # ------------------------------------------------------------------ API
    def generate(self, ctx) -> list[GeneratedRule]:
        if yaml is None:
            raise PluginUnavailable("PyYAML is not installed")
        cfg = self._config(ctx)
        builders = (
            ("process_creation", self._process_creation),
            ("process_hashes", self._process_hashes),
            ("registry_set", self._registry_set),
            ("file_event", self._file_event),
            ("dns_query", self._dns_query),
            ("network_connection", self._network_connection),
            ("ps_script", self._ps_script),
            ("pipe_created", self._pipe_created),
        )
        rules: list[GeneratedRule] = []
        for key, builder in builders:
            if ctx.cancelled:
                break
            if key not in cfg.categories:
                continue
            try:
                built = builder(ctx, cfg)
            except Exception as exc:  # one broken data source must not break the others
                self.log.debug("%s failed", key, exc_info=True)
                C.warn(ctx, self, f"{key} rule failed: {exc}")
                continue
            items = built if isinstance(built, dict) else {key: built}
            for rule_key, value in items.items():
                if value is None:
                    continue
                try:
                    rule = self._make_rule(ctx, cfg, rule_key, value)
                except Exception as exc:
                    self.log.debug("%s rendering failed", rule_key, exc_info=True)
                    C.warn(ctx, self, f"{rule_key} rule failed: {exc}")
                    continue
                if rule is not None:
                    rules.append(rule)
        return rules

    def render_file(self, rules: list[GeneratedRule], header: str = "") -> str:
        docs = [r.content.strip() for r in rules if r.content and r.content.strip()]
        parts = [header.rstrip()] if header and header.strip() else []
        if docs:
            parts.append("\n---\n".join(docs))
        return "\n".join(parts) + "\n"

    # -------------------------------------------------------------- config
    def _config(self, ctx) -> _Cfg:
        report = ctx.report
        verdict, score = C.verdict_info(report)
        level = str(C.setting(ctx, "sigma.level") or "high").strip().lower()
        level = level if level in _VALID_LEVELS else "high"
        if C.opt_bool(self, "level_by_verdict", True):
            level = verdict_level(level, verdict)
        status = str(C.setting(ctx, "sigma.status") or "experimental").strip().lower()
        tlp = str(C.setting(ctx, "tlp") or "").strip().lower().replace(" ", "")
        tlp = tlp[4:] if tlp.startswith("tlp:") or tlp.startswith("tlp.") else tlp
        stem = C.sample_stem(report)
        stem = clean_value(stem)[:40] or "sample"
        cats = {c.strip().lower() for c in C.as_list(self.opt("categories", list(CATEGORY_KEYS)))}
        return _Cfg(
            author=clean_value(C.setting(ctx, "author")) or C.DEFAULTS["author"],
            reference=clean_value(C.setting(ctx, "reference")),
            tlp_tag=f"tlp.{_TLP_TAGS[tlp]}" if tlp in _TLP_TAGS else "",
            status=status if status in _VALID_STATUS else "experimental",
            level=level if level in _VALID_LEVELS else "high",
            date=C.today(),
            sha256=C.sample_sha256(report),
            sha8=C.sha8(report),
            stem=C.rule_stem(report, 40),
            title_stem=stem,
            sample_name=clean_value(report.sample.name) or stem,
            verdict=verdict,
            score=score,
            prefer=C.opt_bool(self, "prefer_attributed", True),
            max_items=C.opt_int(self, "max_items_per_rule", 20, 1, 200),
            max_fragments=C.opt_int(self, "max_fragments", 3, 1, 10),
            max_len=C.opt_int(self, "max_value_length", 120, 16, 1000),
            include_hash=C.opt_bool(self, "include_hash_rule", True),
            ioc_fallback=C.opt_bool(self, "ioc_fallback", True),
            system_pipes=C.opt_bool(self, "include_system_state_pipes", False),
            validate=C.as_bool(C.setting(ctx, "sigma.validate"), True),
            categories=cats or set(CATEGORY_KEYS),
            markers=C.private_markers(ctx),
            noise=C.noise_hosts(report),
        )

    # ------------------------------------------------------------- helpers
    def _acceptable(self, ctx, cfg: _Cfg, text: str) -> bool:
        """Text may be embedded in a rule (no analysis paths, user/host names, whitelisted hosts)."""
        if not text or _CONTROL_RE.search(text):
            return False
        if C.mentions_analysis_path(ctx, text) or C.contains_private(text, cfg.markers):
            return False
        if C.mentions_host(text, cfg.noise, parents=False):  # hosts seen only in background traffic
            return False
        return not C.mentions_whitelisted_host(ctx, text)

    @staticmethod
    def _noise_pids(report) -> set[int]:
        return {p.pid for p in report.processes if p.pid and (p.noise or p.whitelisted or not p.in_tree)}

    def _attack_tags(self, ctx, key: str, techniques: Iterable[str], tactics: Iterable[str]) -> list[str]:
        techniques = list(_BASE_TECHNIQUES.get(key, ())) + list(techniques)
        tactics = list(_BASE_TACTICS.get(key, ())) + list(tactics)
        if key in _SAMPLE_KEYS:
            return C.attack_tags(ctx.report, techniques, tactics, limit=20)
        techs = sorted({C.normalize_technique(t) for t in techniques} - {""})
        names: list[str] = []
        for name in tactics + [t for tech in techs for t in C.technique_tactics(tech)]:
            if name and name not in names:
                names.append(name)
        return ([f"attack.{n}" for n in names] + [f"attack.{t.lower()}" for t in techs])[:20]

    def _make_rule(self, ctx, cfg: _Cfg, key: str, built: _Built) -> Optional[GeneratedRule]:
        label = _LABELS[key]
        category = _LOGSOURCE[key]
        title = f"ADAPT {cfg.title_stem} ({cfg.sha8}) - {label}"
        if len(title) > 100:
            title = title[:97] + "..."
        sha_text = f"SHA256 {cfg.sha256}" if cfg.sha256 else "unknown SHA256"
        detail, how = _DETAILS[key], "observed"
        if key in _DETAILS_IOC and built.based_on and all(str(s).startswith("ioc:") for s in built.based_on):
            detail, how = _DETAILS_IOC[key], "found"
        description = (f"Detects {detail}, as {how} by ADAPT automated analysis of {cfg.sample_name} "
                       f"({sha_text}, verdict {cfg.verdict}, score {cfg.score}/100).")
        tags = self._attack_tags(ctx, key, built.techniques, built.tactics)
        if cfg.tlp_tag:
            tags.append(cfg.tlp_tag)
        rule_id = str(uuid.uuid5(ID_NAMESPACE, f"{cfg.sha256 or cfg.sha8}:{key}"))
        doc: dict[str, Any] = {
            "title": title,
            "id": rule_id,
            "status": cfg.status,
            "description": C.truncate_text(description, 1000),
            "references": [cfg.reference] if cfg.reference else [],
            "author": cfg.author,
            "date": cfg.date,
            "tags": list(dict.fromkeys(tags)),
            "logsource": {"product": "windows", "category": category},
            "detection": built.detection,
            "falsepositives": list(_FALSEPOSITIVES[key]),
            "level": cfg.level,
        }
        if not doc["tags"]:
            del doc["tags"]
        if not doc["references"]:
            del doc["references"]
        content = dump_rule(doc)
        if cfg.validate:
            validated, message = validate_sigma(content)
            if validated is False and message.startswith("parse error"):
                C.warn(ctx, self, f"dropped {key} rule that pySigma cannot parse: {message}")
                return None
        else:
            validated, message = None, "validation disabled (rules.sigma.validate)"
        return GeneratedRule(
            rule_type=self.rule_type,
            name=f"ADAPT_{cfg.stem}_{cfg.sha8}_{key}",
            content=content,
            description=title,
            based_on=list(dict.fromkeys(built.based_on)),
            validated=validated,
            validation_message=message,
            extra={"id": rule_id, "category": category, "key": key, "sha256": cfg.sha256,
                   "selections": sum(1 for k in built.detection if k != "condition"), "values": built.count},
        )

    # ---------------------------------------------------- process creation
    def _image_suffix(self, ctx, cfg: _Cfg, image: str) -> str:
        """``Image|endswith`` value: user-agnostic path for non-system folders, else ``\\name``."""
        name = PureWindowsPath(image.replace("/", "\\")).name
        if not name:
            return ""
        if not C.is_staging_path(ctx, image) and not C.mentions_analysis_path(ctx, image) and "\\" in image:
            agn = C.agnostic_path(image)
            if agn and agn.startswith("\\") and not _SYSTEM_PATH_RE.match(agn) and not re.match(r"(?i)^[a-z]:\\", agn) \
                    and not C.contains_private(agn, cfg.markers) and agn.count("\\") <= 6:
                return fit_value(agn, "endswith", cfg.max_len)
        return "\\" + name

    def command_fragments(self, ctx, cfg: _Cfg, command: str, image: str = "") -> list[str]:
        """Distinctive verbatim fragments of a command line (best first, at most ``max_fragments``)."""
        text = clean_value(command)
        if not text:
            return []
        scored: list[tuple[int, int, str]] = []
        seen: set[str] = set()

        def add(score: int, pos: int, frag: str) -> None:
            frag = fit_value(frag.strip(), "contains", min(cfg.max_len, 100))
            if len(frag) < 5 or frag.lower() in seen or not self._acceptable(ctx, cfg, frag):
                return
            seen.add(frag.lower())
            scored.append((-score, pos, frag))

        url_spans: list[tuple[int, int]] = []
        for m in _URL_RE.finditer(text):
            url = m.group(0).rstrip(".,;'\")]}")
            url_spans.append((m.start(), m.start() + len(url)))
            if C.usable_url(ctx, url):
                add(100, m.start(), url)
        image_low = C.image_name(image)
        for idx, (pos, raw) in enumerate(command_tokens(text)):
            if any(a <= pos < b for a, b in url_spans):
                continue
            tok = raw.strip().strip("\"'").strip().rstrip(",;")
            if not tok:
                continue
            low = tok.lower()
            name = C.image_name(tok)
            if idx == 0 and (name == image_low or low.endswith((".exe", ".com"))):
                continue  # the program itself
            if "://" in low or _FLAG_RE.match(tok):
                continue
            if (_NUMBER_RE.match(tok) and re.search(r"[0-9]", tok)) or _GUID_RE.match(tok):
                continue  # numbers, handles (conhost 0xffffffff) and GUIDs are not distinctive
            if name in C.GENERIC_SYSTEM_BINARIES or low + ".exe" in C.GENERIC_SYSTEM_BINARIES:
                continue
            if "." in tok and "\\" not in tok and "/" not in tok:
                dom = C.usable_domain(ctx, tok, strict=True)
                if dom and dom == low.rstrip("."):
                    add(90, pos, tok)
                    continue
            if _B64_RE.match(tok) and re.search(r"[a-z]", tok) and re.search(r"[A-Z]", tok) and len(set(tok)) > 10:
                add(80, pos, tok[:48])
                continue
            if _HIVE_RE.match(tok):
                key = tok.split("\\", 1)[1] if "\\" in tok else ""
                if len(key) >= 8 and not C.contains_private(key, cfg.markers):
                    add(50, pos, key)
                continue
            if "\\" in tok:
                if C.is_staging_path(ctx, tok) or C.mentions_analysis_path(ctx, tok):
                    continue
                tail = verbatim_tail(tok)
                agn = C.agnostic_path(tok)
                fname = PureWindowsPath(tok).name
                if _SYSTEM_PATH_RE.match(agn) or _SYSTEM_PATH_RE.match(tail):
                    if fname and fname.lower() not in C.GENERIC_SYSTEM_BINARIES and not C.is_common_string(fname) \
                            and len(fname) >= 6:
                        add(20, pos, "\\" + fname)
                    continue
                add(60, pos, tail)
                continue
            if len(tok) >= 6 and _WORD_RE.match(tok) and re.search(r"[A-Za-z]{3}", tok) \
                    and low not in _STOP_WORDS and not C.is_common_string(tok):
                add(30 + (5 if re.search(r"[0-9_]", tok) else 0), pos, tok)
        scored.sort()
        chosen: list[str] = []
        for _score, _pos, frag in scored:
            low = frag.lower()
            if any(low in c.lower() or c.lower() in low for c in chosen):
                continue
            chosen.append(frag)
            if len(chosen) >= cfg.max_fragments:
                break
        return chosen

    def _version_original_name(self, report) -> str:
        info = (report.static.get("pe") or {}).get("version_info") or {}
        if not isinstance(info, dict):
            return ""
        for k, v in info.items():
            if str(k).replace(" ", "").lower() == "originalfilename":
                value = clean_value(v)
                if value and value.lower() not in C.GENERIC_SYSTEM_BINARIES and len(value) >= 5 \
                        and not C.is_common_string(value):
                    return value
        return ""

    def _process_creation(self, ctx, cfg: _Cfg) -> Optional[_Built]:
        report = ctx.report
        procs = [p for p in report.processes if p.in_tree and not p.noise and not p.whitelisted]
        if not procs:
            return None
        procs.sort(key=lambda p: (not p.is_root, str(p.start_time or ""), p.pid))
        selections: list[dict] = []
        based: list[str] = []
        seen: set[str] = set()
        count = 0

        def push(sel: dict, source: str) -> None:
            nonlocal count
            key = json.dumps(sel, sort_keys=True)
            if key in seen or len(selections) >= cfg.max_items:
                return
            seen.add(key)
            selections.append(sel)
            based.append(source)
            count += sum(len(v) if isinstance(v, list) else 1 for v in sel.values())

        for p in procs:
            if ctx.cancelled:
                break
            image = str(p.image or p.name or "")
            name = C.image_name(image)
            if not name:
                continue
            generic = name in C.GENERIC_SYSTEM_BINARIES or ctx.whitelist.process(name)
            frags = [] if p.is_root else self.command_fragments(ctx, cfg, p.command_line, image)
            if p.is_root and generic:
                continue  # a renamed / copied system binary: covered by the hash rule
            if generic:
                if not frags:
                    continue  # plain invocation of a generic system binary
                sel = {"Image|endswith": sigma_escape("\\" + name),
                       "CommandLine|contains" + ("|all" if len(frags) > 1 else ""):
                           _values([sigma_escape(f) for f in frags])}
            else:
                suffix = self._image_suffix(ctx, cfg, image)
                if not suffix or not self._acceptable(ctx, cfg, suffix):
                    continue
                sel = {"Image|endswith": sigma_escape(suffix)}
            push(sel, f"process:{p.pid}:{name}")
        original = self._version_original_name(report)
        if original and any(p.is_root for p in procs):
            push({"OriginalFileName": sigma_escape(original)}, "static.pe.version_info.OriginalFilename")
        if not selections:
            return None
        detection: dict[str, Any] = {}
        if len(selections) == 1:
            detection["selection"] = selections[0]
        else:
            for i, sel in enumerate(selections, 1):
                detection[f"selection_{i}"] = sel
        detection["condition"] = _condition(list(detection), "selection_")
        return _Built(detection, ["processes"] + based, count)

    def _process_hashes(self, ctx, cfg: _Cfg) -> Optional[dict]:
        if not cfg.include_hash:
            return None
        report = ctx.report
        s = report.sample
        exe_hashes: list[str] = []
        dll_hashes: list[str] = []
        based: list[str] = []
        category = str(s.category or "").lower()
        ext = C.sample_extension(report)
        if C.is_pe_sample(report) and category != "pe_driver" and ext != ".sys":
            target = dll_hashes if (category == "pe_dll" or ext in _DLL_EXTENSIONS) else exe_hashes
            for algo, value, length in (("SHA256", cfg.sha256, 64), ("SHA1", s.sha1, 40), ("MD5", s.md5, 32)):
                value = str(value or "").strip()
                if re.fullmatch(r"[0-9a-fA-F]{%d}" % length, value):
                    target.append(f"{algo}={value.upper()}")
            if target:
                based.append("sample")
        for d in C.dropped_files(ctx, cfg.prefer):
            dext = PureWindowsPath(d["path"]).suffix.lower() if d["path"] else ""
            dcat = str(d.get("category") or "").lower()
            if dcat == "pe_dll" or dext in _DLL_EXTENSIONS:
                target = dll_hashes
            elif dcat == "pe_exe" or dext in _EXE_EXTENSIONS or (d["is_executable"] and not dext):
                target = exe_hashes
            else:
                continue
            if len(target) >= cfg.max_items + 3:
                continue
            target.append(f"SHA256={d['sha256'].upper()}")
            based.append(f"dropped:{d['sha256']}")
        out: dict[str, Optional[_Built]] = {}
        for key, values in (("process_hashes", exe_hashes), ("image_load_hashes", dll_hashes)):
            values = list(dict.fromkeys(values))
            if values:
                detection = {"selection": {"Hashes|contains": _values(values)}, "condition": "selection"}
                out[key] = _Built(detection, ["hashes"] + based, len(values))
        return out or None

    # ------------------------------------------------------------ registry
    @staticmethod
    def _registry_techniques(target: str) -> list[str]:
        low = target.lower()
        if re.search(r"\\currentversion\\(?:policies\\explorer\\)?run(?:once|services|servicesonce)?(?:ex)?\\", low):
            return ["T1547.001"]
        if "\\winlogon\\" in low:
            return ["T1547.004"]
        if "\\image file execution options\\" in low or "\\silentprocessexit\\" in low:
            return ["T1546.012"]
        if re.search(r"\\(?:currentcontrolset|controlset\d{3})\\services\\", low):
            return ["T1543.003"]
        if "\\environment\\userinitmprlogonscript" in low:
            return ["T1037.001"]
        if "\\shell\\open\\command\\" in low or "\\inprocserver32\\" in low:
            return ["T1546.015" if "\\inprocserver32\\" in low else "T1546.001"]
        if "\\windows defender\\" in low:
            return ["T1562.001"]
        return ["T1112"]

    def _details_value(self, ctx, cfg: _Cfg, data: str, data_type: str) -> tuple[str, str]:
        """``(modifier, value)`` for the ``Details`` field (``("", "")`` when unusable)."""
        dtype = str(data_type or "").upper()
        text = clean_value(data)
        if not text:
            return "", ""
        if "DWORD" in dtype and "QWORD" not in dtype:
            try:
                number = int(text, 0) if not text.isdigit() else int(text)
            except ValueError:
                m = re.search(r"0x([0-9a-f]+)", text, re.I)
                if not m:
                    return "", ""
                number = int(m.group(1), 16)
            return "", f"DWORD (0x{number & 0xFFFFFFFF:08x})"
        if dtype and ("BINARY" in dtype or "QWORD" in dtype or "NONE" in dtype):
            return "", ""
        if C.mentions_analysis_path(ctx, text):
            # e.g. a Run value pointing at the staged sample: only the file name is meaningful
            m = re.search(r"([^\\/\"' ]+\.(?:exe|dll|ps1|vbs|js|bat|cmd|hta|scr))", text, re.I)
            return ("contains", "\\" + m.group(1)) if m else ("", "")
        value = verbatim_tail(text) if re.match(r"(?i)^\"?[a-z]:\\", text) else text
        value = value.strip('"') if value.count('"') == 1 else value
        value = fit_value(value, "contains", cfg.max_len)
        if len(value) < 3 or not self._acceptable(ctx, cfg, value):
            return "", ""
        return "contains", value

    def _registry_set(self, ctx, cfg: _Cfg) -> Optional[_Built]:
        events = [e for e in C.prefer_attributed(ctx.report.registry, cfg.prefer, ctx, names=C.event_mention_tokens)
                  if str(e.action or "").lower() in ("value_set", "value_modified")]
        selections: list[dict] = []
        based: list[str] = []
        techniques: list[str] = []
        seen: set[str] = set()
        for e in events:
            if len(selections) >= cfg.max_items or ctx.cancelled:
                break
            key = normalize_registry_key(str(e.key or ""))
            if not key:
                continue
            full = f"{key}\\{e.value_name}" if e.value_name else key
            if ctx.whitelist.registry_noise(full) or ctx.whitelist.registry_noise(key):
                continue
            target = registry_key_without_hive(key).rstrip("\\") + "\\" + (clean_value(e.value_name) or "(Default)")
            target = fit_value(target, "endswith", max(cfg.max_len, 200))
            if not target or not self._acceptable(ctx, cfg, target) or target.lower() in seen:
                continue
            seen.add(target.lower())
            sel: dict[str, Any] = {"TargetObject|endswith": sigma_escape(target)}
            mod, details = self._details_value(ctx, cfg, e.data, e.data_type)
            if details:
                sel["Details|contains" if mod == "contains" else "Details"] = sigma_escape(details)
            selections.append(sel)
            based.append(f"registry:{full}")
            techniques.extend(self._registry_techniques(target + "\\"))
        if not selections:
            return None
        detection: dict[str, Any] = {}
        if len(selections) == 1:
            detection["selection"] = selections[0]
        else:
            for i, sel in enumerate(selections, 1):
                detection[f"selection_{i}"] = sel
        detection["condition"] = _condition(list(detection), "selection_")
        return _Built(detection, ["registry"] + based, len(selections), techniques=techniques)

    # ---------------------------------------------------------------- files
    def _file_event(self, ctx, cfg: _Cfg) -> Optional[_Built]:
        report = ctx.report
        candidates: list[tuple[bool, str, str]] = []  # (runnable, path, source)
        for d in C.dropped_files(ctx, cfg.prefer):
            if d["path"]:
                candidates.append((d["runnable"], d["path"], f"dropped:{d['sha256']}"))
        for e in C.prefer_attributed(report.files, cfg.prefer, ctx, names=C.event_mention_tokens):
            action = str(e.action or "").lower()
            if action not in ("created", "modified", "renamed"):
                continue
            path = e.new_path if action == "renamed" and e.new_path else e.path
            ext = PureWindowsPath(str(path or "")).suffix.lower()
            candidates.append((bool(e.is_executable or ext in C.RUNNABLE_EXTENSIONS), str(path or ""),
                               f"file:{path}"))
        candidates.sort(key=lambda c: not c[0])
        values: list[str] = []
        based: list[str] = []
        seen: set[str] = set()
        for _runnable, path, source in candidates:
            if len(values) >= cfg.max_items:
                break
            if not path or C.is_staging_path(ctx, path) or C.mentions_analysis_path(ctx, path):
                continue
            if ctx.whitelist.file_noise(path):
                continue
            agn = C.agnostic_path(path)
            name = PureWindowsPath(agn).name
            if not agn or not name or _RANDOM_FILE_RE.match(name):
                continue
            if re.match(r"(?i)^[a-z]:\\", agn):
                # absolute non-user path: keep the folder part below the drive
                agn = agn[2:]
            agn = fit_value(agn, "endswith", max(cfg.max_len, 200))
            if not agn or agn.lower() in seen or not self._acceptable(ctx, cfg, agn):
                continue
            seen.add(agn.lower())
            values.append(sigma_escape(agn))
            based.append(source)
        if not values:
            return None
        detection = {"selection": {"TargetFilename|endswith": _values(values)}, "condition": "selection"}
        return _Built(detection, ["files"] + based, len(values))

    # -------------------------------------------------------------- network
    def _network_hosts(self, ctx, cfg: _Cfg) -> tuple[list[str], list[str], list[str]]:
        """``(domains, ips, sources)`` of the sample's network activity (IOC fallback without traffic)."""
        view = C.network_view(ctx, cfg.prefer)
        domains: list[str] = []
        ips: list[str] = []
        sources: list[str] = []

        def add_domain(value: Any, source: str) -> None:
            d = C.usable_domain(ctx, value)
            if d and d not in domains and self._acceptable(ctx, cfg, d):
                domains.append(d)
                sources.append(source)

        def add_ip(value: Any, source: str) -> None:
            ip = C.usable_ip(ctx, value)
            if ip and ip not in ips:
                ips.append(ip)
                sources.append(source)

        for r in view["dns"]:
            add_domain(r.query, "network.dns")
        for h in view["http"]:
            host = C.normalize_domain(h.host) or C.url_host(h.url)
            if C.valid_domain(host):
                add_domain(host, "network.http")
            add_ip(h.dst_ip or (host if C.usable_ip(ctx, host) else ""), "network.http")
        for t in view["tls"]:
            if t.sni:
                add_domain(t.sni, "network.tls")
            add_ip(t.dst_ip, "network.tls")
        for c in view["connections"]:
            proto = str(c.protocol or "").lower()
            if (proto, int(c.dst_port or 0)) in _IGNORED_CONN_PORTS:
                continue
            if c.domain:
                add_domain(c.domain, "network.connections")
            add_ip(c.dst_ip, "network.connections")
        net = ctx.report.network
        observed = any(not C.is_noise(item) for item in list(net.dns) + list(net.http) + list(net.tls)
                       + list(net.connections))
        if not observed and cfg.ioc_fallback:
            for ioc in C.ioc_list(ctx.report, "domain", "medium"):
                add_domain(C.usable_domain(ctx, ioc.value, strict=True), "ioc:domain")
            for ioc in C.ioc_list(ctx.report, "url", "medium"):
                if C.usable_url(ctx, ioc.value):
                    host = C.url_host(ioc.value)
                    if C.valid_domain(host, strict=True):
                        add_domain(host, "ioc:url")
            for ioc in C.ioc_list(ctx.report, "ip", "medium"):
                add_ip(ioc.value, "ioc:ip")
        return domains[:cfg.max_items], ips[:cfg.max_items], sources

    def _dns_query(self, ctx, cfg: _Cfg) -> Optional[_Built]:
        domains, _ips, sources = self._network_hosts(ctx, cfg)
        if not domains:
            return None
        detection = {"selection": {"QueryName": _values([sigma_escape(d) for d in domains])},
                     "condition": "selection"}
        return _Built(detection, [s for s in dict.fromkeys(sources) if not s.endswith(":ip")], len(domains))

    def _network_connection(self, ctx, cfg: _Cfg) -> Optional[_Built]:
        domains, ips, sources = self._network_hosts(ctx, cfg)
        if not domains and not ips:
            return None
        detection: dict[str, Any] = {"selection": {"Initiated": "true"}}
        names = []
        if domains:
            detection["dst_host"] = {"DestinationHostname": _values([sigma_escape(d) for d in domains])}
            names.append("dst_host")
        if ips:
            detection["dst_ip"] = {"DestinationIp": _values(ips)}
            names.append("dst_ip")
        detection["condition"] = "selection and " + (names[0] if len(names) == 1 else "1 of dst_*")
        return _Built(detection, list(dict.fromkeys(sources)), len(domains) + len(ips))

    # ----------------------------------------------------------- powershell
    def _script_texts(self, ctx) -> list[tuple[str, str]]:
        report = ctx.report
        noise = self._noise_pids(report)
        texts: list[tuple[str, str]] = []
        ps_sample = C.sample_extension(report) in (".ps1", ".psm1", ".psd1") or \
            str(report.sample.category or "").lower() in ("script_powershell", "script_ps1")
        for ev in report.commands:
            kind = str(ev.kind or "").lower()
            interp = C.image_name(ev.interpreter)
            if ev.pid and ev.pid in noise:
                continue
            if kind == "powershell_decoded":
                text = ev.decoded or ev.command
            elif kind == "powershell_scriptblock":
                text = ev.command or ev.decoded
            elif kind == "script_static" and (ps_sample or interp in ("powershell.exe", "pwsh.exe")):
                text = ev.decoded or ev.command
            else:
                continue
            if text and text.strip():
                texts.append((str(text), f"commands:{kind}"))
        script = report.static.get("script") or {}
        if ps_sample and isinstance(script, dict):
            for layer in script.get("decoded_layers") or []:
                if isinstance(layer, str):
                    texts.append((layer, "static.script.decoded_layers"))
                elif isinstance(layer, dict):
                    for k in ("text", "content", "decoded", "value", "preview", "data"):
                        if isinstance(layer.get(k), str) and layer[k].strip():
                            texts.append((layer[k], "static.script.decoded_layers"))
                            break
        unique: dict[str, tuple[str, str]] = {}
        for text, source in texts:
            unique.setdefault(text.strip()[:5000], (text, source))
        return list(unique.values())

    def _ps_script(self, ctx, cfg: _Cfg) -> Optional[_Built]:
        selections: list[dict] = []
        based: list[str] = []
        seen: set[str] = set()
        count = 0
        for text, source in self._script_texts(ctx):
            if len(selections) >= min(cfg.max_items, 10) or ctx.cancelled:
                break
            frags = [f for f in C.script_snippets(ctx, text, max_snippets=cfg.max_fragments * 2, min_len=12,
                                                  max_len=min(cfg.max_len, 100))
                     if self._acceptable(ctx, cfg, f)][:cfg.max_fragments]
            if not frags:
                continue
            key = "\n".join(sorted(f.lower() for f in frags))
            if key in seen:
                continue
            seen.add(key)
            field_name = "ScriptBlockText|contains" + ("|all" if len(frags) > 1 else "")
            selections.append({field_name: _values([sigma_escape(f) for f in frags])})
            based.append(source)
            count += len(frags)
        if not selections:
            return None
        detection: dict[str, Any] = {}
        if len(selections) == 1:
            detection["selection"] = selections[0]
        else:
            for i, sel in enumerate(selections, 1):
                detection[f"selection_{i}"] = sel
        detection["condition"] = _condition(list(detection), "selection_")
        return _Built(detection, list(dict.fromkeys(based)), count)

    # ---------------------------------------------------------------- pipes
    @staticmethod
    def pipe_name(value: Any) -> str:
        """Sysmon ``PipeName`` form (``\\name``) of a pipe path, ``""`` for generic pipes."""
        text = clean_value(value).replace("/", "\\")
        if not text:
            return ""
        stripped = _PIPE_PREFIX_RE.sub("", text, count=1).strip("\\")
        if not stripped or len(stripped) < 3 or _GENERIC_PIPE_RE.match(stripped):
            return ""
        return "\\" + stripped

    def _pipe_created(self, ctx, cfg: _Cfg) -> Optional[_Built]:
        report = ctx.report
        names: list[str] = []
        sources: list[str] = []

        def add(value: Any, source: str) -> None:
            name = self.pipe_name(value)
            if name and name.lower() not in {n.lower() for n in names} and self._acceptable(ctx, cfg, name):
                names.append(name)
                sources.append(source)

        for ioc in C.ioc_list(report, "pipe", "low"):
            add(ioc.value, "ioc:pipe")
        state = report.dynamic.get("system_state") or {}
        pipes = state.get("named_pipes") if isinstance(state, dict) else None
        if isinstance(pipes, dict):
            for item in pipes.get("added") or []:
                attributed = isinstance(item, dict) and bool(item.get("attributed"))
                if not (attributed or cfg.system_pipes):
                    continue
                value = item.get("name") if isinstance(item, dict) else item
                add(value, "dynamic.system_state.named_pipes")
        names = names[:cfg.max_items]
        if not names:
            return None
        detection = {"selection": {"PipeName": _values([sigma_escape(n) for n in names])}, "condition": "selection"}
        return _Built(detection, list(dict.fromkeys(sources)), len(names))
