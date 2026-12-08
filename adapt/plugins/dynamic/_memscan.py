"""Process memory scanning helpers used by the memory monitor (helper module).

The scanner walks the address space of a process with ``VirtualQueryEx`` and

* reads committed **private executable** regions (injected code, unpacked
  payloads, JIT code) and checks for a PE header at the region start or at the
  start of the enclosing allocation,
* extracts printable ASCII / UTF-16LE strings from those regions and from
  private readable regions (heaps, stacks) within a byte budget.

Nothing is ever written to the target process.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Optional

from adapt.core import iocs, utils
from adapt.plugins.dynamic import _ntapi

MB = 1024 * 1024
_HEADER_PROBE = 0x1000

#: characters regarded as "normal" inside a memory string (everything else counts as noise)
_GOOD_CHARS = ("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
               " ._-:/\\@=?&%,;()[]{}'\"+#$!~*<>|")
_DELETE_GOOD = str.maketrans("", "", _GOOD_CHARS)
_ALNUM_DELETE = str.maketrans("", "", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def string_quality_ok(s: str) -> bool:
    """Cheap filter that drops binary garbage such as ``AAAAAAA`` or ``@@@@@@``."""
    n = len(s)
    if n < 4 or len(set(s)) < 4:
        return False
    if len(s.translate(_DELETE_GOOD)) > n * 0.1:
        return False
    alnum = n - len(s.translate(_ALNUM_DELETE))
    return alnum >= max(3, n * 0.5)


@dataclass
class ExecRegion:
    base: int
    size: int
    protect: int
    allocation_base: int
    data: bytes = b""
    has_mz: bool = False
    header_at: str = ""          # "region" | "allocation" | ""
    pe: dict = field(default_factory=dict)
    truncated: bool = False


@dataclass
class ProcessMemory:
    pid: int
    process: str = ""
    image: str = ""
    regions: int = 0             # committed regions seen
    private_exec: list[ExecRegion] = field(default_factory=list)
    bytes_read: int = 0          # executable bytes read
    strings_bytes: int = 0       # bytes scanned for strings
    error: str = ""
    truncated: bool = False

    def summary(self) -> dict:
        return {"pid": self.pid, "process": self.process, "regions": self.regions,
                "private_exec": len(self.private_exec),
                "pe_regions": sum(1 for r in self.private_exec if r.has_mz),
                "bytes_read": self.bytes_read, "strings_bytes": self.strings_bytes,
                "truncated": self.truncated, "error": self.error}


class StringCollector:
    """De-duplicating, size-capped collection of memory strings (insertion ordered)."""

    def __init__(self, min_length: int = 6, max_strings: int = 50000, max_length: int = 2048):
        self.min_length = max(4, int(min_length))
        self.max_strings = max(1, int(max_strings))
        self.max_length = max_length
        self._strings: dict[str, None] = {}

    @property
    def full(self) -> bool:
        return len(self._strings) >= self.max_strings

    def feed(self, data: bytes) -> None:
        if self.full or not data:
            return
        for _off, text, _enc in utils.extract_strings(data, self.min_length, max_strings=10 ** 7, wide=True):
            text = text.strip()
            if len(text) < self.min_length or not string_quality_ok(text):
                continue
            if len(text) > self.max_length:
                text = text[: self.max_length]
            if text not in self._strings:
                self._strings[text] = None
                if len(self._strings) >= self.max_strings:
                    return

    def strings(self) -> list[str]:
        return list(self._strings)

    def extend(self, strings) -> None:
        """Add already extracted strings (de-duplicated, within the cap)."""
        for text in strings:
            if len(self._strings) >= self.max_strings:
                return
            if text and text not in self._strings:
                self._strings[text] = None

    def __len__(self) -> int:
        return len(self._strings)


#: strings that only exist in ADAPT's own Frida agent (prefix line, identifiers, comments)
AGENT_MARKERS = ("ADAPT_OPTIONS", "procHandles", "threadHandles", "famGuards", "hookedAddrs",
                 "LOADER-LOCK SAFETY", "svcHandles")


class AgentStringFilter:
    """Recognises the strings of ADAPT's own Frida agent in the memory of an instrumented process.

    The API tracer injects ``agent.js`` into every process of the sample, so its source lines,
    string literals and identifiers sit in the JS heap of the target. Left alone they look like
    sample data - anti-VM device names, injection API names, ``this.ph`` "domains" - and produce
    findings about ADAPT instead of the sample. When a process holds agent markers, every string
    that is part of the agent source (or contains a marker) is dropped. Trade-off: a sample string
    that happens to be a substring of the agent source is lost for *that* process; the API trace
    itself still records the behaviour.
    """

    def __init__(self, source: str, markers=AGENT_MARKERS):
        self.source = source or ""
        self.markers = tuple(m for m in markers if m)

    @classmethod
    def from_resource(cls) -> Optional["AgentStringFilter"]:
        """Filter for the bundled agent (``None`` when it cannot be read)."""
        try:
            from adapt.core import paths
            text = paths.resource("frida", "agent.js").read_text(encoding="utf-8", errors="replace")
        except Exception:
            return None
        return cls(text) if text.strip() else None

    def present(self, strings) -> bool:
        """True when the agent is (or was) loaded in the process these strings come from."""
        markers = self.markers
        return any(m in s for s in strings for m in markers)

    def is_agent_string(self, text: str) -> bool:
        return text in self.source or any(m in text for m in self.markers)

    def filter(self, strings) -> list[str]:
        return [s for s in strings if not self.is_agent_string(s)]


class MemoryScanner:
    """Scans processes within global byte budgets (shared by all processes of one analysis)."""

    def __init__(self, *, max_region_mb: float = 16, max_total_mb: float = 256, strings_max_mb: float = 64,
                 collector: Optional[StringCollector] = None, cancelled: Optional[Callable[[], bool]] = None):
        self.max_region = max(1, int(float(max_region_mb) * MB))
        self.exec_budget = max(0, int(float(max_total_mb) * MB))
        self.strings_budget = max(0, int(float(strings_max_mb) * MB))
        self.collector = collector
        self.cancelled = cancelled or (lambda: False)
        self.regions_scanned = 0

    def scan(self, pid: int, process: str = "", strings_share: Optional[int] = None) -> ProcessMemory:
        """Scan one process. ``strings_share`` limits the string bytes for this process."""
        result = ProcessMemory(pid=pid, process=process)
        handle, err = _ntapi.open_process(pid, _ntapi.PROCESS_QUERY_INFORMATION | _ntapi.PROCESS_VM_READ)
        if not handle and err == _ntapi.ERROR_ACCESS_DENIED:
            handle, err = _ntapi.open_process(pid, _ntapi.PROCESS_QUERY_LIMITED_INFORMATION | _ntapi.PROCESS_VM_READ)
        if not handle:
            result.error = _ntapi.error_text(err)
            return result
        try:
            result.image = _ntapi.process_image_path(handle)
            if not result.process and result.image:
                result.process = result.image.replace("/", "\\").rsplit("\\", 1)[-1]
            self._walk(handle, result, strings_share)
        except Exception as exc:  # pragma: no cover - defensive
            result.error = f"scan failed: {exc}"
        finally:
            _ntapi.close_handle(handle)
        return result

    # ----------------------------------------------------------------- walk
    def _walk(self, handle: int, result: ProcessMemory, strings_share: Optional[int]) -> None:
        share = self.strings_budget if strings_share is None else min(strings_share, self.strings_budget)
        readable_private: list[_ntapi.MemoryRegion] = []
        checked_alloc: dict[int, dict] = {}
        for region in _ntapi.iter_memory_regions(handle):
            if self.cancelled():
                result.truncated = True
                return
            if not region.committed:
                continue
            result.regions += 1
            if not region.private or not region.readable:
                continue
            if not region.executable:
                readable_private.append(region)
                continue
            # committed private executable region
            self.regions_scanned += 1
            want = min(region.size, self.max_region)
            if want > self.exec_budget:
                want = self.exec_budget
                result.truncated = True
            data = _ntapi.read_memory(handle, region.base, want) if want > 0 else b""
            self.exec_budget -= len(data)
            result.bytes_read += len(data)
            entry = ExecRegion(base=region.base, size=region.size, protect=region.protect,
                               allocation_base=region.allocation_base, data=data,
                               truncated=len(data) < region.size)
            info = _ntapi.pe_header_info(data[:_HEADER_PROBE]) if data else {}
            if info:
                entry.has_mz, entry.header_at, entry.pe = True, "region", info
            elif region.allocation_base and region.allocation_base != region.base:
                alloc = region.allocation_base
                if alloc not in checked_alloc:
                    head = _ntapi.read_memory(handle, alloc, _HEADER_PROBE, page_fallback=False)
                    checked_alloc[alloc] = _ntapi.pe_header_info(head) if head else {}
                if checked_alloc[alloc]:
                    entry.has_mz, entry.header_at, entry.pe = True, "allocation", checked_alloc[alloc]
            result.private_exec.append(entry)
            if self.collector is not None and data and share > 0:
                chunk = data[:share]
                self.collector.feed(chunk)
                share -= len(chunk)
                self.strings_budget -= len(chunk)
                result.strings_bytes += len(chunk)
        # strings from private readable (heap / stack) regions
        if self.collector is None:
            return
        for region in readable_private:
            if share <= 0 or self.strings_budget <= 0 or self.collector.full:
                break
            if self.cancelled():
                result.truncated = True
                return
            want = min(region.size, self.max_region, share, self.strings_budget)
            data = _ntapi.read_memory(handle, region.base, want)
            if not data:
                continue
            self.collector.feed(data)
            share -= len(data)
            self.strings_budget -= len(data)
            result.strings_bytes += len(data)

    def read_dump(self, pid: int, region: ExecRegion) -> bytes:
        """Bytes to dump for ``region`` (from the allocation base when the PE header lives there)."""
        if region.header_at != "allocation":
            return region.data
        handle, _err = _ntapi.open_process(pid, _ntapi.PROCESS_QUERY_LIMITED_INFORMATION | _ntapi.PROCESS_VM_READ)
        if not handle:
            return region.data
        try:
            length = min(region.base + region.size - region.allocation_base, self.max_region)
            data = _ntapi.read_memory(handle, region.allocation_base, length)
            return data or region.data
        finally:
            _ntapi.close_handle(handle)


# ------------------------------------------------------------ noise filter
#: domains (and their sub-domains) that show up in the memory of virtually every process:
#: XML / schema namespaces and PKI infrastructure embedded in certificates / CRL distribution points
DEFAULT_NOISE_DOMAINS = [
    "w3.org", "xmlsoap.org", "openxmlformats.org", "purl.org", "schema.org", "json-schema.org", "apache.org",
    "ietf.org", "unicode.org", "oasis-open.org", "iana.org", "ecma-international.org", "xml.org", "adobe.com",
    "example.com", "example.org", "example.net", "schemas.microsoft.com", "schemas.xmlsoap.org",
    "digicert.com", "globalsign.com", "globalsign.net", "entrust.net", "verisign.com", "thawte.com",
    "geotrust.com", "symcb.com", "symcd.com", "symauth.com", "sectigo.com", "usertrust.com", "comodo.com",
    "comodoca.com", "comodoca4.com", "securetrust.com", "trustwave.com", "godaddy.com", "starfieldtech.com",
    "letsencrypt.org", "lencr.org", "identrust.com", "quovadisglobal.com", "certum.pl", "emsign.com", "fnmt.es",
    "incommon.org", "ssl.com", "amazontrust.com", "pki.goog", "buypass.no", "harica.gr", "actalis.it",
    "swisssign.net", "certigna.fr", "accv.es", "e-szigno.hu", "netlock.hu", "camerfirma.com", "d-trust.net",
    "telesec.de", "secomtrust.net", "cybertrust.ne.jp", "wosign.com", "startssl.com", "twca.com.tw",
]

#: regular expressions for memory strings that are never interesting (CLR type names, system paths, ...)
DEFAULT_STRING_NOISE = [
    r"^(?:System|Microsoft|Windows|Internal|Interop|MS\.Internal|Newtonsoft)\.[A-Z]",
    r"(?i)\\Windows\\(?:System32|SysWOW64|WinSxS|Microsoft\.NET|assembly|servicing|SystemApps|SystemResources)\\",
    r"(?i)\\Program Files(?: \(x86\))?\\(?:WindowsPowerShell|Windows Defender|Common Files\\Microsoft Shared)\\",
    r"(?i)\\ProgramData\\Microsoft\\Windows Defender\\",
    r"(?i)__PSScriptPolicyTest_",
    r"^[A-Z][a-z]+-[A-Za-z]+\.(?:COM|EXE|BAT|CMD|VBS|VBE|JS|JSE|WSF|WSH|MSC|CPL|PY|PYW)$",  # cmdlet PATHEXT probes
    r"(?i)https?://(?:[\w-]+\.)*(?:w3\.org|xmlsoap\.org|openxmlformats\.org|purl\.org|schemas\.microsoft\.com)/",
    r"^[A-Za-z_][A-Za-z0-9_()]{1,40}=",          # environment block entries (NAME=value)
    r"^[#=][A-Za-z_][A-Za-z0-9_():]{0,40}=",     # hidden / mis-aligned env entries (=C:=C:\..., =ExitCode=...)
]

_PKI_LABEL_RE = re.compile(r"^(?:crl\d*|crt|ocsp\d*|cacerts?|repository|pki|aia|cdp|certs?|certificates|cps|"
                           r"validation|status|ts|timestamp)$")
_PKI_TOKEN_RE = re.compile(r"(?:^|[.-])(?:crl\d*|ocsp\d*|cps|pki|cacerts?)(?:[.-]|$)")
#: 16-bit era executables whose names parse as .com domains (more.com, chcp.com, ...)
_DOS_COM = frozenset({"more", "command", "chcp", "mode", "tree", "format", "edit", "diskcopy", "keyb",
                      "graftabl", "loadfix", "debug", "edlin", "exe2bin", "win", "kb16", "diskcomp"})
_NAMESPACE_LABELS = frozenset({"system", "microsoft", "windows", "mscorlib", "netstandard", "interop",
                               "internal", "newtonsoft"})
_PKI_PATH_RE = re.compile(r"\.(?:crl|crt|cer|der|p7c|p7b|xsd|dtd)$|/cps(?:/|$)|/repository(?:/|$)|/pki(?:ops)?/",
                          re.I)
_SLDS = frozenset({"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go"})
_DELIM_BEFORE = frozenset(" \t\"'=(,;[{<|`")
_DELIM_AFTER = frozenset(" \t\"':/),;]}>|?`")
_SCHEME_HOST_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,15}://(?:[^/@\s]*@)?\[?([^/\]:?#\s]+)", re.I)
_UA_PATH_RE = re.compile(r"^[\w.-]+/v?\d[\w.]*/")      # "WindowsPowerShell/v1.0/..." is a path, not a UA
_BARE_SYSDIR_RE = re.compile(r"(?i)^[a-z]:\\(?:windows(?:\\(?:system32|syswow64|system))?|program files(?: \(x86\))?"
                             r"|programdata|users)?\\?$")
_COMMON_TLDS = frozenset({"com", "net", "org", "info", "biz", "ru", "cn", "top", "xyz", "io", "ly", "me", "co",
                          "us", "uk", "de", "fr", "nl", "su", "cc", "tk", "ml", "ga", "cf", "gq", "pw", "online",
                          "site", "club", "live", "shop", "app", "dev", "in", "br", "ir", "kr", "jp", "ua", "pl",
                          "eu", "to", "ws", "gl", "gg", "link", "click", "icu", "vip", "win", "bid", "work"})


def local_addresses() -> set[str]:
    """IPv4 addresses of this machine (they show up in the memory of every networked process)."""
    out: set[str] = set()
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if getattr(a, "family", None) == 2 and a.address:      # AF_INET
                    out.add(a.address)
    except Exception:
        pass
    try:
        import socket
        for info in socket.getaddrinfo(socket.gethostname(), None, 2):
            out.add(info[4][0])
    except Exception:
        pass
    return out


def registrable(domain: str) -> str:
    """Approximate registrable part (``a.b.example.co.uk`` -> ``example.co.uk``)."""
    labels = domain.lower().strip(".").split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


class MemoryNoiseFilter:
    """Separates indicators worth reporting from the noise every process carries in memory.

    Rules: whitelist / noise-domain suffixes, PKI hosts and paths, CLR namespaces, numeric
    labels, fragments of well-known domains (``osoft.com`` from ``microsoft.com``), OID / version
    look-alike IP addresses and - for domains and IPs - a credible context: inside a URL, the whole
    string, or delimited on both sides (not merely at the start of a possibly truncated string).
    """

    def __init__(self, whitelist=None, noise_domains=None, string_noise=None, known_domains=(),
                 local_ips=None):
        self.whitelist = whitelist
        self.local_ips = set(local_addresses() if local_ips is None else local_ips)
        self.noise_domains = [str(d).lower().strip().lstrip("*").strip(".")
                              for d in (DEFAULT_NOISE_DOMAINS if noise_domains is None else noise_domains) if d]
        self.string_noise: list[re.Pattern] = []
        for pat in (DEFAULT_STRING_NOISE if string_noise is None else string_noise):
            try:
                self.string_noise.append(re.compile(pat))
            except (re.error, TypeError):
                continue
        known = set(self.noise_domains) | {str(d).lower().lstrip("*").strip(".") for d in known_domains if d}
        known |= {str(d).lower().lstrip("*").strip(".") for d in (getattr(whitelist, "domains", None) or [])}
        self._known_reg = {registrable(d) for d in known if "." in d}

    # ------------------------------------------------------------ verdicts
    def whitelisted_domain(self, domain: str) -> bool:
        return bool(self.whitelist is not None and self.whitelist.domain(domain))

    def domain_reason(self, domain: str, *, in_url: bool = False) -> str:
        """Empty string when ``domain`` is plausible, otherwise the reason it is noise."""
        raw = (domain or "").strip().rstrip(".")
        if not iocs.is_valid_domain(raw, strict=not in_url, in_url=in_url):
            return "invalid"
        tld = raw.rsplit(".", 1)[-1]
        if not (tld.islower() or tld.isupper()) or (tld.isupper() and not raw.isupper()):
            return "mixed-case"
        d = raw.lower()
        labels = d.split(".")
        if utils.domain_matches(d, self.noise_domains):
            return "noise-domain"
        if len(labels) >= 3 and (_PKI_LABEL_RE.match(labels[0]) or _PKI_TOKEN_RE.search(".".join(labels[:-2]))):
            return "pki-host"
        if labels[0] in _NAMESPACE_LABELS:
            return "namespace"
        if all(lbl.isdigit() for lbl in labels[:-1]):
            return "numeric"
        if len(labels) == 2 and labels[1] == "com" and labels[0] in _DOS_COM:
            return "dos-executable"
        reg = registrable(d)
        for known in self._known_reg:
            if len(known) > len(reg):
                if known.endswith(reg) and known[-len(reg) - 1] != ".":
                    return "fragment"
                if known.startswith(reg):
                    return "truncated"
        return ""

    def domain_ok(self, domain: str, *, in_url: bool = False, allow_whitelisted: bool = False) -> bool:
        if self.domain_reason(domain, in_url=in_url):
            return False
        return allow_whitelisted or not self.whitelisted_domain(domain)

    def ip_ok(self, ip: str, *, allow_whitelisted: bool = False) -> bool:
        if ip in self.local_ips or not iocs.is_interesting_ip(ip):     # the host's own addresses
            return False
        try:
            import ipaddress
            if not ipaddress.ip_address(ip).is_global:      # CGNAT, TEST-NETs, benchmarking ranges
                return False
        except ValueError:
            return False
        octets = [int(o) for o in ip.split(".")]
        if octets[0] <= 2 and octets[1] < 10:                # OIDs such as 1.3.6.1 / 2.5.29.15
            return False
        if sum(o < 10 for o in octets) >= 3:                 # versions such as 6.1.7.6
            return False
        return allow_whitelisted or self.whitelist is None or not self.whitelist.ip(ip)

    def url_ok(self, url: str, *, allow_whitelisted: bool = False) -> bool:
        m = _SCHEME_HOST_RE.match(url or "")
        if not m:
            return False
        host = m.group(1).lower()
        if _IP_RE.fullmatch(host):
            if not self.ip_ok(host, allow_whitelisted=allow_whitelisted):
                return False
        elif host != "localhost" and not self.domain_ok(host, in_url=True, allow_whitelisted=allow_whitelisted):
            return False
        path = url[m.end():].split("?", 1)[0].split("#", 1)[0]
        if _PKI_PATH_RE.search(path):
            return False
        return not any(p.search(url) for p in self.string_noise)

    def noise_string(self, s: str) -> bool:
        return any(p.search(s) for p in self.string_noise)

    # ------------------------------------------------------------ context
    @staticmethod
    def _credible_at(s: str, start: int, end: int) -> bool:
        if start == 0:
            rest = s[end:]
            if not (rest == "" or re.fullmatch(r":\d{1,5}/?", rest)):
                return False
            token = s[start:end]
            if not any(c.isalpha() for c in token):
                return True                                   # IPv4 address
            labels = token.lower().split(".")
            # a short name at the very start of a string is often the tail of a truncated string
            return len(labels[-2]) >= 4 or labels[-1] in _COMMON_TLDS
        before, after = s[start - 1], (s[end] if end < len(s) else "")
        if s[:start].endswith("://") or before == "@":
            return True
        return before in _DELIM_BEFORE and (after == "" or after in _DELIM_AFTER)

    def credible_values(self, strings: list[str], domains: set[str], ips: set[str]) -> set[str]:
        """Subset of ``domains`` / ``ips`` (lower case) seen in a credible context."""
        found: set[str] = set()
        if not domains and not ips:
            return found
        for s in strings:
            if "." not in s:
                continue
            if domains:
                for m in _DOMAIN_RE.finditer(s):
                    orig = m.group(1)
                    cand = orig.lower()
                    if cand not in domains or cand in found:
                        continue
                    tld = orig.rsplit(".", 1)[-1]
                    if (tld.islower() or tld.isupper()) and self._credible_at(s, m.start(1), m.end(1)):
                        found.add(cand)
            if ips:
                for m in _IP_RE.finditer(s):
                    cand = m.group(0)
                    if cand in ips and cand not in found and self._credible_at(s, m.start(), m.end()):
                        found.add(cand)
        return found

    def extract(self, strings: list[str], limit: int = 200) -> dict[str, list[str]]:
        """``adapt.core.iocs.extract_iocs`` over the strings, minus memory noise.

        Whitelisted (benign infrastructure) values are kept - they are flagged when reported.
        """
        usable = [s for s in strings if not self.noise_string(s)]
        found = iocs.extract_iocs("\n".join(usable), limit=max(limit * 5, 500))
        urls = [u for u in found.get("url", []) if self.url_ok(u, allow_whitelisted=True)]
        url_hosts = set()
        for u in urls:
            m = _SCHEME_HOST_RE.match(u)
            if m:
                url_hosts.add(m.group(1).lower())
        doms = [d for d in found.get("domain", []) if self.domain_ok(d, allow_whitelisted=True)
                or (d in url_hosts and self.domain_ok(d, in_url=True, allow_whitelisted=True))]
        ips = [i for i in found.get("ip", []) if self.ip_ok(i, allow_whitelisted=True)]
        credible = self.credible_values(usable, {d for d in doms if d not in url_hosts},
                                        {i for i in ips if i not in url_hosts})
        out = dict(found)
        out["url"] = urls[:limit]
        out["domain"] = [d for d in doms if d in url_hosts or d in credible][:limit]
        out["ip"] = [i for i in ips if i in url_hosts or i in credible][:limit]
        out["email"] = [e for e in found.get("email", [])
                        if self.domain_ok(e.rsplit("@", 1)[-1], in_url=True, allow_whitelisted=True)][:limit]
        for key in ("path", "registry", "pdb"):
            out[key] = [v for v in found.get(key, []) if not self.noise_string(v)][:limit]
        out["path"] = [v for v in out["path"] if ";" not in v and not _BARE_SYSDIR_RE.match(v)]
        out["user_agent"] = [v for v in found.get("user_agent", []) if not _UA_PATH_RE.match(v)][:limit]
        for key in out:
            out[key] = out[key][:limit]
        return out


# ------------------------------------------------------------- interesting
_URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>]{4,}", re.I)
_IP_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_DOMAIN_RE = re.compile(r"(?<![\w.@-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,24})(?![\w-])")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")
_USERPATH_RE = re.compile(r"\\(?:AppData|Temp|ProgramData|Users\\Public|Start Menu\\Programs\\Startup)\\[^\r\n\"]*?"
                          r"\.(?:exe|dll|ps1|vbs|js|jse|bat|cmd|hta|scr|lnk|jar|wsf)\b", re.I)
_UA_RE = re.compile(r"Mozilla/\d\.\d \(|User-Agent:", re.I)
_B64_RE = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-]{12,64}$")

#: SUSPICIOUS_KEYWORDS entries that are inherent to interpreters / the CLR and say nothing in memory
_KEYWORD_NOISE = {"system.management.automation", "add-type", "content-type:", "screenshot", "local state",
                  "wscript", "cscript", "msiexec", "rundll32", "regsvr32", "bitcoin", "ransom", "lsass",
                  "get /", "post /", "user-agent:", "sam\\sam\\domains", "inprocserver32", "expand ", "sandboxie",
                  "anubis", "qemu", "-nop "}


def _keyword_regex() -> Optional[re.Pattern]:
    try:
        from adapt.core.iocs import SUSPICIOUS_KEYWORDS
    except Exception:  # pragma: no cover
        return None
    words = sorted({w for ws in SUSPICIOUS_KEYWORDS.values() for w in ws if w.lower() not in _KEYWORD_NOISE},
                   key=len, reverse=True)
    if not words:
        return None
    return re.compile("|".join(re.escape(w) for w in words), re.I)


_KEYWORD_RE = _keyword_regex()


def _token_unusual(s: str) -> bool:
    if not _TOKEN_RE.match(s):
        return False
    classes = sum(bool(re.search(p, s)) for p in ("[a-z]", "[A-Z]", "[0-9]"))
    if classes < 3:
        return False
    if re.fullmatch(r"[0-9A-Fa-f-]+", s):        # hashes / GUIDs
        return False
    return utils.shannon_entropy(s.encode()) >= 3.5


def score_string(s: str, *, domain_ok: Callable[[str], bool], ip_ok: Callable[[str], bool],
                 url_ok: Callable[[str], bool]) -> int:
    """Heuristic interest score of a memory string (0 = boring)."""
    score = 0
    url = _URL_RE.search(s)
    if url and url_ok(url.group(0)):
        score += 6
    else:
        for m in _DOMAIN_RE.finditer(s):
            if domain_ok(m.group(1)) and MemoryNoiseFilter._credible_at(s, m.start(1), m.end(1)):
                score += 4
                break
    ip = _IP_RE.search(s)
    if ip and ip_ok(ip.group(0)) and MemoryNoiseFilter._credible_at(s, ip.start(), ip.end()):
        score += 4
    email = _EMAIL_RE.search(s)
    if email and domain_ok(email.group(0).rsplit("@", 1)[-1]):
        score += 2
    if _UA_RE.search(s):
        score += 3
    if _USERPATH_RE.search(s):
        score += 3
    # weak signals: interpreters / the CLR keep long lists of "suspicious" API and cmdlet names in
    # memory (e.g. PowerShell's script block auto-logging list), so these never qualify on their own
    if _KEYWORD_RE is not None and _KEYWORD_RE.search(s):
        score += 1
    if _B64_RE.match(s):
        score += 1
    elif score == 0 and _token_unusual(s):
        score += 1
    return score


def interesting_strings(strings: list[str], *, domain_ok: Callable[[str], bool], ip_ok: Callable[[str], bool],
                        url_ok: Callable[[str], bool], noise: list[re.Pattern], exclude: list[str],
                        limit: int = 200, min_len: int = 6, max_len: int = 128, min_score: int = 2) -> list[str]:
    """Pick at most ``limit`` strings worth turning into memory signatures."""
    scored: list[tuple[int, int, str]] = []
    seen: set[str] = set()
    excl = [e.lower() for e in exclude if e]
    for idx, s in enumerate(strings):
        if not (min_len <= len(s) <= max_len) or s in seen:
            continue
        low = s.lower()
        if any(e in low for e in excl) or any(p.search(s) for p in noise):
            continue
        seen.add(s)
        score = score_string(s, domain_ok=domain_ok, ip_ok=ip_ok, url_ok=url_ok)
        if score >= min_score:
            scored.append((-score, idx, s))
    scored.sort()
    return [s for _neg, _idx, s in scored[:limit]]
