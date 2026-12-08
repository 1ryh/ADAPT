"""Map Frida agent call records onto normalised ADAPT report events.

Helper module of the ``api_trace`` plugin (pure functions, no Frida needed, so
the mapping can be unit tested with synthetic call records).

A call record looks like::

    {"t": 1765130000.5, "pid": 1234, "tid": 99, "api": "RegSetValueExW", "cat": "registry",
     "caller": "sample.exe", "caller_sys": false, "args": {...}, "ret": 0}
"""

from __future__ import annotations

import ipaddress
import ntpath
import re
from collections import Counter
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from adapt.core.models import (AnalysisReport, CommandEvent, Connection, DnsRecord, FileEvent, HttpRequest,
                               RegistryEvent, ts_to_iso)
from adapt.core.utils import is_ip, normalize_registry_key, truncate

SOURCE = "frida"
IOC_SOURCE = "dynamic:api_trace"

PROCESS_APIS = {"CreateProcessInternalW", "CreateProcessInternalA", "CreateProcessWithLogonW", "CreateProcessWithTokenW"}
SHELL_APIS = {"ShellExecuteExW", "ShellExecuteExA", "ShellExecuteW", "ShellExecuteA", "WinExec"}
REG_CREATE = {"RegCreateKeyExW", "RegCreateKeyExA"}
REG_SET = {"RegSetValueExW", "RegSetValueExA", "RegSetKeyValueW", "RegSetKeyValueA", "RegSetValueW", "RegSetValueA"}
REG_DELVAL = {"RegDeleteValueW", "RegDeleteValueA", "RegDeleteKeyValueW", "RegDeleteKeyValueA"}
REG_DELKEY = {"RegDeleteKeyExW", "RegDeleteKeyExA", "RegDeleteKeyW", "RegDeleteKeyA", "RegDeleteTreeW", "RegDeleteTreeA"}
FILE_CREATE = {"CreateFileW", "CreateFileA", "CreateFile2"}
FILE_DELETE = {"DeleteFileW", "DeleteFileA"}
FILE_MOVE = {"MoveFileExW", "MoveFileExA", "MoveFileWithProgressW", "MoveFileWithProgressA", "MoveFileW", "MoveFileA"}
FILE_COPY = {"CopyFileW", "CopyFileA", "CopyFileExW", "CopyFileExA", "CopyFile2"}
NET_CONNECT = {"connect", "WSAConnect"}
NET_DNS = {"getaddrinfo", "GetAddrInfoW", "GetAddrInfoExW", "GetAddrInfoExA", "gethostbyname",
           "DnsQuery_W", "DnsQuery_A", "DnsQuery_UTF8", "DnsQueryEx"}
NET_OPEN = {"InternetOpenW", "InternetOpenA", "WinHttpOpen"}
NET_SEND = {"HttpSendRequestW", "HttpSendRequestA", "HttpSendRequestExW", "HttpSendRequestExA", "WinHttpSendRequest"}
NET_URL = {"InternetOpenUrlW", "InternetOpenUrlA", "URLDownloadToFileW", "URLDownloadToFileA",
           "URLDownloadToCacheFileW", "URLDownloadToCacheFileA"}
MUTEX_CREATE = {"CreateMutexW", "CreateMutexA", "CreateMutexExW", "CreateMutexExA"}
MUTEX_OPEN = {"OpenMutexW", "OpenMutexA"}
PIPE_CREATE = {"CreateNamedPipeW", "CreateNamedPipeA"}
SERVICE_CREATE = {"CreateServiceW", "CreateServiceA"}
SERVICE_CONFIG = {"ChangeServiceConfigW", "ChangeServiceConfigA"}

EVENT_APIS = (PROCESS_APIS | SHELL_APIS | REG_CREATE | REG_SET | REG_DELVAL | REG_DELKEY | FILE_CREATE | FILE_DELETE
              | FILE_MOVE | FILE_COPY | NET_CONNECT | NET_DNS | NET_OPEN | NET_SEND | NET_URL | MUTEX_CREATE
              | MUTEX_OPEN | PIPE_CREATE | SERVICE_CREATE | SERVICE_CONFIG)

INTERPRETERS = {"cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "wscript.exe", "cscript.exe",
                "mshta.exe", "rundll32.exe", "regsvr32.exe", "wmic.exe", "msiexec.exe", "python.exe", "pythonw.exe",
                "java.exe", "javaw.exe", "bash.exe", "wsl.exe", "forfiles.exe"}
EXECUTABLE_EXT = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi"}
APP_PROTOCOLS = {80: "http", 8080: "http", 443: "tls", 8443: "tls", 53: "dns", 445: "smb", 21: "ftp", 25: "smtp",
                 587: "smtp", 6667: "irc"}

#: mutexes created by Windows components inside every process (WinINet, WIL, COM, CLR, ...)
BENIGN_MUTEXES = [re.compile(p, re.I) for p in (
    r"^(Local\\|Global\\)?ZonesCacheCounterMutex$", r"^(Local\\|Global\\)?ZonesLockedCacheCounterMutex$",
    r"^(Local\\)?_!MSFTHISTORY!_", r"!appdata!local!microsoft!windows!(inetcache|inetcookies|history)!",
    r"!ie5!", r"^(Local\\)?Wininet(StartupMutex|ConnectionMutex|ProxyRegistryMutex)$", r"^(Local\\)?RasPbFile$",
    r"^(Local\\)?SM0:\d+:\d+:Wil(Staging|Error)_\d+$", r"^(Local\\)?MSCTF\.", r"^(Local\\)?DBWinMutex$",
    r"^(Local\\)?SessionImmersiveColorMutex$", r"^(Local\\)?CicLoadWinSta", r"^(Local\\)?CLR_CASOFF_MUTEX$",
    r"^(Local\\)?__DDrawExclMode__$", r"^(Local\\)?__DDrawCheckExclMode__$", r"^(Local\\)?ThumbnailCache",
    r"^(Local\\)?WERReportingForProcess", r"^(Local\\)?RstrMgr", r"^(Local\\)?ShimCacheMutex$",
    r"^(Local\\)?MidiMapper_", r"^(Local\\)?Crypt32LogoffEvent$",
)]


def is_event_call(call: dict) -> bool:
    """True for calls that :func:`apply_calls` turns into report events."""
    return call.get("api") in EVENT_APIS


def is_benign_mutex(name: str) -> bool:
    return any(p.search(name or "") for p in BENIGN_MUTEXES)


def image_from_cmdline(cmd: str) -> str:
    cmd = (cmd or "").strip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd[1:]
    return cmd.split(" ", 1)[0] if cmd else ""


def _base(path: str) -> str:
    return ntpath.basename(path or "")


def _ok(call: dict) -> bool:
    return call.get("ret") in (1, True)


def _rc0(call: dict) -> bool:
    return call.get("ret") == 0


def _dns_ok(call: dict) -> bool:
    """getaddrinfo/DnsQuery return 0 on success, gethostbyname a non-NULL pointer (recorded as 1, NULL as 0)."""
    args = call.get("args") if isinstance(call.get("args"), dict) else {}
    if call.get("api") == "gethostbyname":
        return call.get("ret") == 1
    return call.get("ret") == 0 or (call.get("ret") == 1 and bool(args.get("answers")))


#: Winsock (getaddrinfo / gethostbyname) and DnsQuery error codes -> DNS response code names, so that
#: failed lookups read like captured DNS traffic (and count for the NXDOMAIN / DGA signature)
DNS_ERRORS = {
    11001: "NXDOMAIN",  # WSAHOST_NOT_FOUND (EAI_NONAME)
    11002: "SERVFAIL",  # WSATRY_AGAIN (EAI_AGAIN)
    11004: "NODATA",    # WSANO_DATA: the name exists but has no record of the requested type
    9001: "FORMERR", 9002: "SERVFAIL", 9003: "NXDOMAIN", 9004: "NOTIMP", 9005: "REFUSED",
    9501: "NODATA",     # DNS_INFO_NO_RECORDS
    1460: "TIMEOUT",    # ERROR_TIMEOUT
}


def _dns_rcode(call: dict, args: dict) -> str:
    """Response code of a resolver call ("" for asynchronous requests whose outcome is not traced)."""
    if args.get("async"):
        return ""
    if _dns_ok(call):
        return "NOERROR"
    # gethostbyname reports its error through WSAGetLastError (recorded by the agent as "error")
    raw = args.get("error") if call.get("api") == "gethostbyname" else call.get("ret")
    try:
        code = int(raw)
    except (TypeError, ValueError):
        return "FAILED"
    if code == 0:
        return "FAILED"
    return DNS_ERRORS.get(code, str(code))


def _norm_ip(ip: str) -> str:
    try:
        return ipaddress.ip_address(ip).compressed
    except ValueError:
        return ip


def _is_local_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_loopback or addr.is_unspecified
    except ValueError:
        return False


def _headers(raw: Optional[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in re.split(r"\r?\n", raw or ""):
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip():
                out[k.strip()] = truncate(v.strip(), 500)
    return out


class _Mapper:
    def __init__(self, report: AnalysisReport, user_sid: str, hostname: str, images: dict[int, str], whitelist: Any):
        self.report = report
        self.user_sid = user_sid
        self.hostname = (hostname or "").lower()
        self.images = images
        self.whitelist = whitelist
        self.counts: Counter = Counter()
        self.ip_domains: dict[str, str] = {}

    # ------------------------------------------------------------ helpers
    def proc(self, pid: Any) -> str:
        return _base(self.images.get(int(pid or 0), ""))

    def _wl(self, method: str, value: str) -> bool:
        if not self.whitelist or not value:
            return False
        try:
            return bool(getattr(self.whitelist, method)(value))
        except Exception:
            return False

    def common(self, call: dict) -> dict[str, Any]:
        pid = int(call.get("pid") or 0)
        return {"pid": pid, "process": self.proc(pid), "timestamp": ts_to_iso(call.get("t")), "source": SOURCE,
                "attributed": True}

    # ------------------------------------------------------------ process
    def process(self, call: dict, a: dict) -> None:
        cmd = a.get("cmdline") or a.get("app") or ""
        if not cmd:
            return
        child = int(a.get("child_pid") or 0)
        image = a.get("app") or image_from_cmdline(cmd)
        if child and _ok(call):
            self.images.setdefault(child, image)
        tags = [f"api:{call.get('api')}", f"ppid:{call.get('pid')}"]
        if a.get("suspended"):
            tags.append("suspended")
        if not _ok(call):
            tags.append("failed")
        interp = _base(image).lower()
        self.report.add_command(CommandEvent(kind="process", command=truncate(cmd, 4000),
                                             interpreter=interp if interp in INTERPRETERS else "",
                                             pid=child or int(call.get("pid") or 0),
                                             timestamp=ts_to_iso(call.get("t")), source=SOURCE, tags=tags))
        self.counts["commands"] += 1

    def shell(self, call: dict, a: dict) -> None:
        api = call.get("api")
        if api == "WinExec":
            cmd = a.get("cmdline") or ""
        else:
            cmd = " ".join(x for x in (a.get("file") or "", a.get("params") or "") if x)
        if not cmd.strip():
            return
        tags = [f"api:{api}"]
        if a.get("verb"):
            tags.append(f"verb:{a.get('verb')}")
        if a.get("child_pid"):
            tags.append(f"child:{a.get('child_pid')}")
        if not _ok(call):
            tags.append("failed")
        self.report.add_command(CommandEvent(kind="api", command=truncate(cmd, 4000), pid=int(call.get("pid") or 0),
                                             timestamp=ts_to_iso(call.get("t")), source=SOURCE, tags=tags))
        self.counts["commands"] += 1

    # ----------------------------------------------------------- registry
    def registry(self, call: dict, a: dict) -> None:
        api = call.get("api")
        if not _rc0(call):
            return
        key = a.get("key") or ""
        if not key or key.startswith("<hkey"):
            return
        key = normalize_registry_key(key, self.user_sid)
        if api in REG_CREATE:
            if a.get("disposition") != 1:  # REG_CREATED_NEW_KEY only
                return
            ev = RegistryEvent(action="key_created", key=key, **self.common(call))
        elif api in REG_SET:
            ev = RegistryEvent(action="value_set", key=key, value_name=a.get("value") or "",
                               data=truncate(str(a.get("data") or ""), 2000), data_type=a.get("type") or "",
                               **self.common(call))
        elif api in REG_DELVAL:
            ev = RegistryEvent(action="value_deleted", key=key, value_name=a.get("value") or "", **self.common(call))
        else:
            ev = RegistryEvent(action="key_deleted", key=key, **self.common(call))
        ev.noise = self._wl("registry_noise", ev.full_path) or self._wl("registry_noise", key)
        self.report.add_registry(ev)
        self.counts["registry"] += 1

    # -------------------------------------------------------------- files
    def _file(self, call: dict, action: str, path: str, new_path: str = "") -> None:
        if not path or path.startswith("\\\\.\\") or path.startswith("\\\\?\\pipe"):
            return
        ext = ntpath.splitext(new_path or path)[1].lower()
        ev = FileEvent(action=action, path=path, new_path=new_path or "", is_executable=ext in EXECUTABLE_EXT,
                       **self.common(call))
        ev.noise = self._wl("file_noise", new_path or path)
        self.report.add_file(ev)
        self.counts["files"] += 1

    def file(self, call: dict, a: dict) -> None:
        api = call.get("api")
        if api in FILE_CREATE:
            action = {"created": "created", "overwritten": "modified", "truncated": "modified",
                      "opened_write": "modified"}.get(a.get("action") or "")
            if action and _ok(call):
                self._file(call, action, a.get("path") or "")
        elif not _ok(call):
            return
        elif api in FILE_DELETE:
            self._file(call, "deleted", a.get("path") or "")
        elif api in FILE_MOVE:
            if a.get("new_path"):
                self._file(call, "renamed", a.get("path") or "", a.get("new_path") or "")
            else:
                self._file(call, "deleted", a.get("path") or "")
        elif api in FILE_COPY:
            self._file(call, "created", a.get("new_path") or "")

    # ------------------------------------------------------------ network
    def dns(self, call: dict, a: dict) -> None:
        host = (a.get("host") or "").strip().rstrip(".")
        low = host.lower()
        if not host or is_ip(host) or low in ("localhost", "") or low == self.hostname or \
                (self.hostname and low.startswith(self.hostname + ".")):
            return
        answers = [_norm_ip(x) if is_ip(x) else x for x in (a.get("answers") or []) if isinstance(x, str) and x]
        for ip in answers:
            if is_ip(ip):
                self.ip_domains.setdefault(ip, low)
        family = a.get("family")  # getaddrinfo hint (AF_INET / AF_INET6)
        qtype = a.get("qtype") or ("AAAA" if family == "ipv6" else "A" if family == "ipv4" else
                                   "AAAA" if answers and all(":" in x for x in answers) else "A")
        rcode = _dns_rcode(call, a)
        rec = DnsRecord(query=host, qtype=str(qtype), answers=answers, rcode=rcode, **self.common(call))
        rec.whitelisted = self._wl("domain", low)
        self.report.add_dns(rec)
        self.counts["dns"] += 1

    def connect(self, call: dict, a: dict) -> None:
        ip = a.get("ip") or ""
        if not ip or _is_local_ip(ip):
            return
        ip = _norm_ip(ip)
        port = int(a.get("port") or 0)
        state = "established" if call.get("ret") == 0 else ("pending" if a.get("pending") else "failed")
        c = self.common(call)
        conn = Connection(protocol=a.get("proto") if a.get("proto") in ("tcp", "udp") else "tcp", dst_ip=ip,
                          dst_port=port, state=state, app_protocol=APP_PROTOCOLS.get(port, ""),
                          domain=self.ip_domains.get(ip, ""), first_seen=c["timestamp"], last_seen=c["timestamp"],
                          pid=c["pid"], process=c["process"], source=SOURCE, attributed=True)
        conn.whitelisted = self._wl("ip", ip)
        self.report.add_connection(conn)
        self.counts["connections"] += 1

    def _http(self, call: dict, method: str, host: str, port: int, uri: str, secure: bool, agent: str = "",
              headers: Optional[dict] = None, body: str = "") -> None:
        if not host:
            return
        scheme = "https" if secure else "http"
        default = 443 if secure else 80
        url = f"{scheme}://{host}{'' if port in (0, default) else ':' + str(port)}{uri or '/'}"
        headers = dict(headers or {})
        ua = agent or next((v for k, v in headers.items() if k.lower() == "user-agent"), "")
        req = HttpRequest(method=(method or "GET").upper(), host=host, uri=uri or "/", url=url, user_agent=ua or "",
                          headers=headers, body_preview=truncate(body or "", 256), dst_port=port or default,
                          **self.common(call))
        req.whitelisted = self._wl("url", url) or self._wl("domain", host.lower())
        self.report.add_http(req)
        self.counts["http"] += 1

    def http_send(self, call: dict, a: dict) -> None:
        self._http(call, a.get("method") or "GET", a.get("host") or "", int(a.get("port") or 0), a.get("uri") or "/",
                   bool(a.get("secure")), a.get("agent") or "", _headers(a.get("headers")), a.get("body_preview") or "")

    def http_url(self, call: dict, a: dict) -> None:
        url = a.get("url") or ""
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return
        secure = parts.scheme.lower() == "https"
        try:
            port = parts.port or (443 if secure else 80)
        except ValueError:
            port = 443 if secure else 80
        uri = parts.path or "/"
        if parts.query:
            uri += "?" + parts.query
        self._http(call, "GET", parts.hostname, port, uri, secure, a.get("agent") or "", _headers(a.get("headers")))
        if call.get("api", "").startswith("URLDownload") and _ok(call) and a.get("file"):
            self._file(call, "created", a.get("file") or "")

    # --------------------------------------------------------- iocs, misc
    def ioc_agent(self, call: dict, a: dict) -> None:
        agent = (a.get("agent") or "").strip()
        if agent:
            self.report.add_ioc("user_agent", agent, IOC_SOURCE, context=f"{call.get('api')} (pid {call.get('pid')})")
            self.counts["iocs"] += 1

    def mutex(self, call: dict, a: dict, opened: bool) -> None:
        name = (a.get("name") or "").strip()
        if not name or not _ok(call) and not opened:
            return
        if opened:
            ctx = "opened (existence check)" + ("" if _ok(call) else ", did not exist")
            conf = "low"
        else:
            ctx = "created" + (" (already existed)" if a.get("already_exists") else "")
            conf = "medium"
        self.report.add_ioc("mutex", name, IOC_SOURCE, context=f"{ctx} by {self.proc(call.get('pid')) or call.get('pid')}",
                            confidence=conf, whitelisted=is_benign_mutex(name))
        self.counts["iocs"] += 1

    def pipe(self, call: dict, a: dict) -> None:
        name = (a.get("name") or "").strip()
        if name and _ok(call):
            self.report.add_ioc("pipe", name, IOC_SOURCE, context=f"CreateNamedPipe by {self.proc(call.get('pid'))}")
            self.counts["iocs"] += 1

    def service(self, call: dict, a: dict) -> None:
        name = (a.get("name") or "").strip()
        binpath = (a.get("binary_path") or "").strip()
        if not name and not binpath:
            return
        if name:
            self.report.add_ioc("service", name, IOC_SOURCE, context=truncate(binpath, 300),
                                confidence="high" if _ok(call) else "medium")
            self.counts["iocs"] += 1
        if binpath or call.get("api") in SERVICE_CREATE:
            tags = [f"api:{call.get('api')}"] + ([f"service:{name}"] if name else [])
            if a.get("start_type") is not None:
                tags.append(f"start_type:{a.get('start_type')}")
            if not _ok(call):
                tags.append("failed")
            self.report.add_command(CommandEvent(kind="service", command=truncate(binpath or name, 4000),
                                                 pid=int(call.get("pid") or 0), timestamp=ts_to_iso(call.get("t")),
                                                 source=SOURCE, tags=tags))
            self.counts["commands"] += 1

    # ----------------------------------------------------------- dispatch
    def apply(self, calls: Iterable[dict]) -> Counter:
        calls = [c for c in calls if isinstance(c, dict)]
        dns_calls = [c for c in calls if c.get("api") in NET_DNS]
        for c in calls:  # learn child images and ip -> domain first
            a = c.get("args") if isinstance(c.get("args"), dict) else {}
            if c.get("api") in PROCESS_APIS and _ok(c):
                try:
                    child = int(a.get("child_pid") or 0)
                except (TypeError, ValueError):
                    child = 0
                image = a.get("app") or image_from_cmdline(str(a.get("cmdline") or ""))
                if child and image:
                    self.images.setdefault(child, str(image))
            elif c.get("api") in NET_DNS:
                for ip in a.get("answers") or []:
                    if isinstance(ip, str) and is_ip(ip):
                        self.ip_domains.setdefault(_norm_ip(ip), str(a.get("host") or "").lower())
        # successful lookups first: add_dns() keeps the first rcode of a (query, qtype), so a failed retry or
        # sub-query must not mask the answers of a successful one
        dns_calls.sort(key=lambda c: 0 if _dns_ok(c) else 1)
        for c in dns_calls:
            self._dispatch(c)
        for c in calls:
            if c.get("api") not in NET_DNS:
                self._dispatch(c)
        return self.counts

    def _dispatch(self, c: dict) -> None:
        api = c.get("api")
        a = c.get("args") or {}
        try:
            if api in PROCESS_APIS:
                self.process(c, a)
            elif api in SHELL_APIS:
                self.shell(c, a)
            elif api in REG_CREATE or api in REG_SET or api in REG_DELVAL or api in REG_DELKEY:
                self.registry(c, a)
            elif api in FILE_CREATE or api in FILE_DELETE or api in FILE_MOVE or api in FILE_COPY:
                self.file(c, a)
            elif api in NET_DNS:
                self.dns(c, a)
            elif api in NET_CONNECT:
                self.connect(c, a)
            elif api in NET_SEND:
                self.http_send(c, a)
            elif api in NET_URL:
                self.http_url(c, a)
            elif api in NET_OPEN:
                self.ioc_agent(c, a)
            elif api in MUTEX_CREATE:
                self.mutex(c, a, opened=False)
            elif api in MUTEX_OPEN:
                self.mutex(c, a, opened=True)
            elif api in PIPE_CREATE:
                self.pipe(c, a)
            elif api in SERVICE_CREATE or api in SERVICE_CONFIG:
                self.service(c, a)
        except Exception as exc:  # one malformed record must not stop the mapping
            self.counts["mapping_errors"] += 1
            self.counts[f"error:{type(exc).__name__}"] += 1


def apply_calls(report: AnalysisReport, calls: Iterable[dict], *, user_sid: str = "", hostname: str = "",
                images: Optional[dict[int, str]] = None, whitelist: Any = None) -> dict[str, int]:
    """Add the events derived from ``calls`` to ``report``; returns per-kind counters."""
    mapper = _Mapper(report, user_sid, hostname, dict(images or {}), whitelist)
    return dict(mapper.apply(calls))
