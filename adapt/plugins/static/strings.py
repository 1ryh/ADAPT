"""Printable strings: indicators, suspicious keywords, base64 blobs and ranked YARA rule candidates."""

from __future__ import annotations

import os
import re
import threading
from typing import Any, Optional

from adapt.core import iocs as core_iocs
from adapt.core import paths
from adapt.core.plugin import PluginOption, StaticAnalyzer
from adapt.core.utils import extract_strings
from adapt.plugins.static import _pe_tables as T
from adapt.plugins.static._static_common import (STRING_CONFIDENCE, add_iocs, extract_all, looks_like_dropped_path,
                                                 parse_pe_layout)

# --------------------------------------------------------------------------
# boilerplate filters
# --------------------------------------------------------------------------

_WL_LOCK = threading.Lock()
_WL_CACHE: dict[str, Any] = {"key": None, "entries": frozenset()}


def common_strings() -> frozenset:
    """Lower-cased entries of ``whitelists/common_strings.txt`` (cached, reloaded when the file changes)."""
    try:
        path = paths.resource("whitelists", "common_strings.txt")
        st = os.stat(path)
        key = (str(path), st.st_mtime_ns, st.st_size)
    except (OSError, ValueError):
        return frozenset()
    with _WL_LOCK:
        if _WL_CACHE["key"] == key:
            return _WL_CACHE["entries"]
        entries: set[str] = set()
        try:
            with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        entries.add(line.lower())
        except OSError:
            entries = set()
        _WL_CACHE["key"] = key
        _WL_CACHE["entries"] = frozenset(entries)
        return _WL_CACHE["entries"]


#: built-in boilerplate (used in addition to common_strings.txt, which may be missing)
_BUILTIN_COMMON = frozenset(x.lower() for x in (
    "This program cannot be run in DOS mode.", "!This program cannot be run in DOS mode.",
    "This program cannot be run in DOS mode", "This program must be run under Win32",
    "This program must be run under Win64", ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".idata",
    ".edata", ".didat", ".CRT", ".tls", ".bss", "VS_VERSION_INFO", "StringFileInfo", "VarFileInfo", "Translation",
    "CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright", "LegalTrademarks",
    "OriginalFilename", "ProductName", "ProductVersion", "Comments", "PrivateBuild", "SpecialBuild",
    "Assembly Version", "Microsoft Corporation", "Microsoft Corporation. All rights reserved.",
    "Microsoft(R) Windows(R) Operating System", "Microsoft\u00ae Windows\u00ae Operating System", "Operating System",
    "_CorExeMain", "_CorDllMain", "mscoree.dll", "mscorlib", "<Module>", "WrapNonExceptionThrows",
    "RuntimeCompatibilityAttribute", "CompilationRelaxationsAttribute", "DebuggableAttribute",
    "System.Runtime.CompilerServices", "System.Diagnostics", "System.Reflection", "DllMain", "DllRegisterServer",
    "DllUnregisterServer", "DllGetClassObject", "DllCanUnloadNow", "DllInstall", "DllGetActivationFactory",
    "ServiceMain", "SvchostPushServiceGlobals", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz",
    "0123456789", "0123456789abcdef", "0123456789ABCDEF", "0123456789abcdefABCDEF",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    "requestedExecutionLevel", "asInvoker", "requireAdministrator", "highestAvailable", "</assembly>",
    "Washington1", "Redmond1", "Microsoft Code Signing PCA", "Microsoft Code Signing PCA 2010",
    "Microsoft Code Signing PCA 2011", "Microsoft Windows Production PCA 2011", "Microsoft Time-Stamp PCA 2010",
    "Microsoft Root Certificate Authority 2010", "Microsoft Root Certificate Authority 2011",
    "Microsoft Time-Stamp Service", "Microsoft Windows", "Microsoft America Operations",
    "GetProcAddress", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetModuleHandleA",
    "GetModuleHandleW", "ExitProcess", "GetLastError", "HeapAlloc", "HeapFree", "GetProcessHeap",
    "IsDebuggerPresent", "IsProcessorFeaturePresent", "UnhandledExceptionFilter", "SetUnhandledExceptionFilter",
    "TerminateProcess", "GetCurrentProcess", "GetCurrentProcessId", "GetCurrentThreadId",
    "QueryPerformanceCounter", "GetSystemTimeAsFileTime", "InitializeSListHead", "RtlCaptureContext",
    "RtlLookupFunctionEntry", "RtlVirtualUnwind", "__C_specific_handler", "__CxxFrameHandler3",
    "__CxxFrameHandler4", "_initterm", "_initterm_e", "memset", "memcpy", "memmove", "strlen", "wcslen",
))

#: std::errc enumerator names (MSVC STL / WIL), with underscores and as messages with spaces
_ERRC = (
    "address_family_not_supported address_in_use address_not_available already_connected argument_list_too_long "
    "argument_out_of_domain bad_address bad_file_descriptor bad_message broken_pipe connection_aborted "
    "connection_already_in_progress connection_refused connection_reset cross_device_link "
    "destination_address_required device_or_resource_busy directory_not_empty executable_format_error file_exists "
    "file_too_large filename_too_long function_not_supported host_unreachable identifier_removed "
    "illegal_byte_sequence inappropriate_io_control_operation interrupted invalid_argument invalid_seek io_error "
    "is_a_directory message_size network_down network_reset network_unreachable no_buffer_space no_child_process "
    "no_link no_lock_available no_message_available no_message no_protocol_option no_space_on_device "
    "no_stream_resources no_such_device_or_address no_such_device no_such_file_or_directory no_such_process "
    "not_a_directory not_a_socket not_a_stream not_connected not_enough_memory not_supported operation_canceled "
    "operation_in_progress operation_not_permitted operation_not_supported operation_would_block owner_dead "
    "permission_denied protocol_error protocol_not_supported read_only_file_system resource_deadlock_would_occur "
    "resource_unavailable_try_again result_out_of_range state_not_recoverable stream_timeout text_file_busy "
    "timed_out too_many_files_open_in_system too_many_files_open too_many_links too_many_symbolic_link_levels "
    "value_too_large wrong_protocol_type"
).split()
_BUILTIN_COMMON = _BUILTIN_COMMON | frozenset(_ERRC) | frozenset(e.replace("_", " ") for e in _ERRC)

#: well-known system / runtime DLL names
_SYSTEM_DLLS = frozenset((
    "kernel32.dll kernelbase.dll ntdll.dll user32.dll gdi32.dll gdi32full.dll advapi32.dll shell32.dll ole32.dll "
    "oleaut32.dll comctl32.dll comdlg32.dll shlwapi.dll ws2_32.dll wsock32.dll wininet.dll winhttp.dll urlmon.dll "
    "crypt32.dll bcrypt.dll ncrypt.dll secur32.dll sspicli.dll rpcrt4.dll iphlpapi.dll dnsapi.dll netapi32.dll "
    "psapi.dll version.dll winmm.dll mpr.dll wtsapi32.dll userenv.dll setupapi.dll cfgmgr32.dll dbghelp.dll "
    "imagehlp.dll mscoree.dll sechost.dll combase.dll msvcrt.dll ucrtbase.dll wintrust.dll msi.dll uxtheme.dll "
    "dwmapi.dll imm32.dll powrprof.dll propsys.dll shcore.dll winspool.drv odbc32.dll ntoskrnl.exe hal.dll "
    "fltmgr.sys ndis.sys cng.sys ksecdd.sys wdfldr.sys msimg32.dll oleacc.dll gdiplus.dll d3d9.dll d3d11.dll "
    "dxgi.dll opengl32.dll glu32.dll avicap32.dll msvfw32.dll hid.dll winscard.dll authz.dll wevtapi.dll "
    "taskschd.dll activeds.dll samcli.dll logoncli.dll srvcli.dll netutils.dll profapi.dll cryptbase.dll "
    "cryptsp.dll rsaenh.dll msasn1.dll devobj.dll wldp.dll windows.storage.dll clbcatq.dll"
).split())

_EXCLUDE_RES = (
    re.compile(r"(?i)^(?:api|ext)-ms-(?:win|onecore)-[\w.-]+$"),
    re.compile(r"(?i)^(?:msvc[pr]\d*|vcruntime\d+|ucrtbased?|mfc\d+u?|msvcirt|concrt\d+|vcomp\d+|libgcc_s[\w-]*|"
               r"libstdc\+\+-\d+|libwinpthread-\d+|python\d+|vcamp\d+|vccorlib\d+)d?(?:_\w+)?\.dll$"),
    # MSVC RTTI / mangled names of standard library, ATL, Concurrency Runtime, WIL ... classes
    re.compile(r"@(?:std|stdext|ATL|ATLMFC|Concurrency|details|wil|Microsoft|Platform|Windows|WRL|winrt|"
               r"__crt_\w+|ppl\w*|_Init_atexit)@"),
    re.compile(r"^\.\?A[VUW](?:type_info|bad_alloc|bad_cast|bad_typeid|exception|bad_exception|"
               r"bad_array_new_length|logic_error|runtime_error|out_of_range|length_error|invalid_argument|"
               r"system_error|failure|_com_error|CAtlException|COleException|CException)@@"),
    # application manifest XML
    re.compile(r"(?i)^\s*</?(?:\w{1,8}:)?(?:assembly|assemblyIdentity|trustInfo|security|requestedPrivileges|"
               r"requestedExecutionLevel|compatibility|application|supportedOS|dependency|dependentAssembly|"
               r"windowsSettings|dpiAware|dpiAwareness|longPathAware|description|file|comClass|typelib|asmv\d|"
               r"ms_\w+|maxversiontested|activeCodePage|heapType|printerDriverIsolation|gdiScaling|"
               r"disableWindowFiltering|\?xml|noInherit|autoElevate|windowClass|clrClass|v\d:\w+)\b"),
    # .NET metadata boilerplate
    re.compile(r"^(?:System|Microsoft|Windows|Mono|Internal)(?:\.[A-Z][A-Za-z0-9]*)+$"),
    re.compile(r"^[A-Z][A-Za-z]{2,}Attribute$"),
    re.compile(r"^(?:get|set|add|remove|op)_[A-Z]\w*$"),
    re.compile(r"^v\d\.\d\.\d{4,5}$"),
    re.compile(r"^#(?:Strings|Blob|GUID|US|~|-|Pdb|JTD)$"),
    re.compile(r"^\.[A-Za-z]\w*\$\w+$"),  # COFF grouped section names (".rdata$zzzdbg")
    re.compile(r"^(?:Nt|Zw|Rtl|Ldr|Csr|Dbg|Etw|Tp|Wer|Alpc|Ki|Ke|Io|Mm|Ob|Ps|Se|Ex|Hal)[A-Z][A-Za-z0-9]{3,}$"),
    # vendor / version resource boilerplate
    re.compile(r"(?i)microsoft corporation|copyright \(c\) microsoft|\\(?:StringFileInfo|VarFileInfo)\\|"
               r"\(WinBuild\.\d|^\s*<!--\s*copyright"),
    # generic application manifest attributes
    re.compile(r"^\s*(?:(?:version|processorArchitecture|type|publicKeyToken|language|xmlns(?::\w+)?|manifestVersion|"
               r"level|uiAccess|Id|culture)=\"[^\"]*\"\s*)+/?>?$"),
    # UI font families
    re.compile(r"(?i)^(?:Microsoft (?:JhengHei|YaHei|Sans Serif|Himalaya|Tai Le|New Tai Lue|Yi Baiti|PhagsPa|Uighur)|"
               r"Malgun Gothic|Leelawadee(?: UI)?|Yu Gothic|Segoe (?:UI|Print|Script|MDL2)|Meiryo|"
               r"MS (?:Shell Dlg|Sans Serif|Gothic|PGothic|UI Gothic|Mincho)|Gadugi|Ebrima|Nirmala UI|Javanese Text|"
               r"Myanmar Text|Mongolian Baiti|SimSun|NSimSun|PMingLiU|MingLiU|Gulim|Batang|Dotum)\b"),
)

_RUN_RE = re.compile(r"(.)\1{4,}")
#: x86/x64 instruction bytes that happen to be printable ("D$(", "t$ WATAUAVAWH", "A_A^A]")
_OPCODE_RE = re.compile(r"[A-Za-z|\\]\$[ \d@A-Z(<\-x]|AVAW|ATAU|AUAV|AWAV|A_A\^|A\]A\\|A\^A\]|UVWA|SVWA|"
                        r"^[A-Z]{1,3}[;:<=>?@\[\]^_`{|}~][A-Z]{1,3}[;:<=>?@\[\]^_`{|}~]")
_ALPHA_TOKEN_RE = re.compile(r"[A-Za-z]{3,}")
_VOWELS = frozenset("aeiouyAEIOUY")

# --------------------------------------------------------------------------
# classifiers
# --------------------------------------------------------------------------

_COMMAND_RE = re.compile(
    r"(?i)(?:\bcmd(?:\.exe)?\s+/[ckr]\b|\b(?:powershell|pwsh)(?:\.exe)?\s+-\w|\bschtasks(?:\.exe)?\s+/\w|"
    r"\breg(?:\.exe)?\s+(?:add|delete|query|import|export|save|load)\s|\bvssadmin(?:\.exe)?\s+(?:delete|resize)|"
    r"\bwmic(?:\.exe)?\s+(?:/\w|process|shadowcopy|os|computersystem|useraccount|service|product|"
    r"startup|nicconfig|bios|diskdrive|qfe)\b|\bcertutil(?:\.exe)?\s+[-/]\w|\bbitsadmin(?:\.exe)?\s+/\w|"
    r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bnet1?(?:\.exe)?\s+(?:user|localgroup|group|share|use|stop|start|"
    r"view|session|accounts)\b|\bbcdedit(?:\.exe)?\s+/\w|\bmshta(?:\.exe)?\s+\S|\brundll32(?:\.exe)?\s+\S|"
    r"\bregsvr32(?:\.exe)?\s+/\w|\bsc(?:\.exe)?\s+(?:create|config|start|stop|delete|failure)\s|"
    r"\b[cw]script(?:\.exe)?\s+(?://\w|\S+\.(?:vbs|js|jse|vbe|wsf))|\bnetsh(?:\.exe)?\s+(?:advfirewall|firewall|"
    r"interface|wlan|portproxy)\b|\btaskkill(?:\.exe)?\s+/\w|\battrib(?:\.exe)?\s+[+-][hsr]|\bicacls(?:\.exe)?\s+\S|"
    r"\btakeown(?:\.exe)?\s+/\w|\bwbadmin(?:\.exe)?\s+delete|\bcurl(?:\.exe)?\s+-\w|\bwget(?:\.exe)?\s+\S|"
    r"\bstart-process\s|\binvoke-expression\b|\biex\s*\(|\binvoke-webrequest\b|\.downloadstring\s*\(|"
    r"\.downloadfile\s*\(|\bping(?:\.exe)?\s+(?:-n|127\.0\.0\.1)\b.*&|\bdel\s+/[fqs]\b|\bmsiexec(?:\.exe)?\s+/[iqx])"
)
_NAMED_OBJECT_RE = re.compile(
    r"(?i)^(?:Global|Local|Session\\\d+)\\[^\\\s]{3,}$|\\\\[.?]\\pipe\\|\\BaseNamedObjects\\|^\\Device\\|"
    r"^\\DosDevices\\|^\\\?\?\\|^\\\\\.\\[A-Za-z][\w$-]{2,}$|\\RPC Control\\")
_FORMAT_RE = re.compile(r"%(?:[-+ #0]{0,4}\d{0,3}(?:\.\d{1,3})?(?:hh|h|ll|l|I64|I32|I|z|j|t|L|w)?[sdiouxXcpSfegEGZ])")
_GUID_RE = re.compile(r"\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?")
_FILE_NAME_RE = re.compile(
    r"(?i)^[\w .()\[\]{}~$-]{1,64}\.(?:exe|dll|scr|sys|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|lnk|jar|msi|cpl|ocx|"
    r"pif|py|pyw|dat|bin|tmp|log|ini|cfg|db|sqlite|zip|rar|7z)$")
_RTTI_RE = re.compile(r"^\.\?A[VUW][\w@?$]+@@$")
_SENTENCE_RE = re.compile(r"[A-Za-z]{2,}[ ,.;:!?'-]+[A-Za-z]{2,}[ ,.;:!?'-]+[A-Za-z]{2,}")
_RANDOM_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_-]{16,}$")

_KEYWORD_MAP: dict[str, str] = {}
for _category, _words in core_iocs.SUSPICIOUS_KEYWORDS.items():
    for _w in _words:
        _KEYWORD_MAP.setdefault(_w.lower(), _category)
_KEYWORD_RE = re.compile("|".join(re.escape(w) for w in sorted(_KEYWORD_MAP, key=len, reverse=True)), re.IGNORECASE)

#: IOC type -> (score bonus, marker that must occur in a string before testing the values)
_IOC_BONUS = {
    "url": (8.0, "://"), "pdb": (8.0, ".pdb"), "crypto_wallet": (8.0, ""), "user_agent": (6.0, "/"),
    "email": (5.0, "@"), "ip": (5.0, "."), "domain": (5.0, "."), "registry": (5.0, "\\"), "path": (3.0, "\\"),
}


def is_common_string(value: str, entries: frozenset) -> bool:
    """True when ``value`` is boilerplate according to common_strings.txt or the built-in list."""
    low = value.strip().lower()
    if not low:
        return True
    if low in entries or low in _BUILTIN_COMMON:
        return True
    n = len(low)
    # ANSI / wide / Ex variants of whitelisted API names
    for suffix in ("exa", "exw", "a", "w"):
        if n > len(suffix) + 3 and low.endswith(suffix) and low[:-len(suffix)] in entries:
            return True
    # a long entry inside a slightly longer string ("!This program ... mode.$", "Microsoft Corporation1")
    if n >= 11:
        for i in range(4):
            for j in range(4 - i):
                if i == 0 and j == 0:
                    continue
                sub = low[i:n - j]
                if len(sub) >= 10 and sub in entries:
                    return True
    return False


def is_excluded(value: str) -> bool:
    return any(rx.search(value) for rx in _EXCLUDE_RES)


def is_garbage(value: str) -> bool:
    """Low-diversity strings and printable byte soup from code sections."""
    n = len(value)
    uniq = len(set(value))
    if uniq < 4 or (n >= 16 and uniq < n * 0.2):
        return True
    if _RUN_RE.search(value) or _OPCODE_RE.search(value):
        return True
    if " " not in value and _doubled_ratio(value) >= 0.25:  # icon / bitmap data ("hhhaaa^^^\\\\XVVV")
        return True
    alnum = sum(1 for c in value if c.isalnum())
    spaces = value.count(" ")
    if n - alnum - spaces > n * 0.4:
        return True
    tokens = _ALPHA_TOKEN_RE.findall(value)
    if not tokens:
        return True
    if not any(any(c in _VOWELS for c in t) for t in tokens):
        return True
    return False


_PATH_PREFIX_RE = re.compile(r"^(?:[A-Za-z]:\\|\\\\[.?]\\|\\\\|%[A-Za-z_()]{2,32}%\\?)")


def _meaningful_path(path: str) -> bool:
    """Drop path matches without a real name after the prefix (``c:\\ [%x``)."""
    rest = _PATH_PREFIX_RE.sub("", path)
    return sum(1 for c in rest if c.isalnum()) >= 3


def _randomish(token: str) -> bool:
    """Token made of many 1-2 character case/digit segments (``xKqLpZ93jd``) - CamelCase words are not."""
    segments = _SEGMENT_RE.findall(token)
    if len(segments) < 4:
        return False
    short = sum(1 for s in segments if len(s) <= 2)
    return short >= len(segments) * 0.5


_SEGMENT_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")


def _doubled_ratio(value: str) -> float:
    if len(value) < 2:
        return 0.0
    return sum(1 for a, b in zip(value, value[1:]) if a == b) / (len(value) - 1)


# --------------------------------------------------------------------------
# plugin
# --------------------------------------------------------------------------


class StringsAnalyzer(StaticAnalyzer):
    name = "strings"
    title = "Strings"
    description = ("ASCII and UTF-16LE strings: indicators (URLs, domains, IPs, registry keys, paths ...), "
                   "suspicious keywords, commands, base64 blobs, dynamically resolved APIs and ranked YARA rule "
                   "candidates.")
    order = 30
    version = "1.0"
    options = [
        PluginOption("min_length", "int", 5, "Minimum string length",
                     "Shortest ASCII / UTF-16LE string to extract.", minimum=3, maximum=100),
        PluginOption("max_strings", "int", 200000, "Maximum strings",
                     "Stop extracting after this many strings.", minimum=100, maximum=5000000),
        PluginOption("max_candidates", "int", 60, "YARA rule candidates",
                     "Number of ranked unique strings offered to the YARA rule generator.", minimum=0, maximum=2000),
        PluginOption("max_items", "int", 200, "Items per category",
                     "Cap of each 'interesting' list (URLs, paths, commands ...).", minimum=5, maximum=20000),
        PluginOption("include_private_ips", "bool", False, "Private IPs",
                     "Also report private / loopback IP addresses found in strings."),
        PluginOption("save_strings", "bool", True, "Save strings file",
                     "Write every extracted string to artifacts/strings.txt."),
        PluginOption("ioc_text_max_mb", "int", 16, "Indicator scan limit (MB)",
                     "Only the first N MB of string text are searched for indicators.", minimum=1, maximum=1024),
    ]

    # ------------------------------------------------------------------ run
    def run(self, ctx) -> None:
        data = ctx.file_data()
        min_len = max(3, int(self.opt("min_length", 5) or 5))
        max_strings = max(100, int(self.opt("max_strings", 200000) or 200000))
        max_items = int(self.opt("max_items", 200) or 200)

        strings: list[tuple[int, str, str]] = []
        n_ascii = n_wide = 0
        cancelled = False
        for i, (off, value, enc) in enumerate(extract_strings(data, min_len, max_strings)):
            strings.append((off, value, enc))
            if enc == "ascii":
                n_ascii += 1
            else:
                n_wide += 1
            if (i & 0x1FFF) == 0 and ctx.cancelled:
                cancelled = True
                break
        ctx.shared["strings"] = strings
        try:
            file_size = os.path.getsize(ctx.sample_path)
        except OSError:
            file_size = len(data)

        result: dict[str, Any] = {
            "total": len(strings),
            "ascii": n_ascii,
            "wide": n_wide,
            "unique": len({s for _, s, _ in strings}),
            "min_length": min_len,
            "truncated": len(strings) >= max_strings or cancelled,
            "data_truncated": len(data) < file_size,
        }
        ctx.report.static["strings"] = result
        if cancelled:
            return

        # ---------------------------------------------------------- indicators
        limit = int(self.opt("ioc_text_max_mb", 16) or 16) * 1024 * 1024
        parts: list[str] = []
        size = 0
        for _, value, _ in strings:
            size += len(value) + 1
            if size > limit:
                result["ioc_text_truncated"] = True
                break
            parts.append(value)
        text = "\n".join(parts)
        include_private = bool(self.opt("include_private_ips", False))
        found = extract_all(text, include_private_ips=include_private, limit=max_items)

        imported, imported_dlls = self._imported_names(ctx)
        exported = {str(e) for e in (ctx.shared.get("pe_exports") or [])}
        commands: list[str] = []
        named: list[str] = []
        api_strings: dict[str, list[str]] = {}
        seen_cmd: set[str] = set()
        for _, value, _ in strings:
            if len(commands) < max_items and _COMMAND_RE.search(value):
                item = value.strip()[:500]
                if item.lower() not in seen_cmd:
                    seen_cmd.add(item.lower())
                    commands.append(item)
            if len(named) < max_items and "\\" in value and _NAMED_OBJECT_RE.search(value.strip()):
                item = value.strip()[:260]
                if item not in named:
                    named.append(item)
            if 5 < len(value) < 64 and value[0].isalpha() and value.isalnum() and not value.islower():
                norm = T.normalize_api(value)
                if norm in T.ALL_SUSPICIOUS_APIS and norm not in imported and value not in exported:
                    for category in T.api_categories(value):
                        bucket = api_strings.setdefault(category, [])
                        if value not in bucket and len(bucket) < max_items:
                            bucket.append(value)

        blobs = []
        try:
            for blob in core_iocs.find_base64_blobs(text, min_length=40, max_results=50, max_depth=2):
                blobs.append({"encoded": blob.get("encoded", ""), "decoded": blob.get("decoded", "")[:2000],
                              "kind": blob.get("kind", ""), "depth": blob.get("depth", "1")})
        except Exception as exc:  # pragma: no cover - defensive
            self.log.debug("base64 scan failed: %s", exc)
        # indicators hidden inside decoded base64 text
        decoded_text = "\n".join(b["decoded"] for b in blobs if b["kind"] in ("text", "utf16"))
        if decoded_text:
            extra = extract_all(decoded_text, include_private_ips=include_private, limit=max_items)
            for key, values in extra.items():
                bucket = found.setdefault(key, [])
                for v in values:
                    if v not in bucket and len(bucket) < max_items:
                        bucket.append(v)

        found["path"] = [p for p in found.get("path", []) if _meaningful_path(p)]
        result["interesting"] = {
            "urls": found.get("url", []),
            "ips": found.get("ip", []),
            "domains": found.get("domain", []),
            "emails": found.get("email", []),
            "registry": found.get("registry", []),
            "paths": found.get("path", []),
            "pdb": found.get("pdb", []),
            "user_agents": found.get("user_agent", []),
            "commands": commands,
            "crypto_wallets": found.get("crypto_wallet", []),
            "suspicious_keywords": core_iocs.suspicious_keywords(text) if text else {},
            "base64_decoded": blobs,
            "named_objects": named,
            "api_strings": {k: sorted(v) for k, v in sorted(api_strings.items())},
        }

        add_iocs(ctx, found, "static:strings", context="static string", confidences=STRING_CONFIDENCE,
                 paths="dropped", max_per_type=max_items)

        # ---------------------------------------------------------- YARA candidates
        max_candidates = int(self.opt("max_candidates", 60) or 0)
        if max_candidates > 0 and not ctx.cancelled:
            result["rule_candidates"] = self._rule_candidates(
                ctx, strings, found, blobs, imported | {n.lower() for n in imported}, imported_dlls, max_candidates)
        else:
            result["rule_candidates"] = []

        if self.opt("save_strings", True):
            self._save(ctx, strings)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _imported_names(ctx) -> tuple[set[str], set[str]]:
        funcs: set[str] = set()
        dlls: set[str] = set()
        imports = ctx.shared.get("pe_imports")
        if isinstance(imports, dict):
            for dll, names in imports.items():
                dlls.add(str(dll).lower())
                for name in names or []:
                    name = str(name)
                    funcs.add(name)
                    funcs.add(T.normalize_api(name))
        return funcs, dlls

    @staticmethod
    def _signature_ranges(ctx) -> list[tuple[int, int]]:
        sig = (ctx.report.static.get("pe") or {}).get("signature") if isinstance(ctx.report.static.get("pe"),
                                                                                dict) else None
        if isinstance(sig, dict) and sig.get("present") and sig.get("offset") and sig.get("size"):
            try:
                start = int(sig["offset"], 0) if isinstance(sig["offset"], str) else int(sig["offset"])
                return [(start, start + int(sig["size"]))]
            except (TypeError, ValueError):
                pass
        layout = parse_pe_layout(ctx.shared.get("file_head") or b"")
        if layout and layout.get("cert_size"):
            return [(layout["cert_offset"], layout["cert_offset"] + layout["cert_size"])]
        return []

    def _save(self, ctx, strings: list[tuple[int, str, str]]) -> None:
        try:
            path = ctx.artifact_path("strings.txt")
            with open(path, "w", encoding="utf-8", errors="replace", newline="\n") as fh:
                for off, value, enc in strings:
                    fh.write(f"0x{off:08X} {'W' if enc == 'wide' else 'A'} {value}\n")
            ctx.add_artifact("other", path, "Extracted ASCII (A) and UTF-16LE (W) strings")
        except OSError as exc:
            self.log.warning("cannot write strings artifact: %s", exc)

    def _rule_candidates(self, ctx, strings: list[tuple[int, str, str]], found: dict[str, list[str]],
                         blobs: list[dict], imported: set[str], imported_dlls: set[str],
                         max_candidates: int) -> list[dict[str, Any]]:
        entries = common_strings()
        # group indicator values by the marker a string must contain; whitelisted network
        # indicators (microsoft.com schema URLs ...) disqualify a string instead
        groups: list[tuple[str, float, str, list[str]]] = []
        benign: list[str] = []
        wl = ctx.whitelist
        for key, (bonus, marker) in _IOC_BONUS.items():
            values = []
            for v in (found.get(key) or [])[:300]:
                if not v:
                    continue
                try:
                    listed = (key == "url" and wl.url(v)) or (key == "domain" and wl.domain(v)) or \
                        (key == "ip" and wl.ip(v))
                except Exception:  # pragma: no cover - defensive
                    listed = False
                if listed:
                    benign.append(v.lower())
                else:
                    values.append(v)
            if values:
                groups.append((key, bonus, marker, values))
        b64_values = [b["encoded"].rstrip(".") for b in blobs if b.get("encoded")]

        # unique strings (first occurrence), remember values seen in both encodings
        first: dict[str, tuple[int, str]] = {}
        encodings: dict[str, set[str]] = {}
        for off, value, enc in strings:
            if value not in first:
                first[value] = (off, enc)
            encodings.setdefault(value, set()).add(enc)

        scored: list[dict[str, Any]] = []
        skip_ranges = self._signature_ranges(ctx)
        for idx, (value, (off, enc)) in enumerate(first.items()):
            if (idx & 0xFFF) == 0 and ctx.cancelled:
                break
            if skip_ranges and any(start <= off < end for start, end in skip_ranges):
                continue  # Authenticode certificates (signer names are not sample specific)
            stripped = value.strip()
            if len(stripped) < 6:
                continue
            lead = len(value) - len(value.lstrip())
            base_off = off + lead * (2 if enc == "wide" else 1)
            if len(stripped) > 128:
                # long strings: offer the indicators they contain
                for key, bonus, marker, values in groups:
                    if marker and marker not in stripped.lower():
                        continue
                    low = stripped.lower()
                    for v in values:
                        pos = low.find(v.lower())
                        if pos >= 0 and 6 <= len(v) <= 128:
                            sub = stripped[pos:pos + len(v)]
                            score, reasons = self._score(sub, enc, [(key, bonus)])
                            scored.append({"value": sub, "encoding": enc,
                                           "offset": base_off + pos * (2 if enc == "wide" else 1),
                                           "score": score, "reason": ", ".join(reasons),
                                           "also_wide": len(encodings.get(value, ())) > 1})
                continue
            if stripped in imported or stripped.lower() in imported:
                continue
            low = stripped.lower()
            if low in imported_dlls or low in _SYSTEM_DLLS:
                continue
            if is_common_string(stripped, entries) or is_excluded(stripped):
                continue
            if benign and "." in low and any(b in low for b in benign):
                continue
            tags: list[tuple[str, float]] = []
            for key, bonus, marker, values in groups:
                if marker and marker not in low:
                    continue
                for v in values:
                    if v.lower() in low:
                        if key == "path" and looks_like_dropped_path(v):
                            tags.append(("dropped_path", bonus + 3.0))
                        else:
                            tags.append((key, bonus))
                        break
            if b64_values and len(stripped) >= 40:
                if any(b in stripped for b in b64_values):
                    tags.append(("base64", 4.0))
            if not tags and is_garbage(stripped):
                continue
            score, reasons = self._score(stripped, enc, tags)
            if score < 2.0:
                continue
            scored.append({"value": stripped, "encoding": enc, "offset": base_off, "score": score,
                           "reason": ", ".join(reasons), "also_wide": len(encodings.get(value, ())) > 1})

        scored.sort(key=lambda c: (-c["score"], -len(c["value"]), c["offset"]))
        selected: list[dict[str, Any]] = []
        selected_low: list[str] = []
        for cand in scored:
            low = cand["value"].lower()
            if any(low in s or s in low for s in selected_low):
                continue
            selected.append(cand)
            selected_low.append(low)
            if len(selected) >= max_candidates:
                break
        return selected

    @staticmethod
    def _score(value: str, enc: str, tags: list[tuple[str, float]]) -> tuple[float, list[str]]:
        n = len(value)
        score = 1.0 + min(n, 48) / 12.0
        reasons: list[str] = []
        for tag, bonus in tags:
            if tag not in reasons:
                score += bonus
                reasons.append(tag)
        m = _KEYWORD_RE.search(value)
        if m:
            score += 4.0
            reasons.append("keyword:" + _KEYWORD_MAP.get(m.group(0).lower(), "suspicious"))
        if _COMMAND_RE.search(value):
            score += 5.0
            reasons.append("command")
        if "\\" in value and _NAMED_OBJECT_RE.search(value):
            score += 6.0
            reasons.append("named_object")
        if "%" in value and _FORMAT_RE.search(value):
            score += 2.0
            reasons.append("format_string")
        if "-" in value and _GUID_RE.search(value):
            score += 3.0
            reasons.append("guid")
        if "." in value and _FILE_NAME_RE.match(value):
            score += 3.0
            reasons.append("file_name")
        if value.startswith(".?A") and _RTTI_RE.match(value):
            score += 2.0
            reasons.append("rtti_class")
        if " " in value and _SENTENCE_RE.search(value):
            score += 1.5
            reasons.append("text")
        tokens = _ALPHA_TOKEN_RE.findall(value)
        if _RANDOM_TOKEN_RE.match(value) and _randomish(value) and len(set(value)) >= 10:
            score += 3.0
            reasons.append("unusual_token")
        elif n < 12 and any(_randomish(t) for t in tokens):
            score -= 2.0
        digits = sum(1 for c in value if c.isdigit())
        if digits > n * 0.5:
            score -= 1.5
        if enc == "wide":
            score += 0.5
        if not reasons:
            reasons.append("unique string")
        return round(score, 2), reasons
