"""Indicator-of-compromise (IOC) extraction from text.

Shared by the static string analyzer, the memory scanner, the event log
monitor (script blocks) and anything else that needs to pull URLs, domains,
IP addresses, registry keys, file paths and similar indicators out of
free-form text. All functions are pure and dependency-free.

Typical use::

    from adapt.core.iocs import extract_iocs
    found = extract_iocs("\\n".join(strings))
    for url in found["url"]: ...
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
from typing import Iterable

# --------------------------------------------------------------------------
# top level domains
# --------------------------------------------------------------------------

#: Common and frequently abused TLDs. Candidates with other TLDs are ignored to
#: keep false positives (``kernel32.dll``, ``System.IO``...) low.
TLDS = frozenset("""
com net org info biz io co me tv cc us uk ru cn de fr it nl be eu es pl cz sk ua by kz jp kr in br ar mx ca au nz
za ch at se no dk fi ie pt gr tr il ir sa ae vn th id my sg hk tw ph pk bd ng ke eg ma tn dz cl pe ve ec uy py bo
xyz top online site club live icu pw tk ml ga cf gq su onion app dev cloud space website tech store shop link click
work today world life fun host press pro mobi name asia tel travel jobs cat coop aero int gov edu mil ws to ly gl gg
st vc la ai ac sh cx nu fm am ro hu bg rs hr si lt lv ee md ge az uz kg tj tm mn kh mm np lk af iq sy jo lb kw qa om
ye bh cy mt is lu li mc sm ad win bid loan party date racing review stream download trade webcam science men gdn
kim cricket faith accountant bar rest best buzz cyou rocks lol mom quest sbs uno monster beauty hair skin boats
autos homes yachts network digital solutions services agency company center email group media news one plus run
systems team tools zone global city vip red blue pink black gold money cash finance bank pay chat social wiki ink
codes software page blog cam porn sex xxx adult games game bet poker casino tokyo moscow berlin london nyc
""".split())

#: TLDs that collide with common file extensions; such candidates need 3+ labels or a URL context.
AMBIGUOUS_TLDS = frozenset({"py", "sh", "pl", "rs", "md", "so", "ps", "cs", "zip", "mov", "cc", "ai", "am", "do",
                            "in", "is", "it", "me", "to", "at", "id", "no", "la", "ms", "st", "tv", "ws", "co", "cat",
                            "name", "run", "app", "dev", "one", "page", "link", "click"})

#: Special-use / private / alternative-root TLDs (RFC 2606, RFC 6761, internal names). They are
#: only accepted with a strong context - a URL host or an e-mail domain - never as bare words.
SPECIAL_USE_TLDS = frozenset({"test", "example", "invalid", "localhost", "local", "localdomain", "internal",
                              "intranet", "lan", "corp", "home", "i2p", "bit"})

#: First labels that mark a property access in script / JS / Python code (``this.ph``, ``self.ma``,
#: ``window.location.host``) rather than a host name. Only applied to bare words, never to URL hosts.
CODE_TOKENS = frozenset({"this", "self", "args", "argv", "arguments", "retval", "ctx", "obj", "opts", "params",
                         "props", "proto", "prototype", "exports", "window", "document", "location"})

#: TLDs where two-label domains with a one-character first label are common (x.com, t.me). Elsewhere
#: ``c.host`` or ``e.name`` is far more likely to be a member access in code.
SHORT_LABEL_TLDS = frozenset({"com", "net", "org", "io", "me", "co", "ru", "cn", "de", "uk", "us", "info", "biz",
                              "xyz", "top"})

# --------------------------------------------------------------------------
# regular expressions
# --------------------------------------------------------------------------

_URL_RE = re.compile(r"""\b(?:https?|ftps?|wss?|tcp|udp|stratum\+tcp|stratum\+ssl|smb|file)://[^\s"'<>\x00-\x1f\\^`{|}]{2,2048}""",
                     re.IGNORECASE)
_DOMAIN_RE = re.compile(r"(?<![\w.@-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.){1,10}[A-Za-z]{2,24})(?![\w-])")
_IPV4_RE = re.compile(r"(?<![\d.])((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))"
                      r"(?::(\d{1,5}))?(?![\d.]*\d)")
_EMAIL_RE = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24})(?![\w-])")
_REG_RE = re.compile(
    r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR|HKU|HKCC)"
    r"(?::)?(?:\\{1,2}[^\\\r\n\t\"'<>|]{1,255}){1,30}", re.IGNORECASE)
_REG_NOHIVE_RE = re.compile(
    r"\b(?:SOFTWARE|SYSTEM)\\{1,2}(?:Microsoft|Policies|Classes|Wow6432Node|CurrentControlSet|ControlSet00\d)"
    r"(?:\\{1,2}[^\\\r\n\t\"'<>|]{1,255}){1,30}", re.IGNORECASE)
_PATH_RE = re.compile(r"(?:\b[A-Za-z]:\\|\\\\[\w.$-]{1,64}\\|%[A-Za-z_()]{2,32}%\\)[^\r\n\t\"'<>|*?]{2,260}")
_PDB_RE = re.compile(r"(?:\b[A-Za-z]:\\|\\\\|/)[^\r\n\t\"'<>|*?]{1,260}?\.pdb\b", re.IGNORECASE)
_UA_RE = re.compile(
    r"(?:Mozilla/\d\.\d \([^)\r\n]{3,200}\)[^\r\n\"']{0,160}"
    r"|\b(?:curl|Wget|python-requests|Python-urllib|Go-http-client|Java|libwww-perl|PycURL|okhttp|axios|node-fetch|"
    r"WindowsPowerShell|Microsoft-CryptoAPI|Microsoft BITS|AutoIt|NSIS_Inetc)/[\w.\-]{1,20}[^\r\n\"']{0,80})")
_BTC_RE = re.compile(r"(?<![A-Za-z0-9])([13][a-km-zA-HJ-NP-Z1-9]{25,34})(?![A-Za-z0-9])")
_BECH32_RE = re.compile(r"(?<![A-Za-z0-9])(bc1[ac-hj-np-z02-9]{11,71})(?![A-Za-z0-9])")
_ETH_RE = re.compile(r"(?<![A-Za-z0-9])(0x[a-fA-F0-9]{40})(?![A-Za-z0-9])")
_XMR_RE = re.compile(r"(?<![A-Za-z0-9])(4[0-9AB][1-9A-HJ-NP-Za-km-z]{93})(?![A-Za-z0-9])")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])")
_HEX_HASH_RE = {
    "md5": re.compile(r"(?<![A-Fa-f0-9])([A-Fa-f0-9]{32})(?![A-Fa-f0-9])"),
    "sha1": re.compile(r"(?<![A-Fa-f0-9])([A-Fa-f0-9]{40})(?![A-Fa-f0-9])"),
    "sha256": re.compile(r"(?<![A-Fa-f0-9])([A-Fa-f0-9]{64})(?![A-Fa-f0-9])"),
}

_TRAILING = ".,;:!?)]}'\"`>"
# reg.exe switches ("/v Name") or PowerShell parameters ("-Name x") that the greedy
# registry regexes keep at the end of a key (key names may contain spaces)
_REG_TAIL_RE = re.compile(r"\s+(?:/[A-Za-z]{1,2}|-[A-Za-z]{2,})(?:\s.*)?$")

SUSPICIOUS_KEYWORDS: dict[str, list[str]] = {
    "powershell": ["Invoke-Expression", "IEX(", "IEX (", "DownloadString", "DownloadFile", "DownloadData",
                   "Net.WebClient", "Invoke-WebRequest", "Invoke-RestMethod", "Start-BitsTransfer", "-EncodedCommand",
                   "FromBase64String", "Reflection.Assembly", "Add-MpPreference", "Set-MpPreference",
                   "-ExecutionPolicy Bypass", "-WindowStyle Hidden", "-nop ", "AmsiUtils", "amsiInitFailed",
                   "System.Management.Automation", "Add-Type", "VirtualAlloc", "GetDelegateForFunctionPointer"],
    "lolbins": ["certutil", "bitsadmin", "mshta", "regsvr32", "rundll32", "wmic ", "schtasks", "vssadmin", "bcdedit",
                "wbadmin", "msiexec", "cmstp", "installutil", "regasm", "regsvcs", "msbuild", "forfiles", "wscript",
                "cscript", "esentutl", "expand ", "extrac32", "hh.exe", "odbcconf", "pcalua", "mavinject"],
    "ransomware": ["your files have been encrypted", "files are encrypted", "decrypt your files", "bitcoin",
                   "ransom", "delete shadows", "shadowcopy delete", "recoveryenabled no", "wbadmin delete",
                   "README_TO_DECRYPT", "HOW_TO_DECRYPT", "DECRYPT_INSTRUCTIONS", "tor browser", ".onion"],
    "credential_access": ["lsass", "mimikatz", "sekurlsa", "logonpasswords", "Login Data", "logins.json", "key4.db",
                          "signons.sqlite", "wallet.dat", "Local State", "encrypted_key", "CryptUnprotectData",
                          "vaultcli", "SAM\\SAM\\Domains", "ntds.dit", "procdump", "comsvcs.dll"],
    "anti_analysis": ["vmware", "virtualbox", "vboxservice", "vboxtray", "vmtoolsd", "qemu", "sandboxie", "SbieDll",
                      "wireshark", "procmon", "processhacker", "ollydbg", "x64dbg", "x32dbg", "ida64", "IsDebuggerPresent",
                      "CheckRemoteDebuggerPresent", "wine_get_unix_file_name", "cuckoo", "joebox", "anubis",
                      "VBOX HARDDISK", "VMware Virtual", "SYSTEM\\ControlSet001\\Services\\Disk\\Enum"],
    "persistence": ["CurrentVersion\\Run", "CurrentVersion\\RunOnce", "Winlogon\\Shell", "Winlogon\\Userinit",
                    "Image File Execution Options", "AppInit_DLLs", "schtasks /create", "\\Start Menu\\Programs\\Startup",
                    "New-ScheduledTask", "Register-ScheduledTask", "sc create", "New-Service", "__EventFilter",
                    "CommandLineEventConsumer", "InprocServer32"],
    "network": ["User-Agent:", "Content-Type:", "POST /", "GET /", "stratum+tcp", "pastebin.com", "discord.com/api/webhooks",
                "api.telegram.org", "transfer.sh", "ngrok", "duckdns", "no-ip", "raw.githubusercontent.com"],
    "keylogging_spying": ["GetAsyncKeyState", "SetWindowsHookEx", "GetKeyboardState", "[ENTER]", "[BACKSPACE]",
                          "GetClipboardData", "BitBlt", "screenshot", "keylog"],
}


# --------------------------------------------------------------------------
# validation helpers
# --------------------------------------------------------------------------


def refang(text: str) -> str:
    """Undo common defanging: ``hxxp`` -> ``http``, ``[.]`` -> ``.``."""
    return (text.replace("hxxp", "http").replace("hXXp", "http").replace("[.]", ".").replace("(.)", ".")
            .replace("[dot]", ".").replace("[:]", ":"))


def _is_camel(label: str) -> bool:
    return len(label) > 1 and label[0].isupper() and any(c.islower() for c in label[1:])


def is_valid_domain(candidate: str, strict: bool = True, in_url: bool = False) -> bool:
    """Heuristic domain validation (TLD whitelist, file-extension and namespace filters)."""
    if not candidate or len(candidate) > 253:
        return False
    labels = candidate.rstrip(".").split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1].lower()
    if tld not in TLDS and not (in_url and tld in SPECIAL_USE_TLDS):
        return False
    if any(not lbl or len(lbl) > 63 or lbl.startswith("-") or lbl.endswith("-") for lbl in labels):
        return False
    if labels[-2].isdigit() and len(labels) == 2:
        return False
    if strict and not in_url:
        # .NET / Java namespaces such as System.Net.Http or Microsoft.Win32
        if sum(_is_camel(lbl) for lbl in labels) >= 1 and not candidate.isupper():
            return False
        if tld in AMBIGUOUS_TLDS and len(labels) < 3:
            return False
        # member accesses in code: this.ph, self.ma, this.a.name, c.host
        first = labels[0].lower()
        if first in CODE_TOKENS:
            return False
        if len(labels) == 2 and len(first) == 1 and tld not in SHORT_LABEL_TLDS:
            return False
    return True


def is_interesting_ip(ip: str, include_private: bool = False) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    octets = ip.split(".")
    if octets[0] == "0" or (octets[2] == "0" and octets[3] == "0"):
        return False  # versions ("6.0.0.0") and network addresses
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified or addr.is_link_local:
        return False
    if addr.is_loopback or addr.is_private:
        return include_private
    return True


_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58check_ok(addr: str) -> bool:
    num = 0
    for ch in addr:
        idx = _B58_ALPHABET.find(ch)
        if idx < 0:
            return False
        num = num * 58 + idx
    try:
        raw = num.to_bytes(25, "big")
    except OverflowError:
        return False
    return hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]


def _strip_trailing(value: str) -> str:
    while value and value[-1] in _TRAILING:
        value = value[:-1]
    return value


def _clean_registry(match: str) -> str:
    """Drop reg.exe switches / PowerShell parameters that the greedy key regex swallowed."""
    key = _REG_TAIL_RE.sub("", match.strip())
    return _strip_trailing(key.rstrip()).replace("\\\\", "\\")


_PATH_SPLIT_RE = re.compile(r"\s+(?=[A-Za-z]:\\|%[A-Za-z_()]{2,32}%\\|\\\\[\w.$-])")
_PATH_EXT_RE = re.compile(r"(.+?\.[A-Za-z0-9]{1,6})(?=\s)")


def _clean_paths(match: str) -> list[str]:
    """Split a greedy path match into individual paths and drop trailing arguments.

    ``C:\\a\\b.exe /c x %TEMP%\\y.dll`` -> ``["C:\\a\\b.exe", "%TEMP%\\y.dll"]``
    """
    out = []
    for piece in _PATH_SPLIT_RE.split(match):
        piece = piece.strip()
        m = _PATH_EXT_RE.match(piece)
        if m and "\\" not in piece[m.end():]:
            piece = m.group(1)
        piece = _strip_trailing(piece.rstrip())
        if piece:
            out.append(piece)
    return out


def _dedupe(values: Iterable[str], limit: int) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        key = v.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(v)
        if len(out) >= limit:
            break
    return out


# --------------------------------------------------------------------------
# public API
# --------------------------------------------------------------------------

IOC_KEYS = ("url", "domain", "ip", "email", "registry", "path", "pdb", "user_agent", "crypto_wallet")


def extract_iocs(text: str, *, include_private_ips: bool = False, strict_domains: bool = True,
                 limit: int = 500) -> dict[str, list[str]]:
    """Extract indicators from ``text``.

    Returns a dict with the keys of :data:`IOC_KEYS`, each a de-duplicated
    list (insertion order, at most ``limit`` items).
    """
    result: dict[str, list[str]] = {k: [] for k in IOC_KEYS}
    if not text:
        return result

    urls = []
    url_hosts: set[str] = set()
    for m in _URL_RE.finditer(text):
        url = _strip_trailing(m.group(0))
        host = re.sub(r"^[a-z+]+://", "", url, flags=re.I).split("/", 1)[0].split("?", 1)[0]
        host = host.rsplit("@", 1)[-1]
        hostname = host.split(":", 1)[0].strip("[]")
        if not hostname:
            continue
        if _IPV4_RE.fullmatch(hostname) or is_valid_domain(hostname, strict_domains, in_url=True) or \
                hostname.lower() == "localhost":
            urls.append(url)
            url_hosts.add(hostname.lower())
    result["url"] = _dedupe(urls, limit)

    domains = [h for h in url_hosts if not _IPV4_RE.fullmatch(h) and h != "localhost"]
    for m in _DOMAIN_RE.finditer(text):
        cand = m.group(1)
        if text[m.end():m.end() + 1] == "=":
            continue  # INI / property key such as "SIGN.MEDIA=" (other occurrences still count)
        if is_valid_domain(cand, strict_domains):
            domains.append(cand.lower())
    emails = []
    for m in _EMAIL_RE.finditer(text):
        email = m.group(1)
        if is_valid_domain(email.split("@", 1)[1], strict_domains, in_url=True):
            emails.append(email)
    email_domains = {e.split("@", 1)[1].lower() for e in emails}
    result["email"] = _dedupe(emails, limit)
    result["domain"] = _dedupe([d for d in domains if d not in email_domains or d in url_hosts], limit)

    ips = []
    for m in _IPV4_RE.finditer(text):
        ip = m.group(1)
        if is_interesting_ip(ip, include_private_ips):
            ips.append(ip)
    result["ip"] = _dedupe(ips, limit)

    regs = [_clean_registry(m.group(0)) for m in _REG_RE.finditer(text)]
    hive_lower = [r.lower() for r in regs]
    for m in _REG_NOHIVE_RE.finditer(text):
        key = _clean_registry(m.group(0))
        if not any(h.endswith(key.lower()) for h in hive_lower):
            regs.append(key)
    result["registry"] = _dedupe([r for r in regs if r.count("\\") >= 1], limit)

    pdbs = [_strip_trailing(m.group(0)) for m in _PDB_RE.finditer(text)]
    result["pdb"] = _dedupe(pdbs, limit)
    paths = []
    for m in _PATH_RE.finditer(text):
        for p in _clean_paths(m.group(0)):
            if p.count("\\") >= 1 and len(p) > 4 and not p.lower().endswith(".pdb"):
                paths.append(p)
    result["path"] = _dedupe(paths, limit)

    result["user_agent"] = _dedupe([_strip_trailing(m.group(0).strip()) for m in _UA_RE.finditer(text)], limit)

    wallets = [m.group(1) for m in _BTC_RE.finditer(text) if _base58check_ok(m.group(1))]
    wallets += [m.group(1) for m in _BECH32_RE.finditer(text)]
    wallets += [m.group(1) for m in _ETH_RE.finditer(text)]
    wallets += [m.group(1) for m in _XMR_RE.finditer(text)]
    result["crypto_wallet"] = _dedupe(wallets, limit)
    return result


def extract_hashes(text: str, limit: int = 200) -> dict[str, list[str]]:
    """Find MD5/SHA1/SHA256 looking hex strings (low confidence indicators)."""
    out = {}
    for name, rx in _HEX_HASH_RE.items():
        vals = [m.group(1).lower() for m in rx.finditer(text)]
        out[name] = _dedupe([v for v in vals if len(set(v)) > 4], limit)
    return out


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data)


def decode_base64_blob(blob: str) -> tuple[str, str] | None:
    """Try to decode a base64 blob. Returns ``(kind, preview)`` or None.

    ``kind`` is ``pe``, ``gzip``, ``zip``, ``utf16`` or ``text``.
    """
    s = blob.strip()
    if len(s) % 4:
        s += "=" * (4 - len(s) % 4)
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 8:
        return None
    if raw[:2] == b"MZ":
        return "pe", "MZ executable (%d bytes)" % len(raw)
    if raw[:2] == b"\x1f\x8b":
        return "gzip", "gzip data (%d bytes)" % len(raw)
    if raw[:4] == b"PK\x03\x04":
        return "zip", "zip archive (%d bytes)" % len(raw)
    if len(raw) >= 8 and raw[1::2].count(0) >= len(raw) // 2 * 0.9:
        try:
            text = raw.decode("utf-16le")
        except UnicodeDecodeError:
            text = ""
        if text and _printable_ratio(text.encode("ascii", "replace")) > 0.9:
            return "utf16", text
    if _printable_ratio(raw) >= 0.9:
        return "text", raw.decode("latin-1")
    return None


def find_base64_blobs(text: str, min_length: int = 40, max_results: int = 50,
                      max_depth: int = 2) -> list[dict[str, str]]:
    """Find and decode base64 blobs (recursively up to ``max_depth`` levels)."""
    results: list[dict[str, str]] = []
    seen: set[str] = set()

    def walk(chunk: str, depth: int) -> None:
        for m in _B64_RE.finditer(chunk):
            if len(results) >= max_results:
                return
            blob = m.group(1)
            if len(blob) < min_length or blob in seen:
                continue
            # skip long runs of the same character / pure hex
            if len(set(blob)) < 10 or re.fullmatch(r"[A-Fa-f0-9]+", blob):
                continue
            seen.add(blob)
            decoded = decode_base64_blob(blob)
            if decoded is None:
                continue
            kind, content = decoded
            results.append({"encoded": blob[:200] + ("..." if len(blob) > 200 else ""), "kind": kind,
                            "decoded": content[:4000], "depth": str(depth)})
            if kind in ("text", "utf16") and depth < max_depth:
                walk(content, depth + 1)

    walk(text, 1)
    return results


def suspicious_keywords(text: str, keywords: dict[str, list[str]] | None = None) -> dict[str, list[str]]:
    """Return ``{category: [matched keywords]}`` (case-insensitive substring search)."""
    low = text.lower()
    found: dict[str, list[str]] = {}
    for category, words in (keywords or SUSPICIOUS_KEYWORDS).items():
        hits = [w for w in words if w.lower() in low]
        if hits:
            found[category] = hits
    return found
