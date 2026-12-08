"""Pure helpers that turn ``system_state`` diff items into commands / IOC values.

Kept free of ADAPT core imports so that they can be unit-tested in isolation.
"""

from __future__ import annotations

import base64
import binascii
import ntpath
import re
from typing import Iterable

from adapt.plugins.dynamic._sysstate_collect import clean

#: executables recognised as interpreters / LOLBins for ``CommandEvent.interpreter``
INTERPRETERS = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "msiexec.exe", "wmic.exe", "bitsadmin.exe", "certutil.exe", "schtasks.exe",
    "python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe", "bash.exe", "wsl.exe", "msbuild.exe",
    "installutil.exe", "regasm.exe", "regsvcs.exe", "forfiles.exe", "conhost.exe", "explorer.exe",
})
#: environment-variable launchers that resolve to an interpreter
ENV_INTERPRETERS = {"%comspec%": "cmd.exe"}
POWERSHELL = frozenset({"powershell.exe", "pwsh.exe", "powershell_ise.exe"})
#: task principals worth mentioning in an IOC context (privileged service accounts)
PRIVILEGED_ACCOUNTS = {"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE",
                       "SYSTEM": "SYSTEM", "LOCAL SERVICE": "LOCAL SERVICE", "NETWORK SERVICE": "NETWORK SERVICE",
                       "LOCALSYSTEM": "SYSTEM", "S-1-5-32-544": "Administrators", "ADMINISTRATORS": "Administrators"}

_ENCODED = re.compile(r"(?:^|\s)[-/](e[a-z]*)\s+([A-Za-z0-9+/]{12,}={0,2})(?=\s|$|\")", re.IGNORECASE)


def first_token(command: str) -> str:
    """First (possibly quoted) token of a command line."""
    s = (command or "").strip()
    if not s:
        return ""
    if s[0] == '"':
        end = s.find('"', 1)
        return s[1:end] if end > 0 else s[1:]
    return s.split(None, 1)[0]


def interpreter_of(command: str) -> str:
    """``cmd.exe`` / ``powershell.exe`` / ... if the command starts with a known interpreter, else ``""``."""
    token = first_token(command).strip().lower()
    if not token:
        return ""
    if token in ENV_INTERPRETERS:
        return ENV_INTERPRETERS[token]
    base = ntpath.basename(token.replace("/", "\\"))
    if base and "." not in base:
        base += ".exe"
    return base if base in INTERPRETERS else ""


def decode_powershell(command: str) -> str:
    """Decode a PowerShell ``-EncodedCommand`` (any unambiguous prefix) argument; ``""`` if none."""
    for match in _ENCODED.finditer(command or ""):
        flag = match.group(1).lower()
        if flag != "ec" and not "encodedcommand".startswith(flag):
            continue
        blob = match.group(2)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
            text = raw.decode("utf-16-le")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if not text.strip():
            continue
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        if printable >= 0.9 * len(text):
            return clean(text, 4000)
    return ""


def quote_path(path: str) -> str:
    path = (path or "").strip()
    if " " in path and not path.startswith('"'):
        return f'"{path}"'
    return path


def action_command(action: dict) -> str:
    """Command line of a scheduled-task ``exec`` action (``""`` for other action types)."""
    if (action or {}).get("type") != "exec":
        return ""
    path = quote_path(action.get("path") or "")
    if not path:
        return ""
    args = (action.get("arguments") or "").strip()
    return f"{path} {args}".strip()


def exec_commands(actions: Iterable[dict] | None) -> list[str]:
    out: list[str] = []
    for action in actions or []:
        cmd = action_command(action)
        if cmd and cmd not in out:
            out.append(cmd)
    return out


def task_summary(item: dict, prefix: str = "new scheduled task") -> str:
    parts = []
    for action in item.get("actions") or []:
        kind = action.get("type")
        if kind == "exec":
            parts.append(action_command(action))
        elif kind == "com_handler":
            parts.append(f"COM handler {action.get('class_id') or '?'}")
        else:
            parts.append(str(kind))
    triggers = ", ".join(str(t.get("type")) for t in (item.get("triggers") or [])) or "none"
    extra = []
    if item.get("hidden"):
        extra.append("hidden")
    if item.get("run_level") == "HighestAvailable":
        extra.append("highest privileges")
    run_as = str(item.get("run_as") or "")
    if run_as.upper() in PRIVILEGED_ACCOUNTS or run_as.upper().split("\\")[-1] in PRIVILEGED_ACCOUNTS:
        extra.append(f"runs as {PRIVILEGED_ACCOUNTS.get(run_as.upper(), run_as)}")
    text = f"{prefix}; actions: {'; '.join(parts) or 'none'}; triggers: {triggers}"
    if extra:
        text += "; " + ", ".join(extra)
    return clean(text, 500)


def wmi_consumer_commands(item: dict) -> list[tuple[str, str]]:
    """``[(command, interpreter)]`` executed by a WMI event consumer (CommandLine / ActiveScript consumers)."""
    if (item or {}).get("kind") != "consumer":
        return []
    props = item.get("properties") or {}
    out: list[tuple[str, str]] = []
    cmdline = str(props.get("CommandLineTemplate") or props.get("ExecutablePath") or "").strip()
    if cmdline:
        out.append((cmdline, interpreter_of(cmdline)))
    script = str(props.get("ScriptText") or props.get("ScriptFileName") or "").strip()
    if script:
        engine = str(props.get("ScriptingEngine") or "").strip().lower()
        out.append((script, engine or "scrcons.exe"))
    return out


def bits_urls(item: dict) -> list[tuple[str, str]]:
    """``[(remote_url, local_path)]`` of a BITS job's http(s) files."""
    out = []
    for f in (item or {}).get("files") or []:
        remote = str(f.get("remote") or "").strip()
        if remote.lower().startswith(("http://", "https://")):
            out.append((remote, str(f.get("local") or "")))
    return out
