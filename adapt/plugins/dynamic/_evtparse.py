"""Windows event XML -> plain dicts (helper module for the ``eventlogs`` monitor, not a plugin).

``win32evtlog.EvtRender(handle, EvtRenderEventXml)`` returns one ``<Event>``
document per record. :func:`parse_event_xml` turns it into::

    {"event_id", "provider", "channel", "computer", "record_id", "system_time",
     "epoch", "time", "pid", "tid", "user_sid", "level", "task", "opcode",
     "keywords", "version", "data": {Name: value}, "data_list": [unnamed values],
     "userdata": {leaf element: text}, "message"}

``pid`` / ``tid`` come from ``System/Execution`` (the process that *wrote* the
event - for Sysmon that is Sysmon itself, the subject process is in
``data["ProcessId"]``).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from adapt.core.models import ts_to_iso

EVENT_NS = "http://schemas.microsoft.com/win/2004/08/events/event"

# characters that are not allowed in XML 1.0 documents (event data occasionally contains them)
_INVALID_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff\ud800-\udfff]")
_CHAR_REF = re.compile(r"&#(x[0-9a-fA-F]+|[0-9]+);")
_TIME_RE = re.compile(
    r"^\s*(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?\s*(Z|[+-]\d{2}:?\d{2})?\s*$", re.I)
_EVENT_ID_RE = re.compile(r"<EventID[^>]*>\s*(\d+)\s*</EventID>")
_KV_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 ]{0,40}?)\s*=\s?(.*?)\s*$")


# --------------------------------------------------------------------------- scalars
def parse_int(value: Any, default: int = 0) -> int:
    """``"1234"`` / ``"0x4d2"`` -> int (``default`` when not a number)."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        text = str(value).strip()
        if not text:
            return default
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return default


def parse_time(value: Any) -> float:
    """Event time (``2026-12-07T17:29:47.1234567Z``, Sysmon ``UtcTime``, ISO with offset) -> epoch.

    Values without a zone designator are UTC (Sysmon ``UtcTime``). Returns 0.0
    when the value cannot be parsed.
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    m = _TIME_RE.match(str(value or ""))
    if not m:
        return 0.0
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    frac = m.group(7) or ""
    micro = int((frac + "000000")[:6]) if frac else 0
    zone = (m.group(8) or "Z").upper()
    if zone == "Z":
        tzinfo = timezone.utc
    else:
        digits = zone[1:].replace(":", "")
        delta = timedelta(hours=int(digits[:2]), minutes=int(digits[2:4] or 0))
        tzinfo = timezone(delta if zone[0] == "+" else -delta)
    try:
        return datetime(year, month, day, hour, minute, second, micro, tzinfo=tzinfo).timestamp()
    except (ValueError, OverflowError, OSError):
        return 0.0


def xpath_time(epoch: float) -> str:
    """epoch -> ``2026-12-07T17:29:47.123Z`` (the form used in event-log XPath filters)."""
    dt = datetime.fromtimestamp(max(float(epoch or 0.0), 0.0), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (dt.microsecond // 1000)


def event_id_of(xml_text: str) -> int:
    """Cheap EventID lookup without parsing the whole document."""
    m = _EVENT_ID_RE.search(xml_text or "")
    return int(m.group(1)) if m else 0


# --------------------------------------------------------------------------- XML
def _local(tag: Any) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _children(elem: ET.Element, name: Optional[str] = None):
    for child in list(elem):
        if not isinstance(child.tag, str):  # comments / processing instructions
            continue
        if name is None or _local(child.tag) == name:
            yield child


def _child(elem: ET.Element, name: str) -> Optional[ET.Element]:
    return next(_children(elem, name), None)


def _xml_char_ok(code: int) -> bool:
    return code in (0x9, 0xA, 0xD) or 0x20 <= code <= 0xD7FF or 0xE000 <= code <= 0xFFFD or 0x10000 <= code <= 0x10FFFF


def _clean_xml(text: str) -> str:
    def repl(m: re.Match) -> str:
        ref = m.group(1)
        try:
            code = int(ref[1:], 16) if ref[0] in "xX" else int(ref)
        except ValueError:
            return ""
        return m.group(0) if _xml_char_ok(code) else ""

    text = _CHAR_REF.sub(repl, _INVALID_XML.sub("", text))
    return text.encode("utf-8", "replace").decode("utf-8", "replace")


def _fromstring(xml_text: str) -> Optional[ET.Element]:
    try:
        return ET.fromstring(xml_text)
    except (ET.ParseError, ValueError, UnicodeError):
        pass
    try:
        return ET.fromstring(_clean_xml(xml_text))
    except (ET.ParseError, ValueError, UnicodeError):
        return None


def empty_event() -> dict[str, Any]:
    return {"event_id": 0, "provider": "", "channel": "", "computer": "", "record_id": 0, "system_time": "",
            "epoch": 0.0, "time": "", "pid": 0, "tid": 0, "user_sid": "", "level": 0, "task": 0, "opcode": 0,
            "keywords": "", "version": 0, "data": {}, "data_list": [], "userdata": {}, "message": ""}


def parse_event_xml(xml_text: str) -> Optional[dict[str, Any]]:
    """Rendered event XML -> dict (see module docstring); None if the XML is unusable."""
    if not xml_text:
        return None
    root = _fromstring(xml_text)
    if root is None:
        return None
    if _local(root.tag) != "Event":
        root = next((e for e in root.iter() if _local(e.tag) == "Event"), None)
        if root is None:
            return None
    out = empty_event()
    system = _child(root, "System")
    if system is not None:
        for child in _children(system):
            name = _local(child.tag)
            text = (child.text or "").strip()
            if name == "EventID":
                out["event_id"] = parse_int(text)
            elif name == "Provider":
                out["provider"] = child.get("Name") or child.get("EventSourceName") or ""
            elif name == "TimeCreated":
                out["system_time"] = child.get("SystemTime", "") or ""
            elif name == "EventRecordID":
                out["record_id"] = parse_int(text)
            elif name == "Execution":
                out["pid"] = parse_int(child.get("ProcessID"))
                out["tid"] = parse_int(child.get("ThreadID"))
            elif name == "Channel":
                out["channel"] = text
            elif name == "Computer":
                out["computer"] = text
            elif name == "Security":
                out["user_sid"] = child.get("UserID", "") or ""
            elif name in ("Level", "Task", "Opcode", "Version"):
                out[name.lower()] = parse_int(text)
            elif name == "Keywords":
                out["keywords"] = text
    out["epoch"] = parse_time(out["system_time"])
    out["time"] = ts_to_iso(out["epoch"]) if out["epoch"] else ""

    event_data = _child(root, "EventData")
    if event_data is not None:
        for child in _children(event_data):
            name = _local(child.tag)
            if name == "Data":
                key = child.get("Name")
                value = child.text or ""
                if key:
                    out["data"][key] = value
                else:
                    out["data_list"].append(value)
            elif name == "Binary":
                out["data"].setdefault("Binary", (child.text or "").strip())
    user_data = _child(root, "UserData")
    if user_data is not None:
        for leaf in user_data.iter():
            if leaf is user_data or not isinstance(leaf.tag, str) or len(leaf):
                continue
            key = _local(leaf.tag)
            if key in out["userdata"]:
                index = 2
                while f"{key}_{index}" in out["userdata"]:
                    index += 1
                key = f"{key}_{index}"
            out["userdata"][key] = leaf.text or ""
    rendering = _child(root, "RenderingInfo")
    if rendering is not None:
        message = _child(rendering, "Message")
        if message is not None:
            out["message"] = (message.text or "").strip()
    return out


# --------------------------------------------------------------------------- field helpers
def get_field(ev: dict[str, Any], *names: str, default: str = "") -> str:
    """First non-None value of ``names`` in ``data`` / ``userdata`` (exact, then case-insensitive)."""
    for source in (ev.get("data") or {}, ev.get("userdata") or {}):
        for name in names:
            value = source.get(name)
            if value is not None:
                return str(value)
    for source in (ev.get("data") or {}, ev.get("userdata") or {}):
        lowered = {str(k).lower(): v for k, v in source.items()}
        for name in names:
            value = lowered.get(name.lower())
            if value is not None:
                return str(value)
    return default


def parse_kv_lines(text: str) -> dict[str, str]:
    """``"\\tHostApplication=powershell.exe ..."`` / ``"Host Application = ..."`` lines -> dict.

    Keys lose their spaces (``Host Application`` -> ``HostApplication``); the first
    occurrence of a key wins.
    """
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        m = _KV_RE.match(line)
        if m:
            out.setdefault(m.group(1).replace(" ", ""), m.group(2))
    return out


def parse_hashes(text: str) -> dict[str, str]:
    """Sysmon ``Hashes`` (``SHA256=...,IMPHASH=...``) -> ``{"sha256": ..., "imphash": ...}``."""
    out: dict[str, str] = {}
    for part in re.split(r"[,;]\s*", text or ""):
        if "=" in part:
            key, value = part.split("=", 1)
            if key.strip() and value.strip():
                out[key.strip().lower()] = value.strip().lower()
    return out
