"""Windows event-log queries via pywin32 (helper module for the ``eventlogs`` monitor, not a plugin).

:func:`query_events` reads the records of one channel inside a time window
(``EvtQuery`` with an XPath ``TimeCreated`` + ``EventID`` filter, forward
direction) and returns their rendered XML. Errors are classified instead of
raised so that unreadable channels (Security / Sysmon without administrator
rights) simply end up as ``readable=False`` in the report.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from adapt.plugins.dynamic._evtparse import event_id_of, xpath_time

try:  # Windows + pywin32 only
    import pywintypes
    import win32evtlog
except Exception:  # pragma: no cover - non-Windows / pywin32 missing
    pywintypes = None  # type: ignore[assignment]
    win32evtlog = None  # type: ignore[assignment]

log = logging.getLogger("adapt.plugin.eventlogs")

ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_PARAMETER = 87
ERROR_NO_MORE_ITEMS = 259
ERROR_TIMEOUT = 1460
ERROR_EVT_INVALID_CHANNEL_PATH = 15000
ERROR_EVT_INVALID_QUERY = 15001
ERROR_EVT_CHANNEL_NOT_FOUND = 15007

NOT_FOUND_CODES = (ERROR_FILE_NOT_FOUND, ERROR_EVT_INVALID_CHANNEL_PATH, ERROR_EVT_CHANNEL_NOT_FOUND)


@dataclass
class ChannelResult:
    """Outcome of reading one channel."""

    channel: str
    readable: bool = False
    error: str = ""
    error_code: int = 0
    events: list[str] = field(default_factory=list)   # rendered event XML, oldest first
    truncated: bool = False
    xpath: str = ""
    enabled: Optional[bool] = None                     # channel enabled state (None = unknown)
    id_filter_in_python: bool = False                  # XPath EventID filter was rejected

    @property
    def not_found(self) -> bool:
        return self.error_code in NOT_FOUND_CODES

    @property
    def access_denied(self) -> bool:
        return self.error_code == ERROR_ACCESS_DENIED


def available() -> bool:
    return win32evtlog is not None


def collapse_ids(event_ids: Iterable[int]) -> list[tuple[int, int]]:
    """``[1, 3, 7, 8, 10, 11, 12]`` -> ``[(1, 1), (3, 3), (7, 8), (10, 12)]``."""
    ranges: list[tuple[int, int]] = []
    for value in sorted({int(i) for i in event_ids}):
        if ranges and value == ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], value)
        else:
            ranges.append((value, value))
    return ranges


def build_xpath(event_ids: Iterable[int] = (), start: float = 0.0, end: float = 0.0) -> str:
    """Structured XPath filter for ``EvtQuery`` (EventID ranges + ``TimeCreated`` window)."""
    conditions: list[str] = []
    ids = list(event_ids or [])
    if ids:
        parts: list[str] = []
        for low, high in collapse_ids(ids):
            if low == high:
                parts.append(f"EventID={low}")
            elif high == low + 1:
                parts.extend((f"EventID={low}", f"EventID={high}"))
            else:
                parts.append(f"(EventID>={low} and EventID<={high})")
        conditions.append("(" + " or ".join(parts) + ")")
    bounds: list[str] = []
    if start:
        bounds.append(f"@SystemTime>='{xpath_time(start)}'")
    if end:
        bounds.append(f"@SystemTime<='{xpath_time(end)}'")
    if bounds:
        conditions.append("TimeCreated[" + " and ".join(bounds) + "]")
    if not conditions:
        return "*"
    return "*[System[" + " and ".join(conditions) + "]]"


def describe_error(code: int, text: str = "") -> str:
    if code == ERROR_ACCESS_DENIED:
        return "access denied (administrator rights required)"
    if code in NOT_FOUND_CODES:
        return "channel not found (not installed on this system)"
    if code == ERROR_EVT_INVALID_QUERY:
        return "invalid query"
    text = (text or "").strip()
    return f"error {code}: {text}" if text else f"error {code}"


def _error_parts(exc: BaseException) -> tuple[int, str]:
    code = getattr(exc, "winerror", 0) or 0
    text = getattr(exc, "strerror", "") or str(exc)
    return int(code), str(text)


def _open(channel: str, xpath: str):
    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection
    try:
        return win32evtlog.EvtQuery(channel, flags, xpath, None), 0, ""
    except Exception as exc:  # pywintypes.error
        code, text = _error_parts(exc)
        return None, code, text


def channel_enabled(channel: str) -> Optional[bool]:
    """Enabled state of a channel (``wevtutil gl``'s ``enabled``); None if unknown."""
    if win32evtlog is None:
        return None
    open_config = getattr(win32evtlog, "EvtOpenChannelConfig", None)
    get_property = getattr(win32evtlog, "EvtGetChannelConfigProperty", None)
    prop = getattr(win32evtlog, "EvtChannelConfigEnabled", 0)
    if open_config is None or get_property is None:
        return None
    try:
        value = get_property(open_config(channel), prop)
    except Exception:
        return None
    if isinstance(value, tuple):
        value = value[0] if value else None
    return None if value is None else bool(value)


def query_events(channel: str, event_ids: Iterable[int], start: float, end: float, max_events: int = 5000,
                 cancelled: Optional[Callable[[], bool]] = None, batch: int = 64) -> ChannelResult:
    """Read the events of ``channel`` between ``start`` and ``end`` (epoch seconds), oldest first."""
    result = ChannelResult(channel)
    if win32evtlog is None:
        result.error = "pywin32 (win32evtlog) is not available"
        return result
    ids = sorted({int(i) for i in (event_ids or [])})
    xpath = build_xpath(ids, start, end)
    handle, code, text = _open(channel, xpath)
    if handle is None and code == ERROR_EVT_INVALID_QUERY and ids:
        # some XPath forms are rejected by older event-log services: time filter only, IDs in Python
        xpath = build_xpath((), start, end)
        handle, code, text = _open(channel, xpath)
        result.id_filter_in_python = handle is not None
    result.xpath = xpath
    if handle is None:
        result.error_code = code
        result.error = describe_error(code, text)
        return result
    result.readable = True
    wanted = set(ids) if result.id_filter_in_python else None
    max_events = max(1, int(max_events or 1))
    try:
        while not (cancelled and cancelled()):
            try:
                items = win32evtlog.EvtNext(handle, batch, 5000, 0)
            except Exception as exc:  # pywintypes.error
                code, text = _error_parts(exc)
                if code not in (ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT):
                    result.error_code = code
                    result.error = describe_error(code, text)
                break
            if not items:
                break
            for item in items:
                try:
                    xml_text = win32evtlog.EvtRender(item, win32evtlog.EvtRenderEventXml)
                except Exception:
                    continue
                if wanted is not None and event_id_of(xml_text) not in wanted:
                    continue
                if len(result.events) >= max_events:
                    result.truncated = True
                    break
                result.events.append(xml_text)
            if result.truncated:
                break
    finally:
        handle = None  # EVT_HANDLEs are closed when the Python objects are released
    result.enabled = channel_enabled(channel)
    return result
