"""Dark / light colour themes and semantic colours for the ADAPT GUI.

The GUI always uses Qt's *Fusion* style with a custom :class:`QPalette`, plus a
small style sheet for a few named widgets (``#primaryButton``, ``#verdictBadge``,
``#mutedLabel``, ``#warningLabel``, ``#titleLabel``). Widgets that paint
semantic colours themselves (verdicts, severities, log levels...) ask
:func:`color` and listen to :func:`notifier` ``.changed`` to repaint when the
user switches the theme.
"""

from __future__ import annotations

import logging
from typing import Any, Optional

from PySide6.QtCore import QObject, Signal
from PySide6.QtGui import QColor, QFont, QFontDatabase, QIcon, QPalette
from PySide6.QtWidgets import QApplication

log = logging.getLogger("adapt.gui.theme")

THEMES = ("dark", "light")
DEFAULT_THEME = "dark"

_COLORS: dict[str, dict[str, str]] = {
    "dark": {
        # palette
        "window": "#1f2329",
        "window_text": "#d7dce4",
        "base": "#16191d",
        "alternate_base": "#1c2026",
        "text": "#d7dce4",
        "button": "#2a2f36",
        "button_text": "#d7dce4",
        "highlight": "#2f6fb5",
        "highlighted_text": "#ffffff",
        "tooltip_base": "#2a2f36",
        "tooltip_text": "#e8ecf2",
        "placeholder": "#6b7482",
        "link": "#4fa3ff",
        "link_visited": "#b58cff",
        "bright_text": "#ff6b6b",
        "disabled_text": "#6b7280",
        "light": "#3a414b",
        "midlight": "#30363f",
        "mid": "#3a404a",
        "dark": "#121417",
        "shadow": "#0b0c0e",
        "border": "#3a404a",
        # semantic
        "malicious": "#ef5350",
        "suspicious": "#ffa726",
        "clean": "#66bb6a",
        "unknown": "#90a4ae",
        "accent": "#4fa3ff",
        "muted": "#8a94a6",
        "warning": "#ffb74d",
        "error": "#ef5350",
        "ok": "#66bb6a",
        "info": "#d7dce4",
        "debug": "#8a94a6",
        "running": "#4fa3ff",
        "primary": "#2f6fb5",
        "primary_hover": "#3a80cc",
        "badge_text": "#111316",
        "group_title": "#9fb3c8",
        "critical": "#ff5252",
        "high": "#ef5350",
        "medium": "#ffa726",
        "low": "#4fa3ff",
        "severity_info": "#8a94a6",
    },
    "light": {
        "window": "#f3f5f8",
        "window_text": "#1d2430",
        "base": "#ffffff",
        "alternate_base": "#f5f7fa",
        "text": "#1d2430",
        "button": "#e8ecf1",
        "button_text": "#1d2430",
        "highlight": "#2f6fb5",
        "highlighted_text": "#ffffff",
        "tooltip_base": "#ffffff",
        "tooltip_text": "#1d2430",
        "placeholder": "#8a94a6",
        "link": "#1565c0",
        "link_visited": "#6a1b9a",
        "bright_text": "#c62828",
        "disabled_text": "#9aa3af",
        "light": "#ffffff",
        "midlight": "#e3e7ed",
        "mid": "#c5ccd6",
        "dark": "#a0a8b4",
        "shadow": "#7a828e",
        "border": "#c9d0da",
        "malicious": "#c62828",
        "suspicious": "#e65100",
        "clean": "#2e7d32",
        "unknown": "#607d8b",
        "accent": "#1565c0",
        "muted": "#6b7482",
        "warning": "#b26a00",
        "error": "#c62828",
        "ok": "#2e7d32",
        "info": "#1d2430",
        "debug": "#6b7482",
        "running": "#1565c0",
        "primary": "#1565c0",
        "primary_hover": "#1e74d6",
        "badge_text": "#ffffff",
        "group_title": "#34495e",
        "critical": "#b71c1c",
        "high": "#c62828",
        "medium": "#e65100",
        "low": "#1565c0",
        "severity_info": "#6b7482",
    },
}

_VERDICT_KEYS = {"malicious": "malicious", "suspicious": "suspicious", "clean": "clean", "unknown": "unknown"}

_STATUS_KEYS = {
    # plugin statuses
    "ok": "ok", "done": "ok", "finished": "ok", "success": "ok",
    "error": "error", "failed": "error", "missing": "error", "crashed": "error",
    "running": "running", "started": "running", "stopping": "warning", "stopping…": "warning",
    "skipped": "muted", "disabled": "muted", "pending": "muted", "queued": "muted", "not run": "muted",
    "unavailable": "warning", "cancelled": "warning", "timeout": "warning", "warning": "warning",
    # verdicts can show up in status columns too
    "malicious": "malicious", "suspicious": "suspicious", "clean": "clean", "unknown": "unknown",
}

_LEVEL_KEYS = {"DEBUG": "debug", "INFO": "info", "WARNING": "warning", "WARN": "warning",
               "ERROR": "error", "CRITICAL": "error", "FATAL": "error"}

_current = DEFAULT_THEME
_notifier: Optional["ThemeNotifier"] = None
_mono_family: Optional[str] = None
_app_icon: Optional[QIcon] = None


class ThemeNotifier(QObject):
    """Emits :attr:`changed` (theme name) after :func:`apply_theme`."""

    changed = Signal(str)


def notifier() -> ThemeNotifier:
    global _notifier
    if _notifier is None:
        _notifier = ThemeNotifier()
    return _notifier


def normalize(name: Any) -> str:
    text = str(name or "").strip().lower()
    return text if text in THEMES else DEFAULT_THEME


def current_theme() -> str:
    return _current


def colors(theme_name: Optional[str] = None) -> dict[str, str]:
    return dict(_COLORS[normalize(theme_name or _current)])


def hex_color(name: str, theme_name: Optional[str] = None) -> str:
    table = _COLORS[normalize(theme_name or _current)]
    return table.get(name) or table["text"]


def color(name: str, theme_name: Optional[str] = None) -> QColor:
    return QColor(hex_color(name, theme_name))


def verdict_key(verdict: Any) -> str:
    return _VERDICT_KEYS.get(str(verdict or "").strip().lower(), "unknown")


def verdict_color(verdict: Any) -> QColor:
    return color(verdict_key(verdict))


def severity_key(severity: Any) -> str:
    try:
        sev = int(severity)
    except (TypeError, ValueError):
        name = str(severity or "").strip().lower()
        return name if name in ("critical", "high", "medium", "low") else "severity_info"
    if sev >= 9:
        return "critical"
    if sev >= 7:
        return "high"
    if sev >= 5:
        return "medium"
    if sev >= 3:
        return "low"
    return "severity_info"


def severity_color(severity: Any) -> QColor:
    return color(severity_key(severity))


def status_key(status: Any) -> Optional[str]:
    text = str(status or "").strip().lower()
    if not text:
        return None
    key = _STATUS_KEYS.get(text)
    if key is None:
        first = text.split()[0] if text.split() else text
        key = _STATUS_KEYS.get(first)
    return key


def status_color(status: Any) -> Optional[QColor]:
    key = status_key(status)
    return color(key) if key else None


def level_key(level: Any) -> str:
    return _LEVEL_KEYS.get(str(level or "").strip().upper(), "info")


def level_color(level: Any) -> QColor:
    return color(level_key(level))


def monospace_font(point_size: Optional[float] = None) -> QFont:
    """A readable fixed-pitch font (Cascadia Mono / Consolas / system fixed font)."""
    global _mono_family
    if _mono_family is None:
        try:
            families = set(QFontDatabase.families())
        except Exception:  # pragma: no cover - font database unavailable
            families = set()
        for candidate in ("Cascadia Mono", "Consolas", "Lucida Console", "Courier New"):
            if candidate in families:
                _mono_family = candidate
                break
        else:
            _mono_family = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont).family()
    font = QFont(_mono_family)
    font.setStyleHint(QFont.StyleHint.Monospace)
    if point_size:
        font.setPointSizeF(float(point_size))
    else:
        app = QApplication.instance()
        base = app.font().pointSizeF() if app is not None else 9.0
        font.setPointSizeF(max(8.0, base))
    return font


def _palette(c: dict[str, str]) -> QPalette:
    pal = QPalette()
    role = QPalette.ColorRole
    group = QPalette.ColorGroup
    mapping = {
        role.Window: "window", role.WindowText: "window_text", role.Base: "base",
        role.AlternateBase: "alternate_base", role.Text: "text", role.Button: "button",
        role.ButtonText: "button_text", role.Highlight: "highlight", role.HighlightedText: "highlighted_text",
        role.ToolTipBase: "tooltip_base", role.ToolTipText: "tooltip_text", role.PlaceholderText: "placeholder",
        role.Link: "link", role.LinkVisited: "link_visited", role.BrightText: "bright_text",
        role.Light: "light", role.Midlight: "midlight", role.Mid: "mid", role.Dark: "dark", role.Shadow: "shadow",
    }
    for r, key in mapping.items():
        pal.setColor(r, QColor(c[key]))
    accent_role = getattr(role, "Accent", None)
    if accent_role is not None:
        pal.setColor(accent_role, QColor(c["primary"]))
    disabled = QColor(c["disabled_text"])
    for r in (role.WindowText, role.Text, role.ButtonText, role.HighlightedText, role.PlaceholderText):
        pal.setColor(group.Disabled, r, disabled)
    pal.setColor(group.Disabled, role.Highlight, QColor(c["mid"]))
    pal.setColor(group.Disabled, role.Base, QColor(c["window"]))
    return pal


def style_sheet(theme_name: Optional[str] = None) -> str:
    c = _COLORS[normalize(theme_name or _current)]
    return f"""
QGroupBox {{
    font-weight: 600;
    border: 1px solid {c['border']};
    border-radius: 6px;
    margin-top: 14px;
    padding: 10px 6px 6px 6px;
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 10px;
    padding: 0 4px;
    color: {c['group_title']};
}}
QPushButton#primaryButton {{
    background-color: {c['primary']};
    color: #ffffff;
    border: 1px solid {c['primary']};
    border-radius: 4px;
    padding: 5px 18px;
    font-weight: 600;
}}
QPushButton#primaryButton:hover {{ background-color: {c['primary_hover']}; }}
QPushButton#primaryButton:disabled {{
    background-color: {c['mid']};
    border-color: {c['mid']};
    color: {c['disabled_text']};
}}
QLabel#verdictBadge {{
    border-radius: 4px;
    padding: 3px 10px;
    font-weight: 700;
}}
QLabel#mutedLabel {{ color: {c['muted']}; }}
QLabel#warningLabel {{ color: {c['warning']}; }}
QLabel#errorLabel {{ color: {c['error']}; }}
QLabel#titleLabel {{ font-size: 13pt; font-weight: 600; }}
QToolTip {{
    color: {c['tooltip_text']};
    background-color: {c['tooltip_base']};
    border: 1px solid {c['border']};
    padding: 4px;
}}
"""


def apply_theme(app: Optional[QApplication], name: Any) -> str:
    """Apply theme ``name`` (dark|light) to ``app``; returns the normalised name."""
    global _current
    theme_name = normalize(name)
    _current = theme_name
    app = app or QApplication.instance()
    if app is None:
        return theme_name
    try:
        if (app.style().name() or "").lower() != "fusion":
            app.setStyle("Fusion")
    except Exception:  # pragma: no cover - style plugin missing
        log.debug("Fusion style not available", exc_info=True)
    app.setPalette(_palette(_COLORS[theme_name]))
    app.setStyleSheet(style_sheet(theme_name))
    try:
        notifier().changed.emit(theme_name)
    except RuntimeError:  # notifier deleted with a previous QApplication
        pass
    return theme_name


def app_icon() -> QIcon:
    """The ADAPT application icon (``resources/icons/adapt.ico``, PNG fallback; empty icon if missing)."""
    global _app_icon
    if _app_icon is None or _app_icon.isNull():
        icon = QIcon()
        try:
            from adapt.core import paths

            for name in ("adapt.ico", "adapt.png"):
                candidate = paths.resource("icons", name)
                if candidate.is_file():
                    icon = QIcon(str(candidate))
                    if not icon.isNull():
                        break
        except Exception:  # pragma: no cover - resources unavailable
            log.debug("application icon not available", exc_info=True)
        _app_icon = icon
    return _app_icon


def badge_style(verdict: Any) -> str:
    """Per-widget style sheet for a verdict badge label."""
    key = verdict_key(verdict)
    return (f"QLabel {{ background-color: {hex_color(key)}; color: {hex_color('badge_text')}; "
            f"border-radius: 4px; padding: 3px 10px; font-weight: 700; }}")
