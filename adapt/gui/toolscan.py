"""External tool detection results shared by the main window, the tools dialog and the settings dialog.

:func:`detect_tools` wraps :meth:`adapt.core.tools.ToolLocator.detect_all` (slow: file system
globbing - always call it from a background thread) and keeps
:attr:`ToolLocator.invalid`, i.e. ``tools.<name>`` settings that do not point to a valid tool
and were therefore ignored by the core (auto-detection is used instead).
"""

from __future__ import annotations

from typing import Any, Optional


class ToolResults(dict):
    """``tool name -> detected path`` (``None`` = not found) plus :attr:`invalid` settings."""

    def __init__(self, results: Optional[dict] = None, invalid: Optional[dict] = None):
        super().__init__(results or {})
        if invalid is None:
            invalid = getattr(results, "invalid", None)
        #: ``tool name -> configured value`` of ignored (invalid) ``tools.<name>`` settings
        self.invalid: dict[str, str] = {str(k): str(v) for k, v in dict(invalid or {}).items()}

    @classmethod
    def of(cls, value: Any) -> "ToolResults":
        """Copy of *value* (a :class:`ToolResults`, a plain dict or ``None``)."""
        return cls(dict(value or {}), getattr(value, "invalid", None) or {})

    def found_count(self) -> int:
        return sum(1 for path in self.values() if path)

    def invalid_message(self, name: str, title: str = "") -> str:
        """Human readable warning for one invalid setting ('' if the setting is fine)."""
        if name not in self.invalid:
            return ""
        what = f"a valid {title}" if title else "valid"
        tail = (f"using the auto-detected path {self.get(name)}" if self.get(name)
                else "auto-detection found nothing either")
        return f"tools.{name} = {self.invalid[name]} is not {what} - ignored, {tail}"

    def invalid_messages(self) -> list[str]:
        titles = _tool_titles()
        return [self.invalid_message(name, titles.get(name, "")) for name in sorted(self.invalid)]


def _tool_titles() -> dict[str, str]:
    try:
        from adapt.core.tools import TOOLS
    except Exception:  # pragma: no cover - defensive
        return {}
    return {name: str(getattr(spec, "title", "") or name) for name, spec in TOOLS.items()}


def detect_tools(config) -> ToolResults:
    """Run tool detection with *config* (a private copy should be passed from the GUI thread)."""
    from adapt.core.tools import ToolLocator

    locator = ToolLocator(config)
    results = locator.detect_all()
    return ToolResults(results, dict(getattr(locator, "invalid", None) or {}))
