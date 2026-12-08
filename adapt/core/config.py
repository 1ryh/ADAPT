"""Configuration management.

Configuration is layered:

1. ``resources/default_config.yaml`` (bundled defaults, documented)
2. the user configuration file (see :func:`adapt.core.paths.config_file`)
3. runtime overrides (GUI / CLI options for a single run)

Values are addressed with dotted keys, e.g. ``config.get("dynamic.timeout")``
or ``config.get("plugins.ghidra.timeout")``. Only values that differ from the
defaults are written back to the user file, so new defaults shipped with an
update are picked up automatically.
"""

from __future__ import annotations

import copy
import logging
import threading
from pathlib import Path
from typing import Any, Iterable

import yaml

from adapt.core import paths

log = logging.getLogger("adapt.config")

_MISSING = object()


def deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge ``override`` into a copy of ``base``."""
    result = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def dict_diff(defaults: dict, current: dict) -> dict:
    """Return the subset of ``current`` that differs from ``defaults``."""
    diff: dict = {}
    for key, value in current.items():
        if key not in defaults:
            diff[key] = copy.deepcopy(value)
        elif isinstance(value, dict) and isinstance(defaults[key], dict):
            sub = dict_diff(defaults[key], value)
            if sub:
                diff[key] = sub
        elif value != defaults[key]:
            diff[key] = copy.deepcopy(value)
    return diff


_TRUE_WORDS = frozenset({"1", "true", "yes", "on", "y", "enabled"})
_FALSE_WORDS = frozenset({"0", "false", "no", "off", "n", "disabled"})


def as_bool(value: Any, default: bool = False) -> bool:
    """Interpret a yes/no setting.

    Booleans and numbers as usual, words such as ``"off"`` or ``"yes"`` (quoted in YAML, typed on the command
    line) by their meaning; ``None``, empty and unknown values give ``default``. Unlike ``bool("false")`` a quoted
    ``"false"`` is False - important for safety switches such as ``vm.networking``.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        text = value.strip().lower()
        if text in _TRUE_WORDS:
            return True
        if text in _FALSE_WORDS:
            return False
    return default


def _load_yaml(path: Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        if not isinstance(data, dict):
            log.warning("Ignoring config %s: top level is not a mapping", path)
            return {}
        return data
    except FileNotFoundError:
        return {}
    except Exception as exc:  # malformed YAML must never prevent start-up
        log.error("Failed to load config %s: %s", path, exc)
        return {}


class Config:
    """Thread-safe layered configuration with dotted-key access."""

    def __init__(self, user_file: Path | None = None, defaults_file: Path | None = None):
        self._lock = threading.RLock()
        self.defaults_file = defaults_file or paths.resource("default_config.yaml")
        self.user_file = user_file or paths.config_file()
        self._defaults: dict = {}
        self._data: dict = {}
        self.reload()

    # ------------------------------------------------------------------ io
    def reload(self) -> None:
        with self._lock:
            self._defaults = _load_yaml(self.defaults_file)
            user = _load_yaml(self.user_file)
            self._data = deep_merge(self._defaults, user)

    def save(self) -> Path:
        with self._lock:
            diff = dict_diff(self._defaults, self._data)
            self.user_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self.user_file, "w", encoding="utf-8") as fh:
                fh.write("# ADAPT user configuration - only values that differ from the\n")
                fh.write("# bundled defaults are stored here. Delete this file to reset.\n")
                yaml.safe_dump(diff, fh, sort_keys=False, allow_unicode=True)
            return self.user_file

    # ------------------------------------------------------------- access
    @staticmethod
    def _split(key: str) -> list[str]:
        return [part for part in key.split(".") if part]

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            node: Any = self._data
            for part in self._split(key):
                if isinstance(node, dict) and part in node:
                    node = node[part]
                else:
                    return default
            return copy.deepcopy(node)

    def get_default(self, key: str, default: Any = None) -> Any:
        with self._lock:
            node: Any = self._defaults
            for part in self._split(key):
                if isinstance(node, dict) and part in node:
                    node = node[part]
                else:
                    return default
            return copy.deepcopy(node)

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            parts = self._split(key)
            node = self._data
            for part in parts[:-1]:
                if not isinstance(node.get(part), dict):
                    node[part] = {}
                node = node[part]
            node[parts[-1]] = copy.deepcopy(value)

    def has(self, key: str) -> bool:
        return self.get(key, _MISSING) is not _MISSING

    def unset(self, key: str) -> None:
        """Restore ``key`` to its bundled default (removes it if there is no default).

        The next :meth:`save` therefore no longer stores an override for it.
        """
        with self._lock:
            parts = self._split(key)
            if not parts:
                return
            default = self.get_default(key, _MISSING)
            if default is not _MISSING:
                self.set(key, default)
                return
            node: Any = self._data
            chain: list[tuple[dict, str]] = []
            for part in parts[:-1]:
                if not isinstance(node, dict) or part not in node:
                    return
                chain.append((node, part))
                node = node[part]
            if isinstance(node, dict):
                node.pop(parts[-1], None)
            # drop parents that became empty and have no default either
            for depth in range(len(chain) - 1, -1, -1):
                parent, part = chain[depth]
                child = parent.get(part)
                prefix = ".".join(parts[:depth + 1])
                if isinstance(child, dict) and not child and self.get_default(prefix, _MISSING) is _MISSING:
                    parent.pop(part, None)
                else:
                    break

    def update(self, values: dict[str, Any]) -> None:
        """Apply several dotted-key assignments at once."""
        for key, value in values.items():
            self.set(key, value)

    def section(self, key: str) -> dict:
        value = self.get(key, {})
        return value if isinstance(value, dict) else {}

    def as_dict(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._data)

    def copy(self) -> "Config":
        """Independent snapshot (used so a running analysis is not affected by GUI edits)."""
        clone = Config.__new__(Config)
        clone._lock = threading.RLock()
        clone.defaults_file = self.defaults_file
        clone.user_file = self.user_file
        with self._lock:
            clone._defaults = copy.deepcopy(self._defaults)
            clone._data = copy.deepcopy(self._data)
        return clone

    def list_of(self, key: str) -> list:
        value = self.get(key, [])
        if value is None:
            return []
        if isinstance(value, (list, tuple, set)):
            return list(value)
        return [value]

    def plugin_enabled(self, name: str, default: bool = True) -> bool:
        value = self.get(f"plugins.{name}.enabled", None)
        if value is None:
            return default
        return bool(value)

    def set_plugin_enabled(self, name: str, enabled: bool) -> None:
        self.set(f"plugins.{name}.enabled", bool(enabled))

    def iter_keys(self, prefix: str = "") -> Iterable[str]:
        def walk(node: Any, path: str):
            if isinstance(node, dict):
                for k, v in node.items():
                    yield from walk(v, f"{path}.{k}" if path else k)
            else:
                yield path

        start = self.get(prefix, {}) if prefix else self.as_dict()
        for key in walk(start, prefix):
            yield key
