"""Disposable virtual machines for dynamic analysis.

On a physical computer ADAPT can run the dynamic phase inside a fresh,
throw-away VM instead of on the host::

    host:  static analysis -> [VM: dynamic phase] -> import -> correlation, signatures, rules, reports
    guest: adapt-cli guest job.json --out C:\\ADAPT_Out   (only the dynamic monitors run here)

The VM is discarded after every sample, so whatever the sample changed is gone.
Providers register themselves with :func:`register_provider`; the built-in one is
:mod:`adapt.core.vm.windows_sandbox`. Settings live in the ``vm:`` section of the
configuration (``vm.mode``: ``auto`` | ``always`` | ``never``).
"""

from __future__ import annotations

import importlib
import logging
from dataclasses import dataclass
from typing import Callable, Optional, Type

from adapt.core.config import as_bool
from adapt.core.vm.base import (VMAvailability, VMError, VMJob, VMProvider, VMRunResult,  # noqa: F401
                                VMUnavailable)

log = logging.getLogger("adapt.vm")

VM_MODES = ("auto", "always", "never")
DEFAULT_PROVIDER = "windows_sandbox"

_PROVIDERS: dict[str, Type[VMProvider]] = {}
#: modules imported on first use so their providers register themselves
_BUILTIN_MODULES = ("adapt.core.vm.windows_sandbox",)
_loaded_builtins = False


def register_provider(cls: Type[VMProvider]) -> Type[VMProvider]:
    """Class decorator: make a :class:`VMProvider` available under ``cls.name``."""
    if not cls.name:
        raise ValueError(f"{cls.__name__} has no provider name")
    _PROVIDERS[cls.name] = cls
    return cls


def _load_builtins() -> None:
    global _loaded_builtins
    if _loaded_builtins:
        return
    _loaded_builtins = True
    for module in _BUILTIN_MODULES:
        try:
            importlib.import_module(module)
        except Exception:  # pragma: no cover - a broken provider must not break ADAPT
            log.exception("Could not load VM provider module %s", module)


def provider_names() -> list[str]:
    _load_builtins()
    return sorted(_PROVIDERS)


def provider_titles() -> dict[str, str]:
    _load_builtins()
    return {name: (cls.title or name) for name, cls in sorted(_PROVIDERS.items())}


def get_provider(name: str, config) -> VMProvider:
    _load_builtins()
    cls = _PROVIDERS.get(name or DEFAULT_PROVIDER)
    if cls is None:
        raise KeyError(f"unknown VM provider '{name}' (available: {', '.join(sorted(_PROVIDERS)) or 'none'})")
    return cls(config)


def normalise_mode(value) -> str:
    """``auto`` | ``always`` | ``never`` from a setting or option; unknown values mean ``auto``.

    YAML 1.1 loads unquoted on/yes/true and off/no/false as booleans, so ``True`` means ``always`` and ``False``
    ``never`` - exactly like the words themselves.
    """
    if isinstance(value, bool):
        return "always" if value else "never"
    text = str(value or "").strip().lower()
    aliases = {"on": "always", "yes": "always", "true": "always", "required": "always",
               "off": "never", "no": "never", "false": "never", "disabled": "never"}
    text = aliases.get(text, text)
    return text if text in VM_MODES else "auto"


@dataclass
class VMDecision:
    use: bool
    mode: str
    provider: Optional[VMProvider] = None
    reason: str = ""      # why the VM is used / not used
    hint: str = ""        # how to make it usable (shown to the user)

    @property
    def title(self) -> str:
        return self.provider.title if self.provider is not None else "disposable VM"


def decide(config, options, environment,
           provider_factory: Optional[Callable[[str, object], VMProvider]] = None) -> VMDecision:
    """Should the dynamic phase of this run happen in a disposable VM?

    * ``never``  - always run locally (old behaviour).
    * ``auto``   - use the VM on a physical host when the provider is available; run locally when ADAPT already
      runs inside a VM; otherwise fall back to the usual physical-host confirmation (plus a hint).
    * ``always`` - use the VM or skip the dynamic phase; never execute the sample on the host.
    """
    mode = normalise_mode(getattr(options, "vm_mode", "") or config.get("vm.mode", "auto"))
    if mode == "never":
        return VMDecision(False, mode, reason="disposable VM disabled (vm.mode = never)")
    if mode == "auto" and getattr(environment, "is_vm", False):
        return VMDecision(False, mode, reason="ADAPT already runs inside a virtual machine")
    name = str(config.get("vm.provider", DEFAULT_PROVIDER) or DEFAULT_PROVIDER)
    try:
        provider = (provider_factory or get_provider)(name, config)
    except Exception as exc:
        return VMDecision(False, mode, reason=_error_text(exc), hint="Set vm.provider to one of: "
                          + ", ".join(provider_names()))
    try:
        avail = provider.availability()
    except Exception as exc:  # pragma: no cover - providers should not raise
        avail = VMAvailability(False, reason=f"availability check failed: {exc}")
    if not avail.available:
        return VMDecision(False, mode, provider, reason=avail.reason or f"{provider.title} is not available",
                          hint=avail.hint)
    build_error = _build_problem(config)
    if build_error:
        return VMDecision(False, mode, provider, reason=build_error)
    return VMDecision(True, mode, provider, reason=f"{provider.title} is available")


def _error_text(exc: BaseException) -> str:
    """The message of an exception (``str()`` of a KeyError would wrap it in quotes)."""
    if isinstance(exc, KeyError) and exc.args:
        return str(exc.args[0])
    return str(exc)


def _build_problem(config) -> str:
    """Empty when the packaged ADAPT that runs inside the VM exists, otherwise the reason."""
    from adapt.core.vm.runner import find_adapt_build

    try:
        find_adapt_build(config)
    except VMError as exc:
        return str(exc)
    return ""


def availability_summary(config, refresh: bool = False) -> dict:
    """Status of the configured provider for the GUI / ``adapt-cli env`` (never raises).

    ``refresh`` discards the provider's cached availability first (e.g. after enabling Windows Sandbox).
    """
    name = str(config.get("vm.provider", DEFAULT_PROVIDER) or DEFAULT_PROVIDER)
    networking = as_bool(config.get("vm.networking", False), False)
    try:
        provider = get_provider(name, config)
    except Exception as exc:
        return {"provider": name, "title": name, "available": False, "reason": _error_text(exc), "hint": "",
                "details": {}, "mode": normalise_mode(config.get("vm.mode", "auto")),
                "networking": networking, "build_error": ""}
    if refresh:
        try:
            provider.invalidate_cache()
        except Exception:  # pragma: no cover - defensive
            log.debug("invalidate_cache failed", exc_info=True)
    try:
        avail = provider.availability()
    except Exception as exc:  # pragma: no cover
        avail = VMAvailability(False, reason=f"availability check failed: {exc}")
    data = avail.to_dict()
    data.update({"provider": provider.name, "title": provider.title,
                 "mode": normalise_mode(config.get("vm.mode", "auto")),
                 "networking": networking})
    build_error = _build_problem(config)
    data["build_error"] = build_error
    if build_error and data["available"]:
        data.update(available=False, reason=build_error)
    return data
