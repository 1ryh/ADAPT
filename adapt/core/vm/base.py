"""Base classes for disposable-VM providers.

A *provider* knows how to start a throw-away virtual machine (for example
Windows Sandbox), make two folders of the host visible inside it and run
ADAPT's guest agent at logon. Everything else - preparing the job, waiting for
the guest, importing its results - is provider independent and lives in
:mod:`adapt.core.vm.runner` and :mod:`adapt.core.vm.importer`.

Adding a provider (e.g. Hyper-V or VirtualBox with a snapshot) means
subclassing :class:`VMProvider`, decorating it with
:func:`adapt.core.vm.register_provider` and implementing ``availability``,
``prepare``, ``start``, ``is_running`` and ``stop``. See
``docs/PLUGIN_DEVELOPMENT.md`` ("Disposable VM providers").

Exchange layout (host side, one folder per sample)::

    %TEMP%\\ADAPT_VM\\<run id>\\
        in\\          read-only in the guest   -> provider.guest_in   (C:\\ADAPT_In)
            job.json        what to run (no host paths, no host user name)
            sample\\<name>   the sample
            adapt\\          adapt-cli.exe + drop-in folders (plugins, signatures, ...)
            tools\\          optional: Sysmon64.exe + ADAPT's Sysmon configuration
            cancel.flag     written by the host to stop the run early
        out\\         writable in the guest      -> provider.guest_out  (C:\\ADAPT_Out)
            status.json     heartbeat (state, percent, stage, message)
            result\\         report.json + artifacts\\ of the dynamic phase
            done.json       written last: the guest finished
"""

from __future__ import annotations

import abc
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional


class VMError(RuntimeError):
    """A disposable VM could not be prepared, started or controlled."""


class VMUnavailable(VMError):
    """The provider cannot be used on this machine (feature disabled, unsupported edition, ...)."""


@dataclass
class VMAvailability:
    available: bool
    reason: str = ""          # why it cannot be used (empty when available)
    hint: str = ""            # what the user can do about it
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VMJob:
    """One sample run inside a disposable VM (host side view)."""

    run_id: str
    exchange_dir: Path
    in_dir: Path
    out_dir: Path
    adapt_dir: Path               # host build folder containing adapt-cli.exe and _internal
    networking: bool = False
    memory_mb: int = 4096
    protected_client: bool = True
    extra: dict[str, Any] = field(default_factory=dict)
    #: set by the provider when the VM was started (epoch seconds)
    started_at: float = 0.0
    #: provider specific state (process handles, sandbox ids, ...)
    state: dict[str, Any] = field(default_factory=dict)


@dataclass
class VMRunResult:
    ok: bool
    state: str = ""               # done | error | refused | boot_timeout | run_timeout | cancelled | closed | failed
    message: str = ""
    guest_report: Optional[Path] = None
    done: dict[str, Any] = field(default_factory=dict)
    boot_seconds: float = 0.0
    run_seconds: float = 0.0
    stopped: bool = True
    provider_info: dict[str, Any] = field(default_factory=dict)


class VMProvider(abc.ABC):
    """A way to run the guest agent in a fresh, disposable virtual machine."""

    #: registry name (``vm.provider`` setting)
    name: str = ""
    #: human readable name shown in the GUI and reports
    title: str = ""
    #: folders as seen from inside the guest
    guest_in: str = r"C:\ADAPT_In"
    guest_out: str = r"C:\ADAPT_Out"
    guest_adapt: str = r"C:\ADAPT"
    #: True when the guest output folder must be treated as untrusted (always, for real VMs)
    untrusted_output: bool = True

    def __init__(self, config) -> None:
        self.config = config

    # -------------------------------------------------------------- queries
    @abc.abstractmethod
    def availability(self) -> VMAvailability:
        """Can this provider be used right now? Must be quick (cache slow checks) and never raise."""

    @classmethod
    def invalidate_cache(cls) -> None:
        """Forget cached :meth:`availability` results so the next call checks again ("Check again" button)."""

    def guest_paths(self, job: Optional[VMJob] = None) -> dict[str, str]:
        """Folders inside the guest. Used to translate guest paths in the imported report."""
        return {"in": self.guest_in, "out": self.guest_out, "adapt": self.guest_adapt}

    def info(self) -> dict[str, Any]:
        return {"provider": self.name, "title": self.title}

    # ------------------------------------------------------------ lifecycle
    def prepare(self, job: VMJob) -> None:
        """Write provider specific files (configuration, bootstrap script) into the exchange folder."""

    @abc.abstractmethod
    def start(self, job: VMJob) -> None:
        """Start the VM. Raise :class:`VMError` when it cannot be started."""

    def is_running(self, job: VMJob) -> Optional[bool]:
        """True/False when known, None when the provider cannot tell."""
        return None

    def stop(self, job: VMJob, timeout: float = 60.0) -> bool:
        """Make sure the VM is gone. Returns True when it stopped (or was never running)."""
        return True

    def cleanup(self, job: VMJob) -> None:
        """Remove provider specific leftovers (called after the results were imported)."""
