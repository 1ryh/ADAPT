"""Run short blocking calls (tool detection, plugin discovery...) off the GUI thread.

    run_in_background(ToolLocator(cfg).detect_all, on_result=self._tools_detected, owner=self)

``on_result`` / ``on_error`` are always invoked on the GUI thread (through a
relay QObject living there) and are skipped when ``owner`` was deleted in the
meantime. Running threads are kept referenced until they finish, so callers do
not have to store them; :func:`wait_all` is called when the application exits.
"""

from __future__ import annotations

import logging
import traceback
from typing import Any, Callable, Optional

from PySide6.QtCore import QObject, QThread, QTimer, Slot

try:  # shiboken6 ships with PySide6
    from shiboken6 import isValid as _is_valid
except Exception:  # pragma: no cover
    def _is_valid(_obj: Any) -> bool:
        return True

log = logging.getLogger("adapt.gui.tasks")

_ACTIVE: set["TaskThread"] = set()
# finished thread/relay pairs parked until the next event-loop turn, so no QObject is
# destroyed from inside its own slot invocation
_GRAVEYARD: list = []


def _purge() -> None:
    _GRAVEYARD.clear()


class TaskThread(QThread):
    """QThread running ``fn(*args, **kwargs)`` once; result/error stored on the instance."""

    def __init__(self, fn: Callable, args: tuple = (), kwargs: Optional[dict] = None, name: str = "task"):
        super().__init__()
        self._fn = fn
        self._args = args
        self._kwargs = kwargs or {}
        self.task_name = name
        self.setObjectName(f"adapt-{name}")
        self.result: Any = None
        self.error: Optional[str] = None
        self.details: str = ""
        self.relay: Optional["_Relay"] = None

    def run(self) -> None:  # executed in the worker thread
        try:
            self.result = self._fn(*self._args, **self._kwargs)
        except BaseException as exc:  # noqa: BLE001 - report everything to the GUI
            self.error = f"{type(exc).__name__}: {exc}"
            self.details = traceback.format_exc()
            log.debug("background task %s failed", self.task_name, exc_info=True)


class _Relay(QObject):
    """Lives in the GUI thread; receives ``finished`` through a queued connection."""

    def __init__(self, thread: TaskThread, on_result: Optional[Callable], on_error: Optional[Callable],
                 owner: Optional[QObject]):
        super().__init__()
        self._thread = thread
        self._on_result = on_result
        self._on_error = on_error
        self._owner = owner

    @Slot()
    def handle_finished(self) -> None:
        thread = self._thread
        _ACTIVE.discard(thread)
        try:
            if self._owner is not None and not _is_valid(self._owner):
                return
            if thread.error is not None:
                if self._on_error is not None:
                    self._on_error(thread.error)
                else:
                    log.warning("Background task %s failed: %s", thread.task_name, thread.error)
            elif self._on_result is not None:
                self._on_result(thread.result)
        except RuntimeError:  # receiver widget deleted while the task was running
            log.debug("callback of %s skipped (receiver gone)", thread.task_name, exc_info=True)
        except Exception:
            log.exception("Callback of background task %s failed", thread.task_name)
        finally:
            self._thread = None
            self._on_result = self._on_error = self._owner = None
            thread.relay = None
            thread.wait(5000)  # finished is emitted just before the thread really ends
            _GRAVEYARD.append((thread, self))
            QTimer.singleShot(0, _purge)


def run_in_background(fn: Callable, *args: Any, on_result: Optional[Callable[[Any], None]] = None,
                      on_error: Optional[Callable[[str], None]] = None, owner: Optional[QObject] = None,
                      name: str = "task", **kwargs: Any) -> TaskThread:
    """Start ``fn(*args, **kwargs)`` in a new QThread (call from the GUI thread)."""
    thread = TaskThread(fn, args, kwargs, name)
    relay = _Relay(thread, on_result, on_error, owner)
    thread.relay = relay
    thread.finished.connect(relay.handle_finished)
    _ACTIVE.add(thread)
    thread.start()
    return thread


def active_count() -> int:
    return len(_ACTIVE)


def wait_all(timeout_ms: int = 3000) -> bool:
    """Wait for running background tasks (application shutdown). True if all finished."""
    ok = True
    for thread in list(_ACTIVE):
        try:
            if not thread.wait(max(1, int(timeout_ms))):
                ok = False
        except RuntimeError:
            pass
    return ok
