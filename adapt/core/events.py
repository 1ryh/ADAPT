"""Event bus (progress / log notifications) and cancellation token."""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable

Subscriber = Callable[[str, dict[str, Any]], None]

# Event types emitted by the pipeline
EV_LOG = "log"                    # level, message, logger, sample
EV_PROGRESS = "progress"          # sample_index, sample_count, percent, stage, message
EV_SAMPLE_STARTED = "sample_started"    # sample_index, path
EV_SAMPLE_FINISHED = "sample_finished"  # sample_index, path, output_dir, verdict, score, report (AnalysisReport)
EV_BATCH_FINISHED = "batch_finished"    # output_dir, results
EV_PLUGIN_STATUS = "plugin_status"      # sample_index, plugin, category, status, message


class EventBus:
    def __init__(self) -> None:
        self._subs: list[Subscriber] = []
        self._lock = threading.Lock()

    def subscribe(self, callback: Subscriber) -> None:
        with self._lock:
            self._subs.append(callback)

    def unsubscribe(self, callback: Subscriber) -> None:
        with self._lock:
            if callback in self._subs:
                self._subs.remove(callback)

    def emit(self, event: str, **payload: Any) -> None:
        with self._lock:
            subs = list(self._subs)
        for cb in subs:
            try:
                cb(event, payload)
            except Exception:  # a broken subscriber must never break the analysis
                logging.getLogger("adapt.events").debug("subscriber failed", exc_info=True)


class CancelToken:
    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    def reset(self) -> None:
        self._event.clear()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def __call__(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: float) -> bool:
        """Sleep up to ``timeout`` seconds; returns True if cancelled meanwhile."""
        return self._event.wait(timeout)


class BusLogHandler(logging.Handler):
    """Forwards log records to the event bus (used by the GUI log console)."""

    def __init__(self, bus: EventBus, level: int = logging.INFO):
        super().__init__(level)
        self.bus = bus
        self.sample: str = ""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = record.getMessage()
        except Exception:
            msg = str(record.msg)
        self.bus.emit(EV_LOG, level=record.levelname, message=msg, logger=record.name, sample=self.sample)
