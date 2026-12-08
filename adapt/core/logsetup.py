"""Logging configuration."""

from __future__ import annotations

import logging
import logging.handlers
import sys
from typing import Optional

from adapt.core import paths

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
_configured = False


def setup_logging(level: str = "INFO", console: bool = True, bus=None) -> Optional[logging.Handler]:
    """Configure the ``adapt`` logger hierarchy. Returns the bus handler (if any)."""
    global _configured
    logger = logging.getLogger("adapt")
    logger.setLevel(logging.DEBUG)
    lvl = getattr(logging, str(level).upper(), logging.INFO)
    bus_handler = None
    if not _configured:
        try:
            log_dir = paths.user_data_dir() / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            fh = logging.handlers.RotatingFileHandler(log_dir / "adapt.log", maxBytes=5 * 1024 * 1024,
                                                      backupCount=3, encoding="utf-8")
            fh.setLevel(logging.DEBUG)
            fh.setFormatter(logging.Formatter(LOG_FORMAT))
            logger.addHandler(fh)
        except OSError:
            pass
        if console and sys.stderr is not None:
            ch = logging.StreamHandler(sys.stderr)
            ch.setLevel(lvl)
            ch.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%H:%M:%S"))
            logger.addHandler(ch)
        _configured = True
    if bus is not None:
        from adapt.core.events import BusLogHandler

        bus_handler = BusLogHandler(bus, lvl)
        logger.addHandler(bus_handler)
    # quieten chatty third party libraries
    for noisy in ("watchdog", "PIL", "frida", "urllib3", "asyncio", "sigma"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    return bus_handler
