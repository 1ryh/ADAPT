"""Entry point of the ADAPT desktop GUI (``ADAPT.exe`` / ``python -m adapt gui``).

``run(argv)`` understands a few options and treats every other argument as a sample
path to put in the queue (e.g. files dropped onto ``ADAPT.exe`` or "Open with")::

    -c / --config FILE   use FILE as the user configuration (like the CLI's -c)
    --theme dark|light   theme for this session (not saved)
    --                   everything after this is a path
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import Optional, Sequence

log = logging.getLogger("adapt.gui")

APP_USER_MODEL_ID = "ADAPT.Workbench"

_main_window = None  # keeps the window alive and lets tests reach it (see current_window)


def current_window():
    """The :class:`MainWindow` created by the running :func:`run` call (``None`` otherwise)."""
    return _main_window


def parse_args(argv: Sequence[str]) -> tuple[Optional[str], Optional[str], list[str], list[str]]:
    """Return ``(config_path, theme, sample_paths, ignored_flags)``."""
    config_path: Optional[str] = None
    theme_name: Optional[str] = None
    samples: list[str] = []
    ignored: list[str] = []
    args = [str(a) for a in (argv or [])]
    i = 0
    only_paths = False
    while i < len(args):
        arg = args[i]
        i += 1
        if only_paths:
            samples.append(arg)
        elif arg == "--":
            only_paths = True
        elif arg in ("-c", "--config"):
            if i < len(args):
                config_path = args[i]
                i += 1
        elif arg.startswith("--config="):
            config_path = arg.split("=", 1)[1]
        elif arg == "--theme":
            if i < len(args):
                theme_name = args[i]
                i += 1
        elif arg.startswith("--theme="):
            theme_name = arg.split("=", 1)[1]
        elif arg.startswith("-") and not os.path.exists(arg):
            ignored.append(arg)
        elif arg:
            samples.append(arg)
    return config_path, theme_name, samples, ignored


def _set_app_user_model_id() -> None:
    """Own taskbar group/icon on Windows (otherwise python.exe's icon is shown)."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
    except Exception:  # pragma: no cover - cosmetic only
        log.debug("SetCurrentProcessExplicitAppUserModelID failed", exc_info=True)


def _fatal(text: str, offscreen: bool) -> None:
    log.error(text)
    if offscreen:
        return
    try:
        from PySide6.QtWidgets import QMessageBox

        QMessageBox.critical(None, "ADAPT", text)
    except Exception:  # pragma: no cover
        pass


def run(argv: Optional[Sequence[str]] = None) -> int:
    """Start the GUI and return the exit code of the Qt event loop."""
    global _main_window
    config_path, theme_name, samples, ignored = parse_args(list(argv if argv is not None else sys.argv[1:]))
    if config_path:
        # like the CLI's -c: must be set before adapt.core.config resolves the user file
        os.environ["ADAPT_CONFIG"] = str(Path(os.path.expandvars(os.path.expanduser(config_path))).resolve())

    _set_app_user_model_id()
    from PySide6.QtWidgets import QApplication

    from adapt import APP_NAME, __version__
    from adapt.gui import theme
    from adapt.gui.tasks import wait_all
    from adapt.gui.widgets import is_offscreen

    app = QApplication.instance()
    if app is None:
        app = QApplication([sys.argv[0] if sys.argv and sys.argv[0] else APP_NAME])
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setWindowIcon(theme.app_icon())
    offscreen = is_offscreen()

    try:
        from adapt.core.config import Config

        config = Config()
    except Exception as exc:  # broken YAML etc.
        _fatal(f"The configuration could not be loaded:\n{exc}", offscreen)
        return 1

    try:
        from adapt.core.logsetup import setup_logging

        setup_logging(str(config.get("general.log_level", "INFO")), console=True)
    except Exception:  # pragma: no cover - logging problems must not prevent the GUI
        pass
    for flag in ignored:
        log.info("Ignoring unknown command-line option %s", flag)

    previous_hook = sys.excepthook

    def _excepthook(exc_type, exc, tb):  # uncaught exceptions in Qt slots: log instead of aborting
        log.error("Unhandled exception in the GUI", exc_info=(exc_type, exc, tb))

    sys.excepthook = _excepthook
    window = None
    try:
        theme.apply_theme(app, (theme_name or str(config.get("general.theme", "dark") or "dark")).lower())
        from adapt.gui.main_window import MainWindow

        relaunch_args = ["-c", os.environ["ADAPT_CONFIG"]] if config_path else None
        window = MainWindow(config, initial_paths=samples, relaunch_args=relaunch_args)
        _main_window = window
        window.show()
        rc = app.exec()
    finally:
        sys.excepthook = previous_hook
        wait_all(3000)
        _main_window = None
        if window is not None:
            window.deleteLater()
    return int(rc or 0)
