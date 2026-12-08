"""Screenshot monitor: periodic screenshots of the desktop while the sample runs.

``tick()`` grabs the screen (Pillow ``ImageGrab``) every ``interval`` seconds
until ``max_screenshots`` were saved, ``before_terminate()`` takes one more
(the state just before ADAPT kills the process tree).  Near-duplicates of the
previously saved screenshot are skipped: every grab is reduced to a tiny
grayscale thumbnail (~1300 pixels, aspect ratio kept) and compared pixel by
pixel with the thumbnail of the last saved screenshot - when at most
``duplicate_tolerance`` thumbnail pixels changed noticeably (a ticking taskbar
clock, a blinking caret) the grab is dropped.

Grabbing is fast (tens of milliseconds) and happens in ``tick()``; PNG encoding
(several hundred milliseconds for a full-HD desktop) runs in a background
writer thread so the analysis loop is never delayed.  Files are written to
``artifacts/screenshots/`` and registered as ``screenshot`` artifacts.

A locked workstation, a disconnected RDP session, a service session or a
process running on a non-visible desktop cannot capture the screen: the grab
fails (or returns a black frame) - this only produces one warning, never an
error; when not a single screenshot could be taken the plugin is marked
``skipped`` for the sample (after writing its report section).

Note: the screenshots show the real desktop of the analysis machine (other
windows of the user included) - disable the plugin when that is not wanted.
"""

from __future__ import annotations

import os
import queue
import threading
import time
from typing import Any, Optional

from adapt.core.models import ts_to_iso
from adapt.core.plugin import DynamicMonitor, PluginOption, PluginUnavailable

try:  # newer core: marks the plugin "skipped" for this sample
    from adapt.core.plugin import PluginSkipped
except ImportError:  # pragma: no cover - older core
    PluginSkipped = None  # type: ignore[assignment,misc]

try:  # optional dependency
    from PIL import Image, ImageGrab
except Exception:  # pragma: no cover - Pillow missing / broken
    Image = None  # type: ignore[assignment]
    ImageGrab = None  # type: ignore[assignment]

#: thumbnail area (pixels) used for the near-duplicate test (48 x 27 for 16:9)
THUMB_AREA = 48 * 27
#: grayscale difference above which a thumbnail pixel counts as changed
PIXEL_DELTA = 16
#: frames whose thumbnail brightness range is at most this are "blank" (black / locked screen)
BLANK_RANGE = 2
#: consecutive grab failures after which no further grabs are attempted
MAX_CONSECUTIVE_FAILURES = 3
#: seconds stop() waits for the writer thread to save queued screenshots
SAVE_TIMEOUT = 20.0
SUBDIR = "screenshots"


def _resample_box():
    if Image is None:  # pragma: no cover
        return None
    resampling = getattr(Image, "Resampling", None)
    return resampling.BOX if resampling is not None else getattr(Image, "BOX", 4)


def thumbnail_size(width: int, height: int, area: int = THUMB_AREA) -> tuple[int, int]:
    """Thumbnail size with roughly ``area`` pixels and the aspect ratio of ``width`` x ``height``."""
    if width <= 0 or height <= 0:
        return 0, 0
    aspect = width / float(height)
    tw = max(4, min(512, int(round((area * aspect) ** 0.5))))
    th = max(4, min(512, int(round(area / float(tw)))))
    return tw, th


def make_thumbnail(img) -> Optional[tuple[tuple[int, int], bytes]]:
    """Return ``((w, h), grayscale bytes)`` of a small thumbnail of ``img`` (None if impossible)."""
    if img is None or Image is None:
        return None
    try:
        size = thumbnail_size(*img.size)
        if not size[0]:
            return None
        try:
            small = img.resize(size, _resample_box())
        except ValueError:  # modes such as "P" only support NEAREST
            small = img.convert("RGB").resize(size, _resample_box())
        gray = small.convert("L")
        return gray.size, gray.tobytes()
    except Exception:
        return None


def changed_pixels(a, b, delta: int = PIXEL_DELTA) -> Optional[int]:
    """Number of thumbnail pixels that differ by more than ``delta``; None if not comparable."""
    if not a or not b or a[0] != b[0] or len(a[1]) != len(b[1]):
        return None
    return sum(1 for x, y in zip(a[1], b[1]) if abs(x - y) > delta)


def is_duplicate(a, b, tolerance: int, delta: int = PIXEL_DELTA) -> bool:
    """True if thumbnail ``a`` is a near-duplicate of thumbnail ``b``."""
    changed = changed_pixels(a, b, delta)
    return changed is not None and changed <= max(0, int(tolerance))


def is_blank(thumb, value_range: int = BLANK_RANGE) -> bool:
    """True for (almost) uniform frames - black screens of a locked / disconnected session."""
    if not thumb or not thumb[1]:
        return False
    data = thumb[1]
    return (max(data) - min(data)) <= value_range


def thumb_hash(thumb) -> str:
    """64-bit difference hash (16 hex digits) of a thumbnail ('' if unavailable)."""
    if not thumb or Image is None:
        return ""
    try:
        img = Image.frombytes("L", thumb[0], thumb[1]).resize((9, 8), _resample_box())
        px = img.tobytes()
        bits = 0
        for row in range(8):
            for col in range(8):
                bits = (bits << 1) | (1 if px[row * 9 + col] < px[row * 9 + col + 1] else 0)
        return f"{bits:016x}"
    except Exception:
        return ""


def _fmt_elapsed(elapsed: float) -> str:
    return f"{max(0.0, elapsed):.1f}".rstrip("0").rstrip(".")


class ScreenshotMonitor(DynamicMonitor):
    name = "screenshots"
    title = "Screenshots"
    description = ("Periodic screenshots of the desktop while the sample runs (plus one just before termination); "
                   "near-duplicates are skipped. Shows the real desktop of the analysis machine.")
    order = 90
    version = "1.0"
    options = [
        PluginOption("interval", "float", 5.0, "Interval (s)",
                     "Seconds between two screenshots while the sample runs.", minimum=1, maximum=300),
        PluginOption("first_delay", "float", 2.0, "First screenshot after (s)",
                     "Seconds after the launch before the first screenshot (at most the interval).",
                     minimum=0, maximum=300),
        PluginOption("max_screenshots", "int", 12, "Maximum screenshots",
                     "Maximum number of saved periodic screenshots (skipped near-duplicates do not count; the final "
                     "screenshot before termination is taken in addition).", minimum=1, maximum=500),
        PluginOption("final_screenshot", "bool", True, "Screenshot before termination",
                     "Take one more screenshot just before the process tree is terminated."),
        PluginOption("all_screens", "bool", True, "All monitors",
                     "Capture the whole virtual desktop (all monitors) instead of the primary monitor only."),
        PluginOption("include_layered_windows", "bool", False, "Include layered windows",
                     "Also capture layered (transparent) windows; may make the mouse cursor flicker."),
        PluginOption("skip_duplicates", "bool", True, "Skip near-duplicates",
                     "Do not save screenshots that look like the previously saved one."),
        PluginOption("duplicate_tolerance", "int", 3, "Near-duplicate tolerance",
                     f"How many pixels of the ~{THUMB_AREA}-pixel grayscale thumbnail may change noticeably for a "
                     "screenshot to still count as a near-duplicate (0: only practically identical screens).",
                     minimum=0, maximum=THUMB_AREA),
    ]

    def __init__(self, config):
        super().__init__(config)
        self._reset()

    def _reset(self) -> None:
        self._started = False
        self._interval = 5.0
        self._first_delay = 2.0
        self._max = 12
        self._tolerance = 3
        self._skip_duplicates = True
        self._grab_kwargs: dict[str, Any] = {}
        self._next_due = 0.0
        self._index = 0  # number of screenshots handed to the writer (file numbering)
        self._periodic = 0  # periodic (non-final) screenshots handed to the writer
        self._attempts = 0
        self._duplicates = 0
        self._failures = 0
        self._consecutive_failures = 0
        self._disabled_reason = ""
        self._last_thumb = None
        self._last_elapsed = 0.0
        self._final_taken = False
        self._final_status = ""
        self._blank_frames = 0
        self._warned = False
        self._errors: list[str] = []
        self._files: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._queue: "queue.Queue" = queue.Queue()
        self._writer: Optional[threading.Thread] = None
        self._abandon = threading.Event()
        self._out_dir = None
        self._unsaved = 0
        self._writer_seconds = 0.0
        self._grab_seconds = 0.0
        self._collected = False

    # ------------------------------------------------------------ helpers
    def check_available(self, ctx=None):
        if ImageGrab is None or Image is None:
            return False, "Pillow (PIL.ImageGrab) is not installed"
        return True, ""

    def _configure(self) -> None:
        def num(key, default, lo, hi, cast=float):
            try:
                value = cast(self.opt(key, default))
            except (TypeError, ValueError):
                value = default
            return max(lo, min(hi, value))

        self._interval = num("interval", 5.0, 1.0, 300.0)
        self._first_delay = min(num("first_delay", 2.0, 0.0, 300.0), self._interval)
        self._max = int(num("max_screenshots", 12, 1, 500, int))
        self._tolerance = int(num("duplicate_tolerance", 3, 0, THUMB_AREA, int))
        self._skip_duplicates = bool(self.opt("skip_duplicates", True))
        self._grab_kwargs = {"all_screens": bool(self.opt("all_screens", True)),
                             "include_layered_windows": bool(self.opt("include_layered_windows", False))}

    def _error(self, ctx, message: str) -> None:
        with self._lock:
            if len(self._errors) < 50 and message not in self._errors:
                self._errors.append(message)
        if not self._warned:
            self._warned = True
            try:
                ctx.report.add_warning(f"screenshots: {message}")
            except Exception:  # pragma: no cover - report not available
                pass
        self.log.debug("screenshot problem: %s", message)

    def _grab(self):
        try:
            return ImageGrab.grab(**self._grab_kwargs)
        except TypeError:  # very old Pillow without all_screens / include_layered_windows
            return ImageGrab.grab()

    # ------------------------------------------------------------ life-cycle
    def start(self, ctx) -> None:
        self._reset()
        ok, reason = self.check_available(ctx)
        if not ok:
            raise PluginUnavailable(reason)
        self._configure()
        self._next_due = self._first_delay
        self._writer = threading.Thread(target=self._writer_loop, args=(ctx,), name="adapt-screenshot-writer",
                                        daemon=True)
        self._writer.start()
        self._started = True

    def tick(self, ctx, elapsed: float) -> None:
        if not self._started or self._disabled_reason or getattr(ctx, "cancelled", False):
            return
        self._last_elapsed = max(self._last_elapsed, float(elapsed or 0.0))
        if self._periodic >= self._max or elapsed < self._next_due:
            return
        # schedule the next grab relative to now (a slow tick never causes a burst of grabs)
        self._next_due = elapsed + self._interval
        self._capture(ctx, elapsed, final=False)

    def before_terminate(self, ctx) -> None:
        if not self._started or self._final_taken or not bool(self.opt("final_screenshot", True)):
            return
        self._final_taken = True
        if self._disabled_reason:
            self._final_status = "skipped (screen capture failed before)"
            return
        launch = getattr(getattr(ctx, "execution", None), "launch_time", 0.0) or 0.0
        elapsed = (time.time() - launch) if launch else self._last_elapsed
        self._final_status = self._capture(ctx, elapsed, final=True)

    def stop(self, ctx) -> None:
        if not self._started:
            return
        self._started = False
        writer = self._writer
        if writer is not None:
            self._queue.put(None)
            writer.join(SAVE_TIMEOUT)
            if writer.is_alive():
                self._abandon.set()
                pending = self._queue.qsize()
                self._unsaved = max(pending - 1, 0)
                self._error(ctx, f"{self._unsaved or 'some'} screenshot(s) could not be saved within "
                                 f"{int(SAVE_TIMEOUT)} s")
        self._writer = None

    def collect(self, ctx) -> None:
        if self._collected:
            return
        self._collected = True
        if self._started:  # stop() was not called (aborted run) - flush now
            self.stop(ctx)
        with self._lock:
            files = sorted(self._files, key=lambda f: f.get("index", 0))
            errors = list(self._errors)
        for entry in files:
            try:
                ctx.add_artifact("screenshot", entry["path"], entry.get("description", ""))
            except Exception as exc:  # pragma: no cover - defensive
                self.log.debug("could not register screenshot artifact: %s", exc)
        data: dict[str, Any] = {
            "files": files,
            "taken": len(files),
            "attempts": self._attempts,
            "skipped_duplicates": self._duplicates,
            "failures": self._failures,
            "blank_frames": self._blank_frames,
            "final": self._final_status or ("not requested" if not bool(self.opt("final_screenshot", True))
                                            else "not taken"),
            "errors": errors,
            "seconds": {"grab": round(self._grab_seconds, 3), "save": round(self._writer_seconds, 3)},
            "settings": {
                "interval": self._interval,
                "first_delay": self._first_delay,
                "max_screenshots": self._max,
                "final_screenshot": bool(self.opt("final_screenshot", True)),
                "all_screens": self._grab_kwargs.get("all_screens", True),
                "include_layered_windows": self._grab_kwargs.get("include_layered_windows", False),
                "skip_duplicates": self._skip_duplicates,
                "duplicate_tolerance": self._tolerance,
            },
        }
        if self._disabled_reason:
            data["disabled"] = self._disabled_reason
        if self._unsaved:
            data["unsaved"] = self._unsaved
        ctx.report.dynamic["screenshots"] = data
        if not files and self._failures and self._failures >= self._attempts and PluginSkipped is not None:
            raise PluginSkipped(f"no screenshot could be taken: {errors[0] if errors else 'screen grab failed'}")

    # ------------------------------------------------------------ capture
    def _capture(self, ctx, elapsed: float, final: bool) -> str:
        """Grab the screen; queue it for saving unless it is a near-duplicate. Returns a status word."""
        self._attempts += 1
        started = time.perf_counter()
        try:
            img = self._grab()
        except Exception as exc:
            self._grab_seconds += time.perf_counter() - started
            self._failures += 1
            self._consecutive_failures += 1
            detail = str(exc).strip() or type(exc).__name__
            prefix = "screen grab failed" if detail.lower() == "screen grab failed" else f"screen grab failed ({detail})"
            self._error(ctx, prefix + " - locked workstation, disconnected session or no visible desktop?")
            if self._consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                self._disabled_reason = f"stopped after {self._consecutive_failures} failed screen grabs"
            return "failed"
        when = time.time()
        self._grab_seconds += time.perf_counter() - started
        self._consecutive_failures = 0
        if img is None:
            self._failures += 1
            self._error(ctx, "screen grab returned no image")
            return "failed"
        thumb = make_thumbnail(img)
        blank = is_blank(thumb)
        if blank:
            self._blank_frames += 1
            if self._blank_frames == 1:
                self._error(ctx, "blank (uniform) screen captured - locked workstation or screen saver?")
        if self._skip_duplicates and self._last_thumb is not None and is_duplicate(thumb, self._last_thumb,
                                                                                   self._tolerance):
            self._duplicates += 1
            return "duplicate of the previous screenshot"
        self._last_thumb = thumb
        self._index += 1
        if not final:
            self._periodic += 1
        tag = "final" if final else ""
        meta = {
            "index": self._index,
            "time": ts_to_iso(when),
            "elapsed": round(max(0.0, elapsed), 1),
            "final": final,
            "blank": blank,
            "width": img.size[0],
            "height": img.size[1],
            "thumb_hash": thumb_hash(thumb),
            "description": (f"Screenshot before termination (+{_fmt_elapsed(elapsed)} s after launch)" if final
                            else f"Screenshot {self._periodic} (+{_fmt_elapsed(elapsed)} s after launch)"),
            "_name": f"screenshot_{self._index:02d}{'_' + tag if tag else ''}_t{int(max(0.0, elapsed)):03d}s.png",
        }
        self._queue.put((meta, img))
        return "taken"

    def _writer_loop(self, ctx) -> None:
        while True:
            item = self._queue.get()
            if item is None or self._abandon.is_set():
                return
            meta, img = item
            started = time.perf_counter()
            path = None
            try:
                if self._out_dir is None:
                    self._out_dir = ctx.artifact_dir(SUBDIR)
                path = os.path.join(str(self._out_dir), meta.pop("_name"))
                img.save(path, format="PNG", compress_level=6)
                meta["path"] = path
                meta["size"] = os.path.getsize(path)
                with self._lock:
                    self._files.append(meta)
            except Exception as exc:
                self._failures += 1
                self._error(ctx, f"could not save screenshot: {exc}")
                if path:
                    try:
                        os.remove(path)
                    except OSError:
                        pass
            finally:
                self._writer_seconds += time.perf_counter() - started
                img = None
