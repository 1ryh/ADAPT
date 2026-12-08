"""Screenshot monitor: thumbnail / near-duplicate helpers and the full
life-cycle (schedule, duplicates, limits, failures, writer thread).

The real screen is NEVER captured here: ``screenshot_monitor.ImageGrab`` is
replaced by a fake whose ``grab()`` returns synthetic Pillow images (gradients
and uniform frames), so every PNG written by these tests only contains test
patterns.  All files live in a fresh ``%TEMP%\\adapt_hostmon_a_*`` folder that
is removed when the test ends.
"""

from __future__ import annotations

import threading
import time
import unittest
from pathlib import Path

from tests.hostmon_a._fixtures import assert_json_safe, make_ctx, temp_dir

from adapt.core.plugin import PluginUnavailable  # noqa: E402
from adapt.plugins.dynamic import screenshot_monitor as sm  # noqa: E402
from adapt.plugins.dynamic.screenshot_monitor import ScreenshotMonitor  # noqa: E402

try:
    from adapt.core.plugin import PluginSkipped
except ImportError:  # pragma: no cover - older core
    PluginSkipped = None

try:
    from PIL import Image
except Exception:  # pragma: no cover - Pillow missing
    Image = None

W, H = 320, 180
GRAB_FAILED = "screen grab failed - locked workstation, disconnected session or no visible desktop?"


# --------------------------------------------------------------------------- synthetic images
def horizontal(reverse: bool = False):
    row = bytes(round(x * 255 / (W - 1)) for x in range(W))
    if reverse:
        row = row[::-1]
    return Image.frombytes("L", (W, H), row * H).convert("RGB")


def vertical(reverse: bool = False):
    col = [round(y * 255 / (H - 1)) for y in range(H)]
    if reverse:
        col = col[::-1]
    return Image.frombytes("L", (W, H), bytes(v for v in col for _ in range(W))).convert("RGB")


def uniform(value: int = 0):
    return Image.new("RGB", (W, H), (value, value, value))


def with_small_block(img):
    """Copy of ``img`` with a 3x3 white block inside one thumbnail cell (x/y 15..17)."""
    out = img.copy()
    for x in range(15, 18):
        for y in range(15, 18):
            out.putpixel((x, y), (255, 255, 255))
    return out


class FakeImageGrab:
    """Stand-in for ``PIL.ImageGrab``: returns / raises the queued items in order."""

    def __init__(self, frames, default=None, reject_kwargs: bool = False):
        self.frames = list(frames)
        self.default = default
        self.reject_kwargs = reject_kwargs
        self.calls: list[dict] = []
        self.lock = threading.Lock()

    def grab(self, **kwargs):
        with self.lock:
            self.calls.append(dict(kwargs))
            if self.reject_kwargs and kwargs:
                raise TypeError("grab() got an unexpected keyword argument 'all_screens'")
            item = self.frames.pop(0) if self.frames else self.default
        if isinstance(item, BaseException):
            raise item
        return item.copy() if item is not None else None


def screenshot_warnings(ctx) -> list[str]:
    return [w for w in ctx.report.warnings if w.startswith("screenshots:")]


# =============================================================================== helpers
@unittest.skipIf(Image is None, "Pillow not installed")
class HelperTests(unittest.TestCase):
    def test_thumbnail_size(self):
        self.assertEqual(sm.THUMB_AREA, 1296)
        cases = {(1920, 1080): (48, 27), (1080, 1920): (27, 48), (3840, 1080): (68, 19),
                 (100000, 1): (512, 4), (1, 100000): (4, 324), (W, H): (48, 27)}
        for size, expected in cases.items():
            self.assertEqual(sm.thumbnail_size(*size), expected, size)
        for size in ((0, 1080), (1920, 0), (-1, -1), (0, 0)):
            self.assertEqual(sm.thumbnail_size(*size), (0, 0), size)
        self.assertEqual(sm.thumbnail_size(100, 100, area=100), (10, 10))

    def test_make_thumbnail(self):
        thumb = sm.make_thumbnail(Image.new("RGB", (1920, 1080), (10, 20, 30)))
        self.assertEqual(thumb[0], (48, 27))
        self.assertIsInstance(thumb[1], bytes)
        self.assertEqual(len(thumb[1]), 48 * 27)
        self.assertEqual(len(set(thumb[1])), 1)  # uniform input -> uniform grayscale thumbnail
        palette = sm.make_thumbnail(Image.new("P", (200, 100)))
        self.assertEqual(palette[0], (51, 25))
        self.assertEqual(len(palette[1]), 51 * 25)
        rgba = sm.make_thumbnail(Image.new("RGBA", (64, 64), (1, 2, 3, 4)))
        self.assertEqual(rgba[0], (36, 36))
        self.assertIsNone(sm.make_thumbnail(None))
        self.assertIsNone(sm.make_thumbnail(object()))  # no .size -> None, no exception
        self.assertIsNone(sm.make_thumbnail(Image.new("RGB", (0, 0))))

    def test_changed_pixels_and_duplicates(self):
        a = ((2, 2), bytes([0, 0, 0, 0]))
        b = ((2, 2), bytes([0, 17, 16, 255]))
        self.assertEqual(sm.changed_pixels(a, b), 2)  # 17 and 255 differ by more than 16, 16 does not
        self.assertEqual(sm.changed_pixels(a, b, delta=0), 3)
        self.assertEqual(sm.changed_pixels(a, a), 0)
        self.assertIsNone(sm.changed_pixels(a, ((4, 1), bytes(4))))  # different size
        self.assertIsNone(sm.changed_pixels(a, ((2, 2), bytes(3))))  # truncated data
        self.assertIsNone(sm.changed_pixels(None, a))
        self.assertIsNone(sm.changed_pixels(a, None))
        self.assertTrue(sm.is_duplicate(a, b, 2))
        self.assertFalse(sm.is_duplicate(a, b, 1))
        self.assertFalse(sm.is_duplicate(a, b, -5))  # negative tolerance behaves like 0
        self.assertTrue(sm.is_duplicate(a, a, 0))
        self.assertFalse(sm.is_duplicate(a, None, 1000))  # not comparable -> never a duplicate

    def test_near_duplicate_on_real_thumbnails(self):
        base = sm.make_thumbnail(horizontal())
        small = sm.make_thumbnail(with_small_block(horizontal()))
        changed = sm.changed_pixels(base, small)
        self.assertGreater(changed, 0)
        self.assertLessEqual(changed, 3)
        self.assertTrue(sm.is_duplicate(small, base, 3))
        self.assertFalse(sm.is_duplicate(small, base, 0))
        other = sm.make_thumbnail(horizontal(reverse=True))
        self.assertGreater(sm.changed_pixels(base, other), 1000)
        self.assertFalse(sm.is_duplicate(other, base, 3))
        self.assertTrue(sm.is_duplicate(sm.make_thumbnail(horizontal()), base, 0))

    def test_is_blank(self):
        self.assertTrue(sm.is_blank(sm.make_thumbnail(uniform(0))))
        self.assertTrue(sm.is_blank(sm.make_thumbnail(uniform(200))))
        self.assertFalse(sm.is_blank(sm.make_thumbnail(horizontal())))
        self.assertTrue(sm.is_blank(((2, 2), bytes([10, 11, 12, 10]))))  # range 2
        self.assertFalse(sm.is_blank(((2, 2), bytes([10, 11, 13, 10]))))  # range 3
        self.assertFalse(sm.is_blank(None))
        self.assertFalse(sm.is_blank(((0, 0), b"")))

    def test_thumb_hash(self):
        inc = sm.thumb_hash(sm.make_thumbnail(horizontal()))
        self.assertRegex(inc, r"^[0-9a-f]{16}$")
        self.assertEqual(inc, "f" * 16)  # brightness increases left to right everywhere
        self.assertEqual(sm.thumb_hash(sm.make_thumbnail(horizontal(reverse=True))), "0" * 16)
        self.assertEqual(sm.thumb_hash(sm.make_thumbnail(uniform(0))), "0" * 16)
        self.assertEqual(sm.thumb_hash(sm.make_thumbnail(horizontal())), inc)  # deterministic
        self.assertEqual(sm.thumb_hash(None), "")
        self.assertEqual(sm.thumb_hash(((5, 5), b"\x00")), "")  # broken thumbnail -> ''

    def test_fmt_elapsed(self):
        self.assertEqual(sm._fmt_elapsed(0.0), "0")
        self.assertEqual(sm._fmt_elapsed(2.0), "2")
        self.assertEqual(sm._fmt_elapsed(2.25), "2.2")  # one decimal (banker's rounding of .25 is fine)
        self.assertEqual(sm._fmt_elapsed(12.5), "12.5")
        self.assertEqual(sm._fmt_elapsed(-3), "0")


# =============================================================================== life-cycle
@unittest.skipIf(Image is None, "Pillow not installed")
class MonitorTests(unittest.TestCase):
    def _setup(self, frames, overrides=None, default=None, reject_kwargs=False):
        tmp = temp_dir(self)
        settings = {"plugins.screenshots.interval": 1, "plugins.screenshots.first_delay": 0}
        settings.update(overrides or {})
        ctx = make_ctx(tmp, overrides=settings)
        fake = FakeImageGrab(frames, default=default, reject_kwargs=reject_kwargs)
        original = sm.ImageGrab
        sm.ImageGrab = fake
        self.addCleanup(setattr, sm, "ImageGrab", original)
        mon = ScreenshotMonitor(ctx.config)
        self.addCleanup(self._shutdown, mon, ctx)
        return ctx, mon, fake

    @staticmethod
    def _shutdown(mon, ctx):  # never leave a writer thread behind, even when a test fails
        try:
            mon.stop(ctx)
        except Exception:
            pass

    def _assert_files(self, ctx, info, expected_names):
        shots = ctx.artifacts_dir / "screenshots"
        self.assertEqual([Path(f["path"]).name for f in info["files"]], expected_names)
        for entry in info["files"]:
            path = Path(entry["path"])
            self.assertEqual(path.parent, shots)
            self.assertTrue(path.is_file(), path)
            self.assertGreater(entry["size"], 0)
            self.assertEqual(entry["size"], path.stat().st_size)
            with Image.open(path) as png:  # synthetic test pattern, not the real desktop
                self.assertEqual((png.format, png.size), ("PNG", (W, H)))
        artifacts = [a for a in ctx.report.artifacts if a.kind == "screenshot"]
        self.assertEqual(sorted(a.path for a in artifacts), sorted(f["path"] for f in info["files"]))
        self.assertTrue(all(a.size > 0 for a in artifacts))

    def test_schedule_duplicates_limit_and_final(self):
        a, b, c, d = horizontal(), horizontal(True), vertical(), vertical(True)
        ctx, mon, fake = self._setup([a, a.copy(), b, c, d], {"plugins.screenshots.max_screenshots": 3})
        mon.start(ctx)
        mon.tick(ctx, 0.0)    # first_delay 0 -> A taken
        mon.tick(ctx, 0.5)    # not due (next at 1.0)
        mon.tick(ctx, 1.0)    # identical frame -> skipped as duplicate, next due 2.0
        mon.tick(ctx, 2.2)    # B taken, next due 3.2
        mon.tick(ctx, 3.0)    # not due
        mon.tick(ctx, 3.3)    # C taken -> 3 periodic screenshots = max_screenshots
        mon.tick(ctx, 10.0)   # limit reached -> no grab
        mon.tick(ctx, 20.0)
        self.assertEqual(len(fake.calls), 4)
        ctx.execution.launch_time = time.time() - 7.4
        mon.before_terminate(ctx)   # final screenshot in addition to the limit
        mon.before_terminate(ctx)   # only once
        mon.stop(ctx)
        mon.collect(ctx)
        self.assertEqual(len(fake.calls), 5)
        self.assertTrue(all(call == {"all_screens": True, "include_layered_windows": False} for call in fake.calls))
        info = ctx.report.dynamic["screenshots"]
        assert_json_safe(self, info)
        self.assertEqual((info["taken"], info["attempts"], info["skipped_duplicates"], info["failures"],
                          info["blank_frames"], info["final"]), (4, 5, 1, 0, 0, "taken"))
        self.assertEqual(info["errors"], [])
        self.assertNotIn("disabled", info)
        self.assertNotIn("unsaved", info)
        self.assertEqual(screenshot_warnings(ctx), [])
        self._assert_files(ctx, info, ["screenshot_01_t000s.png", "screenshot_02_t002s.png",
                                       "screenshot_03_t003s.png", "screenshot_04_final_t007s.png"])
        files = info["files"]
        self.assertEqual([f["index"] for f in files], [1, 2, 3, 4])
        self.assertEqual([f["final"] for f in files], [False, False, False, True])
        self.assertEqual([f["elapsed"] for f in files[:3]], [0.0, 2.2, 3.3])
        self.assertAlmostEqual(files[3]["elapsed"], 7.4, delta=0.5)
        self.assertEqual([f["description"] for f in files[:3]],
                         ["Screenshot 1 (+0 s after launch)", "Screenshot 2 (+2.2 s after launch)",
                          "Screenshot 3 (+3.3 s after launch)"])
        self.assertTrue(files[3]["description"].startswith("Screenshot before termination (+7"))
        self.assertEqual(files[0]["thumb_hash"], "f" * 16)
        self.assertEqual(files[1]["thumb_hash"], "0" * 16)
        for entry in files:
            self.assertEqual((entry["width"], entry["height"], entry["blank"]), (W, H, False))
            self.assertRegex(entry["thumb_hash"], r"^[0-9a-f]{16}$")
            self.assertRegex(entry["time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")
            self.assertNotIn("_name", entry)
        self.assertEqual(info["settings"], {"interval": 1.0, "first_delay": 0.0, "max_screenshots": 3,
                                            "final_screenshot": True, "all_screens": True,
                                            "include_layered_windows": False, "skip_duplicates": True,
                                            "duplicate_tolerance": 3})
        self.assertGreaterEqual(info["seconds"]["save"], 0.0)
        # collect() is idempotent
        mon.collect(ctx)
        self.assertEqual(len([x for x in ctx.report.artifacts if x.kind == "screenshot"]), 4)
        self.assertIs(ctx.report.dynamic["screenshots"], info)

    def test_final_duplicate_and_first_delay(self):
        a = horizontal()
        ctx, mon, fake = self._setup([a, with_small_block(a)], {"plugins.screenshots.interval": 5,
                                                                 "plugins.screenshots.first_delay": 2})
        mon.start(ctx)
        mon.tick(ctx, 0.0)
        mon.tick(ctx, 1.9)
        self.assertEqual(fake.calls, [])
        mon.tick(ctx, 2.0)   # first screenshot after first_delay
        mon.tick(ctx, 6.9)   # next due at 7.0
        self.assertEqual(len(fake.calls), 1)
        mon.before_terminate(ctx)   # near-duplicate (one thumbnail pixel) -> not saved
        mon.stop(ctx)
        mon.collect(ctx)
        info = ctx.report.dynamic["screenshots"]
        self.assertEqual((info["taken"], info["attempts"], info["skipped_duplicates"], info["final"]),
                         (1, 2, 1, "duplicate of the previous screenshot"))
        self._assert_files(ctx, info, ["screenshot_01_t002s.png"])

    def test_options_disable_duplicates_and_final(self):
        a = horizontal()
        ctx, mon, fake = self._setup([a, a.copy()], {"plugins.screenshots.skip_duplicates": False,
                                                     "plugins.screenshots.final_screenshot": False,
                                                     "plugins.screenshots.all_screens": False,
                                                     "plugins.screenshots.include_layered_windows": True})
        mon.start(ctx)
        mon.tick(ctx, 0.0)
        mon.tick(ctx, 1.0)
        mon.before_terminate(ctx)  # final screenshot disabled -> no grab
        mon.stop(ctx)
        mon.collect(ctx)
        info = ctx.report.dynamic["screenshots"]
        self.assertEqual(fake.calls, [{"all_screens": False, "include_layered_windows": True}] * 2)
        self.assertEqual((info["taken"], info["skipped_duplicates"], info["final"]), (2, 0, "not requested"))
        self.assertEqual(info["files"][0]["thumb_hash"], info["files"][1]["thumb_hash"])
        self._assert_files(ctx, info, ["screenshot_01_t000s.png", "screenshot_02_t001s.png"])
        self.assertFalse(info["settings"]["skip_duplicates"])

    def test_option_clamping(self):
        ctx, mon, _ = self._setup([], {"plugins.screenshots.interval": 0.2,
                                       "plugins.screenshots.first_delay": 50,
                                       "plugins.screenshots.max_screenshots": 0,
                                       "plugins.screenshots.duplicate_tolerance": -4})
        mon.start(ctx)
        mon.stop(ctx)
        mon.collect(ctx)
        settings = ctx.report.dynamic["screenshots"]["settings"]
        self.assertEqual((settings["interval"], settings["first_delay"], settings["max_screenshots"],
                          settings["duplicate_tolerance"]), (1.0, 1.0, 1, 0))
        ctx2, mon2, _ = self._setup([], {"plugins.screenshots.interval": "abc",
                                         "plugins.screenshots.max_screenshots": "many"})
        mon2.start(ctx2)
        mon2.stop(ctx2)
        mon2.collect(ctx2)
        settings = ctx2.report.dynamic["screenshots"]["settings"]
        self.assertEqual((settings["interval"], settings["max_screenshots"]), (5.0, 12))
        self.assertEqual(ctx2.report.dynamic["screenshots"]["final"], "not taken")

    def test_type_error_fallback(self):
        ctx, mon, fake = self._setup([horizontal()], reject_kwargs=True)
        mon.start(ctx)
        mon.tick(ctx, 0.0)
        mon.stop(ctx)
        mon.collect(ctx)
        self.assertEqual(fake.calls, [{"all_screens": True, "include_layered_windows": False}, {}])
        self.assertEqual(ctx.report.dynamic["screenshots"]["taken"], 1)

    @unittest.skipIf(PluginSkipped is None, "core without PluginSkipped")
    def test_grab_failures_disable_and_skip(self):
        ctx, mon, fake = self._setup([], default=OSError("screen grab failed"))
        mon.start(ctx)
        for elapsed in (0.0, 1.0, 2.0, 3.0, 4.0):
            mon.tick(ctx, elapsed)
        self.assertEqual(len(fake.calls), 3)  # disabled after 3 consecutive failures
        mon.before_terminate(ctx)
        self.assertEqual(len(fake.calls), 3)
        mon.stop(ctx)
        with self.assertRaises(PluginSkipped) as caught:
            mon.collect(ctx)
        self.assertIn("no screenshot could be taken: screen grab failed", str(caught.exception))
        info = ctx.report.dynamic["screenshots"]
        assert_json_safe(self, info)
        self.assertEqual((info["taken"], info["attempts"], info["failures"]), (0, 3, 3))
        self.assertEqual(info["disabled"], "stopped after 3 failed screen grabs")
        self.assertEqual(info["final"], "skipped (screen capture failed before)")
        self.assertEqual(info["errors"], [GRAB_FAILED])
        self.assertEqual(screenshot_warnings(ctx), ["screenshots: " + GRAB_FAILED])  # one warning only
        self.assertEqual([a for a in ctx.report.artifacts if a.kind == "screenshot"], [])
        self.assertFalse((ctx.artifacts_dir / "screenshots").exists())
        mon.collect(ctx)  # idempotent: no second exception

    def test_failures_recover(self):
        a, b = horizontal(), vertical()
        denied = OSError("access denied")
        ctx, mon, fake = self._setup([denied, denied, a, denied, denied, b])
        mon.start(ctx)
        for elapsed in range(6):
            mon.tick(ctx, float(elapsed))
        mon.before_terminate(ctx)  # frames exhausted -> None -> failure, but not disabled
        mon.stop(ctx)
        mon.collect(ctx)  # screenshots exist -> no PluginSkipped
        info = ctx.report.dynamic["screenshots"]
        self.assertEqual((info["taken"], info["attempts"], info["failures"], info["final"]), (2, 7, 5, "failed"))
        self.assertNotIn("disabled", info)
        self.assertEqual(info["errors"], ["screen grab failed (access denied) - locked workstation, "
                                          "disconnected session or no visible desktop?",
                                          "screen grab returned no image"])
        self.assertEqual(len(screenshot_warnings(ctx)), 1)
        self._assert_files(ctx, info, ["screenshot_01_t002s.png", "screenshot_02_t005s.png"])

    @unittest.skipIf(PluginSkipped is None, "core without PluginSkipped")
    def test_no_image_only(self):
        ctx, mon, fake = self._setup([None], {"plugins.screenshots.final_screenshot": False})
        mon.start(ctx)
        mon.tick(ctx, 0.0)
        mon.stop(ctx)
        with self.assertRaises(PluginSkipped) as caught:
            mon.collect(ctx)
        self.assertIn("screen grab returned no image", str(caught.exception))
        info = ctx.report.dynamic["screenshots"]
        self.assertEqual((info["taken"], info["attempts"], info["failures"]), (0, 1, 1))
        self.assertNotIn("disabled", info)

    def test_blank_frames(self):
        ctx, mon, fake = self._setup([uniform(0), uniform(0), horizontal()],
                                     {"plugins.screenshots.final_screenshot": False})
        mon.start(ctx)
        for elapsed in (0.0, 1.0, 2.0):
            mon.tick(ctx, elapsed)
        mon.stop(ctx)
        mon.collect(ctx)
        info = ctx.report.dynamic["screenshots"]
        self.assertEqual((info["taken"], info["blank_frames"], info["skipped_duplicates"]), (2, 2, 1))
        self.assertEqual([f["blank"] for f in info["files"]], [True, False])
        self.assertEqual(screenshot_warnings(ctx),
                         ["screenshots: blank (uniform) screen captured - locked workstation or screen saver?"])

    def test_not_started_and_cancelled(self):
        ctx, mon, fake = self._setup([horizontal()])
        mon.tick(ctx, 5.0)
        mon.before_terminate(ctx)
        mon.stop(ctx)
        mon.collect(ctx)  # nothing attempted -> no exception
        info = ctx.report.dynamic["screenshots"]
        self.assertEqual((info["taken"], info["attempts"], info["final"]), (0, 0, "not taken"))
        self.assertEqual(fake.calls, [])
        ctx2, mon2, fake2 = self._setup([horizontal()])
        mon2.start(ctx2)
        ctx2.cancel.cancel()
        mon2.tick(ctx2, 5.0)
        self.assertEqual(fake2.calls, [])
        mon2.collect(ctx2)  # collect() without stop() flushes the writer itself
        self.assertFalse(mon2._started)
        self.assertIsNone(mon2._writer)

    def test_pillow_missing(self):
        ctx, mon, _ = self._setup([])
        sm.ImageGrab = None
        self.assertEqual(mon.check_available(ctx), (False, "Pillow (PIL.ImageGrab) is not installed"))
        with self.assertRaises(PluginUnavailable):
            mon.start(ctx)
        self.assertIsNone(mon._writer)

    @unittest.skipIf(PluginSkipped is None, "core without PluginSkipped")
    def test_save_failure(self):
        ctx, mon, _ = self._setup([horizontal()], {"plugins.screenshots.final_screenshot": False})

        def broken_dir(*parts):
            raise OSError("disk full")

        ctx.artifact_dir = broken_dir
        mon.start(ctx)
        mon.tick(ctx, 0.0)
        mon.stop(ctx)
        with self.assertRaises(PluginSkipped) as caught:
            mon.collect(ctx)
        self.assertIn("could not save screenshot: disk full", str(caught.exception))
        info = ctx.report.dynamic["screenshots"]
        self.assertEqual((info["taken"], info["attempts"], info["failures"]), (0, 1, 1))

    def test_slow_writer_is_abandoned(self):
        ctx, mon, _ = self._setup([horizontal(), vertical()], {"plugins.screenshots.final_screenshot": False})
        gate = threading.Event()
        real_dir = ctx.artifact_dir

        def slow_dir(*parts):
            gate.wait(10)
            return real_dir(*parts)

        ctx.artifact_dir = slow_dir
        original_timeout = sm.SAVE_TIMEOUT
        sm.SAVE_TIMEOUT = 0.3
        self.addCleanup(setattr, sm, "SAVE_TIMEOUT", original_timeout)
        self.addCleanup(gate.set)
        mon.start(ctx)
        mon.tick(ctx, 0.0)
        deadline = time.monotonic() + 5
        while mon._queue.qsize() and time.monotonic() < deadline:  # writer picked up the first frame
            time.sleep(0.01)
        mon.tick(ctx, 1.0)
        writer = mon._writer
        started = time.monotonic()
        mon.stop(ctx)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(mon._unsaved, 1)
        gate.set()
        writer.join(5)
        self.assertFalse(writer.is_alive())
        mon.collect(ctx)
        info = ctx.report.dynamic["screenshots"]
        self.assertEqual(info["unsaved"], 1)
        self.assertIn("1 screenshot(s) could not be saved within 0 s", info["errors"])
        self.assertEqual(info["taken"], 1)  # the frame that was already being written still lands


if __name__ == "__main__":
    unittest.main()
