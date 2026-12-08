"""Filesystem monitor: event collapsing, path filters, watch-dir selection, the
copy worker and a short live run of the ``filesystem`` monitor.

Only files inside fresh ``%TEMP%\\adapt_hostmon_a_*`` folders are created; the
copied ``whoami.exe`` is never executed (only hashed / copied).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import time
import unittest
from pathlib import Path

from tests.hostmon_a._fixtures import MARKER, FakeTracker, assert_json_safe, make_ctx, temp_dir

from adapt.core.plugin import PluginUnavailable  # noqa: E402
from adapt.plugins.dynamic import _fs_watch as fw  # noqa: E402
from adapt.plugins.dynamic.filesystem_monitor import FilesystemMonitor  # noqa: E402

WHOAMI = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "whoami.exe"


def wait_for(predicate, timeout: float = 5.0, step: float = 0.02) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(step)
    return bool(predicate())


def digests(path: Path) -> tuple[str, str, str]:
    data = Path(path).read_bytes()
    return hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(), hashlib.sha256(data).hexdigest()


def entry_map(collector: fw.FsCollector) -> dict:
    entries, _, _ = collector.snapshot()
    return {fw.norm(e.path): e for e in entries}


W = r"C:\adapt_hostmon_a_watch"  # synthetic paths (never touched on disk)
IGN = r"C:\adapt_hostmon_a_ignored"


class TransitionTableTest(unittest.TestCase):
    def test_table_is_complete(self):
        for state in (None, fw.C, fw.CD, fw.M, fw.D):
            for action in ("created", "modified", "deleted"):
                self.assertIn((state, action), fw.TRANSITIONS)
        self.assertEqual(set(fw.FINAL_ACTION), {fw.C, fw.CD, fw.M, fw.D})

    def test_key_transitions(self):
        t = fw.TRANSITIONS
        self.assertEqual(t[(None, "created")], fw.C)
        self.assertEqual(t[(fw.C, "modified")], fw.C)
        self.assertEqual(t[(fw.C, "deleted")], fw.CD)
        self.assertEqual(t[(fw.CD, "created")], fw.C)
        self.assertEqual(t[(None, "modified")], fw.M)
        self.assertEqual(t[(fw.M, "deleted")], fw.D)
        self.assertEqual(t[(fw.D, "created")], fw.M)  # pre-existing file replaced
        self.assertEqual(fw.FINAL_ACTION[fw.CD], "created+deleted")


class CollectorTest(unittest.TestCase):
    def test_create_modify_delete_collapses(self):
        c = fw.FsCollector()
        p = W + r"\a.txt"
        self.assertEqual(c.handle("created", p, when=1.0), [p])
        for i in range(5):
            self.assertEqual(c.handle("modified", p, when=2.0 + i), [p])
        self.assertEqual(c.state(p), fw.C)
        self.assertEqual(c.existing_signal_paths(), [p])
        self.assertEqual(c.handle("deleted", p, when=9.0), [])
        e = entry_map(c)[fw.norm(p)]
        self.assertEqual((e.action, e.state, e.first, e.last), ("created+deleted", fw.CD, 1.0, 9.0))
        self.assertEqual(e.counts, {"created": 1, "modified": 5, "deleted": 1})
        self.assertEqual(e.raw_count, 7)
        self.assertEqual(c.existing_signal_paths(), [])
        self.assertEqual(c.stats()["raw_events"], 7)
        self.assertEqual(c.stats()["raw_counts"], {"created": 1, "modified": 5, "deleted": 1})

    def test_preexisting_file_modified_deleted_recreated(self):
        c = fw.FsCollector()
        p = W + r"\b.dat"
        c.handle("modified", p)
        self.assertEqual(entry_map(c)[fw.norm(p)].action, "modified")
        c.handle("deleted", p)
        self.assertEqual(entry_map(c)[fw.norm(p)].action, "deleted")
        c.handle("created", p)
        self.assertEqual(entry_map(c)[fw.norm(p)].action, "modified")
        self.assertEqual(c.state(p.upper()), fw.M)  # keys are case-insensitive

    def test_renames_and_moves(self):
        c = fw.FsCollector(ignore=fw.PathFilter([IGN]))
        a, b = W + r"\a.tmp", W + r"\b.exe"
        c.handle("created", a)
        self.assertEqual(c.handle("moved", a, b), [b])
        entries, renames, _ = c.snapshot()
        self.assertEqual([(r["src"], r["dest"], r["count"]) for r in renames], [(a, b, 1)])
        by = {fw.norm(e.path): e for e in entries}
        self.assertEqual(by[fw.norm(a)].state, fw.CD)
        self.assertEqual(by[fw.norm(a)].counts.get("renamed_away"), 1)
        self.assertEqual(by[fw.norm(b)].state, fw.C)
        self.assertEqual(by[fw.norm(b)].counts, {"renamed_to": 1})
        # moved in from an ignored folder -> creation; moved out into one -> deletion
        inside = W + r"\in.dll"
        self.assertEqual(c.handle("moved", IGN + r"\in.dll", inside), [inside])
        self.assertEqual(entry_map(c)[fw.norm(inside)].counts, {"moved_in": 1})
        out = W + r"\out.doc"
        self.assertEqual(c.handle("moved", out, IGN + r"\out.doc"), [])
        self.assertEqual((entry_map(c)[fw.norm(out)].action, entry_map(c)[fw.norm(out)].counts),
                         ("deleted", {"moved_out": 1}))
        before = c.stats()["ignored_events"]
        self.assertEqual(c.handle("moved", IGN + r"\x", IGN + r"\y"), [])
        self.assertEqual(c.stats()["ignored_events"], before + 1)

    def test_noise_baseline_and_sample_are_never_copied(self):
        sample = W + rf"\{MARKER}_sample.exe"
        c = fw.FsCollector(noise=lambda p: "noisy" in p.lower(), sample_path=sample)
        noisy, base = W + r"\noisy.log", W + r"\background.txt"
        self.assertEqual(c.handle("created", noisy), [])
        self.assertEqual(c.handle("created", base, baseline=True), [])
        self.assertEqual(c.handle("modified", base), [])  # baseline is sticky for the path
        self.assertEqual(c.handle("created", sample), [])
        self.assertEqual(c.handle("modified", sample), [])
        self.assertNotIn(fw.norm(sample), entry_map(c))  # ADAPT's own staging copy
        self.assertEqual(c.handle("deleted", sample), [])
        by = entry_map(c)
        self.assertTrue(by[fw.norm(noisy)].noise)
        self.assertTrue(by[fw.norm(base)].noise and by[fw.norm(base)].baseline)
        self.assertTrue(by[fw.norm(sample)].is_sample)
        self.assertEqual(by[fw.norm(sample)].action, "deleted")  # self-deleting sample is reported
        self.assertEqual(c.existing_signal_paths(), [])

    def test_caps_on_signal_and_noise_paths(self):
        c = fw.FsCollector(noise=lambda p: p.endswith(".log"), max_events=2, max_noise_events=1)
        for name in ("1.txt", "2.txt", "3.txt"):
            c.handle("created", W + "\\" + name)
        for name in ("1.log", "2.log"):
            c.handle("created", W + "\\" + name)
        self.assertEqual(c.handle("modified", W + r"\1.txt"), [W + r"\1.txt"])  # known paths keep updating
        st = c.stats()
        self.assertEqual((st["dropped_events"], st["noise_dropped"]), (1, 1))
        self.assertEqual(len(entry_map(c)), 3)

    def test_ignored_paths(self):
        c = fw.FsCollector(ignore=fw.PathFilter([IGN]))
        self.assertEqual(c.handle("created", IGN + r"\report.json"), [])
        self.assertEqual(c.stats()["ignored_events"], 1)
        self.assertEqual(entry_map(c), {})

    def test_directories(self):
        c = fw.FsCollector(noise=lambda p: "cache" in p.lower())
        d = W + r"\newdir"
        c.handle("created", d, is_dir=True)
        c.handle("deleted", d)  # deletions carry no is_dir flag
        c.handle("deleted", W + r"\olddir", is_dir=True)
        c.handle("moved", W + r"\x", W + r"\y", is_dir=True)
        c.handle("created", W + r"\Cache", is_dir=True)
        _, _, dirs = c.snapshot()
        got = {d_["path"]: d_["action"] for d_ in dirs}
        self.assertEqual(got, {d: "created+deleted", W + r"\olddir": "deleted", W + r"\x": "renamed"})
        self.assertEqual(next(x for x in dirs if x["action"] == "renamed")["new_path"], W + r"\y")
        self.assertEqual(c.stats()["noise_dirs"], 1)
        self.assertEqual(entry_map(c), {})  # directories are not file entries

    def test_lost_and_unknown_actions(self):
        c = fw.FsCollector()
        self.assertEqual(c.handle("lost", W), [])
        self.assertEqual(c.handle("attrib", W + r"\a"), [])
        st = c.stats()
        self.assertEqual(st["events_lost_in"], [W])
        self.assertEqual(st["raw_counts"], {"lost": 1, "attrib": 1})
        self.assertEqual(entry_map(c), {})

    def test_snapshot_lists_signal_first(self):
        c = fw.FsCollector(noise=lambda p: p.endswith(".log"))
        c.handle("created", W + r"\early.log", when=1.0)
        c.handle("created", W + r"\late.txt", when=5.0)
        entries, _, _ = c.snapshot()
        self.assertEqual([e.path for e in entries], [W + r"\late.txt", W + r"\early.log"])


class PathFilterAndSelectionTest(unittest.TestCase):
    def test_path_filter(self):
        f = fw.PathFilter([W + r"\out"], allow_dirs=[W + r"\out\keep"], patterns=[re.compile(r"\.tmp$", re.I)])
        self.assertTrue(f.ignored(W + r"\out"))
        self.assertTrue(f.ignored(W + r"\OUT\report.json"))
        self.assertFalse(f.ignored(W + r"\outside\file.txt"))  # prefix boundary
        self.assertFalse(f.ignored(W + r"\out\keep\sample.exe"))  # allowed exception
        self.assertTrue(f.ignored(W + r"\elsewhere\x.TMP"))  # patterns always apply
        self.assertFalse(f.ignored(""))
        self.assertEqual(f.dirs, [os.path.abspath(W + r"\out")])
        self.assertEqual(f.allowed, [os.path.abspath(W + r"\out\keep")])

    def test_norm_and_is_under(self):
        self.assertTrue(fw.is_under(fw.norm(r"C:\A\b"), fw.norm(r"c:\a")))
        self.assertFalse(fw.is_under(fw.norm(r"C:\ab"), fw.norm(r"C:\a")))
        self.assertFalse(fw.is_under(fw.norm(r"C:\a"), fw.norm(r"C:\a")))

    def test_expand_dir(self):
        self.assertEqual(fw.expand_dir(""), ("", "empty"))
        path, problem = fw.expand_dir(r"%ADAPT_HOSTMON_A_UNDEFINED_VAR%\x")
        self.assertEqual(path, "")
        self.assertIn("unresolved environment variable", problem)
        self.assertEqual(fw.expand_dir("%TEMP%"), (os.path.abspath(os.environ["TEMP"]), ""))
        self.assertEqual(fw.expand_dir('"C:\\Windows"'), (r"C:\Windows", ""))

    def test_select_watch_dirs(self):
        a, b, missing = r"C:\hm_a", r"C:\hm_b", r"C:\hm_missing"

        def checker(path):
            return (False, "nope") if path == missing else (True, "")

        dirs, skipped, covered = fw.select_watch_dirs([a + r"\sub", a, b, a.upper(), missing, ""], True, checker)
        self.assertEqual(dirs, [a, b])
        self.assertEqual(skipped, [{"path": missing, "reason": "nope"}])
        self.assertEqual(covered, [{"path": a + r"\sub", "covered_by": a}])
        dirs, _, covered = fw.select_watch_dirs([a, a + r"\sub", b], False, checker)
        self.assertEqual((dirs, covered), ([a, a + r"\sub", b], []))

    def test_can_watch(self):
        tmp = temp_dir(self)
        self.assertEqual(fw.can_watch(str(tmp)), (True, ""))
        self.assertEqual(fw.can_watch(str(tmp / "missing")), (False, "does not exist or is not a directory"))

    def test_categories(self):
        self.assertTrue(fw.is_executable_category("pe_exe"))
        self.assertFalse(fw.is_executable_category("text"))
        self.assertTrue(fw.is_runnable("pe_dll"))
        self.assertIn(".ps1", fw.EXEC_EXTENSIONS)
        self.assertNotIn(".txt", fw.EXEC_EXTENSIONS)


class CopyWorkerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = temp_dir(self)
        self.src = self.tmp / "src"
        self.src.mkdir()
        self.dest = self.tmp / "dest"

    def worker(self, **kw) -> fw.CopyWorker:
        kw.setdefault("debounce", 0.05)
        kw.setdefault("retry_delay", 0.05)
        w = fw.CopyWorker(lambda: self.dest, **kw)
        w.start()
        self.addCleanup(w.finish, (), 2.0)
        return w

    def test_copy_name_hashes_and_unchanged_file(self):
        w = self.worker()
        f = self.src / "payload.bin"
        f.write_bytes(b"hello " + MARKER.encode() + b"\n" * 10)
        w.request(str(f), immediate=True)
        self.assertTrue(wait_for(lambda: w.latest(str(f)) is not None))
        info = w.latest(str(f))
        md5, sha1, sha256 = digests(f)
        self.assertEqual((info.md5, info.sha1, info.sha256, info.size), (md5, sha1, sha256, f.stat().st_size))
        self.assertEqual(Path(info.copy).name, f"payload.bin_{sha256[:8]}.infected")
        self.assertEqual(Path(info.copy).parent, self.dest)
        self.assertEqual(Path(info.copy).read_bytes(), f.read_bytes())
        self.assertFalse(info.is_executable)
        w.request(str(f), immediate=True)  # unchanged -> not copied again
        time.sleep(0.3)
        self.assertEqual(w.stats()["copy_operations"], 1)
        self.assertTrue(w.finish((), 5.0))
        self.assertEqual(w.skipped(), [])

    def test_appended_file_replaces_partial_copy(self):
        w = self.worker()
        f = self.src / "growing.log"
        f.write_bytes(b"abc")
        w.request(str(f), immediate=True)
        self.assertTrue(wait_for(lambda: w.latest(str(f)) is not None))
        first = w.latest(str(f))
        with open(f, "ab") as fh:
            fh.write(b"def")
        w.request(str(f), immediate=True)
        self.assertTrue(wait_for(lambda: w.latest(str(f)).size == 6))
        self.assertFalse(Path(first.copy).exists())  # partial state dropped
        self.assertEqual([c.size for c in w.copies()], [6])
        self.assertEqual(w.stats()["bytes"], 6)

    def test_rewritten_file_keeps_superseded_copy(self):
        w = self.worker()
        f = self.src / "config.ini"
        f.write_bytes(b"first version")
        w.request(str(f), immediate=True)
        self.assertTrue(wait_for(lambda: w.latest(str(f)) is not None))
        first = w.latest(str(f))
        f.write_bytes(b"second!")
        w.request(str(f), immediate=True)
        self.assertTrue(wait_for(lambda: w.latest(str(f)).sha256 != first.sha256))
        copies = w.copies()
        self.assertEqual(len(copies), 2)
        self.assertTrue(first.superseded)
        self.assertFalse(w.latest(str(f)).superseded)
        self.assertTrue(all(Path(c.copy).exists() for c in copies))

    def test_identical_content_from_two_folders_shares_one_copy(self):
        w = self.worker()
        paths = []
        for sub in ("a", "b"):
            (self.src / sub).mkdir()
            p = self.src / sub / "same.txt"
            p.write_bytes(b"identical content")
            paths.append(str(p))
            w.request(str(p), immediate=True)
        self.assertTrue(wait_for(lambda: all(w.latest(p) is not None for p in paths)))
        self.assertEqual(len(w.copies()), 1)
        self.assertEqual(w.latest(paths[0]).copy, w.latest(paths[1]).copy)

    def test_size_cap_deleted_file_and_budget(self):
        w = self.worker(max_file_bytes=10, max_copies=1)
        big = self.src / "big.bin"
        big.write_bytes(b"x" * 20)
        gone = self.src / "gone.txt"
        w.request(str(big), immediate=True)
        w.request(str(gone), immediate=True)
        self.assertTrue(wait_for(lambda: len(w.skipped()) >= 2))
        reasons = {Path(s["path"]).name: s["reason"] for s in w.skipped()}
        self.assertTrue(reasons["big.bin"].startswith("larger than max_copy_mb"), reasons)
        self.assertEqual(reasons["gone.txt"], "deleted before it could be copied")
        small1, small2 = self.src / "s1.txt", self.src / "s2.txt"
        small1.write_bytes(b"one")
        small2.write_bytes(b"two")
        w.request(str(small1), immediate=True)
        self.assertTrue(wait_for(lambda: w.latest(str(small1)) is not None))
        w.request(str(small2), immediate=True)
        self.assertTrue(wait_for(lambda: any(Path(s["path"]).name == "s2.txt" for s in w.skipped())))
        reasons = {Path(s["path"]).name: s["reason"] for s in w.skipped()}
        self.assertEqual(reasons["s2.txt"], "copy budget exhausted (max_copies / max_total_copy_mb)")

    def test_finish_copies_final_paths_and_calls_back(self):
        seen = []
        w = self.worker(debounce=30.0, on_copied=seen.append)
        f = self.src / "late.ps1"
        f.write_text("Write-Output 'ADAPTTest_hostmon_a'\n", encoding="utf-8")
        w.request(str(f))  # far in the future (debounce)
        self.assertTrue(w.finish([str(f)], timeout=5.0))
        self.assertEqual([i.path for i in seen], [str(f)])
        self.assertIsNotNone(w.latest(str(f)))
        w.request(str(f), immediate=True)  # after finish: ignored
        self.assertEqual(w.stats()["copy_operations"], 1)


class FilesystemMonitorLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = temp_dir(self)
        self.watch = self.tmp / "watch"
        self.watch.mkdir()

    def _start(self, *, launched=True, **opts):
        tracker = FakeTracker()
        overrides = {"plugins.filesystem.watch_dirs": [str(self.watch)], "plugins.filesystem.debounce": 0.1}
        overrides.update({f"plugins.filesystem.{k}": v for k, v in opts.items()})
        ctx = make_ctx(self.tmp, tracker=tracker, overrides=overrides, launched=launched)
        mon = FilesystemMonitor(ctx.config)
        ok, reason = mon.check_available(ctx)
        if not ok:
            self.skipTest(reason)
        return ctx, mon, tracker

    def _finish(self, ctx, mon) -> dict:
        ctx.execution.monitor_end = ctx.execution.monitor_end or time.time()
        mon.stop(ctx)
        mon.collect(ctx)
        return ctx.report.dynamic["filesystem"]

    def test_dropped_files_are_reported_copied_and_adopted(self):
        staged = self.watch / f"{MARKER}_staged.ps1"
        staged.write_text("# staged sample\n", encoding="utf-8")
        ctx, mon, tracker = self._start(watch_dirs=[str(self.watch), r"%ADAPT_HOSTMON_A_UNDEFINED%\x"])
        ctx.execution.staged_path = str(staged)
        mon.start(ctx)
        self.addCleanup(mon.stop, ctx)  # observer / copier never outlive a failing test
        try:
            txt = self.watch / f"{MARKER}_drop.txt"
            exe = self.watch / f"{MARKER}_drop.exe"
            tmpfile = self.watch / f"{MARKER}_temp.txt"
            txt.write_text("dropped by the hostmon_a test\n", encoding="utf-8")
            shutil.copyfile(WHOAMI, exe)
            (self.watch / "sub").mkdir()
            (self.watch / "sub" / "inner.txt").write_bytes(b"inner")
            with open(staged, "a", encoding="utf-8") as fh:  # the staged sample itself: not reported
                fh.write("# touched\n")
            tmpfile.write_bytes(b"short lived")
            self.assertTrue(wait_for(lambda: mon._collector.state(str(tmpfile)) == fw.C))
            tmpfile.unlink()
            copier = mon._copier
            self.assertTrue(wait_for(lambda: all(copier.latest(str(p)) is not None for p in (txt, exe))),
                            "dropped files were not copied in time")
            self.assertTrue(wait_for(lambda: mon._collector.state(str(tmpfile)) == fw.CD))
            # events after the end of the monitoring window (+ slack) are dropped
            ctx.execution.monitor_end = time.time() - 5
            (self.watch / "late.txt").write_bytes(b"late")
            self.assertTrue(wait_for(lambda: mon._late_events >= 1, timeout=3.0))
        finally:
            info = self._finish(ctx, mon)

        files = {f.path.lower(): f for f in ctx.report.files}
        ev_txt, ev_exe = files[str(txt).lower()], files[str(exe).lower()]
        for ev, path in ((ev_txt, txt), (ev_exe, exe)):
            self.assertEqual(ev.action, "created")
            self.assertEqual((ev.source, ev.attributed, ev.noise), ("watchdog", False, False))
            self.assertTrue(ev.timestamp)
            self.assertTrue(ev.dropped_copy.endswith(".infected"), ev.dropped_copy)
            self.assertTrue(Path(ev.dropped_copy).is_file())
            self.assertEqual((ev.md5, ev.sha1, ev.sha256), digests(path))
            self.assertEqual(ev.size, path.stat().st_size)
            self.assertTrue(ev.file_type)
        self.assertFalse(ev_txt.is_executable)
        self.assertTrue(ev_exe.is_executable)
        self.assertEqual(files[str(tmpfile).lower()].action, "created+deleted")
        self.assertNotIn(str(staged).lower(), files)
        self.assertNotIn(str(self.watch / "late.txt").lower(), files)
        self.assertIn(str(self.watch / "sub" / "inner.txt").lower(), files)

        self.assertIn(str(exe), tracker.watch_paths)  # processes started from it get adopted
        self.assertNotIn(str(txt), tracker.watch_paths)
        self.assertIn(str(exe), info["adopted_watch_paths"])

        arts = {a.path for a in ctx.report.artifacts if a.kind == "dropped_file"}
        self.assertIn(ev_txt.dropped_copy, arts)
        self.assertIn(ev_exe.dropped_copy, arts)
        dropped = {d["path"].lower(): d for d in info["dropped"]}
        self.assertEqual(dropped[str(exe).lower()]["sha256"], ev_exe.sha256)
        self.assertEqual(info["watched_dirs"], [str(self.watch)])
        self.assertTrue(any("unresolved environment variable" in s["reason"] for s in info["skipped_dirs"]))
        self.assertTrue(info["backend"])
        self.assertGreaterEqual(info["late_events"], 1)
        self.assertIn({"path": str(self.watch / "sub"), "action": "created"},
                      [{k: d[k] for k in ("path", "action")} for d in info["directories"]])
        self.assertEqual(info["events"], sum(1 for f in ctx.report.files if not f.noise))
        self.assertFalse(info["truncated"])
        assert_json_safe(self, info)

    def test_activity_before_launch_is_baseline_noise(self):
        ctx, mon, tracker = self._start(launched=False)
        mon.start(ctx)
        self.addCleanup(mon.stop, ctx)
        f = self.watch / f"{MARKER}_background.exe"
        try:
            f.write_bytes(b"not a real program")
            self.assertTrue(wait_for(lambda: mon._collector.state(str(f)) is not None))
        finally:
            info = self._finish(ctx, mon)
        ev = next(e for e in ctx.report.files if e.path.lower() == str(f).lower())
        self.assertTrue(ev.noise)
        self.assertEqual(ev.dropped_copy, "")
        self.assertEqual(info["baseline_paths"], 1)
        self.assertEqual(info["dropped"], [])
        self.assertEqual(tracker.watch_paths, [])  # no adoption before launch

    def test_no_watchable_directory(self):
        ctx, mon, _ = self._start(watch_dirs=[str(self.tmp / "missing")])
        with self.assertRaises(PluginUnavailable):
            mon.start(ctx)
        self.assertTrue(any(w.startswith("filesystem: not watching") for w in ctx.report.warnings))
        mon.collect(ctx)  # still publishes the (empty) section
        self.assertEqual(ctx.report.dynamic["filesystem"]["events"], 0)


if __name__ == "__main__":
    unittest.main()
