"""Disposable-VM runner tests with a simulated sandbox.

``VMRunner`` prepares the exchange folder, starts the VM, follows the guest's
heartbeat, stops the VM and imports the results. Here the VM is the fake
provider from ``_vm_fixtures`` whose simulated guest writes the same files as
the real in-sandbox agent, so every host-side path is exercised: a normal run,
the job folder contents (no host details), keep_files / unique folder names,
Sysmon hand-over, progress and plugin status forwarding, and every way a run
can end early (unavailable, missing build, start failure, boot timeout, window
closed, invalid/erroneous done.json, missing/unreadable report, VM that cannot
be closed, user cancel before/after boot, run budget, guest ignoring the stop
request, output size limit).

Run:  python -m unittest tests.core.test_vm_runner -v
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _vm_fixtures as F  # noqa: E402

from adapt.core.events import CancelToken, EventBus  # noqa: E402
from adapt.core.utils import hash_file  # noqa: E402
from adapt.core.vm import runner as runner_mod  # noqa: E402
from adapt.core.vm.base import VMError, VMUnavailable  # noqa: E402
from adapt.core.vm.exchange import validate_job  # noqa: E402
from adapt.core.vm.runner import VMRunner, find_adapt_build, host_progress  # noqa: E402


def tearDownModule() -> None:
    F.cleanup()


class _RunnerCase(unittest.TestCase):
    def setUp(self) -> None:
        F.reset_providers()
        self.tmp = F.temp_dir("runner")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.exchange_root = self.tmp / "exchange"
        patcher = mock.patch("adapt.core.vm.runner.exchange_root", return_value=self.exchange_root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def make(self, behaviour: str = "ok", *, options=None, settings=None, cancel=None, env=None,
             **runner_attrs) -> VMRunner:
        cfg = F.make_config(self.tmp, behaviour, **(settings or {}))
        self.bus = EventBus()
        self.rec = F.Recorder(self.bus)
        self.ctx = F.make_ctx(self.tmp, cfg, options=options, bus=self.bus, cancel=cancel, env=env)
        self.provider = F.FakeProvider(cfg)
        self.plugin_calls: list[tuple] = []
        self.runner = VMRunner(self.ctx, self.provider, mode="auto",
                               plugin_status=lambda *args: self.plugin_calls.append(args),
                               known_dynamic=set(F.DYNAMIC_PLUGINS), poll_interval=0.02)
        for name, value in runner_attrs.items():
            setattr(self.runner, name, value)
        return self.runner

    def run_vm(self, timeout: float = 30.0) -> dict:
        """Run with a watchdog so a hang fails the test instead of blocking the suite."""
        result: dict = {}

        def target() -> None:
            try:
                result["info"] = self.runner.run()
            except BaseException as exc:  # re-raised below
                result["exc"] = exc

        thread = threading.Thread(target=target, name="vm-runner", daemon=True)
        thread.start()
        thread.join(timeout)
        self.assertFalse(thread.is_alive(), "VMRunner.run() did not return")
        self.assertEqual(self.provider.guest_error, "", "the simulated guest crashed")
        if "exc" in result:
            raise result["exc"]
        return result["info"]

    @property
    def out(self) -> Path:
        return Path(self.ctx.output_dir).resolve()

    def exchange_folders(self) -> list[Path]:
        return sorted(self.exchange_root.iterdir()) if self.exchange_root.exists() else []


# ===================================================================== success
class RunnerSuccessTests(_RunnerCase):
    def test_run_imports_the_guest_results_and_discards_the_exchange(self):
        self.make()
        info = self.run_vm()

        self.assertEqual((info["state"], info["ok"], info["message"]), ("done", True, "dynamic analysis finished"))
        self.assertEqual(self.provider.calls, ["availability", "prepare", "start", "stop", "cleanup"])
        self.assertEqual(self.provider.stop_timeouts, [90])        # the guest shuts the VM down by itself
        self.assertTrue(info["stopped"])
        self.assertEqual((info["provider"], info["title"], info["mode"]), ("fake_vm", "Fake Sandbox", "auto"))
        self.assertEqual((info["networking"], info["memory_mb"]), (False, 4096))
        self.assertEqual(info["fake_detail"], "yes")                 # provider.info() extras are kept
        self.assertEqual(info["guest"]["environment"]["hostname"], "SANDBOX-7F3A")
        self.assertEqual(info["guest"]["exit_reason"], "timeout")
        self.assertEqual(info["guest_tools"], {"sysmon": r"C:\Windows\Sysmon64.exe"})
        self.assertEqual(info["sysmon"]["message"], "Sysmon was not provided by the host")
        imported = info["imported"]
        self.assertEqual((imported["files_copied"], imported["files_neutralised"]), (3, 1))
        self.assertGreaterEqual(imported["paths_cleared"], 1)        # the ..\..\ artifact
        self.assertGreaterEqual(imported["items_dropped"], 3)        # bad processes + path-less artifacts
        self.assertEqual(self.exchange_folders(), [])                # nothing left in %TEMP%

        rep = self.ctx.report
        self.assertEqual(sorted(p.pid for p in rep.processes), [4242, 4343])
        self.assertEqual(rep.commands[0].command, r"cmd.exe /c whoami /all > C:\Users\Public\who.txt")
        self.assertEqual(rep.registry[0].value_name, "updater")
        dropped = self.out / "artifacts" / "dropped" / "evil.exe.infected"
        self.assertEqual(dropped.read_bytes(), F.DROPPED_BYTES)
        self.assertFalse((self.out / "artifacts" / "dropped" / "evil.exe").exists())
        self.assertEqual(rep.files[0].dropped_copy, str(dropped))
        pcap = self.out / "artifacts" / "network" / "capture.pcapng"
        self.assertEqual(rep.network.pcap_path, str(pcap))
        self.assertEqual(rep.dynamic["network"]["pcap"], str(pcap))
        self.assertEqual(rep.network.capture_backend, "pktmon")
        self.assertEqual(rep.network.dns[0].query, "c2.evil-example.com")
        self.assertEqual(rep.iocs[0].value, "c2.evil-example.com")
        self.assertEqual(rep.findings[0].id, "persistence_run_key")
        self.assertNotIn("vm", rep.dynamic)                          # a forged dynamic.vm is ignored
        self.assertEqual(set(rep.plugin_status), {"network", "registry"})
        self.assertIn("VM: Sysmon was not provided by the host", rep.warnings)
        self.assertIn("pktmon hiccup in the guest", json.dumps(rep.to_dict()["errors"]))
        self.assertEqual(rep.meta["analysis_host"]["hostname"], F.HOST_NAME)
        self.assertEqual(rep.meta["host"]["hostname"], "SANDBOX-7F3A")
        self.assertEqual(self.ctx.execution.root_pid, 4242)
        self.assertEqual(rep.sample.staged_path, F.GUEST_STAGED)
        self.assertEqual(rep.sample.path, str((self.tmp / "sample.exe").resolve()))   # host identity kept
        names = set()
        for artifact in rep.artifacts:
            path = Path(artifact.path).resolve()
            self.assertTrue(path.is_relative_to(self.out), artifact.path)
            self.assertTrue(path.is_file(), artifact.path)
            names.add(path.name)
        self.assertTrue({"vm_guest_console.log", "vm_bootstrap.log", "vm_guest.log", "capture.pcapng",
                         "evil.exe.infected"} <= names, names)
        self.assertNotIn("win.ini", " ".join(names))

    def test_job_file_describes_the_sample_without_host_details(self):
        env = F.host_env(hostname="HOSTBOX-Q7Z", username="hostuser_q7z")
        self.make(env=env, settings={"vm.networking": False})
        self.run_vm()
        job = self.provider.job_data
        validate_job(job)
        sample = self.ctx.report.sample
        self.assertEqual(job["sample"]["file"], f"sample/{sample.name}")
        self.assertEqual((job["sample"]["sha256"], job["sample"]["size"]), (sample.sha256, sample.size))
        self.assertEqual(job["analysis_id"], self.ctx.report.meta["analysis_id"])
        self.assertEqual((job["options"]["static"], job["options"]["dynamic"]), (False, True))
        self.assertEqual(job["options"]["vm_mode"], "never")           # the guest never nests another VM
        self.assertFalse(job["options"]["allow_physical_host"])
        self.assertEqual(job["options"]["timeout"], self.ctx.options.timeout)
        self.assertNotIn("vm", job["config"])
        self.assertNotIn("tools", job["config"])
        self.assertNotIn("output_dir", job["config"].get("general", {}))
        self.assertEqual(job["guest"], {"disable_defender": False})
        self.assertTrue(job["shutdown_when_done"])
        text = json.dumps(job).lower()
        for secret in ("hostbox-q7z", "hostuser_q7z", str(self.tmp).lower(), str(self.tmp).lower().replace("\\", "\\\\")):
            self.assertNotIn(secret, text)

    def test_keep_files_keeps_the_exchange_folder_for_inspection(self):
        self.make(settings={"vm.keep_files": True})
        self.run_vm()
        folders = self.exchange_folders()
        self.assertEqual([p.name for p in folders], [self.ctx.report.meta["analysis_id"]])
        exchange = folders[0]
        staged = exchange / "in" / "sample" / "sample.exe"
        self.assertEqual(hash_file(staged, ("sha256",))["sha256"], self.ctx.report.sample.sha256)
        self.assertEqual((exchange / "in" / "adapt" / "adapt-cli.exe").read_bytes(), b"MZ fake adapt-cli")
        for rel in ("in/job.json", "out/done.json", "out/status.json", "out/result/report.json", "fake.cfg"):
            self.assertTrue((exchange / rel).is_file(), rel)

    def test_an_existing_exchange_folder_is_never_reused(self):
        self.make(settings={"vm.keep_files": True})
        run_id = self.ctx.report.meta["analysis_id"]
        stale = self.exchange_root / run_id
        stale.mkdir(parents=True)
        (stale / "marker.txt").write_text("previous run", encoding="utf-8")
        self.run_vm()
        names = [p.name for p in self.exchange_folders()]
        self.assertEqual(len(names), 2)
        self.assertIn(run_id, names)
        self.assertTrue(any(n.startswith(run_id + "_") for n in names), names)
        self.assertEqual(sorted(p.name for p in stale.iterdir()), ["marker.txt"])   # untouched

    def test_sysmon_from_the_host_is_handed_to_the_guest(self):
        self.make(settings={"vm.install_sysmon": True, "vm.keep_files": True})
        fake_sysmon = self.tmp / "Sysmon64.exe"
        fake_sysmon.write_bytes(b"MZ fake sysmon")
        with mock.patch.object(self.ctx.tools, "find", side_effect=lambda name: str(fake_sysmon)
                               if name == "sysmon" else None):
            self.run_vm()
        spec = self.provider.job_data["sysmon"]
        self.assertEqual(spec["binary"], "tools/Sysmon64.exe")
        tools = self.exchange_folders()[0] / "in" / "tools"
        self.assertEqual((tools / "Sysmon64.exe").read_bytes(), b"MZ fake sysmon")
        if "config" in spec:
            self.assertTrue((tools / Path(spec["config"]).name).is_file())

    def test_no_sysmon_on_the_host_means_an_empty_spec(self):
        self.make(settings={"vm.install_sysmon": True})
        with mock.patch.object(self.ctx.tools, "find", return_value=None):
            self.run_vm()
        self.assertEqual(self.provider.job_data["sysmon"], {})

    def test_progress_and_plugin_status_are_forwarded(self):
        self.make()
        self.run_vm()
        progress = self.rec.progress
        self.assertIn((31, "vm", "Preparing Fake Sandbox"), progress)
        self.assertIn((32, "vm", "Starting Fake Sandbox (networking off)"), progress)
        self.assertTrue(any(s == "vm" and m.startswith("Fake Sandbox started in") for _p, s, m in progress))
        self.assertIn((33.0, "dynamic", "VM: Sample running (pid 4242)"), progress)
        self.assertIn((60.0, "dynamic", "VM: Collecting results"), progress)
        self.assertIn((74, "vm", "Closing Fake Sandbox"), progress)
        percents = [p for p, _s, _m in progress]
        self.assertEqual(percents, sorted(percents), "progress must never go backwards")
        self.assertTrue(all(31 <= p <= 74 for p in percents), percents)
        self.assertEqual(self.plugin_calls[0], ("network", "running", "capturing"))
        self.assertIn(("network", "ok", "1 connection"), self.plugin_calls)
        self.assertFalse([c for c in self.plugin_calls if c[0] == "bogus"], "unknown plugins must be ignored")

    def test_networking_setting_reaches_the_vm(self):
        self.make(settings={"vm.networking": True})
        info = self.run_vm()
        self.assertTrue(info["networking"])
        self.assertIn((32, "vm", "Starting Fake Sandbox (networking ON)"), self.rec.progress)


# ===================================================================== failures
class RunnerFailureTests(_RunnerCase):
    def test_unavailable_provider_raises_before_anything_is_prepared(self):
        self.make(settings={"vm.test_available": False})
        with self.assertRaises(VMUnavailable) as cm:
            self.runner.run()
        self.assertEqual(str(cm.exception), "Fake Sandbox is not available: the fake sandbox is switched off "
                                            "Turn it on with vm.test_available.")
        self.assertEqual(self.provider.calls, ["availability"])
        self.assertEqual(self.exchange_folders(), [])

    def test_missing_packaged_build_is_reported_before_the_vm_starts(self):
        self.make(settings={"vm.adapt_dir": str(self.tmp / "no-build-here")})
        with mock.patch("adapt.core.vm.runner.paths.base_dir", return_value=self.tmp / "no-base"):
            with self.assertRaises(VMError) as cm:
                self.runner.run()
        self.assertIn("adapt-cli.exe", str(cm.exception))
        self.assertNotIn("start", self.provider.calls)
        self.assertEqual(self.exchange_folders(), [])

    def test_start_failure_stops_cleans_up_and_raises(self):
        self.make("start_fails")
        with self.assertRaisesRegex(VMError, "refused to start"):
            self.runner.run()
        self.assertEqual(self.provider.calls, ["availability", "prepare", "start", "stop", "cleanup"])
        self.assertEqual(self.provider.stop_timeouts, [20])
        self.assertEqual(self.exchange_folders(), [])

    def test_guest_that_never_starts_hits_the_boot_timeout(self):
        self.make("no_boot", boot_timeout=0.3)
        info = self.run_vm()
        self.assertEqual((info["state"], info["ok"]), ("boot_timeout", False))
        self.assertIn("did not start within 0.3s", info["message"])
        self.assertIn("vm.boot_timeout", info["message"])
        self.assertIsNone(info["imported"])
        self.assertEqual(self.provider.stop_timeouts, [30])
        self.assertEqual(self.ctx.report.processes, [])
        self.assertTrue(any(m.startswith("Waiting for Fake Sandbox to start") for m in self.rec.messages()))

    def test_window_closed_before_the_guest_finished(self):
        with mock.patch.object(runner_mod, "CLOSED_GRACE_SECONDS", 0.2):
            self.make("close_early")
            info = self.run_vm()
        self.assertEqual((info["state"], info["ok"]), ("closed", False))
        self.assertEqual(info["message"], "Fake Sandbox was closed before the analysis finished")
        self.assertIsNone(info["imported"])

    def test_done_file_that_is_not_an_object_is_an_error(self):
        self.make("invalid_done")
        info = self.run_vm()
        self.assertEqual((info["state"], info["ok"]), ("error", False))
        self.assertTrue(info["message"].startswith("invalid done.json from the VM:"), info["message"])
        self.assertIn("does not contain a JSON object", info["message"])

    def test_guest_error_is_reported_and_nothing_is_imported(self):
        self.make("error_done")
        info = self.run_vm()
        self.assertEqual((info["state"], info["ok"], info["message"]),
                         ("error", False, "the sample is missing in the VM"))
        self.assertIsNone(info["imported"])
        self.assertEqual(info["guest"]["environment"]["username"], F.GUEST_USER)
        console = self.out / "artifacts" / "logs" / "vm_guest_console.log"
        self.assertEqual(console.read_text(encoding="utf-8"), "guest console output\n")
        self.assertIn(str(console), [a.path for a in self.ctx.report.artifacts])

    def test_finished_guest_without_a_report_imports_nothing(self):
        self.make("no_report")
        info = self.run_vm()
        self.assertEqual((info["state"], info["ok"]), ("done", True))
        self.assertIsNone(info["imported"])
        self.assertEqual(self.ctx.report.processes, [])

    def test_unreadable_report_is_an_import_error(self):
        self.make("bad_report")
        info = self.run_vm()
        self.assertFalse(info["ok"])
        self.assertIsNone(info["imported"])
        self.assertTrue(info["message"].startswith("import failed:"), info["message"])
        errors = self.ctx.report.to_dict()["errors"]
        self.assertTrue(any(e.get("plugin") == "vm" and "could not import the results from Fake Sandbox"
                            in e.get("message", "") for e in errors), errors)

    def test_vm_that_cannot_be_closed_adds_a_warning(self):
        self.make(settings={"vm.test_stop_result": False})
        info = self.run_vm()
        self.assertFalse(info["stopped"])
        self.assertTrue(info["ok"])
        self.assertIn("Fake Sandbox could not be closed automatically - please close its window.",
                      self.ctx.report.warnings)


# ======================================================== cancel and limits
class RunnerStopTests(_RunnerCase):
    def test_user_cancel_while_the_vm_boots(self):
        cancel = CancelToken()
        self.make("no_boot", cancel=cancel)
        timer = threading.Timer(0.2, cancel.cancel)
        timer.start()
        self.addCleanup(timer.cancel)
        info = self.run_vm()
        self.assertEqual((info["state"], info["ok"]), ("cancelled", False))
        self.assertEqual(info["message"], "cancelled while Fake Sandbox was starting")
        self.assertFalse(self.provider.cancel_seen)
        self.assertEqual(self.exchange_folders(), [])

    def test_user_cancel_during_the_run_stops_the_sample_inside_the_vm(self):
        cancel = CancelToken()
        self.make("hang", cancel=cancel)
        self.bus.subscribe(lambda event, payload: cancel.cancel() if payload.get("stage") == "dynamic" else None)
        info = self.run_vm()
        self.assertEqual((info["state"], info["ok"]), ("cancelled", True))
        self.assertEqual(info["message"], "stopped by the host")
        self.assertTrue(self.provider.cancel_seen, "the guest never saw cancel.flag")
        self.assertIn("Stopping the sample in the VM", self.rec.messages())
        self.assertIsNotNone(info["imported"])                       # partial results are kept
        self.assertEqual(self.ctx.report.dynamic["execution"]["exit_reason"], "stopped")

    def test_run_budget_exceeded_asks_the_guest_to_stop(self):
        self.make("hang", options=F.make_options(timeout=1), extra_seconds=0)
        info = self.run_vm()
        self.assertEqual((info["state"], info["ok"]), ("run_timeout", False))
        self.assertEqual(info["message"], "run timeout: stopped by the host")
        self.assertTrue(self.provider.cancel_seen)

    def test_guest_ignoring_the_stop_request_is_abandoned(self):
        with mock.patch.object(runner_mod, "CANCEL_GRACE_SECONDS", 0.3):
            self.make("ignore_cancel", options=F.make_options(timeout=1), extra_seconds=0)
            info = self.run_vm()
        self.assertEqual((info["state"], info["ok"]), ("run_timeout", False))
        self.assertEqual(info["message"], "the guest did not finish after the stop request (run_timeout)")
        self.assertIsNone(info["imported"])
        self.assertEqual(self.provider.stop_timeouts, [30])

    def test_guest_writing_too_much_output_is_stopped(self):
        self.make("flood", max_output_mb=1)
        info = self.run_vm()
        self.assertEqual((info["state"], info["ok"]), ("output_limit", False))
        self.assertEqual(info["message"], "output limit: stopped by the host")
        self.assertTrue(self.provider.cancel_seen)
        self.assertFalse(list(self.out.rglob("flood.bin")), "files outside result/ must never be imported")


# ===================================================================== helpers
class RunnerHelperTests(_RunnerCase):
    def test_host_progress_maps_guest_percent_into_the_vm_band(self):
        self.assertEqual(host_progress(31), 33.0)
        self.assertEqual(host_progress(53), 53.5)
        self.assertEqual(host_progress(75), 74.0)
        self.assertEqual(host_progress(0), 33.0)
        self.assertEqual(host_progress(500), 74.0)
        self.assertEqual(host_progress("not a number"), 33.0)
        self.assertEqual(host_progress(None), 33.0)

    def test_settings_are_clamped_to_safe_ranges(self):
        runner = self.make(settings={"vm.memory_mb": 10, "vm.boot_timeout": 1, "vm.extra_seconds": 0,
                                     "vm.max_import_mb": 0, "vm.max_output_mb": 0})
        self.assertEqual((runner.memory_mb, runner.boot_timeout, runner.extra_seconds, runner.max_import_mb,
                          runner.max_output_mb), (1024, 20, 30, 1, 16))
        runner = self.make(settings={"vm.memory_mb": 10 ** 9, "vm.boot_timeout": "soon"})
        self.assertEqual((runner.memory_mb, runner.boot_timeout), (262144, 240))

    def test_yes_no_settings_understand_words(self):
        # bool("false") is True: a quoted "false" must not switch VM networking (or the Defender switch) on
        runner = self.make(settings={"vm.networking": "false", "vm.disable_guest_defender": "no",
                                     "vm.keep_files": "off", "vm.install_sysmon": "0", "vm.protected_client": "No"})
        self.assertEqual((runner.networking, runner.disable_guest_defender, runner.keep_files, runner.install_sysmon,
                          runner.protected_client), (False, False, False, False, False))
        runner = self.make(settings={"vm.networking": "yes", "vm.disable_guest_defender": "on",
                                     "vm.keep_files": "true", "vm.install_sysmon": 1, "vm.protected_client": "TRUE"})
        self.assertEqual((runner.networking, runner.disable_guest_defender, runner.keep_files, runner.install_sysmon,
                          runner.protected_client), (True, True, True, True, True))
        runner = self.make(settings={"vm.networking": "perhaps", "vm.disable_guest_defender": None,
                                     "vm.install_sysmon": "", "vm.protected_client": "unsure"})
        self.assertEqual((runner.networking, runner.disable_guest_defender, runner.install_sysmon,
                          runner.protected_client), (False, False, True, True))

    def test_base_info_describes_the_vm(self):
        runner = self.make(settings={"vm.memory_mb": 6144, "vm.networking": True})
        info = runner.base_info()
        self.assertEqual({k: info[k] for k in ("provider", "title", "mode", "networking", "memory_mb")},
                         {"provider": "fake_vm", "title": "Fake Sandbox", "mode": "auto", "networking": True,
                          "memory_mb": 6144})
        self.assertEqual(info["guest_dirs"], [r"C:\ADAPT_In", r"C:\ADAPT_Out", r"C:\ADAPT"])

    def test_find_adapt_build_uses_the_configured_folder(self):
        build = F.make_build(self.tmp / "custom build")
        cfg = F.make_config(self.tmp)
        cfg.set("vm.adapt_dir", str(build))
        self.assertEqual(Path(find_adapt_build(cfg)).resolve(), build.resolve())
        with mock.patch.dict(os.environ, {"ADAPT_TEST_BUILD": str(build)}):
            cfg.set("vm.adapt_dir", "%ADAPT_TEST_BUILD%")
            self.assertEqual(Path(find_adapt_build(cfg)).resolve(), build.resolve())

    def test_find_adapt_build_rejects_incomplete_folders(self):
        incomplete = self.tmp / "incomplete"
        incomplete.mkdir()
        (incomplete / "adapt-cli.exe").write_bytes(b"MZ")             # no _internal folder
        cfg = F.make_config(self.tmp)
        cfg.set("vm.adapt_dir", str(incomplete))
        with mock.patch("adapt.core.vm.runner.paths.base_dir", return_value=self.tmp / "no-base"):
            with self.assertRaises(VMError):
                find_adapt_build(cfg)


# ============================================================ untrusted done.json
class GuestInfoValueTests(_RunnerCase):
    """Regression: ``duration_seconds`` from the guest's done.json was copied into the report unchecked, so a
    string, a list or NaN / Infinity (``json.loads`` accepts them) ended up in report.json - NaN makes the
    file invalid JSON for strict readers. Only a finite number is kept now; ``_plain`` drops non-finite floats."""

    def _import_done(self, done: dict) -> dict:
        from adapt.core.vm.base import VMJob, VMRunResult

        runner = self.make()
        out_dir = self.tmp / "exchange_out"
        out_dir.mkdir(exist_ok=True)               # stays empty: no console or bootstrap log to copy
        job = VMJob(run_id="r1", exchange_dir=self.tmp, in_dir=self.tmp / "in", out_dir=out_dir,
                    adapt_dir=self.tmp)
        result = VMRunResult(ok=True, state="done", message="finished", guest_report=None, done=done)
        return runner._import(job, result)

    def test_number_keeps_finite_numbers_only(self):
        for value in (0, 7, 12.5, -3, 10 ** 300):
            with self.subTest(value=value):
                self.assertEqual(runner_mod._number(value), value)
        for value in (float("nan"), float("inf"), float("-inf"), 10 ** 400, True, False, None, "12", [], {}):
            with self.subTest(value=value):
                self.assertIsNone(runner_mod._number(value))

    def test_plain_drops_non_finite_floats_everywhere(self):
        data = {"a": float("nan"), "b": [1.5, float("inf"), {"c": float("-inf")}], "d": 2, "e": True, "f": None}
        self.assertEqual(runner_mod._plain(data), {"a": None, "b": [1.5, None, {"c": None}], "d": 2, "e": True,
                                                   "f": None})

    def test_odd_duration_values_become_none(self):
        for value in (float("nan"), float("inf"), "90", [90], {"s": 90}, True, None):
            with self.subTest(value=value):
                info = self._import_done({"duration_seconds": value, "exit_reason": "timeout"})
                self.assertIsNone(info["guest"]["duration_seconds"])
                self.assertEqual(info["guest"]["exit_reason"], "timeout")
                json.dumps(info, allow_nan=False)            # strictly valid JSON

    def test_finite_duration_is_kept(self):
        info = self._import_done({"duration_seconds": 61.5})
        self.assertEqual(info["guest"]["duration_seconds"], 61.5)
        self.assertIsNone(info["imported"])                  # no guest report - nothing imported

    def test_non_finite_values_in_guest_details_are_dropped(self):
        info = self._import_done({"environment": {"uptime": float("inf"), "hostname": "SANDBOX"},
                                  "summary": {"score": float("nan")}, "sysmon": {"version": float("-inf")}})
        self.assertEqual(info["guest"]["environment"], {"uptime": None, "hostname": "SANDBOX"})
        self.assertEqual(info["guest"]["summary"], {"score": None})
        self.assertEqual(info["sysmon"], {"version": None})
        json.dumps(info, allow_nan=False)


if __name__ == "__main__":
    unittest.main()
