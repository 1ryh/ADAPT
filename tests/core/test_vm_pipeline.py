"""Pipeline integration of the disposable VM (simulated sandbox + real guest agent).

Covers how ``AnalysisPipeline`` decides where the dynamic phase runs and what
happens afterwards: a VM run feeding post-processing, rules and reports; VM
mode "always" without a usable VM (error, dynamic skipped); auto mode without
a VM (the usual physical-host confirmation, which mentions why the VM could not
be used); VM mode "never" / ADAPT already inside a VM (runs locally); a failed
VM run NEVER falling back to executing the sample on this computer; a run that
ends early; cancelling during the VM run. ``_run_dynamic_local`` is mocked in
every test except the loopback one, so no sample is ever executed by mistake.

The loopback test starts the *real* guest agent (``python -m adapt guest ...
--allow-host``) as the "VM" and analyses a copy of whoami.exe end to end.

Run:  python -m unittest tests.core.test_vm_pipeline -v
"""

from __future__ import annotations

import json
import shutil
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _vm_fixtures as F  # noqa: E402

from adapt.core.events import EventBus  # noqa: E402
from adapt.core.pipeline import AnalysisPipeline  # noqa: E402
from adapt.core.vm import runner as runner_mod  # noqa: E402

FAKE_HINT = "Turn it on with vm.test_available."


class _FastPollRunner(runner_mod.VMRunner):
    """VMRunner polling every 20 ms, so the simulated guest's short-lived statuses are all seen."""

    def __init__(self, *args, **kwargs) -> None:
        kwargs.setdefault("poll_interval", 0.02)
        super().__init__(*args, **kwargs)


def tearDownModule() -> None:
    F.cleanup()


class _PipelineCase(unittest.TestCase):
    mock_local = True

    def setUp(self) -> None:
        F.reset_providers()
        self.tmp = F.temp_dir("pipe")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        patcher = mock.patch("adapt.core.vm.runner.exchange_root", return_value=self.tmp / "exchange")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.local = None
        if self.mock_local:   # the sample must never run on this computer here
            local = mock.patch.object(AnalysisPipeline, "_run_dynamic_local", autospec=True)
            self.local = local.start()
            self.addCleanup(local.stop)

    def analyze(self, behaviour: str = "ok", *, env=None, vm_mode: str = "", confirm=None, settings=None,
                on_event=None, timeout: float = 120.0, options=None):
        self.cfg = F.make_config(self.tmp, behaviour, **(settings or {}))
        self.bus = EventBus()
        self.rec = F.Recorder(self.bus)
        self.pipeline = AnalysisPipeline(self.cfg, bus=self.bus, environment=env or F.host_env())
        self.pipeline.confirm_physical_host = confirm
        if on_event is not None:
            self.bus.subscribe(lambda event, payload: on_event(self.pipeline, event, payload))
        sample = F.make_sample(self.tmp)
        options = options or F.make_options(vm_mode=vm_mode)
        options.output_dir = str(self.tmp / "out")
        result: dict = {}

        def target() -> None:
            try:
                result["ctx"] = self.pipeline.analyze(str(sample), options)
            except BaseException as exc:  # re-raised below
                result["exc"] = exc

        thread = threading.Thread(target=target, name="pipeline", daemon=True)
        thread.start()
        thread.join(timeout)
        self.assertFalse(thread.is_alive(), "AnalysisPipeline.analyze() did not return")
        if "exc" in result:
            raise result["exc"]
        for provider in F.FakeProvider.instances:
            self.assertEqual(provider.guest_error, "", "the simulated guest crashed")
        self.ctx = result["ctx"]
        return self.ctx

    # --------------------------------------------------------------- helpers
    def statuses(self) -> dict[str, tuple[str, str]]:
        return {name: (st.status, st.message) for name, st in self.ctx.report.plugin_status.items()}

    def dynamic_statuses(self) -> dict[str, tuple[str, str]]:
        names = {p.name for p in self.pipeline.plugins.instances("dynamic", self.cfg)}
        self.assertTrue(names, "no dynamic plugins enabled")
        return {name: status for name, status in self.statuses().items() if name in names}

    def started_providers(self) -> list:
        return [p for p in F.FakeProvider.instances if "start" in p.calls]

    def errors(self) -> list[dict]:
        return self.ctx.report.to_dict()["errors"]


# ============================================================ VM is used
class VMRunPipelineTests(_PipelineCase):
    def test_dynamic_phase_runs_in_the_vm_and_feeds_rules_and_reports(self):
        with mock.patch("adapt.core.vm.runner.VMRunner", _FastPollRunner):   # imported inside the pipeline
            ctx = self.analyze("ok")
        self.local.assert_not_called()
        vm = ctx.report.dynamic["vm"]
        self.assertEqual((vm["provider"], vm["state"], vm["ok"]), ("fake_vm", "done", True))
        self.assertTrue(ctx.shared["vm_decision"].use)
        self.assertEqual(len(self.started_providers()), 1)

        statuses = self.dynamic_statuses()
        self.assertEqual(statuses.pop("network"), ("ok", "1 connection"))
        self.assertEqual(statuses.pop("registry"), ("ok", "1 change"))
        for name, status in statuses.items():           # plugins the guest did not report
            self.assertEqual(status, ("skipped", "did not run in Fake Sandbox"), name)

        progress = self.rec.messages()
        self.assertIn("Preparing Fake Sandbox", progress)
        self.assertIn("VM: Sample running (pid 4242)", progress)

        out = Path(ctx.output_dir)
        report_files = list(out.rglob("report.json"))
        self.assertTrue(report_files, "no JSON report written")
        text = report_files[0].read_text(encoding="utf-8")
        data = json.loads(text)
        self.assertEqual(data["dynamic"]["vm"]["state"], "done")
        self.assertEqual(data["meta"]["analysis_host"]["hostname"], F.HOST_NAME)
        self.assertEqual(data["meta"]["host"]["hostname"], "SANDBOX-7F3A")
        self.assertNotIn("vm_decision", text)
        html = [p for p in out.rglob("*.html")]
        self.assertTrue(html, "no HTML report written")
        self.assertIn("Disposable VM", html[0].read_text(encoding="utf-8"))

        rules_dir = out / "rules"
        rule_text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in rules_dir.glob("*"))
        self.assertTrue(rule_text, "no rules were generated from the VM results")
        self.assertTrue("c2.evil-example.com" in rule_text or "203.0.113.7" in rule_text,
                        "rules do not use the indicators observed in the VM")
        lowered = rule_text.lower()
        for private in (F.HOST_NAME.lower(), "adapt_staging", r"c:\adapt_out", "c:\\\\adapt_out"):
            self.assertNotIn(private, lowered)

    def test_run_that_ends_early_keeps_partial_results_with_a_warning(self):
        # an enormous output folder triggers vm.max_output_mb at the first check
        with mock.patch("adapt.core.vm.runner.folder_size", return_value=10 ** 12):
            ctx = self.analyze("hang")
        self.local.assert_not_called()
        vm = ctx.report.dynamic["vm"]
        self.assertEqual((vm["state"], vm["ok"]), ("output_limit", False))
        self.assertIsNotNone(vm["imported"])
        self.assertIn("Fake Sandbox: the run ended early (output_limit: output limit: stopped by the host) - "
                      "results may be incomplete", ctx.report.warnings)
        self.assertEqual(sorted(p.pid for p in ctx.report.processes), [4242, 4343])

    def test_cancel_during_the_vm_run_marks_the_remaining_plugins_cancelled(self):
        def on_event(pipeline, event, payload):
            if payload.get("stage") == "dynamic" and str(payload.get("message", "")).startswith("VM:"):
                pipeline.cancel.cancel()

        ctx = self.analyze("hang", on_event=on_event)
        self.local.assert_not_called()
        self.assertEqual(ctx.report.dynamic["vm"]["state"], "cancelled")
        self.assertTrue(self.started_providers()[0].cancel_seen)
        statuses = self.dynamic_statuses()
        statuses.pop("network")
        statuses.pop("registry")
        for name, status in statuses.items():
            self.assertEqual(status, ("cancelled", "analysis cancelled"), name)


# ================================================== VM is not (or cannot be) used
class VMDecisionPipelineTests(_PipelineCase):
    def test_vm_required_but_unavailable_skips_dynamic_analysis(self):
        ctx = self.analyze(vm_mode="always", settings={"vm.test_available": False})
        self.local.assert_not_called()
        self.assertEqual(self.started_providers(), [])
        expected = ("a disposable VM is required (VM mode 'always' / --vm) but Fake Sandbox cannot be used: "
                    f"the fake sandbox is switched off. {FAKE_HINT}")
        self.assertIn({"plugin": "vm", "message": expected}, [{k: e.get(k) for k in ("plugin", "message")}
                                                               for e in self.errors()])
        self.assertIn(f"Dynamic analysis skipped: {expected}", ctx.report.warnings)
        vm = ctx.report.dynamic["vm"]
        self.assertEqual((vm["state"], vm["ok"], vm["message"], vm["hint"], vm["mode"]),
                         ("unavailable", False, "the fake sandbox is switched off", FAKE_HINT, "always"))
        self.assertTrue(ctx.report.dynamic["execution"]["skipped"])

    def test_auto_mode_without_a_vm_asks_before_using_this_computer(self):
        confirm = mock.Mock(return_value=False)
        ctx = self.analyze(settings={"vm.test_available": False}, confirm=confirm)
        confirm.assert_called_once()
        self.local.assert_not_called()
        self.assertNotIn("vm", ctx.report.dynamic)
        warning = next(w for w in ctx.report.warnings if w.startswith("Dynamic analysis skipped:"))
        self.assertIn("ADAPT is running on a physical host", warning)
        self.assertIn(f"A disposable Fake Sandbox could not be used: the fake sandbox is switched off. {FAKE_HINT}",
                      warning)
        self.assertTrue(ctx.report.dynamic["execution"]["skipped"])

    def test_auto_mode_without_a_vm_runs_locally_only_when_confirmed(self):
        ctx = self.analyze(settings={"vm.test_available": False}, confirm=mock.Mock(return_value=True))
        self.local.assert_called_once()
        self.assertTrue(ctx.options.allow_physical_host)
        self.assertEqual(self.started_providers(), [])

    def test_vm_mode_never_runs_on_this_machine(self):
        ctx = self.analyze(vm_mode="never", env=F.host_env(is_vm=True, vm_type="VMware"))
        self.local.assert_called_once()
        self.assertEqual(self.started_providers(), [])
        self.assertFalse(ctx.shared["vm_decision"].use)
        self.assertEqual(ctx.shared["vm_decision"].reason, "disposable VM disabled (vm.mode = never)")

    def test_auto_mode_inside_a_vm_runs_locally(self):
        ctx = self.analyze(env=F.host_env(is_vm=True, vm_type="VirtualBox"))
        self.local.assert_called_once()
        self.assertEqual(self.started_providers(), [])
        self.assertEqual(ctx.shared["vm_decision"].reason, "ADAPT already runs inside a virtual machine")

    def test_failed_vm_run_never_falls_back_to_this_computer(self):
        ctx = self.analyze("start_fails")
        self.local.assert_not_called()
        vm = ctx.report.dynamic["vm"]
        self.assertEqual((vm["state"], vm["ok"], vm["message"]), ("failed", False, "the fake sandbox refused to start"))
        self.assertTrue(any(e.get("plugin") == "vm" and e.get("message") == "the fake sandbox refused to start"
                            for e in self.errors()))
        self.assertIn("Dynamic analysis failed: the dynamic phase in Fake Sandbox produced no results "
                      "(failed: the fake sandbox refused to start). The sample was NOT executed on this computer.",
                      ctx.report.warnings)
        self.assertTrue(ctx.report.dynamic["execution"]["skipped"])
        for name, status in self.dynamic_statuses().items():
            self.assertEqual(status, ("skipped", "did not run in Fake Sandbox"), name)

    def test_non_executable_sample_is_skipped_without_a_vm(self):
        script = self.tmp / "notes.txt"
        script.write_text("just text", encoding="utf-8")
        with mock.patch.object(F, "make_sample", return_value=script):
            ctx = self.analyze("ok")
        self.local.assert_not_called()
        self.assertEqual(F.FakeProvider.instances, [])        # no provider even created
        self.assertNotIn("vm_decision", ctx.shared)
        self.assertTrue(ctx.report.dynamic["execution"]["skipped"])


# ============================================== real guest agent (loopback)
class LoopbackGuestTests(_PipelineCase):
    """The real guest agent runs as the 'VM' on this computer (``--allow-host``) and analyses whoami.exe."""

    mock_local = False

    def test_real_guest_agent_round_trip(self):
        settings = {"vm.keep_files": True}
        for name in F.SLOW_DYNAMIC_PLUGINS:
            settings[f"plugins.{name}.enabled"] = False
        try:
            ctx = self.analyze("loopback", settings=settings, timeout=300,
                               options=F.make_options(timeout=4, exit_grace_seconds=2))
        finally:
            consoles = list((self.tmp / "exchange").rglob("guest_console.log"))
            console = F.read_text(consoles[0])[-4000:] if consoles else "(no guest console log)"
        vm = ctx.report.dynamic.get("vm", {})
        self.assertEqual((vm.get("state"), vm.get("ok")), ("done", True),
                         f"{vm.get('message')}\n--- guest console ---\n{console}")
        imported = vm["imported"]
        self.assertGreaterEqual(imported["files_copied"], 1)
        self.assertEqual(imported["skipped"], [])
        guest_env = vm["guest"]["environment"]
        self.assertEqual(guest_env["hostname"].lower(), socket.gethostname().lower())
        self.assertEqual(ctx.report.meta["analysis_host"]["hostname"], F.HOST_NAME)
        self.assertEqual(ctx.report.meta["host"]["hostname"].lower(), socket.gethostname().lower())
        self.assertIn("ADAPT_Staging", ctx.report.sample.staged_path)
        self.assertGreater(ctx.execution.root_pid or 0, 0, ctx.execution)
        names = [p.name.lower() for p in ctx.report.processes]
        self.assertIn("sample.exe", names, f"processes: {names}\n--- guest console ---\n{console}")
        out = Path(ctx.output_dir).resolve()
        for artifact in ctx.report.artifacts:
            self.assertTrue(Path(artifact.path).resolve().is_relative_to(out), artifact.path)
        self.assertTrue((out / "artifacts" / "logs" / "vm_guest_console.log").is_file())
        statuses = self.dynamic_statuses()
        self.assertNotIn(("pending", f"runs in {F.FakeProvider.title}"), statuses.values(), statuses)
        self.assertTrue(list(out.rglob("report.json")))


if __name__ == "__main__":
    unittest.main()
