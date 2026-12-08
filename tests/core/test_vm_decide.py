"""Tests for the disposable-VM registry and decision logic (adapt/core/vm/__init__.py).

Covered:

* the provider registry - ``register_provider`` (return value, decorator use, missing name, replacing a name),
  ``provider_names``, ``provider_titles``, ``get_provider`` (default provider, unknown names, empty registry)
  and the lazy one-time import of the built-in provider modules (a broken module is logged, not fatal);
* ``normalise_mode`` - always/never aliases, case and whitespace, everything else -> auto, YAML booleans;
* ``VMDecision`` defaults and ``title``;
* ``decide`` - never / auto inside a VM / always (also inside a VM), the per-run ``vm_mode`` option overriding
  ``vm.mode`` both ways, the provider factory, unknown providers, unavailable providers, failing availability
  checks, the packaged-build check (patched, and the real lookup against fake builds) and the success path;
* ``availability_summary`` - unknown / available / unavailable providers, build errors, mode and networking,
  ``refresh`` -> ``invalidate_cache`` (fake provider and the Windows Sandbox cache), never raising.

The fake provider of tests/core/_vm_fixtures.py (``fake_vm``) stands in for Windows Sandbox. The real Windows
Sandbox availability check (PowerShell) is replaced by a tripwire that fails the test if it is ever reached,
and nothing here starts a VM.

Run with::

    python -m unittest tests.core.test_vm_decide -v
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _vm_fixtures as F  # noqa: E402

from adapt.core import vm  # noqa: E402
from adapt.core.vm import windows_sandbox as wsb  # noqa: E402
from adapt.core.vm.base import VMAvailability, VMError, VMProvider  # noqa: E402
from adapt.core.vm.windows_sandbox import WindowsSandboxProvider  # noqa: E402

BUILD_MISSING_PREFIX = "the disposable VM needs the packaged ADAPT"
SUMMARY_KEYS = {"available", "reason", "hint", "details", "provider", "title", "mode", "networking", "build_error"}


# ----------------------------------------------------------------- helpers
def _tmp(test: unittest.TestCase) -> Path:
    folder = Path(tempfile.mkdtemp(prefix="adapt_vmd_"))
    test.addCleanup(shutil.rmtree, folder, True)
    return folder


def _make_provider_class(name: str, title: str = "", result: VMAvailability = None, error: Exception = None):
    """A minimal (unregistered) provider class whose availability is fixed; it can never start a VM."""

    class TempProvider(VMProvider):
        def __init__(self, config) -> None:
            super().__init__(config)
            self.calls: list[str] = []

        def availability(self) -> VMAvailability:
            self.calls.append("availability")
            if error is not None:
                raise error
            return result if result is not None else VMAvailability(True)

        def start(self, job) -> None:
            raise AssertionError("tests must never start a VM")

    TempProvider.name = name
    TempProvider.title = title
    TempProvider.__name__ = TempProvider.__qualname__ = f"TempProvider_{name or 'unnamed'}"
    return TempProvider


def _register_temp(test: unittest.TestCase, cls):
    """Register ``cls`` for the duration of ``test`` (names must be new - never replace a real provider)."""
    assert cls.name not in vm._PROVIDERS, cls.name
    test.addCleanup(vm._PROVIDERS.pop, cls.name, None)
    return vm.register_provider(cls)


def _guard_windows_sandbox(test: unittest.TestCase):
    """Empty the Windows Sandbox availability cache and fail the test if the real (PowerShell) check runs."""
    cache = mock.patch.dict(wsb._CACHE, clear=True)
    cache.start()
    test.addCleanup(cache.stop)
    check = mock.patch.object(WindowsSandboxProvider, "_check_availability",
                              side_effect=AssertionError("the real Windows Sandbox availability check ran"))
    tripwire = check.start()
    test.addCleanup(check.stop)
    test.addCleanup(lambda: test.assertFalse(tripwire.called, "the real Windows Sandbox availability check ran"))
    return tripwire


class _VMTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmp(self)
        F.reset_providers()
        self.addCleanup(F.reset_providers)
        self.tripwire = _guard_windows_sandbox(self)
        self.cfg = F.make_config(self.tmp)            # provider fake_vm, fake packaged build in vm.adapt_dir
        self.env = F.host_env()                      # physical host
        self.options = F.make_options()              # vm_mode "" -> use vm.mode

    def _yaml_config(self, text: str):
        """A configuration whose user file contains ``text`` (wired to the fake provider)."""
        tmp = _tmp(self)
        (tmp / "user_config.yaml").write_text(text, encoding="utf-8")
        return F.make_config(tmp)


# ---------------------------------------------------------------- registry
class RegistryTests(_VMTestCase):
    def test_constants(self):
        self.assertEqual(vm.VM_MODES, ("auto", "always", "never"))
        self.assertEqual(vm.DEFAULT_PROVIDER, "windows_sandbox")

    def test_provider_names_are_sorted_and_include_the_builtin_and_the_fake_provider(self):
        names = vm.provider_names()
        self.assertEqual(names, sorted(names))
        self.assertEqual(names, sorted(vm._PROVIDERS))
        self.assertIn("windows_sandbox", names)
        self.assertIn("fake_vm", names)

    def test_provider_titles(self):
        titles = vm.provider_titles()
        self.assertEqual(titles["windows_sandbox"], "Windows Sandbox")
        self.assertEqual(titles["fake_vm"], "Fake Sandbox")
        self.assertEqual(list(titles), vm.provider_names())

    def test_a_provider_without_a_title_is_listed_under_its_name(self):
        _register_temp(self, _make_provider_class("zz_test_untitled"))
        self.assertEqual(vm.provider_titles()["zz_test_untitled"], "zz_test_untitled")

    def test_register_provider_returns_the_class_and_makes_it_available(self):
        cls = _make_provider_class("zz_test_registered", "Registered VM")
        self.addCleanup(vm._PROVIDERS.pop, "zz_test_registered", None)
        self.assertIs(vm.register_provider(cls), cls)
        self.assertIn("zz_test_registered", vm.provider_names())
        self.assertEqual(vm.provider_titles()["zz_test_registered"], "Registered VM")
        provider = vm.get_provider("zz_test_registered", self.cfg)
        self.assertIsInstance(provider, cls)
        self.assertIs(provider.config, self.cfg)

    def test_register_provider_works_as_a_class_decorator(self):
        self.addCleanup(vm._PROVIDERS.pop, "zz_test_decorated", None)

        @vm.register_provider
        class Decorated(VMProvider):
            name = "zz_test_decorated"
            title = "Decorated VM"

            def availability(self):
                return VMAvailability(True)

            def start(self, job):
                raise AssertionError("tests must never start a VM")

        self.assertIs(vm._PROVIDERS["zz_test_decorated"], Decorated)
        self.assertIsInstance(vm.get_provider("zz_test_decorated", self.cfg), Decorated)

    def test_a_provider_without_a_name_is_rejected(self):
        before = dict(vm._PROVIDERS)
        nameless = _make_provider_class("")
        nameless.__name__ = "Nameless"
        with self.assertRaises(ValueError) as cm:
            vm.register_provider(nameless)
        self.assertEqual(str(cm.exception), "Nameless has no provider name")
        self.assertEqual(vm._PROVIDERS, before)

    def test_a_subclass_that_does_not_set_a_name_is_rejected(self):
        before = dict(vm._PROVIDERS)

        class Inherits(VMProvider):          # name stays VMProvider.name == ""
            def availability(self):
                return VMAvailability(True)

            def start(self, job):
                raise AssertionError("tests must never start a VM")

        with self.assertRaises(ValueError) as cm:
            vm.register_provider(Inherits)
        self.assertEqual(str(cm.exception), "Inherits has no provider name")
        self.assertEqual(vm._PROVIDERS, before)

    def test_registering_a_name_again_replaces_the_provider(self):
        first = _make_provider_class("zz_test_dup", "First")
        second = _make_provider_class("zz_test_dup", "Second")
        self.addCleanup(vm._PROVIDERS.pop, "zz_test_dup", None)
        vm.register_provider(first)
        vm.register_provider(second)
        self.assertIsInstance(vm.get_provider("zz_test_dup", self.cfg), second)
        self.assertEqual(vm.provider_names().count("zz_test_dup"), 1)
        self.assertEqual(vm.provider_titles()["zz_test_dup"], "Second")

    def test_get_provider_returns_a_new_instance_bound_to_the_config(self):
        first = vm.get_provider("fake_vm", self.cfg)
        second = vm.get_provider("fake_vm", self.cfg)
        self.assertIsInstance(first, F.FakeProvider)
        self.assertIsNot(first, second)
        self.assertIs(first.config, self.cfg)
        sandbox = vm.get_provider("windows_sandbox", self.cfg)
        self.assertIsInstance(sandbox, WindowsSandboxProvider)
        self.assertEqual((sandbox.name, sandbox.title), ("windows_sandbox", "Windows Sandbox"))
        self.assertIs(sandbox.config, self.cfg)

    def test_get_provider_without_a_name_returns_the_default_provider(self):
        for name in ("", None):
            with self.subTest(name=name):
                self.assertIsInstance(vm.get_provider(name, self.cfg), WindowsSandboxProvider)

    def test_get_provider_rejects_unknown_names(self):
        with self.assertRaises(KeyError) as cm:
            vm.get_provider("zz_nope", self.cfg)
        message = cm.exception.args[0]
        self.assertEqual(message, f"unknown VM provider 'zz_nope' (available: {', '.join(vm.provider_names())})")
        self.assertIn("fake_vm", message)
        self.assertIn("windows_sandbox", message)

    def test_get_provider_with_an_empty_registry(self):
        with mock.patch.dict(vm._PROVIDERS, clear=True):
            self.assertEqual(vm.provider_names(), [])
            self.assertEqual(vm.provider_titles(), {})
            with self.assertRaises(KeyError) as cm:
                vm.get_provider("zz_nope", self.cfg)
        self.assertEqual(cm.exception.args[0], "unknown VM provider 'zz_nope' (available: none)")
        self.assertIn("fake_vm", vm.provider_names())          # restored

    def test_builtin_provider_modules_are_imported_once_on_first_use(self):
        with mock.patch.object(vm, "_BUILTIN_MODULES", ("zz.builtin.provider",)), \
                mock.patch.object(vm, "_loaded_builtins", False), \
                mock.patch.object(vm, "importlib") as fake_importlib:
            vm.provider_names()
            vm.provider_titles()
            vm.get_provider("fake_vm", self.cfg)
        fake_importlib.import_module.assert_called_once_with("zz.builtin.provider")

    def test_a_broken_builtin_module_is_logged_and_does_not_break_the_registry(self):
        with mock.patch.object(vm, "_BUILTIN_MODULES", ("adapt.core.vm.zz_missing_provider",)), \
                mock.patch.object(vm, "_loaded_builtins", False), \
                self.assertLogs("adapt.vm", "ERROR") as logs:
            names = vm.provider_names()
        self.assertIn("fake_vm", names)
        self.assertTrue(any("Could not load VM provider module adapt.core.vm.zz_missing_provider" in line
                            for line in logs.output), logs.output)


# ----------------------------------------------------------- normalise_mode
class NormaliseModeTests(unittest.TestCase):
    def test_always_and_its_aliases(self):
        for value in ("always", "on", "yes", "true", "required"):
            with self.subTest(value=value):
                self.assertEqual(vm.normalise_mode(value), "always")

    def test_never_and_its_aliases(self):
        for value in ("never", "off", "no", "false", "disabled"):
            with self.subTest(value=value):
                self.assertEqual(vm.normalise_mode(value), "never")

    def test_auto_and_everything_unknown(self):
        for value in ("auto", "AUTO", " Auto ", "", "   ", None, "garbage", "sometimes", "al ways", "never!",
                      "1", "0", 0, 1, 2.5, [], {}):
            with self.subTest(value=value):
                self.assertEqual(vm.normalise_mode(value), "auto")

    def test_case_and_surrounding_whitespace_are_ignored(self):
        cases = {" Always ": "always", "ON": "always", "\tYes\n": "always", "TRUE": "always", "Required": "always",
                 "NEVER": "never", " off ": "never", "No": "never", "FALSE": "never", " Disabled\t": "never",
                 "  auto  ": "auto"}
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(vm.normalise_mode(value), expected)

    def test_the_result_is_always_a_known_mode(self):
        for value in ("always", "never", "auto", "x", "", None, True, False, 0, 3, "OFF", " on "):
            with self.subTest(value=value):
                self.assertIn(vm.normalise_mode(value), vm.VM_MODES)

    def test_boolean_true_means_always(self):
        # unquoted on / yes / true in YAML (config file, ``adapt-cli config vm.mode=on``) arrive as True
        self.assertEqual(vm.normalise_mode(True), "always")

    def test_boolean_false_means_never(self):
        # Regression: normalise_mode used to do str(value or ""), so False -> "" -> "auto". PyYAML (YAML 1.1) loads
        # unquoted off / no / false as the boolean False - in the user config file and in
        # ``adapt-cli config vm.mode=off`` (values are parsed with yaml.safe_load) - so "turn the VM off" silently
        # became "auto". Booleans are now mapped before the alias table.
        self.assertEqual(vm.normalise_mode(False), "never")


# --------------------------------------------------------------- VMDecision
class VMDecisionTests(unittest.TestCase):
    def test_defaults_and_title_without_a_provider(self):
        decision = vm.VMDecision(True, "auto")
        self.assertEqual((decision.use, decision.mode, decision.provider, decision.reason, decision.hint),
                         (True, "auto", None, "", ""))
        self.assertEqual(decision.title, "disposable VM")

    def test_title_comes_from_the_provider(self):
        tmp = _tmp(self)
        self.addCleanup(F.reset_providers)
        provider = F.FakeProvider(F.make_config(tmp))
        decision = vm.VMDecision(False, "always", provider, "why", "how")
        self.assertIs(decision.provider, provider)
        self.assertEqual(decision.title, "Fake Sandbox")
        self.assertEqual((decision.reason, decision.hint), ("why", "how"))
        self.assertEqual(vm.VMDecision(True, "auto", WindowsSandboxProvider(None)).title, "Windows Sandbox")


# ------------------------------------------------------------------- decide
class DecideTests(_VMTestCase):
    def test_never_runs_locally_without_creating_a_provider(self):
        self.cfg.set("vm.mode", "never")
        factory = mock.Mock(side_effect=AssertionError("no provider is needed"))
        decision = vm.decide(self.cfg, self.options, self.env, provider_factory=factory)
        self.assertEqual((decision.use, decision.mode, decision.provider, decision.reason, decision.hint),
                         (False, "never", None, "disposable VM disabled (vm.mode = never)", ""))
        self.assertEqual(decision.title, "disposable VM")
        factory.assert_not_called()
        self.assertFalse(vm.decide(self.cfg, self.options, self.env).use)
        self.assertEqual(F.FakeProvider.instances, [])

    def test_auto_inside_a_vm_runs_locally(self):
        factory = mock.Mock(side_effect=AssertionError("no provider is needed"))
        decision = vm.decide(self.cfg, self.options, F.host_env(is_vm=True), provider_factory=factory)
        self.assertEqual((decision.use, decision.mode, decision.provider, decision.reason, decision.hint),
                         (False, "auto", None, "ADAPT already runs inside a virtual machine", ""))
        factory.assert_not_called()
        self.assertEqual(F.FakeProvider.instances, [])

    def test_auto_on_a_physical_host_uses_the_available_provider(self):
        decision = vm.decide(self.cfg, self.options, self.env)
        self.assertTrue(decision.use)
        self.assertEqual(decision.mode, "auto")
        self.assertIsInstance(decision.provider, F.FakeProvider)
        self.assertIs(decision.provider, F.FakeProvider.last())
        self.assertIs(decision.provider.config, self.cfg)
        self.assertEqual((decision.reason, decision.hint, decision.title),
                         ("Fake Sandbox is available", "", "Fake Sandbox"))
        self.assertEqual(decision.provider.calls, ["availability"])     # nothing was prepared or started

    def test_always_uses_the_vm_even_inside_a_vm(self):
        for source in ("config", "option"):
            with self.subTest(source=source):
                cfg = F.make_config(_tmp(self), vm__mode="always") if source == "config" else self.cfg
                options = F.make_options(vm_mode="always") if source == "option" else self.options
                decision = vm.decide(cfg, options, F.host_env(is_vm=True))
                self.assertEqual((decision.use, decision.mode, decision.reason),
                                 (True, "always", "Fake Sandbox is available"))

    def test_the_vm_mode_option_overrides_the_setting(self):
        cases = [("never", "always", True, "always"), ("always", "never", False, "never"),
                 ("never", "auto", True, "auto"), ("auto", "never", False, "never"),
                 ("never", "", False, "never"), ("always", "", True, "always"), ("auto", "", True, "auto")]
        for setting, option, use, mode in cases:
            with self.subTest(setting=setting, option=option):
                self.cfg.set("vm.mode", setting)
                decision = vm.decide(self.cfg, F.make_options(vm_mode=option), self.env)
                self.assertEqual((decision.use, decision.mode), (use, mode))

    def test_aliases_in_the_option_and_the_setting(self):
        cases = [("auto", "off", "never"), ("auto", " ON ", "always"), ("never", "Yes", "always"),
                 ("always", "Disabled", "never"), ("No", "", "never"), ("required", "", "always")]
        for setting, option, mode in cases:
            with self.subTest(setting=setting, option=option):
                self.cfg.set("vm.mode", setting)
                decision = vm.decide(self.cfg, F.make_options(vm_mode=option), self.env)
                self.assertEqual(decision.mode, mode)
                self.assertEqual(decision.use, mode != "never")

    def test_missing_options_and_environment_fall_back_to_the_setting(self):
        for setting, use in (("always", True), ("auto", True), ("never", False)):
            with self.subTest(setting=setting):
                self.cfg.set("vm.mode", setting)
                for options, environment in ((None, None), (SimpleNamespace(), SimpleNamespace())):
                    decision = vm.decide(self.cfg, options, environment)
                    self.assertEqual((decision.use, decision.mode), (use, setting))

    def test_the_provider_factory_gets_the_configured_name_and_the_config(self):
        calls = []

        def factory(name, config):
            calls.append((name, config))
            return F.FakeProvider(config)

        decision = vm.decide(self.cfg, self.options, self.env, provider_factory=factory)
        self.assertEqual(calls, [("fake_vm", self.cfg)])
        self.assertTrue(decision.use)
        self.assertIs(decision.provider, F.FakeProvider.last())

    def test_an_empty_provider_setting_means_windows_sandbox(self):
        stub_cls = _make_provider_class("zz_test_stub", "Stub VM")
        for value in ("", None):
            with self.subTest(value=value):
                self.cfg.set("vm.provider", value)
                seen = []

                def factory(name, config):
                    seen.append(name)
                    return stub_cls(config)

                decision = vm.decide(self.cfg, self.options, self.env, provider_factory=factory)
                self.assertEqual(seen, ["windows_sandbox"])
                self.assertEqual((decision.use, decision.reason), (True, "Stub VM is available"))

    def test_a_failing_provider_factory_explains_how_to_fix_it(self):
        factory = mock.Mock(side_effect=RuntimeError("hypervisor missing"))
        decision = vm.decide(self.cfg, self.options, self.env, provider_factory=factory)
        self.assertEqual((decision.use, decision.mode, decision.provider), (False, "auto", None))
        self.assertEqual(decision.reason, "hypervisor missing")
        self.assertEqual(decision.hint, "Set vm.provider to one of: " + ", ".join(vm.provider_names()))
        self.assertIn("windows_sandbox", decision.hint)
        self.assertEqual(decision.title, "disposable VM")
        factory.assert_called_once_with("fake_vm", self.cfg)

    def test_an_unknown_provider_is_reported_with_the_available_names(self):
        self.cfg.set("vm.provider", "zz_hyperv")
        decision = vm.decide(self.cfg, self.options, self.env)
        self.assertEqual((decision.use, decision.mode, decision.provider), (False, "auto", None))
        self.assertIn("unknown VM provider 'zz_hyperv'", decision.reason)
        self.assertIn("(available: " + ", ".join(vm.provider_names()) + ")", decision.reason)
        self.assertEqual(decision.hint, "Set vm.provider to one of: " + ", ".join(vm.provider_names()))

    def test_unknown_provider_reason_is_not_wrapped_in_quotes(self):
        # Regression: decide() showed str(exc) for the KeyError raised by get_provider(); str() of a KeyError is the
        # repr() of its message, so the reason carried literal double quotes. It now uses the message itself.
        self.cfg.set("vm.provider", "zz_hyperv")
        decision = vm.decide(self.cfg, self.options, self.env)
        self.assertEqual(decision.reason,
                         f"unknown VM provider 'zz_hyperv' (available: {', '.join(vm.provider_names())})")

    def test_an_unavailable_provider_explains_why_and_skips_the_build_check(self):
        self.cfg.set("vm.test_available", False)
        with mock.patch("adapt.core.vm.runner.find_adapt_build") as find:
            decision = vm.decide(self.cfg, self.options, self.env)
        self.assertEqual((decision.use, decision.mode), (False, "auto"))
        self.assertIsInstance(decision.provider, F.FakeProvider)
        self.assertEqual(decision.reason, "the fake sandbox is switched off")
        self.assertEqual(decision.hint, "Turn it on with vm.test_available.")
        self.assertEqual(decision.title, "Fake Sandbox")
        find.assert_not_called()

    def test_an_unavailable_provider_without_a_reason(self):
        quiet = _make_provider_class("zz_test_quiet", "Quiet VM", result=VMAvailability(False))
        decision = vm.decide(self.cfg, self.options, self.env, provider_factory=lambda name, config: quiet(config))
        self.assertEqual((decision.use, decision.reason, decision.hint), (False, "Quiet VM is not available", ""))
        self.assertIsInstance(decision.provider, quiet)

    def test_a_crashing_availability_check_is_reported(self):
        crashy = _make_provider_class("zz_test_crash", "Crashy VM", error=RuntimeError("probe crashed"))
        decision = vm.decide(self.cfg, self.options, self.env, provider_factory=lambda name, config: crashy(config))
        self.assertEqual((decision.use, decision.mode), (False, "auto"))
        self.assertIsInstance(decision.provider, crashy)
        self.assertEqual((decision.reason, decision.hint), ("availability check failed: probe crashed", ""))

    def test_always_with_an_unavailable_provider_does_not_use_the_vm(self):
        self.cfg.set("vm.test_available", False)
        decision = vm.decide(self.cfg, F.make_options(vm_mode="always"), self.env)
        self.assertEqual((decision.use, decision.mode, decision.reason),
                         (False, "always", "the fake sandbox is switched off"))

    def test_a_missing_packaged_build_blocks_the_vm(self):
        with mock.patch("adapt.core.vm.runner.find_adapt_build",
                        side_effect=VMError("no packaged ADAPT here")) as find:
            decision = vm.decide(self.cfg, self.options, self.env)
        self.assertEqual((decision.use, decision.mode), (False, "auto"))
        self.assertIsInstance(decision.provider, F.FakeProvider)
        self.assertEqual((decision.reason, decision.hint), ("no packaged ADAPT here", ""))
        find.assert_called_once_with(self.cfg)

    def test_the_real_build_lookup_reports_a_missing_build(self):
        empty = _tmp(self)
        self.cfg.set("vm.adapt_dir", str(empty / "no_build_here"))
        with mock.patch("adapt.core.paths.base_dir", return_value=empty), \
                mock.patch.object(sys, "frozen", False, create=True):
            decision = vm.decide(self.cfg, self.options, self.env)
        self.assertFalse(decision.use)
        self.assertTrue(decision.reason.startswith(BUILD_MISSING_PREFIX), decision.reason)
        self.assertIn("vm.adapt_dir", decision.reason)
        self.assertEqual(decision.hint, "")

    def test_an_incomplete_build_is_not_accepted(self):
        partial = _tmp(self) / "partial"
        partial.mkdir()
        (partial / "adapt-cli.exe").write_bytes(b"MZ fake adapt-cli")       # no _internal folder
        self.cfg.set("vm.adapt_dir", str(partial))
        with mock.patch("adapt.core.paths.base_dir", return_value=_tmp(self)), \
                mock.patch.object(sys, "frozen", False, create=True):
            decision = vm.decide(self.cfg, self.options, self.env)
        self.assertFalse(decision.use)
        self.assertTrue(decision.reason.startswith(BUILD_MISSING_PREFIX), decision.reason)

    def test_the_configured_fake_build_is_accepted(self):
        with mock.patch("adapt.core.paths.base_dir", return_value=_tmp(self)), \
                mock.patch.object(sys, "frozen", False, create=True):
            decision = vm.decide(self.cfg, self.options, self.env)
        self.assertEqual((decision.use, decision.reason), (True, "Fake Sandbox is available"))

    def test_without_vm_adapt_dir_the_build_in_dist_is_used(self):
        base = _tmp(self)
        F.make_build(base / "dist" / "ADAPT")
        self.cfg.set("vm.adapt_dir", "")
        with mock.patch("adapt.core.paths.base_dir", return_value=base), \
                mock.patch.object(sys, "frozen", False, create=True):
            decision = vm.decide(self.cfg, self.options, self.env)
        self.assertEqual((decision.use, decision.reason), (True, "Fake Sandbox is available"))

    def test_the_default_provider_is_windows_sandbox(self):
        self.cfg.set("vm.provider", "")
        with mock.patch.object(WindowsSandboxProvider, "availability",
                               return_value=VMAvailability(True, details={"patched": True})) as availability:
            decision = vm.decide(self.cfg, self.options, self.env)
        self.assertTrue(decision.use)
        self.assertIsInstance(decision.provider, WindowsSandboxProvider)
        self.assertEqual((decision.reason, decision.title), ("Windows Sandbox is available", "Windows Sandbox"))
        availability.assert_called_once_with()

    def test_unquoted_yaml_off_is_loaded_as_boolean_false(self):
        # precondition of test_unquoted_yaml_off_no_false_disable_the_vm below
        for word in ("off", "no", "false"):
            with self.subTest(word=word):
                cfg = self._yaml_config(f"vm:\n  mode: {word}\n")
                self.assertIs(cfg.get("vm.mode"), False)
                self.assertEqual(cfg.get("vm.provider"), "fake_vm")

    def test_quoted_and_positive_yaml_aliases_work(self):
        cases = [('vm:\n  mode: "off"\n', "never", False), ("vm:\n  mode: 'no'\n", "never", False),
                 ("vm:\n  mode: never\n", "never", False), ("vm:\n  mode: on\n", "always", True),
                 ("vm:\n  mode: yes\n", "always", True), ("vm:\n  mode: always\n", "always", True)]
        for text, mode, use in cases:
            with self.subTest(text=text):
                decision = vm.decide(self._yaml_config(text), self.options, self.env)
                self.assertEqual((decision.mode, decision.use), (mode, use))

    def test_unquoted_yaml_off_no_false_disable_the_vm(self):
        # Regression: see NormaliseModeTests.test_boolean_false_means_never - "vm: {mode: off}" in config.yaml (or
        # ``adapt-cli config vm.mode=off``) is loaded as False and used to leave the VM switched on ("auto").
        results = {}
        for word in ("off", "no", "false"):
            decision = vm.decide(self._yaml_config(f"vm:\n  mode: {word}\n"), self.options, self.env)
            results[word] = (decision.mode, decision.use)
        self.assertEqual(results, {word: ("never", False) for word in ("off", "no", "false")})


# ----------------------------------------------------- availability_summary
class AvailabilitySummaryTests(_VMTestCase):
    def test_available_provider(self):
        summary = vm.availability_summary(self.cfg)
        self.assertEqual(summary, {"available": True, "reason": "", "hint": "", "details": {"fake": True},
                                   "provider": "fake_vm", "title": "Fake Sandbox", "mode": "auto",
                                   "networking": False, "build_error": ""})
        self.assertEqual(F.FakeProvider.last().calls, ["availability"])

    def test_unavailable_provider(self):
        self.cfg.set("vm.test_available", False)
        summary = vm.availability_summary(self.cfg)
        self.assertEqual(summary, {"available": False, "reason": "the fake sandbox is switched off",
                                   "hint": "Turn it on with vm.test_available.", "details": {},
                                   "provider": "fake_vm", "title": "Fake Sandbox", "mode": "auto",
                                   "networking": False, "build_error": ""})

    def test_unknown_provider(self):
        self.cfg.set("vm.provider", "zz_hyperv")
        summary = vm.availability_summary(self.cfg)
        reason = summary.pop("reason")
        self.assertEqual(summary, {"provider": "zz_hyperv", "title": "zz_hyperv", "available": False, "hint": "",
                                   "details": {}, "mode": "auto", "networking": False, "build_error": ""})
        self.assertIn("unknown VM provider 'zz_hyperv'", reason)
        self.assertIn("(available: " + ", ".join(vm.provider_names()) + ")", reason)

    def test_unknown_provider_reason_is_not_wrapped_in_quotes(self):
        # Regression: same str(KeyError) problem as DecideTests.test_unknown_provider_reason_is_not_wrapped_in_
        # quotes, here in availability_summary() - shown by the GUI and ``adapt-cli env``.
        self.cfg.set("vm.provider", "zz_hyperv")
        self.assertEqual(vm.availability_summary(self.cfg)["reason"],
                         f"unknown VM provider 'zz_hyperv' (available: {', '.join(vm.provider_names())})")

    def test_unknown_provider_still_reports_mode_and_networking(self):
        self.cfg.set("vm.provider", "zz_hyperv")
        self.cfg.set("vm.mode", " OFF ")
        self.cfg.set("vm.networking", True)
        summary = vm.availability_summary(self.cfg)
        self.assertEqual((summary["mode"], summary["networking"], summary["available"]), ("never", True, False))

    def test_mode_and_networking_come_from_the_config(self):
        for mode, expected in ((" Always ", "always"), ("never", "never"), ("disabled", "never"),
                               ("bogus", "auto"), (None, "auto")):
            with self.subTest(mode=mode):
                self.cfg.set("vm.mode", mode)
                self.assertEqual(vm.availability_summary(self.cfg)["mode"], expected)
        self.cfg.set("vm.networking", True)
        self.assertIs(vm.availability_summary(self.cfg)["networking"], True)
        self.cfg.set("vm.networking", 0)
        self.assertIs(vm.availability_summary(self.cfg)["networking"], False)

    def test_quoted_words_switch_networking_on_and_off(self):
        # bool("false") is True - a quoted "false" in config.yaml must not report (or enable) VM networking
        for value, expected in (("false", False), (" Off ", False), ("no", False), ("0", False), ("", False),
                                ("maybe", False), (None, False), ("true", True), ("YES", True), ("on", True)):
            with self.subTest(value=value):
                self.cfg.set("vm.networking", value)
                self.assertIs(vm.availability_summary(self.cfg)["networking"], expected)
        self.cfg.set("vm.provider", "zz_hyperv")
        self.cfg.set("vm.networking", "false")
        self.assertIs(vm.availability_summary(self.cfg)["networking"], False)

    def test_refresh_invalidates_the_cache_before_checking(self):
        order = []

        def invalidate():
            order.append(("invalidate_cache", list(F.FakeProvider.last().calls)))

        with mock.patch.object(F.FakeProvider, "invalidate_cache", side_effect=invalidate) as invalidate_cache:
            summary = vm.availability_summary(self.cfg, refresh=True)
        invalidate_cache.assert_called_once_with()
        self.assertEqual(order, [("invalidate_cache", [])])          # before availability() ran
        self.assertEqual(F.FakeProvider.last().calls, ["availability"])
        self.assertTrue(summary["available"])

    def test_without_refresh_the_cache_is_kept(self):
        with mock.patch.object(F.FakeProvider, "invalidate_cache") as invalidate_cache:
            vm.availability_summary(self.cfg)
            vm.availability_summary(self.cfg, refresh=False)
        invalidate_cache.assert_not_called()

    def test_a_failing_refresh_is_ignored(self):
        with mock.patch.object(F.FakeProvider, "invalidate_cache", side_effect=RuntimeError("cache broken")):
            summary = vm.availability_summary(self.cfg, refresh=True)
        self.assertEqual((summary["available"], summary["reason"]), (True, ""))

    def test_refresh_rechecks_windows_sandbox(self):
        self.cfg.set("vm.provider", "windows_sandbox")
        wsb._CACHE["windows_sandbox"] = (time.monotonic(),
                                         VMAvailability(False, reason="cached: not enabled", hint="cached hint"))
        fresh = VMAvailability(True, details={"feature_state": "enabled"})
        with mock.patch.object(WindowsSandboxProvider, "_check_availability", return_value=fresh) as check:
            cached = vm.availability_summary(self.cfg)
            check.assert_not_called()                                 # the cached result is used
            refreshed = vm.availability_summary(self.cfg, refresh=True)
            check.assert_called_once_with()                           # refresh=True discarded it
        self.assertEqual((cached["available"], cached["reason"], cached["hint"]),
                         (False, "cached: not enabled", "cached hint"))
        self.assertEqual((refreshed["available"], refreshed["reason"], refreshed["details"]),
                         (True, "", {"feature_state": "enabled"}))
        self.assertEqual((refreshed["provider"], refreshed["title"]), ("windows_sandbox", "Windows Sandbox"))

    def test_a_build_error_makes_an_available_provider_unavailable(self):
        with mock.patch("adapt.core.vm.runner.find_adapt_build", side_effect=VMError("no packaged ADAPT here")):
            summary = vm.availability_summary(self.cfg)
        self.assertEqual(summary, {"available": False, "reason": "no packaged ADAPT here", "hint": "",
                                   "details": {"fake": True}, "provider": "fake_vm", "title": "Fake Sandbox",
                                   "mode": "auto", "networking": False, "build_error": "no packaged ADAPT here"})

    def test_a_build_error_does_not_hide_why_the_provider_is_unavailable(self):
        self.cfg.set("vm.test_available", False)
        with mock.patch("adapt.core.vm.runner.find_adapt_build", side_effect=VMError("no packaged ADAPT here")):
            summary = vm.availability_summary(self.cfg)
        self.assertFalse(summary["available"])
        self.assertEqual(summary["reason"], "the fake sandbox is switched off")
        self.assertEqual(summary["hint"], "Turn it on with vm.test_available.")
        self.assertEqual(summary["build_error"], "no packaged ADAPT here")

    def test_the_real_build_lookup_reports_a_missing_build(self):
        empty = _tmp(self)
        self.cfg.set("vm.adapt_dir", str(empty / "nothing"))
        with mock.patch("adapt.core.paths.base_dir", return_value=empty), \
                mock.patch.object(sys, "frozen", False, create=True):
            summary = vm.availability_summary(self.cfg)
        self.assertFalse(summary["available"])
        self.assertTrue(summary["build_error"].startswith(BUILD_MISSING_PREFIX), summary["build_error"])
        self.assertEqual(summary["reason"], summary["build_error"])
        self.assertEqual(summary["details"], {"fake": True})

    def test_a_crashing_availability_check_is_reported(self):
        _register_temp(self, _make_provider_class("zz_test_crash", "Crashy VM", error=RuntimeError("probe crashed")))
        self.cfg.set("vm.provider", "zz_test_crash")
        summary = vm.availability_summary(self.cfg)
        self.assertEqual(summary, {"available": False, "reason": "availability check failed: probe crashed",
                                   "hint": "", "details": {}, "provider": "zz_test_crash", "title": "Crashy VM",
                                   "mode": "auto", "networking": False, "build_error": ""})

    def test_the_default_provider_is_windows_sandbox(self):
        self.cfg.set("vm.provider", "")
        with mock.patch.object(WindowsSandboxProvider, "availability",
                               return_value=VMAvailability(True, details={"patched": True})):
            summary = vm.availability_summary(self.cfg)
        self.assertEqual((summary["provider"], summary["title"], summary["available"], summary["details"]),
                         ("windows_sandbox", "Windows Sandbox", True, {"patched": True}))

    def test_every_summary_has_the_same_json_serialisable_keys(self):
        summaries = [vm.availability_summary(self.cfg)]
        self.cfg.set("vm.test_available", False)
        summaries.append(vm.availability_summary(self.cfg, refresh=True))
        with mock.patch("adapt.core.vm.runner.find_adapt_build", side_effect=VMError("no build")):
            summaries.append(vm.availability_summary(self.cfg))
        self.cfg.set("vm.provider", "zz_hyperv")
        summaries.append(vm.availability_summary(self.cfg))
        for summary in summaries:
            with self.subTest(summary=summary):
                self.assertEqual(set(summary), SUMMARY_KEYS)
                self.assertEqual(json.loads(json.dumps(summary)), summary)


# ------------------------------------------------------------------ as_bool
class AsBoolTests(unittest.TestCase):
    def test_values(self):
        from adapt.core.config import as_bool

        cases = [((True, False), True), ((False, True), False), ((1, False), True), ((0, True), False),
                 ((2.5, False), True), (("true", False), True), ((" Yes ", False), True), (("ON", False), True),
                 (("enabled", False), True), (("1", False), True), (("false", True), False), (("off", True), False),
                 (("No", True), False), (("disabled", True), False), (("0", True), False), ((None, True), True),
                 ((None, False), False), (("", True), True), (("bogus", False), False), (("bogus", True), True),
                 (([], True), True), (({}, False), False)]
        for (value, default), expected in cases:
            with self.subTest(value=value, default=default):
                self.assertIs(as_bool(value, default), expected)


if __name__ == "__main__":
    unittest.main()
