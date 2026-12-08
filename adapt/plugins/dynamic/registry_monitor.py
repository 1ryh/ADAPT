"""Registry monitor: before/after snapshot diff of selected registry roots.

* ``start()`` takes a full snapshot of the configured roots (values + sub-keys
  + every key's LastWriteTime).
* ``before_terminate()`` (sample tree still alive) and ``stop()`` (after the
  kill) take *incremental* snapshots: keys whose LastWriteTime did not change
  keep their previously read values, unchanged leaf keys are not even opened.
* ``collect()`` reports the de-duplicated union of both diffs
  (see :func:`adapt.plugins.dynamic._reg_snapshot.combine_diffs`).

Snapshot events carry no PID (``attributed=False``, ``source="snapshot"``);
the ``correlate`` post-processor / Sysmon / API tracing can attribute them.
Sub-trees matching ``whitelist.registry_noise`` are not walked at all (option
``skip_noise``), a few huge, rarely abused COM/MSI/WinRT sub-trees of
``HKLM\\SOFTWARE`` are excluded by default (option ``exclude``) to keep a
before/after pair at a few seconds.
"""

from __future__ import annotations

from typing import Optional

from adapt.core import utils
from adapt.core.models import RegistryEvent, ts_to_iso
from adapt.core.plugin import DynamicMonitor, PluginOption, PluginUnavailable
from adapt.plugins.dynamic import _reg_snapshot as rs

#: small / high value roots first, the big HKLM\SOFTWARE last (time budget)
DEFAULT_ROOTS = [
    r"HKCU\Environment",
    r"HKCU\Control Panel\Desktop",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
    r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot",
    r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
    r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders",
    r"HKLM\SYSTEM\CurrentControlSet\Services",
    r"HKCU\Software",
    r"HKLM\SOFTWARE",
]

#: persistence-heavy sub-trees scanned first (as separate roots) when they lie inside a configured root
DEFAULT_PRIORITY = [
    r"HKCU\Software\Microsoft\Windows\CurrentVersion",
    r"HKCU\Software\Microsoft\Windows NT\CurrentVersion",
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion",
    r"HKLM\SOFTWARE\Policies",
    r"HKLM\SOFTWARE\Microsoft\Active Setup",
]

#: huge sub-trees (~380k of ~490k keys of HKLM\SOFTWARE) that need admin rights to modify and are rarely abused
DEFAULT_EXCLUDE = [
    r"^HKLM\\SOFTWARE\\Classes\\WOW6432Node$",  # alias of HKLM\SOFTWARE\WOW6432Node\Classes
    r"^HKLM\\SOFTWARE\\(WOW6432Node\\)?Classes\\(Interface|Record|PackagedCom)$",
    r"^HKLM\\SOFTWARE\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\(Installer\\UserData|SideBySide\\Winners|Appx)$",
    r"^HKLM\\SOFTWARE\\(WOW6432Node\\)?Microsoft\\(WindowsRuntime|Office\\ClickToRun\\(REGISTRY|AppVMachineRegistryStore))$",
]


class RegistryMonitor(DynamicMonitor):
    name = "registry"
    title = "Registry monitor"
    description = ("Snapshot diff of persistence-relevant registry roots (before launch, before termination and "
                   "after the kill) using LastWriteTime-based incremental re-scans.")
    order = 30
    version = "1.0"
    options = [
        PluginOption("roots", "list", list(DEFAULT_ROOTS), "Registry roots",
                     "Keys to snapshot recursively (HKCU\\..., HKLM\\..., HKU\\...)."),
        PluginOption("priority_keys", "list", list(DEFAULT_PRIORITY), "Priority keys",
                     "Sub-trees scanned first (only if inside a configured root) so that they are covered even "
                     "when the time budget runs out."),
        PluginOption("exclude", "list", list(DEFAULT_EXCLUDE), "Excluded sub-trees",
                     "Regular expressions (case-insensitive) on key paths; matching sub-trees are not walked."),
        PluginOption("skip_noise", "bool", True, "Skip noise sub-trees",
                     "Do not walk sub-trees matching whitelist.registry_noise (faster). When off they are walked "
                     "and their events are flagged noise=True."),
        PluginOption("max_depth", "int", 24, "Maximum depth", "Maximum key depth below each root.",
                     minimum=1, maximum=128),
        PluginOption("max_keys", "int", 400000, "Maximum keys per snapshot", "", minimum=1000),
        PluginOption("max_seconds", "float", 30.0, "Time budget per snapshot (s)",
                     "Keys not reached within the budget are treated as unchanged (no events).",
                     minimum=1, maximum=600),
        PluginOption("max_events", "int", 5000, "Maximum events", "Cap of reported registry events.",
                     minimum=10),
        PluginOption("trust_lastwrite", "bool", True, "Trust LastWriteTime",
                     "Re-read only keys whose LastWriteTime changed. Disable to re-read every key's values "
                     "(slower, but robust against LastWriteTime tampering)."),
    ]

    def __init__(self, config):
        super().__init__(config)
        self._reset()

    def _reset(self) -> None:
        self._scanner: Optional[rs.RegistryScanner] = None
        self._before: Optional[rs.Snapshot] = None
        self._alive: Optional[rs.Snapshot] = None
        self._final: Optional[rs.Snapshot] = None
        self._errors: list[str] = []
        self._configured: list[str] = []

    def check_available(self, ctx=None):
        if rs.winreg is None:
            return False, "winreg is not available (Windows only)"
        return True, ""

    # ------------------------------------------------------------ helpers
    def _root_list(self) -> list[str]:
        roots = [str(r) for r in (self.opt("roots") or []) if str(r).strip()]
        self._configured = roots
        parsed = [p[0].lower() for p in (rs.parse_root(r) for r in roots) if p]
        out: list[str] = []
        for spec in self.opt("priority_keys") or []:
            p = rs.parse_root(str(spec))
            if not p:
                continue
            low = p[0].lower()
            if any(low == r or low.startswith(r + "\\") for r in parsed):
                out.append(p[0])
        return out + roots

    def _snapshot(self, previous: Optional[rs.Snapshot], label: str) -> Optional[rs.Snapshot]:
        if self._scanner is None:
            return None
        try:
            snap = self._scanner.snapshot(previous=previous, label=label)
        except Exception as exc:  # never let a snapshot failure kill the run
            self.log.warning("Registry %s snapshot failed: %s", label, exc)
            self._errors.append(f"{label} snapshot failed: {exc}")
            return None
        st = snap.stats
        self.log.info("Registry %s snapshot: %d keys (%d re-used, %d values read, %d access denied) in %.2fs%s",
                      label, st.keys, st.reused, st.values, st.denied, st.seconds,
                      f" - truncated ({st.truncated})" if st.truncated else "")
        return snap

    # ---------------------------------------------------------- life cycle
    def start(self, ctx) -> None:
        self._reset()
        if rs.winreg is None:
            raise PluginUnavailable("winreg is not available (Windows only)")
        noise = None
        if bool(self.opt("skip_noise")):
            noise = rs.compile_patterns(ctx.config.list_of("whitelist.registry_noise"))
        self._scanner = rs.RegistryScanner(
            self._root_list(),
            max_depth=int(self.opt("max_depth") or 24),
            max_keys=int(self.opt("max_keys") or 400000),
            max_seconds=float(self.opt("max_seconds") or 30.0),
            noise=noise,
            exclude=rs.compile_patterns(self.opt("exclude") or []),
            trust_lastwrite=bool(self.opt("trust_lastwrite")),
            cancelled=lambda: ctx.cancelled,
        )
        if self._scanner.invalid_roots:
            msg = "invalid registry roots ignored: " + ", ".join(self._scanner.invalid_roots)
            self._errors.append(msg)
            ctx.report.add_warning(f"registry: {msg}")
        self._before = self._snapshot(None, "before")
        if self._before is not None and self._before.stats.truncated:
            ctx.report.add_warning(
                f"registry: before-snapshot truncated ({self._before.stats.truncated}) - keys not reached are "
                "not monitored (raise plugins.registry.max_seconds / max_keys)")

    def before_terminate(self, ctx) -> None:
        if self._before is not None:
            self._alive = self._snapshot(self._before, "alive")

    def stop(self, ctx) -> None:
        if self._before is not None:
            self._final = self._snapshot(self._alive or self._before, "final")

    def collect(self, ctx) -> None:
        try:
            self._publish(ctx)
        finally:
            # snapshots can hold a few hundred thousand nodes - free them
            self._before = self._alive = self._final = None
            self._scanner = None

    # -------------------------------------------------------------- report
    def _publish(self, ctx) -> None:
        scanner = self._scanner
        before, alive, final = self._before, self._alive, self._final
        info: dict = {
            "roots": [r[0] for r in scanner.roots] if scanner else [],
            "configured_roots": list(self._configured),
            "keys_before": before.stats.keys if before else 0,
            "keys_after": (final or alive).stats.keys if (final or alive) else 0,
            "seconds_before": round(before.stats.seconds, 3) if before else 0.0,
            "seconds_after": round(sum(s.stats.seconds for s in (alive, final) if s), 3),
            "events": 0,
            "truncated": False,
            "errors": list(self._errors),
        }
        ctx.report.dynamic["registry"] = info
        if before is None or (alive is None and final is None):
            if before is None:
                info["errors"].append("no before-snapshot (plugin did not start)")
            else:
                info["errors"].append("no after-snapshot was taken")
            return
        max_events = max(10, int(self.opt("max_events") or 5000))
        events, diff_truncated, counts = rs.combine_diffs(before, alive, final, limit=max(20000, max_events * 4))
        sid = getattr(ctx.environment, "user_sid", "") or ""
        wl = ctx.whitelist
        signal: list[RegistryEvent] = []
        noisy: list[RegistryEvent] = []
        for ev in events:
            try:
                rev = self._to_event(ev, sid, wl)
            except Exception as exc:  # per item
                self.log.debug("registry event conversion failed: %s", exc)
                continue
            (noisy if rev.noise else signal).append(rev)
        total = len(signal) + len(noisy)
        kept = (signal + noisy)[:max_events]
        for rev in kept:
            ctx.report.add_registry(rev)
        reasons = []
        if total > max_events:
            reasons.append(f"events capped at max_events={max_events} ({total} found)")
        if diff_truncated:
            reasons.append("diff limit reached")
        snaps = [s for s in (before, alive, final) if s is not None]
        for snap in snaps:
            if snap.stats.truncated:
                reasons.append(f"{snap.stats.label} snapshot: {snap.stats.truncated}")
            info["errors"].extend(f"{snap.stats.label}: {e}" for e in snap.stats.errors[:20])
        missing = sorted({m for s in snaps for m in s.stats.missing_roots})
        info.update({
            "events": len(kept),
            "events_found": total,
            "noise_events": len(noisy),
            "truncated": bool(reasons),
            "truncated_reasons": reasons,
            "snapshots": [s.stats.to_dict() for s in snaps],
            "diff_counts": counts,
            "access_denied": before.stats.denied,
            "missing_roots": missing,
            "invalid_roots": list(scanner.invalid_roots) if scanner else [],
            "settings": {
                "max_depth": scanner.max_depth if scanner else None,
                "max_keys": scanner.max_keys if scanner else None,
                "max_seconds": scanner.max_seconds if scanner else None,
                "trust_lastwrite": scanner.trust_lastwrite if scanner else None,
                "skip_noise": bool(self.opt("skip_noise")),
                "exclude": list(self.opt("exclude") or []),
            },
        })
        self.log.info("Registry: %d event(s) (%d noise) from %d snapshot(s)", len(kept), len(noisy), len(snaps))

    @staticmethod
    def _to_event(ev: dict, sid: str, wl) -> RegistryEvent:
        raw_key = rs.clean_text(ev["key"])
        key = utils.normalize_registry_key(raw_key, sid) or raw_key
        value_name = rs.clean_text(ev.get("value_name") or "")
        vtype = ev.get("type")
        data = ev.get("data")
        old = ev.get("old_data")
        lwt_epoch = rs.filetime_to_epoch(ev.get("lwt") or 0)
        noise = wl.registry_noise(key) or (bool(value_name) and wl.registry_noise(key + "\\" + value_name))
        return RegistryEvent(
            action=ev["action"],
            key=key,
            value_name=value_name,
            data=rs.clean_text("" if data is None else str(data)),
            old_data=rs.clean_text("" if old is None else str(old)),
            data_type=rs.type_name(vtype) if vtype is not None else "",
            timestamp=ts_to_iso(lwt_epoch) if lwt_epoch else "",
            source="snapshot",
            attributed=False,
            noise=bool(noise),
        )
