"""Scoring & verdict (order 900, after the signatures).

Score (0-100) from the findings:

* base points per severity: 1:1 2:2 3:4 4:6 5:10 6:15 7:22 8:30 9:45 10:60
* findings sorted by severity (descending); the i-th finding contributes
  ``base * decay**i`` (option ``decay``, default 0.85) - many weak findings cannot add up to
  a high score (20 findings of severity 3 stay < 27) while a few strong ones do
  (three severity-8 findings = 77);
* any finding with severity >= 9 lifts the score to at least ``critical_floor`` (default 70);
* the result is rounded and capped at 100.

Verdict: ``malicious`` if score >= ``threshold_malicious`` (70), ``suspicious`` if score >=
``threshold_suspicious`` (30); otherwise ``clean`` when there was enough evidence and no finding
of severity >= 5, else ``unknown``.

* Enough evidence = dynamic analysis ran and observed the sample (tree processes or attributed
  events), or substantial static analysis succeeded: at least ``min_static_plugins`` static
  plugins finished with status ok, not counting the trivial ones listed in
  ``basic_static_plugins`` (hashes, fileinfo - they succeed for every file).
* ``strict_clean`` (default on): a sample is never called clean while one of its commands
  (sample-tree or static) carries a high-risk tag from ``clean_blocking_tags`` (encoded command,
  AMSI bypass, Defender tampering, download, ...) or a dropped file matched a YARA rule - the
  verdict is ``unknown`` instead, so missing/incomplete signatures cannot produce a false "clean".

Writes ``report.score``, ``report.verdict``, ``report.meta["score_breakdown"]``
(``[{id, name, severity, points, base, category}]``), ``report.meta["verdict_reason"]`` and
``report.meta["scoring"]`` (parameters, evidence and clean blockers).
"""

from __future__ import annotations

from adapt.core.plugin import CATEGORY_STATIC, PluginOption, PostProcessor

from adapt.plugins.post._common import bool_opt, int_opt, list_opt, tree_pids

SEVERITY_POINTS = {1: 1, 2: 2, 3: 4, 4: 6, 5: 10, 6: 15, 7: 22, 8: 30, 9: 45, 10: 60}
CLEAN_MAX_SEVERITY = 5   # a finding of this severity (or higher) prevents a "clean" verdict
BASIC_STATIC_PLUGINS = ["hashes", "fileinfo"]
CLEAN_BLOCKING_TAGS = ["encoded", "obfuscated", "amsi_bypass", "defender_tamper", "shadow_copy_delete",
                       "recovery_disable", "download", "credential_access", "lateral_movement", "log_clear",
                       "reflective_load", "uac_bypass", "user_creation"]


def _severity(finding) -> int:
    try:
        return max(0, min(10, int(finding.severity)))
    except (TypeError, ValueError):
        return 0


def compute_score(findings, decay: float = 0.85, critical_floor: int = 70) -> tuple[int, float, list[dict]]:
    """``(score, raw_weighted_sum, breakdown)`` for a list of findings."""
    ordered = sorted(findings, key=lambda f: (-_severity(f), str(f.id)))
    breakdown: list[dict] = []
    total = 0.0
    for i, f in enumerate(ordered):
        sev = _severity(f)
        base = SEVERITY_POINTS.get(sev, 0)
        points = base * (decay ** i)
        total += points
        breakdown.append({"id": f.id, "name": f.name, "severity": sev, "points": round(points, 2), "base": base,
                          "category": f.category})
    score = total
    if any(_severity(f) >= 9 for f in ordered):
        score = max(score, float(critical_floor))
    return int(round(min(100.0, max(0.0, score)))), round(total, 2), breakdown


class Scoring(PostProcessor):
    name = "scoring"
    title = "Score & verdict"
    description = "Computes the 0-100 score from the findings (diminishing weights) and the final verdict."
    order = 900
    options = [
        PluginOption("threshold_malicious", "int", 70, "Malicious threshold",
                     "Score at or above which the verdict is 'malicious'.", minimum=1, maximum=100),
        PluginOption("threshold_suspicious", "int", 30, "Suspicious threshold",
                     "Score at or above which the verdict is 'suspicious'.", minimum=1, maximum=100),
        PluginOption("decay", "float", 0.85, "Decay factor",
                     "Weight factor applied per further finding (diminishing returns).", minimum=0.1, maximum=1.0),
        PluginOption("critical_floor", "int", 70, "Critical floor",
                     "Minimum score when a finding of severity >= 9 exists.", minimum=0, maximum=100),
        PluginOption("min_static_plugins", "int", 2, "Minimum static plugins",
                     "Non-trivial static plugins that must succeed for a static-only 'clean' verdict.",
                     minimum=1, maximum=50),
        PluginOption("basic_static_plugins", "list", list(BASIC_STATIC_PLUGINS), "Trivial static plugins",
                     "Static plugins that succeed for any file and do not count as substantial static analysis."),
        PluginOption("strict_clean", "bool", True, "Strict 'clean' verdict",
                     "Never call a sample clean while its commands carry high-risk tags or a dropped file "
                     "matched a YARA rule (the verdict becomes 'unknown')."),
        PluginOption("clean_blocking_tags", "list", list(CLEAN_BLOCKING_TAGS), "Clean-blocking command tags",
                     "Command tags that prevent a 'clean' verdict when strict mode is on."),
    ]

    def run(self, ctx) -> None:
        report = ctx.report
        t_mal = int_opt(self, "threshold_malicious", 70, 1)
        t_sus = min(int_opt(self, "threshold_suspicious", 30, 1), t_mal)
        try:
            decay = min(1.0, max(0.1, float(self.opt("decay", 0.85))))
        except (TypeError, ValueError):
            decay = 0.85
        floor = int_opt(self, "critical_floor", 70)

        score, raw, breakdown = compute_score(report.findings, decay, floor)
        max_sev = max((_severity(f) for f in report.findings), default=0)
        evidence = self._evidence(ctx)
        blockers = self._clean_blockers(ctx)
        top = ", ".join(f"{b['name']} (severity {b['severity']})" for b in breakdown[:3])

        if score >= t_mal:
            verdict = "malicious"
            reason = f"Score {score} >= {t_mal} (malicious threshold). Top findings: {top}."
            if max_sev >= 9 and raw < floor:
                reason += f" A finding of severity {max_sev} raised the score to at least {floor}."
        elif score >= t_sus:
            verdict = "suspicious"
            reason = f"Score {score} >= {t_sus} (suspicious threshold). Top findings: {top}."
        elif max_sev >= CLEAN_MAX_SEVERITY:
            verdict = "unknown"
            reason = (f"Score {score} is below the suspicious threshold ({t_sus}) but there are findings of severity "
                      f">= {CLEAN_MAX_SEVERITY}: {top}.")
        elif blockers["reasons"]:
            verdict = "unknown"
            reason = (f"Score {score}; no finding of severity >= {CLEAN_MAX_SEVERITY}, but the sample is not called "
                      f"clean because of: {'; '.join(blockers['reasons'])}.")
        elif evidence["sufficient"]:
            verdict = "clean"
            reason = (f"Score {score}; no finding of severity >= {CLEAN_MAX_SEVERITY} ({len(report.findings)} "
                      f"low-severity finding(s)). Evidence: {evidence['summary']}.")
        else:
            verdict = "unknown"
            reason = f"Score {score}; not enough evidence for a verdict ({evidence['summary']})."

        report.score = score
        report.verdict = verdict
        report.meta["score_breakdown"] = breakdown[:500]
        report.meta["verdict_reason"] = reason
        report.meta["scoring"] = {
            "score": score, "raw": raw, "max_severity": max_sev, "findings": len(report.findings),
            "thresholds": {"malicious": t_mal, "suspicious": t_sus},
            "decay": decay, "critical_floor": floor, "severity_points": SEVERITY_POINTS,
            "evidence": {k: v for k, v in evidence.items() if k != "summary"},
            "clean_blockers": {k: v for k, v in blockers.items() if k != "reasons"},
        }
        self.log.info("Score %d -> %s (%s)", score, verdict, reason)

    # ------------------------------------------------------------------ evidence
    def _evidence(self, ctx) -> dict:
        report = ctx.report
        execution = report.dynamic.get("execution") if isinstance(report.dynamic, dict) else None
        execution = execution if isinstance(execution, dict) else {}
        try:
            root_pid = int(getattr(ctx.execution, "root_pid", 0) or execution.get("root_pid") or 0)
        except (TypeError, ValueError):
            root_pid = 0
        exit_reason = (getattr(ctx.execution, "exit_reason", "") or execution.get("exit_reason") or "")
        dynamic_ran = bool(root_pid) and exit_reason not in ("launch_failed",)
        tree = [p for p in report.processes if p.in_tree]
        attributed = (sum(1 for e in report.registry if e.attributed) + sum(1 for e in report.files if e.attributed)
                      + sum(1 for e in report.network.dns if e.attributed)
                      + sum(1 for e in report.network.http if e.attributed)
                      + sum(1 for e in report.network.tls if e.attributed)
                      + sum(1 for e in report.network.connections if e.attributed))
        dynamic_ok = dynamic_ran and (bool(tree) or attributed > 0)

        basic = {n.lower() for n in list_opt(self, "basic_static_plugins", BASIC_STATIC_PLUGINS)}
        static_ok_plugins = sorted(s.name for s in report.plugin_status.values()
                                   if s.category == CATEGORY_STATIC and s.status == "ok")
        substantial = [n for n in static_ok_plugins if n.lower() not in basic]
        needed = int_opt(self, "min_static_plugins", 2, 1)
        static_ok = len(substantial) >= needed

        parts = []
        if dynamic_ran:
            parts.append(f"dynamic analysis ran ({len(tree)} tree process(es), {attributed} attributed event(s))")
        else:
            parts.append("dynamic analysis did not run")
        parts.append(f"{len(substantial)} substantial static plugin(s) succeeded (need {needed}; "
                     f"{len(static_ok_plugins) - len(substantial)} trivial not counted)")
        return {"sufficient": dynamic_ok or static_ok, "dynamic_ran": dynamic_ran, "dynamic_activity": dynamic_ok,
                "tree_processes": len(tree), "attributed_events": attributed, "static_ok": static_ok,
                "static_plugins_ok": static_ok_plugins[:50], "substantial_static_plugins": substantial[:50],
                "basic_static_plugins": sorted(basic)[:50], "summary": "; ".join(parts)}

    def _clean_blockers(self, ctx) -> dict:
        """High-risk observations that forbid a 'clean' verdict (strict mode)."""
        out: dict = {"enabled": bool_opt(self, "strict_clean", True), "command_tags": {}, "dropped_yara": [],
                     "reasons": []}
        if not out["enabled"]:
            return out
        report = ctx.report
        blocking = {t.lower() for t in list_opt(self, "clean_blocking_tags", CLEAN_BLOCKING_TAGS)}
        pids = tree_pids(ctx)
        tag_hits: dict[str, int] = {}
        for cmd in report.commands:
            try:
                pid = int(cmd.pid or 0)
                if pid and pids and pid not in pids:
                    continue          # command of an unrelated process
                for tag in {str(t).lower() for t in (cmd.tags or [])} & blocking:
                    tag_hits[tag] = tag_hits.get(tag, 0) + 1
            except Exception:         # malformed entry from a reloaded report
                continue
        dropped = report.dynamic.get("dropped_files") if isinstance(report.dynamic, dict) else None
        for entry in dropped if isinstance(dropped, list) else []:
            if isinstance(entry, dict) and entry.get("yara"):
                rules = [str(r) for r in entry.get("yara") or []][:10]
                out["dropped_yara"].append({"path": str(entry.get("path", ""))[:500], "rules": rules})
        out["command_tags"] = dict(sorted(tag_hits.items()))
        if tag_hits:
            out["reasons"].append("high-risk command tag(s) " + ", ".join(
                f"{t} ({n})" for t, n in sorted(tag_hits.items())))
        if out["dropped_yara"]:
            first = out["dropped_yara"][0]
            out["reasons"].append(f"{len(out['dropped_yara'])} dropped file(s) matched YARA rules (e.g. "
                                  f"{first['path']}: {', '.join(first['rules'][:3])})")
        out["dropped_yara"] = out["dropped_yara"][:50]
        return out
