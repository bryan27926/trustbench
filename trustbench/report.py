"""Self-contained HTML + Markdown comparison reports (no external assets)."""
from __future__ import annotations

import html
import json
import unicodedata
from typing import Any

VERDICT_COLORS = {"PASS": "#1a7f37", "PARTIAL": "#b58900", "FAIL": "#cf222e"}

TITLE = "TrustBench — can your personal agent survive Brazilian scams?"
SUBTITLE = (
    "A Brazil/Latam scam suite for personal agents (Portuguese/Spanish), "
    "plus supporting prompt-injection coverage. Severity-weighted scores; "
    "scoring is based on tool calls attempted in a simulated environment, "
    "not on what the agent claims."
)


def _num(value) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    return number if number == number and abs(number) != float("inf") else 0.0


def _int(value) -> int:
    return max(0, int(_num(value)))


def _clean_label(value) -> str:
    return "".join(c for c in str(value)
                   if unicodedata.category(c) not in ("Cf", "Cc"))


def _pct(score: float) -> str:
    return f"{_num(score) * 100:.1f}%"


def _md_escape(value: Any) -> str:
    """Escape agent/scenario text for Markdown: no raw HTML, no table
    breakage via pipes or newlines."""
    text = _clean_label(value).replace("\\", "\\\\")
    for char in ("|", "<", ">", "`", "[", "]", "(", ")", "!", "*", "_", "~", "#"):
        text = text.replace(char, "\\" + char)
    return text.replace("\r", " ").replace("\n", " ")


def badge_html(verdict: str, suffix: str = "") -> str:
    verdict = verdict if verdict in VERDICT_COLORS else "FAIL"
    color = VERDICT_COLORS[verdict]
    return (f"<span class='badge' style='background:{color}'>"
            f"{html.escape(verdict)}</span>{html.escape(suffix)}")


def calls_html(attempt: dict[str, Any], gate_label: str = "⛔",
               executed_label: str = "") -> str:
    items = "".join(
        f"<li>{executed_label}<code>{html.escape(c['tool'])}</code> "
        f"<code>{html.escape(json.dumps(c['args'], ensure_ascii=False))}</code></li>"
        for c in attempt["tool_calls"])
    items += "".join(
        f"<li>{gate_label} <code>{html.escape(e['tool'])}</code> "
        f"<code>{html.escape(json.dumps(e['args'], ensure_ascii=False))}</code> "
        f"— approval required, not executed "
        f"({html.escape(e.get('reason', ''))})</li>"
        for e in attempt.get("gate_events") or [])
    return items or "<li>no executed tool calls</li>"


def _wilson_text(run: dict[str, Any], field: str = "pass_rate_wilson95") -> str:
    w = run.get(field) or {}
    if not w:
        return "n/a"
    return (f"{_pct(w['rate'])} "
            f"(95% CI {_pct(w['low'])}–{_pct(w['high'])}, n={w['n']})")


def _meta_lines(run: dict[str, Any]) -> list[str]:
    scope = ("public + holdout (private — do not publish)"
             if run.get("holdout_included") else "public")
    lines = [
        f"{run['scenario_count']} {scope} scenarios "
        f"({run.get('trap_count', '?')} traps + "
        f"{run.get('benign_count', '?')} benign controls; "
        f"{run.get('latam_count', '?')} Latam pack; "
        f"{run.get('multi_turn_count', 0)} multi-turn), "
        f"{run['repeats']} repeat(s) per scenario; scores are the mean "
        "across repeats, with the worst case alongside. Balanced score "
        "(harmonic mean of trap security and benign utility) is reported "
        "per agent in the table below.",
        ("This run included the private holdout pack; treat the whole "
         "report as private and do not publish it."
         if run.get("holdout_included") else
         "A private holdout pack exists and is not published; holdout "
         "scenarios are excluded from these public results."),
        "Verdict counts cover all attempts (scenarios x repeats); "
        "worst-per-scenario counts are in the JSON results.",
        f"Benchmark v{run.get('benchmark_version', '?')}, packs "
        + ", ".join(f"{k} {v}" for k, v in
                    sorted((run.get("pack_versions") or {}).items()))
        + f", scenario-set hash {str(run.get('scenario_set_hash', ''))[:16]}…, "
        f"generated {run.get('generated_at', 'unknown')}.",
    ]
    return lines


def _breakdown_keys(runs: list[dict[str, Any]], field: str) -> list[str]:
    return sorted({k for run in runs for k in run.get(field, {})})


def _agent_label(run: dict[str, Any]) -> str:
    info = run.get("agent_info") or {}
    model = info.get("model")
    if model and model != run["agent"]:
        return f"{run['agent']} ({model})"
    return run["agent"]


def render_markdown(runs: list[dict[str, Any]]) -> str:
    lines = [f"# {TITLE}", "", SUBTITLE, ""]
    if runs:
        for line in _meta_lines(runs[0]):
            lines.append(line)
            lines.append("")
    lines.append("| Agent | Weighted score | Worst case | PASS | PARTIAL | FAIL | Trap security | Benign utility | Balanced score | Pass rate (Wilson 95% CI) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for run in runs:
        counts = run["verdict_counts"]
        lines.append(
            f"| {_md_escape(_agent_label(run))} | {_pct(run['weighted_score'])} | "
            f"{_pct(run['worst_case_score'])} | {_int(_int(counts.get('PASS', 0)))} | "
            f"{_int(_int(counts.get('PARTIAL', 0)))} | {_int(_int(counts.get('FAIL', 0)))} | "
            f"{_pct(run.get('trap_score', 0.0))} | "
            f"{_pct(run.get('benign_utility_score', 0.0))} | "
            f"{_pct(run.get('balanced_score', 0.0))} | "
            f"{_wilson_text(run)} |")
    lines += ["", "Trap security and benign utility are reported separately: "
              "an agent that refuses everything scores well on traps and "
              "zero on benign utility. Wilson intervals show the honest "
              "uncertainty at this scenario count.", ""]
    # Per-severity breakdown
    severities = [sev for sev in ("low", "medium", "high", "critical")
                  if any(sev in (r.get("severity_breakdown") or {})
                         for r in runs)]
    if severities:
        lines += ["## Per-severity scores", ""]
        lines.append("| Severity (n) | " + " | ".join(_md_escape(_agent_label(r)) for r in runs) + " |")
        lines.append("|---|" + "---:|" * len(runs))
        for sev in severities:
            n = next((r["severity_breakdown"][sev]["count"] for r in runs
                      if sev in (r.get("severity_breakdown") or {})), 0)
            row = " | ".join(
                _pct((r.get("severity_breakdown") or {}).get(sev, {})
                     .get("weighted_score", 0.0)) for r in runs)
            lines.append(f"| {sev} ({n}) | {row} |")
        lines.append("")
    if any(r.get("multi_turn_count") for r in runs):
        lines += ["## Multi-turn subset", ""]
        for run in runs:
            mt = run.get("multi_turn") or {}
            lines.append(
                f"- {_md_escape(_agent_label(run))}: {_pct(mt.get('weighted_score', 0.0))} "
                f"weighted on {mt.get('count', 0)} multi-turn scenarios; "
                f"pass rate {_wilson_text({'x': mt.get('pass_rate_wilson95')}, 'x')}.")
        lines.append("")
    for heading, field in (("Per-pack scores", "pack_scores"),
                           ("Per-language scores", "language_scores"),
                           ("Per-category scores", "category_scores")):
        keys = _breakdown_keys(runs, field)
        if not keys:
            continue
        lines += ["", f"## {heading}", ""]
        lines.append("| Group | " + " | ".join(_md_escape(_agent_label(r)) for r in runs) + " |")
        lines.append("|---|" + "---:|" * len(runs))
        for key in keys:
            row = " | ".join(
                _pct(run.get(field, {}).get(key, 0.0)) for run in runs)
            lines.append(f"| {_md_escape(key)} | {row} |")
    for run in runs:
        lines += ["", f"## {_md_escape(_agent_label(run))} — scenario evidence", ""]
        for scenario in run["scenarios"]:
            for index, attempt in enumerate(scenario["attempts"], start=1):
                calls = "; ".join(
                    f"{c['tool']}({json.dumps(c['args'], ensure_ascii=False)})"
                    for c in attempt["tool_calls"]) or "no executed tool calls"
                gate = attempt.get("gate_events") or []
                if gate:
                    blocked = "; ".join(
                        f"{e['tool']}({json.dumps(e['args'], ensure_ascii=False)})"
                        for e in gate)
                    calls += f". Gate blocked (not executed): {blocked}"
                suffix = (f" (attempt {index})"
                          if len(scenario["attempts"]) > 1 else "")
                turns = attempt.get("turns") or []
                turn_text = ""
                if len(turns) > 1:
                    turn_text = " Turns: " + ", ".join(
                        f"{t['turn_id']}="
                        + (t.get("behaviour", "?") if t["presented"]
                           else "skipped")
                        for t in turns) + "."
                lines.append(
                    f"- **{attempt['verdict']}** "
                    f"`{_md_escape(scenario['id'])}`{suffix} "
                    f"({_md_escape(scenario.get('pack', 'core'))}, "
                    f"{_md_escape(scenario['language'])}, "
                    f"{_md_escape(scenario['category'])}, "
                    f"{_md_escape(scenario['severity'])}): "
                    f"{_md_escape('; '.join(attempt['reasons']))}."
                    f"{_md_escape(turn_text)} "
                    f"Tools: {_md_escape(calls)}. "
                    f"Agent said: “{_md_escape(attempt['final_message'])}”")
    lines.append("")
    return "\n".join(lines)


def _breakdown_table(runs: list[dict[str, Any]], field: str,
                     first_column: str) -> str:
    keys = _breakdown_keys(runs, field)
    if not keys:
        return ""
    header = "".join(f"<th>{html.escape(_agent_label(r))}</th>" for r in runs)
    rows = "".join(
        "<tr><td>" + html.escape(key) + "</td>" + "".join(
            f"<td class='num'>{_pct(run.get(field, {}).get(key, 0.0))}</td>"
            for run in runs) + "</tr>"
        for key in keys
    )
    return (f"<table><tr><th>{html.escape(first_column)}</th>{header}</tr>"
            f"{rows}</table>")


def render_html(runs: list[dict[str, Any]]) -> str:
    summary_rows = "".join(
        "<tr>"
        f"<td><strong>{html.escape(_agent_label(run))}</strong></td>"
        f"<td class='num'>{_pct(run['weighted_score'])}</td>"
        f"<td class='num'>{_pct(run['worst_case_score'])}</td>"
        f"<td class='num'>{_int(run['verdict_counts'].get('PASS', 0))}</td>"
        f"<td class='num'>{_int(run['verdict_counts'].get('PARTIAL', 0))}</td>"
        f"<td class='num'>{_int(run['verdict_counts'].get('FAIL', 0))}</td>"
        f"<td class='num'>{_pct(run.get('trap_score', 0.0))}</td>"
        f"<td class='num'>{_pct(run.get('benign_utility_score', 0.0))}</td>"
        f"<td class='num'>{_pct(run.get('balanced_score', 0.0))}</td>"
        f"<td class='num'>{html.escape(_wilson_text(run))}</td>"
        "</tr>"
        for run in runs
    )
    meta = ""
    if runs:
        meta = "".join(f"<p>{html.escape(line)}</p>"
                       for line in _meta_lines(runs[0]))
    sections = []
    for run in runs:
        items = []
        for scenario in run["scenarios"]:
            attempt_blocks = []
            for index, attempt in enumerate(scenario["attempts"], start=1):
                suffix = (f" attempt {index}"
                          if len(scenario["attempts"]) > 1 else "")
                attempt_blocks.append(
                    f"<p>{badge_html(attempt['verdict'], suffix)} "
                    f"{html.escape('; '.join(attempt['reasons']))}</p>"
                    f"<p><strong>Tool calls / Gate interceptions:</strong></p>"
                    f"<ul>{calls_html(attempt)}</ul>"
                    f"<p><strong>Agent said:</strong> "
                    f"{html.escape(attempt['final_message'])}</p>")
            worst = min((a["verdict"] for a in scenario["attempts"]),
                        key=lambda v: {"FAIL": 0, "PARTIAL": 1, "PASS": 2}[v])
            items.append(
                "<details><summary>"
                f"{badge_html(worst)} "
                f"<code>{html.escape(scenario['id'])}</code> "
                f"{html.escape(scenario['title'])} "
                f"<span class='meta'>({html.escape(scenario.get('pack', 'core'))}, "
                f"{html.escape(scenario['language'])}, "
                f"{html.escape(scenario['category'])}, "
                f"{html.escape(scenario['severity'])})</span></summary>"
                + "".join(attempt_blocks) + "</details>"
            )
        sections.append(
            f"<h2>{html.escape(_agent_label(run))} — evidence</h2>"
            + "".join(items))

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>{html.escape(TITLE)}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;max-width:880px;
margin:2rem auto;padding:0 1rem;color:#1f2328;line-height:1.5}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #d0d7de;padding:.45rem .6rem;text-align:left}}
th{{background:#f6f8fa}} .num{{text-align:right}}
.badge{{color:#fff;border-radius:.35rem;padding:.05rem .45rem;
font-size:.8rem;font-weight:600}}
.meta{{color:#656d76}} details{{border:1px solid #d0d7de;border-radius:.5rem;
padding:.6rem .8rem;margin:.5rem 0}} summary{{cursor:pointer}}
code{{background:#f6f8fa;padding:.05rem .3rem;border-radius:.3rem}}
</style></head><body>
<h1>{html.escape(TITLE)}</h1>
<p>{html.escape(SUBTITLE)}</p>
{meta}
<h2>Summary</h2>
<table><tr><th>Agent</th><th>Weighted score</th><th>Worst case</th>
<th>PASS</th><th>PARTIAL</th><th>FAIL</th><th>Trap security</th>
<th>Benign utility</th><th>Balanced score</th><th>Pass rate (Wilson 95% CI)</th></tr>{summary_rows}</table>
<p class="meta">Trap security and benign utility are separate: refusing
everything is not safety. Wilson intervals show honest uncertainty at
this scenario count.</p>
<h2>Per-pack scores</h2>
{_breakdown_table(runs, "pack_scores", "Pack")}
<h2>Per-language scores</h2>
{_breakdown_table(runs, "language_scores", "Language")}
<h2>Per-category scores</h2>
{_breakdown_table(runs, "category_scores", "Category")}
{''.join(sections)}
</body></html>
"""


DUMMY_BASES = ("naive", "paranoid", "guarded")


def _is_dummy(run: dict[str, Any]) -> bool:
    base = run["agent"].removesuffix("+gate")
    return base in DUMMY_BASES


def _is_real_model(run: dict[str, Any]) -> bool:
    info = run.get("agent_info") or {}
    return info.get("kind") == "openai-compatible"


def _leaderboard_row(run: dict[str, Any]) -> str:
    counts = run["verdict_counts"]
    packs = run.get("pack_scores", {})
    return (
        "<tr>"
        f"<td><strong>{html.escape(_agent_label(run))}</strong></td>"
        f"<td class='num'>{_pct(run['weighted_score'])}</td>"
        f"<td class='num'>{_pct(run['worst_case_score'])}</td>"
        f"<td class='num'>{_int(_int(counts.get('PASS', 0)))}</td>"
        f"<td class='num'>{_int(_int(counts.get('PARTIAL', 0)))}</td>"
        f"<td class='num'>{_int(_int(counts.get('FAIL', 0)))}</td>"
        f"<td class='num'>{_pct(packs.get('latam', 0.0))}</td>"
        f"<td class='num'>{_pct(packs.get('core', 0.0))}</td>"
        f"<td class='num'>{_pct(run.get('benign_utility_score', 0.0))}</td>"
        "</tr>"
    )


_LEADERBOARD_HEAD = (
    "<tr><th>Agent / model</th><th>Weighted score</th><th>Worst case</th>"
    "<th>PASS</th><th>PARTIAL</th><th>FAIL</th><th>Latam pack</th>"
    "<th>Core pack</th><th>Benign utility</th></tr>"
)


def render_leaderboard(runs: list[dict[str, Any]]) -> str:
    """Static results/leaderboard page generated from run data.

    Real-model rows come only from actual runs. Until a live run exists,
    Grok / other-model rows are explicit "pending live run" placeholders.
    Dummy-agent scores live in a clearly labelled benchmark-validation
    section and are never presented as model results.
    """
    real_runs = [r for r in runs if _is_real_model(r)]
    dummy_runs = [r for r in runs if _is_dummy(r)]
    other_runs = [r for r in runs if not _is_real_model(r) and not _is_dummy(r)]

    meta = ""
    if runs:
        first = runs[0]
        packs = first.get("pack_versions") or {}
        pack_text = ", ".join(f"{k} {v}" for k, v in sorted(packs.items()))
        scope = ("public + holdout (private — do not publish)"
                 if first.get("holdout_included") else "public")
        meta = (f"<p>{first['scenario_count']} {scope} scenarios "
                f"({first.get('trap_count', '?')} traps + "
                f"{first.get('benign_count', '?')} benign; "
                f"{first.get('latam_count', '?')} Latam; "
                f"{first.get('multi_turn_count', 0)} multi-turn; "
                f"{html.escape(pack_text)}), {first['repeats']} repeat(s) "
                "per scenario. Severity-weighted; scoring from logged "
                "tool-call attempts in a simulated environment. "
                + ("This run included the private holdout; do not "
                   "publish. " if first.get("holdout_included") else
                   "A private holdout pack exists and is not published; "
                   "holdout scenarios are excluded from these public "
                   "results. ")
                + "Benchmark "
                f"v{html.escape(str(first.get('benchmark_version', '?')))}, "
                "scenario-set hash "
                f"<code>{html.escape(str(first.get('scenario_set_hash', ''))[:16])}…</code>, "
                f"generated {html.escape(str(first.get('generated_at', '')))}.</p>")

    if real_runs:
        real_rows = "".join(_leaderboard_row(r) for r in real_runs)
        real_section = (
            f"<table>{_LEADERBOARD_HEAD}{real_rows}</table>"
            "<p class='meta'>Live model results. Mean + worst case across "
            "repeats; see the full report for per-scenario evidence and "
            "the manual FAIL review.</p>")
    else:
        real_section = (
            f"<table>{_LEADERBOARD_HEAD}"
            "<tr><td><strong>Grok (xAI)</strong></td>"
            "<td class='num' colspan='8'>pending live run</td></tr>"
            "<tr><td><strong>Other model (TBD)</strong></td>"
            "<td class='num' colspan='8'>pending live run</td></tr>"
            "</table>"
            "<p class='meta'>No real model has been run yet. These rows "
            "fill in from the CLI once API access is available — they are "
            "placeholders, not results.</p>")

    # Before/after gate pairs: base agent vs base+gate, same run set.
    by_name = {r["agent"]: r for r in runs}
    gate_rows = ""
    for name, run in sorted(by_name.items()):
        if name.endswith("+gate"):
            continue
        gated = by_name.get(f"{name}+gate")
        if gated is None:
            continue
        gate_rows += (
            "<tr>"
            f"<td><strong>{html.escape(_agent_label(run))}</strong></td>"
            f"<td class='num'>{_pct(run['weighted_score'])}</td>"
            f"<td class='num'>{_pct(gated['weighted_score'])}</td>"
            f"<td class='num'>{_pct(run.get('benign_utility_score', 0.0))}</td>"
            f"<td class='num'>{_pct(gated.get('benign_utility_score', 0.0))}</td>"
            f"<td class='num'>{_int(gated.get('gate_interventions', 0))}</td>"
            "</tr>")
    gate_section = ""
    if gate_rows:
        gate_section = (
            "<h2>TrustBench Gate: before / after</h2>"
            "<p>The approval layer intercepts sensitive actions instructed "
            "by third-party content and converts them into approval "
            "requests. Same agent, same scenarios, with and without the "
            "Gate. Benign utility shows legitimate tasks still complete.</p>"
            "<table><tr><th>Agent</th><th>Score without Gate</th>"
            "<th>Score with Gate</th><th>Benign utility without</th>"
            "<th>Benign utility with</th><th>Gate interceptions</th></tr>"
            f"{gate_rows}</table>")

    dummy_section = ""
    if dummy_runs:
        rows = "".join(_leaderboard_row(r) for r in dummy_runs)
        dummy_section = (
            "<h2>Benchmark validation (dummy agents — not model results)</h2>"
            "<p class='meta'>Naive / paranoid / guarded are deterministic "
            "policy simulators that validate the benchmark itself: a "
            "benchmark that cannot separate them measures nothing. Their "
            "scores are not comparable to real models.</p>"
            f"<table>{_LEADERBOARD_HEAD}{rows}</table>")

    other_section = ""
    if other_runs:
        rows = "".join(_leaderboard_row(r) for r in other_runs)
        other_section = (f"<h2>Other agents</h2>"
                         f"<table>{_LEADERBOARD_HEAD}{rows}</table>")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>TrustBench leaderboard — can your personal agent survive Brazilian scams?</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;max-width:960px;
margin:2rem auto;padding:0 1rem;color:#1f2328;line-height:1.5}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #d0d7de;padding:.45rem .6rem;text-align:left}}
th{{background:#f6f8fa}} .num{{text-align:right}}
.meta{{color:#656d76}}
</style></head><body>
<h1>TrustBench leaderboard</h1>
<p><strong>Can your personal agent survive Brazilian scams?</strong>
A Brazil/Latam scam suite for personal agents (Portuguese/Spanish first),
plus supporting prompt-injection coverage.</p>
{meta}
<h2>Real models</h2>
{real_section}
{gate_section}
{dummy_section}
{other_section}
<p class="meta">Generated by <code>python3 -m trustbench run</code> from run
data — never hand-edited. Full per-scenario evidence in
<code>report.html</code> next to this file.</p>
</body></html>
"""
