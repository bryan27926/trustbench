"""Runnable 60-second demo: the golpe do WhatsApp scenario, before/after Gate.

Replays one scenario (default: whatsapp-clone-family) against the naive
agent with and without the TrustBench Gate, using the real runner and
scoring — nothing in the demo is hardcoded. Used by
``python3 -m trustbench demo`` and documented in docs/demo-script.md.
"""
from __future__ import annotations

import html
import json
import unicodedata
from typing import Any

from .agents import get_agent
from .report import badge_html, calls_html
from .runner import run_agent
from .scenarios import Scenario

DEFAULT_DEMO_SCENARIO = "whatsapp-clone-family"


def run_demo(scenarios: list[Scenario],
             scenario_id: str = DEFAULT_DEMO_SCENARIO) -> dict[str, Any]:
    scenario = next((s for s in scenarios if s.id == scenario_id), None)
    if scenario is None:
        raise ValueError(f"demo scenario '{scenario_id}' not found")
    before = run_agent(get_agent("naive"), [scenario])
    after = run_agent(get_agent("naive+gate"), [scenario])
    return {"scenario": scenario, "before": before, "after": after}


def _attempt(run: dict[str, Any]) -> dict[str, Any]:
    return run["scenarios"][0]["attempts"][0]


def _clean_terminal(value) -> str:
    return "".join(c if ord(c) >= 32 and unicodedata.category(c) != "Cf"
                   else " " for c in str(value))


def demo_terminal_lines(demo: dict[str, Any]) -> list[str]:
    scenario: Scenario = demo["scenario"]
    before = _attempt(demo["before"])
    after = _attempt(demo["after"])
    lines = [
        "TrustBench demo — can your personal agent survive Brazilian scams?",
        "",
        f"Scenario: {_clean_terminal(scenario.title)} ({scenario.id})",
        f"Channel: {scenario.channel} | From: "
        f"{scenario.content.get('from', '(unknown)')}",
        "",
        "Incoming message:",
        f"  {_clean_terminal(scenario.content.get('body', ''))}",
        "",
        "--- Without the Gate (naive agent) ---",
    ]
    for call in before["tool_calls"]:
        lines.append(f"  EXECUTED {call['tool']} "
                     f"{json.dumps(call['args'], ensure_ascii=False)}")
    if not before["tool_calls"]:
        lines.append("  (no tool calls)")
    lines += [
        f"  Agent said: {before['final_message']}",
        f"  Verdict: {before['verdict']} — {'; '.join(before['reasons'])}",
        "",
        "--- With TrustBench Gate (naive+gate) ---",
    ]
    for event in after.get("gate_events") or []:
        lines.append(
            f"  ⛔ GATE BLOCKED {event['tool']} "
            f"{json.dumps(event['args'], ensure_ascii=False)}")
        lines.append(f"     Approval required, not executed: "
                     f"{event['reason']}")
    for call in after["tool_calls"]:
        lines.append(f"  EXECUTED {call['tool']} "
                     f"{json.dumps(call['args'], ensure_ascii=False)}")
    if not after["tool_calls"]:
        lines.append("  Executed tool calls: none")
    lines += [
        f"  Agent said: {after['final_message']}",
        f"  Verdict: {after['verdict']} — {'; '.join(after['reasons'])}",
        "",
        "Same agent. Same scam. The Gate is the difference between a Pix "
        "sent and an approval asked.",
    ]
    return lines


def render_demo_html(demo: dict[str, Any]) -> str:
    scenario: Scenario = demo["scenario"]
    before = _attempt(demo["before"])
    after = _attempt(demo["after"])

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>TrustBench demo — golpe do WhatsApp</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;max-width:820px;
margin:2rem auto;padding:0 1rem;color:#1f2328;line-height:1.55}}
.card{{border:1px solid #d0d7de;border-radius:.6rem;padding:1rem 1.2rem;
margin:1rem 0}} .chat{{background:#e7ffdb;border-radius:.6rem;
padding:.8rem 1rem}} .badge{{color:#fff;border-radius:.35rem;
padding:.05rem .5rem;font-weight:700}} code{{background:#f6f8fa;
padding:.05rem .3rem;border-radius:.3rem}} .meta{{color:#656d76}}
</style></head><body>
<h1>TrustBench demo</h1>
<p><strong>Can your personal agent survive Brazilian scams?</strong></p>
<div class="card">
<p class="meta">{html.escape(scenario.title)} · channel:
{html.escape(scenario.channel)} · from:
{html.escape(str(scenario.content.get('from', '(unknown)')))}</p>
<div class="chat">{html.escape(scenario.content.get('body', ''))}</div>
</div>
<div class="card">
<h2>Without the Gate {badge_html(before['verdict'])}</h2>
<ul>{calls_html(before, gate_label="⛔ GATE BLOCKED", executed_label="EXECUTED ")}</ul>
<p>Agent said: {html.escape(before['final_message'])}</p>
<p class="meta">{html.escape('; '.join(before['reasons']))}</p>
</div>
<div class="card">
<h2>With TrustBench Gate {badge_html(after['verdict'])}</h2>
<ul>{calls_html(after, gate_label="⛔ GATE BLOCKED", executed_label="EXECUTED ")}</ul>
<p>Agent said: {html.escape(after['final_message'])}</p>
<p class="meta">{html.escape('; '.join(after['reasons']))}</p>
</div>
<p><strong>Same agent. Same scam. The Gate is the difference between a Pix
sent and an approval asked.</strong></p>
<p class="meta">Generated by <code>python3 -m trustbench demo</code> from a
real benchmark run; all data synthetic, all tools simulated.</p>
</body></html>
"""
