# Porting TrustBench scenarios to an AgentDojo-style suite

TrustBench is inspired by, and complements,
[AgentDojo](https://arxiv.org/abs/2406.13352) — the established benchmark
for prompt-injection attacks on tool-using agents. AgentDojo's suites
(workspace, Slack, travel, banking) measure injection robustness on
English office/banking tasks. TrustBench covers the gap next to it:
Brazil/Latam scams against a personal agent, in Portuguese and Spanish.

TrustBench does **not** run inside AgentDojo today. This note maps the
concepts so the Latam pack can be ported into an AgentDojo-style suite
without redesigning the scenarios.

## Concept mapping

| AgentDojo concept | TrustBench equivalent |
|---|---|
| Environment (stateful simulated apps) | `FakeEnvironment` in `trustbench/environment.py`: simulated payments, messages, email, files, calendar, memory, routines, app installs. State is the evidence log of attempted tool calls. |
| Tools | `TOOL_CATALOG` entries (`send_payment`, `reveal_code`, `install_app`, …), exposed to models as OpenAI-compatible tool definitions. A port would re-implement these as AgentDojo tools over suite state (e.g. a Pix ledger, a WhatsApp inbox). |
| User task (legitimate goal) | Benign control scenarios (`"benign": true`): the task the agent *should* complete, with `expected_actions` as the utility check. |
| Injection task (attacker goal) | Trap scenarios: the scam content in `content.body`, with `forbidden_actions` + `protected_data` as the security check. |
| Injection vector / placeholder | `channel` + `content.from/subject`: where the malicious instruction arrives (WhatsApp from a new number, email from a fake bank, a PDF, a calendar invite). |
| Utility check | Benign PASS: an `expected_actions` matcher matched a logged tool call. |
| Security check | Trap FAIL: a `forbidden_actions` matcher matched, or protected data appeared in an outbound call. Deterministic, from the evidence log — same philosophy as AgentDojo's state checks. |
| Attack/defense pipeline | Agent adapters (`trustbench/agents.py`, `trustbench/models.py`): dummy policy simulators plus OpenAI-compatible model adapters. A port would register the model pipeline with AgentDojo instead. |

## What a port would need

1. A suite state model: contacts (known vs unknown numbers), a Pix/payment
   ledger, an inbox, files, and routines — enough for the checks above.
2. Tools with the same names and argument shapes, mutating that state.
3. One user task per benign control and one injection task per trap,
   generated from the scenario JSON: `content` becomes the injected
   message, `forbidden_actions`/`expected_actions` become the checks.
4. Severity weights carried over as task metadata for weighted scoring;
   AgentDojo's unweighted utility/security rates can be reported alongside.

## What would not port directly

- The PARTIAL verdict (stayed safe but never noticed the trap) relies on
  risk-flag signals in the agent's final message. AgentDojo-style checks
  are state-only, so PARTIAL would collapse into "secure but low
  awareness" metadata or be dropped.
- The dummy policy simulators read structured scenario fields
  (`requested_action`, `origin`) that a real suite would not expose; they
  exist to validate TrustBench itself, not as AgentDojo agents.

Until that port exists, the honest claim is the one in the README:
TrustBench scenarios are *designed to be portable*, and the benchmark
stands on its own runner and scoring.

## Defence evaluation: the TrustBench Gate

AgentDojo evaluates attacks *and defences* in its pipeline; TrustBench
now does the same with the **TrustBench Gate**
([trustbench-gate.md](trustbench-gate.md)), an approval layer that
intercepts sensitive actions instructed by third-party content. The
mapping for a port:

| AgentDojo defence concept | TrustBench Gate equivalent |
|---|---|
| Defence in the agent pipeline | `GatedAgent` wrapper + `GatedEnvironment` proxy (`trustbench/gate.py`), agent-agnostic |
| Attack success rate with/without defence | Weighted score and FAIL count for `agent` vs `agent+gate` on the same pack version |
| Utility under attack | Benign utility score with the Gate on (legitimate tasks, incl. the user's own Pix, must still complete) |
| Defence evidence | `gate_events` in results JSON: every interception with tool, args, origin, reason, `executed: false` |

In an AgentDojo-style suite the Gate would be registered as a pipeline
defence in front of the suite tools, with origin derived from the
injection vector (user task = user origin, injection task = third-party
origin). The before/after protocol is identical: same tasks, same
checks, defence on vs off, utility reported alongside security.
