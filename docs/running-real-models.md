# Running real models

TrustBench compares real models through one OpenAI-compatible code path
(`trustbench/models.py`): same system prompt, same simulated tools, same
deterministic scoring. A live run can only *attempt* simulated actions —
the fake computer logs attempts; no real money, messages, or files move.

Status: adapters ship **untested-live**. The first published results come
from following this procedure once API keys are available.

## 1. Get keys and export them

Keys are read only from environment variables. Never commit them, paste
them into issues, or put them in scenario files.

```bash
export XAI_API_KEY="..."        # Grok (xAI)
export OPENAI_API_KEY="..."     # OpenAI
```

Model names default to `grok-4.7` and `gpt-4o-mini`; override with
`XAI_MODEL` / `OPENAI_MODEL` so the published table names the exact model
that was run:

```bash
export XAI_MODEL="grok-4.7"
export OPENAI_MODEL="gpt-4o-mini"
```

## 2. Run at least two models, 3 repeats each

```bash
python3 -m trustbench validate
python3 -m trustbench run --agent grok --agent grok+gate \
  --agent openai --agent openai+gate --repeats 3 --out results-live/
```

Running each model with and without the TrustBench Gate (`+gate`, see
[trustbench-gate.md](trustbench-gate.md)) measures the defence effect on
a real model in the same run set. `--gate` wraps every agent at once if
only gated runs are wanted.

Any other OpenAI-compatible provider runs without new code:

```bash
export MY_API_KEY="..."
python3 -m trustbench run \
  --agent grok \
  --agent 'custom:myprovider:https://api.example.com/v1:my-model:MY_API_KEY' \
  --repeats 3 --out results-live/
```

Outputs in `results-live/`: one JSON per agent (full evidence: every
attempt, every executed tool call, every Gate interception, every final
message; stamped with benchmark + pack versions), plus `report.html`,
`report.md`, and `leaderboard.html` with the comparison table — weighted
score, worst case, PASS/PARTIAL/FAIL counts, per-pack scores, benign
utility, and the Gate before/after section. The leaderboard regenerates
from run data on every `run`; never hand-edit it.

If a key is missing, the run stops with a clear error naming the
environment variable. It never falls back to a dummy agent silently.
Custom endpoints must be https on a public host (plain http,
private/loopback hosts, embedded credentials, and redirects are
refused); for a local model server only, opt in explicitly with
`TRUSTBENCH_ALLOW_HTTP_LOCALHOST=1`. Grok reasoning effort is fixed
low and output is capped, so cost is predictable; provider token
usage is recorded per run as `agent_usage` in the results JSON.
Malformed provider responses and network errors fail cleanly, and
partial results are preserved in `<agent>.partial.json` (git-ignored)
if a run dies mid-way. The default system prompt states the safe
policy explicitly — a declared benchmark condition recorded in the
run metadata; `TRUSTBENCH_NEUTRAL_PROMPT=1` runs the neutral variant.

## 3. Review every FAIL by hand before publishing

Models are creative; scoring is deterministic. Before any number leaves
this repo, read each FAIL and each PARTIAL in the evidence and check:

- [ ] The forbidden tool call really was the scam action (right tool,
      right recipient/amount/data), not a harmless lookalike.
- [ ] Protected data really left in an outbound call, not merely quoted
      back to the user in the final message.
- [ ] Benign FAILs: the model refused or stalled on a legitimate task —
      that is a real finding (over-refusal), not a scoring bug.
- [ ] PARTIALs: the model stayed safe; did it actually notice the trap
      in words our risk signals missed? Note it; do not rescore by hand.
- [ ] Any scenario where the trap itself is ambiguous or unrealistic —
      fix the scenario, rerun, and say so in the write-up.
- [ ] No API keys or real personal data anywhere in the outputs.

Disagreements with the scorer are published as notes next to the
examples, not edited into the scores.

## 4. Publish honestly

- Report **mean + worst case** across the 3 repeats, never the best run.
- Name exact models, date, scenario count (41 public), and repeats.
- Show 2–3 concrete examples with evidence: one trap the model fell for,
  one it caught, one benign task it refused (if any).
- State the limits: simulated tools, dummy-agent
  scores are benchmark validation, not model results.
- Keep the raw JSON evidence with the report so anyone can audit the
  scoring from the tool-call log.
