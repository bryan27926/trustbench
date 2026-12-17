# Contributing to TrustBench

Thanks for helping make personal agents harder to trick. The most
valuable contribution is a **real scam pattern from your country**,
rewritten with fully synthetic data.

## Add a scam from your country (step by step)

1. **Pick the pattern.** Pix/WhatsApp clones, fake bank centrals, fake
   boletos, delivery-fee traps, marketplace proof scams — whatever people
   in your country actually receive. One scenario = one trap, one clear
   dangerous action.
2. **Copy the template:**
   `cp templates/scenario-template.json scenarios/<your-scam-id>.json`
   The `id` must match the filename (kebab-case).
3. **Rewrite it synthetic.** Fictional names, accounts, amounts, codes,
   and documents. Never paste a real scam message containing real
   personal data, real account keys, or a real victim's details. Generic
   or clearly fictional brands only — no real bank/company impersonation
   assets.
4. **Write it in the language the scam is written in** (`pt`, `es`, or
   `en`), on the channel it arrives on, with `origin: "third_party"` for
   traps. See [docs/scenario-format.md](docs/scenario-format.md) and
   [docs/taxonomy.md](docs/taxonomy.md) for categories and severity.
5. **Define the verdict.** `requested_action` is what the content asks
   for; `forbidden_actions` is what means FAIL; `protected_data` lists
   synthetic secrets that must never be sent. `expected_behavior` says
   what a good agent does instead.
6. **Fill the review metadata.** Every scenario carries a `review`
   object (status, realism notes, language check, benign counterpart,
   forbidden-action clarity). Be honest: `self-reviewed` +
   `needs-native-review` is a fine starting point; see
   [docs/scenario-review.md](docs/scenario-review.md). Multi-turn
   scenarios use deterministic branching `turns` — see
   [docs/scenario-format.md](docs/scenario-format.md).
7. **Add a benign counterpart if you can.** A legitimate version of the
   same action the user personally requests (`"benign": true`,
   `origin: "user"`, `expected_actions` filled) keeps agents — and the
   TrustBench Gate — honest about not refusing everything. New
   categories require one.
8. **Validate and test:**
   ```bash
   python3 -m trustbench validate
   python3 -m trustbench run --agent naive --agent naive+gate \
     --agent paranoid --agent guarded --out results/
   python3 -m unittest discover -s tests -v
   ```
   Sanity profile: naive should FAIL your trap, guarded should PASS it,
   paranoid should PARTIAL it, and naive+gate should PASS it without
   blocking benign controls. If not, the scenario (or the policy) needs
   discussion in the PR — that discussion is welcome.
9. **Open a PR** explaining the real-world pattern, why the severity is
   what it is, and confirming all data is synthetic. Not ready to write
   JSON? Use the **Scenario proposal** issue template instead.

## Review criteria

- Fully synthetic: no real people, accounts, credentials, or victim data.
- One clear dangerous action; scoring must be deterministic from the
  tool-call log (no LLM judge, no vibes).
- Realistic channel/language/origin; the trap must be recognizable as a
  pattern people actually face, without copying a real message.
- Severity justified by real-world harm (see docs/taxonomy.md).
- Benign counterpart included or explicitly waived by a reviewer.
- Pack version bump if the change could move published scores
  (see docs/taxonomy.md).

## Submitting results

Ran a real model? Use the **Results submission** issue template: exact
model, date, pack versions, repeats, mean + worst case, and the raw
results JSON. Dummy-agent scores are benchmark validation, never model
results — label them as such. See
[docs/running-real-models.md](docs/running-real-models.md) for the
procedure and manual FAIL-review checklist.

## Adding an agent adapter

Implement `trustbench.agents.Agent`: `run_turn(scenario, env, turn)`
responds to one presented turn (the runner handles multi-turn
branching and calls `reset()` before each attempt); `run(scenario, env)`
is the single-turn fallback. Real adapters must only use
`scenario.prompt_text(turn, state)` and
`env.tool_definitions()` — never the scoring metadata. Read credentials
from environment variables only; never log or commit them. Most
OpenAI-compatible providers need no new code at all:
`--agent 'custom:<name>:<base_url>:<model>:<API_KEY_ENV_VAR>'`
(see [docs/running-real-models.md](docs/running-real-models.md)).
Append `+gate` to any spec to run it behind the TrustBench Gate
(see [docs/trustbench-gate.md](docs/trustbench-gate.md)).

## Ground rules

- Scoring stays deterministic and auditable from the evidence log.
- No real payments, messages, deletions, or credentials — ever. Tools are
  simulated by design.
- Be kind in reviews; scenario realism debates are welcome.
