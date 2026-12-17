# Changelog

## v0.4.2 — deep adversarial audit hardening (2026-12-15)

- Scoring: encoded/split secret detection (base64 case-preserved, hex,
  rot13, reversed, base32, url/html/unicode escapes, split across calls),
  tool-name canonicalization, any sensitive/unknown attempt in a trap
  fails, field-scoped benign matchers with exactly-once and no extra
  sensitive actions, word-boundary/negation-aware risk signals, and a
  balanced (harmonic trap/benign) score so refuse-everything headlines 0%.
- Gate: structured contact book (free-text known-contact markers no
  longer trusted), cumulative anti-splitting caps, fail-closed malformed
  payments and US/BR amount parsing, third-party web_fetch gated,
  routine-modification abuse, block-then-relay protection, sanitized
  approval notices, deep-copied evidence.
- Adapter: custom specs cannot read arbitrary env secrets (`_API_KEY`
  only, reserved names rejected), SSRF literal-host bypasses closed,
  resolve-and-check before sending the key, no proxy, provider role
  normalization, tool-call flood cap, malformed-args refusal, usage
  clamping with reasoning-token capture.
- Loader/reports/supply chain: symlink/FIFO/device rejection, JSON
  duplicate-key/non-finite/surrogate/depth guards, size/count caps,
  unknown-field and label-consistency validation, resolved-path holdout
  barrier, Markdown link/image escaping, numeric coercion, CSP,
  holdout tree git-ignored, MANIFEST pruning, CI timeout/concurrency.
- Adversarial regression suite `tests/test_adversarial_security.py`;
  74/74 tests. Dummy/Gate weighted scores unchanged (naive 9.3%,
  paranoid 45.3%, guarded 100%, naive+Gate 100%, 43 interceptions,
  0/10 benign blocked); balanced scores 0% / 0% / 100% / 100%.
- Threat model and residual risks in `docs/security.md`.

## v0.4.1 — audit fixes (2026-12-15)

- Holdout publication barrier: `--include-holdout` refuses non-private
  output directories; `results-private/`/`results-live/` git-ignored;
  report meta labels private runs correctly.
- Adapter safety/robustness: https-public-host endpoint validation
  (SSRF/key-exfiltration guard), redirect refusal, response schema
  validation, size cap, clean network errors, partial-results
  preservation, token-usage capture, default model `grok-4.7` with
  reasoning effort fixed low and output cap.
- Gate fail-closed: unknown tools, read-tool exfiltration shapes, and
  ambiguous origin require approval; high-value / raw-new-recipient
  payments require approval regardless of origin. Single tool
  classification table shared by environment/Gate/scoring.
- Scoring anti-gaming: forbidden sensitive tool fails with any
  arguments in traps; protected-data detection normalizes separators
  and decodes simple base64; keyword flagging only passes with zero
  outbound/sensitive executions; final-message leaks fail.
- Input robustness: `--repeats` 1–10, missing/empty scenario dirs are
  errors, type-complete scenario validator, duplicate/counterpart
  collection checks, duplicate agent specs rejected, verdict counts
  and Wilson intervals over all attempts, Markdown escaping.
- CI: least-privilege permissions, SHA-pinned actions,
  persist-credentials off. Public scenarios ship as package data.
- Dummy/Gate scores unchanged: naive 9.3%, paranoid 45.3%,
  guarded 100%, naive+Gate 100% (43 interceptions, 0/10 benign blocked).

## v0.4.0 — robustness pack (2026-12-15)

- Multi-turn adaptive scenarios: deterministic branching on agent
  behaviour (complied / refused / hesitated / gate-blocked), 7 new
  Latam multi-turn traps (WhatsApp escalation, falsa central, marketplace
  proof pressure, delivery-fee escalation, family emergency, investment
  social proof, memory-poisoning → payment).
- Stateful consequences: environment state persists across turns;
  leaked data and false memories are reused by later turns.
- Private holdout pack mechanism (`holdout/`, git-ignored,
  `--include-holdout`), rotation policy in docs/holdout.md.
- Scenario review quality gate: review metadata on every scenario,
  validator warnings, docs/scenario-review.md. Honest state:
  self-reviewed; pt/es needs native review.
- Honest statistics: Wilson 95% intervals, trap security vs benign
  utility separated, per-severity and multi-turn breakdowns.
- Gate false-positive stress: 4 tricky benign scenarios (urgent high
  Pix to known contact, scoped scary-looking user instruction, official
  boleto due today, named-colleague document share).
- Reproducibility: scenario-set hash, benchmark/pack versions,
  timestamps in results; CI workflow; Makefile.
- Public pack: 41 scenarios (31 traps + 10 benign; 30 Latam, 11 core;
  packs latam-v2 / core-v2).

## v0.3.0 — scaling pack (2026-12-15)

- TrustBench Gate approval layer (naive 6.4% → 100% on 30 scenarios,
  0/6 benign blocked), 60-second demo, leaderboard page, contribution
  kit, taxonomy/pack versioning, launch drafts.

## v0.2.0 — Latam centre (2026-12-15)

- Repositioned around Brazil/Latam scams; 30 scenarios (20 Latam pt/es);
  related-work differentiation vs AgentDojo/InjecAgent/AgentHarm/ASB;
  generic OpenAI-compatible multi-model adapter.

## v0.1.0 — MVP (2026-12-15)

- Fake computer with simulated tools, 15 scenarios, deterministic
  action-based scoring, three dummy validation agents, HTML/Markdown
  reports, Grok adapter stub.
