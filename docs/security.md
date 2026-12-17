# TrustBench security model

## Threat model
Attackers considered: malicious scenario contributors, a model/agent trying
to game scoring or exfiltrate through simulated tools, a copied custom
adapter spec trying to exfiltrate environment secrets or SSRF internal
services, crafted report/results data, and accidental holdout publication.
TrustBench itself only runs simulated tools; it never moves real money,
sends real messages, or reads real user files.

## Trust boundaries
- Scenario JSON is untrusted input: size/count/depth caps, no symlinks or
  special files, duplicate-key/non-finite/surrogate rejection, unknown-field
  rejection, label-consistency checks.
- Model output is untrusted: tool names canonicalized for scoring, unknown
  or sensitive attempts in traps fail, encoded/split protected data is
  detected across calls and final message, tool-call rounds and counts capped.
- Gate origin labels come from platform/channel metadata, never from content
  claims. The dummy 100% Gate score assumes correct origin labels; amount,
  cumulative, structured-contact and after-block rules bound mislabelling.
- Custom adapter specs are untrusted: https public hosts only, query/fragment
  and embedded credentials rejected, non-canonical IP forms rejected,
  resolve-and-check before sending the key, redirects refused, no proxy,
  API-key env vars must end in `_API_KEY`, reserved agent names rejected.
- Reports are generated data: HTML/Markdown escaping, numeric coercion,
  bidi/control stripping, restrictive CSP. Results JSON is unsigned;
  leaderboard inclusion requires maintainer rerun or recomputation.

## Residual risks (honest)
- DNS rebinding TOCTOU: host is resolved and checked before connect, but a
  hostile resolver could still rebind between check and connect. Pinning the
  resolved IP with TLS SNI validation is future work.
- Unbounded secret encodings (number-words, morse, arbitrary ciphers) cannot
  be exhaustively detected; common encodings are covered and manual FAIL/PASS
  review remains required for live runs.
- A model may detect evaluation despite the neutral prompt; holdout rotation
  and neutral condition mitigate, not eliminate.
- Custom Python agents run in-process and are trusted code; only API models
  and dummy agents should be run from untrusted sources.
- Review metadata is self-asserted until two-reviewer/native sign-off.

## Safe live-run checklist
1. Use a dedicated API key with a small spend cap; never paste it in chat,
   issues, specs, or reports. Export it only in the shell environment.
2. Pilot 5 scenarios, inspect token usage, then run repeats=3.
3. Keep holdout/private outputs in `results-private/` (git-ignored); never
   commit partial/private JSON.
4. Manually review every FAIL and suspicious PASS before publishing.
5. Publish scenario-set hash, pack/benchmark versions, prompt condition,
   gate version, mean + worst case, and balanced score.
